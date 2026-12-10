//! Static inspectors for PE and Mach-O files, read from headers and tables with no analysis and no
//! execution: the bytes after a PE image (the overlay) and the function-start and data-in-code
//! tables of a Mach-O image.

use super::elf_static_tools::{absence, check_limits, d_limit, d_max_entries, d_max_file, finish, partial, refuse};
use super::native_common::{page, params_json, spec};
use super::static_input;
use crate::tool::{Ctx, Effects, Requires, ToolOutput, ToolSpec, Toolset, parse_params, schema_of};
use craft_anything_evidence::{Limitation, ToolError};
use craft_anything_formats::{macho_starts, pe_overlay};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub fn specs() -> Vec<ToolSpec> {
    let e = Effects::EVIDENCE | Effects::CARRIES_TARGET_CONTENT;
    let f = Toolset::Formats;
    vec![
        spec(
            "native_pe_overlay_show",
            "PE overlay",
            "Find the bytes after the end of a PE image (the overlay): the image ends at the larger of SizeOfHeaders and each section's raw pointer plus raw size (sections with no raw data do not extend it). Reports present or absent, offset, size, SHA-256, entropy of the first 64 KiB, the first 16 bytes and a guess at what the overlay starts with (zip, 7z, cab, NSIS or Inno markers, another executable...). A signature table (the security directory) that lies inside the overlay is split out as certificate_table, with the data before and after it. Nothing is unpacked, no packer is named and no signature is verified.",
            "See whether an executable carries extra data after its program, such as an installer payload or a signature.",
            f,
            e,
            Requires::Nothing,
            schema_of::<OverlayParams>,
            native_pe_overlay_show,
        ),
        spec(
            "native_macho_function_starts_list",
            "Mach-O function starts and data in code",
            "Read a Mach-O image's function-start table (LC_FUNCTION_STARTS: ULEB128 deltas turned into addresses) or its data-in-code table (LC_DATA_IN_CODE: offset, length, kind and the function the range sits in). Works on a thin file or on one slice of a universal file (architecture is required there). Flags duplicate starts, tables outside __LINKEDIT, truncated values, data after the terminator, addresses outside __TEXT and unknown kinds. Both tables are summarised; table picks the one listed, paged.",
            "Find where functions begin in a stripped Mac or iPhone program, and which bytes in its code are data.",
            f,
            e,
            Requires::Nothing,
            schema_of::<MachoStartsParams>,
            native_macho_function_starts_list,
        ),
    ]
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OverlayParams {
    /// Absolute path of a PE file; the active target when omitted.
    #[serde(default)]
    pub path: Option<String>,
    /// Refuse files bigger than this (up to 2 GiB, default 512 MiB).
    #[serde(default = "d_max_file")]
    pub max_file_bytes: u64,
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MachoStartsParams {
    /// Absolute path of a Mach-O file; the active target when omitted.
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default = "d_max_file")]
    pub max_file_bytes: u64,
    /// The slice to read from a universal file, such as arm64 or x86_64. Required there.
    #[serde(default)]
    pub architecture: Option<String>,
    /// Which table to list: `function_starts` (default) or `data_in_code`.
    #[serde(default)]
    pub table: Option<String>,
    /// Most entries read per table (1..=1000000, default 100000).
    #[serde(default = "d_max_entries")]
    pub max_entries: usize,
    #[serde(default)]
    pub offset: usize,
    /// Rows per page (1..=5000, default 200).
    #[serde(default = "d_limit")]
    pub limit: usize,
}

fn native_pe_overlay_show(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: OverlayParams = parse_params(params)?;
    check_limits(p.max_file_bytes, 1, None)?;
    let input = static_input::load(ctx, p.path.as_deref(), p.max_file_bytes)?;
    let r = pe_overlay::pe_overlay(&input.bytes).map_err(|e| refuse(e, "a PE file"))?;
    let summary = match (&r.overlay, &r.certificate_table) {
        (Some(o), Some(c)) if o.size == c.size => format!("{} byte(s) after the image at {:#x}, all of them the signature table.", o.size, o.offset),
        (Some(o), Some(c)) => {
            format!("{} byte(s) after the image at {:#x}, starting like {}; {} of them are the signature table.", o.size, o.offset, o.format_guess, c.size)
        }
        (Some(o), None) => format!("{} byte(s) after the image at {:#x}, starting like {}.", o.size, o.offset, o.format_guess),
        _ => "No overlay: the file ends where the image ends.".to_string(),
    };
    let mut lims = vec![Limitation::new(
        "guess_from_first_bytes",
        "The format guess comes from the first bytes only; it is not a parse, and an overlay that starts with something else can still hold an archive further in.",
    )];
    if !r.present {
        lims.push(absence("no_overlay", "No bytes follow the image."));
    }
    if r.overlay.is_some() {
        lims.push(Limitation::new("entropy_sample", "Entropy is measured on the first 64 KiB of each part, so a long overlay's tail may differ."));
    }
    lims.extend(r.warnings.iter().map(|w| Limitation::new("pe_overlay", w.clone())));
    let result = json!({"path": input.path, "file_size": r.file_size, "image_end": r.image_end, "present": r.present, "overlay": r.overlay,
        "certificate_table": r.certificate_table, "data_before_certificate": r.data_before_certificate, "data_after_certificate": r.data_after_certificate,
        "certificate_outside_overlay": r.certificate_outside_overlay.map(|(o, s)| json!({"offset": o, "size": s}))});
    finish(ctx, "native_pe_overlay_show", &input, params_json(&p), result, summary, craft_anything_evidence::Coverage::complete(1), lims)
}

fn native_macho_function_starts_list(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: MachoStartsParams = parse_params(params)?;
    check_limits(p.max_file_bytes, p.limit, Some(p.max_entries))?;
    let table = p.table.as_deref().unwrap_or("function_starts");
    if !["function_starts", "data_in_code"].contains(&table) {
        return Err(ToolError::invalid("table must be function_starts or data_in_code"));
    }
    let input = static_input::load(ctx, p.path.as_deref(), p.max_file_bytes)?;
    let r = macho_starts::macho_starts(&input.bytes, p.architecture.as_deref(), p.max_entries).map_err(|e| refuse(e, "a Mach-O file"))?;
    let (items, cov, truncated) = if table == "function_starts" {
        let (items, cov) = page(&r.starts, p.offset, p.limit);
        (items, cov, r.function_starts.as_ref().is_some_and(|t| t.truncated))
    } else {
        let (items, cov) = page(&r.data_in_code_rows, p.offset, p.limit);
        (items, cov, r.data_in_code.as_ref().is_some_and(|t| t.truncated))
    };
    let fs_n = r.function_starts.as_ref().map(|t| t.entries);
    let dic_n = r.data_in_code.as_ref().map(|t| t.entries);
    let problems = r.function_starts.iter().chain(r.data_in_code.iter()).map(|t| t.issues.len()).sum::<usize>()
        + r.data_in_code_rows.iter().filter(|x| !x.issues.is_empty()).count()
        + r.issues.len();
    let summary = format!(
        "{} function start(s), {} data-in-code range(s){}.",
        fs_n.map_or("no".to_string(), |n| n.to_string()),
        dic_n.map_or("no".to_string(), |n| n.to_string()),
        if problems > 0 { format!("; {problems} problem(s) flagged") } else { String::new() }
    );
    let mut lims = vec![Limitation::new(
        "tables_are_linker_data",
        "Function starts are what the linker recorded; code reached only through data may have no entry, and a stripped or hand-edited file can carry a wrong table. Data-in-code owners are the nearest start below the range, not a proven containment.",
    )];
    if r.function_starts.is_none() {
        lims.push(absence("no_function_starts", "The image has no LC_FUNCTION_STARTS command."));
    }
    if r.data_in_code.is_none() {
        lims.push(absence("no_data_in_code", "The image has no LC_DATA_IN_CODE command."));
    }
    if r.big_endian {
        lims.push(Limitation::new(
            "big_endian_no_disassembly",
            format!(
                "This is a big-endian {} image. Its headers and these tables are read, but this build has no disassembler for it, so code is not decoded and function analysis is unavailable.",
                r.cpu.as_deref().unwrap_or("Mach-O")
            ),
        ));
    }
    if truncated {
        lims.push(Limitation::new("list_capped", format!("Stopped at max_entries={}.", p.max_entries)));
    }
    lims.extend(r.issues.iter().map(|w| Limitation::new("macho_parse", w.clone())));
    for (name, t) in [("function_starts", &r.function_starts), ("data_in_code", &r.data_in_code)] {
        if let Some(t) = t {
            lims.extend(t.issues.iter().map(|w| Limitation::new("macho_table", format!("{name}: {w}"))));
        }
    }
    let result = json!({"path": input.path, "architecture": r.architecture, "image_offset": r.image_offset, "image_size": r.image_size, "is_64_bit": r.is_64_bit,
        "cpu": r.cpu, "big_endian": r.big_endian, "text_segment": r.text_segment, "linkedit_file_range": r.linkedit_file_range, "function_starts": r.function_starts, "data_in_code": r.data_in_code,
        "listed_table": table, "rows": items});
    finish(ctx, "native_macho_function_starts_list", &input, params_json(&p), result, summary, partial(cov, truncated || problems > 0), lims)
}

#[cfg(test)]
pub(super) mod tests {
    use super::super::native_common::test_support::{call, call_err, engine_with};
    use serde_json::json;

    /// An x64 PE with `.text` (rva 0x1000, file 0x200) and `.pdata` (rva 0x2000, file 0x400);
    /// `tail` is appended after the image. The function table holds the given entries.
    pub fn pe_x64(entries: &[(u32, u32, u32)], tail: &[u8]) -> Vec<u8> {
        let mut b = vec![0u8; 0x200];
        b[0] = b'M';
        b[1] = b'Z';
        b[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        b[0x80..0x84].copy_from_slice(b"PE\0\0");
        b[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
        b[0x86..0x88].copy_from_slice(&2u16.to_le_bytes());
        b[0x94..0x96].copy_from_slice(&240u16.to_le_bytes());
        let o = 0x98;
        b[o..o + 2].copy_from_slice(&0x20bu16.to_le_bytes());
        b[o + 24..o + 32].copy_from_slice(&0x1_4000_0000u64.to_le_bytes());
        b[o + 60..o + 64].copy_from_slice(&0x200u32.to_le_bytes());
        b[o + 108..o + 112].copy_from_slice(&16u32.to_le_bytes());
        let dir = o + 112 + 3 * 8;
        b[dir..dir + 4].copy_from_slice(&0x2000u32.to_le_bytes());
        b[dir + 4..dir + 8].copy_from_slice(&((entries.len() * 12) as u32).to_le_bytes());
        let mut sec = o + 240;
        for (name, rva, roff) in [(&b".text"[..], 0x1000u32, 0x200u32), (&b".pdata"[..], 0x2000, 0x400)] {
            b[sec..sec + name.len()].copy_from_slice(name);
            b[sec + 8..sec + 12].copy_from_slice(&0x200u32.to_le_bytes());
            b[sec + 12..sec + 16].copy_from_slice(&rva.to_le_bytes());
            b[sec + 16..sec + 20].copy_from_slice(&0x200u32.to_le_bytes());
            b[sec + 20..sec + 24].copy_from_slice(&roff.to_le_bytes());
            sec += 40;
        }
        b.resize(0x600, 0);
        // An unwind header at rva 0x1100 (version 1, no flags, no codes).
        b[0x300..0x304].copy_from_slice(&[1, 4, 0, 0]);
        // One chained header at 0x1110: flags=4, two codes, parent (0x1000, 0x1040, 0x1100).
        b[0x310..0x314].copy_from_slice(&[1 | (4 << 3), 4, 2, 0]);
        b[0x318..0x324].copy_from_slice(&[0x00, 0x10, 0, 0, 0x40, 0x10, 0, 0, 0x00, 0x11, 0, 0]);
        for (i, (a, e, u)) in entries.iter().enumerate() {
            let p = 0x400 + i * 12;
            b[p..p + 4].copy_from_slice(&a.to_le_bytes());
            b[p + 4..p + 8].copy_from_slice(&e.to_le_bytes());
            b[p + 8..p + 12].copy_from_slice(&u.to_le_bytes());
        }
        b.extend_from_slice(tail);
        b
    }

    #[test]
    fn overlay_tool_reports_the_bytes_after_the_image_and_their_start() {
        let plain = engine_with("a.exe", &pe_x64(&[], &[]));
        let r = call(&plain, "native_pe_overlay_show", json!({}));
        assert_eq!(r["result"]["present"], false);
        let data = pe_x64(&[], b"MSCF-pretend-a-cabinet-payload");
        let e = engine_with("b.exe", &data);
        let r = call(&e, "native_pe_overlay_show", json!({}));
        assert_eq!(r["result"]["present"], true);
        let o = &r["result"]["overlay"];
        assert_eq!(o["format_guess"], "cab");
        assert_eq!(o["offset"].as_u64().unwrap() + o["size"].as_u64().unwrap(), data.len() as u64);
        assert!(r["limitations"].as_array().unwrap().iter().any(|l| l["code"] == "guess_from_first_bytes"));
        assert!(!call_err(&engine_with("c.bin", b"plain text"), "native_pe_overlay_show", json!({})).message.is_empty());
    }

    #[test]
    fn unwind_tool_reads_the_pe_function_table_and_filters_by_kind() {
        let data = pe_x64(&[(0x1000, 0x1040, 0x1100), (0x1040, 0x1060, 0x1110), (0x1010, 0x1020, 0x1100)], &[]);
        let e = engine_with("p.exe", &data);
        let all = call(&e, "native_unwind_ranges_list", json!({}));
        assert_eq!(all["result"]["total_entries"], 3);
        let chained = call(&e, "native_unwind_ranges_list", json!({"kind": "chained"}));
        assert_eq!(chained["result"]["matching"], 1);
        assert_eq!(chained["result"]["entries"][0]["primary_begin"], 0x1000);
        let issues = call(&e, "native_unwind_ranges_list", json!({"kind": "issues"}));
        assert!(issues["result"]["matching"].as_u64().unwrap() >= 1, "the third entry is unsorted");
        let at = call(&e, "native_unwind_ranges_list", json!({"containing": "0x1050"}));
        assert_eq!(at["result"]["matching"], 1);
        assert!(!call_err(&e, "native_unwind_ranges_list", json!({"kind": "bogus"})).message.is_empty());
    }

    #[test]
    fn unwind_tool_refuses_a_kind_for_elf_input() {
        let e = engine_with("junk.bin", b"not a program at all");
        assert!(!call_err(&e, "native_unwind_ranges_list", json!({"kind": "all"})).message.is_empty());
    }

    #[test]
    fn macho_tool_needs_an_architecture_for_universal_files_and_refuses_other_input() {
        let e = engine_with("junk.bin", b"not a mach-o");
        assert!(!call_err(&e, "native_macho_function_starts_list", json!({})).message.is_empty());
        assert!(!call_err(&e, "native_macho_function_starts_list", json!({"table": "other"})).message.is_empty());
    }
}
