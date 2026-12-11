//! `native_load_image_show`: one provider-independent view of how a program is placed in memory
//! when it is loaded: the source digest, each mapping (file range to virtual range, permissions),
//! a relocation summary by kind, entry points and the checks made. DOS MZ, DOS COM, GameCube/Wii
//! DOL and raw binaries are verified here against the file; ELF, PE and Mach-O report what their
//! headers say and state that the loader's mapping was not verified.

use super::native_common::{hex, select_document, spec};
use crate::target::TargetKind;
use crate::tool::{Ctx, Effects, Requires, ToolOutput, ToolSpec, Toolset, parse_params, schema_of};
use craft_anything_evidence::{Coverage, Limitation, Location, ToolError, sha256_hex};
use craft_anything_formats::binary::{Binary, Format};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::BTreeMap;

/// Mappings listed at most; the rest are counted.
const MAX_MAPPINGS: usize = 512;

pub fn specs() -> Vec<ToolSpec> {
    vec![spec(
        "native_load_image_show",
        "Load image",
        "How a program is placed in memory when it is loaded, for any opened program: SHA-256 of the file, each mapping (file range to virtual range, read/write/execute, SHA-256 of the mapped bytes), relocations counted by kind, entry points, and the checks made. DOS MZ, DOS .COM, GameCube/Wii DOL and raw binaries (opened with a declared load address) are verified against the file. ELF, PE and Mach-O report their mappings and entry from their headers, and say verification is unsupported: the loader's own rules for them are not checked. Nothing is executed.",
        "See where each part of a program lands in memory, and whether the file agrees with its own header.",
        Toolset::Native,
        Effects::EVIDENCE,
        Requires::Target,
        schema_of::<LoadImageParams>,
        native_load_image_show,
    )]
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LoadImageParams {
    /// Open target (document) to use; the active one when omitted.
    #[serde(default)]
    pub document: Option<String>,
}

struct Mapping {
    name: String,
    kind: &'static str,
    file_offset: Option<u64>,
    file_size: u64,
    virtual_address: u64,
    virtual_size: u64,
    perms: (bool, bool, bool),
}

struct Check {
    id: &'static str,
    /// pass, fail or unsupported
    status: &'static str,
    detail: String,
}

fn check(id: &'static str, ok: bool, detail: impl Into<String>) -> Check {
    Check { id, status: if ok { "pass" } else { "fail" }, detail: detail.into() }
}

struct View {
    format: String,
    verified: bool,
    method: String,
    architecture: Option<String>,
    mappings: Vec<Mapping>,
    reloc_count: u64,
    reloc_by_kind: BTreeMap<String, u64>,
    reloc_note: Option<String>,
    entries: Vec<Value>,
    entry_context: Value,
    checks: Vec<Check>,
    problems: Vec<String>,
}

fn rwx(p: (bool, bool, bool)) -> String {
    format!("{}{}{}", if p.0 { 'r' } else { '-' }, if p.1 { 'w' } else { '-' }, if p.2 { 'x' } else { '-' })
}

fn com_view(data: &[u8]) -> View {
    let size = data.len() as u64;
    let fits = size <= 0xff00;
    View {
        format: "dos-com".into(),
        verified: true,
        method: "size against the 64 KiB program segment; the loader places the whole file at offset 0x100 and starts there".into(),
        architecture: Some("x86-16".into()),
        mappings: vec![Mapping {
            name: "program".into(),
            kind: "code",
            file_offset: Some(0),
            file_size: size,
            virtual_address: 0x100,
            virtual_size: size,
            perms: (true, true, true),
        }],
        reloc_count: 0,
        reloc_by_kind: BTreeMap::new(),
        reloc_note: None,
        entries: vec![json!({"kind": "program start", "address": "0x100"})],
        entry_context: json!({"cs_ds_es_ss": "the program segment", "ip": "0x100", "sp": "0xfffe"}),
        checks: vec![check("fits_segment", fits, format!("{size} bytes; a .COM program fits in 65280"))],
        problems: if fits { vec![] } else { vec![format!("{size} bytes is too big for a .COM program (max 65280)")] },
    }
}

fn mz_view(data: &[u8]) -> Result<View, ToolError> {
    let mz = craft_anything_formats::dos::parse_mz(data).map_err(|e| ToolError::unsupported(format!("Not a readable DOS MZ header: {e}")))?;
    let start = u64::from(mz.load_module_offset);
    let size = u64::from(mz.load_module_size);
    let in_file = start.saturating_add(size) <= data.len() as u64;
    let inside = mz.relocations.iter().filter(|r| r.in_module).count() as u64;
    let outside = mz.relocations.len() as u64 - inside;
    let mut by_kind = BTreeMap::new();
    if inside > 0 {
        by_kind.insert("segment-fixup".to_string(), inside);
    }
    if outside > 0 {
        by_kind.insert("segment-fixup-outside-module".to_string(), outside);
    }
    let entry_ok = u64::from(mz.entry_linear) < size.max(1);
    let mut checks = vec![
        check("load_module_in_file", in_file, format!("the load module is file bytes {start:#x}..{:#x} of {}", start.saturating_add(size), data.len())),
        check(
            "entry_in_module",
            entry_ok,
            format!("entry {:04x}:{:04x} is at linear {:#x} of a {size}-byte module", mz.entry_cs, mz.entry_ip, mz.entry_linear),
        ),
        check("relocations_in_module", outside == 0, format!("{inside} fixups inside the module, {outside} outside")),
    ];
    for p in &mz.problems {
        checks.push(Check { id: "header_consistency", status: "fail", detail: p.clone() });
    }
    if let Some(x) = &mz.extended_header {
        checks.push(Check { id: "extended_header", status: "unsupported", detail: format!("a newer header ({x}) follows; only the DOS part is checked") });
    }
    Ok(View {
        format: "dos-mz".into(),
        verified: true,
        method: "header fields against the file size, the module range, the entry and each relocation word".into(),
        architecture: Some("x86-16".into()),
        mappings: vec![Mapping {
            name: "load_module".into(),
            kind: "code",
            file_offset: Some(start),
            file_size: size,
            virtual_address: 0,
            virtual_size: size,
            perms: (true, true, true),
        }],
        reloc_count: mz.relocations.len() as u64,
        reloc_by_kind: by_kind,
        reloc_note: Some("virtual addresses are linear offsets into the load module; the loader picks the real-mode segment".into()),
        entries: vec![
            json!({"kind": "program start", "address": hex(u64::from(mz.entry_linear)), "segment_offset": format!("{:04x}:{:04x}", mz.entry_cs, mz.entry_ip)}),
        ],
        entry_context: json!({"ss_sp": format!("{:04x}:{:04x}", mz.stack_ss, mz.stack_sp), "cs_ip": format!("{:04x}:{:04x}", mz.entry_cs, mz.entry_ip), "ss_cs_relative_to_load_segment": true}),
        checks,
        problems: mz.problems.clone(),
    })
}

fn dol_view(data: &[u8], dol: &craft_anything_formats::dol::Dol) -> View {
    let mut mappings: Vec<Mapping> = dol
        .sections
        .iter()
        .map(|s| Mapping {
            name: format!("{} {}", s.kind, s.index),
            kind: s.kind,
            file_offset: Some(u64::from(s.file_offset)),
            file_size: u64::from(s.size),
            virtual_address: u64::from(s.address),
            virtual_size: u64::from(s.size),
            perms: (true, s.kind == "data", s.kind == "text"),
        })
        .collect();
    if dol.bss_size > 0 {
        mappings.push(Mapping {
            name: "bss".into(),
            kind: "bss",
            file_offset: None,
            file_size: 0,
            virtual_address: u64::from(dol.bss_address),
            virtual_size: u64::from(dol.bss_size),
            perms: (true, true, false),
        });
    }
    let complete = dol.sections.iter().all(|s| u64::from(s.file_offset).saturating_add(u64::from(s.size)) <= data.len() as u64);
    let mut checks = vec![check("sections_in_file", complete, "every section's file bytes lie inside the file")];
    checks.push(check(
        "header_consistency",
        dol.problems.is_empty(),
        if dol.problems.is_empty() { "no overlaps, range or entry problems".to_string() } else { dol.problems.join("; ") },
    ));
    View {
        format: "gamecube-dol".into(),
        verified: true,
        method: "each section against the file size, the others' file ranges and memory ranges, the console memory window and the entry".into(),
        architecture: Some("powerpc-32-be".into()),
        mappings,
        reloc_count: 0,
        reloc_by_kind: BTreeMap::new(),
        reloc_note: None,
        entries: vec![json!({"kind": "program start", "address": hex(u64::from(dol.entry))})],
        entry_context: Value::Null,
        checks,
        problems: dol.problems.clone(),
    }
}

fn raw_view(data: &[u8], arch: &str, base: u64) -> View {
    let size = data.len() as u64;
    let end = base.checked_add(size);
    let width: u32 = if arch == "x86" || arch == "arm" { 32 } else { 64 };
    let fits = end.is_some_and(|e| width == 64 || e <= 1u64 << width);
    View {
        format: "raw-binary".into(),
        verified: true,
        method: "the declared load address against the image size and the address width; a raw image has no header, so its load address and entry are as declared when it was opened".into(),
        architecture: Some(arch.into()),
        mappings: vec![Mapping { name: "image".into(), kind: "code", file_offset: Some(0), file_size: size, virtual_address: base, virtual_size: size, perms: (true, true, true) }],
        reloc_count: 0,
        reloc_by_kind: BTreeMap::new(),
        reloc_note: None,
        entries: vec![json!({"kind": "declared entry", "address": hex(base)})],
        entry_context: Value::Null,
        checks: vec![
            check("not_empty", size > 0, format!("{size} bytes")),
            check("fits_address_space", fits, format!("{base:#x} plus {size} bytes within {width}-bit addresses")),
        ],
        problems: if fits { vec![] } else { vec!["the image does not fit in the address space at the declared load address".into()] },
    }
}

/// ELF, PE and Mach-O: the headers' own account, never presented as verified.
fn object_view(b: &Binary) -> View {
    let mut mappings: Vec<Mapping> = Vec::new();
    if b.segments.is_empty() {
        for s in b.sections.iter().filter(|s| s.alloc && s.size > 0) {
            mappings.push(Mapping {
                name: s.name.clone(),
                kind: s.kind,
                file_offset: s.file_offset,
                file_size: s.file_size,
                virtual_address: s.addr,
                virtual_size: s.size,
                perms: (s.read, s.write, s.exec),
            });
        }
    } else {
        for s in &b.segments {
            mappings.push(Mapping {
                name: s.name.clone(),
                kind: "segment",
                file_offset: (s.file_size > 0).then_some(s.file_offset),
                file_size: s.file_size,
                virtual_address: s.addr,
                virtual_size: s.size,
                perms: (s.read, s.write, s.exec),
            });
        }
    }
    let mut by_kind: BTreeMap<String, u64> = BTreeMap::new();
    for r in &b.relocations {
        *by_kind.entry(r.kind.clone()).or_default() += 1;
    }
    let listed = b.relocations.len() as u64;
    let total = (b.relocation_count as u64).max(listed);
    let mut entries = Vec::new();
    if let Some(e) = b.entry {
        entries.push(json!({"kind": "header entry", "address": hex(e)}));
    }
    entries.push(json!({"kind": "function starts listed by the container", "count": b.function_starts.len()}));
    View {
        format: match b.format {
            Format::Elf => "elf",
            Format::Pe => "pe",
            Format::MachO => "mach-o",
            Format::Coff => "coff",
            Format::DosMz => "dos-mz",
            Format::DosCom => "dos-com",
            Format::Raw => "raw",
        }
        .into(),
        verified: false,
        method: "unsupported: mappings, relocations and entry are read from the headers; the loader's own placement rules for this format are not checked"
            .into(),
        architecture: Some(b.arch_name.clone()),
        mappings,
        reloc_count: total,
        reloc_by_kind: by_kind,
        reloc_note: (total > listed).then(|| format!("kinds cover the {listed} relocations kept of {total}")),
        entries,
        entry_context: json!({"image_base": hex(b.image_base), "bits": b.bits, "kind": b.kind}),
        checks: vec![Check { id: "loader_mapping", status: "unsupported", detail: "not verified for this format".into() }],
        problems: Vec::new(),
    }
}

fn native_load_image_show(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: LoadImageParams = parse_params(params)?;
    select_document(ctx, &p.document)?;
    let t = ctx.session.active()?;
    let data = t.target.bytes.clone();
    let kind = t.target.kind;
    let raw = t.target.raw.clone();
    let name = t.target.name.clone();
    let file_sha = t.target.sha256.clone();
    let parsed = if matches!(kind, TargetKind::DosCom | TargetKind::RawBinary) { None } else { craft_anything_formats::binary::parse_binary(&data).ok() };
    let dol = || craft_anything_formats::dol::parse(&data).ok().filter(|d| d.plausible() || (name.to_lowercase().ends_with(".dol") && !d.sections.is_empty()));
    let view = if kind == TargetKind::DosCom {
        com_view(&data)
    } else if parsed.as_ref().is_some_and(|b| b.format == Format::DosMz) {
        mz_view(&data)?
    } else if let Some(b) = &parsed {
        object_view(b)
    } else if let Some(d) = dol() {
        dol_view(&data, &d)
    } else if let (TargetKind::RawBinary, Some(r)) = (kind, &raw) {
        raw_view(&data, &r.architecture, r.entry_point)
    } else {
        return Err(ToolError::unsupported("No load image could be read from this target.").with_remediation(
            "Open a DOS, GameCube/Wii (.dol), ELF, PE or Mach-O program, or raw machine code (core_target_open with format raw-binary, architecture and the load address in entry_point).",
        ));
    };
    let failed = view.checks.iter().any(|c| c.status == "fail");
    let total_mappings = view.mappings.len();
    let mappings: Vec<Value> = view
        .mappings
        .iter()
        .take(MAX_MAPPINGS)
        .map(|m| {
            let bytes = m.file_offset.and_then(|o| {
                let (o, n) = (usize::try_from(o).ok()?, usize::try_from(m.file_size).ok()?);
                data.get(o..o.checked_add(n)?)
            });
            json!({
                "name": m.name, "kind": m.kind,
                "file_range": m.file_offset.map(|o| json!({"offset": hex(o), "size": m.file_size})),
                "virtual_range": {"address": hex(m.virtual_address), "size": m.virtual_size},
                "permissions": rwx(m.perms),
                "sha256": bytes.map(sha256_hex),
                "file_bytes_complete": m.file_offset.map(|_| bytes.is_some()),
            })
        })
        .collect();
    let checks: Vec<Value> = view.checks.iter().map(|c| json!({"id": c.id, "status": c.status, "detail": c.detail})).collect();
    let status = if !view.verified {
        "unsupported"
    } else if failed {
        "inconsistent"
    } else {
        "verified"
    };
    let result = json!({
        "format": view.format,
        "architecture": view.architecture,
        "source": {"name": name, "sha256": file_sha, "size": data.len()},
        "verification": {"status": status, "method": view.method},
        "mappings": mappings,
        "mappings_total": total_mappings,
        "relocations": {"count": view.reloc_count, "by_kind": view.reloc_by_kind, "note": view.reloc_note},
        "entry_points": view.entries,
        "entry_context": view.entry_context,
        "checks": checks,
        "problems": view.problems,
    });
    let summary = match status {
        "verified" => format!("{} load image: {total_mappings} mapping(s), {} relocation(s); the file agrees with its header.", view.format, view.reloc_count),
        "inconsistent" => format!("{} load image: {total_mappings} mapping(s); the file disagrees with its header (see checks).", view.format),
        _ => format!(
            "{} load image from headers: {total_mappings} mapping(s), {} relocation(s); not verified (unsupported for this format).",
            view.format, view.reloc_count
        ),
    };
    let mut b = super::native_common::ev(ctx, "native_load_image_show", json!({}))?
        .result(result)
        .summary(summary)
        .coverage(Coverage::complete(total_mappings.min(MAX_MAPPINGS) as u64));
    if let Some(e) = view.entries.iter().find_map(|e| e["address"].as_str()).and_then(|a| super::parse_address(a).ok()) {
        b = b.location(Location::address(e).with_label("entry"));
    }
    if failed {
        b = b.limitation(Limitation::new("inconsistent_image", "the header disagrees with the file; see checks"));
    }
    if !view.verified {
        b = b.limitation(Limitation::new(
            "unsupported_verification",
            "The loader's mapping for this format is not verified by this tool; mappings and entry are as the headers state.",
        ));
    }
    if total_mappings > MAX_MAPPINGS {
        b = b.limitation(Limitation::new("truncated", format!("{MAX_MAPPINGS} of {total_mappings} mappings listed")));
    }
    Ok(ToolOutput::evidence(b.build()?))
}

#[cfg(test)]
mod tests {
    use super::super::native_common::test_support::{call, call_err, engine_with};
    use craft_anything_evidence::ErrorCode;
    use craft_anything_testkit as tk;
    use serde_json::json;

    fn checks_with(r: &serde_json::Value, status: &str) -> usize {
        r["result"]["checks"].as_array().unwrap().iter().filter(|c| c["status"] == status).count()
    }

    #[test]
    fn dos_programs_are_verified_and_damage_is_reported() {
        let e = engine_with("game.exe", &tk::dos_mz());
        let r = call(&e, "native_load_image_show", json!({}));
        assert_eq!(r["result"]["verification"]["status"], "verified");
        assert_eq!(r["result"]["relocations"]["count"], 2);
        let by_kind: u64 = r["result"]["relocations"]["by_kind"].as_object().unwrap().values().map(|v| v.as_u64().unwrap()).sum();
        assert_eq!(by_kind, 2, "kinds add up to the count");
        let m = &r["result"]["mappings"][0];
        assert_eq!(m["file_range"]["size"], m["virtual_range"]["size"]);
        assert_eq!(m["sha256"].as_str().unwrap().len(), 64);
        assert!(!r["result"]["entry_points"].as_array().unwrap().is_empty());
        assert_eq!(checks_with(&r, "fail"), 0);

        // A header that promises more than the file holds is reported as inconsistent, not refused.
        let mut cut = tk::dos_mz();
        cut.truncate(cut.len() - 8);
        let e = engine_with("cut.exe", &cut);
        let r = call(&e, "native_load_image_show", json!({}));
        assert_eq!(r["result"]["verification"]["status"], "inconsistent");
        assert!(checks_with(&r, "fail") > 0);
        assert!(r["limitations"].as_array().unwrap().iter().any(|l| l["code"] == "inconsistent_image"));

        let e = engine_with("hi.com", &tk::dos_com());
        let r = call(&e, "native_load_image_show", json!({}));
        assert_eq!(r["result"]["verification"]["status"], "verified");
        assert_eq!(r["result"]["mappings"][0]["virtual_range"]["address"], "0x100");
    }

    #[test]
    fn dol_sections_are_mapped_and_a_cut_file_is_inconsistent() {
        let dol = tk::games::dol_image();
        let e = engine_with("game.dol", &dol);
        let r = call(&e, "native_load_image_show", json!({}));
        assert_eq!(r["result"]["format"], "gamecube-dol");
        assert_eq!(r["result"]["verification"]["status"], "verified");
        let text = r["result"]["mappings"].as_array().unwrap().iter().find(|m| m["kind"] == "text").unwrap();
        assert_eq!(text["permissions"], "r-x");
        let mut bad = dol;
        bad.truncate(bad.len() - 0x20);
        let e = engine_with("cut.dol", &bad);
        let r = call(&e, "native_load_image_show", json!({}));
        assert_eq!(r["result"]["verification"]["status"], "inconsistent");
        let incomplete = r["result"]["mappings"].as_array().unwrap().iter().filter(|m| m["file_bytes_complete"] == false).count();
        assert!(incomplete > 0, "the section that runs past the end of the file says so");
    }

    #[test]
    fn raw_images_are_checked_against_their_declared_load_address() {
        let open = |at: &str| {
            let e = crate::Engine::new(crate::testing::session());
            let f = tk::temp_file("blob.bin", &[0x90u8; 0x200]);
            e.call(
                "core_target_open",
                json!({"path": f.to_string_lossy(), "format": "raw-binary", "architecture": "x86", "entry_point": at}),
                crate::CallOptions::new(crate::Caller::Cli),
            )
            .unwrap();
            e
        };
        let r = call(&open("0x10000"), "native_load_image_show", json!({}));
        assert_eq!(r["result"]["verification"]["status"], "verified");
        assert_eq!(r["result"]["mappings"][0]["virtual_range"]["address"], "0x10000");
        let r = call(&open("0xffffff00"), "native_load_image_show", json!({}));
        assert_eq!(r["result"]["verification"]["status"], "inconsistent", "the image runs past the 32-bit address space");
    }

    #[test]
    fn other_formats_report_headers_and_say_unsupported() {
        let (elf, _) = tk::elf64(tk::ElfArch::X86_64, true);
        for (name, bytes) in [("prog", elf), ("prog.exe", tk::pe64())] {
            let e = engine_with(name, &bytes);
            let r = call(&e, "native_load_image_show", json!({}));
            assert_eq!(r["result"]["verification"]["status"], "unsupported", "{name}");
            assert!(!r["result"]["mappings"].as_array().unwrap().is_empty(), "{name}");
            assert!(r["result"]["entry_points"].as_array().unwrap().iter().any(|e| e["kind"] == "header entry"), "{name}");
            assert!(r["limitations"].as_array().unwrap().iter().any(|l| l["code"] == "unsupported_verification"), "{name}");
            assert_eq!(checks_with(&r, "pass"), 0, "nothing is presented as verified");
        }
        let e = engine_with("notes.txt", b"plain text");
        assert_eq!(call_err(&e, "native_load_image_show", json!({})).code, ErrorCode::NotSupported);
    }

    #[test]
    fn hostile_headers_do_not_panic() {
        for len in [0usize, 2, 3, 0x40, 0x100, 0x120] {
            for fill in [0u8, 0xff] {
                let mut bytes = vec![fill; len];
                if len >= 2 {
                    bytes[..2].copy_from_slice(b"MZ");
                }
                let e = engine_with("junk.exe", &bytes);
                let _ = e.call("native_load_image_show", json!({}), crate::CallOptions::new(crate::Caller::Cli));
            }
        }
    }
}
