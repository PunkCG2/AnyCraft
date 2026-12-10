//! Static inspection of single files with the built-in engine, no program run: a PE load
//! configuration and TLS directory, byte-entropy runs, Windows shortcuts, UEFI firmware trees and
//! variable stores, and NTFS change-journal records.

use super::artifact_tools::{create_absent_dir, write_new_file};
use super::native_common::{page, spec};
use super::static_input::{builder, format_err, load};
use super::{Detail, detailed};
use crate::tool::{Ctx, Effects, Requires, ToolOutput, ToolSpec, Toolset, parse_params, schema_of};
use craft_anything_evidence::{Authority, Confidence, Coverage, CoverageStatus, ErrorCode, Limitation, Location, ToolError, sha256_hex};
use craft_anything_formats::uefi::{self, Section, Tree, Volume};
use craft_anything_formats::{entropy_runs, firmware, lnk, ntfs_mft, pe, pe_loadcfg, uefi_nvram, usn};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;

/// Largest program or shortcut read whole.
const MAX_PROGRAM: u64 = 2 << 30;
/// Largest journal or entropy input read whole.
const MAX_STREAM: u64 = 1 << 30;

pub fn specs() -> Vec<ToolSpec> {
    let e = Effects::EVIDENCE | Effects::CARRIES_TARGET_CONTENT;
    vec![
        spec(
            "native_loadconfig_show",
            "PE load configuration and TLS",
            "Read a Windows PE file's load-configuration directory (security cookie, structured-exception-handler table, control-flow-guard flags, function and address-taken tables, exception-continuation table, return-flow and XFG pointers, hybrid-architecture metadata) and its thread-local-storage directory with every callback (address, RVA, file offset, section). Fields beyond the structure size the file declares are reported as null, not zero. Mitigation conclusions are labelled inferred. Tables are listed up to max_entries.",
            "See the safety settings a Windows program was built with and the code that runs before it starts.",
            Toolset::Native,
            e,
            Requires::Nothing,
            schema_of::<LoadConfigParams>,
            native_loadconfig_show,
        ),
        spec(
            "formats_entropy_runs_list",
            "Entropy runs",
            "Shannon entropy of any file in fixed blocks (block_size a power of two from 256 to 65536, default 4096) over an optional window (window_offset, window_length), with the file's SHA-256 and whole-file entropy, and the runs of adjacent blocks that are high (7.2 bits per byte or more) or low (1.0 or less) with exact offsets. Returns every run, the ten longest, and the blocks when asked (at most 32768). Entropy cannot tell compression from encryption.",
            "Find the parts of a file that look compressed, encrypted or empty.",
            Toolset::Formats,
            e,
            Requires::Nothing,
            schema_of::<EntropyParams>,
            formats_entropy_runs_list,
        ),
        spec(
            "formats_shortcut_show",
            "Windows shortcut",
            "Parse a Windows shortcut (.lnk) without resolving or opening its target: header times, show command, hotkey, target id-list items, local or network path with volume label and serial, name, relative path, working directory, arguments, icon, every extra-data block, the link tracker (machine id, volume and object ids), basic property-store entries, and notes such as a command-interpreter target or very long arguments. A malformed file returns what was read with the offset where reading stopped.",
            "See where a .lnk shortcut points and what it runs, without following it.",
            Toolset::Formats,
            e,
            Requires::Nothing,
            schema_of::<PathParams>,
            formats_shortcut_show,
        ),
        spec(
            "firmware_uefi_tree_show",
            "UEFI firmware tree",
            "Map a BIOS/UEFI flash image: firmware volumes (header checksum, file system, name), the firmware files in each (GUID with known names, type, size, attributes, state, header and data checksums), and each file's sections (PE32, TE, dependency expressions, user-interface name, version, free-form, compressed, GUID-defined). LZMA GUID-defined sections (including the x86-filtered form), Brotli GUID-defined sections, zlib sections behind a padded prefix (a vendor layout read from real images, not a specification) and sections using the standard EFI or Tiano compression (both variants, from the UEFI specification) are decoded and walked as a nested stream (offsets then relate to that stream); one whose stream is damaged is listed with the reason it was not decoded. Also lists AMD platform directories, byte ranges outside any volume and integrity observations. Files are paged (offset/limit) and filtered by contains.",
            "Look inside a BIOS image: its volumes, drivers and what they are called.",
            Toolset::Formats,
            e,
            Requires::Nothing,
            schema_of::<TreeParams>,
            firmware_uefi_tree_show,
        ),
        spec(
            "firmware_uefi_files_extract",
            "Extract UEFI files",
            "Write the files and section payloads of a UEFI image's firmware volumes into a new folder (output_directory must not exist): one folder per volume and file, leaf sections as .efi/.bin/.txt files, decoded sections (LZMA, x86-filtered LZMA, Brotli, prefixed zlib, EFI and Tiano compression) walked as nested folders. Select one volume (volume_offset) or file (file_guid), which includes its descendants. Sections still compressed are written only with include_undecoded. Each output is listed in manifest.json with SHA-256, source stream and range, and how it was decoded; decoded bytes have no range in the original file. Bounded by max_output_bytes and max_output_files; never overwrites.",
            "Pull the drivers and files out of a BIOS image into a folder.",
            Toolset::Formats,
            Effects::MUTATES_SESSION.union(Effects::WRITES_FILESYSTEM),
            Requires::Nothing,
            schema_of::<UefiExtractParams>,
            firmware_uefi_files_extract,
        ),
        spec(
            "firmware_uefi_variables_list",
            "UEFI variables",
            "Find UEFI variable stores in a flash image: the standard store (plain and authenticated headers) and the NVAR record format (best effort, read from observed layouts). For each variable: name, GUID with known names, attributes, state (deleted or superseded records are shown and marked), record offset, data range, SHA-256 and a data preview. NVAR records with a GUID-table index are reported with the index, unresolved. Variables are paged.",
            "Read the settings a BIOS keeps in its variable storage, such as boot entries.",
            Toolset::Formats,
            e,
            Requires::Nothing,
            schema_of::<VariablesParams>,
            firmware_uefi_variables_list,
        ),
        spec(
            "formats_ntfs_journal_list",
            "NTFS change journal",
            "Read change records from a saved NTFS change journal stream ($UsnJrnl:$J, versions 2, 3 and 4): file name, file and parent references (entry and sequence for version 2), update sequence number, FILETIME and ISO time, reason flags by name, attributes; version 4 range records give references, reason and the changed byte ranges (offset, length) but no name or time. The sparse leading zeros are skipped; anything non-zero that is not a record is reported as unparsed with its range. Records are in stream order, filtered by name_contains or reason, and paged with next_offset. Given a saved $LogFile instead (restart and record page headers), it only identifies it: page counts by kind and restart-area basics; log records are not replayed. The master file table is read by formats_ntfs_mft_list.",
            "See which files were created, changed, renamed or deleted in a saved change journal.",
            Toolset::Formats,
            e,
            Requires::Nothing,
            schema_of::<JournalParams>,
            formats_ntfs_journal_list,
        ),
        spec(
            "formats_ntfs_mft_list",
            "NTFS master file table",
            "Read a saved NTFS master file table ($MFT, as exported by imaging tools) without a volume: every FILE record with its update sequence (fixup) array verified and undone (records with a mismatch are listed and flagged, not dropped), in-use and directory flags, sequence number, hard-link count, base record for extension records, $STANDARD_INFORMATION times, every $FILE_NAME (name, namespace, parent entry and sequence, times, sizes), the data streams (resident or non-resident with size, allocated size and the data runs decoded to cluster ranges, never read; alternate stream names), and whether an $ATTRIBUTE_LIST exists. Full paths are built from the parent references that are in the file; a parent that is missing, reused (sequence mismatch) or looping is marked in the path. Records are paged (offset/limit, by record) and filtered by name_contains, parent_entry, in_use or bad_fixups_only. BAAD records and empty slots are counted. Attributes that live in extension records, resident file contents and the $LogFile are not read.",
            "See every file a saved master file table lists, deleted ones included, with paths, times and where the data sits.",
            Toolset::Formats,
            e,
            Requires::Nothing,
            schema_of::<MftParams>,
            formats_ntfs_mft_list,
        ),
    ]
}

fn hex(v: u64) -> String {
    format!("{v:#x}")
}

fn s_hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

// ---------------------------------------------------------------------------------------------
// PE load configuration

fn d_entries() -> usize {
    256
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LoadConfigParams {
    /// Absolute path of a PE file; the active target when omitted.
    #[serde(default)]
    pub path: Option<String>,
    /// Most entries listed per table (1..=100000, default 256).
    #[serde(default = "d_entries")]
    pub max_entries: usize,
}

fn mitigation(name: &str, state: &str, basis: &str) -> Value {
    json!({"name": name, "state": state, "basis": basis, "inferred": true})
}

fn native_loadconfig_show(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: LoadConfigParams = parse_params(params)?;
    if !(1..=100_000).contains(&p.max_entries) {
        return Err(ToolError::invalid("max_entries must be 1..=100000"));
    }
    let input = load(ctx, p.path.as_deref(), MAX_PROGRAM)?;
    let data: &[u8] = &input.bytes;
    let h = pe::headers(data).map_err(|e| format_err(e, "a Windows PE file"))?;
    let lc = pe_loadcfg::load_config(data, &h, p.max_entries);
    let tls = pe_loadcfg::tls_directory(data, &h, p.max_entries);
    let cfg = lc.as_ref().and_then(|v| v.get("control_flow_guard"));
    let flags = cfg.and_then(|c| c.get("guard_flag_names")).and_then(Value::as_array);
    let has_flag = |n: &str| flags.is_some_and(|f| f.iter().any(|x| x == n));
    let dll = h.dll_characteristics;
    let mut mitigations = Vec::new();
    mitigations.push(match &lc {
        None => mitigation("security cookie (stack protection)", "unknown", "the file has no load-configuration directory"),
        Some(v) if v["security_cookie"].is_null() => {
            mitigation("security cookie (stack protection)", "unknown", "the load configuration ends before the security-cookie field")
        }
        Some(v) => {
            let unused = has_flag("SECURITY_COOKIE_UNUSED");
            let nonzero = v["security_cookie"]["va"] != "0x0";
            mitigation(
                "security cookie (stack protection)",
                if nonzero && !unused { "present" } else { "absent" },
                "the SecurityCookie pointer is set and the guard flags do not say it is unused",
            )
        }
    });
    mitigations.push(match flags {
        Some(_) => mitigation(
            "control-flow guard",
            if dll & 0x4000 != 0 && has_flag("CF_INSTRUMENTED") {
                "present"
            } else if dll & 0x4000 != 0 {
                "requested"
            } else if has_flag("CF_INSTRUMENTED") {
                "instrumented, not marked guard-aware in the DLL characteristics"
            } else {
                "absent"
            },
            "the DLL characteristics bit 0x4000 and the guard flag CF_INSTRUMENTED",
        ),
        None => mitigation("control-flow guard", if dll & 0x4000 != 0 { "requested" } else { "unknown" }, "only the DLL characteristics bit is available"),
    });
    if !h.pe32_plus {
        let seh = lc.as_ref().and_then(|v| v.get("seh_handler_table")).filter(|v| !v.is_null());
        mitigations.push(mitigation(
            "safe structured exception handlers",
            if dll & 0x400 != 0 {
                "not used (no SEH)"
            } else if seh.is_some() {
                "present"
            } else {
                "absent"
            },
            "the handler table and count in the load configuration, and the NO_SEH characteristic",
        ));
    }
    mitigations.push(mitigation(
        "exception-continuation table (shadow-stack compatible)",
        if has_flag("EH_CONTINUATION_TABLE_PRESENT") { "present" } else { "absent or unknown" },
        "the guard flag EH_CONTINUATION_TABLE_PRESENT",
    ));
    mitigations.push(mitigation("extended flow guard", if has_flag("XFG_ENABLED") { "present" } else { "absent or unknown" }, "the guard flag XFG_ENABLED"));
    let tls_callbacks = tls.as_ref().and_then(|t| t["callbacks"].as_array()).map_or(0, Vec::len);
    let summary = format!(
        "{}: {} load configuration{}; {} TLS callback(s).",
        input.name,
        if lc.is_some() { "has a" } else { "no" },
        if lc.is_some() { "" } else { " directory" },
        tls_callbacks
    );
    let mut e = builder(ctx, "native_loadconfig_show", input.subject.clone(), json!({"path": p.path, "max_entries": p.max_entries}))
        .result(json!({
            "path": input.path,
            "machine": format!("{:#06x}", h.machine),
            "pe32_plus": h.pe32_plus,
            "image_base": hex(h.image_base),
            "dll_characteristics": hex(u64::from(dll)),
            "load_config": lc,
            "tls": tls,
            "mitigations": mitigations,
        }))
        .summary(summary)
        .confidence(Confidence::Observed)
        .authority(Authority::OriginalFiles)
        .target_content(true)
        .coverage(Coverage::complete(1))
        .location(Location::new("path", input.path.display().to_string()))
        .limitation(Limitation::new(
            "inferred",
            "Mitigation states are inferred from flags and table presence. They show what the build asked for, not what the loader enforces.",
        ))
        .limitation(Limitation::new("tables_bounded", "Tables are listed up to max_entries; each says its declared count and whether the list was cut."));
    if lc.is_none() {
        e = e.limitation(Limitation::new(
            "absent_directory",
            "The file declares no load-configuration directory (or it does not map to file bytes), so those fields are null.",
        ));
    }
    if tls.is_none() {
        e = e.limitation(Limitation::new("absent_directory", "The file declares no TLS directory (or it does not map to file bytes)."));
    }
    Ok(ToolOutput::evidence(e.build()?))
}

// ---------------------------------------------------------------------------------------------
// Entropy runs

fn d_block() -> usize {
    4096
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct EntropyParams {
    /// Absolute path of the file; the active target when omitted.
    #[serde(default)]
    pub path: Option<String>,
    /// First byte of the window (default 0).
    #[serde(default)]
    pub window_offset: u64,
    /// Bytes in the window (cut to the end of the file; default: to the end).
    #[serde(default)]
    pub window_length: Option<u64>,
    /// Block size, a power of two from 256 to 65536 (default 4096).
    #[serde(default = "d_block")]
    pub block_size: usize,
    /// Also return every block's entropy (up to 32768 blocks).
    #[serde(default)]
    pub include_blocks: bool,
}

fn formats_entropy_runs_list(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: EntropyParams = parse_params(params)?;
    let input = load(ctx, p.path.as_deref(), MAX_STREAM)?;
    let a = entropy_runs::analyze(&input.bytes, p.window_offset, p.window_length, p.block_size).map_err(|e| ToolError::invalid(e.to_string()))?;
    let file_entropy = entropy_runs::round3(craft_anything_formats::entropy(&input.bytes));
    let mut longest: Vec<&entropy_runs::Run> = a.runs.iter().collect();
    longest.sort_by(|x, y| y.length.cmp(&x.length).then(x.offset.cmp(&y.offset)));
    longest.truncate(10);
    let high = a.runs.iter().filter(|r| r.kind == "high").map(|r| r.length).sum::<u64>();
    let low = a.runs.iter().filter(|r| r.kind == "low").map(|r| r.length).sum::<u64>();
    let summary = format!(
        "{}: entropy {file_entropy:.2} bits per byte; {} high run(s) covering {high} bytes, {} low run(s) covering {low} bytes (window {} bytes, {}-byte blocks).",
        input.name,
        a.runs.iter().filter(|r| r.kind == "high").count(),
        a.runs.iter().filter(|r| r.kind == "low").count(),
        a.window_length,
        a.block_size
    );
    let e = builder(
        ctx,
        "formats_entropy_runs_list",
        input.subject.clone(),
        json!({"path": p.path, "window_offset": p.window_offset, "window_length": p.window_length, "block_size": p.block_size, "include_blocks": p.include_blocks}),
    )
    .result(json!({
        "path": input.path,
        "size": input.bytes.len(),
        "file_entropy": file_entropy,
        "window": {"offset": a.window_offset, "length": a.window_length, "entropy": a.window_entropy},
        "block_size": a.block_size,
        "thresholds": {"high_at_least": entropy_runs::HIGH, "low_at_most": entropy_runs::LOW},
        "blocks_total": a.blocks.len(),
        "high_bytes": high,
        "low_bytes": low,
        "runs": a.runs,
        "longest_runs": longest,
        "blocks": if p.include_blocks { json!(a.blocks) } else { Value::Null },
    }))
    .summary(summary)
    .confidence(Confidence::Observed)
    .authority(Authority::OriginalFiles)
    .target_content(true)
    .coverage(Coverage::complete(a.blocks.len() as u64))
    .location(Location::new("file_offset", hex(a.window_offset)))
    .limitation(Limitation::new("entropy_not_cause", "High entropy fits compressed and encrypted data alike, and entropy cannot tell them apart; low entropy fits padding and sparse data."))
    .limitation(Limitation::new("last_block_short", "The last block may be shorter than the block size; a short block's entropy is lower than a full block of the same data."))
    .build()?;
    Ok(ToolOutput::evidence(e))
}

// ---------------------------------------------------------------------------------------------
// Windows shortcut

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PathParams {
    /// Absolute path of the file; the active target when omitted.
    #[serde(default)]
    pub path: Option<String>,
}

fn formats_shortcut_show(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: PathParams = parse_params(params)?;
    let input = load(ctx, p.path.as_deref(), 16 << 20)?;
    let s = lnk::parse(&input.bytes).map_err(|why| {
        ToolError::unsupported(format!("Couldn't read this as a Windows shortcut: {why}"))
            .with_remediation("Check the file is a complete .lnk file; run triage to see what it is.")
    })?;
    let target = s
        .link_info
        .as_ref()
        .and_then(|l| l["local_base_path"].as_str().map(str::to_string).or_else(|| l["network"]["share_name"].as_str().map(str::to_string)))
        .or_else(|| s.strings["relative_path"]["value"].as_str().map(str::to_string))
        .unwrap_or_else(|| "(no path text in the file)".into());
    let args = s.strings["arguments"]["value"].as_str().unwrap_or("");
    let summary = format!("Shortcut to {target}{}{}.", if args.is_empty() { "" } else { " with arguments " }, args.chars().take(80).collect::<String>());
    let complete = s.complete;
    let notes = s.notes.clone();
    let mut e = builder(ctx, "formats_shortcut_show", input.subject.clone(), json!({"path": p.path}))
        .result(json!({"path": input.path, "target": target, "shortcut": s}))
        .summary(summary)
        .confidence(Confidence::Observed)
        .authority(Authority::OriginalFiles)
        .target_content(true)
        .coverage(if complete {
            Coverage::complete(1)
        } else {
            Coverage { status: CoverageStatus::Partial, examined: Some(1), total: None, next_offset: None }
        })
        .location(Location::new("path", input.path.display().to_string()))
        .limitation(Limitation::new(
            "not_resolved",
            "The target is only text read from the file. Nothing was resolved, opened or checked on disk, so it may not exist or may point elsewhere now.",
        ))
        .limitation(Limitation::new(
            "id_list_best_effort",
            "Target id-list items are decoded for their class and a short name only; shell-specific item layouts are not interpreted.",
        ));
    if !complete {
        e = e.limitation(Limitation::new("malformed", notes.last().cloned().unwrap_or_else(|| "The file is malformed; reading stopped early.".into())));
    }
    Ok(ToolOutput::evidence(e.build()?))
}

// ---------------------------------------------------------------------------------------------
// UEFI firmware tree

fn d_depth() -> usize {
    6
}
fn d_decoded() -> u64 {
    256 << 20
}
fn d_files_page() -> usize {
    100
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TreeParams {
    /// Absolute path of the flash image; the active target when omitted.
    #[serde(default)]
    pub path: Option<String>,
    /// Nested levels walked (1..=10, default 6).
    #[serde(default = "d_depth")]
    pub max_depth: usize,
    /// Most bytes decoded from compressed sections in total (default 256 MiB, at most 1 GiB).
    #[serde(default = "d_decoded")]
    pub max_decoded_bytes: u64,
    /// Only files whose GUID, known name, type name or user-interface name contains this text.
    #[serde(default)]
    pub contains: Option<String>,
    /// List each file's sections (default true).
    #[serde(default = "d_true")]
    pub include_sections: bool,
    /// First file of the page.
    #[serde(default)]
    pub offset: usize,
    /// Files per page (1..=2000, default 100).
    #[serde(default = "d_files_page")]
    pub limit: usize,
    /// `summary` keeps the full record in the session and returns counts.
    #[serde(default)]
    pub detail: Detail,
}

fn d_true() -> bool {
    true
}

fn section_json(s: &Section, with_children: bool) -> Value {
    let mut v = json!({
        "stream": s.stream,
        "offset": s.offset,
        "offset_hex": hex(s.offset),
        "size": s.size,
        "type": format!("{:#04x}", s.section_type),
        "type_name": s.type_name,
        "details": s.details,
    });
    if let Value::Object(m) = &mut v {
        if let Some(n) = &s.not_decoded {
            m.insert("not_decoded".into(), json!(n));
        }
        if let Some(id) = s.decoded_stream {
            m.insert("decoded_stream".into(), json!(id));
        }
        if !s.volumes.is_empty() {
            m.insert(
                "nested_volumes".into(),
                json!(
                    s.volumes.iter().map(|v| json!({"stream": v.stream, "offset": v.offset, "length": v.length, "files": v.files.len()})).collect::<Vec<_>>()
                ),
            );
        }
        if with_children && !s.children.is_empty() {
            m.insert("sections".into(), json!(s.children.iter().map(|c| section_json(c, true)).collect::<Vec<_>>()));
        }
    }
    v
}

fn find_section(list: &[Section], kind: u8) -> Option<&Section> {
    for s in list {
        if s.section_type == kind {
            return Some(s);
        }
        if let Some(f) = find_section(&s.children, kind) {
            return Some(f);
        }
    }
    None
}

fn ui_name(f: &uefi::FfsFile) -> Option<String> {
    find_section(&f.sections, 0x15).and_then(|s| s.details["name"].as_str().map(str::to_string)).filter(|s| !s.is_empty())
}

/// Every volume, the nested ones with where they sit: (volume, depth, parent description).
fn all_volumes<'a>(vols: &'a [Volume], parent: Option<String>, depth: usize, out: &mut Vec<(&'a Volume, usize, Option<String>)>) {
    for v in vols {
        out.push((v, depth, parent.clone()));
        for f in &v.files {
            nested_in_sections(&f.sections, v, f, depth, out);
        }
    }
}

fn nested_in_sections<'a>(secs: &'a [Section], vol: &Volume, file: &uefi::FfsFile, depth: usize, out: &mut Vec<(&'a Volume, usize, Option<String>)>) {
    for s in secs {
        let parent = format!("file {} in volume at {}", file.guid, hex(vol.offset));
        all_volumes(&s.volumes, Some(parent), depth + 1, out);
        nested_in_sections(&s.children, vol, file, depth, out);
    }
}

fn file_json(f: &uefi::FfsFile, vol: &Volume, include_sections: bool) -> Value {
    let mut v = json!({
        "volume": {"stream": vol.stream, "offset": vol.offset},
        "stream": f.stream,
        "offset": f.offset,
        "offset_hex": hex(f.offset),
        "size": f.size,
        "guid": f.guid,
        "guid_name": f.guid_name,
        "ui_name": ui_name(f),
        "type": format!("{:#04x}", f.file_type),
        "type_name": f.type_name,
        "attributes": format!("{:#04x}", f.attributes),
        "state": f.state,
        "header_checksum_ok": f.header_checksum_ok,
        "data_checksum_ok": f.data_checksum_ok,
        "notes": f.notes,
    });
    if let Value::Object(m) = &mut v {
        let version = find_section(&f.sections, 0x14).and_then(|s| s.details["version_string"].as_str().map(str::to_string));
        if version.is_some() {
            m.insert("version".into(), json!(version));
        }
        if include_sections {
            m.insert("sections".into(), json!(f.sections.iter().map(|s| section_json(s, true)).collect::<Vec<_>>()));
        } else {
            m.insert("section_count".into(), json!(count_sections(&f.sections)));
        }
    }
    v
}

fn count_sections(list: &[Section]) -> usize {
    list.iter().map(|s| 1 + count_sections(&s.children)).sum()
}

fn collect_sections<'a>(list: &'a [Section], out: &mut Vec<&'a Section>) {
    for s in list {
        out.push(s);
        collect_sections(&s.children, out);
    }
}

/// Byte ranges of the image outside every top-level volume.
fn uncovered(len: u64, vols: &[firmware::UefiVolume]) -> Vec<Value> {
    let mut spans: Vec<(u64, u64)> = vols.iter().map(|v| (v.offset, v.offset.saturating_add(v.length))).collect();
    spans.sort_unstable();
    let mut out = Vec::new();
    let mut at = 0u64;
    for (s, e) in spans {
        if s > at {
            out.push(json!({"offset": at, "offset_hex": hex(at), "length": s - at}));
        }
        at = at.max(e);
    }
    if at < len {
        out.push(json!({"offset": at, "offset_hex": hex(at), "length": len - at}));
    }
    out
}

fn parse_tree(bytes: &[u8], max_depth: usize, max_decoded: u64) -> Result<(firmware::PlatformFirmware, Tree), ToolError> {
    if !(1..=10).contains(&max_depth) {
        return Err(ToolError::invalid("max_depth must be 1..=10"));
    }
    if max_decoded == 0 || max_decoded > 1 << 30 {
        return Err(ToolError::invalid("max_decoded_bytes must be 1..=1073741824 (1 GiB)"));
    }
    let pf = firmware::platform_firmware(bytes).filter(|p| !p.volumes.is_empty()).ok_or_else(|| {
        ToolError::unsupported("No UEFI firmware volume was found in this file.")
            .with_remediation("Run firmware_regions_list to see what the image holds; a compressed or encrypted image must be unpacked first.")
    })?;
    let tree = uefi::parse_image(bytes, &pf.volumes, uefi::Options { max_depth, max_decoded_bytes: max_decoded });
    Ok((pf, tree))
}

fn tree_limitations(tree: &Tree) -> Vec<Limitation> {
    let mut all = Vec::new();
    for v in &tree.volumes {
        for f in &v.files {
            collect_sections(&f.sections, &mut all);
        }
    }
    let mut reasons: BTreeMap<String, usize> = BTreeMap::new();
    for s in &all {
        if let Some(r) = &s.not_decoded {
            *reasons.entry(r.clone()).or_default() += 1;
        }
    }
    let mut lims = vec![
        Limitation::new(
            "signature_scan",
            "Volumes are found by their header signature and checksum from the start of the image; volumes inside compressed data appear only when that data was decoded. Absence is not proof.",
        ),
        Limitation::new(
            "stream_offsets",
            "Offsets of volumes, files and sections inside a decoded section are relative to that decoded stream (see each item's stream), not to the image file.",
        ),
    ];
    for (r, n) in reasons {
        lims.push(Limitation::new("not_decoded", format!("{n} section(s) not opened: {r}.")));
    }
    if tree.limit_hit {
        lims.push(Limitation::new("truncated", "A file, section or decoded-byte limit stopped the walk; some items are missing."));
    }
    lims
}

fn firmware_uefi_tree_show(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: TreeParams = parse_params(params)?;
    if !(1..=2000).contains(&p.limit) {
        return Err(ToolError::invalid("limit must be 1..=2000"));
    }
    let input = load(ctx, p.path.as_deref(), firmware::MAX_INPUT)?;
    ctx.report(None, format!("Walking UEFI volumes in {} ({} bytes)", input.name, input.bytes.len()));
    let (pf, tree) = parse_tree(&input.bytes, p.max_depth, p.max_decoded_bytes)?;
    ctx.cancel.check()?;
    let mut vols = Vec::new();
    all_volumes(&tree.volumes, None, 0, &mut vols);
    let needle = p.contains.as_deref().map(str::to_lowercase);
    let mut files: Vec<Value> = Vec::new();
    let mut total_files = 0usize;
    let mut bad_header = 0usize;
    let mut bad_data = 0usize;
    let mut by_type: BTreeMap<&'static str, usize> = BTreeMap::new();
    for (v, _, _) in &vols {
        for f in &v.files {
            total_files += 1;
            bad_header += usize::from(!f.header_checksum_ok);
            bad_data += usize::from(f.data_checksum_ok == Some(false));
            *by_type.entry(f.type_name).or_default() += 1;
            let hit = needle.as_deref().is_none_or(|n| {
                f.guid.contains(n)
                    || f.guid_name.is_some_and(|g| g.to_lowercase().contains(n))
                    || f.type_name.to_lowercase().contains(n)
                    || ui_name(f).is_some_and(|u| u.to_lowercase().contains(n))
            });
            if hit {
                files.push(file_json(f, v, p.include_sections));
            }
        }
    }
    let (items, cov) = page(&files, p.offset, p.limit);
    let volumes: Vec<Value> = vols
        .iter()
        .map(|(v, depth, parent)| {
            json!({
                "stream": v.stream, "offset": v.offset, "offset_hex": hex(v.offset), "length": v.length, "header_length": v.header_length,
                "file_system": v.file_system, "file_system_name": v.file_system_name, "volume_name": v.volume_name,
                "attributes": hex(u64::from(v.attributes)), "revision": v.revision, "header_checksum_ok": v.checksum_ok,
                "truncated": v.truncated, "files": v.files.len(), "free_space_offset": v.free_space_offset,
                "nesting": depth, "parent": parent, "notes": v.notes,
            })
        })
        .collect();
    let bad_volumes = vols.iter().filter(|(v, _, _)| !v.checksum_ok).count();
    let mut observations = Vec::new();
    if bad_volumes > 0 {
        observations.push(format!("{bad_volumes} volume header checksum(s) do not verify."));
    }
    if bad_header > 0 {
        observations.push(format!("{bad_header} file header checksum(s) do not verify."));
    }
    if bad_data > 0 {
        observations.push(format!("{bad_data} file data checksum(s) do not verify."));
    }
    let streams: Vec<Value> = tree.streams.iter().map(|s| json!({"id": s.id, "label": s.label, "length": s.length, "derived_from": s.derived_from})).collect();
    let summary = format!(
        "{}: {} firmware volume(s), {total_files} file(s), {} section(s); {} decoded stream(s){}.",
        input.name,
        vols.len(),
        tree.section_count,
        tree.streams.len().saturating_sub(1),
        if p.contains.is_some() { format!("; {} file(s) match the filter", files.len()) } else { String::new() }
    );
    let lims = tree_limitations(&tree);
    let partial = tree.limit_hit;
    let cov = if partial && cov.status == CoverageStatus::Complete { Coverage { status: CoverageStatus::Partial, ..cov } } else { cov };
    let extras = json!({"volumes": vols.len(), "files": total_files, "sections": tree.section_count});
    let e = builder(
        ctx,
        "firmware_uefi_tree_show",
        input.subject.clone(),
        json!({"path": p.path, "max_depth": p.max_depth, "max_decoded_bytes": p.max_decoded_bytes, "contains": p.contains, "include_sections": p.include_sections, "offset": p.offset, "limit": p.limit}),
    )
    .result(json!({
        "path": input.path,
        "size": input.bytes.len(),
        "volumes": volumes,
        "files_total": total_files,
        "files_matching": files.len(),
        "files_by_type": by_type,
        "files": items,
        "streams": streams,
        "uncovered_ranges": uncovered(input.bytes.len() as u64, &pf.volumes),
        "amd": {"embedded_firmware_signature": pf.amd_efs.map(hex), "directories": pf.amd_directories},
        "integrity_observations": observations,
        "decoded_bytes": tree.decoded_bytes,
        "notes": tree.notes,
    }))
    .summary(summary)
    .confidence(Confidence::Derived)
    .authority(Authority::OriginalFiles)
    .target_content(true)
    .limitations(lims)
    .coverage(cov)
    .location(Location::new("path", input.path.display().to_string()))
    .build()?;
    detailed(ctx, e, p.detail, extras)
}

// ---------------------------------------------------------------------------------------------
// UEFI extraction

fn d_out_bytes() -> u64 {
    256 << 20
}
fn d_out_files() -> usize {
    20_000
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UefiExtractParams {
    /// Absolute path of the flash image; the active target when omitted.
    #[serde(default)]
    pub path: Option<String>,
    /// Absolute path of a folder that does not exist yet; it is created (its parent must exist).
    pub output_directory: String,
    /// Only this volume (offset in the image, as firmware_uefi_tree_show lists it).
    #[serde(default)]
    pub volume_offset: Option<u64>,
    /// Only the files with this GUID (and everything inside them).
    #[serde(default)]
    pub file_guid: Option<String>,
    /// Also write sections that are still compressed (as `.compressed`), which are not decoded.
    #[serde(default)]
    pub include_undecoded: bool,
    /// Also write each file's whole body as body.bin (files without sections are always written).
    #[serde(default)]
    pub write_file_bodies: bool,
    /// Nested levels walked (1..=10, default 6).
    #[serde(default = "d_depth")]
    pub max_depth: usize,
    /// Most bytes decoded from compressed sections (default 256 MiB, at most 1 GiB).
    #[serde(default = "d_decoded")]
    pub max_decoded_bytes: u64,
    /// Most bytes written (up to 1 GiB, default 256 MiB).
    #[serde(default = "d_out_bytes")]
    pub max_output_bytes: u64,
    /// Most files written (1..=200000, default 20000).
    #[serde(default = "d_out_files")]
    pub max_output_files: usize,
}

struct UefiWriter<'a> {
    root: &'a std::path::Path,
    files: usize,
    bytes: u64,
    max_files: usize,
    max_bytes: u64,
    outputs: Vec<Value>,
    skipped: Vec<Value>,
    truncated: bool,
}

impl UefiWriter<'_> {
    fn write(&mut self, rel: &[String], data: &[u8], meta: Value) {
        let shown = rel.join("/");
        if self.files >= self.max_files || self.bytes.saturating_add(data.len() as u64) > self.max_bytes {
            self.truncated = true;
            if self.skipped.len() < 2000 {
                self.skipped.push(json!({"path": shown, "reason": "output file or byte limit reached"}));
            }
            return;
        }
        match write_new_file(self.root, rel, data) {
            Ok(_) => {
                self.files += 1;
                self.bytes += data.len() as u64;
                let mut m = meta;
                if let Value::Object(o) = &mut m {
                    o.insert("path".into(), json!(shown));
                    o.insert("size".into(), json!(data.len()));
                    o.insert("sha256".into(), json!(sha256_hex(data)));
                }
                self.outputs.push(m);
            }
            Err(e) => {
                if self.skipped.len() < 2000 {
                    self.skipped.push(json!({"path": shown, "reason": e}));
                }
            }
        }
    }
}

/// A name that is one safe path component.
fn clean_name(s: &str) -> String {
    let t: String = s.chars().map(|c| if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') { c } else { '_' }).take(48).collect();
    t.trim_matches('.').to_string()
}

fn section_extension(kind: u8) -> &'static str {
    match kind {
        0x10 | 0x11 => "efi",
        0x12 => "te",
        0x13 | 0x1b | 0x1c => "depex",
        0x14 | 0x15 => "ucs2",
        _ => "bin",
    }
}

struct Walk<'a> {
    tree: &'a Tree,
    input: &'a [u8],
    w: UefiWriter<'a>,
    include_undecoded: bool,
    bodies: bool,
    guid: Option<String>,
    only_volume: Option<u64>,
}

impl Walk<'_> {
    fn bytes(&self, stream: usize) -> &[u8] {
        uefi::stream_bytes(self.tree, self.input, stream).unwrap_or(&[])
    }

    fn origin(&self, stream: usize, offset: u64, length: u64) -> Value {
        match self.tree.streams.get(stream).and_then(|s| s.derived_from) {
            None => json!({"source_stream": stream, "source_range": {"offset": offset, "length": length}, "decoded": false}),
            Some((from, at)) => json!({
                "source_stream": stream,
                "stream_range": {"offset": offset, "length": length},
                "decoded": true,
                "derived_from": {"stream": from, "offset": at},
                "note": "bytes of a decoded stream; they have no range in the original file",
            }),
        }
    }

    fn volume(&mut self, v: &Volume, dir: &[String]) {
        let mut vdir = dir.to_vec();
        vdir.push(format!("vol_s{}_{:x}", v.stream, v.offset));
        for (i, f) in v.files.iter().enumerate() {
            if dir.is_empty() && self.guid.as_deref().is_some_and(|g| !g.eq_ignore_ascii_case(&f.guid)) {
                continue;
            }
            let mut fdir = vdir.clone();
            let label = match ui_name(f) {
                Some(n) => format!("{i:04}_{}_{}", f.guid, clean_name(&n)),
                None => format!("{i:04}_{}", f.guid),
            };
            fdir.push(label);
            let body = self
                .bytes(f.stream)
                .get(usize::try_from(f.data_offset).unwrap_or(usize::MAX)..)
                .and_then(|b| b.get(..usize::try_from(f.data_length).unwrap_or(0)))
                .unwrap_or(&[])
                .to_vec();
            let meta = |kind: &str| {
                let mut m = json!({"kind": kind, "file_guid": f.guid, "file_type": f.type_name});
                if let (Value::Object(m), Value::Object(o)) = (&mut m, self.origin(f.stream, f.data_offset, f.data_length)) {
                    m.extend(o);
                }
                m
            };
            if f.sections.is_empty() || self.bodies {
                let m = meta("file body");
                let mut rel = fdir.clone();
                rel.push("body.bin".into());
                self.w.write(&rel, &body, m);
            }
            self.sections(&f.sections, &fdir, &f.guid);
        }
    }

    fn sections(&mut self, list: &[Section], dir: &[String], file_guid: &str) {
        for (i, s) in list.iter().enumerate() {
            let tn = clean_name(s.type_name);
            let base = format!("section_{i:03}_{tn}");
            let data = self
                .bytes(s.stream)
                .get(usize::try_from(s.data_offset).unwrap_or(usize::MAX)..)
                .and_then(|b| b.get(..usize::try_from(s.data_length).unwrap_or(0)))
                .unwrap_or(&[])
                .to_vec();
            let mut meta = json!({"kind": "section", "file_guid": file_guid, "section_type": s.type_name});
            if let (Value::Object(m), Value::Object(o)) = (&mut meta, self.origin(s.stream, s.data_offset, s.data_length)) {
                m.extend(o);
            }
            let wrapper = matches!(s.section_type, 0x01 | 0x02 | 0x17) && (!s.children.is_empty() || !s.volumes.is_empty());
            if let Some(why) = &s.not_decoded {
                if self.include_undecoded {
                    let mut m = meta.clone();
                    if let Value::Object(o) = &mut m {
                        o.insert("not_decoded".into(), json!(why));
                    }
                    let mut rel = dir.to_vec();
                    rel.push(format!("{base}.compressed"));
                    self.w.write(&rel, &data, m);
                } else if self.w.skipped.len() < 2000 {
                    let mut rel = dir.to_vec();
                    rel.push(format!("{base}.compressed"));
                    self.w.skipped.push(json!({"path": rel.join("/"), "reason": format!("not written: {why}")}));
                }
            } else if !wrapper {
                let mut rel = dir.to_vec();
                rel.push(format!("{base}.{}", section_extension(s.section_type)));
                self.w.write(&rel, &data, meta);
            }
            if let Some(id) = s.decoded_stream {
                let decoded = self.bytes(id).to_vec();
                if self.include_undecoded {
                    let method = self.tree.streams.get(id).and_then(|st| st.label.split(" payload of").next()).unwrap_or("unknown");
                    let mut m = json!({"kind": "decoded payload", "file_guid": file_guid, "decoded_by": method, "source_stream": id, "decoded": true});
                    if let (Value::Object(m), Value::Object(o)) = (&mut m, self.origin(id, 0, decoded.len() as u64)) {
                        m.extend(o);
                    }
                    let mut rel = dir.to_vec();
                    rel.push(format!("{base}.decoded"));
                    self.w.write(&rel, &decoded, m);
                }
            }
            let mut sub = dir.to_vec();
            sub.push(base);
            if !s.children.is_empty() {
                self.sections(&s.children, &sub, file_guid);
            }
            for v in &s.volumes {
                self.volume(v, &sub);
            }
        }
    }
}

fn firmware_uefi_files_extract(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: UefiExtractParams = parse_params(params)?;
    if p.max_output_bytes == 0 || p.max_output_bytes > 1 << 30 {
        return Err(ToolError::invalid("max_output_bytes must be 1..=1073741824 (1 GiB)"));
    }
    if !(1..=200_000).contains(&p.max_output_files) {
        return Err(ToolError::invalid("max_output_files must be 1..=200000"));
    }
    let input = load(ctx, p.path.as_deref(), firmware::MAX_INPUT)?;
    let (_pf, tree) = parse_tree(&input.bytes, p.max_depth, p.max_decoded_bytes)?;
    if let Some(off) = p.volume_offset
        && !tree.volumes.iter().any(|v| v.offset == off)
    {
        return Err(ToolError::invalid(format!("no top-level volume at offset {off:#x}"))
            .with_remediation("Run firmware_uefi_tree_show and pass a volume offset it lists."));
    }
    let out = create_absent_dir(&p.output_directory)?;
    ctx.report(None, format!("Extracting {} into {}", input.name, out.display()));
    let mut walk = Walk {
        tree: &tree,
        input: &input.bytes,
        w: UefiWriter {
            root: &out,
            files: 0,
            bytes: 0,
            max_files: p.max_output_files,
            max_bytes: p.max_output_bytes,
            outputs: Vec::new(),
            skipped: Vec::new(),
            truncated: false,
        },
        include_undecoded: p.include_undecoded,
        bodies: p.write_file_bodies,
        guid: p.file_guid.clone(),
        only_volume: p.volume_offset,
    };
    let selected: Vec<&Volume> = tree.volumes.iter().filter(|v| walk.only_volume.is_none_or(|o| v.offset == o)).collect();
    for v in selected {
        ctx.cancel.check()?;
        walk.volume(v, &[]);
    }
    if walk.guid.is_some() && walk.w.outputs.is_empty() && walk.w.skipped.is_empty() {
        let _ = std::fs::remove_dir(&out);
        return Err(ToolError::invalid("no file with that GUID was found at the top level of the selected volume(s)")
            .with_remediation("Run firmware_uefi_tree_show with contains to find the GUID."));
    }
    let w = walk.w;
    let manifest = json!({"input": input.path, "sha256": input.subject.sha256, "outputs": w.outputs, "skipped": w.skipped});
    let manifest_bytes = serde_json::to_vec_pretty(&manifest).map_err(|e| ToolError::internal(e.to_string()))?;
    let manifest_path = write_new_file(&out, &["manifest.json".to_string()], &manifest_bytes)
        .map_err(|e| ToolError::new(ErrorCode::FileError, format!("could not write manifest.json: {e}")))?;
    let decoded_outputs = w.outputs.iter().filter(|o| o["decoded"] == true).count();
    let summary = format!(
        "Wrote {} file(s), {} bytes, from {} into {} ({} from decoded streams){}.",
        w.files,
        w.bytes,
        input.name,
        out.display(),
        decoded_outputs,
        if w.skipped.is_empty() { String::new() } else { format!("; {} not written", w.skipped.len()) }
    );
    let mut lims = tree_limitations(&tree);
    if !w.skipped.is_empty() {
        lims.push(Limitation::new("skipped", "Some sections were not written (still compressed, or a limit or an unsafe name stopped them); see skipped."));
    }
    if w.truncated {
        lims.push(Limitation::new("truncated", "The output byte or file limit stopped extraction; raise max_output_bytes or max_output_files."));
    }
    let complete = !w.truncated && !tree.limit_hit && w.skipped.is_empty();
    let listed: Vec<&Value> = w.outputs.iter().take(500).collect();
    let e = builder(
        ctx,
        "firmware_uefi_files_extract",
        input.subject.clone(),
        json!({"path": p.path, "output_directory": p.output_directory, "volume_offset": p.volume_offset, "file_guid": p.file_guid, "include_undecoded": p.include_undecoded, "write_file_bodies": p.write_file_bodies}),
    )
    .result(json!({
        "output_directory": out,
        "manifest": manifest_path,
        "files_written": w.files,
        "bytes_written": w.bytes,
        "outputs_total": w.outputs.len(),
        "outputs": listed,
        "skipped": w.skipped,
        "truncated": w.truncated,
    }))
    .summary(summary)
    .confidence(Confidence::Observed)
    .limitations(lims)
    .coverage(Coverage { status: if complete { CoverageStatus::Complete } else { CoverageStatus::Partial }, examined: Some(w.outputs.len() as u64), total: None, next_offset: None })
    .location(Location::new("path", out.display().to_string()).with_label("output folder"))
    .build()?;
    Ok(ToolOutput::evidence(e))
}

// ---------------------------------------------------------------------------------------------
// UEFI variables

fn d_vars_page() -> usize {
    200
}
fn d_preview() -> usize {
    32
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct VariablesParams {
    /// Absolute path of the flash image; the active target when omitted.
    #[serde(default)]
    pub path: Option<String>,
    /// Only variables whose name or GUID contains this text.
    #[serde(default)]
    pub contains: Option<String>,
    /// Keep deleted and superseded records (default true; they are marked).
    #[serde(default = "d_true")]
    pub include_deleted: bool,
    /// Data bytes shown per variable (0..=256, default 32).
    #[serde(default = "d_preview")]
    pub preview_bytes: usize,
    /// First variable of the page.
    #[serde(default)]
    pub offset: usize,
    /// Variables per page (1..=5000, default 200).
    #[serde(default = "d_vars_page")]
    pub limit: usize,
}

fn variable_json(v: &uefi_nvram::Variable, bytes: &[u8], preview: usize, store_offset: Option<u64>) -> Value {
    let start = usize::try_from(v.data_offset).unwrap_or(usize::MAX);
    let data = bytes.get(start..).and_then(|b| b.get(..usize::try_from(v.data_length).unwrap_or(0))).unwrap_or(&[]);
    let shown = &data[..data.len().min(preview)];
    let text = shown.iter().all(|b| (0x20..0x7f).contains(b)).then(|| String::from_utf8_lossy(shown).into_owned()).filter(|s| !s.is_empty());
    let wide = (shown.len() >= 4 && shown.len() % 2 == 0 && shown.as_chunks::<2>().0.iter().all(|c| (0x20..0x7f).contains(&c[0]) && c[1] == 0 || *c == [0, 0]))
        .then(|| String::from_utf16_lossy(&shown.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c)).take_while(|u| *u != 0).collect::<Vec<_>>()))
        .filter(|s| !s.is_empty());
    json!({
        "format": v.format,
        "store_offset": store_offset,
        "offset": v.offset,
        "offset_hex": hex(v.offset),
        "record_size": v.size,
        "state": v.state,
        "deleted": v.deleted,
        "name": v.name,
        "guid": v.guid,
        "guid_name": v.guid_name,
        "guid_table_index": v.guid_index,
        "data_only": v.data_only,
        "attributes": hex(u64::from(v.attributes)),
        "attribute_names": v.attribute_names,
        "next_link": v.next_link,
        "parent_offset": v.parent,
        "data": {"offset": v.data_offset, "length": v.data_length, "sha256": sha256_hex(data), "preview_hex": s_hex(shown), "preview_ascii": text, "preview_utf16": wide},
    })
}

fn firmware_uefi_variables_list(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: VariablesParams = parse_params(params)?;
    if !(1..=5000).contains(&p.limit) || p.preview_bytes > 256 {
        return Err(ToolError::invalid("limit must be 1..=5000 and preview_bytes 0..=256"));
    }
    let input = load(ctx, p.path.as_deref(), firmware::MAX_INPUT)?;
    let n = uefi_nvram::scan(&input.bytes, uefi_nvram::MAX_VARIABLES);
    if n.stores.is_empty() && n.nvar.is_empty() {
        return Err(ToolError::unsupported("No UEFI variable store or NVAR record was found in this file.")
            .with_remediation("Run firmware_regions_list to see what the image holds; variable stores can also sit in a separate flash region."));
    }
    let needle = p.contains.as_deref().map(str::to_lowercase);
    let mut rows: Vec<Value> = Vec::new();
    let mut deleted = 0usize;
    for s in &n.stores {
        for v in &s.variables {
            deleted += usize::from(v.deleted);
            rows.push(variable_json(v, &input.bytes, p.preview_bytes, Some(s.offset)));
        }
    }
    for v in &n.nvar {
        deleted += usize::from(v.deleted);
        rows.push(variable_json(v, &input.bytes, p.preview_bytes, None));
    }
    let total = rows.len();
    rows.retain(|r| {
        (p.include_deleted || r["deleted"] != true)
            && needle
                .as_deref()
                .is_none_or(|n| r["name"].as_str().is_some_and(|x| x.to_lowercase().contains(n)) || r["guid"].as_str().is_some_and(|x| x.contains(n)))
    });
    let (items, cov) = page(&rows, p.offset, p.limit);
    let stores: Vec<Value> = n
        .stores
        .iter()
        .map(|s| json!({"format": s.format, "offset": s.offset, "offset_hex": hex(s.offset), "length": s.length, "store_guid": s.store_guid, "healthy": s.healthy, "variables": s.variables.len(), "truncated": s.truncated, "notes": s.notes}))
        .collect();
    let summary = format!(
        "{}: {} variable store(s) and {} NVAR record(s); {total} variable(s), {deleted} deleted or superseded.",
        input.name,
        n.stores.len(),
        n.nvar.len()
    );
    let mut e = builder(
        ctx,
        "firmware_uefi_variables_list",
        input.subject.clone(),
        json!({"path": p.path, "contains": p.contains, "include_deleted": p.include_deleted, "preview_bytes": p.preview_bytes, "offset": p.offset, "limit": p.limit}),
    )
    .result(json!({"path": input.path, "stores": stores, "nvar_records": n.nvar.len(), "variables_total": total, "variables_matching": rows.len(), "variables": items, "notes": n.notes}))
    .summary(summary)
    .confidence(Confidence::Derived)
    .authority(Authority::OriginalFiles)
    .target_content(true)
    .coverage(cov)
    .location(Location::new("path", input.path.display().to_string()))
    .limitation(Limitation::new("signature_scan", "Stores and records are found by signature and checked for a plausible structure; a store whose header is damaged, or one that is encrypted, is not found. Absence is not proof."))
    .limitation(Limitation::new("data_not_interpreted", "Variable data is shown as bytes (hash, preview). Its meaning (boot options, keys, setup values) is not decoded."));
    if !n.nvar.is_empty() {
        e = e.limitation(Limitation::new("nvar_best_effort", "The NVAR record layout is read from observed images, not a specification. Records with a GUID-table index are reported with the index; the table is not resolved. Extended headers are left inside the data. Records inside a defaults record (StdDefaults, MfgDefaults) are read and name it as their parent."));
    }
    if deleted > 0 {
        e = e.limitation(Limitation::new(
            "old_records",
            "Deleted and superseded records are old copies kept in flash; a name can appear several times, and only the live one is current.",
        ));
    }
    Ok(ToolOutput::evidence(e.build()?))
}

// ---------------------------------------------------------------------------------------------
// NTFS journal

fn d_records() -> usize {
    500
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct JournalParams {
    /// Absolute path of the saved $J stream; the active target when omitted.
    #[serde(default)]
    pub path: Option<String>,
    /// Byte offset to start reading at (a multiple of 8; default 0). Use a previous call's next_offset.
    #[serde(default)]
    pub start_offset: u64,
    /// Only records whose file name contains this text (case-insensitive).
    #[serde(default)]
    pub name_contains: Option<String>,
    /// Only records with this reason flag, for example FILE_DELETE or RENAME_NEW_NAME.
    #[serde(default)]
    pub reason: Option<String>,
    /// Records returned (1..=5000, default 500).
    #[serde(default = "d_records")]
    pub limit: usize,
    /// `summary` keeps the full record in the session and returns counts.
    #[serde(default)]
    pub detail: Detail,
}

fn formats_ntfs_journal_list(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: JournalParams = parse_params(params)?;
    if !(1..=5000).contains(&p.limit) {
        return Err(ToolError::invalid("limit must be 1..=5000"));
    }
    let reason_bit = match p.reason.as_deref() {
        None => None,
        Some(r) => Some(usn::REASONS.iter().find(|(_, n)| n.eq_ignore_ascii_case(r)).map(|(b, _)| *b).ok_or_else(|| {
            ToolError::invalid(format!("unknown reason {r:?}"))
                .with_remediation("Use a flag name such as FILE_CREATE, FILE_DELETE, RENAME_OLD_NAME, RENAME_NEW_NAME, DATA_EXTEND or CLOSE.")
        })?),
    };
    let input = load(ctx, p.path.as_deref(), MAX_STREAM)?;
    if !p.start_offset.is_multiple_of(8) || p.start_offset >= input.bytes.len() as u64 {
        return Err(ToolError::invalid("start_offset must be a multiple of 8 inside the file"));
    }
    if let Some(view) = ntfs_mft::identify_logfile(&input.bytes) {
        return logfile_view(ctx, &input, view);
    }
    ctx.report(None, format!("Reading journal records from {} ({} bytes)", input.name, input.bytes.len()));
    let parsed = usn::parse(&input.bytes, p.start_offset, 2_000_000);
    if parsed.records.is_empty() {
        return Err(ToolError::unsupported("No change-journal records were found in this file.")
            .with_remediation("Pass the $UsnJrnl:$J stream saved from a volume (not the $Max stream; formats_ntfs_mft_list reads the MFT)."));
    }
    let needle = p.name_contains.as_deref().map(str::to_lowercase);
    let matching: Vec<&usn::Record> = parsed
        .records
        .iter()
        .filter(|r| needle.as_deref().is_none_or(|n| r.file_name.to_lowercase().contains(n)))
        .filter(|r| reason_bit.is_none_or(|b| r.reason & b != 0))
        .collect();
    let shown: Vec<&usn::Record> = matching.iter().take(p.limit).copied().collect();
    let next = matching.get(p.limit).map(|r| r.offset).or(parsed.next_offset);
    let mut by_reason: BTreeMap<&str, usize> = BTreeMap::new();
    for r in &parsed.records {
        for n in &r.reasons {
            *by_reason.entry(n).or_default() += 1;
        }
    }
    let first = parsed.records.first().and_then(|r| r.time.clone());
    let last = parsed.records.iter().rev().find_map(|r| r.time.clone());
    let summary = format!(
        "{}: {} journal record(s) from offset {}{}; {} match the filter, {} shown.",
        input.name,
        parsed.records.len(),
        hex(p.start_offset),
        match (&first, &last) {
            (Some(a), Some(b)) => format!(", {a} to {b}"),
            _ => String::new(),
        },
        matching.len(),
        shown.len()
    );
    let more = matching.len() > p.limit || parsed.truncated;
    let cov = Coverage {
        status: if more { CoverageStatus::Partial } else { CoverageStatus::Complete },
        examined: Some(shown.len() as u64),
        total: Some(matching.len() as u64),
        next_offset: next,
    };
    let mut e = builder(
        ctx,
        "formats_ntfs_journal_list",
        input.subject.clone(),
        json!({"path": p.path, "start_offset": p.start_offset, "name_contains": p.name_contains, "reason": p.reason, "limit": p.limit}),
    )
    .result(json!({
        "path": input.path,
        "size": input.bytes.len(),
        "start_offset": p.start_offset,
        "records_read": parsed.records.len(),
        "records_matching": matching.len(),
        "records": shown,
        "by_reason": by_reason,
        "first_time": first,
        "last_time": last,
        "sparse_zero_bytes": parsed.zero_bytes,
        "version4_records": parsed.records.iter().filter(|r| r.major == 4).count(),
        "unparsed": parsed.unparsed.iter().map(|(o, l)| json!({"offset": o, "length": l})).collect::<Vec<_>>(),
        "unparsed_bytes": parsed.unparsed_bytes,
        "next_offset": next,
    }))
    .summary(summary)
    .confidence(Confidence::Observed)
    .authority(Authority::OriginalFiles)
    .target_content(true)
    .coverage(cov)
    .location(Location::new("file_offset", hex(shown.first().map_or(p.start_offset, |r| r.offset))))
    .limitation(Limitation::new("history_not_complete", "The journal is a ring: old records are discarded. Records before the first one read, and changes the journal never logged, are unknown. A missing event is not proof it did not happen."))
    .limitation(Limitation::new("names_only", "File and parent references are not resolved to paths: the master file table is not read here. Version 3 references are shown as opaque 128-bit values."))
    .limitation(Limitation::new("log_file_not_read", "$LogFile is only identified when passed in, never replayed."));
    if parsed.records.iter().any(|r| r.major == 4) {
        e = e.limitation(Limitation::new("version_4", "Version 4 records list changed byte ranges only: they carry no file name and no time."));
    }
    if parsed.unparsed_bytes > 0 {
        e = e.limitation(Limitation::new(
            "unparsed",
            format!("{} non-zero byte(s) were not a valid record; see unparsed for the ranges.", parsed.unparsed_bytes),
        ));
    }
    if p.start_offset == 0 && parsed.records.first().is_some_and(|r| r.offset > 0 && r.usn as u64 != r.offset) {
        e = e.limitation(Limitation::new(
            "usn_offset_mismatch",
            "The first record's sequence number differs from its offset, so this stream may be a carved or partial copy.",
        ));
    }
    detailed(ctx, e.build()?, p.detail, json!({"records_read": parsed.records.len(), "records_matching": matching.len()}))
}

fn logfile_view(ctx: &mut Ctx<'_>, input: &super::static_input::Input, view: ntfs_mft::LogView) -> Result<ToolOutput, ToolError> {
    let summary = format!(
        "{}: an NTFS $LogFile of {} page(s) of {} bytes: {} restart, {} record, {} blank, {} other. Log records are not replayed.",
        input.name, view.pages, view.page_size, view.restart_pages, view.record_pages, view.blank_pages, view.other_pages
    );
    let pages = view.pages;
    let e = builder(ctx, "formats_ntfs_journal_list", input.subject.clone(), json!({"path": input.path}))
        .result(json!({"path": input.path, "size": input.bytes.len(), "kind": "ntfs_logfile", "log_file": view, "records": [], "replayed": false}))
        .summary(summary)
        .confidence(Confidence::Observed)
        .authority(Authority::OriginalFiles)
        .target_content(true)
        .coverage(Coverage { status: CoverageStatus::Partial, examined: Some(pages), total: Some(pages), next_offset: None })
        .location(Location::new("file_offset", "0x0"))
        .limitation(Limitation::new("log_records_not_replayed", "Only page headers and the restart area are read. The log records inside the pages (redo and undo operations) are not decoded or replayed, so no file change can be concluded from this view."))
        .limitation(Limitation::new("layout_from_descriptions", "The page layout follows public descriptions and a synthetic sample, not a vendor specification; restart-area fields are best effort."));
    Ok(ToolOutput::evidence(e.build()?))
}

// ---------------------------------------------------------------------------------------------
// NTFS master file table

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MftParams {
    /// Absolute path of the saved $MFT; the active target when omitted.
    #[serde(default)]
    pub path: Option<String>,
    /// Bytes per file record (default: read from the first record, usually 1024).
    #[serde(default)]
    pub record_size: Option<usize>,
    /// Only records with a file name containing this text (case-insensitive).
    #[serde(default)]
    pub name_contains: Option<String>,
    /// Only records whose $FILE_NAME has this parent directory entry number.
    #[serde(default)]
    pub parent_entry: Option<u64>,
    /// true: only in-use records; false: only deleted ones.
    #[serde(default)]
    pub in_use: Option<bool>,
    /// Only records whose update sequence check failed.
    #[serde(default)]
    pub bad_fixups_only: bool,
    /// First matching record of the page.
    #[serde(default)]
    pub offset: usize,
    /// Records per page (1..=2000, default 200).
    #[serde(default = "d_mft_limit")]
    pub limit: usize,
    /// `summary` keeps the full record in the session and returns counts.
    #[serde(default)]
    pub detail: Detail,
}

fn d_mft_limit() -> usize {
    200
}

fn formats_ntfs_mft_list(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: MftParams = parse_params(params)?;
    if !(1..=2000).contains(&p.limit) {
        return Err(ToolError::invalid("limit must be 1..=2000"));
    }
    let input = load(ctx, p.path.as_deref(), MAX_STREAM)?;
    let size = match p.record_size {
        Some(s) if s.is_power_of_two() && (512..=65536).contains(&s) => s,
        Some(_) => return Err(ToolError::invalid("record_size must be a power of two from 512 to 65536")),
        None => ntfs_mft::detect_record_size(&input.bytes).ok_or_else(|| {
            ToolError::unsupported("This file does not start with an NTFS file record (FILE).")
                .with_remediation("Pass an exported $MFT (for example from FTK Imager or RawCopy), or set record_size.")
        })?,
    };
    ctx.report(None, format!("Reading file records from {} ({} bytes, {size} per record)", input.name, input.bytes.len()));
    let mft = ntfs_mft::parse(&input.bytes, size, true);
    if mft.records.is_empty() {
        return Err(ToolError::unsupported("No NTFS file records were found in this file.").with_remediation("Pass an exported $MFT, or set record_size."));
    }
    let needle = p.name_contains.as_deref().map(str::to_lowercase);
    let matching: Vec<&ntfs_mft::MftRecord> = mft
        .records
        .iter()
        .filter(|r| needle.as_deref().is_none_or(|n| r.file_names.iter().any(|f| f.name.to_lowercase().contains(n))))
        .filter(|r| p.parent_entry.is_none_or(|e| r.file_names.iter().any(|f| f.parent_entry == e)))
        .filter(|r| p.in_use.is_none_or(|u| r.in_use == u))
        .filter(|r| !p.bad_fixups_only || !r.fixups_ok)
        .collect();
    let (items, cov) = page(&matching, p.offset, p.limit);
    let bad = mft.records.iter().filter(|r| !r.fixups_ok).count();
    let deleted = mft.records.iter().filter(|r| !r.in_use).count();
    let summary = format!(
        "{}: {} file record(s) in {} slot(s) of {} bytes ({} deleted, {} with a bad update sequence, {} BAAD, {} empty); {} match the filter, {} shown.",
        input.name,
        mft.records.len(),
        mft.slots,
        size,
        deleted,
        bad,
        mft.baad_slots,
        mft.empty_slots,
        matching.len(),
        items.len()
    );
    let mut e = builder(
        ctx,
        "formats_ntfs_mft_list",
        input.subject.clone(),
        json!({"path": p.path, "record_size": p.record_size, "name_contains": p.name_contains, "parent_entry": p.parent_entry, "in_use": p.in_use, "bad_fixups_only": p.bad_fixups_only, "offset": p.offset, "limit": p.limit}),
    )
    .result(json!({
        "path": input.path,
        "size": input.bytes.len(),
        "record_size": size,
        "slots": mft.slots,
        "records_parsed": mft.records.len(),
        "records_matching": matching.len(),
        "records_deleted": deleted,
        "records_bad_fixups": bad,
        "baad_slots": mft.baad_slots,
        "empty_slots": mft.empty_slots,
        "records": items,
    }))
    .summary(summary)
    .confidence(Confidence::Observed)
    .authority(Authority::OriginalFiles)
    .target_content(true)
    .coverage(cov)
    .location(Location::new("file_offset", hex(matching.get(p.offset).map_or(0, |r| r.offset))))
    .limitation(Limitation::new("data_not_read", "File contents are not read: non-resident data is shown as cluster ranges (runs) only, and a resident stream only by its size. Cluster numbers need the volume's cluster size and offset to become file offsets."))
    .limitation(Limitation::new("extension_records", "Attributes held in extension records (reached through an attribute list) are not merged into their base record; a file with an attribute list may have more names and streams than shown."))
    .limitation(Limitation::new("paths_from_this_file", "Paths use only the parent references present in this file. A deleted record's parent may have been reused; such a path is marked reused, and an unknown parent unknown. Deleted records are stale: their fields may be partly overwritten."));
    if bad > 0 {
        e = e.limitation(Limitation::new(
            "bad_fixups",
            format!("{bad} record(s) failed the update sequence check (torn write or damage); their fields are read anyway and flagged."),
        ));
    }
    detailed(ctx, e.build()?, p.detail, json!({"records_parsed": mft.records.len(), "records_matching": matching.len()}))
}

#[cfg(test)]
mod tests {
    use super::super::native_common::test_support::{call, call_err};
    use crate::Engine;
    use craft_anything_testkit::{shortcut, uefi, usn};
    use serde_json::json;

    fn engine() -> Engine {
        Engine::new(crate::testing::session())
    }

    #[test]
    fn loadconfig_reports_absent_directories_as_null_and_refuses_non_pe() {
        let p = craft_anything_testkit::temp_file("facts.dll", &craft_anything_testkit::program_facts::pe_facts());
        let e = engine();
        let v = call(&e, "native_loadconfig_show", json!({"path": p}));
        let r = &v["result"];
        assert_eq!(r["load_config"].is_null(), r["mitigations"][0]["state"] == "unknown");
        assert!(r["mitigations"].as_array().unwrap().iter().all(|m| m["inferred"] == true));
        assert!(v["limitations"].as_array().unwrap().iter().any(|l| l["code"] == "inferred"));
        let junk = craft_anything_testkit::temp_file("x.bin", &[1u8; 300]);
        assert!(call_err(&e, "native_loadconfig_show", json!({"path": junk})).message.contains("PE"));
    }

    #[test]
    fn shortcut_names_target_arguments_and_machine() {
        let p = craft_anything_testkit::temp_file("a.lnk", &shortcut::lnk());
        let v = call(&engine(), "formats_shortcut_show", json!({"path": p}));
        let r = &v["result"];
        assert_eq!(r["target"], "C:\\Windows\\System32\\cmd.exe");
        assert_eq!(r["shortcut"]["tracker"]["machine_id"], "testhost");
        assert!(v["limitations"].as_array().unwrap().iter().any(|l| l["code"] == "not_resolved"));
        let junk = craft_anything_testkit::temp_file("b.lnk", b"not a shortcut at all, just text");
        assert!(call_err(&engine(), "formats_shortcut_show", json!({"path": junk})).message.contains("shortcut"));
    }

    #[test]
    fn entropy_runs_report_exact_windows() {
        let mut data = vec![0u8; 8192];
        let mut x = 0x9e37_79b9_7f4a_7c15u64;
        data.extend((0..8192).map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 32) as u8
        }));
        let p = craft_anything_testkit::temp_file("e.bin", &data);
        let e = engine();
        let v = call(&e, "formats_entropy_runs_list", json!({"path": p, "block_size": 4096}));
        let runs = v["result"]["runs"].as_array().unwrap();
        assert!(runs.iter().any(|r| r["kind"] == "low" && r["offset"] == 0) && runs.iter().any(|r| r["kind"] == "high" && r["offset"] == 8192));
        let w = call(&e, "formats_entropy_runs_list", json!({"path": p, "window_offset": 8192, "window_length": 4096, "include_blocks": true}));
        assert_eq!(w["result"]["blocks"][0]["offset"], 8192);
        assert!(call_err(&e, "formats_entropy_runs_list", json!({"path": p, "block_size": 1000})).message.contains("power of two"));
    }

    #[test]
    fn uefi_tree_lists_files_with_filter_and_decodes_lzma_only() {
        let p = craft_anything_testkit::temp_file("fw.rom", &uefi::image());
        let e = engine();
        let v = call(&e, "firmware_uefi_tree_show", json!({"path": p}));
        let r = &v["result"];
        assert!(r["files_total"].as_u64().unwrap() >= 4);
        let driver = r["files"].as_array().unwrap().iter().find(|f| f["guid"] == uefi::DRIVER_GUID).unwrap();
        assert_eq!(driver["ui_name"], uefi::DRIVER_NAME);
        assert!(r["uncovered_ranges"].as_array().unwrap().iter().any(|u| u["offset"] == 0));
        let lims = v["limitations"].as_array().unwrap();
        assert!(lims.iter().any(|l| l["code"] == "not_decoded"), "undecoded sections must be reported");
        let only = call(&e, "firmware_uefi_tree_show", json!({"path": p, "contains": uefi::DRIVER_NAME}));
        assert_eq!(only["result"]["files_matching"], 1);
        assert!(r["streams"].as_array().unwrap().len() >= 2);
    }

    #[test]
    fn uefi_extract_writes_hashes_and_leaves_compressed_sections_out() {
        let p = craft_anything_testkit::temp_file("fw2.rom", &uefi::image());
        let out = tempfile::tempdir().unwrap().keep().join("out");
        let e = engine();
        let v = call(&e, "firmware_uefi_files_extract", json!({"path": p, "output_directory": out}));
        let outputs = v["result"]["outputs"].as_array().unwrap();
        assert!(outputs.iter().any(|o| o["section_type"] == "PE32 image" && o["decoded"] == false));
        assert!(outputs.iter().any(|o| o["decoded"] == true), "the LZMA-decoded section's children are written");
        for o in outputs {
            let bytes = std::fs::read(out.join(o["path"].as_str().unwrap())).unwrap();
            assert_eq!(craft_anything_evidence::sha256_hex(&bytes), o["sha256"].as_str().unwrap());
        }
        assert!(!v["result"]["skipped"].as_array().unwrap().is_empty(), "the Tiano section is not written");
        assert!(out.join("manifest.json").is_file());
        // The folder must not exist yet.
        assert!(call_err(&e, "firmware_uefi_files_extract", json!({"path": p, "output_directory": out})).message.contains("already exists"));
        // A file selection includes only that file.
        let one = tempfile::tempdir().unwrap().keep().join("one");
        let w = call(&e, "firmware_uefi_files_extract", json!({"path": p, "output_directory": one, "file_guid": uefi::RAW_GUID}));
        assert_eq!(w["result"]["outputs_total"], 1);
    }

    #[test]
    fn uefi_variables_found_in_an_image() {
        let mut img = vec![0xffu8; 0x200];
        img.extend(uefi::vss_store(false));
        img.extend(vec![0xffu8; 0x40]);
        img.extend(uefi::nvar_store());
        let p = craft_anything_testkit::temp_file("nv.rom", &img);
        let v = call(&engine(), "firmware_uefi_variables_list", json!({"path": p}));
        let vars = v["result"]["variables"].as_array().unwrap();
        let boot = vars.iter().find(|x| x["name"] == "Boot0001").unwrap();
        assert_eq!(boot["guid_name"], "EFI_GLOBAL_VARIABLE");
        assert!(vars.iter().any(|x| x["name"] == "OldVar" && x["deleted"] == true));
        assert!(vars.iter().any(|x| x["format"] == "nvar" && x["name"] == "Setup"));
        let live = call(&engine(), "firmware_uefi_variables_list", json!({"path": p, "include_deleted": false}));
        assert!(live["result"]["variables"].as_array().unwrap().iter().all(|x| x["deleted"] != true));
        let none = craft_anything_testkit::temp_file("plain.bin", &[0u8; 512]);
        assert!(call_err(&engine(), "firmware_uefi_variables_list", json!({"path": none})).message.contains("No UEFI variable"));
    }

    #[test]
    fn journal_filters_and_pages_by_offset() {
        let p = craft_anything_testkit::temp_file("j.bin", &usn::journal());
        let e = engine();
        let all = call(&e, "formats_ntfs_journal_list", json!({"path": p, "limit": 2}));
        assert_eq!(all["result"]["records"].as_array().unwrap().len(), 2);
        let next = all["result"]["next_offset"].as_u64().unwrap();
        let rest = call(&e, "formats_ntfs_journal_list", json!({"path": p, "start_offset": next}));
        assert_eq!(rest["result"]["records"].as_array().unwrap().len(), 4);
        let del = call(&e, "formats_ntfs_journal_list", json!({"path": p, "reason": "file_delete"}));
        let recs = del["result"]["records"].as_array().unwrap();
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0]["file_name"], "b.txt");
        assert!(call_err(&e, "formats_ntfs_journal_list", json!({"path": p, "reason": "nonsense"})).message.contains("unknown reason"));
    }

    #[test]
    fn journal_decodes_version_4_and_only_identifies_a_log_file() {
        let e = engine();
        let p = craft_anything_testkit::temp_file("j4.bin", &usn::journal_with_v4());
        let r = call(&e, "formats_ntfs_journal_list", json!({"path": p}));
        assert_eq!(r["result"]["version4_records"], 2);
        let v4: Vec<_> = r["result"]["records"].as_array().unwrap().iter().filter(|x| x["major"] == 4).collect();
        assert_eq!(v4[0]["extents"].as_array().unwrap().len(), 2);
        let l = craft_anything_testkit::temp_file("lf.bin", &craft_anything_testkit::ntfs::logfile());
        let r = call(&e, "formats_ntfs_journal_list", json!({"path": l}));
        assert_eq!(r["result"]["replayed"], false);
        assert!(r["result"]["log_file"]["record_pages"].as_u64().unwrap() > 0 && r["result"]["records"].as_array().unwrap().is_empty());
        assert!(r["limitations"].to_string().contains("not decoded or replayed"));
    }

    #[test]
    fn mft_tool_filters_by_name_and_parent_and_pages() {
        let e = engine();
        let p = craft_anything_testkit::temp_file("mft.bin", &craft_anything_testkit::ntfs::mft());
        let all = call(&e, "formats_ntfs_mft_list", json!({"path": p}));
        let total = all["result"]["records_parsed"].as_u64().unwrap();
        let by_name = call(&e, "formats_ntfs_mft_list", json!({"path": p, "name_contains": "REPORT"}));
        let recs = by_name["result"]["records"].as_array().unwrap();
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0]["path"], "\\Docs\\report.txt");
        let docs = recs[0]["file_names"][0]["parent_entry"].as_u64().unwrap();
        let kids = call(&e, "formats_ntfs_mft_list", json!({"path": p, "parent_entry": docs}));
        assert!(kids["result"]["records_matching"].as_u64().unwrap() < total && kids["result"]["records_matching"].as_u64().unwrap() >= 3);
        let deleted = call(&e, "formats_ntfs_mft_list", json!({"path": p, "in_use": false}));
        assert!(deleted["result"]["records"].as_array().unwrap().iter().all(|r| r["in_use"] == false));
        let page = call(&e, "formats_ntfs_mft_list", json!({"path": p, "limit": 2}));
        assert_eq!(page["result"]["records"].as_array().unwrap().len(), 2);
        assert!(page["coverage"]["next_offset"].as_u64().is_some());
        assert!(
            call_err(&e, "formats_ntfs_mft_list", json!({"path": craft_anything_testkit::temp_file("n.bin", b"nope"), "limit": 1}))
                .message
                .contains("file record")
        );
    }
}
