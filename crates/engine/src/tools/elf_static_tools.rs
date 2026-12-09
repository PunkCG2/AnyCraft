//! Static inspectors for ELF images and Linux kernels, read from headers and tables with no
//! analysis and no execution: dynamic dependencies, debug links, notes, kernel modules,
//! constructor/destructor slots, exception-frame function ranges, DWARF compile units and the
//! build configuration a kernel embeds.

use super::native_common::{page, params_json, spec};
use super::static_input::{self, Input, builder};
use crate::tool::{Ctx, Effects, Requires, ToolOutput, ToolSpec, Toolset, parse_params, schema_of};
use craft_anything_evidence::{Authority, Confidence, Coverage, CoverageStatus, ErrorCode, Limitation, Location, ToolError};
use craft_anything_formats::{FormatError, dwarf_units, elf_static, kernel_config, pe_unwind};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub fn specs() -> Vec<ToolSpec> {
    let e = Effects::EVIDENCE | Effects::CARRIES_TARGET_CONTENT;
    let f = Toolset::Formats;
    vec![
        spec(
            "native_elf_dependencies_show",
            "ELF dependencies",
            "Read an ELF file's dynamic linking facts without loading it: needed libraries in file order (duplicates kept), SONAME, RPATH and RUNPATH exactly as written, decoded DT_FLAGS and DT_FLAGS_1, the interpreter, the symbol-version definition and requirement tables, the highest version needed per library and version namespace, and the undefined dynamic symbols with their library and version (paged). Uses the active target unless path is given.",
            "See which libraries a Linux program needs and which versions of them.",
            f,
            e,
            Requires::Nothing,
            schema_of::<DependenciesParams>,
            native_elf_dependencies_show,
        ),
        spec(
            "native_debug_link_show",
            "Separate debug file link",
            "Read an ELF file's links to its separate debug information: the .gnu_debuglink name and CRC-32, the .gnu_debugaltlink name and build id, the GNU build id, whether a compressed mini debug section is embedded (its payload is not decoded), and the conventional lookup paths as text (never opened). With candidate_path, compare that file's CRC-32 and build id and say matches, does_not_match or cannot_verify.",
            "Find where a program's debug symbols should be and check a debug file against it.",
            f,
            e,
            Requires::Nothing,
            schema_of::<DebugLinkParams>,
            native_debug_link_show,
        ),
        spec(
            "native_elf_notes_list",
            "ELF notes",
            "Every note in an ELF file's note segments and in note sections no segment covers: owner, type, file offset, descriptor SHA-256 and a hex preview, plus decoded forms for the GNU build id, ABI tag, gold version and property notes (x86 IBT/SHSTK, AArch64 BTI/PAC), Android identity, FreeBSD ABI tag, Go build id, and packaging and dlopen metadata (flagged unverified). Notes of unknown owners stay raw. Core-dump notes are named only; native_crash_show decodes them. Paged.",
            "List the identification and feature notes a Linux or Android binary carries.",
            f,
            e,
            Requires::Nothing,
            schema_of::<NotesParams>,
            native_elf_notes_list,
        ),
        spec(
            "native_kernel_module_show",
            "Linux kernel module",
            "Read an uncompressed Linux kernel module (.ko): the module-info entries in order with duplicates (license, author, description, depends, vermagic, alias, parm...), the symbol CRCs it requires (__versions) and the CRCs it exports (__crc_ symbols), its init and exit functions, key section sizes, and any appended module signature range and SHA-256 (no certificate is checked). A compressed module must be decompressed first.",
            "See what a Linux driver module declares, needs and exports.",
            f,
            e,
            Requires::Nothing,
            schema_of::<PathParams>,
            native_kernel_module_show,
        ),
        spec(
            "native_initializers_list",
            "Constructors and destructors",
            "List the code an ELF file arranges to run before main or at exit: init, fini and preinit arrays, legacy ctors and dtors sections, and DT_INIT and DT_FINI. Each slot has its address, the target address and file offset, an exact symbol when one starts there, and how the target was found (relocation, stored value, dynamic tag). A slot nothing resolves is reported unresolved, never as zero. Paged. Mach-O and PE initializers are not read yet.",
            "See which functions run automatically when a Linux program or library loads.",
            f,
            e,
            Requires::Nothing,
            schema_of::<InitParams>,
            native_initializers_list,
        ),
        spec(
            "native_unwind_ranges_list",
            "Function ranges from unwind data",
            "Recover function start and size from an ELF file's exception-frame data (.eh_frame), with the common-entry facts (augmentation, signal frame), language-specific data and personality pointers, the matching symbol if any, and whether the .eh_frame_hdr search table agrees with the frame entries. Works on stripped files. Unwind instructions are not evaluated, .debug_frame is only detected and indirect pointers are not followed. For an x64 PE file it reads the .pdata function table instead: begin, end and unwind RVAs, whether each entry is a primary function or a chained fragment (with its parent and primary), and flags for unsorted, overlapping or malformed entries (kind: all, primary, chained, issues). Other PE machines are unsupported. Paged.",
            "Find where functions begin and end in a stripped Linux program, without disassembling it.",
            f,
            e,
            Requires::Nothing,
            schema_of::<UnwindParams>,
            native_unwind_ranges_list,
        ),
        spec(
            "native_dwarf_units_list",
            "DWARF compile units",
            "List the DWARF compile units of an ELF, Mach-O or PE file (DWARF 2 to 5): offset, version, name, compilation directory, producer, language, split-DWARF object, address ranges and the line program's file list. Child entries, types and line rows are not read. Compressed ELF debug sections are inflated. ELF is the tested format; a universal Mach-O must be thinned first. Paged.",
            "See which source files and compilers a program with debug information was built from.",
            f,
            e,
            Requires::Nothing,
            schema_of::<DwarfParams>,
            native_dwarf_units_list,
        ),
        spec(
            "native_kernel_config_show",
            "Kernel build configuration",
            "Find the build configuration a Linux kernel image or module embeds (between IKCFG_ST and IKCFG_ED, gzip-compressed; compressed kernel payloads are searched) and the version banner. The configuration counts only when the markers frame a gzip stream that inflates. Returns the SHA-256 and option count, then options paged, optionally one exact option name. A cut-off image is reported as incomplete, never as having no configuration.",
            "Read the options a Linux kernel was built with.",
            f,
            e,
            Requires::Nothing,
            schema_of::<KernelConfigParams>,
            native_kernel_config_show,
        ),
    ]
}

pub(super) const MAX_FILE: u64 = 2 << 30;
pub(super) const MAX_LIMIT: usize = 5000;

pub(super) fn d_max_file() -> u64 {
    512 << 20
}
pub(super) fn d_limit() -> usize {
    200
}
pub(super) fn d_max_entries() -> usize {
    100_000
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PathParams {
    /// Absolute path of the file; the active target when omitted.
    #[serde(default)]
    pub path: Option<String>,
    /// Refuse files bigger than this (up to 2 GiB, default 512 MiB).
    #[serde(default = "d_max_file")]
    pub max_file_bytes: u64,
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DependenciesParams {
    /// Absolute path of an ELF file; the active target when omitted.
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default = "d_max_file")]
    pub max_file_bytes: u64,
    /// First undefined-symbol row to return.
    #[serde(default)]
    pub offset: usize,
    /// Undefined-symbol rows per page (1..=5000, default 200).
    #[serde(default = "d_limit")]
    pub limit: usize,
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DebugLinkParams {
    /// Absolute path of an ELF file; the active target when omitted.
    #[serde(default)]
    pub path: Option<String>,
    /// Absolute path of a debug file to compare with the links. It is read, not run.
    #[serde(default)]
    pub candidate_path: Option<String>,
    #[serde(default = "d_max_file")]
    pub max_file_bytes: u64,
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NotesParams {
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default = "d_max_file")]
    pub max_file_bytes: u64,
    /// Most notes read (1..=100000, default 100000).
    #[serde(default = "d_max_entries")]
    pub max_entries: usize,
    #[serde(default)]
    pub offset: usize,
    /// Rows per page (1..=5000, default 200).
    #[serde(default = "d_limit")]
    pub limit: usize,
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct InitParams {
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default = "d_max_file")]
    pub max_file_bytes: u64,
    /// Most slots read (1..=100000, default 100000).
    #[serde(default = "d_max_entries")]
    pub max_entries: usize,
    #[serde(default)]
    pub offset: usize,
    /// Rows per page (1..=5000, default 200).
    #[serde(default = "d_limit")]
    pub limit: usize,
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UnwindParams {
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default = "d_max_file")]
    pub max_file_bytes: u64,
    /// Most ranges read (1..=1000000, default 100000).
    #[serde(default = "d_max_entries")]
    pub max_entries: usize,
    /// Keep only ranges that contain this address (hex or decimal); for a PE file, this RVA.
    #[serde(default)]
    pub containing: Option<String>,
    /// PE files only: `all` (default), `primary`, `chained` (fragments chained to a parent) or
    /// `issues` (entries with a problem flagged).
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub offset: usize,
    /// Rows per page (1..=5000, default 200).
    #[serde(default = "d_limit")]
    pub limit: usize,
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DwarfParams {
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default = "d_max_file")]
    pub max_file_bytes: u64,
    /// Most units read (1..=1000000, default 100000).
    #[serde(default = "d_max_entries")]
    pub max_entries: usize,
    #[serde(default)]
    pub offset: usize,
    /// Rows per page (1..=5000, default 200).
    #[serde(default = "d_limit")]
    pub limit: usize,
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct KernelConfigParams {
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default = "d_max_file")]
    pub max_file_bytes: u64,
    /// Return only this option, spelled exactly (for example CONFIG_SMP).
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub offset: usize,
    /// Rows per page (1..=5000, default 200).
    #[serde(default = "d_limit")]
    pub limit: usize,
}

pub(super) fn check_limits(max_file: u64, limit: usize, entries: Option<usize>) -> Result<(), ToolError> {
    if !(1 << 10..=MAX_FILE).contains(&max_file) {
        return Err(ToolError::invalid("max_file_bytes must be 1 KiB..=2 GiB"));
    }
    if !(1..=MAX_LIMIT).contains(&limit) {
        return Err(ToolError::invalid("limit must be 1..=5000"));
    }
    if let Some(n) = entries
        && !(1..=1_000_000).contains(&n)
    {
        return Err(ToolError::invalid("max_entries must be 1..=1000000"));
    }
    Ok(())
}

pub(super) fn refuse(e: FormatError, expected: &str) -> ToolError {
    let msg = format!("Couldn't read this as {expected}: {e}");
    match e {
        FormatError::TooLarge(_) => ToolError::new(ErrorCode::OverLimit, msg),
        FormatError::Unsupported(_) => ToolError::unsupported(msg),
        _ => ToolError::new(ErrorCode::NotSupported, msg)
            .with_remediation("Check the file is complete and is the right kind of file; core_target_triage says what it is."),
    }
}

pub(super) fn absence(code: &str, what: &str) -> Limitation {
    Limitation::new(code, format!("{what} This says only that it is absent from this image; it does not show the feature was never used."))
}

pub(super) fn partial(cov: Coverage, truncated: bool) -> Coverage {
    let mut cov = cov;
    if truncated {
        cov.status = CoverageStatus::Partial;
    }
    cov
}

#[allow(clippy::too_many_arguments)]
pub(super) fn finish(
    ctx: &Ctx<'_>,
    op: &str,
    input: &Input,
    params: Value,
    result: Value,
    summary: String,
    cov: Coverage,
    lims: Vec<Limitation>,
) -> Result<ToolOutput, ToolError> {
    let ev = builder(ctx, op, input.subject.clone(), params)
        .result(result)
        .summary(summary)
        .confidence(Confidence::Observed)
        .authority(Authority::OriginalFiles)
        .target_content(true)
        .coverage(cov)
        .limitations(lims)
        .location(Location::new("path", input.path.display().to_string()))
        .build()?;
    Ok(ToolOutput::evidence(ev))
}

fn native_elf_dependencies_show(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: DependenciesParams = parse_params(params)?;
    check_limits(p.max_file_bytes, p.limit, None)?;
    let input = static_input::load(ctx, p.path.as_deref(), p.max_file_bytes)?;
    let d = elf_static::dependencies(&input.bytes).map_err(|e| refuse(e, "an ELF file"))?;
    let (rows, cov) = page(&d.undefined_symbols, p.offset, p.limit);
    let summary = format!(
        "{} needed librar{}{}{}; {} undefined dynamic symbol(s).",
        d.needed.len(),
        if d.needed.len() == 1 { "y" } else { "ies" },
        d.soname.as_ref().map(|s| format!(", SONAME {s}")).unwrap_or_default(),
        d.interpreter.as_ref().map(|s| format!(", interpreter {s}")).unwrap_or_default(),
        d.undefined_symbols.len()
    );
    let mut lims = vec![Limitation::new(
        "dynamic_data_only",
        "Only what the dynamic section and version tables state is reported. Libraries a program opens while running (dlopen) leave no entry here.",
    )];
    if !d.has_dynamic_section {
        lims.push(absence("no_dynamic_section", "The file has no dynamic section (a static or relocatable file has none)."));
    }
    lims.extend(d.warnings.iter().map(|w| Limitation::new("elf_dependencies", w.clone())));
    let result = json!({
        "path": input.path, "class": d.class, "little_endian": d.little_endian, "elf_type": d.elf_type, "machine": d.machine,
        "has_dynamic_section": d.has_dynamic_section, "interpreter": d.interpreter, "needed": d.needed, "soname": d.soname,
        "rpath": d.rpath, "runpath": d.runpath,
        "flags": d.flags.map(|v| format!("{v:#x}")), "flags_names": d.flags_names,
        "flags_1": d.flags_1.map(|v| format!("{v:#x}")), "flags_1_names": d.flags_1_names,
        "version_definitions": d.version_definitions, "version_requirements": d.version_requirements, "max_versions": d.max_versions,
        "undefined_symbols_total": d.undefined_symbols.len(), "undefined_symbols": rows,
    });
    finish(ctx, "native_elf_dependencies_show", &input, params_json(&p), result, summary, cov, lims)
}

fn native_debug_link_show(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: DebugLinkParams = parse_params(params)?;
    check_limits(p.max_file_bytes, 1, None)?;
    let input = static_input::load(ctx, p.path.as_deref(), p.max_file_bytes)?;
    let dir = input.path.parent().map(|d| d.display().to_string()).filter(|d| !d.is_empty()).map(|d| d.replace('\\', "/"));
    let links = elf_static::debug_links(&input.bytes, dir.as_deref()).map_err(|e| refuse(e, "an ELF file"))?;
    let candidate = match &p.candidate_path {
        Some(c) => {
            let cand = static_input::load_path(c, p.max_file_bytes)?;
            let (verdict, reasons) = elf_static::debug_candidate_verdict(&links, &cand.bytes);
            Some(json!({"path": c, "sha256": cand.subject.sha256, "verdict": verdict, "reasons": reasons}))
        }
        None => None,
    };
    let summary = match (&links.debuglink, &links.debugaltlink, &candidate) {
        (_, _, Some(c)) => format!("Candidate debug file: {}.", c["verdict"].as_str().unwrap_or("cannot_verify")),
        (Some(l), _, _) => format!("Debug link to {} (CRC-32 {:#010x}).", l.name, l.crc32),
        (None, Some(a), _) => format!("Alternate debug link to {}.", a.name),
        _ => "No debug link in this image.".to_string(),
    };
    let mut lims = vec![Limitation::new("paths_not_opened", "The lookup paths are conventions written out as text; none was opened or checked for existence.")];
    if links.debuglink.is_none() {
        lims.push(absence("no_debuglink", "There is no .gnu_debuglink section."));
    }
    if links.build_id.is_none() {
        lims.push(absence("no_build_id", "There is no GNU build id note."));
    }
    if links.mini_debuginfo.is_some() {
        lims.push(Limitation::new("mini_debuginfo_not_decoded", "A compressed .gnu_debugdata section is present; its payload is not decoded."));
    }
    lims.extend(links.warnings.iter().map(|w| Limitation::new("debug_link", w.clone())));
    let result = json!({"path": input.path, "build_id": links.build_id, "debuglink": links.debuglink, "debugaltlink": links.debugaltlink,
        "mini_debuginfo": links.mini_debuginfo.map(|(o, s)| json!({"file_offset": o, "size": s})), "conventional_paths": links.conventional_paths, "candidate": candidate});
    finish(ctx, "native_debug_link_show", &input, params_json(&p), result, summary, Coverage::complete(1), lims)
}

fn native_elf_notes_list(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: NotesParams = parse_params(params)?;
    check_limits(p.max_file_bytes, p.limit, Some(p.max_entries))?;
    let input = static_input::load(ctx, p.path.as_deref(), p.max_file_bytes)?;
    let n = elf_static::notes(&input.bytes, p.max_entries).map_err(|e| refuse(e, "an ELF file"))?;
    let (rows, cov) = page(&n.notes, p.offset, p.limit);
    let summary = format!("{} note(s) in {} segment(s) and {} section(s).", n.notes.len(), n.segments, n.sections);
    let mut lims =
        vec![Limitation::new("unverified_content", "Packaging and dlopen metadata are text the producer wrote; they are shown as claims, not checked.")];
    if n.notes.is_empty() {
        lims.push(absence("no_notes", "No notes were found."));
    }
    if n.truncated {
        lims.push(Limitation::new("list_capped", format!("Stopped at max_entries={}.", p.max_entries)));
    }
    lims.extend(n.warnings.iter().map(|w| Limitation::new("note_parse", w.clone())));
    if n.elf_type == 4 {
        lims.push(Limitation::new("core_notes_raw", "This is a core file: its notes are named but not decoded here; native_crash_show decodes them."));
    }
    let result = json!({"path": input.path, "elf_type": n.elf_type, "segments": n.segments, "sections": n.sections, "total": n.notes.len(), "notes": rows});
    finish(ctx, "native_elf_notes_list", &input, params_json(&p), result, summary, partial(cov, n.truncated), lims)
}

fn native_kernel_module_show(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: PathParams = parse_params(params)?;
    check_limits(p.max_file_bytes, 1, None)?;
    let input = static_input::load(ctx, p.path.as_deref(), p.max_file_bytes)?;
    let m = elf_static::kernel_module(&input.bytes).map_err(|e| match e {
        FormatError::Unsupported(msg) => ToolError::unsupported(msg).with_remediation("Decompress the module (gzip, xz or zstd) and pass the .ko file."),
        other => refuse(other, "a Linux kernel module"),
    })?;
    let first = |k: &str| m.modinfo.iter().find(|e| e.key == k).map(|e| e.value.clone());
    let summary = format!(
        "Kernel module: license {}, {} module-info entr{}, {} required and {} exported symbol CRC(s){}.",
        first("license").unwrap_or_else(|| "not declared".into()),
        m.modinfo.len(),
        if m.modinfo.len() == 1 { "y" } else { "ies" },
        m.required_symbol_crcs.len(),
        m.exported_symbol_crcs.len(),
        if m.signature.is_some() { ", signed" } else { "" }
    );
    let mut lims = vec![Limitation::new("signature_not_validated", "An appended signature is located and hashed only; no certificate or key is checked.")];
    if m.signature.is_none() {
        lims.push(absence("no_signature", "No appended module signature marker at the end of the file."));
    }
    lims.extend(m.warnings.iter().map(|w| Limitation::new("module_parse", w.clone())));
    let result = json!({"path": input.path, "modinfo": m.modinfo, "license": first("license"), "description": first("description"), "author": first("author"),
        "depends": first("depends"), "vermagic": first("vermagic"), "required_symbol_crcs": m.required_symbol_crcs, "exported_symbol_crcs": m.exported_symbol_crcs,
        "init_functions": m.init_symbols, "exit_functions": m.exit_symbols, "sections": m.sections, "signature": m.signature});
    finish(ctx, "native_kernel_module_show", &input, params_json(&p), result, summary, Coverage::complete(1), lims)
}

fn native_initializers_list(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: InitParams = parse_params(params)?;
    check_limits(p.max_file_bytes, p.limit, Some(p.max_entries))?;
    let input = static_input::load(ctx, p.path.as_deref(), p.max_file_bytes)?;
    let r = elf_static::initializers(&input.bytes, p.max_entries).map_err(|e| refuse(e, "an ELF file"))?;
    let (rows, cov) = page(&r.slots, p.offset, p.limit);
    let unresolved = r.slots.iter().filter(|s| s.resolved_by == "unresolved").count();
    let summary = format!("{} initializer/finalizer slot(s), {unresolved} unresolved.", r.slots.len());
    let mut lims = vec![Limitation::new(
        "declared_slots_only",
        "Only declared slots are listed. An empty list does not prove nothing runs before main: a loader, a TLS callback or code reached from the entry point can run first.",
    )];
    if unresolved > 0 {
        lims.push(Limitation::new(
            "unresolved_slots",
            format!("{unresolved} slot(s) hold no value and no relocation names a target; they are left unresolved."),
        ));
    }
    if r.truncated {
        lims.push(Limitation::new("list_capped", format!("Stopped at max_entries={}.", p.max_entries)));
    }
    lims.push(Limitation::new("formats_covered", "ELF only. Mach-O initializer pointers and PE TLS callbacks are not read by this tool."));
    lims.extend(r.warnings.iter().map(|w| Limitation::new("initializers", w.clone())));
    let result = json!({"path": input.path, "total": r.slots.len(), "unresolved": unresolved, "slots": rows});
    finish(ctx, "native_initializers_list", &input, params_json(&p), result, summary, partial(cov, r.truncated), lims)
}

pub(super) fn parse_address(s: &str) -> Result<u64, ToolError> {
    let t = s.trim();
    let v = match t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        Some(h) => u64::from_str_radix(h, 16),
        None => t.parse::<u64>(),
    };
    v.map_err(|_| ToolError::invalid(format!("{s:?} is not an address (use 0x... or decimal)")))
}

fn native_unwind_ranges_list(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: UnwindParams = parse_params(params)?;
    check_limits(p.max_file_bytes, p.limit, Some(p.max_entries))?;
    let containing = p.containing.as_deref().map(parse_address).transpose()?;
    let input = static_input::load(ctx, p.path.as_deref(), p.max_file_bytes)?;
    if input.bytes.starts_with(b"MZ") {
        return pe_unwind_ranges(ctx, &p, &input, containing);
    }
    if p.kind.is_some() {
        return Err(ToolError::invalid("kind applies to PE files only"));
    }
    let r = elf_static::unwind_ranges(&input.bytes, p.max_entries).map_err(|e| refuse(e, "an ELF file"))?;
    let rows: Vec<&elf_static::UnwindRange> = r.ranges.iter().filter(|x| containing.is_none_or(|a| a >= x.start && a < x.end)).collect();
    let (items, cov) = page(&rows, p.offset, p.limit);
    let summary = if r.eh_frame_present {
        format!(
            "{} function range(s) from {} frame entr{}{}.",
            r.ranges.len(),
            r.fde_count,
            if r.fde_count == 1 { "y" } else { "ies" },
            match r.header.as_ref().and_then(|h| h.agrees_with_eh_frame) {
                Some(true) => "; the search table agrees",
                Some(false) => "; the search table DISAGREES with the frame entries",
                None => "",
            }
        )
    } else {
        "No exception-frame data in this image.".to_string()
    };
    let mut lims = vec![Limitation::new(
        "ranges_are_unwind_extents",
        "Ranges are what the unwind data covers. Code with no frame entry (hand-written assembly, some thunks) has no range, and a range can cover more than one source function.",
    )];
    if r.debug_frame_present {
        lims.push(Limitation::new("debug_frame_not_read", ".debug_frame is present and not decoded here."));
    }
    if r.truncated {
        lims.push(Limitation::new("list_capped", format!("Stopped at max_entries={}.", p.max_entries)));
    }
    lims.extend(r.issues.iter().map(|w| Limitation::new("unwind_parse", w.clone())));
    let result = json!({"path": input.path, "eh_frame_present": r.eh_frame_present, "eh_frame_address": r.eh_frame_address, "eh_frame_size": r.eh_frame_size,
        "common_entries": r.cie_count, "frame_entries": r.fde_count, "debug_frame_present": r.debug_frame_present, "search_table": r.header,
        "matching": rows.len(), "ranges": items});
    finish(ctx, "native_unwind_ranges_list", &input, params_json(&p), result, summary, partial(cov, r.truncated), lims)
}

fn pe_unwind_ranges(ctx: &mut Ctx<'_>, p: &UnwindParams, input: &Input, containing: Option<u64>) -> Result<ToolOutput, ToolError> {
    let kind = p.kind.as_deref().unwrap_or("all");
    if !["all", "primary", "chained", "issues"].contains(&kind) {
        return Err(ToolError::invalid("kind must be all, primary, chained or issues"));
    }
    let t = pe_unwind::pdata(&input.bytes, p.max_entries).map_err(|e| refuse(e, "an x64 PE file"))?;
    let rows: Vec<&pe_unwind::PdataEntry> = t
        .entries
        .iter()
        .filter(|e| match kind {
            "primary" => e.kind == "primary",
            "chained" => e.kind == "chained",
            "issues" => !e.issues.is_empty(),
            _ => true,
        })
        .filter(|e| containing.is_none_or(|a| a >= u64::from(e.begin) && a < u64::from(e.end)))
        .collect();
    let (items, cov) = page(&rows, p.offset, p.limit);
    let summary = if t.directory_size == 0 {
        "No exception directory (.pdata) in this image.".to_string()
    } else {
        format!(
            "{} function-table entr{}: {} primary, {} chained fragment(s), {} with a problem.",
            t.total_entries,
            if t.total_entries == 1 { "y" } else { "ies" },
            t.primary,
            t.chained,
            t.with_issues
        )
    };
    let mut lims = vec![Limitation::new(
        "ranges_are_unwind_extents",
        "Entries are what the function table covers: code with no entry (leaf functions, hand-written assembly) has none, and the unwind codes themselves are not evaluated. Chained fragments belong to their primary function.",
    )];
    if t.directory_size == 0 {
        lims.push(absence("no_function_table", "The exception directory is empty."));
    }
    if t.truncated {
        lims.push(Limitation::new("list_capped", format!("Stopped at max_entries={}.", p.max_entries)));
    }
    lims.extend(t.warnings.iter().map(|w| Limitation::new("function_table", w.clone())));
    let result = json!({"path": input.path, "format": "pe-x64", "directory_rva": t.directory_rva, "directory_size": t.directory_size, "total_entries": t.total_entries,
        "primary": t.primary, "chained": t.chained, "with_issues": t.with_issues, "matching": rows.len(), "entries": items});
    finish(ctx, "native_unwind_ranges_list", input, params_json(p), result, summary, partial(cov, t.truncated), lims)
}

fn native_dwarf_units_list(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: DwarfParams = parse_params(params)?;
    check_limits(p.max_file_bytes, p.limit, Some(p.max_entries))?;
    let input = static_input::load(ctx, p.path.as_deref(), p.max_file_bytes)?;
    let r = dwarf_units::dwarf_units(&input.bytes, p.max_entries).map_err(|e| refuse(e, "an ELF, Mach-O or PE file with DWARF"))?;
    let (rows, cov) = page(&r.units, p.offset, p.limit);
    let broken = r.units.iter().filter(|u| u.issue.is_some()).count();
    let summary = format!("{} DWARF compile unit(s){}.", r.total_units, if broken > 0 { format!(", {broken} with a read problem") } else { String::new() });
    let mut lims = vec![Limitation::new(
        "units_only",
        "Only each unit's header, root entry and line-program file list are read; child entries, types and line rows are not.",
    )];
    if r.total_units == 0 {
        lims.push(absence("no_units", "No DWARF compile units were found."));
    }
    if r.relocatable_object {
        lims.push(Limitation::new(
            "relocations_not_applied",
            "A relocatable object: its debug sections carry unapplied relocations, so string offsets and addresses may be placeholders.",
        ));
    }
    if r.truncated {
        lims.push(Limitation::new("list_capped", format!("Stopped at max_entries={}.", p.max_entries)));
    }
    lims.extend(r.issues.iter().map(|w| Limitation::new("dwarf_parse", w.clone())));
    let partial_cov = r.truncated || broken > 0 || !r.issues.is_empty();
    let result = json!({"path": input.path, "total_units": r.total_units, "sections_found": r.sections_found, "units": rows});
    finish(ctx, "native_dwarf_units_list", &input, params_json(&p), result, summary, partial(cov, partial_cov), lims)
}

fn native_kernel_config_show(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: KernelConfigParams = parse_params(params)?;
    check_limits(p.max_file_bytes, p.limit, None)?;
    let input = static_input::load(ctx, p.path.as_deref(), p.max_file_bytes)?;
    let k = kernel_config::kernel_config(&input.bytes);
    let matching: Vec<&kernel_config::ConfigOption> = k.options.iter().filter(|o| p.name.as_deref().is_none_or(|n| o.name == n)).collect();
    let (rows, cov) = page(&matching, p.offset, p.limit);
    let summary = match (k.config_complete, k.config_found) {
        (true, _) => {
            format!("Embedded kernel configuration with {} option(s){}.", k.options.len(), k.banner.as_ref().map(|b| format!("; {b}")).unwrap_or_default())
        }
        (false, true) => "A configuration marker was found but the configuration could not be read in full.".to_string(),
        _ => format!("No embedded configuration found{}.", k.banner.as_ref().map(|b| format!("; {b}")).unwrap_or_default()),
    };
    let mut lims = Vec::new();
    if k.config_found && !k.config_complete {
        lims.push(Limitation::new(
            "config_incomplete",
            "The start marker was found but the framed data did not inflate as gzip. This is not evidence the kernel has no configuration.",
        ));
    }
    if !k.config_found {
        lims.push(absence("no_config", "No embedded configuration markers were found."));
    }
    if p.name.is_some() && matching.is_empty() && k.config_complete {
        lims.push(Limitation::new(
            "option_not_listed",
            "The option does not appear in the embedded configuration (it may belong to a different kernel version or be unset by omission).",
        ));
    }
    lims.extend(k.issues.iter().map(|w| Limitation::new("kernel_config", w.clone())));
    let counts = json!({
        "enabled": k.options.iter().filter(|o| o.state == "enabled").count(),
        "module": k.options.iter().filter(|o| o.state == "module").count(),
        "not_set": k.options.iter().filter(|o| o.state == "not_set").count(),
        "value": k.options.iter().filter(|o| o.state == "value").count(),
    });
    let result = json!({"path": input.path, "banner": k.banner, "config_found": k.config_found, "config_complete": k.config_complete, "source": k.source,
        "marker_offset": k.marker_offset, "config_sha256": k.config_sha256, "option_count": k.options.len(), "counts": counts,
        "header_lines": k.header_lines, "matching": matching.len(), "options": rows});
    let incomplete = k.config_found && !k.config_complete;
    finish(ctx, "native_kernel_config_show", &input, params_json(&p), result, summary, partial(cov, incomplete), lims)
}

#[cfg(test)]
mod tests {
    use super::super::native_common::test_support::{call, call_err, engine_with};
    use craft_anything_testkit::elf_static::{self as tk, Sec, Spec, StrTab, dynamic, note};
    use serde_json::json;

    fn needs_image() -> Vec<u8> {
        let mut s = StrTab::default();
        let a = s.add("libm.so.6");
        let b = s.add("libc.so.6");
        let size = s.0.len() as u64;
        let mut spec = Spec::new(3, 62);
        spec.add(Sec::new(".dynstr", tk::SHT_STRTAB, s.0));
        spec.add(Sec::new(".dynamic", tk::SHT_DYNAMIC, dynamic(&[(1, u64::from(a)), (1, u64::from(b)), (5, tk::addr_of(1)), (10, size)])));
        spec.segments = vec![tk::Seg { p_type: tk::PT_DYNAMIC, first: 2, last: 2 }];
        tk::build(&spec)
    }

    #[test]
    fn dependencies_tool_lists_libraries_and_says_when_it_cannot() {
        let e = engine_with("demo.so", &needs_image());
        let r = call(&e, "native_elf_dependencies_show", json!({}));
        assert_eq!(r["result"]["needed"], json!(["libm.so.6", "libc.so.6"]));
        // Coverage is stated, and a file with no dynamic data is not "no libraries".
        let mut plain = Spec::new(3, 62);
        plain.add(Sec::new(".text", tk::SHT_PROGBITS, vec![0x90]));
        let e = engine_with("static.elf", &tk::build(&plain));
        let r = call(&e, "native_elf_dependencies_show", json!({}));
        assert!(r["limitations"].as_array().unwrap().iter().any(|l| l["code"] == "no_dynamic_section"));
        let e = engine_with("junk.bin", b"not elf");
        assert!(!call_err(&e, "native_elf_dependencies_show", json!({})).message.is_empty());
    }

    #[test]
    fn notes_and_debug_link_tools_decode_a_build_id() {
        let mut spec = Spec::new(3, 62);
        spec.add(Sec::new(".note.gnu.build-id", tk::SHT_NOTE, note("GNU", 3, &[0xaa, 0xbb, 0xcc, 0xdd])));
        let bytes = tk::build(&spec);
        let e = engine_with("n.so", &bytes);
        let r = call(&e, "native_elf_notes_list", json!({}));
        assert_eq!(r["result"]["notes"][0]["kind"], "build_id");
        let r = call(&e, "native_debug_link_show", json!({}));
        assert_eq!(r["result"]["build_id"], "aabbccdd");
        assert!(r["limitations"].as_array().unwrap().iter().any(|l| l["code"] == "no_debuglink"));
        let r = call(&e, "native_debug_link_show", json!({"candidate_path": craft_anything_testkit::temp_file("cand.debug", b"x").to_string_lossy()}));
        assert_eq!(r["result"]["candidate"]["verdict"], "cannot_verify");
    }

    #[test]
    fn kernel_config_tool_reports_an_incomplete_image_as_incomplete() {
        let mut image = b"Linux version 6.1.0 (x)\0IKCFG_ST".to_vec();
        image.extend_from_slice(&[0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 3, 1, 2, 3]);
        let e = engine_with("vmlinux", &image);
        let r = call(&e, "native_kernel_config_show", json!({}));
        assert_eq!(r["result"]["config_found"], true);
        assert_eq!(r["result"]["config_complete"], false);
        assert!(r["limitations"].as_array().unwrap().iter().any(|l| l["code"] == "config_incomplete"));
        assert_eq!(r["coverage"]["status"], "partial");
    }

    #[test]
    fn module_unwind_dwarf_and_initializer_tools_refuse_non_elf_input() {
        let e = engine_with("junk.bin", b"plain text here");
        for id in ["native_kernel_module_show", "native_initializers_list", "native_unwind_ranges_list", "native_dwarf_units_list"] {
            assert!(!call_err(&e, id, json!({})).message.is_empty(), "{id}");
        }
    }
}
