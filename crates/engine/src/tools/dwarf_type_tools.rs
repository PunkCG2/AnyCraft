//! Recovered type layouts from DWARF or PDB debug information: list the types and global variables a
//! program's debug data names, and show one type (by exact name, entry offset or the address of a
//! global variable) with its size, fields, bit-fields, enumerators, array dimensions and the
//! wrapper chain behind each field. Read-only: nothing is stored unless the user passes the
//! optional C declaration text to `native_c_types_define` themselves.

use super::elf_static_tools::{absence, finish, parse_address, partial, refuse};
use super::native_common::{params_json, spec};
use super::static_input::{self};
use crate::tool::{Ctx, Effects, Requires, ToolOutput, ToolSpec, Toolset, parse_params, schema_of};
use craft_anything_evidence::{Coverage, Limitation, ToolError};
use craft_anything_formats::dwarf_types::{self, Companions, DebugFormat, DwarfTypes, Kind, Limits};
use craft_anything_formats::pdb_types::{self, PdbReference};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};

pub fn specs() -> Vec<ToolSpec> {
    let e = Effects::EVIDENCE | Effects::CARRIES_TARGET_CONTENT;
    let f = Toolset::Formats;
    vec![
        spec(
            "native_dwarf_types_list",
            "Types in DWARF or PDB debug data",
            "List the types, global variables and function-local variables named by the debug information of an ELF, Mach-O (a separate .dSYM file may be given as the path) or PE file (DWARF 2 to 5, including type units in .debug_types and DWARF 5 type units), or of a Microsoft PDB file (pass the .pdb path; the MSF 7.00 container is detected by its magic): entry offset (a type index for a PDB), kind, name, size, compile unit, and for variables the fixed address and type. Optional name filter (contains, case-insensitive) and kind filter: struct, class, union, enum, base, typedef, pointer, reference, rvalue_reference, const, volatile, restrict, atomic, array, subroutine, member_pointer, variable (global variables with a fixed address; for a PDB the address is the relative virtual address), function (functions with a body: name, address, external, local count, and for a PDB the function type, its id record and class), local (local variables and parameters of functions: type, the location as a frame offset, register, register offset, fixed address, location list or expression, a readable location_text such as [rbp-0x18], rdi or pieces with the architecture's register names, program-counter ranges for a location list, and the function name and address; filter by function with the function parameter; never mixed into the global address lookup; not part of all), or all; the default is the named kinds struct, class, union, enum, base and typedef. Given a PE file without DWARF, its PDB is looked for beside it (under the name the CodeView debug directory records, then under the PE's own name) and at the recorded path, and read when its GUID and age match; otherwise the result says where the PDB should be (path, GUID, age) and why the ones found were not used. Give the PDB's path in pdb with the PE file and it is read, refused unless its GUID and age match, and its addresses become virtual addresses with the PE's image base (or image_base, which also applies when a PDB is the path). Split DWARF: skeleton units in the main file report the .dwo name and DWO id they expect (skeleton_units); pass the .dwo or .dwp files in dwo (one path or an array) to read their units, matched by DWO id. A supplementary file (.debug_sup or .gnu_debugaltlink, DW_FORM_ref_sup/strp_sup) is read when its path is in sup. A PDB's id stream gives types their source file and line (source) and functions their ids. Paged. Other debug formats are not read. Reading is capped (max_entries debug entries or type records) and the result says when a cap was hit or only part was read.",
            "See which data structures and global variables a program with debug information defines.",
            f,
            e,
            Requires::Nothing,
            schema_of::<TypesListParams>,
            native_dwarf_types_list,
        ),
        spec(
            "native_dwarf_type_show",
            "Show a type from DWARF or PDB debug data",
            "Show one type recovered from DWARF or PDB debug information, chosen by exact name (`foo`, or `struct foo`, `union foo`, `enum foo`, or a C++ name with its namespaces and enclosing records such as `game::Player`), by debug-entry offset (die_offset, from native_dwarf_types_list; a type index for a PDB), or by the address of a global variable (the type of the data object that starts there, or the one that holds the address, with the offset inside it). Returns size, alignment when known, a packing hint (natural, likely_packed or unknown, from member offsets), fields with byte offsets, bit-fields with bit offset and size, enumerator values, array dimensions, the typedef/pointer/const/volatile chain and the entry offset of each child type. Source-level authority (macros, pragma pack, attributes) and whether a trailing array is a flexible array member are marked unknown. A name defined identically in several compile units is shown once with the units listed; a name with different definitions lists every candidate with its unit and offset instead (narrow with unit or die_offset). With c_declaration=true it also returns C declaration text for the type and what it holds by value, parsed back with this app's C reader and size-checked; it stores nothing: pass the text to native_c_types_define to keep it. A PDB file is read when its path is given (or with a PE file in pdb, or found beside a PE file without DWARF when its GUID and age match): a forward reference resolves to the full definition by unique name or name, and typedefs come from the symbol stream. Static data members, member functions (with access, virtual and slot offset), nested types and virtual bases are listed in other_members apart from the fields; a virtual function table pointer is a field; a pointer to a class member is a member_pointer type with its class and representation. Split DWARF (dwo) and supplementary (sup) files complete the types as for native_dwarf_types_list. In the C declaration an enum whose size is not 4 becomes an integer typedef with the enumerators as constants (EnumName_Value), and a record with no members gets a placeholder so the size matches.",
            "Look at the exact layout of a data structure from a program's debug information.",
            f,
            e,
            Requires::Nothing,
            schema_of::<TypeShowParams>,
            native_dwarf_type_show,
        ),
    ]
}

fn d_max_file() -> u64 {
    512 << 20
}
fn d_limit() -> usize {
    200
}
fn d_max_entries() -> usize {
    5_000_000
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TypesListParams {
    /// File to read (absolute path); the active target when omitted.
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default = "d_max_file")]
    pub max_file_bytes: u64,
    /// Most debug entries read (1000..=20000000, default 5000000).
    #[serde(default = "d_max_entries")]
    pub max_entries: usize,
    /// Only names containing this text (case-insensitive).
    #[serde(default)]
    pub contains: Option<String>,
    /// struct, class, union, enum, base, typedef, pointer, reference, rvalue_reference, const, volatile, restrict, atomic, array, subroutine, member_pointer, variable, local, function or all.
    #[serde(default)]
    pub kind: Option<String>,
    /// With kind local: only locals of functions whose name contains this text (case-insensitive) or that start at this address (0x... or decimal).
    #[serde(default)]
    pub function: Option<String>,
    #[serde(default)]
    pub offset: usize,

    /// A PDB file (absolute path) for the PE file given as the path or the active target. Its GUID and age must match the PE's CodeView record or the call is refused; the PE's image base turns the PDB's relative addresses into virtual addresses.
    #[serde(default)]
    pub pdb: Option<String>,
    /// Add this image base (0x... or decimal) to a PDB's relative virtual addresses. Overrides the PE's image base when a PE is given with pdb.
    #[serde(default)]
    pub image_base: Option<String>,
    /// Split DWARF: a `.dwo` or `.dwp` file (absolute path) or an array of them; each skeleton unit in the main file is matched to its split unit by DWO id.
    #[serde(default)]
    pub dwo: Option<PathList>,
    /// The supplementary DWARF file (absolute path) that `DW_FORM_ref_sup` and `DW_FORM_strp_sup` (or GNU alt) references point into.
    #[serde(default)]
    pub sup: Option<String>,
    /// Rows per page (1..=5000, default 200).
    #[serde(default = "d_limit")]
    pub limit: usize,
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TypeShowParams {
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default = "d_max_file")]
    pub max_file_bytes: u64,
    /// Most debug entries read (1000..=20000000, default 5000000).
    #[serde(default = "d_max_entries")]
    pub max_entries: usize,
    /// Exact type name: `foo`, `struct foo`, `union foo`, `enum foo` or `class foo`.
    #[serde(default)]
    pub name: Option<String>,
    /// With name: only this kind (see native_dwarf_types_list).
    #[serde(default)]
    pub kind: Option<String>,
    /// With name: only a compile unit whose name contains this text.
    #[serde(default)]
    pub unit: Option<String>,
    /// Offset of one debug entry in .debug_info (0x... or decimal).
    #[serde(default)]
    pub die_offset: Option<String>,
    /// Address of a global variable (0x... or decimal), as recorded in the debug data.
    #[serde(default)]
    pub address: Option<String>,
    /// Also return C declaration text for the type (nothing is stored).
    #[serde(default)]
    pub c_declaration: bool,

    /// A PDB file (absolute path) for the PE file given as the path or the active target. Its GUID and age must match the PE's CodeView record or the call is refused; the PE's image base turns the PDB's relative addresses into virtual addresses.
    #[serde(default)]
    pub pdb: Option<String>,
    /// Add this image base (0x... or decimal) to a PDB's relative virtual addresses. Overrides the PE's image base when a PE is given with pdb.
    #[serde(default)]
    pub image_base: Option<String>,
    /// Split DWARF: a `.dwo` or `.dwp` file (absolute path) or an array of them; each skeleton unit in the main file is matched to its split unit by DWO id.
    #[serde(default)]
    pub dwo: Option<PathList>,
    /// The supplementary DWARF file (absolute path) that `DW_FORM_ref_sup` and `DW_FORM_strp_sup` (or GNU alt) references point into.
    #[serde(default)]
    pub sup: Option<String>,
}

/// One path or several.
#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(untagged)]
pub enum PathList {
    One(String),
    Many(Vec<String>),
}

/// The companion parameters of a call.
struct CompanionParams<'a> {
    pdb: Option<&'a str>,
    image_base: Option<&'a str>,
    dwo: Option<&'a PathList>,
    sup: Option<&'a str>,
}

fn check_entries(max_file: u64, n: usize) -> Result<(), ToolError> {
    if !(1 << 10..=super::elf_static_tools::MAX_FILE).contains(&max_file) {
        return Err(ToolError::invalid("max_file_bytes must be 1 KiB..=2 GiB"));
    }
    if !(1000..=20_000_000).contains(&n) {
        return Err(ToolError::invalid("max_entries must be 1000..=20000000"));
    }
    Ok(())
}

/// What was read, and what came with it.
struct Loaded {
    input: static_input::Input,
    types: DwarfTypes,
    /// The PDB a PE file names, when no PDB was given (it was not opened).
    reference: Option<PdbReference>,
    /// The PDB given for a PE file, or found beside it, which matched its CodeView record.
    matched_pdb: Option<(String, PdbReference)>,
    /// PDBs found for a PE file that weren't used, and why.
    pdb_search: Vec<String>,
}

const MAX_COMPANIONS: usize = 4096;

fn read_types(ctx: &mut Ctx<'_>, path: Option<&str>, max_file: u64, max_entries: usize, locals: bool, c: &CompanionParams<'_>) -> Result<Loaded, ToolError> {
    let input = static_input::load(ctx, path, max_file)?;
    let limits = Limits { max_dies: max_entries, locals };
    let image_base = c.image_base.map(parse_address).transpose()?;
    let dwo: Vec<&str> = match c.dwo {
        None => Vec::new(),
        Some(PathList::One(p)) => vec![p.as_str()],
        Some(PathList::Many(v)) => v.iter().map(String::as_str).collect(),
    };
    if dwo.len() > MAX_COMPANIONS {
        return Err(ToolError::invalid(format!("dwo takes at most {MAX_COMPANIONS} files")));
    }
    if let Some(pdb_path) = c.pdb {
        if !dwo.is_empty() || c.sup.is_some() {
            return Err(ToolError::invalid("pdb cannot be combined with dwo or sup"));
        }
        let Some(reference) = pdb_types::pe_pdb_reference(&input.bytes) else {
            return Err(ToolError::invalid("pdb is for a PE file with a CodeView debug record (an RSDS entry naming its PDB); this input has none")
                .with_remediation("Give the PDB itself as path to read it, or pass the PE file here."));
        };
        let (t, path) = matching_pdb(&input, pdb_path, &reference, limits, max_file, image_base)?;
        return Ok(Loaded { input, types: t, reference: None, matched_pdb: Some((path, reference)), pdb_search: Vec::new() });
    }
    if pdb_types::is_pdb(&input.bytes) {
        let mut t = pdb_types::read(&input.bytes, limits).map_err(|e| refuse(e, "a PDB (MSF 7.00) file"))?;
        if let Some(base) = image_base {
            t.apply_image_base(base);
        }
        return Ok(Loaded { input, types: t, reference: None, matched_pdb: None, pdb_search: Vec::new() });
    }
    // A PE file that names its PDB and has no DWARF: the PDB is looked for beside it.
    let reference = pdb_types::pe_pdb_reference(&input.bytes);
    if let Some(reference) = reference.as_ref().filter(|_| dwo.is_empty() && c.sup.is_none() && !dwarf_types::has_debug_sections(&input.bytes)) {
        let (found, tried) = find_pdb(ctx, &input, reference, limits, max_file, image_base);
        if let Some((t, path)) = found {
            return Ok(Loaded { input, types: t, reference: None, matched_pdb: Some((path, reference.clone())), pdb_search: tried });
        }
        if image_base.is_none() {
            let t = dwarf_types::read_with(&input.bytes, limits, &Companions { split: &[], sup: None })
                .map_err(|e| refuse(e, "an ELF, Mach-O or PE file with DWARF, or a PDB file"))?;
            return Ok(Loaded { input, types: t, reference: Some(reference.clone()), matched_pdb: None, pdb_search: tried });
        }
    }
    if image_base.is_some() {
        return Err(ToolError::invalid("image_base applies to PDB addresses; this file is read as DWARF, whose addresses are already virtual"));
    }
    let mut split_inputs = Vec::new();
    for d in &dwo {
        split_inputs.push(static_input::load_path(d, max_file)?);
    }
    let sup_input = c.sup.map(|p| static_input::load_path(p, max_file)).transpose()?;
    let slices: Vec<&[u8]> = split_inputs.iter().map(|i| &i.bytes[..]).collect();
    let companions = Companions { split: &slices, sup: sup_input.as_ref().map(|i| &i.bytes[..]) };
    let t = dwarf_types::read_with(&input.bytes, limits, &companions).map_err(|e| refuse(e, "an ELF, Mach-O or PE file with DWARF, or a PDB file"))?;
    Ok(Loaded { input, types: t, reference, matched_pdb: None, pdb_search: Vec::new() })
}

/// The PDB at `pdb_path`, read and checked against the PE's CodeView record: (types, path).
fn matching_pdb(
    input: &static_input::Input,
    pdb_path: &str,
    reference: &PdbReference,
    limits: Limits,
    max_file: u64,
    image_base: Option<u64>,
) -> Result<(DwarfTypes, String), ToolError> {
    let pdb_input = static_input::load_path(pdb_path, max_file)?;
    if !pdb_types::is_pdb(&pdb_input.bytes) {
        return Err(ToolError::invalid(format!("{pdb_path} is not a PDB (MSF 7.00) file")));
    }
    let mut t = pdb_types::read(&pdb_input.bytes, limits).map_err(|e| refuse(e, "a PDB (MSF 7.00) file"))?;
    let (guid, age) = t.pdb.as_ref().map_or((None, None), |p| (p.guid.clone(), p.age));
    if guid.as_deref() != Some(reference.guid.as_str()) || age != Some(reference.age) {
        return Err(ToolError::invalid(format!(
            "the PDB does not belong to this PE file: the PE names GUID {} age {}, the PDB has GUID {} age {}",
            reference.guid,
            reference.age,
            guid.as_deref().unwrap_or("unknown"),
            age.map_or("unknown".to_string(), |a| a.to_string())
        ))
        .with_remediation("Use the PDB the linker wrote for this exact build (see pdb_reference from native_dwarf_types_list on the PE file)."));
    }
    if let Some(base) = image_base.or_else(|| pdb_types::pe_image_base(&input.bytes)) {
        t.apply_image_base(base);
    }
    Ok((t, pdb_input.path.display().to_string()))
}

/// Where a PE file's PDB may be, in order: beside the PE under the name it records, beside it
/// under the PE's own name, then the path it records. Each is listed once.
fn pdb_candidates(pe: &Path, reference: &PdbReference) -> Vec<PathBuf> {
    let recorded = reference.path.rsplit(['\\', '/']).next().filter(|n| !n.is_empty());
    let mut out = Vec::new();
    if let Some(dir) = pe.parent() {
        out.extend(recorded.map(|n| dir.join(n)));
        out.push(pe.with_extension("pdb"));
    }
    let named = PathBuf::from(&reference.path);
    if named.is_absolute() {
        out.push(named);
    }
    let mut seen = Vec::new();
    out.retain(|p| {
        let key = p.to_string_lossy().to_lowercase();
        let new = !seen.contains(&key);
        seen.push(key);
        new
    });
    out
}

/// The first candidate PDB that matches the PE's CodeView record, and what was tried (`path:
/// why not`). A candidate outside the agent's automation roots is not opened.
fn find_pdb(
    ctx: &Ctx<'_>,
    input: &static_input::Input,
    reference: &PdbReference,
    limits: Limits,
    max_file: u64,
    image_base: Option<u64>,
) -> (Option<(DwarfTypes, String)>, Vec<String>) {
    let roots = ctx.session.ext.get::<crate::automation_roots::AutomationRoots>();
    let mut tried = Vec::new();
    for candidate in pdb_candidates(&input.path, reference) {
        if !candidate.is_file() {
            continue;
        }
        let shown = candidate.display().to_string();
        if roots.as_ref().is_some_and(|r| !r.may_read(&candidate)) {
            tried.push(format!("{shown}: outside the folders this agent may read"));
            continue;
        }
        match matching_pdb(input, &shown, reference, limits, max_file, image_base) {
            Ok(found) => return (Some(found), tried),
            Err(e) => tried.push(format!("{shown}: {}", e.message)),
        }
    }
    (None, tried)
}

/// Limitations every result carries, plus what the read hit.
fn base_limits(t: &DwarfTypes, max_entries: usize, locals: bool, reference: Option<&PdbReference>, pdb_search: &[String]) -> (Vec<Limitation>, bool) {
    let pdb = t.format == DebugFormat::Pdb;
    let mut lims = vec![if pdb {
        Limitation::new(
            "pdb_only",
            match t.image_base {
                Some(b) => format!("Types come from the PDB's type stream and symbol streams. A PDB records what the compiler laid out, so source-level authority (macros, pragma pack, attributes) is unknown. Member functions, static data members, nested types and virtual bases are listed apart from the fields (other_members) because they take no storage at an offset; a virtual function table pointer is a field at offset 0 (the PDB does not record its offset: that is where a class that introduces virtual functions keeps it). Addresses are virtual addresses: the PDB's relative virtual addresses plus the image base {b:#x}."),
                None => "Types come from the PDB's type stream and symbol streams. A PDB records what the compiler laid out, so source-level authority (macros, pragma pack, attributes) is unknown. Member functions, static data members, nested types and virtual bases are listed apart from the fields (other_members) because they take no storage at an offset; a virtual function table pointer is a field at offset 0 (the PDB does not record its offset: that is where a class that introduces virtual functions keeps it). Global variable, function and range addresses are relative virtual addresses: pass image_base, or the PE file with pdb, to get virtual addresses.".to_string(),
            },
        )
    } else {
        Limitation::new(
            "dwarf_only",
            "Only DWARF debug information (and a PDB when its path is given) is read; other debug formats are not. DWARF records what the compiler laid out, so source-level authority (macros, pragma pack, attributes) is unknown.",
        )
    }];
    let mut partial = false;
    if let Some(r) = reference {
        lims.push(Limitation::new(
            "pdb_not_opened",
            if pdb_search.is_empty() {
                format!(
                    "This file names a PDB ({}, GUID {}, age {}); none was found beside the file or at that path. Pass the .pdb file's path in pdb to read its types.",
                    r.path, r.guid, r.age
                )
            } else {
                format!(
                    "This file names a PDB ({}, GUID {}, age {}); the ones found were not used ({}). Pass the right .pdb file's path in pdb to read its types.",
                    r.path,
                    r.guid,
                    r.age,
                    pdb_search.join("; ")
                )
            },
        ));
    }
    if locals {
        lims.push(Limitation::new(
            "locals_not_evaluated",
            "Locations are described, not evaluated: location_text is a static reading of the DWARF expression or PDB range (register names are the target architecture's; [cfa-0x18] is relative to the call frame address, which needs the call frame information; a frame-pointer-relative PDB location names the register the procedure's frame record encodes), and a location list or expression depends on the program counter. Locals the compiler optimised away have no location.",
        ));
    }
    if t.skeleton_units > t.split_units_loaded {
        partial = true;
        lims.push(Limitation::new(
            "split_units_missing",
            format!(
                "{} skeleton unit(s) name split files (.dwo) whose units were not read{}; their types, variables and functions are missing. Pass the .dwo or .dwp files in dwo; see skeleton_units for the names and DWO ids.",
                t.skeleton_units - t.split_units_loaded,
                if t.split_units_loaded > 0 { " (the given files hold the rest)" } else { "" }
            ),
        ));
    }
    if t.split_files_unmatched > 0 {
        lims.push(Limitation::new(
            "split_files_unmatched",
            format!("{} given .dwo file(s) matched no skeleton unit by DWO id and were not read.", t.split_files_unmatched),
        ));
    }
    if t.split_units_loaded > 0 {
        lims.push(Limitation::new(
            "split_units",
            format!(
                "{} split unit(s) were read from the given .dwo or .dwp files; their entries have offsets from {:#x}. Type units inside a .dwp are not read.",
                t.split_units_loaded,
                dwarf_types::SPLIT_BASE
            ),
        ));
    }
    if let Some(name) = &t.sup_name {
        if t.sup_loaded {
            lims.push(Limitation::new(
                "sup_file",
                format!("The supplementary file ({name}) was read; its entries have offsets from {:#x}.", dwarf_types::SUP_BASE),
            ));
        } else {
            partial = true;
            lims.push(Limitation::new(
                "sup_file_missing",
                format!(
                    "This file refers to a supplementary file ({name}); references into it stay unresolved{}. Pass its path in sup.",
                    if t.sup_references > 0 { format!(" ({} so far)", t.sup_references) } else { String::new() }
                ),
            ));
        }
    }
    if t.sup_loaded && t.sup_references > 0 {
        partial = true;
        lims.push(Limitation::new(
            "sup_references_unresolved",
            format!("{} references into the supplementary file named no entry in it (the wrong file?).", t.sup_references),
        ));
    }
    if t.type_units > 0 {
        lims.push(Limitation::new(
            "type_units",
            format!(
                "{} type unit(s) were read; entries in .debug_types have offsets from {:#x}, and references by signature were resolved to them.",
                t.type_units,
                dwarf_types::TYPES_BASE
            ),
        ));
    }
    if t.unresolved_signatures > 0 {
        partial = true;
        lims.push(Limitation::new(
            "unresolved_type_signatures",
            format!("{} references name a type signature that no type unit provides; they stay unresolved.", t.unresolved_signatures),
        ));
    }
    if t.locals_cap_hit {
        partial = true;
        lims.push(Limitation::new("locals_cap", format!("Stopped after keeping {} functions and locals; later ones were not read.", dwarf_types::MAX_LOCALS)));
    }
    if let Some(p) = &t.pdb {
        if p.forward_references_unresolved > 0 {
            lims.push(Limitation::new(
                "forward_references_unresolved",
                format!(
                    "{} forward declarations have no single definition with the same unique name or name; they stay incomplete.",
                    p.forward_references_unresolved
                ),
            ));
        }
        if !p.unmapped_type_records.is_empty() {
            let list: Vec<String> = p.unmapped_type_records.iter().map(|(k, n)| format!("{k} x{n}")).collect();
            lims.push(Limitation::new(
                "unmapped_type_records",
                format!("Type records this reader does not map were skipped (leaf kind, count): {}.", list.join(", ")),
            ));
        }
        if locals {
            lims.push(Limitation::new(
                "pdb_parameter_flag",
                "Old-style PDB local records (frame-pointer-relative, register-relative, register) do not say whether a symbol is a parameter; parameter is then null.",
            ));
        }
    }
    if !t.has_debug_info() {
        lims.push(absence("no_dwarf", "No .debug_info section was found, so there is no DWARF to read. A stripped program, or one with a PDB or a separate debug file (see native_debug_link_show), has none here; give the .pdb path to read a PDB."));
    } else if t.total_units == 0 {
        lims.push(absence("no_units", "The .debug_info section holds no compile units."));
    }
    if t.relocatable_object && !pdb {
        lims.push(Limitation::new(
            "relocations_not_applied",
            "A relocatable object: debug sections carry unapplied relocations, so references, string offsets and variable addresses may be placeholders.",
        ));
    }
    if t.die_cap_hit {
        partial = true;
        lims.push(Limitation::new("entry_cap", format!("Stopped after max_entries={max_entries} debug entries or type records; later ones were not read.")));
    }
    if t.retention_cap_hit {
        partial = true;
        lims.push(Limitation::new(
            "retention_cap",
            format!("Stopped after keeping {} types and variables; later entries and units were not read.", dwarf_types::MAX_RETAINED),
        ));
    }
    if t.too_deep > 0 {
        partial = true;
        lims.push(Limitation::new("too_deep", format!("{} entries nested deeper than {} levels were skipped.", t.too_deep, dwarf_types::MAX_DEPTH)));
    }
    if t.variables_without_fixed_address > 0 {
        lims.push(Limitation::new(
            "variables_without_fixed_address",
            format!(
                "{} variables have a location that is not one fixed address (thread-local, register, computed or a location list) and are not listed.",
                t.variables_without_fixed_address
            ),
        ));
    }
    if t.dropped_by_linker > 0 {
        lims.push(Limitation::new(
            "dropped_by_linker",
            format!("{} variables at address 0 in a linked file were left out: the linker dropped them.", t.dropped_by_linker),
        ));
    }
    for w in &t.issues {
        partial = true;
        lims.push(Limitation::new(if pdb { "pdb_parse" } else { "dwarf_parse" }, w.clone()));
    }
    (lims, partial)
}

fn unit_name(t: &DwarfTypes, unit: usize) -> Option<String> {
    t.units.get(unit).and_then(|u| u.name.clone())
}

fn type_row(t: &DwarfTypes, i: usize) -> Value {
    let Some(d) = t.dies.get(i) else { return Value::Null };
    json!({
        "die_offset": format!("{:#x}", d.offset),
        "kind": d.kind.word(),
        "name": d.name,
        "qualified_name": d.qualified_name,
        "size": t.size_of(Some(d.offset)),
        "text": t.spell(Some(d.offset)),
        "incomplete": d.declaration,
        "members": d.members.len(),
        "enumerators": d.enumerators.len(),
        "unit": unit_name(t, d.unit),
        "source": d.source,
    })
}

fn var_row(t: &DwarfTypes, i: usize) -> Value {
    let Some(g) = t.globals.get(i) else { return Value::Null };
    json!({
        "die_offset": format!("{:#x}", g.offset),
        "kind": "variable",
        "name": g.name,
        "linkage_name": g.linkage_name,
        "address": format!("{:#x}", g.address),
        "type": g.ty.map(|o| format!("{o:#x}")),
        "text": t.spell(g.ty),
        "size": t.size_of(g.ty),
        "external": g.external,
        "unit": unit_name(t, g.unit),
    })
}

/// The skeleton units of the main file: the split file each expects.
fn skeleton_rows(t: &DwarfTypes) -> Vec<Value> {
    t.units
        .iter()
        .filter(|u| u.dwo_id.is_some() || u.dwo_name.is_some())
        .take(500)
        .map(|u| json!({"unit_offset": format!("{:#x}", u.offset), "name": u.name, "dwo_name": u.dwo_name, "dwo_id": u.dwo_id, "split_loaded": u.split_loaded}))
        .collect()
}

fn function_row(t: &DwarfTypes, i: usize) -> Value {
    let Some(f) = t.functions.get(i) else { return Value::Null };
    json!({
        "die_offset": format!("{:#x}", f.offset),
        "kind": "function",
        "name": f.name,
        "linkage_name": f.linkage_name,
        "address": f.low_pc.map(|a| format!("{a:#x}")),
        "external": f.external,
        "locals": f.locals,
        "type": f.ty.map(|o| format!("{o:#x}")),
        "text": f.ty.map(|o| t.spell(Some(o))),
        "id": f.id_index.map(|o| format!("{o:#x}")),
        "class": f.class.map(|o| format!("{o:#x}")),
        "unit": unit_name(t, f.unit),
    })
}

fn local_row(t: &DwarfTypes, i: usize) -> Value {
    let Some(l) = t.locals.get(i) else { return Value::Null };
    let f = t.functions.get(l.function);
    json!({
        "die_offset": format!("{:#x}", l.offset),
        "kind": "local",
        "name": l.name,
        "parameter": l.parameter,
        "function": f.and_then(|f| f.name.clone()),
        "function_address": f.and_then(|f| f.low_pc).map(|a| format!("{a:#x}")),
        "type": l.ty.map(|o| format!("{o:#x}")),
        "text": t.spell(l.ty),
        "size": t.size_of(l.ty),
        "location": l.location,
        "location_text": l.location_text,
        "location_ranges": l.ranges,
        "unit": unit_name(t, l.unit),
    })
}

/// Which locals a `function` filter keeps: a name fragment, or the address a function starts at.
fn function_filter(text: &str) -> Result<(Option<String>, Option<u64>), ToolError> {
    let t = text.trim();
    if t.starts_with("0x") || t.chars().all(|c| c.is_ascii_digit()) && !t.is_empty() {
        return Ok((None, Some(parse_address(t)?)));
    }
    Ok((Some(t.to_lowercase()), None))
}

fn native_dwarf_types_list(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: TypesListParams = parse_params(params)?;
    check_entries(p.max_file_bytes, p.max_entries)?;
    if !(1..=5000).contains(&p.limit) {
        return Err(ToolError::invalid("limit must be 1..=5000"));
    }
    let kind = p.kind.as_deref().map(str::trim).filter(|k| !k.is_empty()).map(str::to_ascii_lowercase);
    if p.function.is_some() && !matches!(kind.as_deref(), Some("local" | "function")) {
        return Err(ToolError::invalid("function applies only with kind local or function"));
    }
    let want_locals = matches!(kind.as_deref(), Some("local" | "function"));
    let (want_types, want_vars, wanted): (bool, bool, Option<Kind>) = match kind.as_deref() {
        None => (true, false, None),
        Some("all") => (true, true, None),
        Some("variable") => (false, true, None),
        Some("local" | "function") => (false, false, None),
        Some(k) => match Kind::parse(k) {
            Some(k) => (true, false, Some(k)),
            None => return Err(ToolError::invalid(format!("kind {k:?} is not one of the listed kinds"))),
        },
    };
    let cp = CompanionParams { pdb: p.pdb.as_deref(), image_base: p.image_base.as_deref(), dwo: p.dwo.as_ref(), sup: p.sup.as_deref() };
    let Loaded { input, types: t, reference, matched_pdb, pdb_search } = read_types(ctx, p.path.as_deref(), p.max_file_bytes, p.max_entries, want_locals, &cp)?;
    let needle = p.contains.as_deref().map(str::to_lowercase);
    let hit = |name: &Option<String>| needle.as_ref().is_none_or(|n| name.as_deref().is_some_and(|s| s.to_lowercase().contains(n.as_str())));
    let default_kinds = [Kind::Struct, Kind::Class, Kind::Union, Kind::Enum, Kind::Base, Kind::Typedef];
    let mut items: Vec<(u8, usize)> = Vec::new();
    if want_types {
        for (i, d) in t.dies.iter().enumerate() {
            let kind_ok = match (wanted, kind.as_deref()) {
                (Some(k), _) => d.kind == k,
                (None, Some("all")) => true,
                _ => default_kinds.contains(&d.kind),
            };
            if kind_ok && (hit(&d.name) || (d.qualified_name.is_some() && hit(&d.qualified_name))) {
                items.push((0, i));
            }
        }
    }
    if kind.as_deref() == Some("function") {
        let (fname, faddr) = match p.function.as_deref() {
            Some(f) => function_filter(f)?,
            None => (None, None),
        };
        for (i, f) in t.functions.iter().enumerate() {
            let fn_ok = match (&fname, faddr) {
                (Some(n), _) => f.name.as_deref().is_some_and(|s| s.to_lowercase().contains(n.as_str())),
                (None, Some(a)) => f.low_pc == Some(a),
                (None, None) => true,
            };
            if fn_ok && hit(&f.name) {
                items.push((3, i));
            }
        }
    }
    if kind.as_deref() == Some("local") {
        let (fname, faddr) = match p.function.as_deref() {
            Some(f) => function_filter(f)?,
            None => (None, None),
        };
        for (i, l) in t.locals.iter().enumerate() {
            let f = t.functions.get(l.function);
            let fn_ok = match (&fname, faddr) {
                (Some(n), _) => f.and_then(|f| f.name.as_deref()).is_some_and(|s| s.to_lowercase().contains(n.as_str())),
                (None, Some(a)) => f.and_then(|f| f.low_pc) == Some(a),
                (None, None) => true,
            };
            if fn_ok && hit(&l.name) {
                items.push((2, i));
            }
        }
    }
    if want_vars {
        for (i, g) in t.globals.iter().enumerate() {
            if hit(&g.name) {
                items.push((1, i));
            }
        }
    }
    let rows: Vec<Value> = items
        .iter()
        .skip(p.offset)
        .take(p.limit)
        .map(|(v, i)| match *v {
            1 => var_row(&t, *i),
            2 => local_row(&t, *i),
            3 => function_row(&t, *i),
            _ => type_row(&t, *i),
        })
        .collect();
    let cov = Coverage::page(rows.len() as u64, items.len() as u64, p.offset as u64);
    let (mut lims, partial_read) = base_limits(&t, p.max_entries, want_locals, reference.as_ref(), &pdb_search);
    if t.has_debug_info() && items.is_empty() {
        lims.push(absence("no_match", "Nothing in the debug data matches the filter."));
    }
    let pdb = t.format == DebugFormat::Pdb;
    let summary = if !t.has_debug_info() {
        "No DWARF debug information in this file.".to_string()
    } else {
        format!(
            "{} matching entr{} ({} types, {} global variables{} read from {}).",
            items.len(),
            if items.len() == 1 { "y" } else { "ies" },
            t.dies.len(),
            t.globals.len(),
            if want_locals { format!(", {} functions and {} locals", t.functions.len(), t.locals.len()) } else { String::new() },
            if pdb { "the PDB".to_string() } else { format!("{} compile unit(s)", t.total_units) }
        )
    };
    let result = json!({
        "path": input.path, "format": if pdb { "pdb" } else { "dwarf" }, "has_dwarf": t.has_debug_info() && !pdb, "sections_found": t.sections_found, "compile_units": t.total_units,
        "type_units": t.type_units, "types_read": t.dies.len(), "variables_read": t.globals.len(), "functions_read": t.functions.len(), "locals_read": t.locals.len(),
        "entries_read": t.dies_read, "matching": items.len(), "entries": rows, "pdb": t.pdb, "pdb_reference": reference,
        "pdb_matched": matched_pdb.as_ref().map(|(path, r)| json!({"path": path, "guid": r.guid, "age": r.age})), "image_base": t.image_base.map(|b| format!("{b:#x}")),
        "skeleton_units": skeleton_rows(&t), "split_units_loaded": t.split_units_loaded, "supplementary_file": t.sup_name, "supplementary_loaded": t.sup_loaded,
    });
    finish(ctx, "native_dwarf_types_list", &input, params_json(&p), result, summary, partial(cov, partial_read), lims)
}

/// A layout's identity apart from entry offsets and units, to tell identical repeated
/// definitions (a header included in every compile unit) from different ones.
fn signature(l: &craft_anything_formats::dwarf_type_layout::TypeLayout) -> String {
    let mut s = format!("{:?}|{:?}|{:?}|{}", l.kind, l.size, l.name, l.incomplete);
    for f in &l.fields {
        s.push_str(&format!(";{:?},{:?},{:?},{:?},{}", f.name, f.offset, f.bit_offset, f.bit_size, f.ty.text));
    }
    for e in &l.enumerators {
        s.push_str(&format!(";{}={}", e.name, e.value));
    }
    s.push_str(&format!("|{:?}|{}", l.dimensions, l.target.as_ref().map_or(String::new(), |t| t.text.clone())));
    s
}

fn native_dwarf_type_show(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: TypeShowParams = parse_params(params)?;
    check_entries(p.max_file_bytes, p.max_entries)?;
    let chosen = [p.name.is_some(), p.die_offset.is_some(), p.address.is_some()].iter().filter(|b| **b).count();
    if chosen != 1 {
        return Err(ToolError::invalid("give exactly one of name, die_offset and address")
            .with_remediation("Use native_dwarf_types_list to find a name or entry offset."));
    }
    let kind = match p.kind.as_deref().map(str::trim).filter(|k| !k.is_empty()) {
        Some(k) => Some(Kind::parse(k).ok_or_else(|| ToolError::invalid(format!("kind {k:?} is not a type kind")))?),
        None => None,
    };
    let die_offset = p.die_offset.as_deref().map(parse_address).transpose()?;
    let address = p.address.as_deref().map(parse_address).transpose()?;
    let cp = CompanionParams { pdb: p.pdb.as_deref(), image_base: p.image_base.as_deref(), dwo: p.dwo.as_ref(), sup: p.sup.as_deref() };
    let Loaded { input, types: t, reference, matched_pdb, pdb_search } = read_types(ctx, p.path.as_deref(), p.max_file_bytes, p.max_entries, false, &cp)?;
    let (mut lims, partial_read) = base_limits(&t, p.max_entries, false, reference.as_ref(), &pdb_search);
    let mut cov_partial = partial_read;

    // What was asked for: the types to show (one entry offset each) and extra result fields.
    let mut extra = serde_json::Map::new();
    let mut shown: Option<u64> = None;
    let mut summary;
    if let Some(off) = die_offset {
        if t.die(off).is_some() {
            shown = Some(off);
            summary = format!("Type entry at {off:#x}.");
        } else {
            summary = format!("No type entry at {off:#x}.");
            lims.push(absence("no_such_entry", "No type, qualifier or pointer entry starts at that offset (a variable or other entry does not count)."));
        }
    } else if let Some(addr) = address {
        let hits = t.globals_at(addr);
        let mut types: Vec<Option<u64>> = hits.iter().map(|(g, _)| g.ty).collect();
        types.dedup();
        if hits.is_empty() {
            summary = format!("No global variable with a fixed address covers {addr:#x}.");
            lims.push(absence(
                "no_variable_at_address",
                "No variable whose location is one fixed address starts at or holds that address. Addresses are the ones recorded in the debug data.",
            ));
        } else {
            let cands: Vec<Value> = hits
                .iter()
                .map(|(g, rel)| json!({"die_offset": format!("{:#x}", g.offset), "name": g.name, "linkage_name": g.linkage_name, "address": format!("{:#x}", g.address), "offset_in_object": rel,
                    "type": g.ty.map(|o| format!("{o:#x}")), "text": t.spell(g.ty), "size": t.size_of(g.ty), "unit": unit_name(&t, g.unit)}))
                .collect();
            extra.insert("variables".into(), Value::Array(cands));
            if hits.len() > 1 && types.len() > 1 {
                summary = format!("{} variables at {addr:#x} with different types; none is chosen.", hits.len());
                cov_partial = true;
                lims.push(Limitation::new(
                    "ambiguous_address",
                    "Several variables match this address with different types (for example one per compile unit). Pick one by die_offset of its type.",
                ));
            } else if let Some((g, rel)) = hits.first() {
                summary = format!(
                    "{} at {:#x}{}: {}.",
                    g.name.as_deref().unwrap_or("<unnamed>"),
                    g.address,
                    if *rel > 0 { format!(" (the address is {rel} bytes inside it)") } else { String::new() },
                    t.spell(g.ty)
                );
                match g.ty {
                    Some(o) if t.die(o).is_some() => shown = Some(o),
                    _ => lims.push(Limitation::new("variable_type_unknown", "The variable's type could not be resolved to a type entry.")),
                }
            } else {
                summary = String::new();
            }
        }
    } else {
        let name = p.name.clone().unwrap_or_default();
        let mut idx = t.find_types(&name, kind);
        if let Some(u) = p.unit.as_deref() {
            let u = u.to_lowercase();
            idx.retain(|i| t.dies.get(*i).and_then(|d| unit_name(&t, d.unit)).is_some_and(|n| n.to_lowercase().contains(&u)));
        }
        let layouts: Vec<_> = idx.iter().filter_map(|i| t.dies.get(*i).and_then(|d| t.layout(d.offset))).collect();
        let mut groups: Vec<(String, Vec<usize>)> = Vec::new();
        for (n, l) in layouts.iter().enumerate() {
            let sig = signature(l);
            match groups.iter_mut().find(|(s, _)| *s == sig) {
                Some((_, v)) => v.push(n),
                None => groups.push((sig, vec![n])),
            }
        }
        let cand = |l: &craft_anything_formats::dwarf_type_layout::TypeLayout| json!({"die_offset": format!("{:#x}", l.die_offset), "kind": l.kind.word(), "size": l.size, "unit": l.unit.as_ref().and_then(|u| u.name.clone()), "incomplete": l.incomplete});
        match groups.len() {
            0 => {
                summary = format!("No type named {name:?} in the debug data.");
                if t.has_debug_info() {
                    lims.push(absence("no_such_type", "No struct, class, union, enum, base or typedef entry has exactly that name."));
                }
            }
            1 => {
                let members = &groups[0].1;
                let first = members.first().copied().unwrap_or(0);
                shown = layouts.get(first).map(|l| l.die_offset);
                summary = format!("{name}: {}.", layouts.get(first).map_or(String::new(), |l| l.text.clone()));
                if members.len() > 1 {
                    extra.insert("defined_in".into(), Value::Array(members.iter().filter_map(|m| layouts.get(*m)).map(cand).collect()));
                    summary.push_str(&format!(" Defined identically in {} compile units.", members.len()));
                }
            }
            n => {
                summary = format!("{n} different definitions are named {name:?}; none is chosen.");
                cov_partial = true;
                lims.push(Limitation::new("ambiguous_name", "The name has several different definitions. Pick one with unit or die_offset."));
                extra.insert("candidates".into(), Value::Array(layouts.iter().map(cand).collect()));
            }
        }
    }

    let pdb = t.format == DebugFormat::Pdb;
    let mut result = json!({"path": input.path, "format": if pdb { "pdb" } else { "dwarf" }, "has_dwarf": t.has_debug_info() && !pdb, "found": shown.is_some(), "pdb_reference": reference,
        "pdb_matched": matched_pdb.as_ref().map(|(path, r)| json!({"path": path, "guid": r.guid, "age": r.age})), "image_base": t.image_base.map(|b| format!("{b:#x}"))});
    if let (Some(off), Some(obj)) = (shown, result.as_object_mut())
        && let Some(l) = t.layout(off)
    {
        {
            if l.items_capped {
                cov_partial = true;
                lims.push(Limitation::new(
                    "items_capped",
                    format!("The type has more than {} members, enumerators or parameters; the rest are not listed.", dwarf_types::MAX_MEMBERS),
                ));
            }
            if l.flexible_array_tail.is_some() {
                lims.push(Limitation::new("flexible_array_tail_unknown", "The last field is an array with no known bound. The debug data does not say whether the source declared a flexible array member, a zero-length array or a trailing array of unknown size."));
            }
            if l.incomplete {
                lims.push(Limitation::new(
                    "incomplete_type",
                    "This entry only declares the type; its definition is in another unit or was not emitted, so size and fields are unknown.",
                ));
            }
            if l.packing == "likely_packed" {
                lims.push(Limitation::new("packing_hint", "Some field is not aligned to its own type's natural alignment, which suggests packing. This is inferred from offsets, not read from source; alignment of 8-byte scalars is assumed 4 on 32-bit targets."));
            }
            obj.insert("type".into(), serde_json::to_value(&l).unwrap_or(Value::Null));
            // For a chain (typedef, pointer, qualifier), the layout of what it finally names.
            if let Some(term) = l.terminal.filter(|o| *o != off)
                && let Some(tl) = t.layout(term)
            {
                obj.insert("resolved_type".into(), serde_json::to_value(&tl).unwrap_or(Value::Null));
            }
            if p.c_declaration {
                let root = l.terminal.filter(|_| !matches!(l.kind, Kind::Typedef)).unwrap_or(off);
                let decl = t.c_declaration(if matches!(l.kind, Kind::Struct | Kind::Class | Kind::Union | Kind::Enum | Kind::Typedef) { off } else { root });
                match decl {
                    Ok(d) => {
                        for w in &d.warnings {
                            lims.push(Limitation::new("c_declaration_simplified", w.clone()));
                        }
                        if d.size_matches == Some(false) || !d.parses {
                            lims.push(Limitation::new(
                                "c_declaration_unchecked",
                                "The generated C text does not parse back to the DWARF size; review it before defining it.",
                            ));
                        }
                        obj.insert("c_declaration".into(), serde_json::to_value(&d).unwrap_or(Value::Null));
                    }
                    Err(e) => {
                        obj.insert("c_declaration".into(), json!({"error": e}));
                    }
                }
            }
        }
    }
    if let Some(obj) = result.as_object_mut() {
        obj.extend(extra);
    }
    let cov = partial(Coverage::complete(1), cov_partial);
    finish(ctx, "native_dwarf_type_show", &input, params_json(&p), result, summary, cov, lims)
}

#[cfg(test)]
mod tests {
    use super::super::native_common::test_support::{call, call_err, engine_with};
    use craft_anything_testkit::elf_static::{self as tk, Sec, Spec};
    use craft_anything_testkit::pdb_static::{CLASS_AGE, CLASS_GUID, IMAGE_BASE, class_pdb, pe_with_codeview};
    use craft_anything_testkit::temp_file;
    use serde_json::json;

    /// `int` and `struct pt { int x; int y; }`, assembled by hand (own work) as DWARF 4.
    fn image() -> Vec<u8> {
        let abbrev = vec![
            1, 0x11, 1, 0x03, 0x08, 0, 0, 2, 0x13, 1, 0x03, 0x08, 0x0b, 0x0b, 0, 0, 3, 0x0d, 0, 0x03, 0x08, 0x49, 0x13, 0x38, 0x0b, 0, 0, 4, 0x24, 0, 0x03,
            0x08, 0x0b, 0x0b, 0x3e, 0x0b, 0, 0, 0,
        ];
        let mut body = vec![4, 0, 0, 0, 0, 0, 8];
        body.extend_from_slice(&[1, b't', 0]);
        body.extend_from_slice(&[4, b'i', b'n', b't', 0, 4, 5]);
        body.extend_from_slice(&[2, b'p', b't', 0, 8]);
        body.extend_from_slice(&[3, b'x', 0, 14, 0, 0, 0, 0]);
        body.extend_from_slice(&[3, b'y', 0, 14, 0, 0, 0, 4]);
        body.extend_from_slice(&[0, 0]);
        let mut info = (body.len() as u32).to_le_bytes().to_vec();
        info.extend(body);
        let mut spec = Spec::new(3, 62);
        spec.add(Sec::new(".debug_abbrev", tk::SHT_PROGBITS, abbrev).not_alloc());
        spec.add(Sec::new(".debug_info", tk::SHT_PROGBITS, info).not_alloc());
        tk::build(&spec)
    }

    #[test]
    fn list_and_show_find_a_struct_and_say_when_there_is_no_dwarf() {
        let e = engine_with("dbg.elf", &image());
        let l = call(&e, "native_dwarf_types_list", json!({"contains": "P"}));
        assert_eq!(l["result"]["matching"], 1);
        let r = call(&e, "native_dwarf_type_show", json!({"name": "struct pt", "c_declaration": true}));
        assert_eq!(r["result"]["found"], true);
        let fields = r["result"]["type"]["fields"].as_array().unwrap();
        assert_eq!(fields.len(), 2);
        assert!(fields[1]["offset"].as_u64() > fields[0]["offset"].as_u64());
        assert_eq!(r["result"]["c_declaration"]["size_matches"], true);
        assert!(r["limitations"].as_array().unwrap().iter().any(|l| l["code"] == "dwarf_only"));
        let missing = call(&e, "native_dwarf_type_show", json!({"name": "nothing_here"}));
        assert_eq!(missing["result"]["found"], false);
        assert!(call_err(&e, "native_dwarf_type_show", json!({})).message.contains("exactly one"));

        let mut plain = Spec::new(3, 62);
        plain.add(Sec::new(".text", tk::SHT_PROGBITS, vec![0x90]));
        let e = engine_with("stripped.elf", &tk::build(&plain));
        let l = call(&e, "native_dwarf_types_list", json!({}));
        assert_eq!(l["result"]["has_dwarf"], false);
        assert!(l["limitations"].as_array().unwrap().iter().any(|l| l["code"] == "no_dwarf"));
        let e = engine_with("junk.bin", b"plain text here");
        assert!(!call_err(&e, "native_dwarf_types_list", json!({})).message.is_empty());
    }

    #[test]
    fn a_pe_files_pdb_is_found_beside_it_only_when_it_matches_and_may_be_read() {
        let place = |age: u32| {
            let dir = crate::testing::temp_dir();
            std::fs::write(dir.join("game.exe"), pe_with_codeview(CLASS_GUID, age)).unwrap();
            std::fs::write(dir.join("game.pdb"), class_pdb()).unwrap();
            dir
        };
        let not_opened = |l: &serde_json::Value| {
            l["limitations"].as_array().unwrap().iter().find(|l| l["code"] == "pdb_not_opened").map(|l| l["message"].as_str().unwrap().to_string())
        };
        let e = engine_with("other.bin", b"x");
        let dir = place(CLASS_AGE);
        let l = call(&e, "native_dwarf_types_list", json!({"path": dir.join("game.exe")}));
        assert_eq!(l["result"]["format"], "pdb", "{l}");
        assert!(l["result"]["pdb_matched"]["path"].as_str().unwrap().ends_with("game.pdb"));
        assert!(not_opened(&l).is_none());
        // A PDB from another build of it is left alone, and said so.
        let stale = place(CLASS_AGE + 1);
        let l = call(&e, "native_dwarf_types_list", json!({"path": stale.join("game.exe")}));
        assert!(l["result"]["pdb_matched"].is_null());
        assert!(not_opened(&l).unwrap().contains("does not belong"), "{l}");
        // Under automation roots, a PDB the agent may not read is not opened.
        let roots = crate::automation_roots::AutomationRoots::new(&[dir.join("game.exe")], std::slice::from_ref(&stale)).unwrap();
        e.session().ext.insert(std::sync::Arc::new(roots));
        let l = call(&e, "native_dwarf_types_list", json!({"path": dir.join("game.exe")}));
        assert!(l["result"]["pdb_matched"].is_null());
        assert!(not_opened(&l).unwrap().contains("outside the folders"), "{l}");
    }

    #[test]
    fn a_pdb_file_lists_types_globals_and_locals_and_says_what_it_is() {
        let e = engine_with("game.pdb", &craft_anything_testkit::pdb_static::game_pdb());
        let l = call(&e, "native_dwarf_types_list", json!({"contains": "Vec2"}));
        assert_eq!(l["result"]["format"], "pdb");
        assert!(l["result"]["matching"].as_u64() >= Some(1));
        assert!(l["limitations"].as_array().unwrap().iter().any(|l| l["code"] == "pdb_only"));
        let r = call(&e, "native_dwarf_type_show", json!({"name": "game::Vec2", "c_declaration": true}));
        assert_eq!(r["result"]["found"], true);
        assert_eq!(r["result"]["type"]["fields"].as_array().unwrap().len(), 2);
        assert_eq!(r["result"]["c_declaration"]["size_matches"], true);
        // A global found by its relative virtual address gives its type.
        let a = call(&e, "native_dwarf_type_show", json!({"address": "0x1020"}));
        assert_eq!(a["result"]["found"], true);
        assert_eq!(a["result"]["variables"][0]["name"], "game::origin");
        // Locals only on request, per function, with their location kind.
        let loc = call(&e, "native_dwarf_types_list", json!({"kind": "local", "function": "add"}));
        let rows = loc["result"]["entries"].as_array().unwrap();
        assert!(rows.len() >= 3);
        assert!(rows.iter().any(|r| r["name"] == "a" && r["parameter"] == true && r["location"]["kind"] == "frame_offset"));
        assert!(rows.iter().any(|r| r["name"] == "tmp" && r["location"]["kind"] == "location_list"));
        let none = call(&e, "native_dwarf_types_list", json!({"kind": "local", "function": "no_such_function"}));
        assert_eq!(none["result"]["matching"], 0);
        assert!(call_err(&e, "native_dwarf_types_list", json!({"function": "add"})).message.contains("kind local"));
        // The default listing never mixes locals in.
        let all = call(&e, "native_dwarf_types_list", json!({"kind": "all", "limit": 5000}));
        assert!(all["result"]["entries"].as_array().unwrap().iter().all(|r| r["kind"] != "local"));
    }

    #[test]
    fn a_pe_file_says_where_its_pdb_is_without_opening_it() {
        let e = engine_with("game.exe", &pe_with_codeview(CLASS_GUID, CLASS_AGE));
        let l = call(&e, "native_dwarf_types_list", json!({}));
        let r = &l["result"]["pdb_reference"];
        assert_eq!(r["age"], 3);
        assert!(r["path"].as_str().unwrap().ends_with("game.pdb"));
        assert!(r["guid"].as_str().unwrap().starts_with("33221100-5544-7766-8899-aabbccddeeff"));
        assert_eq!(l["result"]["has_dwarf"], false);
        assert!(l["limitations"].as_array().unwrap().iter().any(|l| l["code"] == "pdb_not_opened"));
    }

    #[test]
    fn a_pe_file_with_its_pdb_reads_virtual_addresses_and_refuses_a_pdb_from_another_build() {
        let pdb = temp_file("class_game.pdb", &class_pdb());
        let pdb = pdb.to_string_lossy().into_owned();
        let e = engine_with("game.exe", &pe_with_codeview(CLASS_GUID, CLASS_AGE));
        // The PDB alone gives relative addresses; with the PE they become virtual ones.
        let rel = call(&e, "native_dwarf_type_show", json!({"path": pdb, "address": "0x1020"}));
        assert_eq!(rel["result"]["found"], true);
        let va_addr = format!("{:#x}", IMAGE_BASE + 0x1020);
        let va = call(&e, "native_dwarf_type_show", json!({"pdb": pdb, "address": va_addr}));
        assert_eq!(va["result"]["found"], true);
        assert_eq!(va["result"]["variables"][0]["name"], "game::counter");
        assert_eq!(va["result"]["image_base"], format!("{IMAGE_BASE:#x}"));
        assert!(va["result"]["pdb_matched"]["path"].as_str().unwrap().ends_with("class_game.pdb"));
        assert!(!va["limitations"].as_array().unwrap().iter().any(|l| l["code"] == "pdb_not_opened"));
        // The relative address no longer answers once the base is applied.
        let miss = call(&e, "native_dwarf_type_show", json!({"pdb": pdb, "address": "0x1020"}));
        assert_eq!(miss["result"]["found"], false);
        // An explicit image base works on the PDB alone.
        let by_hand = call(&e, "native_dwarf_type_show", json!({"path": pdb, "image_base": "0x400000", "address": "0x401020"}));
        assert_eq!(by_hand["result"]["found"], true);
        // Functions and locals carry the same base and a readable location.
        let loc = call(&e, "native_dwarf_types_list", json!({"pdb": pdb, "kind": "local", "function": "compute"}));
        let rows = loc["result"]["entries"].as_array().unwrap();
        assert!(rows.iter().any(|r| r["name"] == "acc" && r["location_text"] == "[rbp-0x14]"));
        let moved = rows.iter().find(|r| r["name"] == "moved").unwrap();
        assert!(moved["location_ranges"].as_array().unwrap().len() == 2);
        let funcs = call(&e, "native_dwarf_types_list", json!({"pdb": pdb, "kind": "function"}));
        let f = &funcs["result"]["entries"][0];
        assert_eq!(f["text"], "int (int)");
        assert!(f["id"].is_string());
        assert!(u64::from_str_radix(f["address"].as_str().unwrap().trim_start_matches("0x"), 16).unwrap() > IMAGE_BASE);

        // A PDB of another build, or a file that is not a PE, is refused with the reason.
        let other = engine_with("other.exe", &pe_with_codeview([7; 16], CLASS_AGE));
        let err = call_err(&other, "native_dwarf_types_list", json!({"pdb": pdb}));
        assert!(err.message.contains("does not belong"), "{}", err.message);
        let aged = engine_with("aged.exe", &pe_with_codeview(CLASS_GUID, CLASS_AGE + 1));
        assert!(call_err(&aged, "native_dwarf_types_list", json!({"pdb": pdb})).message.contains("does not belong"));
        assert!(call_err(&e, "native_dwarf_types_list", json!({"path": pdb, "pdb": pdb})).message.contains("CodeView"));
        assert!(call_err(&e, "native_dwarf_types_list", json!({"pdb": "relative.pdb"})).message.contains("absolute"));
    }

    /// A skeleton unit (DWARF 4, GNU split layout) that names `t.dwo`, and the `.dwo` that holds
    /// `struct pt { }` of 8 bytes, with the same id (own work, assembled by hand).
    fn split_pair() -> (Vec<u8>, Vec<u8>) {
        let id = 0x0102_0304_0506_0708u64.to_le_bytes();
        let unit = |abbrev: Vec<u8>, body: Vec<u8>, abbrev_sec: &str, info_sec: &str| {
            let mut info = Vec::new();
            let mut rest = vec![4, 0, 0, 0, 0, 0, 8];
            rest.extend(body);
            info.extend_from_slice(&(rest.len() as u32).to_le_bytes());
            info.extend(rest);
            let mut spec = Spec::new(3, 62);
            spec.add(Sec::new(abbrev_sec, tk::SHT_PROGBITS, abbrev).not_alloc());
            spec.add(Sec::new(info_sec, tk::SHT_PROGBITS, info).not_alloc());
            tk::build(&spec)
        };
        // Skeleton: DW_TAG_compile_unit, no children, DW_AT_name, GNU_dwo_name, GNU_dwo_id.
        let skel_abbrev = vec![1, 0x11, 0, 0x03, 0x08, 0xb0, 0x42, 0x08, 0xb1, 0x42, 0x07, 0, 0, 0];
        let mut skel = vec![1, b't', 0];
        skel.extend_from_slice(b"t.dwo\0");
        skel.extend_from_slice(&id);
        // Split unit: compile unit with GNU_dwo_id holding struct pt.
        let dwo_abbrev = vec![1, 0x11, 1, 0xb1, 0x42, 0x07, 0, 0, 2, 0x13, 0, 0x03, 0x08, 0x0b, 0x0b, 0, 0, 0];
        let mut dwo = vec![1];
        dwo.extend_from_slice(&id);
        dwo.extend_from_slice(&[2, b'p', b't', 0, 8, 0]);
        (unit(skel_abbrev, skel, ".debug_abbrev", ".debug_info"), unit(dwo_abbrev, dwo, ".debug_abbrev.dwo", ".debug_info.dwo"))
    }

    #[test]
    fn split_files_complete_a_skeleton_and_the_result_says_what_is_missing_without_them() {
        let (main, dwo) = split_pair();
        let dwo_path = temp_file("t_split.dwo", &dwo).to_string_lossy().into_owned();
        let e = engine_with("t_main.elf", &main);
        let alone = call(&e, "native_dwarf_types_list", json!({"kind": "struct"}));
        assert_eq!(alone["result"]["matching"], 0);
        assert_eq!(alone["result"]["skeleton_units"][0]["dwo_name"], "t.dwo");
        assert!(alone["limitations"].as_array().unwrap().iter().any(|l| l["code"] == "split_units_missing"));
        assert_eq!(alone["coverage"]["status"], "partial");
        for dwo_param in [json!(dwo_path), json!([dwo_path])] {
            let with = call(&e, "native_dwarf_types_list", json!({"kind": "struct", "dwo": dwo_param}));
            assert_eq!(with["result"]["matching"], 1);
            assert_eq!(with["result"]["skeleton_units"][0]["split_loaded"], true);
            assert!(!with["limitations"].as_array().unwrap().iter().any(|l| l["code"] == "split_units_missing"));
        }
        let shown = call(&e, "native_dwarf_type_show", json!({"name": "pt", "dwo": dwo_path}));
        assert_eq!(shown["result"]["type"]["size"], 8);
        // An image base means nothing for DWARF; a missing split file is an error, not a silent skip.
        assert!(call_err(&e, "native_dwarf_types_list", json!({"image_base": "0x1000"})).message.contains("PDB"));
        assert!(call_err(&e, "native_dwarf_types_list", json!({"dwo": "/no/such/file.dwo"})).message.len() > 5);
    }
}
