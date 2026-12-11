//! Recovered type layouts from DWARF debug information: list the types and global variables a
//! program's debug data names, and show one type (by exact name, entry offset or the address of a
//! global variable) with its size, fields, bit-fields, enumerators, array dimensions and the
//! wrapper chain behind each field. Read-only: nothing is stored unless the user passes the
//! optional C declaration text to `native_c_types_define` themselves.

use super::elf_static_tools::{absence, finish, parse_address, partial, refuse};
use super::native_common::{params_json, spec};
use super::static_input::{self};
use crate::tool::{Ctx, Effects, Requires, ToolOutput, ToolSpec, Toolset, parse_params, schema_of};
use craft_anything_evidence::{Coverage, Limitation, ToolError};
use craft_anything_formats::dwarf_types::{self, DwarfTypes, Kind, Limits};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub fn specs() -> Vec<ToolSpec> {
    let e = Effects::EVIDENCE | Effects::CARRIES_TARGET_CONTENT;
    let f = Toolset::Formats;
    vec![
        spec(
            "native_dwarf_types_list",
            "Types in DWARF debug data",
            "List the types and global variables named by the DWARF debug information of an ELF, Mach-O (a separate .dSYM file may be given as the path) or PE file (DWARF 2 to 5): entry offset, kind, name, size, compile unit, and for variables the fixed address and type. Optional name filter (contains, case-insensitive) and kind filter: struct, class, union, enum, base, typedef, pointer, reference, rvalue_reference, const, volatile, restrict, atomic, array, subroutine, variable (global variables with a fixed address), or all; the default is the named kinds struct, class, union, enum, base and typedef. Paged. Only DWARF is read: PDB files and other debug formats are not. Reading is capped (max_entries debug entries) and the result says when a cap was hit. Types declared inside function bodies are read; local variables are not.",
            "See which data structures and global variables a program with debug information defines.",
            f,
            e,
            Requires::Nothing,
            schema_of::<TypesListParams>,
            native_dwarf_types_list,
        ),
        spec(
            "native_dwarf_type_show",
            "Show a type from DWARF debug data",
            "Show one type recovered from DWARF debug information, chosen by exact name (`foo`, or `struct foo`, `union foo`, `enum foo`, or a C++ name with its namespaces and enclosing records such as `game::Player`), by debug-entry offset (die_offset, from native_dwarf_types_list), or by the address of a global variable (the type of the data object that starts there, or the one that holds the address, with the offset inside it). Returns size, alignment when known, a packing hint (natural, likely_packed or unknown, from member offsets), fields with byte offsets, bit-fields with bit offset and size, enumerator values, array dimensions, the typedef/pointer/const/volatile chain and the entry offset of each child type. Source-level authority (macros, pragma pack, attributes) and whether a trailing array is a flexible array member are marked unknown. A name defined identically in several compile units is shown once with the units listed; a name with different definitions lists every candidate with its unit and offset instead (narrow with unit or die_offset). With c_declaration=true it also returns C declaration text for the type and what it holds by value, parsed back with this app's C reader and size-checked; it stores nothing: pass the text to native_c_types_define to keep it. Only DWARF is read, not PDB.",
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
    /// struct, class, union, enum, base, typedef, pointer, reference, rvalue_reference, const, volatile, restrict, atomic, array, subroutine, variable or all.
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

fn read_types(ctx: &mut Ctx<'_>, path: Option<&str>, max_file: u64, max_entries: usize) -> Result<(static_input::Input, DwarfTypes), ToolError> {
    let input = static_input::load(ctx, path, max_file)?;
    let t = dwarf_types::read(&input.bytes, Limits { max_dies: max_entries }).map_err(|e| refuse(e, "an ELF, Mach-O or PE file with DWARF"))?;
    Ok((input, t))
}

/// Limitations every result carries, plus what the read hit.
fn base_limits(t: &DwarfTypes, max_entries: usize) -> (Vec<Limitation>, bool) {
    let mut lims = vec![Limitation::new(
        "dwarf_only",
        "Only DWARF debug information is read; PDB files and other debug formats are not. DWARF records what the compiler laid out, so source-level authority (macros, pragma pack, attributes) is unknown.",
    )];
    let mut partial = false;
    if !t.has_debug_info() {
        lims.push(absence("no_dwarf", "No .debug_info section was found, so there is no DWARF to read. A stripped program, or one with a PDB or a separate debug file (see native_debug_link_show), has none here."));
    } else if t.total_units == 0 {
        lims.push(absence("no_units", "The .debug_info section holds no compile units."));
    }
    if t.relocatable_object {
        lims.push(Limitation::new(
            "relocations_not_applied",
            "A relocatable object: debug sections carry unapplied relocations, so references, string offsets and variable addresses may be placeholders.",
        ));
    }
    if t.die_cap_hit {
        partial = true;
        lims.push(Limitation::new("entry_cap", format!("Stopped after max_entries={max_entries} debug entries; later entries and units were not read.")));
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
        lims.push(Limitation::new("dwarf_parse", w.clone()));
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

fn native_dwarf_types_list(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: TypesListParams = parse_params(params)?;
    check_entries(p.max_file_bytes, p.max_entries)?;
    if !(1..=5000).contains(&p.limit) {
        return Err(ToolError::invalid("limit must be 1..=5000"));
    }
    let kind = p.kind.as_deref().map(str::trim).filter(|k| !k.is_empty()).map(str::to_ascii_lowercase);
    let (want_types, want_vars, wanted): (bool, bool, Option<Kind>) = match kind.as_deref() {
        None => (true, false, None),
        Some("all") => (true, true, None),
        Some("variable") => (false, true, None),
        Some(k) => match Kind::parse(k) {
            Some(k) => (true, false, Some(k)),
            None => return Err(ToolError::invalid(format!("kind {k:?} is not one of the listed kinds"))),
        },
    };
    let (input, t) = read_types(ctx, p.path.as_deref(), p.max_file_bytes, p.max_entries)?;
    let needle = p.contains.as_deref().map(str::to_lowercase);
    let hit = |name: &Option<String>| needle.as_ref().is_none_or(|n| name.as_deref().is_some_and(|s| s.to_lowercase().contains(n.as_str())));
    let default_kinds = [Kind::Struct, Kind::Class, Kind::Union, Kind::Enum, Kind::Base, Kind::Typedef];
    let mut items: Vec<(bool, usize)> = Vec::new();
    if want_types {
        for (i, d) in t.dies.iter().enumerate() {
            let kind_ok = match (wanted, kind.as_deref()) {
                (Some(k), _) => d.kind == k,
                (None, Some("all")) => true,
                _ => default_kinds.contains(&d.kind),
            };
            if kind_ok && (hit(&d.name) || (d.qualified_name.is_some() && hit(&d.qualified_name))) {
                items.push((false, i));
            }
        }
    }
    if want_vars {
        for (i, g) in t.globals.iter().enumerate() {
            if hit(&g.name) {
                items.push((true, i));
            }
        }
    }
    let rows: Vec<Value> = items.iter().skip(p.offset).take(p.limit).map(|(v, i)| if *v { var_row(&t, *i) } else { type_row(&t, *i) }).collect();
    let cov = Coverage::page(rows.len() as u64, items.len() as u64, p.offset as u64);
    let (mut lims, partial_read) = base_limits(&t, p.max_entries);
    if t.has_debug_info() && items.is_empty() {
        lims.push(absence("no_match", "Nothing in the DWARF data matches the filter."));
    }
    let summary = if !t.has_debug_info() {
        "No DWARF debug information in this file.".to_string()
    } else {
        format!(
            "{} matching entr{} ({} types and {} global variables read from {} compile unit(s)).",
            items.len(),
            if items.len() == 1 { "y" } else { "ies" },
            t.dies.len(),
            t.globals.len(),
            t.total_units
        )
    };
    let result = json!({
        "path": input.path, "has_dwarf": t.has_debug_info(), "sections_found": t.sections_found, "compile_units": t.total_units,
        "types_read": t.dies.len(), "variables_read": t.globals.len(), "entries_read": t.dies_read, "matching": items.len(), "entries": rows,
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
    let (input, t) = read_types(ctx, p.path.as_deref(), p.max_file_bytes, p.max_entries)?;
    let (mut lims, partial_read) = base_limits(&t, p.max_entries);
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
                summary = format!("No type named {name:?} in the DWARF data.");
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

    let mut result = json!({"path": input.path, "has_dwarf": t.has_debug_info(), "found": shown.is_some()});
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
}
