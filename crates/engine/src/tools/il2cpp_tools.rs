//! A Unity IL2CPP game's `global-metadata.dat`: the assembly, type and method names and string
//! literals its C# had before it was compiled to native code. Only this file is read; nothing runs.

use super::native_common::{DEFAULT_LIMIT, MAX_LIMIT, params_json, spec};
use super::static_input::{Input, builder, format_err, load_path};
use super::unity_web_tools::{self, is_data_name, is_wasm_name};
use crate::target::Target;
use crate::tool::{Ctx, Effects, Requires, ToolOutput, ToolSpec, Toolset, parse_params, schema_of};
use craft_anything_evidence::{Authority, Confidence, Coverage, ErrorCode, Limitation, Location, ToolError};
use craft_anything_formats::entropy;
use craft_anything_formats::il2cpp::{self, Metadata, Reading};
use craft_anything_formats::il2cpp_link::{self, Link, LinkError, Slot};
use craft_anything_formats::unity_web::{self, WebData};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{HashSet, VecDeque};
use std::path::{Path, PathBuf};

const FILE_NAME: &str = "global-metadata.dat";
/// Largest metadata file read (the largest games' are a few hundred MiB at most).
const MAX_FILE: u64 = 2 << 30;
/// How deep and how many entries are looked at when finding the file in a game's folder.
const MAX_DEPTH: usize = 8;
const MAX_ENTRIES: usize = 50_000;
/// How much of one string literal a row shows.
const MAX_LITERAL: usize = 4096;
/// How many rows are checked between looks at the cancel button.
const CANCEL_EVERY: usize = 4096;

pub fn specs() -> Vec<ToolSpec> {
    vec![spec(
        "game_unity_code_names_show",
        "Read a Unity game's IL2CPP metadata",
        "Read a Unity IL2CPP global-metadata.dat (path: the file, a game's folder, where it's found under *_Data/il2cpp_data/Metadata or Data/il2cpp_data/Metadata, or a Unity WebGL build: its *.data or *.data.unityweb file or its Build folder, where the metadata is taken out of the build's UnityWebData1.0 container; the file may be uncompressed, gzip or brotli): the metadata version, its assemblies (images) and how many types, methods, fields and string literals it names. view picks a list to page: images, types (namespace, name, assembly, method and field counts), methods (name, declaring type, parameter count) strings (the string literals, each shown up to 4096 bytes) or generics (each generic type or method with its type parameters, for versions 24 to 31 and for the second version 39 layout, checked for consistency; the first version 39 layout's generic parameter record isn't measured, so it says so; the generic instances a game uses are in its native program, not here); contains keeps rows holding that text (any case). Versions 24 (its later 264-byte-header form), 27, 29, 31 and 39 are read, each only after the file proves it fits; other versions give their header and say so. A version 39 image has no token shown (null). Many games change or encrypt this file: that's stated plainly and nothing is decrypted or guessed. With program (absolute path of the game's GameAssembly.dll, libil2cpp.so, the Mach-O inside UnityFramework, or a WebGL build's *.wasm, *.wasm.unityweb or *.wasm.code.unityweb; 64-bit little-endian native programs and WebAssembly; for a WebGL path the program is found beside the data file when not given) the metadata is linked to the native code: the program is searched for IL2CPP's code generation module table (a count equal to the assemblies, each module named as one of them) and each method's native address is read from its assembly's table by token row. Views: addresses (every method with its native address; a zero slot is listed as having no body, shared addresses keep every method) and generic_instances (versions 27, 29, 31 and 39: generic method instances with their type arguments and addresses; version 24 in a native program says plainly it isn't read, as no native version 24 game was measured; native version 39 was measured on one game only). Addresses work for metadata 24 (24.2 and later programs), 27, 29, 31 and 39. In a WebAssembly program a method's address is a function table index: its row gives table_index, function_index and function_name (the module's own name for it, when it has a name section; none of the measured builds did) and the link reports how the functions' parameter counts agree with the methods'. Generic instances are read in WebAssembly programs for metadata 29 and 39 and for 24, only where the build keeps its registrations in its data (some builds fill them in when they start or fold them into code; that is said, nothing is guessed); 27 and 31 say they weren't measured. Builds made by Unity 2019 or earlier keep one function table per signature: a slot there is an index inside its signature's part of the table. Each method's wasm signature is derived from its C# types and placed through the module's own dynCall_ exports (webassembly.per_signature_resolution says how many agreed); a slot is given a function (body wasm_function, with signature_slot) only where that function's own types equal the derived signature, and otherwise stays body wasm_indirect (it has a body, which function isn't told). Generic instances of those builds stay wasm_indirect. A type argument that is itself a generic instance is named in full, nested (a class that lists itself is shown as ?). Builds that fold their registrations into code (all version 31 and about half of the version 39 builds measured) have no generic instances to read, and say so. Pointers are read as stored, plus ELF RELATIVE and packed (RELR) relocations, and Mach-O chained fixups in the formats DYLD_CHAINED_PTR_64, _64_OFFSET, _ARM64E and _ARM64E_USERLAND (binds, imports from other libraries, read as not mapped; any other format is refused by name). A program that doesn't match gives a plain \"couldn't link\" reason and no guess. Without program only names are given.",
        "See the names of the code inside a Unity game built with IL2CPP, even though the code itself is compiled.",
        Toolset::Formats,
        Effects::EVIDENCE | Effects::CARRIES_TARGET_CONTENT,
        Requires::Nothing,
        schema_of::<MetadataParams>,
        game_unity_code_names_show,
    )]
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum View {
    /// Counts and the first page of images.
    #[default]
    Summary,
    Images,
    Types,
    Methods,
    Strings,
    /// Generic types and methods with their type parameters (not the instances a game uses).
    Generics,
    /// Every method with its native address (needs program).
    Addresses,
    /// Generic method instances with their native addresses (needs program).
    GenericInstances,
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MetadataParams {
    /// Absolute path of global-metadata.dat, of a game's folder to find it in, of a Unity WebGL build's data file (*.data, *.data.unityweb), or of a WebGL build folder.
    pub path: String,
    /// What to list: summary (the default), images, types, methods, strings, generics, addresses or generic_instances.
    #[serde(default)]
    pub view: View,
    /// Keep only rows holding this text (any case).
    #[serde(default)]
    pub contains: Option<String>,
    /// Absolute path of the game's native program (GameAssembly.dll, libil2cpp.so, the UnityFramework Mach-O, or a WebGL build's *.wasm, *.wasm.unityweb or *.wasm.code.unityweb) to link the metadata to. For a WebGL path it's found beside the data file when not given.
    #[serde(default)]
    pub program: Option<String>,
    /// First matching row of the page.
    #[serde(default)]
    pub offset: usize,
    /// Rows per page.
    #[serde(default = "default_limit")]
    pub limit: usize,
}

fn default_limit() -> usize {
    DEFAULT_LIMIT
}

/// Where the metadata is: a file of its own, or a member of a Unity WebGL build's data file.
enum Located {
    Metadata(PathBuf),
    /// The build's data file and, when the folder had one, its WebAssembly program.
    Web(PathBuf, Option<PathBuf>),
}

/// The metadata for `raw`: itself, the nearest one under a folder (with any others found), or the
/// data file of a WebGL build.
fn locate(raw: &str) -> Result<(Located, Vec<String>), ToolError> {
    let path = PathBuf::from(raw);
    if !path.is_absolute() {
        return Err(ToolError::invalid(format!("{raw:?} is not an absolute path"))
            .with_remediation("Pass the full path of global-metadata.dat, the game's folder, or a WebGL build's data file or folder."));
    }
    if !path.is_dir() {
        let name = path.file_name().map(|n| n.to_string_lossy().to_lowercase()).unwrap_or_default();
        return Ok(if is_data_name(&name) {
            let wasm = unity_web_tools::wasm_beside(&path);
            (Located::Web(path, wasm), Vec::new())
        } else {
            (Located::Metadata(path), Vec::new())
        });
    }
    let found = find_in(&path);
    let mut found = found.into_iter();
    let Some(first) = found.next() else {
        if let Some(build) = unity_web_tools::find_build(&path) {
            return Ok((Located::Web(build.data, build.wasm), Vec::new()));
        }
        return Err(ToolError::new(ErrorCode::NotFound, format!("There's no {FILE_NAME} under {raw}."))
            .with_remediation("A Unity game built with IL2CPP keeps it in <Game>_Data/il2cpp_data/Metadata (a WebGL build keeps it inside its *.data file: pass the Build folder). A game built with Mono has its code in Managed/ instead: try managed_assembly_show on Assembly-CSharp.dll."));
    };
    Ok((Located::Metadata(first), found.map(|p| p.display().to_string()).collect()))
}

/// The metadata member of a WebGL build's data file, as an input, with where it came from.
fn open_web(data: &Path) -> Result<(Input, Value), ToolError> {
    let (unwrapped, _) = unity_web_tools::read_unwrapped(data)?;
    let web = WebData::parse(&unwrapped.bytes).map_err(|e| format_err(e, "a UnityWebData1.0 container"))?;
    let member = web.find(FILE_NAME).ok_or_else(|| {
        ToolError::new(ErrorCode::NotFound, format!("The data file holds {} members but no {FILE_NAME}.", web.members.len()))
            .with_remediation("game_unity_web_data_list shows what it holds. A build made without IL2CPP has no metadata file.")
    })?;
    let bytes = web.bytes(&unwrapped.bytes, member).ok_or_else(|| ToolError::unsupported("the metadata member lies outside the data file"))?;
    let source = json!({"container": data.display().to_string(), "wrapping": unwrapped.wrapping.name(), "member": member.name, "member_size": member.size});
    let t = Target::from_bytes(data.to_path_buf(), FILE_NAME.to_string(), bytes.to_vec());
    Ok((Input { bytes: t.bytes.clone(), subject: t.subject(), path: data.to_path_buf(), name: FILE_NAME.to_string(), kind: t.kind }, source))
}

/// Every metadata file under `root`, nearest first. Bounded, and symbolic links aren't followed.
fn find_in(root: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let (mut seen, mut queue) = (0usize, VecDeque::from([(root.to_path_buf(), 0usize)]));
    while let Some((dir, depth)) = queue.pop_front() {
        for entry in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
            seen += 1;
            if seen > MAX_ENTRIES {
                return found;
            }
            let Ok(kind) = entry.file_type() else { continue };
            if kind.is_dir() && depth < MAX_DEPTH {
                queue.push_back((entry.path(), depth + 1));
            } else if kind.is_file() && entry.file_name().to_string_lossy().eq_ignore_ascii_case(FILE_NAME) {
                found.push(entry.path());
            }
        }
    }
    found
}

/// The rows of one view that hold the filter, as a page, and how many matched.
fn rows<T: Serialize>(
    ctx: &Ctx<'_>,
    total: usize,
    row: impl Fn(usize) -> Option<T>,
    text: impl Fn(&T) -> String,
    p: &MetadataParams,
) -> Result<(Vec<Value>, usize), ToolError> {
    let needle = p.contains.as_deref().map(str::to_lowercase).filter(|c| !c.is_empty());
    let limit = p.limit.clamp(1, MAX_LIMIT);
    let as_json = |item: &T| serde_json::to_value(item).unwrap_or(Value::Null);
    // Without a filter every row matches, so only the page's rows are read.
    let Some(needle) = needle else {
        let page = (p.offset..total).take(limit).filter_map(&row).map(|item| as_json(&item)).collect();
        return Ok((page, total));
    };
    let (mut page, mut matching) = (Vec::new(), 0usize);
    for i in 0..total {
        if i.is_multiple_of(CANCEL_EVERY) {
            ctx.cancel.check()?;
        }
        let Some(item) = row(i) else { continue };
        if !text(&item).to_lowercase().contains(&needle) {
            continue;
        }
        if matching >= p.offset && page.len() < limit {
            page.push(as_json(&item));
        }
        matching += 1;
    }
    Ok((page, matching))
}

/// One view's page of rows and how many matched.
fn view_rows(ctx: &Ctx<'_>, m: &Metadata<'_>, link: Option<&Link>, p: &MetadataParams) -> Result<(Vec<Value>, usize), ToolError> {
    match p.view {
        View::Summary | View::Images => rows(ctx, m.image_count(), |i| m.image(i), |im| im.name.clone(), p),
        View::Types => rows(
            ctx,
            m.type_count(),
            |i| {
                m.type_def(i).map(|t| {
                    json!({
                        "index": t.index,
                        "full_name": t.full_name(),
                        "namespace": t.namespace,
                        "name": t.name,
                        "image": m.image_of(i).map(|im| im.name),
                        "method_count": t.method_count,
                        "first_method": (t.method_count > 0).then_some(t.method_start),
                        "field_count": t.field_count,
                        "flags": t.flags,
                        "token": t.token,
                    })
                })
            },
            |v| v["full_name"].as_str().unwrap_or_default().to_string(),
            p,
        ),
        View::Methods => rows(
            ctx,
            m.method_count(),
            |i| {
                m.method(i).map(|method| {
                    let owner = usize::try_from(method.type_index).ok().and_then(|t| m.type_def(t)).map(|t| t.full_name());
                    json!({
                        "index": method.index,
                        "name": method.name,
                        "type": owner,
                        "type_index": method.type_index,
                        "parameter_count": method.parameter_count,
                        "flags": method.flags,
                        "token": method.token,
                    })
                })
            },
            |v| format!("{} {}", v["type"].as_str().unwrap_or_default(), v["name"].as_str().unwrap_or_default()),
            p,
        ),
        View::Strings => rows(ctx, m.literal_count(), |i| m.literal(i, MAX_LITERAL), |l| l.text.clone(), p),
        View::Generics => {
            let containers = m.generic_containers().map_err(|why| {
                ToolError::unsupported(format!("The generic tables of this file can't be read: {why}."))
                    .with_remediation("Use view types or methods; generic instances are in the game's native program, not this file.")
            })?;
            rows(
                ctx,
                containers.len(),
                |i| containers.get(i).map(|c| json!(c)),
                |v| {
                    format!(
                        "{} {}",
                        v["owner_name"].as_str().unwrap_or_default(),
                        v["parameters"].as_array().map(|a| a.iter().filter_map(|x| x["name"].as_str()).collect::<Vec<_>>().join(" ")).unwrap_or_default()
                    )
                },
                p,
            )
        }
        View::Addresses => {
            let Some(link) = link else { return Ok((Vec::new(), 0)) };
            rows(
                ctx,
                m.method_count(),
                |i| {
                    let method = m.method(i)?;
                    let owner = usize::try_from(method.type_index).ok().and_then(|t| m.type_def(t)).map(|t| t.full_name());
                    let mut row = json!({"index": method.index, "name": method.name, "type": owner, "token": method.token, "parameter_count": method.parameter_count, "static": method.flags & 0x10 != 0});
                    add_slot(&mut row, link.methods.get(i).copied().unwrap_or(Slot::Unlisted("it has no slot")), link);
                    Some(row)
                },
                |v| {
                    format!(
                        "{} {} {}",
                        v["type"].as_str().unwrap_or_default(),
                        v["name"].as_str().unwrap_or_default(),
                        v["address"].as_str().or(v["function_name"].as_str()).unwrap_or_default()
                    )
                },
                p,
            )
        }
        View::GenericInstances => {
            let Some(link) = link else { return Ok((Vec::new(), 0)) };
            let Ok(instances) = &link.generic else { return Ok((Vec::new(), 0)) };
            rows(
                ctx,
                instances.len(),
                |i| {
                    let g = instances.get(i)?;
                    let mut row = json!({
                        "index": g.index,
                        "method_spec": g.method_spec,
                        "method_index": g.method_index,
                        "name": g.name,
                        "class_type_arguments": g.class_arguments,
                        "method_type_arguments": g.method_arguments,
                        "arguments_resolved": g.arguments_resolved,
                    });
                    add_slot(&mut row, g.slot, link);
                    Some(row)
                },
                |v| format!("{} {}", v["name"].as_str().unwrap_or_default(), v["address"].as_str().unwrap_or_default()),
                p,
            )
        }
    }
}

/// What linking the metadata to a program gave.
struct Linked {
    link: Option<Link>,
    json: Value,
    summary: String,
}

/// A native address as text, with what its slot holds, added to a row.
fn add_slot(row: &mut Value, slot: Slot, link: &Link) {
    let wasm = link.wasm.is_some();
    let (address, body, reason) = match slot {
        Slot::Address(a) => (Some(format!("{a:#x}")), "native", None),
        Slot::Function { table_index, function_index } => {
            row["table_index"] = json!(table_index);
            row["function_index"] = json!(function_index);
            row["function_name"] = json!(link.function_name(function_index));
            if let Some((params, results)) = link.function_signature(function_index) {
                row["function_parameters"] = json!(params);
                row["function_results"] = json!(results);
            }
            (None, "wasm_function", None)
        }
        Slot::SignatureFunction { value, table_index, function_index } => {
            row["signature_slot"] = json!(value);
            row["table_index"] = json!(table_index);
            row["function_index"] = json!(function_index);
            row["function_name"] = json!(link.function_name(function_index));
            if let Some((params, results)) = link.function_signature(function_index) {
                row["function_parameters"] = json!(params);
                row["function_results"] = json!(results);
            }
            (None, "wasm_function", None)
        }
        Slot::Indirect { table_index } => {
            row["table_index"] = json!(table_index);
            (
                None,
                "wasm_indirect",
                Some(
                    "its slot is nonzero, so it has a body, but the module's older toolchain stores an index inside one signature's function table, which doesn't say which function it is",
                ),
            )
        }
        Slot::OutsideCode(a) if wasm => {
            row["table_index"] = json!(a);
            (None, "outside_code", Some("its slot holds a function table index that no function the module defines answers to"))
        }
        Slot::NoBody => (None, "none", Some("its address slot holds zero: the method has no native body")),
        Slot::OutsideCode(a) => (Some(format!("{a:#x}")), "outside_code", Some("its address slot points outside the program's code sections")),
        Slot::Unlisted(why) => (None, "unlisted", Some(why)),
    };
    row["address"] = json!(address);
    row["body"] = json!(body);
    if let Some(reason) = reason {
        row["reason"] = json!(reason);
    }
}

/// How many slots hold each kind of value, and how many addresses are distinct.
fn slot_counts<'a>(slots: impl Iterator<Item = &'a Slot>) -> Value {
    let (mut native, mut functions, mut indirect, mut none, mut outside, mut unlisted) = (0usize, 0usize, 0usize, 0usize, 0usize, 0usize);
    let mut distinct = HashSet::new();
    for s in slots {
        match s {
            Slot::Address(a) => {
                native += 1;
                distinct.insert(*a);
            }
            Slot::Function { function_index, .. } | Slot::SignatureFunction { function_index, .. } => {
                functions += 1;
                distinct.insert(u64::from(*function_index));
            }
            Slot::Indirect { .. } => indirect += 1,
            Slot::NoBody => none += 1,
            Slot::OutsideCode(_) => outside += 1,
            Slot::Unlisted(_) => unlisted += 1,
        }
    }
    let mut counts = json!({"with_address": native, "no_body": none, "outside_code": outside, "unlisted": unlisted, "distinct_addresses": distinct.len()});
    if functions > 0 {
        // A WebAssembly program has functions, not addresses; "distinct_addresses" counts distinct functions.
        counts["with_function"] = json!(functions);
    }
    if indirect > 0 {
        counts["with_indirect_pointer"] = json!(indirect);
    }
    counts
}

/// Link the metadata to the program at `path`; a program that doesn't match is a result, not an error.
fn link_program(ctx: &mut Ctx<'_>, m: &Metadata<'_>, path: &str, lims: &mut Vec<Limitation>) -> Result<Linked, ToolError> {
    let program = load_path(path, MAX_FILE)?;
    ctx.report(None, format!("Linking to {}", program.name));
    // A WebGL build's program may be gzip or brotli compressed (.unityweb): take that off first.
    let lowered = program.name.to_lowercase();
    let unwrapped = if is_wasm_name(&lowered) && !program.bytes.starts_with(b"\0asm") {
        let u = unity_web::unwrap(&program.bytes, unity_web_tools::MAX_DECOMPRESSED).map_err(|e| format_err(e, "a Unity WebGL program"))?;
        lims.push(Limitation::new(
            "program_unwrapped",
            format!("{} was {}-compressed and was unpacked in memory to read it.", program.name, u.wrapping.name()),
        ));
        Some(u.bytes)
    } else {
        None
    };
    let bytes: &[u8] = unwrapped.as_deref().unwrap_or(&program.bytes);
    let outcome = il2cpp_link::link(m, bytes, &|| ctx.cancel.check().is_err());
    lims.push(Limitation::new(
        "link_scope",
        "Addresses come from IL2CPP's code generation module table, found by matching its module names to the metadata's assemblies; generic instances need metadata 27, 29, 31 or 39 and a metadata registration that matches the metadata's type count. 64-bit little-endian programs only, and WebAssembly modules (32-bit pointers; a method's address is a function table index, resolved through the module's element segments to a function it defines). ELF relative and packed relocations and Mach-O chained fixups (formats 1, 2, 6 and 9) are decoded; other chained fixup formats are refused and chained binds read as not mapped. Nothing runs, so addresses are as stored on disk at the program's preferred address, before any load-time rebasing.",
    ));
    let link = match outcome {
        Ok(link) => link,
        Err(LinkError::Cancelled) => {
            ctx.cancel.check()?;
            return Err(ToolError::new(ErrorCode::Cancelled, "The link was cancelled."));
        }
        Err(LinkError::Failed(why)) => {
            lims.push(Limitation::new("program_not_linked", format!("The program wasn't linked: {why}.")));
            return Ok(Linked {
                link: None,
                json: json!({"linked": false, "program": program.path, "why": why}),
                summary: format!("Couldn't link {}: {why}.", program.name),
            });
        }
    };
    let hex = |a: u64| format!("{a:#x}");
    let generic = match &link.generic {
        Ok(rows) => {
            let mut v = slot_counts(rows.iter().map(|g| &g.slot));
            v["found"] = json!(rows.len());
            v["unresolved_arguments"] = json!(rows.iter().filter(|g| !g.arguments_resolved).count());
            v
        }
        Err(why) => {
            lims.push(Limitation::new("generic_instances_unavailable", format!("Generic instances aren't listed: {why}.")));
            json!({"unavailable": why})
        }
    };
    let methods = slot_counts(link.methods.iter());
    let mut json = json!({
        "linked": true,
        "program": program.path,
        "format": link.format,
        "code_generation_modules": {"count_at": link.modules_count_at.map(hex), "table_at": hex(link.modules_at)},
        "metadata_registration_at": link.metadata_registration_at.map(hex),
        "generic_method_addresses_at": link.generic_pointers_at.map(hex),
        "relocations": {
            "elf_relative": link.relocations.relative,
            "elf_packed": link.relocations.packed,
            "macho_chained_rebases": link.relocations.chained_rebases,
            "macho_chained_binds": link.relocations.chained_binds,
        },
        "methods": methods,
        "generic_instances": generic,
    });
    let summary = if let Some(image) = &link.wasm {
        json["pointer_bytes"] = json!(link.pointer_bytes);
        let named = image.function_names.len();
        json["webassembly"] = json!({
            "functions": image.function_count,
            "imported_functions": image.imported_functions,
            "table_entries": image.table.iter().filter(|e| e.is_some()).count(),
            "named_functions": named,
            "notes": image.notes,
            "per_signature_tables": image.per_signature_tables,
            "per_signature_resolution": link.indirect.as_ref().map(|c| json!({"methods_with_slot": c.with_slot, "signature_derived": c.derived, "with_dyncall_of_that_signature": c.with_region, "function_type_equal": c.matched, "distinct_functions": c.distinct_functions, "accepted": c.accepted, "note": c.note})),
            "signature_check": link.signatures.map(|s| json!({"checked": s.checked, "exact": s.exact, "one_more_parameter": s.one_more, "other": s.other, "abstract_methods": s.abstract_methods, "abstract_without_body": s.abstract_without_body, "generic_checked": s.generic_checked, "generic_exact": s.generic_exact, "generic_one_more_parameter": s.generic_one_more, "generic_other": s.generic_other})),
        });
        if named == 0 {
            lims.push(Limitation::new(
                "no_function_names",
                "The module has no name section, so its functions have indexes but no names; names come from the metadata's methods.",
            ));
        }
        if image.per_signature_tables {
            let accepted = link.indirect.as_ref().is_some_and(|c| c.accepted);
            lims.push(Limitation::new(
                "per_signature_tables",
                if accepted {
                    "This module was made by an older toolchain that keeps one function table per signature: a method's slot is an index inside its signature's part of the table. Each slot was placed through the part its dynCall_ export names for the signature derived from the method's C# types, and is given a function only when that function's own parameter and result types equal the derived ones; a method whose derived signature found nothing equal keeps body wasm_indirect (it has a body, which function isn't told). Which of several same-signature functions a slot names rests on the slot value alone: it is not checked against anything else."
                } else {
                    "This module was made by an older toolchain that keeps one function table per signature: a method's slot is an index inside its signature's table, so the slot shows the method has a body but not which function it is. Method names, counts and which methods have no body are read; function indexes are not given (see per_signature_resolution for why the signature-based resolution wasn't taken)."
                },
            ));
        }
        format!(
            "Linked to {} ({}): {} of {} methods have a function ({} more have a body at an unresolved per-signature index), {} have no body.",
            program.name,
            link.format,
            methods["with_function"].as_u64().unwrap_or(0),
            link.methods.len(),
            methods["with_indirect_pointer"].as_u64().unwrap_or(0),
            methods["no_body"]
        )
    } else {
        format!(
            "Linked to {} ({}): {} of {} methods have a native address, {} have no body.",
            program.name,
            link.format,
            methods["with_address"],
            link.methods.len(),
            methods["no_body"]
        )
    };
    Ok(Linked { link: Some(link), json, summary })
}

fn game_unity_code_names_show(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: MetadataParams = parse_params(params)?;
    let (located, others) = locate(&p.path)?;
    let (mut lims, mut source, mut found_program) = (Vec::new(), None, None);
    let input = match located {
        Located::Metadata(path) => load_path(&path.display().to_string(), MAX_FILE)?,
        Located::Web(data, wasm) => {
            ctx.report(None, format!("Unpacking {}", data.display()));
            let (input, from) = open_web(&data)?;
            source = Some(from);
            found_program = wasm.map(|w| w.display().to_string());
            input
        }
    };
    let program = match (&p.program, &found_program) {
        (Some(given), _) => Some(given.clone()),
        (None, Some(found)) => {
            lims.push(Limitation::new("program_found", format!("No program was given; the build's WebAssembly file {found} was used.")));
            Some(found.clone())
        }
        (None, None) => None,
    };
    if matches!(p.view, View::Addresses | View::GenericInstances) && program.is_none() {
        return Err(ToolError::invalid("this view needs program, the game's native program").with_remediation(
            "Pass program: the absolute path of GameAssembly.dll (Windows), libil2cpp.so (Android, Linux), the Mach-O inside UnityFramework.framework (iOS, macOS), or a WebGL build's *.wasm, *.wasm.unityweb or *.wasm.code.unityweb.",
        ));
    }
    ctx.report(None, format!("Reading {}", input.name));
    if !others.is_empty() {
        lims.push(Limitation::new(
            "several_found",
            format!("This folder holds {} more of these files; this result is about the nearest one. Pass the file to read another.", others.len()),
        ));
    }
    let size = input.bytes.len();
    let known = il2cpp::known_versions();
    let (result, summary, confidence, coverage) = match il2cpp::read(&input.bytes) {
        Reading::Altered { first_bytes, why } => {
            lims.push(Limitation::new(
                "altered_or_encrypted",
                format!("{} doesn't start like Unity's IL2CPP metadata ({why}). The game changed or encrypted it, or it's another kind of file, so none of its contents were read. Nothing is decrypted or guessed.", input.name),
            ));
            let sample = input.bytes.get(..size.min(1 << 16)).unwrap_or_default();
            let result = json!({
                "path": input.path,
                "reading": "altered",
                "size": size,
                "first_bytes": first_bytes.iter().map(|b| format!("{b:02x}")).collect::<String>(),
                "entropy": entropy(sample),
            });
            let summary = format!(
                "{}: this isn't readable IL2CPP metadata as it stands: {why}. It has been changed or encrypted, or it's another kind of file.",
                input.name
            );
            (result, summary, Confidence::Inferred, Coverage::complete(0))
        }
        Reading::HeaderOnly { version, sections, why } => {
            lims.push(Limitation::new(
                "header_only",
                format!("Only the header was read: {why}. The versions read here are {known:?}. Reading further would mean guessing where things are, so it isn't done."),
            ));
            let result = json!({"path": input.path, "reading": "header_only", "size": size, "metadata_version": version, "versions_read": known, "why": why, "sections": sections});
            let shown = version.map_or("an unreadable version".to_string(), |v| format!("metadata version {v}"));
            let summary = format!("{}: IL2CPP metadata, {shown}. Its contents weren't read: {why}.", input.name);
            (result, summary, Confidence::Inferred, Coverage::complete(0))
        }
        Reading::Readable(m) => {
            let linked = match program.as_deref() {
                Some(program) => Some(link_program(ctx, &m, program, &mut lims)?),
                None => {
                    lims.push(Limitation::new(
                        "names_only",
                        "This file holds names, not code: which native address each method has is in the game's GameAssembly or libil2cpp program. Pass program to link them.",
                    ));
                    None
                }
            };
            let link = linked.as_ref().and_then(|l| l.link.as_ref());
            let (page, matching) = view_rows(ctx, &m, link, &p)?;
            let counts = json!({
                "images": m.image_count(),
                "types": m.type_count(),
                "methods": m.method_count(),
                "fields": m.field_count(),
                "string_literals": m.literal_count(),
            });
            let list = match p.view {
                View::Summary | View::Images => "images",
                View::Types => "types",
                View::Methods => "methods",
                View::Strings => "strings",
                View::Generics => "generics",
                View::Addresses => "addresses",
                View::GenericInstances => "generic_instances",
            };
            let mut result = json!({
                "path": input.path,
                "reading": "complete",
                "size": size,
                "metadata_version": m.version(),
                "counts": counts,
                "view": p.view,
                "matching": matching,
                "offset": p.offset,
            });
            result[list] = Value::Array(page.clone());
            if let Some(l) = &linked {
                result["link"] = l.json.clone();
            }
            let coverage = Coverage::page(page.len() as u64, matching as u64, p.offset as u64);
            let mut summary = format!(
                "{}: IL2CPP metadata version {}: {} assemblies, {} types, {} methods, {} string literals.",
                input.name,
                m.version(),
                m.image_count(),
                m.type_count(),
                m.method_count(),
                m.literal_count()
            );
            if let Some(l) = &linked {
                summary.push(' ');
                summary.push_str(&l.summary);
            }
            (result, summary, Confidence::Observed, coverage)
        }
    };
    let mut result = result;
    if let Some(source) = source {
        result["source"] = source;
    }
    let ev = builder(ctx, "game_unity_code_names_show", input.subject.clone(), params_json(&p))
        .result(result)
        .summary(summary)
        .confidence(confidence)
        .authority(Authority::OriginalFiles)
        .limitations(lims)
        .coverage(coverage)
        .location(Location::new("path", input.path.display().to_string()))
        .build()?;
    Ok(ToolOutput::Evidence(Box::new(ev)))
}

#[cfg(test)]
mod tests {
    use super::super::native_common::test_support::{call, call_err};
    use crate::Engine;
    use craft_anything_testkit::games::{
        Il2cppProgramSample, Il2cppSample, Il2cppWasmSample, brotli_stored, gzip_stored, il2cpp_elf, il2cpp_macho, il2cpp_metadata, il2cpp_wasm, unity_web_data,
    };
    use serde_json::{Value, json};
    use std::path::Path;

    fn engine() -> Engine {
        Engine::new(crate::testing::session())
    }

    fn sample() -> Vec<u8> {
        il2cpp_metadata(&Il2cppSample { version: 31, header_size: 256, type_size: 88, method_size: 36 })
    }

    fn write(dir: &Path, rel: &str, bytes: &[u8]) -> String {
        let p = dir.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, bytes).unwrap();
        p.display().to_string()
    }

    #[test]
    fn the_summary_gives_counts_and_images() {
        let dir = tempfile::tempdir().unwrap();
        let path = write(dir.path(), "global-metadata.dat", &sample());
        let v = call(&engine(), "game_unity_code_names_show", json!({"path": path}));
        let r = &v["result"];
        assert_eq!(r["metadata_version"], 31);
        assert_eq!(r["counts"], json!({"images": 2, "types": 3, "methods": 4, "fields": 7, "string_literals": 3}));
        assert_eq!(r["images"][1]["name"], "Assembly-CSharp.dll");
        assert_eq!(r["images"][1]["type_count"], 2);
        assert!(v["summary"].as_str().unwrap().contains("2 assemblies, 3 types, 4 methods"));
        assert_eq!(v["confidence"], "observed");
    }

    #[test]
    fn generics_list_containers_with_their_parameters_and_refuse_inconsistent_tables() {
        let dir = tempfile::tempdir().unwrap();
        let path = write(dir.path(), "global-metadata.dat", &sample());
        let e = engine();
        let v = call(&e, "game_unity_code_names_show", json!({"path": path, "view": "generics"}));
        let g = &v["result"]["generics"][0];
        assert_eq!(g["owner_name"], "Game.Player");
        assert_eq!(g["parameters"][0]["name"], "T");
        assert_eq!(v["result"]["matching"], 1);
        // A parameter that names another container breaks the cross-check: refused, not guessed.
        let mut bytes = sample();
        let at = 8 + 12 * 8;
        let params_at = u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) as usize;
        bytes[params_at] = 5;
        let bad = write(dir.path(), "other/global-metadata.dat", &bytes);
        let err = call_err(&e, "game_unity_code_names_show", json!({"path": bad, "view": "generics"}));
        assert!(err.message.contains("generic"));
    }

    #[test]
    fn views_filter_and_page() {
        let dir = tempfile::tempdir().unwrap();
        let path = write(dir.path(), "global-metadata.dat", &sample());
        let e = engine();
        let types = call(&e, "game_unity_code_names_show", json!({"path": path, "view": "types", "contains": "GAME."}));
        let names: Vec<&str> = types["result"]["types"].as_array().unwrap().iter().map(|t| t["full_name"].as_str().unwrap()).collect();
        assert_eq!(names, ["Game.Enemy", "Game.Player"]);
        assert_eq!(types["result"]["types"][1]["image"], "Assembly-CSharp.dll");
        assert_eq!(types["result"]["types"][1]["first_method"], 1);
        assert_eq!(types["result"]["matching"], 2);

        let methods = call(&e, "game_unity_code_names_show", json!({"path": path, "view": "methods", "contains": "player update"}));
        assert_eq!(methods["result"]["methods"][0]["type"], "Game.Player");
        assert_eq!(methods["result"]["matching"], 1);
        let by_type = call(&e, "game_unity_code_names_show", json!({"path": path, "view": "methods", "contains": "enemy"}));
        assert_eq!(by_type["result"]["methods"][0]["name"], "Update");

        let strings = call(&e, "game_unity_code_names_show", json!({"path": path, "view": "strings", "contains": "over"}));
        assert_eq!(strings["result"]["strings"][0]["text"], "Game over");

        // Pages without a filter.
        let first = call(&e, "game_unity_code_names_show", json!({"path": path, "view": "methods", "limit": 3}));
        assert_eq!(first["result"]["methods"].as_array().unwrap().len(), 3);
        assert_eq!(first["result"]["matching"], 4);
        assert_eq!(first["coverage"]["next_offset"], 3);
        let rest = call(&e, "game_unity_code_names_show", json!({"path": path, "view": "methods", "offset": 3, "limit": 3}));
        assert_eq!(rest["result"]["methods"][0]["name"], "TakeDamage");
        assert_eq!(rest["result"]["methods"].as_array().unwrap().len(), 1);
        assert!(rest["coverage"]["next_offset"].is_null());
        let past = call(&e, "game_unity_code_names_show", json!({"path": path, "view": "methods", "offset": 99}));
        assert_eq!(past["result"]["methods"], json!([]));
        assert_eq!(past["result"]["matching"], 4);
        // Pages with a filter.
        let second = call(&e, "game_unity_code_names_show", json!({"path": path, "view": "types", "contains": "game", "offset": 1, "limit": 1}));
        assert_eq!(second["result"]["types"][0]["name"], "Player");
    }

    fn linked(dir: &Path, program: &Il2cppProgramSample) -> (String, String) {
        let meta = write(dir, "global-metadata.dat", &sample());
        (meta, write(dir, "GameAssembly.so", &il2cpp_elf(program).bytes))
    }

    fn limit_codes(v: &Value) -> Vec<&str> {
        v["limitations"].as_array().unwrap().iter().map(|l| l["code"].as_str().unwrap()).collect()
    }

    #[test]
    fn a_program_gives_each_method_its_native_address() {
        let dir = tempfile::tempdir().unwrap();
        let (path, program) = linked(dir.path(), &Il2cppProgramSample::default());
        let e = engine();
        let v = call(&e, "game_unity_code_names_show", json!({"path": path, "program": program, "view": "addresses"}));
        let rows = v["result"]["addresses"].as_array().unwrap();
        assert_eq!(rows.len(), 4);
        assert_eq!(rows[0]["name"], "Update");
        assert_eq!(rows[0]["body"], "native");
        assert!(rows[0]["address"].as_str().unwrap().starts_with("0x"));
        // Shared addresses keep every method; a zero slot is listed, as having no body.
        assert_eq!(rows[1]["address"], rows[3]["address"]);
        assert_ne!(rows[0]["address"], rows[1]["address"]);
        assert_eq!(rows[2]["body"], "none");
        assert!(rows[2]["address"].is_null());
        assert_eq!(v["result"]["link"]["methods"]["no_body"], 1);
        assert_eq!(v["result"]["link"]["methods"]["distinct_addresses"], 2);
        assert_eq!(v["confidence"], "observed");

        let filtered = call(&e, "game_unity_code_names_show", json!({"path": path, "program": program, "view": "addresses", "contains": "takedamage"}));
        assert_eq!(filtered["result"]["matching"], 1);
        assert_eq!(filtered["result"]["addresses"][0]["type"], "Game.Player");
        let page = call(&e, "game_unity_code_names_show", json!({"path": path, "program": program, "view": "addresses", "offset": 3, "limit": 2}));
        assert_eq!(page["result"]["addresses"].as_array().unwrap().len(), 1);
        assert_eq!(page["result"]["matching"], 4);
    }

    #[test]
    fn generic_instances_are_listed_with_arguments_and_pages() {
        let dir = tempfile::tempdir().unwrap();
        let (path, program) = linked(dir.path(), &Il2cppProgramSample::default());
        let e = engine();
        let v = call(&e, "game_unity_code_names_show", json!({"path": path, "program": program, "view": "generic_instances"}));
        let rows = v["result"]["generic_instances"].as_array().unwrap();
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0]["name"], "Game.Player::Update<int>");
        assert_eq!(rows[0]["method_type_arguments"], json!(["int"]));
        assert_eq!(rows[1]["body"], "none");
        assert_eq!(rows[2]["class_type_arguments"], json!(["string[]"]));
        let by_name = call(&e, "game_unity_code_names_show", json!({"path": path, "program": program, "view": "generic_instances", "contains": "enemy"}));
        assert_eq!(by_name["result"]["matching"], 1);
        let second = call(&e, "game_unity_code_names_show", json!({"path": path, "program": program, "view": "generic_instances", "offset": 1, "limit": 1}));
        assert_eq!(second["result"]["generic_instances"][0]["method_index"], 3);
        assert_eq!(second["coverage"]["next_offset"], 2);
    }

    #[test]
    fn the_summary_says_how_the_registrations_were_found() {
        let dir = tempfile::tempdir().unwrap();
        let (path, program) = linked(dir.path(), &Il2cppProgramSample::default());
        let v = call(&engine(), "game_unity_code_names_show", json!({"path": path, "program": program}));
        let link = &v["result"]["link"];
        assert_eq!(link["linked"], true);
        assert_eq!(link["format"], "ELF");
        assert!(link["code_generation_modules"]["table_at"].as_str().unwrap().starts_with("0x"));
        assert!(link["metadata_registration_at"].is_string());
        assert_eq!(link["generic_instances"]["found"], 3);
        assert!(v["summary"].as_str().unwrap().contains("native address"));
        let limits = limit_codes(&v);
        assert!(limits.contains(&"link_scope"), "{limits:?}");
        assert!(!limits.contains(&"names_only"));
    }

    #[test]
    fn a_chained_fixup_program_links_and_reports_what_it_decoded() {
        let dir = tempfile::tempdir().unwrap();
        let meta = write(dir.path(), "global-metadata.dat", &sample());
        let macho = write(dir.path(), "UnityFramework", &il2cpp_macho(&Il2cppProgramSample::default(), 6).bytes);
        let e = engine();
        let v = call(&e, "game_unity_code_names_show", json!({"path": meta, "program": macho, "view": "generic_instances"}));
        assert_eq!(v["result"]["link"]["format"], "Mach-O");
        assert!(v["result"]["link"]["relocations"]["macho_chained_rebases"].as_u64().unwrap() > 0);
        assert_eq!(v["result"]["link"]["relocations"]["macho_chained_binds"], 0);
        assert_eq!(v["result"]["generic_instances"].as_array().unwrap().len(), 3);
        // A pointer format that isn't decoded is named, not guessed.
        let other = write(dir.path(), "other/UnityFramework", &il2cpp_macho(&Il2cppProgramSample::default(), 12).bytes);
        let v = call(&e, "game_unity_code_names_show", json!({"path": meta, "program": other, "view": "addresses"}));
        assert_eq!(v["result"]["link"]["linked"], false);
        assert!(v["result"]["link"]["why"].as_str().unwrap().contains("pointer format 12"));
    }

    #[test]
    fn a_program_that_does_not_match_says_it_could_not_link() {
        let dir = tempfile::tempdir().unwrap();
        let (path, program) = linked(dir.path(), &Il2cppProgramSample { module_names: ["mscorlib.dll", "Other.dll"], ..Default::default() });
        let v = call(&engine(), "game_unity_code_names_show", json!({"path": path, "program": program, "view": "addresses"}));
        assert_eq!(v["result"]["link"]["linked"], false);
        assert!(v["result"]["link"]["why"].as_str().unwrap().contains("module table"));
        assert!(v["summary"].as_str().unwrap().contains("Couldn't link"));
        assert_eq!(v["result"]["addresses"], json!([]));
        assert!(limit_codes(&v).contains(&"program_not_linked"));
        // Not a program at all.
        let junk = write(dir.path(), "junk.bin", b"MZ not really");
        let v = call(&engine(), "game_unity_code_names_show", json!({"path": path, "program": junk}));
        assert_eq!(v["result"]["link"]["linked"], false);
    }

    /// A WebGL build in `dir/Build`: its loader, a data file holding the metadata, and a program.
    /// `wrap` is how the files are compressed; `older` names them as Unity 2019 did.
    fn webgl_build(dir: &Path, wrap: &str, older: bool) -> (String, Il2cppWasmSample) {
        let sample_program = Il2cppWasmSample::default();
        let data = unity_web_data(&[("Il2CppData/Metadata/global-metadata.dat", &sample()), ("StreamingAssets/readme.txt", b"hi")]);
        let wasm = il2cpp_wasm(&sample_program).bytes;
        let wrapped = |bytes: &[u8]| match wrap {
            "gzip" => gzip_stored(bytes),
            "brotli" => brotli_stored(bytes),
            _ => bytes.to_vec(),
        };
        let (loader, data_name, wasm_name) = match (older, wrap) {
            (true, _) => ("UnityLoader.js", "WebGL.data.unityweb", "WebGL.wasm.code.unityweb"),
            (false, "none") => ("game.loader.js", "game.data", "game.wasm"),
            (false, _) => ("game.loader.js", "game.data.unityweb", "game.wasm.unityweb"),
        };
        write(dir, &format!("Build/{loader}"), b"// loader");
        write(dir, &format!("Build/{data_name}"), &wrapped(&data));
        write(dir, &format!("Build/{wasm_name}"), &wrapped(&wasm));
        (dir.join("Build").display().to_string(), sample_program)
    }

    #[test]
    fn a_webgl_build_folder_gives_names_and_links_its_program_by_itself() {
        let e = engine();
        for (wrap, older) in [("none", false), ("gzip", false), ("brotli", false), ("gzip", true)] {
            let dir = tempfile::tempdir().unwrap();
            let (build, _) = webgl_build(dir.path(), wrap, older);
            let v = call(&e, "game_unity_code_names_show", json!({"path": build, "view": "addresses"}));
            let r = &v["result"];
            assert_eq!(r["reading"], "complete", "{wrap} {older}");
            assert_eq!(r["metadata_version"], 31);
            assert_eq!(r["source"]["member"], "Il2CppData/Metadata/global-metadata.dat");
            assert_eq!(r["link"]["linked"], true, "{wrap} {older}: {}", r["link"]);
            assert_eq!(r["link"]["format"], "WebAssembly");
            assert_eq!(r["link"]["methods"]["no_body"], 1);
            // Enemy.Update's slot is a table index that resolves to a function, with the module's name for it.
            let first = &r["addresses"][0];
            assert_eq!(first["body"], "wasm_function");
            assert!(first["table_index"].is_u64() && first["function_index"].is_u64());
            assert_eq!(first["function_name"], "Enemy_Update_m1");
            assert!(first["address"].is_null());
            assert_eq!(r["addresses"][2]["body"], "none");
            let limits = limit_codes(&v);
            assert!(limits.contains(&"program_found"), "{limits:?}");
            assert_eq!(limits.contains(&"program_unwrapped"), wrap != "none", "{wrap}");
            assert!(v["summary"].as_str().unwrap().contains("have a function"));
        }
    }

    #[test]
    fn a_webgl_data_file_by_itself_finds_the_program_beside_it_and_a_program_can_be_given() {
        let dir = tempfile::tempdir().unwrap();
        let (build, _) = webgl_build(dir.path(), "gzip", false);
        let e = engine();
        let data = format!("{build}/game.data.unityweb");
        let v = call(&e, "game_unity_code_names_show", json!({"path": data}));
        assert_eq!(v["result"]["link"]["linked"], true);
        // A program given explicitly is the one used, and names alone work without any.
        let no_program = write(dir.path(), "other/global-metadata.dat", &sample());
        assert!(call(&e, "game_unity_code_names_show", json!({"path": no_program}))["result"].get("link").is_none());
        let given = call(&e, "game_unity_code_names_show", json!({"path": no_program, "program": format!("{build}/game.wasm.unityweb")}));
        assert_eq!(given["result"]["link"]["format"], "WebAssembly");
        assert!(!limit_codes(&given).contains(&"program_found"));
    }

    #[test]
    fn the_older_toolchains_function_pointers_are_reported_as_a_body_without_a_function() {
        let dir = tempfile::tempdir().unwrap();
        let meta = write(dir.path(), "global-metadata.dat", &sample());
        let program = write(dir.path(), "old.wasm", &il2cpp_wasm(&Il2cppWasmSample { per_signature_tables: true, ..Default::default() }).bytes);
        let v = call(&engine(), "game_unity_code_names_show", json!({"path": meta, "program": program, "view": "addresses"}));
        let row = &v["result"]["addresses"][0];
        assert_eq!(row["body"], "wasm_indirect");
        assert!(row["function_index"].is_null() && row["table_index"].is_u64());
        assert_eq!(v["result"]["link"]["methods"]["with_indirect_pointer"], 3);
        assert!(limit_codes(&v).contains(&"per_signature_tables"));
    }

    #[test]
    fn per_signature_slots_get_functions_only_where_the_signature_agrees() {
        let dir = tempfile::tempdir().unwrap();
        let meta = write(dir.path(), "global-metadata.dat", &il2cpp_metadata(&Il2cppSample { version: 24, header_size: 264, type_size: 92, method_size: 32 }));
        let wasm = il2cpp_wasm(&Il2cppWasmSample { per_signature_tables: true, signature_regions: true, ..Default::default() });
        let program = write(dir.path(), "old.wasm", &wasm.bytes);
        let v = call(&engine(), "game_unity_code_names_show", json!({"path": meta, "program": program, "view": "addresses"}));
        let rows = v["result"]["addresses"].as_array().unwrap();
        let (value, table_index, function) = wasm.signature_functions[0];
        assert_eq!(rows[0]["body"], "wasm_function");
        assert_eq!(
            (rows[0]["signature_slot"].as_u64(), rows[0]["table_index"].as_u64(), rows[0]["function_index"].as_u64()),
            (Some(value.into()), Some(table_index.into()), Some(function.into()))
        );
        // The check behind it is reported, and the limits say what rests on the value alone.
        let check = &v["result"]["link"]["webassembly"]["per_signature_resolution"];
        assert_eq!(check["accepted"], true);
        assert!(check["function_type_equal"].as_u64() >= check["signature_derived"].as_u64());
        assert!(limit_codes(&v).contains(&"per_signature_tables"));
    }

    #[test]
    fn a_folder_with_a_webgl_build_but_no_metadata_member_says_so() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "Build/game.loader.js", b"//");
        write(dir.path(), "Build/game.data", &unity_web_data(&[("a.txt", b"x")]));
        let err = call_err(&engine(), "game_unity_code_names_show", json!({"path": dir.path()}));
        assert!(err.message.contains("no global-metadata.dat"), "{}", err.message);
        // A damaged or foreign data file is an error with a reason, not a panic.
        write(dir.path(), "Build/game.data", b"not a container, not gzip");
        call_err(&engine(), "game_unity_code_names_show", json!({"path": dir.path()}));
        let nothing = tempfile::tempdir().unwrap();
        write(nothing.path(), "Build/readme.txt", b"x");
        assert!(call_err(&engine(), "game_unity_code_names_show", json!({"path": nothing.path()})).remediation.unwrap().contains("WebGL"));
    }

    #[test]
    fn webgl_members_are_listed_filtered_and_paged_from_every_wrapping() {
        let e = engine();
        for wrap in ["none", "gzip", "brotli"] {
            let dir = tempfile::tempdir().unwrap();
            let (build, _) = webgl_build(dir.path(), wrap, false);
            let v = call(&e, "game_unity_web_data_list", json!({"path": build}));
            let r = &v["result"];
            assert_eq!(r["wrapping"], wrap);
            assert_eq!(r["member_count"], 2);
            assert_eq!(r["members"][0]["next_tool"], "game_unity_code_names_show");
            assert!(r["members"][1]["offset"].as_u64().unwrap() > r["members"][0]["offset"].as_u64().unwrap());
            let one = call(&e, "game_unity_web_data_list", json!({"path": build, "contains": "README", "limit": 1}));
            assert_eq!(one["result"]["matching"], 1);
            assert_eq!(one["result"]["members"][0]["name"], "StreamingAssets/readme.txt");
            let past = call(&e, "game_unity_web_data_list", json!({"path": build, "offset": 5}));
            assert_eq!(past["result"]["members"], json!([]));
        }
    }

    #[test]
    fn a_webgl_file_that_is_not_one_is_an_error_for_both_tools() {
        let dir = tempfile::tempdir().unwrap();
        let junk = write(dir.path(), "x.data.unityweb", b"definitely not gzip or brotli or a container");
        let e = engine();
        call_err(&e, "game_unity_web_data_list", json!({"path": junk}));
        call_err(&e, "game_unity_code_names_show", json!({"path": junk}));
        assert!(call_err(&e, "game_unity_web_data_list", json!({"path": "relative.data"})).message.contains("absolute"));
        // Cut-short wrapped files never panic.
        let good = gzip_stored(&unity_web_data(&[("a", b"hello")]));
        for n in 0..good.len() {
            std::fs::write(&junk, &good[..n]).unwrap();
            let _ = e.call("game_unity_web_data_list", json!({"path": junk}), crate::CallOptions::new(crate::Caller::Mcp));
        }
    }

    #[test]
    fn a_linked_view_without_a_program_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let path = write(dir.path(), "global-metadata.dat", &sample());
        for view in ["addresses", "generic_instances"] {
            let err = call_err(&engine(), "game_unity_code_names_show", json!({"path": path, "view": view}));
            assert!(err.message.contains("program"), "{view}");
        }
    }

    #[test]
    fn a_truncated_program_never_fails_the_tool() {
        let dir = tempfile::tempdir().unwrap();
        let path = write(dir.path(), "global-metadata.dat", &sample());
        let bytes = il2cpp_elf(&Il2cppProgramSample::default()).bytes;
        let program = dir.path().join("p.so");
        let e = engine();
        for n in [0, 10, 63, 64, 300, 600, bytes.len() / 2, bytes.len() - 1] {
            std::fs::write(&program, &bytes[..n]).unwrap();
            let v = call(&e, "game_unity_code_names_show", json!({"path": path, "program": program, "view": "addresses"}));
            assert_eq!(v["result"]["reading"], "complete", "{n} bytes");
        }
    }

    #[test]
    fn a_folder_is_searched() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "My Game_Data/il2cpp_data/Metadata/global-metadata.dat", &sample());
        write(dir.path(), "My Game_Data/unrelated.txt", b"x");
        let v = call(&engine(), "game_unity_code_names_show", json!({"path": dir.path()}));
        assert_eq!(v["result"]["reading"], "complete");
        assert!(v["result"]["path"].as_str().unwrap().contains("il2cpp_data"));
    }

    #[test]
    fn a_folder_with_none_says_where_it_looks() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "readme.txt", b"x");
        let err = call_err(&engine(), "game_unity_code_names_show", json!({"path": dir.path()}));
        assert!(err.message.contains("global-metadata.dat"));
        assert!(err.remediation.unwrap().contains("il2cpp_data"));
    }

    #[test]
    fn altered_magic_is_a_plain_statement_not_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let mut bytes = sample();
        bytes[0] = 0x00;
        let path = write(dir.path(), "global-metadata.dat", &bytes);
        let v = call(&engine(), "game_unity_code_names_show", json!({"path": path}));
        assert_eq!(v["result"]["reading"], "altered");
        assert_eq!(v["confidence"], "inferred");
        assert!(v["summary"].as_str().unwrap().contains("changed or encrypted"));
        let limits: Vec<&str> = v["limitations"].as_array().unwrap().iter().map(|l| l["code"].as_str().unwrap()).collect();
        assert!(limits.contains(&"altered_or_encrypted"), "{limits:?}");
    }

    #[test]
    fn an_unknown_version_gives_its_header_and_a_limitation() {
        let dir = tempfile::tempdir().unwrap();
        let mut bytes = sample();
        bytes[4..8].copy_from_slice(&40i32.to_le_bytes());
        let path = write(dir.path(), "global-metadata.dat", &bytes);
        let v = call(&engine(), "game_unity_code_names_show", json!({"path": path, "view": "types"}));
        assert_eq!(v["result"]["reading"], "header_only");
        assert_eq!(v["result"]["metadata_version"], 40);
        assert!(v["result"].get("types").is_none());
        assert_eq!(v["confidence"], "inferred");
        assert!(v["summary"].as_str().unwrap().contains("40"));
    }

    #[test]
    fn a_file_cut_short_never_fails_at_any_length() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("global-metadata.dat");
        let bytes = sample();
        let e = engine();
        for n in [0, 3, 4, 7, 8, 100, 255, 256, 300, bytes.len() - 1] {
            std::fs::write(&path, &bytes[..n]).unwrap();
            let v: Value = call(&e, "game_unity_code_names_show", json!({"path": path}));
            assert_ne!(v["result"]["reading"], "complete", "{n} bytes");
        }
    }

    #[test]
    fn a_missing_file_or_relative_path_is_an_error() {
        let e = engine();
        assert!(call_err(&e, "game_unity_code_names_show", json!({"path": "relative/global-metadata.dat"})).message.contains("absolute"));
        let dir = tempfile::tempdir().unwrap();
        call_err(&e, "game_unity_code_names_show", json!({"path": dir.path().join("nope.dat")}));
    }

    #[test]
    #[cfg(unix)]
    fn symbolic_links_are_not_followed_when_searching() {
        let (dir, outside) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        write(outside.path(), "global-metadata.dat", &sample());
        std::os::unix::fs::symlink(outside.path(), dir.path().join("link")).unwrap();
        let err = call_err(&engine(), "game_unity_code_names_show", json!({"path": dir.path()}));
        assert!(err.message.contains("no global-metadata.dat"));
    }

    #[test]
    fn clean_room_refuses_it() {
        let mut s = crate::testing::session();
        s.settings.deep_mode = false;
        let e = Engine::new(s);
        let dir = tempfile::tempdir().unwrap();
        let path = write(dir.path(), "global-metadata.dat", &sample());
        assert!(e.call("game_unity_code_names_show", json!({"path": path}), crate::CallOptions::new(crate::Caller::Mcp)).is_err());
    }
}
