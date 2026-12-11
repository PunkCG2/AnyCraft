//! A Unity IL2CPP game's `global-metadata.dat`: the assembly, type and method names and string
//! literals its C# had before it was compiled to native code. Only this file is read; nothing runs.

use super::native_common::{DEFAULT_LIMIT, MAX_LIMIT, params_json, spec};
use super::static_input::{builder, load_path};
use crate::tool::{Ctx, Effects, Requires, ToolOutput, ToolSpec, Toolset, parse_params, schema_of};
use craft_anything_evidence::{Authority, Confidence, Coverage, ErrorCode, Limitation, Location, ToolError};
use craft_anything_formats::entropy;
use craft_anything_formats::il2cpp::{self, Metadata, Reading};
use craft_anything_formats::il2cpp_link::{self, Link, LinkError, Slot};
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
        "Read a Unity IL2CPP global-metadata.dat (path: the file, or a game's folder, where it's found under *_Data/il2cpp_data/Metadata or Data/il2cpp_data/Metadata): the metadata version, its assemblies (images) and how many types, methods, fields and string literals it names. view picks a list to page: images, types (namespace, name, assembly, method and field counts), methods (name, declaring type, parameter count) strings (the string literals, each shown up to 4096 bytes) or generics (each generic type or method with its type parameters, for versions 24 to 31 and for the second version 39 layout, checked for consistency; the first version 39 layout's generic parameter record isn't measured, so it says so; the generic instances a game uses are in its native program, not here); contains keeps rows holding that text (any case). Versions 24 (its later 264-byte-header form), 27, 29, 31 and 39 are read, each only after the file proves it fits; other versions give their header and say so. A version 39 image has no token shown (null). Many games change or encrypt this file: that's stated plainly and nothing is decrypted or guessed. With program (absolute path of the game's GameAssembly.dll, libil2cpp.so or the Mach-O inside UnityFramework; 64-bit little-endian only) the metadata is linked to the native code: the program is searched for IL2CPP's code generation module table (a count equal to the assemblies, each module named as one of them) and each method's native address is read from its assembly's table by token row. Views: addresses (every method with its native address; a zero slot is listed as having no body, shared addresses keep every method) and generic_instances (versions 27, 29, 31 and 39: generic method instances with their type arguments and addresses; version 24 says plainly it isn't read, as no real version 24 game was available to measure; version 39 was measured on one game only). Addresses work for metadata 24 (24.2 and later programs), 27, 29, 31 and 39. Pointers are read as stored, plus ELF RELATIVE and packed (RELR) relocations, and Mach-O chained fixups in the formats DYLD_CHAINED_PTR_64, _64_OFFSET, _ARM64E and _ARM64E_USERLAND (binds, imports from other libraries, read as not mapped; any other format is refused by name). A program that doesn't match gives a plain \"couldn't link\" reason and no guess. Without program only names are given.",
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
    /// Absolute path of global-metadata.dat, or of a game's folder to find it in.
    pub path: String,
    /// What to list: summary (the default), images, types, methods, strings, generics, addresses or generic_instances.
    #[serde(default)]
    pub view: View,
    /// Keep only rows holding this text (any case).
    #[serde(default)]
    pub contains: Option<String>,
    /// Absolute path of the game's native program (GameAssembly.dll, libil2cpp.so or the UnityFramework Mach-O) to link the metadata to.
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

/// The metadata file for `raw`: itself, or the nearest one under a folder, with any others found.
fn locate(raw: &str) -> Result<(PathBuf, Vec<String>), ToolError> {
    let path = PathBuf::from(raw);
    if !path.is_absolute() {
        return Err(
            ToolError::invalid(format!("{raw:?} is not an absolute path")).with_remediation("Pass the full path of global-metadata.dat or the game's folder.")
        );
    }
    if !path.is_dir() {
        return Ok((path, Vec::new()));
    }
    let found = find_in(&path);
    let mut found = found.into_iter();
    let first = found.next().ok_or_else(|| {
        ToolError::new(ErrorCode::NotFound, format!("There's no {FILE_NAME} under {raw}."))
            .with_remediation("A Unity game built with IL2CPP keeps it in <Game>_Data/il2cpp_data/Metadata. A game built with Mono has its code in Managed/ instead: try managed_assembly_show on Assembly-CSharp.dll.")
    })?;
    Ok((first, found.map(|p| p.display().to_string()).collect()))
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
                    let mut row = json!({"index": method.index, "name": method.name, "type": owner, "token": method.token});
                    add_slot(&mut row, link.methods.get(i).copied().unwrap_or(Slot::Unlisted("it has no slot")));
                    Some(row)
                },
                |v| {
                    format!(
                        "{} {} {}",
                        v["type"].as_str().unwrap_or_default(),
                        v["name"].as_str().unwrap_or_default(),
                        v["address"].as_str().unwrap_or_default()
                    )
                },
                p,
            )
        }
        View::GenericInstances => {
            let Some(Ok(instances)) = link.map(|l| &l.generic) else { return Ok((Vec::new(), 0)) };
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
                    add_slot(&mut row, g.slot);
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
fn add_slot(row: &mut Value, slot: Slot) {
    let (address, body, reason) = match slot {
        Slot::Address(a) => (Some(format!("{a:#x}")), "native", None),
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
    let (mut native, mut none, mut outside, mut unlisted) = (0usize, 0usize, 0usize, 0usize);
    let mut distinct = HashSet::new();
    for s in slots {
        match s {
            Slot::Address(a) => {
                native += 1;
                distinct.insert(*a);
            }
            Slot::NoBody => none += 1,
            Slot::OutsideCode(_) => outside += 1,
            Slot::Unlisted(_) => unlisted += 1,
        }
    }
    json!({"with_address": native, "no_body": none, "outside_code": outside, "unlisted": unlisted, "distinct_addresses": distinct.len()})
}

/// Link the metadata to the program at `path`; a program that doesn't match is a result, not an error.
fn link_program(ctx: &mut Ctx<'_>, m: &Metadata<'_>, path: &str, lims: &mut Vec<Limitation>) -> Result<Linked, ToolError> {
    let program = load_path(path, MAX_FILE)?;
    ctx.report(None, format!("Linking to {}", program.name));
    let outcome = il2cpp_link::link(m, &program.bytes, &|| ctx.cancel.check().is_err());
    lims.push(Limitation::new(
        "link_scope",
        "Addresses come from IL2CPP's code generation module table, found by matching its module names to the metadata's assemblies; generic instances need metadata 27, 29, 31 or 39 and a metadata registration that matches the metadata's type count. 64-bit little-endian programs only. ELF relative and packed relocations and Mach-O chained fixups (formats 1, 2, 6 and 9) are decoded; other chained fixup formats are refused and chained binds read as not mapped. Nothing runs, so addresses are as stored on disk at the program's preferred address, before any load-time rebasing.",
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
    let json = json!({
        "linked": true,
        "program": program.path,
        "format": link.format,
        "code_generation_modules": {"count_at": hex(link.modules_count_at), "table_at": hex(link.modules_at)},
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
    let summary = format!(
        "Linked to {} ({}): {} of {} methods have a native address, {} have no body.",
        program.name,
        link.format,
        methods["with_address"],
        link.methods.len(),
        methods["no_body"]
    );
    Ok(Linked { link: Some(link), json, summary })
}

fn game_unity_code_names_show(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: MetadataParams = parse_params(params)?;
    if matches!(p.view, View::Addresses | View::GenericInstances) && p.program.is_none() {
        return Err(ToolError::invalid("this view needs program, the game's native program")
            .with_remediation("Pass program: the absolute path of GameAssembly.dll (Windows), libil2cpp.so (Android, Linux) or the Mach-O inside UnityFramework.framework (iOS, macOS)."));
    }
    let (path, others) = locate(&p.path)?;
    let input = load_path(&path.display().to_string(), MAX_FILE)?;
    ctx.report(None, format!("Reading {}", input.name));
    let mut lims = Vec::new();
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
            let linked = match p.program.as_deref() {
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
    use craft_anything_testkit::games::{Il2cppProgramSample, Il2cppSample, il2cpp_elf, il2cpp_macho, il2cpp_metadata};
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
