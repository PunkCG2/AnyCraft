//! Binary blobs read for their structure only: flattened devicetrees, V8 code caches and Erlang
//! BEAM files. Nothing is executed, and no code or bytecode is decoded.

use super::native_common::{DEFAULT_LIMIT, page, params_json, spec};
use super::static_input::{self, format_err};
use super::static_report::{Report, bad_view, finish, lim};
use crate::tool::{Ctx, Effects, Requires, ToolOutput, ToolSpec, Toolset, parse_params, schema_of};
use craft_anything_evidence::{Confidence, Coverage, ToolError};
use craft_anything_formats::{beam, devicetree, strings, v8cache};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub fn specs() -> Vec<ToolSpec> {
    vec![
        spec(
            "firmware_devicetree_show",
            "Devicetree blob",
            "Read a flattened devicetree blob (.dtb, versions 16 and 17), or one found inside a larger image (the file is scanned for blobs when it doesn't start with one; image_offset picks one): header, memory reservations, the node tree, every property with its raw bytes in hex (up to max_hex_bytes) and a derived value (text strings, 32-bit cells, reg address/size tuples sized by the parent's #address-cells and #size-cells), compatible strings, /aliases and interrupt-parent phandles with unresolved targets marked. view is nodes (default), properties (needs node_path, an exact node path such as /soc/uart@1000), reservations, references, aliases or candidates, paged with offset/limit. Derived values are guesses from the property name and bytes; binding-specific meaning and overlays are not interpreted. Built-in.",
            "See the hardware description inside a devicetree blob.",
            Toolset::Formats,
            Effects::EVIDENCE | Effects::CARRIES_TARGET_CONTENT,
            Requires::Nothing,
            schema_of::<DtParams>,
            firmware_devicetree_show,
        ),
        spec(
            "formats_v8_cache_show",
            "V8 code cache",
            "Read the header of a V8 code-cache file (a bytenode .jsc, or Node cachedData): magic, version hash, flag hash, the recorded source length, payload length and SHA-256, and printable strings in the payload with their file offsets (min_string_length 4 to 256, up to max_strings, paged). Each header word's role is marked confirmed or inferred. Only layouts whose payload-length word matches the file size are admitted; anything else is refused. The payload is V8's internal serialised form: it is not source and is not decoded, and strings are only what happens to be readable in it. Built-in.",
            "See what a compiled V8 cache file (.jsc) records, without pretending to decompile it.",
            Toolset::Formats,
            Effects::EVIDENCE | Effects::CARRIES_TARGET_CONTENT,
            Requires::Nothing,
            schema_of::<V8Params>,
            formats_v8_cache_show,
        ),
        spec(
            "formats_erlang_beam_show",
            "Erlang BEAM file",
            "Read an Erlang or Elixir BEAM file (.beam): the chunk list with ranges and SHA-256 digests, the atom table, exported and local functions, imports, lambdas, the code chunk's header, module attributes and compile info (decoded from Erlang's external term format) and the literal table's size. view is summary (default), atoms, exports, locals, imports, lambdas, chunks, attributes or compile_info; name and arity filter exports, locals, imports and lambdas exactly (same name with different arities stay separate); offset/limit page. A chunk that is absent is null, not empty. Instructions are not decoded and literals are not rendered. Built-in; gzip-compressed BEAM files are not read.",
            "See which functions an Erlang or Elixir .beam file defines and calls.",
            Toolset::Formats,
            Effects::EVIDENCE | Effects::CARRIES_TARGET_CONTENT,
            Requires::Nothing,
            schema_of::<BeamParams>,
            formats_erlang_beam_show,
        ),
    ]
}

fn default_limit() -> usize {
    DEFAULT_LIMIT
}

fn default_hex() -> usize {
    64
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DtParams {
    /// Absolute path of the file; the active target when omitted.
    #[serde(default)]
    pub path: Option<String>,
    /// Where the blob starts in the file, when it isn't at the start or the first one found.
    #[serde(default)]
    pub image_offset: Option<usize>,
    /// nodes (default), properties, reservations, references, aliases or candidates.
    #[serde(default)]
    pub view: Option<String>,
    /// Exact node path for the properties view, for example /soc/uart@1000.
    #[serde(default)]
    pub node_path: Option<String>,
    /// Raw bytes shown per property, in hex.
    #[serde(default = "default_hex")]
    pub max_hex_bytes: usize,
    #[serde(default)]
    pub offset: usize,
    #[serde(default = "default_limit")]
    pub limit: usize,
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn compatible_of(n: &devicetree::DtNode) -> Vec<String> {
    n.properties
        .iter()
        .find(|p| p.name == "compatible")
        .and_then(|p| p.decoded.get("strings"))
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_str).map(str::to_string).collect())
        .unwrap_or_default()
}

fn firmware_devicetree_show(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: DtParams = parse_params(params)?;
    let view = p.view.clone().unwrap_or_else(|| "nodes".into());
    const VIEWS: [&str; 6] = ["nodes", "properties", "reservations", "references", "aliases", "candidates"];
    if !VIEWS.contains(&view.as_str()) {
        return Err(bad_view(&view, &VIEWS));
    }
    let input = static_input::load(ctx, p.path.as_deref(), static_input::DEFAULT_MAX_BYTES)?;
    ctx.report(None, format!("Reading {} as a devicetree blob", input.name));
    let candidates = devicetree::scan(&input.bytes, 64);
    let start = match p.image_offset {
        Some(o) => o,
        None if input.bytes.starts_with(&devicetree::MAGIC.to_be_bytes()) => 0,
        None => candidates
            .first()
            .map(|c| c.offset)
            .ok_or_else(|| ToolError::unsupported(format!("No devicetree blob (magic 0xd00dfeed with a plausible header) found in {}", input.name)))?,
    };
    let blob = input.bytes.get(start..).ok_or_else(|| ToolError::invalid(format!("image_offset {start} is past the end of the file")))?;
    let tree = devicetree::parse(blob).map_err(|e| format_err(e, "a flattened devicetree (version 16 or 17)"))?;
    ctx.cancel.check()?;

    let mut compat: Vec<String> = tree.nodes.iter().flat_map(compatible_of).collect();
    compat.sort();
    compat.dedup();
    compat.truncate(500);
    let property_total: usize = tree.nodes.iter().map(|n| n.properties.len()).sum();
    let (items, coverage): (Vec<Value>, Coverage) = match view.as_str() {
        "nodes" => {
            let rows: Vec<Value> = tree
                .nodes
                .iter()
                .map(|n| {
                    json!({"path": n.path, "name": n.name, "property_count": n.properties.len(), "compatible": compatible_of(n),
                           "status": n.properties.iter().find(|x| x.name == "status").and_then(|x| x.decoded["strings"][0].as_str())})
                })
                .collect();
            page(&rows, p.offset, p.limit)
        }
        "properties" => {
            let path =
                p.node_path.as_deref().ok_or_else(|| ToolError::invalid("view properties needs node_path, an exact node path such as /soc/uart@1000"))?;
            let node = tree
                .nodes
                .iter()
                .find(|n| n.path == path)
                .ok_or_else(|| ToolError::invalid(format!("No node at path {path:?}")).with_remediation("List paths with view nodes."))?;
            let rows: Vec<Value> = node
                .properties
                .iter()
                .map(|x| {
                    let shown = x.raw.len().min(p.max_hex_bytes);
                    json!({"name": x.name, "length": x.raw.len(), "hex": hex(x.raw.get(..shown).unwrap_or(&[])), "hex_truncated": shown < x.raw.len(), "value": x.decoded})
                })
                .collect();
            page(&rows, p.offset, p.limit)
        }
        "reservations" => page(&tree.reservations, p.offset, p.limit),
        "references" => page(&tree.references, p.offset, p.limit),
        "aliases" => {
            let rows: Vec<Value> =
                tree.aliases.iter().map(|(a, t)| json!({"alias": a, "path": t, "exists": tree.nodes.iter().any(|n| &n.path == t)})).collect();
            page(&rows, p.offset, p.limit)
        }
        _ => page(&candidates, p.offset, p.limit),
    };
    let root = tree.nodes.first();
    let limitations = vec![
        lim(
            "derived_values",
            "Decoded values are derived from the property name and its bytes (strings, 32-bit cells, reg tuples). Bindings give properties their real meaning; none is applied.",
        ),
        lim("references_partial", "Only interrupt-parent phandles are followed. Other phandle-valued properties are shown as cells, not resolved."),
        lim("overlays_not_applied", "Overlays and fixups are not interpreted; a blob that is an overlay shows its raw fragments."),
    ];
    finish(
        ctx,
        "firmware_devicetree_show",
        &input,
        params_json(&p),
        Report {
            result: json!({
                "sha256": input.subject.sha256,
                "blob_offset": start,
                "header": tree.header,
                "model": root.and_then(|n| n.properties.iter().find(|x| x.name == "model")).and_then(|x| x.decoded["strings"][0].as_str()),
                "root_compatible": root.map(compatible_of).unwrap_or_default(),
                "compatible_strings": compat,
                "counts": {"nodes": tree.nodes.len(), "properties": property_total, "reservations": tree.reservations.len(), "references": tree.references.len(), "aliases": tree.aliases.len(), "blobs_found_in_file": candidates.len()},
                "view": view,
                "items": items,
            }),
            summary: format!(
                "Devicetree v{} at offset {start}: {} node(s), {property_total} property(ies), {} reservation(s); showing {view}.",
                tree.header.version,
                tree.nodes.len(),
                tree.reservations.len()
            ),
            confidence: Confidence::Observed,
            limitations,
            coverage,
        },
    )
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct V8Params {
    /// Absolute path of the file; the active target when omitted.
    #[serde(default)]
    pub path: Option<String>,
    /// Shortest printable run reported, 4 to 256 characters.
    #[serde(default = "default_min_string")]
    pub min_string_length: usize,
    /// Most strings collected, up to 65536.
    #[serde(default = "default_max_strings")]
    pub max_strings: usize,
    #[serde(default)]
    pub offset: usize,
    #[serde(default = "default_limit")]
    pub limit: usize,
}

fn default_min_string() -> usize {
    8
}

fn default_max_strings() -> usize {
    2000
}

fn formats_v8_cache_show(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: V8Params = parse_params(params)?;
    if !(4..=256).contains(&p.min_string_length) {
        return Err(ToolError::invalid("min_string_length must be 4 to 256"));
    }
    if !(1..=65_536).contains(&p.max_strings) {
        return Err(ToolError::invalid("max_strings must be 1 to 65536"));
    }
    let input = static_input::load(ctx, p.path.as_deref(), static_input::DEFAULT_MAX_BYTES)?;
    ctx.report(None, format!("Reading {} as a V8 code cache", input.name));
    let c = v8cache::parse(&input.bytes).map_err(|e| format_err(e, "a V8 code cache"))?;
    let payload = input.bytes.get(c.payload_offset..).unwrap_or(&[]);
    let found = strings::extract(payload, c.payload_offset as u64, p.min_string_length, p.max_strings);
    let capped = found.len() >= p.max_strings;
    let (shown, coverage) = page(&found, p.offset, p.limit);
    let limitations = vec![
        lim(
            "payload_not_decoded",
            "The payload is V8's internal serialised form. It is not JavaScript source and is not decoded here; the strings are only readable byte runs in it.",
        ),
        lim(
            "roles_inferred",
            "Header word roles follow V8's usual code-cache layout. Only the payload-length word is confirmed by the file itself; the version and flag hashes can't be named without a table of V8 builds.",
        ),
        lim(
            "source_hash_is_a_length",
            "The source word is the length of the source the cache was made for (top bit: module). Tools like bytenode may have used a stand-in source of that length.",
        ),
    ];
    let mut limitations = limitations;
    if capped {
        limitations.push(lim("strings_capped", "max_strings was reached; later strings are not listed."));
    }
    finish(
        ctx,
        "formats_v8_cache_show",
        &input,
        params_json(&p),
        Report {
            result: json!({
                "sha256": input.subject.sha256,
                "header": c,
                "payload": {"offset": c.payload_offset, "length": c.payload_length, "sha256": craft_anything_evidence::sha256_hex(payload), "entropy_bits_per_byte": craft_anything_formats::entropy(payload)},
                "producer": "V8 code serializer (inferred from the 0xC0DE magic; the exact V8 build is not named)",
                "strings_found": found.len(),
                "strings": shown,
            }),
            summary: format!("V8 code cache: source length {}, payload {} bytes, {} readable string(s).", c.source_length, c.payload_length, found.len()),
            confidence: Confidence::Inferred,
            limitations,
            coverage,
        },
    )
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BeamParams {
    /// Absolute path of the file; the active target when omitted.
    #[serde(default)]
    pub path: Option<String>,
    /// summary (default), atoms, exports, locals, imports, lambdas, chunks, attributes or compile_info.
    #[serde(default)]
    pub view: Option<String>,
    /// Exact function name filter (exports, locals, imports, lambdas) or exact atom text.
    #[serde(default)]
    pub name: Option<String>,
    /// Exact arity filter.
    #[serde(default)]
    pub arity: Option<u32>,
    #[serde(default)]
    pub offset: usize,
    #[serde(default = "default_limit")]
    pub limit: usize,
}

fn formats_erlang_beam_show(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: BeamParams = parse_params(params)?;
    let view = p.view.clone().unwrap_or_else(|| "summary".into());
    const VIEWS: [&str; 9] = ["summary", "atoms", "exports", "locals", "imports", "lambdas", "chunks", "attributes", "compile_info"];
    if !VIEWS.contains(&view.as_str()) {
        return Err(bad_view(&view, &VIEWS));
    }
    let input = static_input::load(ctx, p.path.as_deref(), static_input::DEFAULT_MAX_BYTES)?;
    ctx.report(None, format!("Reading {} as a BEAM file", input.name));
    let b = beam::parse(&input.bytes).map_err(|e| format_err(e, "an Erlang BEAM file"))?;
    ctx.cancel.check()?;
    let keep = |name: &str, arity: u32| p.name.as_deref().is_none_or(|n| n == name) && p.arity.is_none_or(|a| a == arity);
    let missing = |what: &str| ToolError::unsupported(format!("This file has no {what} chunk, so there is nothing to list"));
    let (items, coverage): (Vec<Value>, Coverage) = match view.as_str() {
        "summary" => (Vec::new(), Coverage::complete(1)),
        "atoms" => {
            let rows: Vec<Value> = b
                .atoms
                .as_ref()
                .ok_or_else(|| missing("atom table (AtU8 or Atom)"))?
                .iter()
                .enumerate()
                .filter(|(_, a)| p.name.as_deref().is_none_or(|n| n == a.as_str()))
                .map(|(i, a)| json!({"index": i + 1, "atom": a}))
                .collect();
            page(&rows, p.offset, p.limit)
        }
        "exports" | "locals" => {
            let list = if view == "exports" { b.exports.as_ref().ok_or_else(|| missing("ExpT"))? } else { b.locals.as_ref().ok_or_else(|| missing("LocT"))? };
            let rows: Vec<&beam::Function> = list.iter().filter(|f| keep(&f.name, f.arity)).collect();
            page(&rows, p.offset, p.limit)
        }
        "imports" => {
            let rows: Vec<&beam::Import> = b.imports.as_ref().ok_or_else(|| missing("ImpT"))?.iter().filter(|i| keep(&i.function, i.arity)).collect();
            page(&rows, p.offset, p.limit)
        }
        "lambdas" => {
            let rows: Vec<&beam::Lambda> = b.lambdas.as_ref().ok_or_else(|| missing("FunT"))?.iter().filter(|l| keep(&l.function, l.arity)).collect();
            page(&rows, p.offset, p.limit)
        }
        "chunks" => page(&b.chunks, p.offset, p.limit),
        "attributes" => {
            let rows: Vec<Value> = b.attributes.as_ref().ok_or_else(|| missing("Attr"))?.iter().map(|(k, v)| json!({"key": k, "value": v})).collect();
            page(&rows, p.offset, p.limit)
        }
        _ => {
            let rows: Vec<Value> = b.compile_info.as_ref().ok_or_else(|| missing("CInf"))?.iter().map(|(k, v)| json!({"key": k, "value": v})).collect();
            page(&rows, p.offset, p.limit)
        }
    };
    let count = |o: Option<usize>| o.map_or(Value::Null, |n| json!(n));
    let mut limitations = vec![
        lim(
            "code_not_decoded",
            "Instructions aren't decoded and literals aren't rendered: this shows what the module defines, exports and calls, not what it does.",
        ),
        lim(
            "absent_is_null",
            "A table the file doesn't contain is null. A stripped BEAM may lack debug, attribute or compile-info chunks without changing how it runs.",
        ),
    ];
    for issue in &b.issues {
        limitations.push(lim("read_issue", issue.clone()));
    }
    finish(
        ctx,
        "formats_erlang_beam_show",
        &input,
        params_json(&p),
        Report {
            result: json!({
                "sha256": input.subject.sha256,
                "module": b.module,
                "form_size": b.form_size,
                "counts": {
                    "chunks": b.chunks.len(), "atoms": count(b.atoms.as_ref().map(Vec::len)), "exports": count(b.exports.as_ref().map(Vec::len)),
                    "locals": count(b.locals.as_ref().map(Vec::len)), "imports": count(b.imports.as_ref().map(Vec::len)), "lambdas": count(b.lambdas.as_ref().map(Vec::len)),
                },
                "code": b.code,
                "literals": b.literals,
                "attributes": if view == "summary" { json!(b.attributes) } else { Value::Null },
                "compile_info": if view == "summary" { json!(b.compile_info) } else { Value::Null },
                "view": view,
                "items": items,
            }),
            summary: format!(
                "BEAM module {}: {} export(s), {} import(s), {} chunk(s).",
                b.module.as_deref().unwrap_or("(unnamed)"),
                b.exports.as_ref().map_or(0, Vec::len),
                b.imports.as_ref().map_or(0, Vec::len),
                b.chunks.len()
            ),
            confidence: Confidence::Observed,
            limitations,
            coverage,
        },
    )
}

#[cfg(test)]
mod tests {
    use super::super::native_common::test_support::{call, call_err};
    use crate::Engine;
    use craft_anything_testkit::temp_file;
    use serde_json::json;

    /// A tiny devicetree: root with compatible, one child with reg.
    fn dtb() -> Vec<u8> {
        let strs = b"compatible\0reg\0#address-cells\0#size-cells\0".to_vec();
        let mut st: Vec<u8> = Vec::new();
        let tok = |v: &mut Vec<u8>, t: u32| v.extend(t.to_be_bytes());
        let prop = |v: &mut Vec<u8>, name_off: u32, val: &[u8]| {
            v.extend(3u32.to_be_bytes());
            v.extend((val.len() as u32).to_be_bytes());
            v.extend(name_off.to_be_bytes());
            v.extend(val);
            while !v.len().is_multiple_of(4) {
                v.push(0);
            }
        };
        tok(&mut st, 1);
        st.extend([0u8; 4]); // root name "" padded
        prop(&mut st, 0, b"acme,board\0");
        prop(&mut st, 15, &1u32.to_be_bytes());
        prop(&mut st, 30, &1u32.to_be_bytes());
        tok(&mut st, 1);
        st.extend(b"uart@10\0");
        prop(&mut st, 11, &[0, 0, 0, 0x10, 0, 0, 0, 0x20]);
        tok(&mut st, 2);
        tok(&mut st, 2);
        tok(&mut st, 9);
        let off_st = 40 + 16;
        let off_strs = off_st + st.len();
        let total = off_strs + strs.len();
        let mut out = Vec::new();
        for w in [0xd00d_feedu32, total as u32, off_st as u32, off_strs as u32, 40, 17, 16, 0, strs.len() as u32, st.len() as u32] {
            out.extend(w.to_be_bytes());
        }
        out.extend([0u8; 16]);
        out.extend(st);
        out.extend(strs);
        out
    }

    #[test]
    fn a_devicetree_lists_nodes_and_properties_and_is_found_inside_an_image() {
        let e = Engine::new(crate::testing::session());
        let blob = dtb();
        let p = temp_file("board.dtb", &blob);
        let v = call(&e, "firmware_devicetree_show", json!({"path": p}));
        assert_eq!(v["result"]["counts"]["nodes"], 2);
        assert_eq!(v["result"]["root_compatible"][0], "acme,board");
        assert_eq!(v["result"]["items"][1]["path"], "/uart@10");
        let props = call(&e, "firmware_devicetree_show", json!({"path": p, "view": "properties", "node_path": "/uart@10"}));
        assert_eq!(props["result"]["items"][0]["value"]["tuples"][0]["address"], "0x10");
        let mut image = vec![0xaau8; 128];
        image.extend(&blob);
        let q = temp_file("image.bin", &image);
        let v = call(&e, "firmware_devicetree_show", json!({"path": q}));
        assert_eq!(v["result"]["blob_offset"], 128);
        call_err(&e, "firmware_devicetree_show", json!({"path": q, "view": "properties"}));
        let none = temp_file("none.bin", &[0u8; 256]);
        call_err(&e, "firmware_devicetree_show", json!({"path": none}));
    }

    #[test]
    fn a_v8_cache_reports_its_header_and_admits_only_consistent_layouts() {
        let e = Engine::new(crate::testing::session());
        let mut file = Vec::new();
        for w in [0xc0de_0123u32, 1, 4321, 2, 40, 3] {
            file.extend(w.to_le_bytes());
        }
        let mut payload = vec![0u8; 40];
        payload[4..4 + 14].copy_from_slice(b"hello_from_jsc");
        file.extend(&payload);
        let p = temp_file("app.jsc", &file);
        let v = call(&e, "formats_v8_cache_show", json!({"path": p}));
        assert_eq!(v["result"]["header"]["source_length"], 4321);
        assert_eq!(v["result"]["header"]["header_size"], 24);
        assert!(v["result"]["strings"][0]["text"].as_str().unwrap().contains("hello_from_jsc"));
        assert_eq!(v["confidence"], "inferred");
        assert!(v["limitations"].to_string().contains("payload_not_decoded"));
        file.push(0);
        let bad = temp_file("bad.jsc", &file);
        call_err(&e, "formats_v8_cache_show", json!({"path": bad}));
        call_err(&e, "formats_v8_cache_show", json!({"path": p, "min_string_length": 2}));
    }

    #[test]
    fn a_beam_file_lists_its_functions_and_filters_by_name_and_arity() {
        let e = Engine::new(crate::testing::session());
        let chunk = |id: &[u8; 4], body: &[u8]| {
            let mut v = id.to_vec();
            v.extend((body.len() as u32).to_be_bytes());
            v.extend(body);
            while !v.len().is_multiple_of(4) {
                v.push(0);
            }
            v
        };
        let mut atoms = 2u32.to_be_bytes().to_vec();
        for a in ["m", "go"] {
            atoms.push(a.len() as u8);
            atoms.extend(a.as_bytes());
        }
        let mut exp = 2u32.to_be_bytes().to_vec();
        for w in [2u32, 0, 1, 2, 1, 2] {
            exp.extend(w.to_be_bytes());
        }
        let body: Vec<u8> = [b"BEAM".to_vec(), chunk(b"AtU8", &atoms), chunk(b"ExpT", &exp)].concat();
        let mut file = b"FOR1".to_vec();
        file.extend((body.len() as u32).to_be_bytes());
        file.extend(body);
        let p = temp_file("m.beam", &file);
        let v = call(&e, "formats_erlang_beam_show", json!({"path": p}));
        assert_eq!(v["result"]["module"], "m");
        assert_eq!(v["result"]["counts"]["exports"], 2);
        assert!(v["result"]["counts"]["imports"].is_null());
        let one = call(&e, "formats_erlang_beam_show", json!({"path": p, "view": "exports", "name": "go", "arity": 1}));
        assert_eq!(one["result"]["items"].as_array().unwrap().len(), 1);
        call_err(&e, "formats_erlang_beam_show", json!({"path": p, "view": "imports"}));
        let bad = temp_file("x.beam", b"not beam");
        call_err(&e, "formats_erlang_beam_show", json!({"path": bad}));
    }
}
