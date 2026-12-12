//! Static reader for GPU code inside any file: CUDA fat binaries, cubins, PTX text, AMD GPU code
//! objects and clang offload bundles. One tool, four views. No GPU disassembly and no link to the
//! host code that launches a kernel.

use super::elf_static_tools::{check_limits, d_limit, d_max_file, finish, partial};
use super::native_common::{page, params_json, spec};
use super::static_input;
use crate::tool::{Ctx, Effects, Requires, ToolOutput, ToolSpec, Toolset, parse_params, schema_of};
use craft_anything_evidence::{Coverage, CoverageStatus, Limitation, ToolError};
use craft_anything_formats::gpu_code::{self, Content, Encoding, Inventory, Limits};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeSet;

pub fn specs() -> Vec<ToolSpec> {
    vec![spec(
        "native_gpu_code_list",
        "GPU code objects",
        "Find GPU code in any file (PE, ELF, Mach-O or raw): CUDA fat binary containers and their wrapper record, standalone cubins, PTX text, AMD GPU code objects and clang offload bundles. The file is hashed whole and every object gets a positional id `<first 8 hex of SHA-256>:<n>`; a later call that passes ids is refused when the file changed. View `objects` (default) lists each object with its stored location, kind, target (sm_75, compute_80, gfx90a...), encoding and notes; `targets` groups them by target; `kernels` decodes the chosen objects (ids, targets, or all) and lists distinct kernel declarations from PTX `.entry` (with parameter count), cubin entry symbols (parameter count from the kernel attributes) and AMD `.kd` descriptors, each with provenance (`stored`: read from the bytes as they are in the file; `decoded`: read after decompressing) and per-object coverage; `ptx` pages the text of one PTX object, offsets and limit in UTF-16 units. Compression: fat binary entries marked LZ4 (flag 0x2000) or holding a Zstandard frame are decoded and kept only when the result has the declared size and is a valid ELF or PTX; compressed offload bundles (CCOB, zlib or Zstandard) are decoded when the result is an offload bundle, and their entries are listed with `container_id` and offsets inside the decoded bundle. Any other compression stays encoded and reports its location. A fat binary wrapper record whose data pointer maps (PE sections or ELF segments) to a fat binary gets `points_to_id`. Names are raw, never demangled. No GPU disassembly and no matching of kernels to host launches. Uses the active target unless path is given.",
        "Find the GPU programs inside a program or library and list the kernels they define.",
        Toolset::Formats,
        Effects::EVIDENCE | Effects::CARRIES_TARGET_CONTENT,
        Requires::Nothing,
        schema_of::<GpuParams>,
        native_gpu_code_list,
    )]
}

fn d_view() -> String {
    "objects".into()
}
fn d_max_objects() -> usize {
    50_000
}
fn d_max_kernels() -> usize {
    100_000
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GpuParams {
    /// Absolute path of the file; the active target when omitted.
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default = "d_max_file")]
    pub max_file_bytes: u64,
    /// `objects` (default), `targets`, `kernels` or `ptx`.
    #[serde(default = "d_view")]
    pub view: String,
    /// Object ids from an earlier call (`<sha8>:<n>`). Refused if the file's hash differs. For
    /// `ptx`, exactly one id.
    #[serde(default)]
    pub objects: Vec<String>,
    /// Keep only objects with one of these targets (for example `sm_75`, `gfx90a`).
    #[serde(default)]
    pub targets: Vec<String>,
    /// Most objects listed by the scan (1..=200000, default 50000).
    #[serde(default = "d_max_objects")]
    pub max_objects: usize,
    /// Most distinct kernels collected (1..=1000000, default 100000).
    #[serde(default = "d_max_kernels")]
    pub max_kernels: usize,
    /// First row to return; for `ptx`, the first UTF-16 unit.
    #[serde(default)]
    pub offset: usize,
    /// Rows per page (1..=5000, default 200); for `ptx`, UTF-16 units (1..=200000, default 20000
    /// when omitted).
    #[serde(default = "d_limit")]
    pub limit: usize,
}

const MAX_DECODED: u64 = 256 << 20;

fn id_of(sha8: &str, index: usize) -> String {
    format!("{sha8}:{index}")
}

fn parse_ids(sha8: &str, ids: &[String], n: usize) -> Result<Vec<usize>, ToolError> {
    let mut out = Vec::new();
    for id in ids {
        let (h, i) = id.split_once(':').ok_or_else(|| ToolError::invalid(format!("{id:?} is not an object id (<sha8>:<n>)")))?;
        if !h.eq_ignore_ascii_case(sha8) {
            return Err(ToolError::invalid(format!(
                "object id {id} belongs to a file with hash prefix {h}; this file's is {sha8}, so it changed or is a different file"
            ))
            .with_remediation("List the objects again and use the new ids."));
        }
        let i: usize = i.parse().map_err(|_| ToolError::invalid(format!("{id:?} has no object number")))?;
        if i >= n {
            return Err(ToolError::invalid(format!("object {id} does not exist; the file has {n} objects")));
        }
        if !out.contains(&i) {
            out.push(i);
        }
    }
    Ok(out)
}

fn object_row(sha8: &str, o: &gpu_code::GpuObject) -> Value {
    let mut v = serde_json::to_value(o).unwrap_or(Value::Null);
    if let Value::Object(m) = &mut v {
        m.insert("id".into(), json!(id_of(sha8, o.index)));
        m.insert("parent_id".into(), json!(o.parent.map(|p| id_of(sha8, p))));
        if let Some(t) = o.points_to {
            m.insert("points_to_id".into(), json!(id_of(sha8, t)));
        }
        if let Encoding::Within { container } = &o.encoding {
            m.insert("container_id".into(), json!(id_of(sha8, *container)));
        }
        m.insert("offset".into(), json!(format!("{:#x}", o.offset)));
        m.insert("offset_decimal".into(), json!(o.offset));
    }
    v
}

fn counts(inv: &Inventory) -> Value {
    let mut by_kind = std::collections::BTreeMap::<String, usize>::new();
    for o in &inv.objects {
        *by_kind.entry(serde_json::to_value(o.kind).ok().and_then(|v| v.as_str().map(str::to_string)).unwrap_or_default()).or_default() += 1;
    }
    let encoded = inv.objects.iter().filter(|o| matches!(o.encoding, Encoding::Encoded { .. })).count();
    let decoded = inv.objects.iter().filter(|o| o.encoding.is_decoded()).count();
    let ptx = inv.objects.iter().filter(|o| o.content == Content::Ptx).count();
    let cubin = inv.objects.iter().filter(|o| o.content == Content::Cubin).count();
    let amd = inv.objects.iter().filter(|o| o.content == Content::AmdCode).count();
    json!({"by_kind": by_kind, "ptx": ptx, "cubin": cubin, "amd_code": amd, "decoded": decoded, "encoded_not_decoded": encoded})
}

fn native_gpu_code_list(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: GpuParams = parse_params(params)?;
    let ptx_view = p.view == "ptx";
    if !matches!(p.view.as_str(), "objects" | "targets" | "kernels" | "ptx") {
        return Err(ToolError::invalid("view must be objects, targets, kernels or ptx"));
    }
    let limit_cap = if ptx_view { 200_000 } else { 5000 };
    if !(1..=limit_cap).contains(&p.limit) {
        return Err(ToolError::invalid(format!("limit must be 1..={limit_cap}")));
    }
    check_limits(p.max_file_bytes, 1, None)?;
    if !(1..=200_000).contains(&p.max_objects) || !(1..=1_000_000).contains(&p.max_kernels) {
        return Err(ToolError::invalid("max_objects must be 1..=200000 and max_kernels 1..=1000000"));
    }
    let input = static_input::load(ctx, p.path.as_deref(), p.max_file_bytes)?;
    let sha = input.subject.sha256.clone().unwrap_or_else(|| craft_anything_evidence::sha256_hex(&input.bytes));
    let sha8 = sha.get(..8).unwrap_or(&sha).to_string();
    let inv = gpu_code::inventory(&input.bytes, Limits { max_objects: p.max_objects, ..Limits::default() });
    let chosen_ids = parse_ids(&sha8, &p.objects, inv.objects.len())?;
    let wanted_targets: BTreeSet<String> = p.targets.iter().map(|t| t.to_ascii_lowercase()).collect();
    let selected: Vec<usize> = inv
        .objects
        .iter()
        .filter(|o| chosen_ids.is_empty() || chosen_ids.contains(&o.index))
        .filter(|o| wanted_targets.is_empty() || o.target.as_ref().is_some_and(|t| wanted_targets.contains(&t.to_ascii_lowercase())))
        .filter(|o| !(p.view == "kernels" && chosen_ids.is_empty() && o.content == Content::Container))
        .map(|o| o.index)
        .collect();

    let mut lims = vec![
        Limitation::new("no_gpu_disassembly", "GPU machine code is not disassembled and kernels are not matched to the host code that launches them."),
        Limitation::new("names_not_demangled", "Kernel and entry names are shown as written in the file."),
    ];
    if inv.truncated {
        lims.push(Limitation::new("list_capped", format!("Stopped at max_objects={}; more GPU objects may follow.", p.max_objects)));
    }
    let encoded = inv.objects.iter().filter(|o| matches!(o.encoding, Encoding::Encoded { .. })).count();
    if encoded > 0 {
        lims.push(Limitation::new(
            "encoded_objects",
            format!("{encoded} object(s) are stored in an encoding that was not decoded (unsupported compression, a compressed offload bundle or a failed check); their file locations are listed and their contents are not read."),
        ));
    }
    if inv.objects.is_empty() {
        lims.push(Limitation::new(
            "no_gpu_code_found",
            "No GPU code was found by scanning for fat binaries, ELF images for CUDA or AMD GPUs, PTX text and offload bundles. Text-form offload bundles and formats not listed are not searched.",
        ));
    }
    lims.extend(inv.warnings.iter().map(|w| Limitation::new("gpu_code_scan", w.clone())));

    let base = |extra: Value| {
        let mut m = json!({
            "path": input.path, "sha256": sha, "id_prefix": sha8, "host_format": inv.host_format, "host_sections": inv.host_sections,
            "object_total": inv.objects.len(), "counts": counts(&inv), "scan_truncated": inv.truncated,
        });
        if let (Value::Object(a), Value::Object(b)) = (&mut m, extra) {
            a.extend(b);
        }
        m
    };

    match p.view.as_str() {
        "objects" => {
            let rows: Vec<Value> = selected.iter().filter_map(|&i| inv.objects.get(i)).map(|o| object_row(&sha8, o)).collect();
            let (rows, cov) = page(&rows, p.offset, p.limit);
            let summary = format!(
                "{} GPU code object(s) in a {} file ({} PTX, {} cubin, {} AMD code object(s); {} encoded without decoding).",
                inv.objects.len(),
                inv.host_format,
                counts(&inv)["ptx"],
                counts(&inv)["cubin"],
                counts(&inv)["amd_code"],
                encoded
            );
            let result = base(json!({"selected": selected.len(), "objects": rows}));
            finish(ctx, "native_gpu_code_list", &input, params_json(&p), result, summary, partial(cov, inv.truncated), lims)
        }
        "targets" => {
            let t = gpu_code::targets(&inv);
            let rows: Vec<Value> = t
                .iter()
                .filter(|r| wanted_targets.is_empty() || wanted_targets.contains(&r.target.to_ascii_lowercase()))
                .map(|r| {
                    let mut v = serde_json::to_value(r).unwrap_or(Value::Null);
                    if let Value::Object(m) = &mut v {
                        m.insert("object_ids".into(), json!(r.object_indexes.iter().map(|&i| id_of(&sha8, i)).collect::<Vec<_>>()));
                        m.remove("object_indexes");
                    }
                    v
                })
                .collect();
            let (rows, cov) = page(&rows, p.offset, p.limit);
            let summary = format!("{} target(s) across {} GPU code object(s).", t.len(), inv.objects.len());
            finish(ctx, "native_gpu_code_list", &input, params_json(&p), base(json!({"targets": rows})), summary, partial(cov, inv.truncated), lims)
        }
        "kernels" => {
            let rep = gpu_code::kernels(&input.bytes, &inv, &selected, p.max_kernels, MAX_DECODED);
            let unsupported = rep.coverage.iter().filter(|c| c.status == "unsupported").count();
            let partial_n = rep.coverage.iter().filter(|c| c.status == "partial").count();
            let rows: Vec<Value> = rep
                .kernels
                .iter()
                .map(|k| {
                    let mut v = serde_json::to_value(k).unwrap_or(Value::Null);
                    if let Value::Object(m) = &mut v {
                        m.insert("object_ids".into(), json!(k.objects.iter().map(|&i| id_of(&sha8, i)).collect::<Vec<_>>()));
                        m.remove("objects");
                    }
                    v
                })
                .collect();
            let cov_rows: Vec<Value> = rep
                .coverage
                .iter()
                .filter(|c| c.status != "unsupported" || inv.objects.get(c.object).is_some_and(|o| o.content != Content::Container))
                .map(|c| {
                    let mut v = serde_json::to_value(c).unwrap_or(Value::Null);
                    if let Value::Object(m) = &mut v {
                        m.insert("object_id".into(), json!(id_of(&sha8, c.object)));
                        m.remove("object");
                    }
                    v
                })
                .collect();
            let (rows, cov) = page(&rows, p.offset, p.limit);
            let real_unsupported = cov_rows.iter().filter(|c| c["status"] == "unsupported").count();
            if real_unsupported > 0 {
                lims.push(Limitation::new(
                    "objects_unsupported",
                    format!(
                        "{real_unsupported} chosen object(s) could not be read for kernels (encoded or not a format with a kernel reader); see object_coverage."
                    ),
                ));
            }
            if partial_n > 0 {
                lims.push(Limitation::new("kernel_list_capped", format!("{partial_n} object(s) hit max_kernels={}.", p.max_kernels)));
            }
            let summary = format!(
                "{} distinct kernel declaration(s) from {} object(s){}.",
                rep.kernels.len(),
                selected.len().saturating_sub(unsupported.saturating_sub(real_unsupported)),
                if real_unsupported > 0 { format!("; {real_unsupported} object(s) not readable") } else { String::new() }
            );
            let degraded = real_unsupported > 0 || partial_n > 0 || inv.truncated;
            let mut cov = cov;
            if degraded {
                cov.status = CoverageStatus::Partial;
            }
            let result = base(json!({"selected": selected.len(), "kernel_total": rep.kernels.len(), "kernels": rows, "object_coverage": cov_rows}));
            finish(ctx, "native_gpu_code_list", &input, params_json(&p), result, summary, cov, lims)
        }
        _ => {
            let idx = match selected.as_slice() {
                [one] if chosen_ids.len() == 1 => *one,
                _ => return Err(ToolError::invalid("view ptx needs exactly one object id in objects").with_remediation("Pick a PTX object from view objects.")),
            };
            let o = inv.objects.get(idx).ok_or_else(|| ToolError::invalid("no such object"))?;
            if o.content != Content::Ptx {
                return Err(ToolError::invalid(format!("object {} is not PTX text", id_of(&sha8, idx))));
            }
            let bytes = gpu_code::object_bytes(&input.bytes, &inv, o, MAX_DECODED).map_err(|e| {
                ToolError::unsupported(format!(
                    "PTX object {} cannot be read: {e}. Its encoded bytes are at file offset {:#x}, {} bytes.",
                    id_of(&sha8, idx),
                    o.offset,
                    o.size
                ))
            })?;
            let text = String::from_utf8_lossy(&bytes);
            let limit = if p.limit == d_limit() { 20_000 } else { p.limit };
            let (slice, total) = gpu_code::utf16_page(&text, p.offset, limit);
            let end = p.offset.saturating_add(limit).min(total);
            let next = (end < total).then_some(end);
            let cov = Coverage {
                status: if next.is_some() || p.offset > 0 { CoverageStatus::Partial } else { CoverageStatus::Complete },
                examined: Some(end.saturating_sub(p.offset.min(end)) as u64),
                total: Some(total as u64),
                next_offset: next.map(|n| n as u64),
            };
            let summary = format!("PTX text of {}: UTF-16 units {}..{} of {}.", id_of(&sha8, idx), p.offset.min(total), end, total);
            lims.push(Limitation::new("text_lossy", "Bytes that are not valid UTF-8 are shown as replacement characters."));
            let result = base(json!({"object": object_row(&sha8, o), "provenance": if o.encoding.is_decoded() { "decoded" } else { "stored" },
                "text_units_total": total, "offset": p.offset, "next_offset": next, "text": slice}));
            finish(ctx, "native_gpu_code_list", &input, params_json(&p), result, summary, cov, lims)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::native_common::test_support::{call, call_err, engine_with};
    use serde_json::json;

    const PTX: &str = ".version 7.2\n.target sm_80\n.visible .entry gpu_main(\n\t.param .u64 a\n)\n{\n\tret;\n}\n";

    fn host() -> Vec<u8> {
        let mut h = vec![0u8; 64];
        h.extend_from_slice(PTX.as_bytes());
        h.push(0);
        h
    }

    #[test]
    fn objects_get_ids_bound_to_the_file_and_kernels_use_them() {
        let e = engine_with("host.bin", &host());
        let r = call(&e, "native_gpu_code_list", json!({}));
        let id = r["result"]["objects"][0]["id"].as_str().unwrap().to_string();
        assert!(id.starts_with(r["result"]["id_prefix"].as_str().unwrap()));
        let k = call(&e, "native_gpu_code_list", json!({"view": "kernels", "objects": [id.clone()]}));
        assert_eq!(k["result"]["kernels"][0]["name"], "gpu_main");
        assert_eq!(k["result"]["kernels"][0]["params"], 1);
        let t = call(&e, "native_gpu_code_list", json!({"view": "ptx", "objects": [id.clone()], "limit": 10}));
        assert_eq!(t["result"]["text"].as_str().unwrap().len(), 10);
        assert!(t["result"]["next_offset"].as_u64().unwrap() > 0);
        // An id from another file is refused, not silently reinterpreted.
        let other = engine_with("other.bin", &[host(), b"changed".to_vec()].concat());
        let err = call_err(&other, "native_gpu_code_list", json!({"view": "kernels", "objects": [id]}));
        assert!(err.message.contains("changed") || err.message.contains("different"));
    }

    #[test]
    fn a_file_without_gpu_code_says_so_without_claiming_absence_of_the_feature() {
        let e = engine_with("plain.bin", b"nothing here");
        let r = call(&e, "native_gpu_code_list", json!({}));
        assert_eq!(r["result"]["object_total"], 0);
        assert!(r["limitations"].as_array().unwrap().iter().any(|l| l["code"] == "no_gpu_code_found"));
    }
}
