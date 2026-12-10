//! Web scripts and captures, offline: exporting captured scripts, mapping bundle positions back
//! through source maps, inspecting HAR network captures, and recovering readable sources from
//! minified bundles.

use super::artifact_tools::{
    WALK_CUT_NOTE, WalkOptions, abs_path, create_absent_dir, env, nothing_found_error, read_capped, rel_to, resolve_evidence_input, unlisted_limitation,
    unlisted_note, unlisted_under, walk_dir, write_new_file,
};
use crate::tool::{Ctx, Effects, Requires, ToolOutput, ToolSpec, Toolset, parse_params, schema_of};
use craft_anything_analysis::web_flows;
use craft_anything_analysis::web_har::{HarOptions, contains_hidden_value, inspect_capture};
use craft_anything_analysis::web_openapi::export_openapi;
use craft_anything_analysis::web_proto::{self, Framing};
use craft_anything_analysis::web_scripts::{
    ExtractedScripts, ScriptBudget, parse_map, plan_layout, scripts_from_capture_within, scripts_from_har_within, trace_location,
};
use craft_anything_evidence::{
    Authority, Confidence, Coverage, CoverageStatus, ErrorCode, EvidenceBuilder, Limitation, Location, Subject, ToolError, sha256_hex,
};
use craft_anything_js::recover::{RewriteLevel, pretty_print, recover_modules, safe_module_path};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};
use std::path::{Path, PathBuf};

pub fn specs() -> Vec<ToolSpec> {
    vec![
        ToolSpec {
            id: "web_scripts_save",
            title: "Export captured scripts",
            summary: "Write the scripts held by a web capture (page inspection or walkthrough evidence, a capture JSON file, or a HAR with saved bodies) into a new folder as files/<host>/<path> plus manifest.json; query variants and collisions get content-hash names with a stated reason. The result names the folder to pass to js_app_map.",
            beginner: "Save the JavaScript a website loaded into a folder you can analyse.",
            toolset: Toolset::Javascript,
            effects: Effects::MUTATES_SESSION.union(Effects::WRITES_FILESYSTEM),
            requires: Requires::Nothing,
            input_schema: schema_of::<ExportParams>,
            run: web_scripts_save,
        },
        ToolSpec {
            id: "js_source_locate",
            title: "Find the original source line",
            summary: "Map a position in generated (bundled/minified) JavaScript back to its original file, line, column and name through a source map (a .map file, a script's sourceMappingURL, or an inline data: map). Lines are 1-based, columns 0-based UTF-16. Returns every original position at that point and nearby original source when the map embeds it.",
            beginner: "Turn a location in squashed website code back into the original source file and line.",
            toolset: Toolset::Javascript,
            effects: Effects::EVIDENCE,
            requires: Requires::Nothing,
            input_schema: schema_of::<TraceLocationParams>,
            run: js_source_locate,
        },
        ToolSpec {
            id: "web_recording_show",
            title: "Inspect a network recording",
            summary: "Read a network recording offline: a HAR capture, a mitmproxy flow dump (tnetstring), a Fiddler .saz session archive or a QUIC qlog trace (format is detected from the bytes; set `format` to override). Same view for all: requests, methods, statuses, hosts, timings and an API surface grouped by method + origin + path template, with JSON bodies reduced to outlines (no values) and protobuf/gRPC bodies reduced to field-number outlines plus the gRPC status. Cookies, credential headers, URL user-info and credential-like query values are never kept; secrets the caller names are redacted in raw, URL-encoded and JSON-escaped forms. Paged (offset/limit) or pick entries with record_numbers. qlog has no bodies and no wall-clock times (stream byte unions and endpoint-declared loss are in capture_details); password-protected .saz archives are refused. Bodies stored compressed (gzip, deflate, br) are decompressed up to 64 MiB for the outline; a body that is already plain text is read as recorded. Decode one body in depth with web_body_decode.",
            beginner: "Understand which servers an app talked to and what it asked for, from a saved recording, without exposing passwords or cookies.",
            toolset: Toolset::Formats,
            effects: Effects::EVIDENCE,
            requires: Requires::Nothing,
            input_schema: schema_of::<NetworkCaptureParams>,
            run: web_recording_show,
        },
        ToolSpec {
            id: "web_body_decode",
            title: "Decode a protobuf or gRPC body",
            summary: "Read one recorded request or response body, with or without a schema. Without one: protobuf fields by number with wire type, a guessed kind (varint, fixed, string, bytes, nested message) and the other plausible readings as candidates. With proto_files (.proto text, proto2/proto3, imports between the given files) and/or descriptor_set (a FileDescriptorSet binary): field names and typed values (enums, repeated and packed, maps, oneof, nested messages); the message type is message_type, or for gRPC the request or response type of the `/package.Service/Method` path when the schema declares that service. Fields the schema lacks or whose wire type disagrees are listed by number, never coerced; groups and extensions are not read. Handles gRPC length-prefixed frames (framing auto, raw, grpc, grpc-web or grpc-web-text), per-frame messages, the trailer grpc-status and grpc-message. Works on any recording web_recording_show reads. gzip, deflate and brotli (br) content encoding (also listed, such as `gzip, br`) and gzip-compressed gRPC messages are undone, each capped at 64 MiB decoded (more is an error, not a cut copy); other compression is reported as unknown. Shape only by default; include_values=true adds numbers and short text (redacted against hidden_values), so only turn it on for bodies that cannot hold credentials. Nothing is guessed past what the bytes allow: a body that does not parse is reported as not decoded.",
            beginner: "Look inside a binary app-to-server message (protobuf or gRPC) from a recording without needing the .proto file.",
            toolset: Toolset::Formats,
            effects: Effects::EVIDENCE | Effects::CARRIES_TARGET_CONTENT,
            requires: Requires::Nothing,
            input_schema: schema_of::<BodyDecodeParams>,
            run: web_body_decode,
        },
        ToolSpec {
            id: "web_openapi_export",
            title: "Export the observed API as OpenAPI",
            summary: "Write the backend API a HAR capture observed as one OpenAPI 3.1 document per host: one operation per method and path template, with query parameters, request and response shapes by status. A field is required only if it appeared in every sample, and every operation and field keeps its sample count (x-observed-samples). Shapes only: no body value, cookie or credential is kept, and every path segment becomes a {segment_1}, {segment_2}... parameter, versions and common words included, unless you list it in literal_segments; a listed word that matches a hidden value is dropped and only counted. Secrets the caller names are redacted. It describes what was seen once, not the full server API.",
            beginner: "Turn a saved recording of an app's network traffic into an API description other tools can read, without exposing passwords or personal data.",
            toolset: Toolset::Formats,
            effects: Effects::EVIDENCE,
            requires: Requires::Nothing,
            input_schema: schema_of::<OpenApiExportParams>,
            run: web_openapi_export,
        },
        ToolSpec {
            id: "js_sources_restore",
            title: "Recover readable sources",
            summary: "Turn minified bundles back into readable files in a new folder: split webpack/esbuild/browserify module tables into one file per module, pretty-print everything, apply safe unminify rewrites (!0→true, void 0→undefined, statement sequences, webpack module parameter names via scope analysis) and write original files embedded in source maps. manifest.json records every input digest, module byte range and output file, and says when its path or entry budget left originals out.",
            beginner: "Make squashed JavaScript readable again and split a bundle back into its original pieces.",
            toolset: Toolset::Javascript,
            effects: Effects::MUTATES_SESSION.union(Effects::WRITES_FILESYSTEM),
            requires: Requires::Nothing,
            input_schema: schema_of::<RecoverParams>,
            run: js_sources_restore,
        },
    ]
}

// ---------------------------------------------------------------------------------------------
// web_scripts_save

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ExportParams {
    /// Capture evidence (inline or {"kind":"saved","evidence_id":…}) whose result lists scripts with url and source.
    #[serde(default)]
    pub capture: Option<Value>,
    /// Or an absolute path to a capture JSON file or a HAR file.
    #[serde(default)]
    pub capture_path: Option<String>,
    /// Absolute path of a folder that does not exist yet.
    pub output_directory: String,
    /// Most scripts written.
    #[serde(default = "default_max_scripts")]
    pub max_scripts: usize,
    /// Most bytes written in total.
    #[serde(default = "default_max_bytes")]
    pub max_bytes: u64,
}

fn default_max_scripts() -> usize {
    5_000
}
fn default_max_bytes() -> u64 {
    512 * 1024 * 1024
}

fn web_scripts_save(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: ExportParams = parse_params(params)?;
    let mut links = Vec::new();
    // Only the scripts that fit the export's limits are copied out of the capture and planned;
    // the rest are listed as skipped by URL.
    let budget = ScriptBudget { max_scripts: p.max_scripts, max_bytes: p.max_bytes };
    let (extracted, source_name): (ExtractedScripts, String) = match (&p.capture, &p.capture_path) {
        (Some(c), None) => {
            let ev = resolve_evidence_input(ctx, c, &[])?;
            links.push(ev.id.clone());
            (scripts_from_capture_within(&ev.result, budget), ev.subject.name.clone().unwrap_or_else(|| ev.id.clone()))
        }
        (None, Some(path)) => {
            let path = abs_path(path, "capture_path")?;
            let bytes = read_capped(&path, 512 * 1024 * 1024)?;
            let v: Value = serde_json::from_slice(&bytes).map_err(|e| ToolError::invalid(format!("capture is not JSON: {e}")))?;
            let s = if v.pointer("/log/entries").is_some() {
                // The HAR reader parses the bytes itself; don't hold this copy meanwhile.
                drop(v);
                scripts_from_har_within(&bytes, 200_000, budget).map_err(ToolError::invalid)?
            } else {
                scripts_from_capture_within(&v, budget)
            };
            (s, path.display().to_string())
        }
        _ => return Err(ToolError::invalid("pass exactly one of capture or capture_path")),
    };
    if extracted.seen() == 0 {
        return Err(ToolError::invalid("the capture holds no script sources")
            .with_remediation("Captures need script text (url + source); HAR files need saved response bodies."));
    }
    let seen = extracted.seen();
    let ExtractedScripts { scripts, over_budget, .. } = extracted;
    let out = create_absent_dir(&p.output_directory)?;
    let plan = plan_layout(&scripts);
    let mut written = Vec::new();
    let mut skipped: Vec<Value> = over_budget.into_iter().map(|url| json!({"url": url, "reason": "count or size limit reached"})).collect();
    let mut total = 0u64;
    for (i, (s, f)) in scripts.iter().zip(plan.iter()).enumerate() {
        if i % 64 == 0 {
            ctx.cancel.check()?;
        }
        if written.len() >= p.max_scripts || total.saturating_add(s.text.len() as u64) > p.max_bytes {
            skipped.push(json!({"url": s.url, "reason": "count or size limit reached"}));
            continue;
        }
        let comps: Vec<String> = f.path.split('/').map(String::from).collect();
        match write_new_file(&out, &comps, s.text.as_bytes()) {
            Ok(_) => {
                total += s.text.len() as u64;
                written.push(f.clone());
            }
            Err(r) => skipped.push(json!({"url": s.url, "reason": r})),
        }
    }
    let manifest = json!({"format": "craft-anything-web-script-export", "version": 1, "source": source_name, "scripts": written, "skipped": skipped});
    let manifest_bytes = serde_json::to_vec_pretty(&manifest).map_err(|e| ToolError::internal(e.to_string()))?;
    write_new_file(&out, &["manifest.json".to_string()], &manifest_bytes).map_err(|e| ToolError::new(ErrorCode::FileError, e))?;
    let files_dir = out.join("files");
    let summary = format!("Exported {} script(s) ({total} bytes) to {}.", written.len(), out.display());
    let mut b = EvidenceBuilder::new("web_scripts_save", Subject { kind: "web-capture".into(), sha256: None, name: Some(source_name) }, env(ctx))
        .params(json!({"output_directory": out, "max_scripts": p.max_scripts}))
        .result(json!({"output_directory": out, "manifest": out.join("manifest.json"), "files_folder": files_dir, "scripts": written, "skipped": skipped, "bytes": total}))
        .summary(summary)
        .confidence(Confidence::Derived)
        .coverage(Coverage { status: if skipped.is_empty() { CoverageStatus::Complete } else { CoverageStatus::Partial }, examined: Some(written.len() as u64), total: Some(seen as u64), next_offset: None })
        .location(Location::new("path", out.display().to_string()));
    for l in links {
        b = b.link(l);
    }
    Ok(ToolOutput::evidence(b.build()?))
}

// ---------------------------------------------------------------------------------------------
// js_source_locate

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TraceLocationParams {
    /// Absolute path of the .map file.
    #[serde(default)]
    pub source_map_path: Option<String>,
    /// Or the generated script: its sourceMappingURL (a sibling file or an inline data: URL) is followed.
    #[serde(default)]
    pub script_path: Option<String>,
    /// Generated line, 1-based.
    pub line: u32,
    /// Generated column, 0-based (UTF-16 code units).
    #[serde(default)]
    pub column: u32,
    /// Original-source lines of context around each hit.
    #[serde(default = "default_context")]
    pub context_lines: u32,
}

fn default_context() -> u32 {
    3
}

fn js_source_locate(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: TraceLocationParams = parse_params(params)?;
    if p.line == 0 {
        return Err(ToolError::invalid("line is 1-based; 0 is not a line"));
    }
    let (map_bytes, map_label): (Vec<u8>, String) = match (&p.source_map_path, &p.script_path) {
        (Some(m), _) => {
            let path = abs_path(m, "source_map_path")?;
            (read_capped(&path, 64 * 1024 * 1024)?, path.display().to_string())
        }
        (None, Some(s)) => {
            let path = abs_path(s, "script_path")?;
            let text = String::from_utf8_lossy(&read_capped(&path, 256 * 1024 * 1024)?).into_owned();
            let url = craft_anything_formats::sourcemap::find_source_mapping_url(&text).ok_or_else(|| {
                ToolError::new(ErrorCode::FeatureMissing, "script has no sourceMappingURL comment")
                    .with_remediation("Pass source_map_path if you have the map file.")
            })?;
            if url.starts_with("data:") {
                (
                    craft_anything_formats::sourcemap::decode_data_url(&url).ok_or_else(|| ToolError::invalid("the inline source map is not valid base64"))?,
                    "inline map".to_string(),
                )
            } else if url.contains("://") {
                return Err(ToolError::new(ErrorCode::FeatureMissing, format!("the source map lives at {url}; this tool does not download"))
                    .with_remediation("Download the map and pass source_map_path."));
            } else {
                let rel = url.split(['?', '#']).next().unwrap_or(&url);
                let comps = super::artifact_tools::safe_components(rel).map_err(|r| ToolError::invalid(format!("sourceMappingURL {url:?}: {r}")))?;
                let mp = comps.iter().fold(path.parent().map(Path::to_path_buf).unwrap_or_default(), |acc, c| acc.join(c));
                (read_capped(&mp, 64 * 1024 * 1024)?, mp.display().to_string())
            }
        }
        (None, None) => return Err(ToolError::invalid("pass source_map_path or script_path")),
    };
    let map = parse_map(&map_bytes).map_err(|e| ToolError::new(ErrorCode::GarbledOutput, e))?;
    let r = trace_location(&map, p.line, p.column, p.context_lines.min(50));
    let first = r["original_positions"].get(0).cloned();
    let summary = match &first {
        Some(f) => format!(
            "{}:{}:{} maps to {}:{}:{}{}",
            "generated",
            p.line,
            p.column,
            f["source"].as_str().unwrap_or("?"),
            f["line"],
            f["column"],
            f["name"].as_str().map(|n| format!(" ({n})")).unwrap_or_default()
        ),
        None => format!("No mapping at generated {}:{}.", p.line, p.column),
    };
    let ev =
        EvidenceBuilder::new("js_source_locate", Subject { kind: "source-map".into(), sha256: Some(sha256_hex(&map_bytes)), name: Some(map_label) }, env(ctx))
            .params(json!({"line": p.line, "column": p.column, "source_map_path": p.source_map_path, "script_path": p.script_path}))
            .result(r)
            .summary(summary)
            .confidence(Confidence::Derived)
            .limitation(Limitation::new("map_trust", "A source map is the bundler's claim about origins; it can be stale or wrong."))
            .build()?;
    Ok(ToolOutput::evidence(ev))
}

// ---------------------------------------------------------------------------------------------
// web_recording_show

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum CaptureFormat {
    #[default]
    Auto,
    Har,
    /// mitmproxy flow dump (tnetstring).
    Mitmproxy,
    /// Fiddler session archive (.saz).
    Saz,
    /// QUIC qlog (JSON or JSON-SEQ).
    Qlog,
}

impl CaptureFormat {
    fn label(self) -> Option<&'static str> {
        match self {
            CaptureFormat::Auto => None,
            CaptureFormat::Har => Some("har"),
            CaptureFormat::Mitmproxy => Some("mitmproxy"),
            CaptureFormat::Saz => Some("saz"),
            CaptureFormat::Qlog => Some("qlog"),
        }
    }
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NetworkCaptureParams {
    /// Absolute path of the capture file.
    pub path: String,
    #[serde(default)]
    pub format: CaptureFormat,
    /// Only these entries (0-based), in full.
    #[serde(default)]
    pub record_numbers: Option<Vec<usize>>,
    /// Values to redact wherever they appear (tokens, emails, ids). Only their count is recorded.
    #[serde(default)]
    pub hidden_values: Vec<String>,
    #[serde(default)]
    pub offset: usize,
    /// Entries per page (1–1000).
    #[serde(default = "default_entry_limit")]
    pub limit: usize,
}

fn default_entry_limit() -> usize {
    50
}

/// Read a capture file and refuse formats the built-in engine does not read.
/// An error from reading the capture that does not repeat a hidden value, which the capture's path
/// may contain: the code stays, and the words become generic.
fn without_hidden_values(e: ToolError, hidden: &[String]) -> ToolError {
    let text = format!("{} {} {:?}", e.message, e.remediation.as_deref().unwrap_or(""), e.details);
    if !contains_hidden_value(&text, hidden) {
        return e;
    }
    let mut safe = ToolError::new(e.code, "The capture could not be read.");
    safe.remediation = Some("Check that the capture path is absolute and names a regular file you can read.".into());
    safe
}

/// Read a capture file for the tools that only understand HAR (the OpenAPI export, the endpoint comparison).
pub(crate) fn read_har_file(path_text: &str, format: CaptureFormat, hidden: &[String]) -> Result<(PathBuf, Vec<u8>), ToolError> {
    let (path, bytes, label) = read_capture_file(path_text, format, hidden)?;
    if label != "har" {
        return Err(ToolError::new(ErrorCode::FeatureMissing, format!("this tool reads HAR captures; this one is {label}"))
            .with_remediation("Inspect it with web_recording_show, or export it to HAR first."));
    }
    Ok((path, bytes))
}

/// Read a recording and name its format: the caller's choice, else what the bytes look like.
fn read_capture_file(path_text: &str, format: CaptureFormat, hidden: &[String]) -> Result<(PathBuf, Vec<u8>, &'static str), ToolError> {
    let (path, bytes) = abs_path(path_text, "path")
        .and_then(|path| read_capped(&path, 512 * 1024 * 1024).map(|bytes| (path, bytes)))
        .map_err(|e| without_hidden_values(e, hidden))?;
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let label = match format.label() {
        Some(l) => l,
        None => web_flows::detect(&bytes, &name).ok_or_else(|| {
            ToolError::new(ErrorCode::NotSupported, "This file is not a recognised network recording.")
                .with_remediation("Pass a HAR, a mitmproxy flow dump, a Fiddler .saz archive or a qlog file; set `format` if detection is wrong.")
        })?,
    };
    Ok((path, bytes, label))
}

fn web_recording_show(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: NetworkCaptureParams = parse_params(params)?;
    let (path, bytes, label) = read_capture_file(&p.path, p.format, &p.hidden_values)?;
    let limit = p.limit.clamp(1, 1000);
    let opts = HarOptions { hidden_values: p.hidden_values.clone(), offset: p.offset, limit, record_numbers: p.record_numbers.clone(), max_entries: 500_000 };
    let read_err = |e: String| {
        let shown = path.to_string_lossy();
        let shown = if contains_hidden_value(&shown, &p.hidden_values) { "capture" } else { &shown };
        ToolError::new(ErrorCode::GarbledOutput, format!("{shown}: {e}")).with_remediation(
            "Pass a HAR 1.2 file, a mitmproxy flow dump, a Fiddler .saz archive (not password-protected) or a qlog file; set `format` if detection chose wrongly.",
        )
    };
    let cap = web_flows::parse_capture(&bytes, label, opts.max_entries).map_err(read_err)?;
    let r = inspect_capture(&cap, &opts).map_err(read_err)?;
    let total = r["entries_total"].as_u64().unwrap_or(0);
    let shown = r["entries"].as_array().map_or(0, Vec::len) as u64;
    let file_digest = sha256_hex(&bytes);
    // A file whose digest is itself a declared secret must not leak through the subject.
    let digest_is_secret = p.hidden_values.contains(&file_digest);
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).filter(|n| !contains_hidden_value(n, &p.hidden_values));
    let summary = format!(
        "{} requests to {} host(s); {} API operation(s); statuses {}.",
        r["summary"]["entries"],
        r["summary"]["hosts"].as_object().map_or(0, |m| m.len()),
        r["api_surface"].as_array().map_or(0, Vec::len),
        r["summary"]["statuses"].as_object().map(|m| m.iter().map(|(k, v)| format!("{k}×{v}")).collect::<Vec<_>>().join(", ")).unwrap_or_default()
    );
    let coverage = if p.record_numbers.is_some() {
        Coverage { status: CoverageStatus::Partial, examined: Some(shown), total: Some(total), next_offset: None }
    } else {
        Coverage::page(shown, total, p.offset as u64)
    };
    let mut b = EvidenceBuilder::new(
        "web_recording_show",
        Subject { kind: "capture".into(), sha256: (!digest_is_secret).then_some(file_digest), name },
        env(ctx),
    )
    .params(
        json!({"format": label, "offset": p.offset, "limit": limit, "record_numbers": p.record_numbers, "sensitive_value_declarations": p.hidden_values.len()}),
    )
    .result(r)
    .summary(summary)
    .confidence(Confidence::Observed)
    .authority(Authority::EarlierRecord)
    .limitation(Limitation::new("values_not_kept", "Body values, cookies and credentials are deliberately not kept; JSON bodies are reduced to their outline."))
    .limitation(Limitation::new("historical", "A recording shows what happened once, not every request the app can make."))
    .coverage(coverage);
    for (i, note) in cap.notes.iter().enumerate() {
        b = b.limitation(Limitation::new(format!("{label}_note_{}", i + 1), note.clone()));
    }
    if total == 0 {
        b = b.limitation(Limitation::new("empty", "The capture has no entries."));
    }
    Ok(ToolOutput::evidence(b.build()?))
}

// ---------------------------------------------------------------------------------------------
// web_openapi_export

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OpenApiExportParams {
    /// Absolute path of the HAR capture.
    pub path: String,
    #[serde(default)]
    pub format: CaptureFormat,
    /// Values to redact wherever they appear (tokens, emails, ids). Only their count is recorded.
    #[serde(default)]
    pub hidden_values: Vec<String>,
    /// Path segments to keep as written (for example `api`, `v1`, `users`). Every other segment
    /// becomes `{segment_N}`. An entry that matches a hidden value is dropped and only counted.
    #[serde(default)]
    pub literal_segments: Vec<String>,
}

// ---------------------------------------------------------------------------------------------
// web_body_decode

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum BodySide {
    Request,
    #[default]
    Response,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum FramingParam {
    /// Chosen from the content type, else tried as gRPC frames, then as one raw message.
    #[default]
    Auto,
    /// One protobuf message with no framing.
    Raw,
    Grpc,
    GrpcWeb,
    /// gRPC-web frames carried as base64 text.
    GrpcWebText,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BodyDecodeParams {
    /// Absolute path of the recording (HAR, mitmproxy flows, Fiddler .saz, qlog).
    pub path: String,
    #[serde(default)]
    pub format: CaptureFormat,
    /// Entry to read (0-based, the `ordinal` web_recording_show lists).
    pub record_number: usize,
    /// request or response (default).
    #[serde(default)]
    pub body: BodySide,
    #[serde(default)]
    pub framing: FramingParam,
    /// Add decoded numbers and short text beside the shape. Off by default: bodies can hold credentials.
    #[serde(default)]
    pub include_values: bool,
    /// Values to redact wherever they appear. Only their count is recorded.
    #[serde(default)]
    pub hidden_values: Vec<String>,
    /// Absolute paths of `.proto` text files (up to 64; imports between them are matched by path
    /// suffix). With a schema, fields are reported by name and type.
    #[serde(default)]
    pub proto_files: Vec<String>,
    /// Absolute path of a FileDescriptorSet (what `protoc --descriptor_set_out` writes). May be
    /// combined with proto_files.
    #[serde(default)]
    pub descriptor_set: Option<String>,
    /// Fully qualified message type to read every message as (`package.Message`). When omitted, a gRPC
    /// request path `/package.Service/Method` that the schema declares picks the method's request
    /// type for a request body and its response type for a response body.
    #[serde(default)]
    pub message_type: Option<String>,
}

const MAX_SCHEMA_FILES: usize = 64;
const MAX_SCHEMA_FILE_BYTES: u64 = 16 * 1024 * 1024;

/// Read the schema files named in the parameters; `None` when none were given.
fn load_proto_schema(p: &BodyDecodeParams) -> Result<Option<web_proto::SchemaInput>, ToolError> {
    use craft_anything_analysis::web_proto_schema::Schema;
    if p.proto_files.is_empty() && p.descriptor_set.is_none() {
        if p.message_type.is_some() {
            return Err(ToolError::invalid("message_type needs a schema: pass proto_files or descriptor_set"));
        }
        return Ok(None);
    }
    if p.proto_files.len() > MAX_SCHEMA_FILES {
        return Err(ToolError::invalid(format!("at most {MAX_SCHEMA_FILES} proto_files are read")));
    }
    let mut schema = Schema::default();
    let shown = |path: &Path| {
        path.file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .filter(|n| !contains_hidden_value(n, &p.hidden_values))
            .unwrap_or_else(|| "schema".to_string())
    };
    for f in &p.proto_files {
        let path = abs_path(f, "proto_files")?;
        let bytes = read_capped(&path, MAX_SCHEMA_FILE_BYTES)?;
        let text = String::from_utf8(bytes).map_err(|_| ToolError::invalid(format!("{} is not UTF-8 text", shown(&path))))?;
        schema
            .add_proto(&path.to_string_lossy(), &text)
            .map_err(|e| ToolError::new(ErrorCode::GarbledOutput, format!("{}: {e}", shown(&path))).with_remediation("Pass proto2 or proto3 text files."))?;
    }
    if let Some(d) = &p.descriptor_set {
        let path = abs_path(d, "descriptor_set")?;
        let bytes = read_capped(&path, MAX_SCHEMA_FILE_BYTES)?;
        schema.add_descriptor_set(&bytes).map_err(|e| {
            ToolError::new(ErrorCode::GarbledOutput, format!("{}: {e}", shown(&path)))
                .with_remediation("Pass the binary written by `protoc --descriptor_set_out`.")
        })?;
    }
    schema.finish();
    Ok(Some(web_proto::SchemaInput { schema: std::sync::Arc::new(schema), message_type: p.message_type.clone() }))
}

fn web_body_decode(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: BodyDecodeParams = parse_params(params)?;
    let (path, bytes, label) = read_capture_file(&p.path, p.format, &p.hidden_values)?;
    let fail = |e: String| {
        let shown = path.to_string_lossy();
        let shown = if contains_hidden_value(&shown, &p.hidden_values) { "capture" } else { &shown };
        ToolError::new(ErrorCode::GarbledOutput, format!("{shown}: {e}"))
    };
    let cap = web_flows::parse_capture(&bytes, label, 500_000).map_err(fail)?;
    let framing = match p.framing {
        FramingParam::Auto => Framing::Auto,
        FramingParam::Raw => Framing::Raw,
        FramingParam::Grpc => Framing::Grpc,
        FramingParam::GrpcWeb => Framing::GrpcWeb,
        FramingParam::GrpcWebText => Framing::GrpcWebText,
    };
    let schema = load_proto_schema(&p)?;
    let r = web_proto::decode_entry(&cap, p.record_number, p.body == BodySide::Response, framing, p.include_values, &p.hidden_values, schema.as_ref())
        .map_err(|e| fail(e).with_remediation("List entries with web_recording_show; qlog recordings carry no bodies."))?;
    let decoded = r["decoded"].as_bool().unwrap_or(false);
    let schema_applied = r["schema"]["applied"].as_bool().unwrap_or(false);
    let file_digest = sha256_hex(&bytes);
    let digest_is_secret = p.hidden_values.contains(&file_digest);
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).filter(|n| !contains_hidden_value(n, &p.hidden_values));
    let summary = if decoded {
        format!(
            "Entry {} {} body read as {} ({} frame(s)).",
            p.record_number,
            if p.body == BodySide::Response { "response" } else { "request" },
            r["framing"].as_str().unwrap_or("?"),
            r["frame_count"].as_u64().unwrap_or(1)
        )
    } else {
        format!("Entry {} body did not decode as {}.", p.record_number, r["framing"].as_str().unwrap_or("protobuf"))
    };
    let mut b = EvidenceBuilder::new("web_body_decode", Subject { kind: "capture".into(), sha256: (!digest_is_secret).then_some(file_digest), name }, env(ctx))
        .params(json!({"format": label, "record_number": p.record_number, "body": if p.body == BodySide::Response { "response" } else { "request" }, "include_values": p.include_values, "sensitive_value_declarations": p.hidden_values.len(), "proto_files": p.proto_files.len(), "descriptor_set": p.descriptor_set.is_some(), "message_type_given": p.message_type.is_some()}))
        .result(r)
        .summary(summary)
        .confidence(if decoded { Confidence::Inferred } else { Confidence::Observed })
        .authority(Authority::EarlierRecord)
        .limitation(Limitation::new("historical", "A recording shows what happened once, not every message the app can send."))
        .coverage(Coverage::complete(1));
    b = if schema_applied {
        b.limitation(Limitation::new(
            "schema_interpretation",
            "Names and types come from the schema you gave, which may not be the version the app used: a wrong or stale schema can read bytes as plausible but wrong values. A field whose wire type disagrees with its declared type, or that the schema does not declare, is listed by number (unknown_fields) and not coerced. Groups, extension fields, custom options, field presence and `required` are not handled; enum numbers the schema lacks show as numbers; bytes fields show length and a short hex prefix only; unresolved imports are named in notes.",
        ))
    } else {
        b.limitation(Limitation::new("no_schema", "Without the .proto the reader cannot tell a string from bytes or a message, a signed from an unsigned number, or name any field; kinds are guesses and every other plausible reading is listed in candidates."))
    };
    if p.include_values {
        b = b.limitation(Limitation::new(
            "values_included",
            "Values were requested: text is cut to 80 characters and redacted against hidden_values only, so it may still hold personal data or credentials.",
        ));
    } else {
        b = b.limitation(Limitation::new("values_not_kept", "Only the shape of the message is reported; no number or text value is kept."));
    }
    Ok(ToolOutput::evidence(b.build()?))
}

// ---------------------------------------------------------------------------------------------
// web_openapi_export

fn web_openapi_export(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: OpenApiExportParams = parse_params(params)?;
    let (path, bytes) = read_har_file(&p.path, p.format, &p.hidden_values)?;
    let r = export_openapi(&bytes, &p.hidden_values, &p.literal_segments, 500_000).map_err(|e| {
        let shown = path.to_string_lossy();
        let shown = if contains_hidden_value(&shown, &p.hidden_values) { "capture" } else { &shown };
        ToolError::new(ErrorCode::GarbledOutput, format!("{shown}: {e}")).with_remediation("Pass a HAR 1.2 file (browser dev tools: Save all as HAR).")
    })?;
    let docs = r["documents"].as_array().map_or(0, Vec::len);
    let operations: u64 = r["documents"].as_array().into_iter().flatten().filter_map(|d| d["operations"].as_u64()).sum();
    let read = r["entries_read"].as_u64().unwrap_or(0);
    let file_digest = sha256_hex(&bytes);
    let digest_is_secret = p.hidden_values.contains(&file_digest);
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).filter(|n| !contains_hidden_value(n, &p.hidden_values));
    let skipped = r["entries_skipped"]["unsupported_method"].as_u64().unwrap_or(0) + r["entries_skipped"]["no_host"].as_u64().unwrap_or(0);
    let truncated = r["truncated"].as_bool().unwrap_or(false);
    let r_rejected = r["literal_segments"]["rejected_as_hidden_values"].as_u64().unwrap_or(0);
    let coverage = if skipped == 0 && !truncated {
        Coverage { status: CoverageStatus::Complete, examined: Some(read), total: Some(read), next_offset: None }
    } else {
        Coverage { status: CoverageStatus::Partial, examined: Some(read.saturating_sub(skipped)), total: Some(read + u64::from(truncated)), next_offset: None }
    };
    let mut b =
        EvidenceBuilder::new("web_openapi_export", Subject { kind: "capture".into(), sha256: (!digest_is_secret).then_some(file_digest), name }, env(ctx))
            .params(json!({"format": "har", "sensitive_value_declarations": p.hidden_values.len(), "literal_segments": r["literal_segments"]["applied"], "literal_segments_rejected_as_hidden_values": r["literal_segments"]["rejected_as_hidden_values"]}))
            .result(r)
            .summary(format!("{operations} operation(s) on {docs} host(s) from {read} request(s)."))
            .confidence(Confidence::Observed)
            .authority(Authority::EarlierRecord)
            .limitation(Limitation::new(
                "values_not_kept",
                "Body values, cookies and credentials are deliberately not kept; only shapes and sample counts are written.",
            ))
            .limitation(Limitation::new(
                "historical",
                "A recording shows what happened once: fields never seen are absent, and a field seen in every sample may still be optional on the server.",
            ))
            .limitation(Limitation::new("array_fields", "Fields inside arrays are never marked required: the outline merges the elements."))
            .coverage(coverage);
    if r_rejected > 0 {
        b = b.limitation(Limitation::new(
            "literal_segments_dropped",
            "Entries of literal_segments that match a hidden value were dropped, so those path segments stay parameters.",
        ));
    }
    if skipped > 0 {
        b = b.limitation(Limitation::new(
            "skipped_requests",
            "Requests with a method OpenAPI cannot describe, or no host, are left out; the counts are in entries_skipped.",
        ));
    }
    if read == 0 {
        b = b.limitation(Limitation::new("empty", "The capture has no entries."));
    }
    Ok(ToolOutput::evidence(b.build()?))
}

// ---------------------------------------------------------------------------------------------
// js_sources_restore

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum ExtractionMode {
    /// Split only recognised bundle module tables; pretty-print everything; write source-map originals.
    #[default]
    Structural,
    /// Pretty-print only (no splitting, no source-map originals).
    Inspection,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum RewriteParam {
    None,
    #[default]
    Standard,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RecoverParams {
    /// Absolute path of a script or a folder of scripts.
    pub path: String,
    /// Up to 16 more scripts or folders.
    #[serde(default)]
    pub additional_paths: Vec<String>,
    #[serde(default)]
    pub extraction_mode: ExtractionMode,
    #[serde(default)]
    pub rewrite_level: RewriteParam,
    /// Absolute path of a folder that does not exist yet.
    pub output_directory: String,
    /// Most input scripts.
    #[serde(default = "default_recover_files")]
    pub max_files: usize,
    /// Largest input script.
    #[serde(default = "default_recover_bytes")]
    pub max_file_bytes: u64,
    #[serde(default)]
    pub offset: usize,
    /// Output files listed per page in the result.
    #[serde(default = "default_recover_limit")]
    pub limit: usize,
}

fn default_recover_files() -> usize {
    2_000
}
fn default_recover_bytes() -> u64 {
    64 * 1024 * 1024
}
fn default_recover_limit() -> usize {
    500
}

type Scripts = Vec<(String, PathBuf)>;

/// The scripts under `roots`, notes about listings cut short, and the folders that couldn't be
/// listed in full as (path from its root's name, reason).
#[allow(clippy::type_complexity)]
fn collect_scripts(ctx: &Ctx<'_>, roots: &[String], max_files: usize) -> Result<(Scripts, Vec<String>, Vec<(String, String)>), ToolError> {
    let mut out = Vec::new();
    let mut notes = Vec::new();
    let mut unlisted = Vec::new();
    // Two inputs can share a folder name (`/first/dist`, `/second/dist`): what is said about one of
    // them then names which input it is, so the person can tell where to look.
    let base_of = |path: &Path| path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| "input".into());
    let mut named = std::collections::HashMap::<String, usize>::new();
    for r in roots {
        *named.entry(base_of(Path::new(r))).or_default() += 1;
    }
    for (index, r) in roots.iter().enumerate() {
        let path = abs_path(r, "path")?;
        let meta = std::fs::metadata(&path).map_err(|e| ToolError::io(path.display(), e))?;
        let base = base_of(&path);
        let label = if named.get(&base).copied().unwrap_or(0) > 1 { format!("{base} (input {})", index + 1) } else { base.clone() };
        if meta.is_dir() {
            let skip = |rel: &str| rel.ends_with("node_modules");
            let w = walk_dir(
                &path,
                &WalkOptions { max_files: max_files.saturating_mul(4), max_depth: 32, skip_dir: &skip, gitignore: false, include_hidden: false },
                &ctx.cancel,
            )?;
            if w.truncated {
                notes.push(format!("{label}: {WALK_CUT_NOTE}"));
            }
            unlisted.extend(unlisted_under(&label, w.unlisted));
            for f in w.files.into_iter().filter(|f| craft_anything_analysis::js_app::is_script(&f.rel)) {
                out.push((format!("{base}/{}", f.rel), f.abs));
            }
        } else {
            out.push((base, path));
        }
        if out.len() >= max_files {
            out.truncate(max_files);
            break;
        }
    }
    // The manifest keeps the notes: say there which folders, and why.
    notes.extend(unlisted_note(&unlisted));
    Ok((out, notes, unlisted))
}

/// Recover pretty-printed files, bundle modules and embedded source-map originals into a new
/// folder. The recovery manifest keeps at most the source-map inventory's expanded-path budget;
/// when that budget is reached, the remaining originals are left out and the result says the
/// recovery is partial.
fn js_sources_restore(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: RecoverParams = parse_params(params)?;
    if p.additional_paths.len() > 16 {
        return Err(ToolError::invalid("at most 16 additional_paths"));
    }
    let mut roots = vec![p.path.clone()];
    roots.extend(p.additional_paths.iter().cloned());
    let (inputs, mut notes, unlisted) = collect_scripts(ctx, &roots, p.max_files.max(1))?;
    if inputs.is_empty() {
        // Nothing is created yet: the output folder comes after this.
        return Err(nothing_found_error("no JavaScript files found in the inputs".into(), &unlisted));
    }
    let out = create_absent_dir(&p.output_directory)?;
    let level = match p.rewrite_level {
        RewriteParam::None => RewriteLevel::None,
        RewriteParam::Standard => RewriteLevel::Standard,
    };
    let limits = craft_anything_js::Limits::default();
    let mut outputs: Vec<Value> = Vec::new();
    let mut provenance: Vec<Value> = Vec::new();
    let (mut modules_total, mut originals_total, mut printed) = (0usize, 0usize, 0usize);
    // The source-map parser bounds the inventory it builds; the recovery manifest must not undo
    // that by repeating every expanded root in its retained outputs.
    let mut source_budget = craft_anything_formats::sourcemap::InventoryLimits::default();
    let mut originals_truncated = false;
    for (n, (rel, abs)) in inputs.iter().enumerate() {
        ctx.cancel.check()?;
        ctx.report(Some(n as f32 / inputs.len() as f32), format!("Recovering {rel}"));
        let bytes = match read_capped(abs, p.max_file_bytes) {
            Ok(b) => b,
            Err(e) => {
                notes.push(format!("{rel}: {}", e.message));
                continue;
            }
        };
        let text = String::from_utf8_lossy(&bytes).into_owned();
        let in_sha = sha256_hex(&bytes);
        let stem = safe_module_path(rel, ".js");
        let mut record = json!({"input": rel, "input_index": n, "sha256": in_sha, "bytes": bytes.len()});
        // Whole-file pretty print.
        match pretty_print(rel, &text, level, &limits) {
            Ok((pretty, rewrites)) => {
                let comps: Vec<String> = format!("pretty/{stem}").split('/').map(String::from).collect();
                if let Ok(written) = write_new_file(&out, &comps, pretty.as_bytes()) {
                    printed += 1;
                    outputs.push(
                        json!({"path": rel_to(&out, &written), "kind": "pretty", "from": rel, "sha256": sha256_hex(pretty.as_bytes()), "rewrites": rewrites}),
                    );
                }
            }
            Err(e) => notes.push(format!("{rel}: not pretty-printed ({e})")),
        }
        if p.extraction_mode == ExtractionMode::Structural {
            let a = craft_anything_js::analyze(rel, &text, &limits);
            if !a.bundle.modules.is_empty() {
                let recovered = recover_modules(&text, &a.bundle.modules, level, &limits);
                let dir = format!("modules/{}", stem.trim_end_matches(".js"));
                let mut mods = Vec::new();
                for m in recovered {
                    ctx.cancel.check()?;
                    let comps: Vec<String> = format!("{dir}/{}", m.file_name).split('/').map(String::from).collect();
                    match write_new_file(&out, &comps, m.text.as_bytes()) {
                        Ok(w) => {
                            modules_total += 1;
                            let path = rel_to(&out, &w);
                            mods.push(json!({"id": m.id, "format": m.format, "byte_range": [m.start, m.end], "source_sha256": m.source_sha256, "output": path, "renamed": m.renamed, "rewrites": m.rewrites, "printed": m.printed, "note": m.note}));
                            outputs.push(json!({"path": path, "kind": "module", "from": rel, "id": m.id}));
                        }
                        Err(e) => notes.push(format!("{rel} module {}: {e}", m.id)),
                    }
                }
                record["bundlers"] = json!(a.bundle.bundlers);
                record["modules"] = json!(mods);
            } else if !a.bundle.bundlers.is_empty() {
                notes
                    .push(format!("{rel}: {} output has no module boundaries left to split (scope-hoisted); pretty-printed only", a.bundle.bundlers.join("/")));
            }
            // Originals embedded in a source map.
            if let Some(map) = find_map(abs, a.facts.source_map_url.as_deref()) {
                for i in 0..map.sources.len() as u32 {
                    let (Some(src), Some(content)) = (map.source_path(i), map.source_content(i)) else { continue };
                    if map.ignore_list.contains(&i) || src.contains("node_modules") {
                        continue;
                    }
                    let target = format!("sources/{}/{}", stem.trim_end_matches(".js"), safe_module_path(&src, ""));
                    let retained = src.len().saturating_add(target.len());
                    if source_budget.max_sources == 0 || retained > source_budget.max_bytes {
                        originals_truncated = true;
                        break;
                    }
                    source_budget.max_sources -= 1;
                    source_budget.max_bytes -= retained;
                    let mut comps: Vec<String> = target.split('/').filter(|c| !c.is_empty()).map(String::from).collect();
                    if recovery_path_conflicts(&out, &comps) {
                        // Keep ordinary paths; give each colliding source occurrence its own directory.
                        let name = comps.last().cloned().unwrap_or_else(|| "module".into());
                        comps = vec!["sources-collisions".into(), n.to_string(), i.to_string(), name];
                    }
                    match write_new_file(&out, &comps, content.as_bytes()) {
                        Ok(w) => {
                            originals_total += 1;
                            outputs.push(json!({"path": rel_to(&out, &w), "kind": "original-source", "from": rel, "input_index": n, "source_map_source": src, "source_map_index": i}));
                        }
                        Err(e) => notes.push(format!("{rel} original {src}: {e}")),
                    }
                }
            }
        }
        provenance.push(record);
    }
    if originals_truncated {
        notes.push("source-map originals were left out: the recovery manifest's path or entry budget was reached".into());
    }
    let manifest = json!({"format": "craft-anything-recovery", "version": 1, "originals_truncated": originals_truncated, "rewrite_level": format!("{level:?}").to_lowercase(), "inputs": provenance, "outputs": outputs, "notes": notes});
    let mb = serde_json::to_vec_pretty(&manifest).map_err(|e| ToolError::internal(e.to_string()))?;
    write_new_file(&out, &["manifest.json".to_string()], &mb).map_err(|e| ToolError::new(ErrorCode::FileError, e))?;
    let limit = p.limit.clamp(1, 10_000);
    let page: Vec<&Value> = outputs.iter().skip(p.offset).take(limit).collect();
    let partial = if originals_truncated { " Some originals were left out when the recovery manifest's path or entry budget was reached." } else { "" };
    let summary = format!(
        "Recovered {} input(s) into {}: {printed} pretty-printed, {modules_total} bundle module file(s), {originals_total} original source(s) from maps.{partial}",
        inputs.len(),
        out.display()
    );
    let mut coverage = Coverage::page(page.len() as u64, outputs.len() as u64, p.offset as u64);
    if originals_truncated || !unlisted.is_empty() {
        coverage.status = CoverageStatus::Partial;
    }
    let mut b = EvidenceBuilder::new("js_sources_restore", Subject { kind: "javascript".into(), sha256: None, name: Some(p.path.clone()) }, env(ctx))
        .params(json!({"path": p.path, "additional_paths": p.additional_paths, "output_directory": out, "extraction_mode": format!("{:?}", p.extraction_mode).to_lowercase(), "rewrite_level": format!("{level:?}").to_lowercase()}))
        .result(json!({"output_directory": out, "manifest": out.join("manifest.json"), "inputs": provenance, "outputs": page, "outputs_total": outputs.len(), "originals_truncated": originals_truncated, "notes": notes}))
        .summary(summary)
        .confidence(Confidence::Derived)
        .limitation(Limitation::new("rewrites_conservative", "Only rewrites that provably keep meaning are applied; local variable names stay minified."))
        .limitation(Limitation::new("scope_hoisted", "Rollup/Vite production chunks merge modules into one scope; they are pretty-printed but not split."));
    if originals_truncated {
        b = b.limitation(Limitation::new(
            "source_map_recovery_truncated",
            "Some original sources were left out after the recovery manifest's path-byte or entry limit was reached.",
        ));
    }
    // Scripts in a folder that couldn't be listed were never recovered.
    if let Some(gap) = unlisted_limitation(&unlisted) {
        b = b.limitation(gap);
    }
    let ev = b.coverage(coverage).location(Location::new("path", out.display().to_string())).build()?;
    Ok(ToolOutput::evidence(ev))
}

// Check aliases and file/directory prefixes on this filesystem. The writer still checks
// parents and creates the chosen file exclusively.
fn recovery_path_conflicts(root: &Path, components: &[String]) -> bool {
    let mut path = root.to_path_buf();
    for (index, component) in components.iter().enumerate() {
        path.push(component);
        let Ok(metadata) = std::fs::symlink_metadata(&path) else { return false };
        if index == components.len().saturating_sub(1) || !metadata.is_dir() {
            return true;
        }
    }
    false
}

fn find_map(script: &Path, url: Option<&str>) -> Option<craft_anything_formats::sourcemap::SourceMap> {
    let bytes = match url {
        Some(u) if u.starts_with("data:") => craft_anything_formats::sourcemap::decode_data_url(u)?,
        Some(u) if !u.contains("://") => {
            let comps = super::artifact_tools::safe_components(u.split(['?', '#']).next().unwrap_or(u)).ok()?;
            let p = comps.iter().fold(script.parent()?.to_path_buf(), |acc, c| acc.join(c));
            read_capped(&p, 64 * 1024 * 1024).ok()?
        }
        _ => {
            let side = script.with_file_name(format!("{}.map", script.file_name()?.to_string_lossy()));
            read_capped(&side, 64 * 1024 * 1024).ok()?
        }
    };
    parse_map(&bytes).ok()
}

#[cfg(test)]
mod tests {
    use crate::{CallOptions, Caller, Engine};
    use craft_anything_evidence::{ErrorCode, ToolError};
    use craft_anything_testkit::electron as fx;
    use serde_json::{Value, json};

    fn call(e: &Engine, id: &str, p: Value) -> Result<Value, ToolError> {
        e.call(id, p, CallOptions::new(Caller::Mcp)).map(|o| o.to_json())
    }

    #[test]
    fn recover_splits_and_writes_originals() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("dist");
        std::fs::create_dir(&src).unwrap();
        std::fs::write(src.join("main.js"), fx::WEBPACK_BUNDLE).unwrap();
        std::fs::write(src.join("179.js"), fx::WEBPACK_CHUNK).unwrap();
        std::fs::write(src.join("main.js.map"), r#"{"version":3,"sources":["webpack:///./src/api.js","webpack:///./node_modules/x/y.js"],"sourcesContent":["export const api = 1;\n","vendor"],"names":[],"mappings":"AAAA"}"#).unwrap();
        let out = dir.path().join("recovered");
        let e = Engine::new(crate::testing::session());
        let r = call(&e, "js_sources_restore", json!({"path": src, "output_directory": out})).unwrap();
        assert!(out.join("manifest.json").exists());
        let m179 = std::fs::read_to_string(out.join("modules/dist/179/512.js")).unwrap();
        assert!(m179.contains("module.exports = function"), "{m179}");
        assert!(out.join("modules/dist/main/src/api.js").exists());
        assert_eq!(std::fs::read_to_string(out.join("sources/dist/main/src/api.js")).unwrap(), "export const api = 1;\n");
        assert!(!out.join("sources/dist/main/node_modules").exists());
        let pretty = std::fs::read_to_string(out.join("pretty/dist/main.js")).unwrap();
        assert!(pretty.contains("true") && pretty.lines().count() > 5);
        assert!(r["summary"].as_str().unwrap().contains("bundle module"));
        // The output folder must not exist.
        let again = call(&e, "js_sources_restore", json!({"path": src, "output_directory": out})).unwrap_err();
        assert_eq!(again.code, ErrorCode::BadInput);
    }

    #[test]
    fn recover_records_folder_truncation_notes() {
        let dir = tempfile::tempdir().unwrap();
        let dist = dir.path().join("dist");
        std::fs::create_dir(&dist).unwrap();
        std::fs::write(dist.join("aa-app.js"), "console.log(1);\n").unwrap();
        std::fs::write(dist.join("zz-app.js"), "console.log(2);\n").unwrap();
        for n in 0..7 {
            std::fs::write(dist.join(format!("asset-{n}.txt")), "x\n").unwrap();
        }
        let e = Engine::new(crate::testing::session());
        let out_capped = dir.path().join("capped");
        let r = call(&e, "js_sources_restore", json!({"path": dist, "output_directory": out_capped, "max_files": 2})).unwrap();
        let expected = json!(["dist: the folder listing was cut short by a file, entry, path-length or depth limit, or by entries that couldn't be read"]);
        assert_eq!(r["result"]["notes"], expected);
        let manifest: Value = serde_json::from_slice(&std::fs::read(out_capped.join("manifest.json")).unwrap()).unwrap();
        assert_eq!(manifest["notes"], expected);

        let out_full = dir.path().join("full");
        let r_full = call(&e, "js_sources_restore", json!({"path": dist, "output_directory": out_full, "max_files": 3})).unwrap();
        assert_eq!(r_full["result"]["notes"], json!([]));
    }

    /// A folder of scripts that couldn't be listed was "cut short" in the notes, with neither its
    /// name nor the reason, in a recovery whose coverage said nothing was left out.
    #[test]
    fn recover_names_a_folder_it_couldnt_list() {
        use super::super::artifact_tools::walk_testing::{assert_names_unlisted, close, unlisted_message};
        let dir = tempfile::tempdir().unwrap();
        let dist = dir.path().join("dist");
        std::fs::create_dir_all(dist.join("closed")).unwrap();
        std::fs::write(dist.join("app.js"), "console.log(1);\n").unwrap();
        std::fs::write(dist.join("closed/more.js"), "console.log(2);\n").unwrap();
        let e = Engine::new(crate::testing::session());
        let whole = call(&e, "js_sources_restore", json!({"path": dist, "output_directory": dir.path().join("whole")})).unwrap();
        assert_eq!((whole["result"]["notes"].clone(), whole["result"]["inputs"].as_array().unwrap().len(), unlisted_message(&whole)), (json!([]), 2, None));

        let Some(closed) = close(&dist.join("closed")) else { return };
        let out = dir.path().join("cut");
        let cut = call(&e, "js_sources_restore", json!({"path": dist, "output_directory": out}));
        drop(closed);
        let cut = cut.unwrap();
        assert_eq!(cut["result"]["inputs"].as_array().unwrap().len(), 1, "{cut}");
        assert_names_unlisted(&cut, "dist/closed");
        // The notes, which the manifest keeps, say it too: first that the listing was cut, then where and why.
        let notes: Vec<String> = cut["result"]["notes"].as_array().unwrap().iter().map(|n| n.as_str().unwrap().to_string()).collect();
        assert_eq!(notes.len(), 2, "{notes:?}");
        assert!(notes[0].starts_with("dist: the folder listing was cut short"), "{notes:?}");
        assert_eq!(Some(&notes[1]), unlisted_message(&cut).as_ref());
        let manifest: Value = serde_json::from_slice(&std::fs::read(out.join("manifest.json")).unwrap()).unwrap();
        assert_eq!(manifest["notes"], cut["result"]["notes"]);
    }

    /// "No JavaScript files found" when the only scripts are in a folder that can't be listed sent
    /// the person looking for files that are there: the error names the folder, and nothing is made.
    #[test]
    fn recover_with_nothing_found_names_the_folders_it_couldnt_list() {
        use super::super::artifact_tools::walk_testing::close;
        let dir = tempfile::tempdir().unwrap();
        let dist = dir.path().join("dist");
        std::fs::create_dir_all(dist.join("closed")).unwrap();
        std::fs::write(dist.join("closed/app.js"), "console.log(1);\n").unwrap();
        let e = Engine::new(crate::testing::session());
        let out = dir.path().join("out");
        let Some(closed) = close(&dist.join("closed")) else { return };
        let refused = call(&e, "js_sources_restore", json!({"path": dist, "output_directory": out}));
        drop(closed);
        let err = refused.unwrap_err();
        assert!(err.message.starts_with("no JavaScript files found") && err.message.contains("dist/closed (") && err.message.contains("os error"), "{err:?}");
        assert!(err.remediation.is_some() && !out.exists(), "{err:?}");
    }

    /// Two inputs with the same folder name (`first/dist`, `second/dist`) were both "dist" in the
    /// notes, so a folder that couldn't be listed didn't say which input it was in.
    #[test]
    fn recover_names_which_of_two_same_named_inputs_a_folder_is_in() {
        use super::super::artifact_tools::walk_testing::close;
        let dir = tempfile::tempdir().unwrap();
        let (first, second) = (dir.path().join("first").join("dist"), dir.path().join("second").join("dist"));
        for d in [&first, &second] {
            std::fs::create_dir_all(d.join("closed")).unwrap();
            std::fs::write(d.join("app.js"), "console.log(1);\n").unwrap();
        }
        let e = Engine::new(crate::testing::session());
        let Some(closed) = close(&second.join("closed")) else { return };
        let cut = call(&e, "js_sources_restore", json!({"path": first, "additional_paths": [second], "output_directory": dir.path().join("out")}));
        drop(closed);
        let notes = cut.unwrap()["result"]["notes"].to_string();
        assert!(notes.contains("dist (input 2)/closed (") && !notes.contains("dist (input 1)/closed"), "{notes}");
        // A name only one input has is kept as it was.
        let lone = dir.path().join("lone");
        std::fs::create_dir_all(lone.join("closed")).unwrap();
        std::fs::write(lone.join("app.js"), "console.log(1);\n").unwrap();
        let Some(closed) = close(&lone.join("closed")) else { return };
        let cut = call(&e, "js_sources_restore", json!({"path": lone, "output_directory": dir.path().join("out2")}));
        drop(closed);
        assert!(cut.unwrap()["result"]["notes"].to_string().contains("lone/closed ("));
    }

    #[test]
    fn recover_embedded_source_from_long_inline_map() {
        use base64::Engine as _;

        let dir = tempfile::tempdir().unwrap();
        let source = format!("// {}\nexport const value = 1;\n", "a".repeat(5_000));
        let map = json!({
            "version": 3,
            "file": "app.js",
            "sources": ["src/original.js"],
            "sourcesContent": [&source],
            "names": [],
            "mappings": "AACA"
        });
        let raw_map = serde_json::to_vec(&map).unwrap();
        let encoded = base64::engine::general_purpose::STANDARD.encode(raw_map);
        let script = format!("export const value=1;\n//# sourceMappingURL=data:application/json;base64,{encoded}\n");
        let input = dir.path().join("app.js");
        std::fs::write(&input, script).unwrap();
        let out = dir.path().join("recovered");
        let e = Engine::new(crate::testing::session());

        let result = call(&e, "js_sources_restore", json!({"path": input, "output_directory": out})).unwrap();

        let recovered = out.join("sources/app/src/original.js");
        assert_eq!(std::fs::read_to_string(recovered).unwrap(), source);
        assert!(result["summary"].as_str().unwrap().contains("1 original source(s) from maps"));
        assert!(
            result["result"]["outputs"]
                .as_array()
                .unwrap()
                .iter()
                .any(|output| { output["kind"] == "original-source" && output["source_map_source"] == "src/original.js" })
        );
    }

    /// A long shared source root must not let the recovery manifest retain more expanded path
    /// text than the source-map inventory budget. A 64 KiB root and 1,200 tiny sources are only
    /// about 75 KiB of JSON, but would otherwise retain about 78 MiB of paths.
    #[test]
    fn recover_stops_retaining_originals_at_the_path_budget() {
        let dir = tempfile::tempdir().unwrap();
        let input = dir.path().join("app.js");
        std::fs::write(&input, "export const compiled = 1;\n//# sourceMappingURL=app.js.map\n").unwrap();
        let sources: Vec<String> = (0..1_200).map(|i| format!("{i}.js")).collect();
        let contents = vec![String::new(); sources.len()];
        let map = json!({
            "version": 3,
            "sourceRoot": "r".repeat(64 * 1024),
            "sources": sources,
            "sourcesContent": contents,
            "names": [],
            "mappings": ""
        });
        std::fs::write(input.with_extension("js.map"), serde_json::to_vec(&map).unwrap()).unwrap();
        let out = dir.path().join("recovered");
        let e = Engine::new(crate::testing::session());
        let result = call(&e, "js_sources_restore", json!({"path": input, "output_directory": out})).unwrap();
        let manifest: Value = serde_json::from_slice(&std::fs::read(out.join("manifest.json")).unwrap()).unwrap();
        assert_eq!(result["result"]["originals_truncated"], true);
        assert_eq!(manifest["originals_truncated"], true);
        let originals: Vec<_> = manifest["outputs"].as_array().unwrap().iter().filter(|o| o["kind"] == "original-source").collect();
        assert!(!originals.is_empty(), "the budget keeps the originals that fit");
        assert!(originals.len() < 1_200, "not all originals fit the path budget: {}", originals.len());
        let retained: usize = originals.iter().map(|o| o["source_map_source"].as_str().unwrap().len().saturating_add(o["path"].as_str().unwrap().len())).sum();
        assert!(retained <= 64 * 1024 * 1024, "retained path bytes are bounded: {retained}");
        assert!(result["summary"].as_str().unwrap().contains("path or entry budget"), "{}", result["summary"]);
        assert!(result["limitations"].as_array().unwrap().iter().any(|l| l["code"] == "source_map_recovery_truncated"));
        assert_eq!(result["coverage"]["status"], "partial");
        assert_eq!(manifest["notes"], json!(["source-map originals were left out: the recovery manifest's path or entry budget was reached"]));
    }

    fn write_recovery_map(input: &std::path::Path, sources: &[&str], contents: &[String]) {
        std::fs::write(input, "export const compiled = 1;\n").unwrap();
        let map = json!({
            "version": 3,
            "sourceRoot": "src",
            "sources": sources,
            "sourcesContent": contents,
            "names": [],
            "mappings": ""
        });
        std::fs::write(input.with_extension("js.map"), serde_json::to_vec(&map).unwrap()).unwrap();
    }

    fn check_recovered_source_paths(sources: &[&str], paths: &[&str]) {
        let dir = tempfile::tempdir().unwrap();
        let input = dir.path().join("app.js");
        let contents: Vec<String> = (0..sources.len()).map(|i| format!("export const source{i} = {i};\n")).collect();
        write_recovery_map(&input, sources, &contents);
        let out = dir.path().join("recovered");
        let e = Engine::new(crate::testing::session());
        let result = call(&e, "js_sources_restore", json!({"path": input, "output_directory": out})).unwrap();
        let manifest: Value = serde_json::from_slice(&std::fs::read(out.join("manifest.json")).unwrap()).unwrap();
        assert_eq!(manifest["outputs"], result["result"]["outputs"]);
        let originals: Vec<_> = manifest["outputs"].as_array().unwrap().iter().filter(|o| o["kind"] == "original-source").collect();
        assert_eq!(originals.len(), sources.len(), "{manifest}");
        assert_eq!(manifest["inputs"][0]["input_index"], 0);
        assert_eq!(paths.len(), sources.len());
        for (i, original) in originals.iter().enumerate() {
            assert_eq!(original["path"], paths[i]);
            assert_eq!(original["source_map_source"], format!("src/{}", sources[i]));
            assert_eq!(original["source_map_index"], i);
            assert_eq!(original["input_index"], 0);
            assert_eq!(std::fs::read_to_string(out.join(paths[i])).unwrap(), contents[i]);
        }
        assert_eq!(manifest["notes"], json!([]));
    }

    #[test]
    fn recover_preserves_normalized_and_duplicate_source_paths() {
        check_recovered_source_paths(
            &["/main.js", "main.js", "main.js"],
            &["sources/app/src/main.js", "sources-collisions/0/1/main.js", "sources-collisions/0/2/main.js"],
        );
    }

    #[test]
    fn recover_preserves_source_file_before_its_child() {
        check_recovered_source_paths(&["module", "module/child.js"], &["sources/app/src/module", "sources-collisions/0/1/child.js"]);
    }

    #[test]
    fn recover_preserves_source_child_before_its_parent_file() {
        check_recovered_source_paths(&["module/child.js", "module"], &["sources/app/src/module/child.js", "sources-collisions/0/1/module"]);
    }

    #[test]
    fn recover_preserves_sources_from_same_named_inputs() {
        let dir = tempfile::tempdir().unwrap();
        let mut inputs = Vec::new();
        let contents = ["export const first = 1;\n".to_string(), "export const second = 2;\n".to_string()];
        for (i, content) in contents.iter().enumerate() {
            let parent = dir.path().join(i.to_string());
            std::fs::create_dir(&parent).unwrap();
            let input = parent.join("app.js");
            write_recovery_map(&input, &["main.js"], std::slice::from_ref(content));
            inputs.push(input);
        }
        let out = dir.path().join("recovered");
        let e = Engine::new(crate::testing::session());
        let result = call(&e, "js_sources_restore", json!({"path": inputs[0], "additional_paths": [inputs[1]], "output_directory": out})).unwrap();
        let manifest: Value = serde_json::from_slice(&std::fs::read(out.join("manifest.json")).unwrap()).unwrap();
        assert_eq!(manifest["outputs"], result["result"]["outputs"]);
        let originals: Vec<_> = manifest["outputs"].as_array().unwrap().iter().filter(|o| o["kind"] == "original-source").collect();
        assert_eq!(originals.len(), 2, "{manifest}");
        for (i, path) in ["sources/app/src/main.js", "sources-collisions/1/0/main.js"].iter().enumerate() {
            assert_eq!(manifest["inputs"][i]["input_index"], i);
            assert_eq!(originals[i]["path"], *path);
            assert_eq!(originals[i]["from"], "app.js");
            assert_eq!(originals[i]["source_map_source"], "src/main.js");
            assert_eq!(originals[i]["source_map_index"], 0);
            assert_eq!(originals[i]["input_index"], i);
            assert_eq!(std::fs::read_to_string(out.join(path)).unwrap(), contents[i]);
        }
        assert_eq!(manifest["notes"], json!([]));
    }

    #[test]
    fn source_location_via_script() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("app.js"), "a();b();\n//# sourceMappingURL=app.js.map\n").unwrap();
        std::fs::write(
            dir.path().join("app.js.map"),
            r#"{"version":3,"sources":["src/app.ts"],"names":["start"],"mappings":"AAAA,IAEEA","sourcesContent":["// x\n\nfunction start() {}\n"]}"#,
        )
        .unwrap();
        let e = Engine::new(crate::testing::session());
        let r = call(&e, "js_source_locate", json!({"script_path": dir.path().join("app.js"), "line": 1, "column": 5})).unwrap();
        assert_eq!(r["result"]["original_positions"][0]["source"], "src/app.ts");
        assert_eq!(r["result"]["original_positions"][0]["line"], 3);
        assert_eq!(r["result"]["original_positions"][0]["name"], "start");
        assert!(call(&e, "js_source_locate", json!({"script_path": dir.path().join("app.js"), "line": 0})).is_err());
    }

    #[test]
    fn openapi_export_describes_each_host_without_values() {
        let dir = tempfile::tempdir().unwrap();
        let har = json!({"log": {"version": "1.2", "entries": [
            {"request": {"method": "GET", "url": "https://a.test/api/notes/1", "headers": []},
             "response": {"status": 200, "headers": [], "content": {"size": 2, "mimeType": "application/json", "text": "{\"id\":1,\"title\":\"private diary\"}"}}},
            {"request": {"method": "GET", "url": "https://a.test/api/notes/2", "headers": []},
             "response": {"status": 200, "headers": [], "content": {"size": 2, "mimeType": "application/json", "text": "{\"id\":2}"}}}
        ]}});
        let hp = dir.path().join("cap.har");
        std::fs::write(&hp, serde_json::to_vec(&har).unwrap()).unwrap();
        let e = Engine::new(crate::testing::session());
        let r = call(&e, "web_openapi_export", json!({"path": hp, "literal_segments": ["api", "notes"]})).unwrap();
        assert_eq!(r["subject"]["name"], "cap.har");
        assert!(r["result"]["documents"][0]["openapi"]["paths"]["/api/notes/{n}"].is_object());
        let hidden = call(&e, "web_openapi_export", json!({"path": hp, "literal_segments": ["api", "notes"], "hidden_values": ["notes"]})).unwrap();
        assert!(!hidden.to_string().contains("notes"), "{hidden}");
        assert_eq!(hidden["params"]["literal_segments"], json!(["api"]));
        assert_eq!(hidden["params"]["literal_segments_rejected_as_hidden_values"], 1);
        assert!(hidden["limitations"].to_string().contains("literal_segments_dropped"), "{hidden}");
        assert!(!r.to_string().contains("private diary"));
        // A HAR saved with a byte order mark is still detected as HAR.
        let marked = dir.path().join("marked.har");
        std::fs::write(&marked, [b"\xef\xbb\xbf".as_slice(), &serde_json::to_vec(&har).unwrap()].concat()).unwrap();
        assert!(call(&e, "web_openapi_export", json!({"path": marked})).is_ok());
        let doc = &r["result"]["documents"][0]["openapi"];
        let schema = &doc["paths"].as_object().unwrap().values().next().unwrap()["get"]["responses"]["200"]["content"]["application/json"]["schema"];
        assert_eq!(schema["required"], json!(["id"]));
        let mitm = dir.path().join("flows.mitm");
        std::fs::write(&mitm, b"\x00\x01binary").unwrap();
        assert_eq!(call(&e, "web_openapi_export", json!({"path": mitm})).unwrap_err().code, ErrorCode::FeatureMissing);
    }

    #[test]
    fn capture_paths_do_not_expose_hidden_values() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("private%40example.com.har");
        let e = Engine::new(crate::testing::session());
        for id in ["web_openapi_export", "web_recording_show"] {
            std::fs::write(&path, b"{invalid").unwrap();
            let err = call(&e, id, json!({"path": path, "hidden_values": ["private@example.com"]})).unwrap_err();
            assert!(!format!("{err:?}").contains("private%40example.com"), "{err:?}");
        }
    }

    #[test]
    fn capture_read_errors_do_not_expose_hidden_values() {
        let dir = tempfile::tempdir().unwrap();
        let e = Engine::new(crate::testing::session());
        let missing = dir.path().join("private-name.har");
        let cases = [("a relative path", json!("private-name/capture.har")), ("a missing file", json!(missing)), ("a folder", json!(dir.path()))];
        for id in ["web_openapi_export", "web_recording_show"] {
            for (what, path) in &cases {
                let hidden = if *what == "a folder" { dir.path().file_name().unwrap().to_string_lossy().into_owned() } else { "private-name".to_string() };
                let params = json!({"path": path, "hidden_values": [hidden]});
                let err = call(&e, id, params.clone()).unwrap_err();
                assert!(!format!("{err:?}").contains(&hidden), "{id}, {what}: {err:?}");
                // Without the declaration the same call still says what went wrong.
                let plain = call(&e, id, json!({"path": path})).unwrap_err();
                assert_eq!(plain.code, err.code, "{id}, {what}: the code is kept");
            }
        }
    }

    #[test]
    fn script_errors_do_not_disclose_input_paths() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("private-path.json");
        let e = Engine::new(crate::testing::session());
        std::fs::write(&path, b"{invalid").unwrap();
        let err = call(&e, "web_scripts_save", json!({"capture_path": path, "output_directory": dir.path().join("out")})).unwrap_err();
        assert!(!format!("{err:?}").contains("private-path"), "{err:?}");
    }

    #[test]
    fn source_map_errors_do_not_disclose_input_paths() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("private-path.json");
        let e = Engine::new(crate::testing::session());
        std::fs::write(&path, b"const x = 1;").unwrap();
        let err = call(&e, "js_source_locate", json!({"script_path": path, "line": 1})).unwrap_err();
        assert!(!format!("{err:?}").contains("private-path"), "{err:?}");
    }

    #[test]
    fn capture_filename_does_not_expose_encoded_hidden_value() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("private%40example.com.har");
        let e = Engine::new(crate::testing::session());
        for id in ["web_openapi_export", "web_recording_show"] {
            std::fs::write(&path, b"{\"log\":{\"version\":\"1.2\",\"entries\":[]}}").unwrap();
            let result = call(&e, id, json!({"path": path, "hidden_values": ["private@example.com"]})).unwrap();
            assert!(!result.to_string().contains("private%40example.com"), "{result}");
        }
    }

    #[test]
    fn network_capture_and_export() {
        let dir = tempfile::tempdir().unwrap();
        let har = json!({"log": {"version": "1.2", "entries": [
            {"startedDateTime": "2026-01-01T00:00:00Z", "time": 10, "request": {"method": "GET", "url": "https://app.test/assets/index-abc.js", "headers": [{"name": "Cookie", "value": "s=SECRETCOOKIE"}]},
             "response": {"status": 200, "headers": [], "content": {"size": 9, "mimeType": "application/javascript", "text": "fetch('/api/notes')"}}},
            {"startedDateTime": "2026-01-01T00:00:01Z", "time": 20, "request": {"method": "POST", "url": "https://app.test/api/notes/12", "headers": [{"name": "Authorization", "value": "Bearer tok-123"}],
             "postData": {"mimeType": "application/json", "text": "{\"title\":\"my diary tok-123\"}"}},
             "response": {"status": 201, "headers": [], "content": {"size": 2, "mimeType": "application/json", "text": "{\"id\":12}"}}}
        ]}});
        let hp = dir.path().join("cap.har");
        std::fs::write(&hp, serde_json::to_vec(&har).unwrap()).unwrap();
        let e = Engine::new(crate::testing::session());
        let r = call(&e, "web_recording_show", json!({"path": hp, "hidden_values": ["tok-123"]})).unwrap();
        let text = r.to_string();
        assert!(!text.contains("SECRETCOOKIE") && !text.contains("tok-123") && !text.contains("my diary"), "{text}");
        assert_eq!(r["authority"], "earlier-record");
        assert_eq!(r["params"]["sensitive_value_declarations"], 1);
        assert!(r["result"]["api_surface"].as_array().unwrap().iter().any(|o| o["operation"] == "POST https://app.test/api/notes/{n}"));
        let mitm = dir.path().join("flows.mitm");
        std::fs::write(&mitm, b"\x00\x01binary").unwrap();
        // A flow file that is not one is refused outright, not shown half read.
        assert_eq!(call(&e, "web_recording_show", json!({"path": mitm})).unwrap_err().code, ErrorCode::GarbledOutput);
        // Export the scripts the HAR saved, then analyse the folder.
        let out = dir.path().join("export");
        let x = call(&e, "web_scripts_save", json!({"capture_path": hp, "output_directory": out})).unwrap();
        assert!(out.join("files/app.test/assets/index-abc.js").exists());
        let input = x["result"]["files_folder"].as_str().unwrap().to_string();
        let a = call(&e, "js_app_map", json!({"input_path": input})).unwrap();
        assert!(a["result"]["endpoints"].as_array().unwrap().iter().any(|ep| ep["url"] == "/api/notes"));
    }

    // ---- other recording formats, built in code ----

    fn tn(kind: char, payload: &[u8]) -> Vec<u8> {
        let mut v = format!("{}:", payload.len()).into_bytes();
        v.extend_from_slice(payload);
        v.push(kind as u8);
        v
    }
    fn tn_b(s: &[u8]) -> Vec<u8> {
        tn(',', s)
    }
    fn tn_dict(pairs: &[(&str, Vec<u8>)]) -> Vec<u8> {
        let body: Vec<u8> = pairs.iter().flat_map(|(k, v)| [tn_b(k.as_bytes()), v.clone()].concat()).collect();
        tn('}', &body)
    }
    fn tn_headers(h: &[(&str, &str)]) -> Vec<u8> {
        let items: Vec<u8> = h.iter().flat_map(|(k, v)| tn(']', &[tn_b(k.as_bytes()), tn_b(v.as_bytes())].concat())).collect();
        tn(']', &items)
    }
    fn tn_int(i: i64) -> Vec<u8> {
        tn('#', i.to_string().as_bytes())
    }
    fn tn_float(f: f64) -> Vec<u8> {
        tn('^', f.to_string().as_bytes())
    }
    fn mitm_flow(path: &str, status: i64, req_body: &[u8], res_body: &[u8], res_headers: &[(&str, &str)]) -> Vec<u8> {
        let req = tn_dict(&[
            ("method", tn_b(b"POST")),
            ("scheme", tn_b(b"https")),
            ("host", tn_b(b"api.example.test")),
            ("port", tn_int(443)),
            ("path", tn_b(path.as_bytes())),
            ("http_version", tn_b(b"HTTP/2.0")),
            ("headers", tn_headers(&[("Host", "api.example.test"), ("Authorization", "Bearer SECRET-TOKEN"), ("Content-Type", "application/json")])),
            ("content", tn_b(req_body)),
            ("timestamp_start", tn_float(1_767_225_600.0)),
            ("timestamp_end", tn_float(1_767_225_600.1)),
        ]);
        let res = tn_dict(&[
            ("status_code", tn_int(status)),
            ("reason", tn_b(b"OK")),
            ("http_version", tn_b(b"HTTP/2.0")),
            ("headers", tn_headers(res_headers)),
            ("content", tn_b(res_body)),
            ("timestamp_start", tn_float(1_767_225_600.3)),
            ("timestamp_end", tn_float(1_767_225_600.4)),
        ]);
        tn_dict(&[("type", tn_b(b"http")), ("version", tn_int(21)), ("request", req), ("response", res)])
    }
    fn pb_len(n: u8, payload: &[u8]) -> Vec<u8> {
        [vec![(n << 3) | 2, payload.len() as u8], payload.to_vec()].concat()
    }

    #[test]
    fn mitmproxy_flows_read_like_a_har_and_keep_secrets_out() {
        let dir = tempfile::tempdir().unwrap();
        let e = Engine::new(crate::testing::session());
        let mut file = mitm_flow(
            "/v1/items/42",
            200,
            br#"{"name":"SECRET-TOKEN"}"#,
            br#"{"id":42}"#,
            &[("Content-Type", "application/json"), ("Set-Cookie", "sid=SECRET-TOKEN")],
        );
        // A non-HTTP flow in the same file is counted, not mistaken for a request.
        file.extend(tn_dict(&[("type", tn_b(b"tcp")), ("version", tn_int(21))]));
        let path = dir.path().join("session.mitm");
        std::fs::write(&path, &file).unwrap();
        let r = call(&e, "web_recording_show", json!({"path": path, "hidden_values": ["SECRET-TOKEN"]})).unwrap();
        let text = r.to_string();
        assert!(!text.contains("SECRET-TOKEN"), "{text}");
        assert_eq!(r["result"]["format"], "mitmproxy");
        assert_eq!(r["result"]["entries_total"], 1);
        assert_eq!(r["result"]["capture_details"]["non_http_flows"]["tcp"], 1);
        assert!(r["result"]["api_surface"].as_array().unwrap().iter().any(|o| o["operation"] == "POST https://api.example.test/v1/items/{n}"));
        assert_eq!(r["result"]["entries"][0]["status"], 200);
        assert!(r["result"]["entries"][0]["time_ms"].as_f64().unwrap() > 0.0);
        assert!(r["result"]["entries"][0]["request_body"]["outline"].is_object());
    }

    #[test]
    fn fiddler_archive_reads_requests_and_refuses_what_is_not_one() {
        let dir = tempfile::tempdir().unwrap();
        let e = Engine::new(crate::testing::session());
        let req = b"GET /data HTTP/1.1\r\nHost: shop.example.test\r\nCookie: sid=SECRET-TOKEN\r\n\r\n";
        let body = b"{\"ok\":true}";
        let res = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n", body.len()).into_bytes();
        let res = [res, body.to_vec(), b"\r\n0\r\n\r\n".to_vec()].concat();
        let tunnel = b"CONNECT shop.example.test:443 HTTP/1.1\r\nHost: shop.example.test:443\r\n\r\n";
        let xml = br#"<Session SID="2"><SessionTimers ClientBeginRequest="2026-01-01T10:00:00.0000000+00:00" ClientDoneResponse="2026-01-01T10:00:00.2500000+00:00" /></Session>"#;
        let saz = craft_anything_testkit::electron::zip_stored(&[
            ("raw/1_c.txt", tunnel.as_slice()),
            ("raw/2_c.txt", req.as_slice()),
            ("raw/2_s.txt", res.as_slice()),
            ("raw/2_m.xml", xml.as_slice()),
        ]);
        let path = dir.path().join("trace.saz");
        std::fs::write(&path, &saz).unwrap();
        let r = call(&e, "web_recording_show", json!({"path": path, "hidden_values": ["SECRET-TOKEN"]})).unwrap();
        assert!(!r.to_string().contains("SECRET-TOKEN"));
        assert_eq!(r["result"]["format"], "saz");
        let entry = &r["result"]["entries"][0];
        // The tunnel is left out; its host makes the later path-only request HTTPS; the chunked body is joined.
        assert_eq!(r["result"]["entries_total"], 1);
        assert!(entry["url"].as_str().unwrap().starts_with("https://shop.example.test/data"));
        assert_eq!(entry["response_body"]["kind"], "json");
        assert!(entry["time_ms"].as_f64().unwrap() > 0.0);
        let not_saz = dir.path().join("plain.saz");
        std::fs::write(&not_saz, craft_anything_testkit::electron::zip_stored(&[("readme.txt", b"hi".as_slice())])).unwrap();
        assert_eq!(call(&e, "web_recording_show", json!({"path": not_saz})).unwrap_err().code, ErrorCode::GarbledOutput);
    }

    #[test]
    fn qlog_traces_give_streams_and_unions_without_bodies() {
        let dir = tempfile::tempdir().unwrap();
        let e = Engine::new(crate::testing::session());
        let qlog = json!({"qlog_version": "0.3", "traces": [{"vantage_point": {"type": "client"}, "events": [
            {"time": 1.0, "name": "http:frame_created", "data": {"stream_id": 0, "frame": {"frame_type": "headers", "headers": [
                {"name": ":method", "value": "GET"}, {"name": ":scheme", "value": "https"}, {"name": ":authority", "value": "q.example.test"},
                {"name": ":path", "value": "/a"}, {"name": "authorization", "value": "Bearer SECRET-TOKEN"}]}}},
            {"time": 11.0, "name": "http:frame_parsed", "data": {"stream_id": 0, "frame": {"frame_type": "headers", "headers": [{"name": ":status", "value": "200"}]}}},
            {"time": 12.0, "name": "transport:packet_received", "data": {"frames": [
                {"frame_type": "stream", "stream_id": 0, "offset": 0, "length": 1000}, {"frame_type": "stream", "stream_id": 0, "offset": 500, "length": 1000}]}},
            {"time": 13.0, "name": "transport:packet_lost", "data": {}}
        ]}]});
        let path = dir.path().join("trace.qlog");
        std::fs::write(&path, serde_json::to_vec(&qlog).unwrap()).unwrap();
        let r = call(&e, "web_recording_show", json!({"path": path, "hidden_values": ["SECRET-TOKEN"]})).unwrap();
        assert!(!r.to_string().contains("SECRET-TOKEN"));
        assert_eq!(r["result"]["format"], "qlog");
        assert_eq!(r["result"]["entries"][0]["status"], 200);
        // Overlapping stream ranges are counted once: 1500 bytes, not 2000.
        assert_eq!(r["result"]["entries"][0]["response_bytes"], 1500);
        assert_eq!(r["result"]["capture_details"]["packets"]["declared_lost_by_endpoint"], 1);
        assert!(r["limitations"].as_array().unwrap().iter().any(|l| l["message"].as_str().is_some_and(|m| m.contains("no request or response body"))));
        // A JSON-SEQ log reads the same way.
        let seq = format!(
            "\u{1e}{}\n\u{1e}{}\n",
            json!({"qlog_format": "JSON-SEQ", "trace": {"vantage_point": {"type": "server"}}}),
            json!({"time": 1.0, "name": "transport:packet_sent", "data": {"frames": []}})
        );
        let sp = dir.path().join("trace.sqlog");
        std::fs::write(&sp, seq).unwrap();
        let r = call(&e, "web_recording_show", json!({"path": sp})).unwrap();
        assert_eq!(r["result"]["capture_details"]["packets"]["sent"], 1);
    }

    #[test]
    fn grpc_and_protobuf_bodies_decode_without_a_schema() {
        let dir = tempfile::tempdir().unwrap();
        let e = Engine::new(crate::testing::session());
        let message = [vec![0x08, 0x2a], pb_len(2, b"hello world"), pb_len(3, &[0x08, 0x01])].concat();
        let mut grpc = vec![0u8, 0, 0, 0, message.len() as u8];
        grpc.extend_from_slice(&message);
        let file = mitm_flow("/pkg.Svc/Get", 200, &grpc, &grpc, &[("Content-Type", "application/grpc"), ("grpc-status", "0")]);
        let path = dir.path().join("grpc.mitm");
        std::fs::write(&path, &file).unwrap();
        let shown = call(&e, "web_recording_show", json!({"path": path})).unwrap();
        assert_eq!(shown["result"]["entries"][0]["grpc_status"], "0");
        assert_eq!(shown["result"]["entries"][0]["response_body"]["kind"], "grpc");
        let d = call(&e, "web_body_decode", json!({"path": path, "record_number": 0})).unwrap();
        let text = d.to_string();
        assert_eq!(d["result"]["framing"], "grpc");
        assert_eq!(d["result"]["decoded"], true);
        let fields = d["result"]["frames"][0]["message"]["fields"].as_array().unwrap();
        assert_eq!(fields.iter().map(|f| f["number"].as_u64().unwrap()).collect::<Vec<_>>(), [1, 2, 3]);
        assert_eq!(fields[2]["guess"], "message");
        assert!(!text.contains("hello world"), "values stay out unless asked for");
        let v = call(&e, "web_body_decode", json!({"path": path, "record_number": 0, "body": "request", "include_values": true})).unwrap();
        assert!(v.to_string().contains("hello world"));
        // A truncated frame is not guessed at.
        let cut = mitm_flow("/x", 200, b"", &grpc[..grpc.len() - 3], &[("Content-Type", "application/grpc")]);
        let cp = dir.path().join("cut.mitm");
        std::fs::write(&cp, &cut).unwrap();
        let c = call(&e, "web_body_decode", json!({"path": cp, "record_number": 0})).unwrap();
        assert_eq!(c["result"]["decoded"], false);
        assert_eq!(call(&e, "web_body_decode", json!({"path": cp, "record_number": 9})).unwrap_err().code, ErrorCode::GarbledOutput);
    }

    #[test]
    fn a_schema_names_fields_and_picks_the_type_from_the_grpc_path() {
        let dir = tempfile::tempdir().unwrap();
        let e = Engine::new(crate::testing::session());
        let request = [vec![0x08, 0x2a]].concat();
        let response = [vec![0x08, 0x2a], pb_len(2, b"hello world"), pb_len(3, &[0x08, 0x01])].concat();
        let frame = |m: &[u8]| [vec![0u8, 0, 0, 0, m.len() as u8], m.to_vec()].concat();
        let file = mitm_flow("/pkg.Svc/Get", 200, &frame(&request), &frame(&response), &[("Content-Type", "application/grpc"), ("grpc-status", "0")]);
        let path = dir.path().join("grpc.mitm");
        std::fs::write(&path, &file).unwrap();
        let proto = dir.path().join("svc.proto");
        std::fs::write(
            &proto,
            "syntax = \"proto3\"; package pkg; message Req { int64 user_id = 1; } message Sub { bool ok = 1; } message Reply { int64 user_id = 1; string note = 2; Sub sub = 3; } service Svc { rpc Get (Req) returns (Reply); }",
        )
        .unwrap();
        let field = |v: &Value, side: &str, name: &str| -> Value {
            v["result"]["frames"][0]["message"]["fields"]
                .as_array()
                .unwrap()
                .iter()
                .find(|f| f["name"] == name)
                .cloned()
                .unwrap_or_else(|| panic!("{side}: no field {name} in {v}"))
        };
        let reply = call(&e, "web_body_decode", json!({"path": path, "record_number": 0, "proto_files": [proto], "include_values": true})).unwrap();
        assert_eq!(reply["result"]["schema"]["message_type"], "pkg.Reply");
        assert_eq!(field(&reply, "response", "note")["values"][0], "hello world");
        assert_eq!(field(&reply, "response", "sub")["messages"][0]["fields"][0]["name"], "ok");
        assert!(reply["limitations"].as_array().unwrap().iter().any(|l| l["message"].as_str().is_some_and(|m| m.contains("schema you gave"))));
        let req = call(&e, "web_body_decode", json!({"path": path, "record_number": 0, "body": "request", "proto_files": [proto]})).unwrap();
        assert_eq!(req["result"]["schema"]["message_type"], "pkg.Req");
        assert_eq!(field(&req, "request", "user_id")["number"], 1);
        assert!(!req.to_string().contains("\"values\""), "shape only unless values are asked for");
        // A type the caller names wins over the path.
        let forced = call(&e, "web_body_decode", json!({"path": path, "record_number": 0, "proto_files": [proto], "message_type": "Req"})).unwrap();
        assert_eq!(forced["result"]["schema"]["message_type"], "pkg.Req");
        assert!(
            forced["result"]["frames"][0]["message"]["unknown_fields"].as_array().is_some_and(|u| u.len() == 2),
            "fields Req does not declare are listed by number"
        );
        // Without a schema the reading stays schema-less.
        let plain = call(&e, "web_body_decode", json!({"path": path, "record_number": 0})).unwrap();
        assert!(plain["result"]["schema"].is_null() && plain["result"]["frames"][0]["message"]["fields"][0].get("name").is_none());
        // Bad schema inputs are refused, not ignored.
        assert!(call(&e, "web_body_decode", json!({"path": path, "record_number": 0, "message_type": "pkg.Req"})).is_err());
        let broken = dir.path().join("broken.proto");
        std::fs::write(&broken, "message {").unwrap();
        assert_eq!(call(&e, "web_body_decode", json!({"path": path, "record_number": 0, "proto_files": [broken]})).unwrap_err().code, ErrorCode::GarbledOutput);
    }

    #[test]
    fn script_export_lists_what_the_limits_left_out() {
        let dir = tempfile::tempdir().unwrap();
        let cap = json!({"scripts": [
            {"url": "https://app.test/a.js", "source": "a();"},
            {"url": "https://app.test/b.js", "source": "b();"},
            {"url": "https://app.test/c.js", "source": "c();"},
        ]});
        let cp = dir.path().join("capture.json");
        std::fs::write(&cp, serde_json::to_vec(&cap).unwrap()).unwrap();
        let e = Engine::new(crate::testing::session());
        let out = dir.path().join("export");
        let x = call(&e, "web_scripts_save", json!({"capture_path": cp, "output_directory": out, "max_scripts": 1})).unwrap();
        assert_eq!(x["result"]["scripts"].as_array().unwrap().len(), 1);
        let skipped: Vec<&str> = x["result"]["skipped"].as_array().unwrap().iter().map(|s| s["url"].as_str().unwrap()).collect();
        assert_eq!(skipped, ["https://app.test/b.js", "https://app.test/c.js"]);
        assert_eq!(x["coverage"]["total"], 3);
        assert!(out.join("files/app.test/a.js").exists() && !out.join("files/app.test/b.js").exists());
    }
}
