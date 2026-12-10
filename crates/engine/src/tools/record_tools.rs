//! Saved records read offline: Apple crash reports, Playwright traces, API contracts, and an APK's
//! native-method bindings. Nothing is replayed, fetched, symbolicated or run.

use super::native_common::{DEFAULT_LIMIT, page, params_json, spec};
use super::static_input::{self, format_err};
use super::static_report::{Report, bad_view, finish, lim};
use crate::tool::{Ctx, Effects, Requires, ToolOutput, ToolSpec, Toolset, parse_params, schema_of};
use craft_anything_evidence::{Confidence, Coverage, ToolError};
use craft_anything_formats::{api_contract, ips, jni, playwright_trace};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub fn specs() -> Vec<ToolSpec> {
    vec![
        spec(
            "apple_crash_report_show",
            "Apple crash report",
            "Read an Apple .ips crash report (crash type 309): app name, version, build and bundle id, OS, process, exception type, signal and codes, termination reason, the faulting thread's frames with the image each belongs to (name, UUID, image offset and the base-plus-offset address), the faulting thread's registers as written, other threads (threads=all), and the loaded images, paged with offset/limit. Frames are shown as the report states them: nothing is symbolicated and no dSYM or binary is read, so a frame with no symbol stays an address. Other .ips kinds (stackshots, hang or spin reports) and truncated bodies are refused rather than half-read. Built-in; only the file is read.",
            "See why an app crashed from its .ips report: the exception and the crashed thread.",
            Toolset::Apple,
            Effects::EVIDENCE | Effects::CARRIES_TARGET_CONTENT,
            Requires::Nothing,
            schema_of::<IpsParams>,
            apple_crash_report_show,
        ),
        spec(
            "web_playwright_trace_show",
            "Playwright trace",
            "Read a saved Playwright trace archive (trace.zip, trace format 7 to 10) offline. view is actions (default: each action with its API name, selector, start, end and duration, error line and log count), navigations, network (method, URL, status, type, size, timing, whether the body is in the archive), console (console messages and stdout/stderr), errors, members (the archive's files with line counts) or diagnostics. Results page with offset/limit. Header and cookie values and bodies are never copied, URLs lose user-info, fragments and credential-looking query values, typed values appear as lengths only, and text previews stop at 256 UTF-16 units. Streams are listed per file: no total order across them is claimed. Nothing is replayed or requested. Built-in.",
            "See what a recorded browser test did: its steps, requests, console output and errors.",
            Toolset::Formats,
            Effects::EVIDENCE | Effects::CARRIES_TARGET_CONTENT,
            Requires::Nothing,
            schema_of::<TraceParams>,
            web_playwright_trace_show,
        ),
        spec(
            "web_api_contract_show",
            "API contract",
            "Read a local API description without any network: an OpenAPI document as JSON or YAML (3.0, 3.1 or 3.2; Swagger 2.0 is read and labelled), GraphQL SDL, or a GraphQL introspection result (JSON with data.__schema or a bare __schema; built-in types and directives are left out, as in SDL), optionally mixed with query, mutation or fragment documents. view is operations (OpenAPI methods and paths with operation ids, tags, parameters, request content types, response codes and a JSON pointer; method filters), references (every $ref with whether it resolves inside the document; unresolved_only), types (GraphQL types, interfaces, inputs, enums, unions, scalars and directives), fields (needs type_name) or documents (GraphQL operations with variables, aliased selections, fragment definitions and fragment spreads with their owner and whether the fragment is defined). References are not expanded, GraphQL is parsed not validated and fragments are not inlined. Protobuf descriptors are not read; YAML is read as the first document only, bounded in size, nesting and alias expansion. Up to 32 MiB. Built-in.",
            "See an API's endpoints or GraphQL schema from a local OpenAPI or GraphQL file.",
            Toolset::Formats,
            Effects::EVIDENCE | Effects::CARRIES_TARGET_CONTENT,
            Requires::Nothing,
            schema_of::<ContractParams>,
            web_api_contract_show,
        ),
        spec(
            "android_jni_bindings_list",
            "Android JNI bindings",
            "Join an APK's native methods to its native libraries. Reads the methods its DEX files declare native, then for each lib/<abi>/*.so library its exported Java_* symbols (matched by the JNI naming rules, short and overloaded long forms) and static registration tables found by scanning the library's data for name, signature and function-pointer records, and reports which declarations match which library per ABI, plus declarations no library offers and exports or registrations no declaration explains. view is bindings (default), declarations, libraries, unmatched_declarations, unmatched_exports or unmatched_registrations; class, method, abi and library filter; offset/limit page. A match is a candidate: it doesn't prove the VM binds it, that no other library wins, or (for a registration table, which names no class) which class it was registered for. Registrations built from computed strings are invisible. Built-in; nothing runs.",
            "See which Java native methods an Android app's libraries actually provide, and which are missing.",
            Toolset::Android,
            Effects::EVIDENCE | Effects::CARRIES_TARGET_CONTENT,
            Requires::Nothing,
            schema_of::<JniParams>,
            android_jni_bindings_list,
        ),
    ]
}

fn default_limit() -> usize {
    DEFAULT_LIMIT
}

fn default_frames() -> usize {
    128
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct IpsParams {
    /// Absolute path of the .ips file; the active target when omitted.
    #[serde(default)]
    pub path: Option<String>,
    /// crashed (default) shows only the faulting thread's frames; all shows every thread's.
    #[serde(default)]
    pub threads: Option<String>,
    /// Most frames kept per thread.
    #[serde(default = "default_frames")]
    pub max_frames: usize,
    /// Offset and limit page the loaded images.
    #[serde(default)]
    pub offset: usize,
    #[serde(default = "default_limit")]
    pub limit: usize,
}

fn apple_crash_report_show(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: IpsParams = parse_params(params)?;
    let which = p.threads.clone().unwrap_or_else(|| "crashed".into());
    if which != "crashed" && which != "all" {
        return Err(bad_view(&which, &["crashed", "all"]));
    }
    let input = static_input::load(ctx, p.path.as_deref(), 64 << 20)?;
    ctx.report(None, format!("Reading {} as an Apple crash report", input.name));
    let limits = ips::Limits { max_frames: p.max_frames.clamp(1, 4096), ..ips::Limits::default() };
    let r = ips::parse(&input.bytes, limits).map_err(|e| format_err(e, "an Apple .ips crash report"))?;
    ctx.cancel.check()?;
    let (images, coverage) = page(&r.images, p.offset, p.limit);
    let threads: Vec<&ips::Thread> = r.threads.iter().filter(|t| which == "all" || t.crashed).collect();
    let crashed_name = r.threads.iter().find(|t| t.crashed).map(|t| t.name.clone().or_else(|| t.queue.clone()));
    let kind = r.exception.get("type").and_then(Value::as_str).unwrap_or("unknown exception");
    let mut limitations = vec![
        lim(
            "not_symbolicated",
            "Frames are as the report wrote them. No dSYM or binary was read, so frames without a symbol stay addresses and nothing is looked up.",
        ),
        lim("crash_type_309_only", "Only crash reports (bug_type 309) are read. Other .ips kinds give no result here."),
    ];
    limitations.extend(r.issues.iter().map(|i| lim("report_limit", i.clone())));
    if r.threads.iter().any(|t| t.frames_truncated) {
        limitations.push(lim("frames_truncated", "Some threads have more frames than max_frames; the rest are not listed."));
    }
    finish(
        ctx,
        "apple_crash_report_show",
        &input,
        params_json(&p),
        Report {
            result: json!({
                "sha256": input.subject.sha256,
                "app": {"name": r.app_name, "version": r.app_version, "build": r.app_build, "bundle_id": r.bundle_id},
                "os_version": r.os_version, "platform": r.platform, "incident_id": r.incident_id, "timestamp": r.timestamp,
                "process": r.process, "exception": r.exception, "termination": r.termination,
                "faulting_thread": r.faulting_thread, "faulting_thread_name": crashed_name,
                "crashed_registers": r.crashed_registers,
                "total_threads": r.total_threads, "threads": threads,
                "total_images": r.total_images, "images": images,
            }),
            summary: format!(
                "{} {} crashed with {kind}; {} thread(s), {} image(s).",
                r.app_name.as_deref().unwrap_or("(app)"),
                r.app_version.as_deref().unwrap_or(""),
                r.total_threads,
                r.total_images
            ),
            confidence: Confidence::Observed,
            limitations,
            coverage,
        },
    )
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TraceParams {
    /// Absolute path of the trace.zip; the active target when omitted.
    #[serde(default)]
    pub path: Option<String>,
    /// actions (default), navigations, network, console, errors, members or diagnostics.
    #[serde(default)]
    pub view: Option<String>,
    #[serde(default)]
    pub offset: usize,
    #[serde(default = "default_limit")]
    pub limit: usize,
}

fn web_playwright_trace_show(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: TraceParams = parse_params(params)?;
    let view = p.view.clone().unwrap_or_else(|| "actions".into());
    const VIEWS: [&str; 7] = ["actions", "navigations", "network", "console", "errors", "members", "diagnostics"];
    if !VIEWS.contains(&view.as_str()) {
        return Err(bad_view(&view, &VIEWS));
    }
    let input = static_input::load(ctx, p.path.as_deref(), static_input::default_max(ctx))?;
    ctx.report(None, format!("Reading {} as a Playwright trace", input.name));
    let t = playwright_trace::parse(&input.bytes).map_err(|e| format_err(e, "a Playwright trace archive"))?;
    ctx.cancel.check()?;
    let (items, coverage) = match view.as_str() {
        "actions" => page(&t.actions, p.offset, p.limit),
        "navigations" => page(&t.navigations, p.offset, p.limit),
        "network" => page(&t.network, p.offset, p.limit),
        "console" => page(&t.console, p.offset, p.limit),
        "errors" => page(&t.errors, p.offset, p.limit),
        "members" => page(&t.members, p.offset, p.limit),
        _ => page(&t.diagnostics, p.offset, p.limit),
    };
    let mut limitations = vec![
        lim(
            "no_total_order",
            "Each stream (a .trace or .network file) is listed in its own order. No total order across streams is claimed; times come from different clocks.",
        ),
        lim(
            "not_replayed",
            "Nothing is replayed and no request is made. Header and cookie values, bodies and typed values are not copied; URLs are cleaned of credentials.",
        ),
        lim("previews", "Text is cut to 256 UTF-16 units; the full text is not available through this tool."),
    ];
    limitations.extend(t.diagnostics.iter().take(5).map(|d| lim("diagnostic", d.clone())));
    let failed = t.actions.iter().filter(|a| a.error.is_some()).count();
    finish(
        ctx,
        "web_playwright_trace_show",
        &input,
        params_json(&p),
        Report {
            result: json!({
                "sha256": input.subject.sha256,
                "format_versions": t.versions,
                "context": t.context,
                "counts": {"actions": t.actions.len(), "failed_actions": failed, "navigations": t.navigations.len(), "network": t.network.len(), "console": t.console.len(), "errors": t.errors.len(), "screenshots": t.screenshots, "members": t.members.len(), "diagnostics": t.diagnostics.len()},
                "view": view,
                "items": items,
            }),
            summary: format!(
                "Trace: {} action(s) ({failed} failed), {} request(s), {} console message(s), {} error(s).",
                t.actions.len(),
                t.network.len(),
                t.console.len(),
                t.errors.len()
            ),
            confidence: Confidence::Observed,
            limitations,
            coverage,
        },
    )
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ContractParams {
    /// Absolute path of the file; the active target when omitted.
    #[serde(default)]
    pub path: Option<String>,
    /// operations, references, types, fields or documents. Default: operations for OpenAPI, types for GraphQL.
    #[serde(default)]
    pub view: Option<String>,
    /// OpenAPI operations: only this HTTP method (case-insensitive).
    #[serde(default)]
    pub method: Option<String>,
    /// OpenAPI references: only those that don't resolve in this document.
    #[serde(default)]
    pub unresolved_only: bool,
    /// GraphQL fields view: the exact type name.
    #[serde(default)]
    pub type_name: Option<String>,
    #[serde(default)]
    pub offset: usize,
    #[serde(default = "default_limit")]
    pub limit: usize,
}

fn web_api_contract_show(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: ContractParams = parse_params(params)?;
    let input = static_input::load(ctx, p.path.as_deref(), 32 << 20)?;
    ctx.report(None, format!("Reading {} as an API contract", input.name));
    let contract = api_contract::parse(&input.bytes)
        .map_err(|e| format_err(e, "an OpenAPI/Swagger document (JSON or YAML), GraphQL SDL or a GraphQL introspection result (JSON)"))?;
    ctx.cancel.check()?;
    let (result, summary, mut limitations, coverage) = match &contract {
        api_contract::Contract::Openapi(o) => {
            let view = p.view.clone().unwrap_or_else(|| "operations".into());
            let (items, coverage) = match view.as_str() {
                "operations" => {
                    let rows: Vec<&api_contract::Operation> =
                        o.operations.iter().filter(|x| p.method.as_deref().is_none_or(|m| m.eq_ignore_ascii_case(&x.method))).collect();
                    page(&rows, p.offset, p.limit)
                }
                "references" => {
                    let rows: Vec<&api_contract::Reference> = o.references.iter().filter(|r| !p.unresolved_only || r.resolves == Some(false)).collect();
                    page(&rows, p.offset, p.limit)
                }
                other => return Err(bad_view(other, &["operations", "references"])),
            };
            let unresolved = o.references.iter().filter(|r| r.resolves == Some(false)).count();
            let external = o.references.iter().filter(|r| r.scope == "external").count();
            (
                json!({
                    "format": "openapi", "dialect": o.dialect, "version": o.version, "title": o.title, "api_version": o.api_version,
                    "servers": o.servers, "components": o.components, "security_schemes": o.security_schemes,
                    "counts": {"operations": o.operations.len(), "references": o.references.len(), "unresolved_local_references": unresolved, "external_references": external},
                    "view": view, "items": items,
                }),
                format!(
                    "{} {} ({}): {} operation(s), {} reference(s), {unresolved} unresolved here.",
                    o.dialect,
                    o.version,
                    o.title.as_deref().unwrap_or("untitled"),
                    o.operations.len(),
                    o.references.len()
                ),
                vec![lim(
                    "references_not_expanded",
                    "$ref targets are listed, not expanded. External references (other files or URLs) are never opened and show no resolution.",
                )],
                coverage,
            )
        }
        api_contract::Contract::Graphql(g) => {
            let view = p.view.clone().unwrap_or_else(|| "types".into());
            let (items, coverage): (Vec<Value>, Coverage) = match view.as_str() {
                "types" => {
                    let rows: Vec<Value> = g
                        .types
                        .iter()
                        .map(|t| json!({"kind": t.kind, "name": t.name, "extension": t.extension, "implements": t.implements, "field_count": t.fields.len(), "values": t.values, "line": t.line}))
                        .collect();
                    page(&rows, p.offset, p.limit)
                }
                "fields" => {
                    let name = p.type_name.as_deref().ok_or_else(|| ToolError::invalid("view fields needs type_name, the exact GraphQL type name"))?;
                    let fields: Vec<&api_contract::Field> = g.types.iter().filter(|t| t.name == name).flat_map(|t| t.fields.iter()).collect();
                    if fields.is_empty() && !g.types.iter().any(|t| t.name == name) {
                        return Err(ToolError::invalid(format!("No type named {name:?} in this document")));
                    }
                    page(&fields, p.offset, p.limit)
                }
                "documents" => {
                    let rows = json!({"operations": g.operations, "fragments": g.fragments, "selections": g.selections, "spreads": g.spreads});
                    (vec![rows], Coverage::complete(1))
                }
                other => return Err(bad_view(other, &["types", "fields", "documents"])),
            };
            let unknown_spreads = g.spreads.iter().filter(|s| !s.defined_here).count();
            (
                json!({
                    "format": "graphql",
                    "root_operations": g.root_operations,
                    "counts": {"types": g.types.len(), "operations": g.operations.len(), "fragments": g.fragments.len(), "selections": g.selections.len(), "spreads": g.spreads.len(), "spreads_of_undefined_fragments": unknown_spreads},
                    "view": view, "items": items,
                }),
                format!(
                    "GraphQL: {} type(s), {} operation(s), {} fragment(s), {unknown_spreads} spread(s) of fragments not defined here.",
                    g.types.len(),
                    g.operations.len(),
                    g.fragments.len()
                ),
                vec![
                    lim("parsed_not_validated", "The text is parsed, not validated: field and type references are not checked and fragments are not expanded."),
                    lim("unknown_fragments", "A spread of a fragment defined elsewhere shows defined_here false; that is unknown, not an error."),
                ],
                coverage,
            )
        }
    };
    match &contract {
        api_contract::Contract::Openapi(_)
            if !input.bytes.iter().find(|b| !b.is_ascii_whitespace() && **b != 0xef && **b != 0xbb && **b != 0xbf).is_some_and(|b| *b == b'{') =>
        {
            limitations.push(lim(
                "yaml_converted",
                "The YAML was converted to the data model JSON has before reading: mapping keys are text, plain scalars are typed by the YAML 1.2 core rules (an unquoted 1.0 is a number, not text), `<<` merge keys are applied, and only the first document is read. Size, nesting and alias expansion are bounded, and a document over a bound is refused.",
            ));
        }
        api_contract::Contract::Graphql(g) if g.source == "introspection" => {
            limitations.push(lim(
                "introspection_summary",
                "Read from an introspection result: the built-in scalars, `__` types and built-in directives are left out as an SDL file would not declare them, descriptions and default values are not kept, and there are no source lines (line is 0). A server may hide types from introspection.",
            ));
        }
        _ => {}
    }
    limitations.push(lim("static_only", "Read from the file alone: no server, introspection or network is used, so what the live API does may differ."));
    finish(
        ctx,
        "web_api_contract_show",
        &input,
        params_json(&p),
        Report {
            result: {
                let mut r = result;
                r["sha256"] = json!(input.subject.sha256);
                r
            },
            summary,
            confidence: Confidence::Observed,
            limitations,
            coverage,
        },
    )
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct JniParams {
    /// Absolute path of the APK; the active target when omitted.
    #[serde(default)]
    pub path: Option<String>,
    /// bindings (default), declarations, libraries, unmatched_declarations, unmatched_exports or unmatched_registrations.
    #[serde(default)]
    pub view: Option<String>,
    /// Only this class (Java name, exact).
    #[serde(default)]
    pub class: Option<String>,
    /// Only this method name (exact).
    #[serde(default)]
    pub method: Option<String>,
    /// Only this ABI (for example arm64-v8a).
    #[serde(default)]
    pub abi: Option<String>,
    /// Only libraries whose path contains this text.
    #[serde(default)]
    pub library: Option<String>,
    #[serde(default)]
    pub offset: usize,
    #[serde(default = "default_limit")]
    pub limit: usize,
}

fn android_jni_bindings_list(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: JniParams = parse_params(params)?;
    let view = p.view.clone().unwrap_or_else(|| "bindings".into());
    const VIEWS: [&str; 6] = ["bindings", "declarations", "libraries", "unmatched_declarations", "unmatched_exports", "unmatched_registrations"];
    if !VIEWS.contains(&view.as_str()) {
        return Err(bad_view(&view, &VIEWS));
    }
    let input = static_input::load(ctx, p.path.as_deref(), 2 << 30)?;
    ctx.report(None, format!("Matching native methods and libraries in {}", input.name));
    let r = jni::analyze(&input.bytes).map_err(|e| format_err(e, "an APK"))?;
    ctx.cancel.check()?;
    let class_ok = |c: &str| p.class.as_deref().is_none_or(|x| x == c);
    let method_ok = |m: &str| p.method.as_deref().is_none_or(|x| x == m);
    let abi_ok = |a: &str| p.abi.as_deref().is_none_or(|x| x == a);
    let lib_ok = |l: &str| p.library.as_deref().is_none_or(|x| l.contains(x));
    let (items, coverage) = match view.as_str() {
        "bindings" => {
            let rows: Vec<&jni::Binding> =
                r.bindings.iter().filter(|b| class_ok(&b.class) && method_ok(&b.method) && abi_ok(&b.abi) && lib_ok(&b.library)).collect();
            page(&rows, p.offset, p.limit)
        }
        "declarations" => {
            let rows: Vec<&jni::Native> = r.declarations.iter().filter(|d| class_ok(&d.class) && method_ok(&d.method)).collect();
            page(&rows, p.offset, p.limit)
        }
        "libraries" => {
            let rows: Vec<&jni::Library> = r.libraries.iter().filter(|l| abi_ok(&l.abi) && lib_ok(&l.path)).collect();
            page(&rows, p.offset, p.limit)
        }
        "unmatched_declarations" => {
            let rows: Vec<&jni::Native> = r.unmatched_declarations.iter().filter(|d| class_ok(&d.class) && method_ok(&d.method)).collect();
            page(&rows, p.offset, p.limit)
        }
        "unmatched_exports" => {
            let rows: Vec<&jni::UnmatchedExport> = r.unmatched_exports.iter().filter(|e| abi_ok(&e.abi) && lib_ok(&e.library)).collect();
            page(&rows, p.offset, p.limit)
        }
        _ => {
            let rows: Vec<&jni::UnmatchedRegistration> =
                r.unmatched_registrations.iter().filter(|e| abi_ok(&e.abi) && lib_ok(&e.library) && method_ok(&e.name)).collect();
            page(&rows, p.offset, p.limit)
        }
    };
    let mut limitations = vec![
        lim(
            "candidates_only",
            "A match shows a library offers a function under the right name. It doesn't prove the VM binds it, that no other library or a later registration replaces it, or which class a registration table was meant for.",
        ),
        lim(
            "computed_registrations_invisible",
            "RegisterNatives calls whose names or tables are built at run time are not seen; their declarations show as unmatched.",
        ),
        lim(
            "scan_is_heuristic",
            "Registration tables are found by scanning writable data for name, signature and code-pointer records, using stored pointers or the loader's relative relocations. Tables reached any other way are missed.",
        ),
    ];
    limitations.extend(r.issues.iter().map(|i| lim("package_issue", i.clone())));
    limitations.extend(r.libraries.iter().filter_map(|l| l.error.as_ref().map(|e| lim("library_unreadable", format!("{}: {e}", l.path)))));
    let summary = format!(
        "{} native declaration(s), {} librar(ies): {} binding(s); {} declaration(s) unmatched, {} export(s) and {} registration(s) unexplained.",
        r.declarations.len(),
        r.libraries.len(),
        r.bindings.len(),
        r.unmatched_declarations.len(),
        r.unmatched_exports.len(),
        r.unmatched_registrations.len()
    );
    finish(
        ctx,
        "android_jni_bindings_list",
        &input,
        params_json(&p),
        Report {
            result: json!({
                "sha256": input.subject.sha256,
                "counts": {"declarations": r.declarations.len(), "libraries": r.libraries.len(), "bindings": r.bindings.len(), "unmatched_declarations": r.unmatched_declarations.len(), "unmatched_exports": r.unmatched_exports.len(), "unmatched_registrations": r.unmatched_registrations.len()},
                "view": view,
                "items": items,
            }),
            summary,
            confidence: Confidence::Inferred,
            limitations,
            coverage,
        },
    )
}

#[cfg(test)]
mod tests {
    use super::super::native_common::test_support::{call, call_err};
    use crate::Engine;
    use craft_anything_testkit::electron::zip_stored;
    use craft_anything_testkit::temp_file;
    use serde_json::json;

    #[test]
    fn a_crash_report_names_the_exception_and_the_crashing_frames() {
        let e = Engine::new(crate::testing::session());
        let header = json!({"app_name": "Demo", "bug_type": "309", "os_version": "macOS 14"});
        let body = json!({"procName": "Demo", "pid": 1, "faultingThread": 0,
            "exception": {"type": "EXC_CRASH", "signal": "SIGABRT"},
            "usedImages": [{"name": "Demo", "base": 4096, "uuid": "u"}],
            "threads": [{"triggered": true, "frames": [{"imageIndex": 0, "imageOffset": 8, "symbol": "main"}]}, {"frames": [{"imageIndex": 0, "imageOffset": 1}]}]});
        let p = temp_file("a.ips", format!("{header}\n{body}").as_bytes());
        let v = call(&e, "apple_crash_report_show", json!({"path": p}));
        assert_eq!(v["result"]["exception"]["signal"], "SIGABRT");
        assert_eq!(v["result"]["threads"].as_array().unwrap().len(), 1);
        assert_eq!(v["result"]["threads"][0]["frames"][0]["address"], "0x1008");
        let all = call(&e, "apple_crash_report_show", json!({"path": p, "threads": "all"}));
        assert_eq!(all["result"]["threads"].as_array().unwrap().len(), 2);
        let stack = temp_file("s.ips", format!("{}\n{{}}", json!({"bug_type": "288"})).as_bytes());
        call_err(&e, "apple_crash_report_show", json!({"path": stack}));
    }

    #[test]
    fn a_trace_lists_actions_with_timing_and_hides_secrets() {
        let e = Engine::new(crate::testing::session());
        let trace = [
            json!({"type": "context-options", "version": 8, "browserName": "chromium"}).to_string(),
            json!({"type": "before", "callId": "c1", "startTime": 10.0, "apiName": "page.goto", "params": {"url": "https://x.invalid/?token=sekrit"}})
                .to_string(),
            json!({"type": "after", "callId": "c1", "endTime": 25.0}).to_string(),
        ]
        .join("\n");
        let p = temp_file("trace.zip", &zip_stored(&[("trace.trace", trace.as_bytes())]));
        let v = call(&e, "web_playwright_trace_show", json!({"path": p}));
        let d = v["result"]["items"][0]["duration_ms"].as_f64().unwrap();
        assert!(d > 0.0);
        assert!(!v.to_string().contains("sekrit"));
        let nav = call(&e, "web_playwright_trace_show", json!({"path": p, "view": "navigations"}));
        assert_eq!(nav["result"]["items"].as_array().unwrap().len(), 1);
        let other = temp_file("x.zip", &zip_stored(&[("a.txt", b"x")]));
        call_err(&e, "web_playwright_trace_show", json!({"path": other}));
    }

    #[test]
    fn contracts_are_read_for_both_dialects_and_unresolved_references_are_findable() {
        let e = Engine::new(crate::testing::session());
        let doc =
            json!({"openapi": "3.0.3", "paths": {"/a": {"get": {"responses": {"200": {"$ref": "#/components/responses/Gone"}}}, "post": {"responses": {}}}}});
        let p = temp_file("api.json", doc.to_string().as_bytes());
        let v = call(&e, "web_api_contract_show", json!({"path": p, "method": "GET"}));
        assert_eq!(v["result"]["items"].as_array().unwrap().len(), 1);
        let refs = call(&e, "web_api_contract_show", json!({"path": p, "view": "references", "unresolved_only": true}));
        assert_eq!(refs["result"]["items"].as_array().unwrap().len(), 1);
        let g = temp_file("s.graphql", b"type Query { hi: String! }\nquery Q { hi }");
        let types = call(&e, "web_api_contract_show", json!({"path": g}));
        assert_eq!(types["result"]["items"][0]["name"], "Query");
        let fields = call(&e, "web_api_contract_show", json!({"path": g, "view": "fields", "type_name": "Query"}));
        assert_eq!(fields["result"]["items"][0]["type_"], "String!");
        call_err(&e, "web_api_contract_show", json!({"path": g, "view": "fields", "type_name": "Nope"}));
        let bad = temp_file("b.json", b"{\"hello\": 1}");
        call_err(&e, "web_api_contract_show", json!({"path": bad}));
    }

    #[test]
    fn jni_bindings_are_filterable_and_both_sides_list_what_is_unmatched() {
        let e = Engine::new(crate::testing::session());
        let p = temp_file("jni.apk", &craft_anything_testkit::jni::jni_apk());
        let v = call(&e, "android_jni_bindings_list", json!({"path": p}));
        assert!(v["result"]["counts"]["bindings"].as_u64().unwrap() >= 4);
        let x86 = call(&e, "android_jni_bindings_list", json!({"path": p, "abi": "x86_64"}));
        assert_eq!(x86["result"]["items"].as_array().unwrap().len(), 1);
        let un = call(&e, "android_jni_bindings_list", json!({"path": p, "view": "unmatched_declarations"}));
        assert!(un["result"]["items"].as_array().unwrap().iter().any(|d| d["method"] == "orphan"));
        assert_eq!(v["confidence"], "inferred");
        let plain = temp_file("p.apk", &zip_stored(&[("a", b"x")]));
        let empty = call(&e, "android_jni_bindings_list", json!({"path": plain}));
        assert_eq!(empty["result"]["counts"]["declarations"], 0);
        call_err(&e, "android_jni_bindings_list", json!({"path": p, "view": "nope"}));
    }
}
