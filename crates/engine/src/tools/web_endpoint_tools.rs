//! Endpoints two ways: what an app's code or API description says it can call, against what a
//! recording of it actually called. The join is by method, host and path, with the parts of a path
//! that change from request to request (ids, uuids, dates, `:name`, `{name}`, `${…}`) read as
//! parameters on both sides.

use super::artifact_tools::{abs_path, env, read_capped, resolve_evidence_input};
use super::js_tools::load_graph_with_limitations;
use super::web_tools::{CaptureFormat, read_har_file};
use crate::tool::{Ctx, Effects, Requires, ToolOutput, ToolSpec, Toolset, parse_params, schema_of};
use craft_anything_analysis::web_har::{HarOptions, inspect_har};
use craft_anything_evidence::{Authority, Confidence, Coverage, CoverageStatus, ErrorCode, EvidenceBuilder, Limitation, Subject, ToolError, sha256_hex};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::BTreeMap;

pub fn specs() -> Vec<ToolSpec> {
    vec![ToolSpec {
        id: "web_endpoints_compare",
        title: "Compare coded and observed endpoints",
        summary: "Join the endpoints an app's code or API description mentions (js_app_map evidence or path, an OpenAPI/Swagger JSON or YAML file, extra listed URLs) with the requests a network recording saw (HAR file or web_recording_show evidence): matched (exact or by path template), only in the code, only in the recording. Ids, uuids, dates and `{name}`, `:name`, `${…}` parts are read as parameters. A root-relative target is pinned to a host only by the origin you declare (never contacted). \"Not observed\" is said only when that host was exercised and the recording is whole, and never means unused. Query strings, fragments, credentials, headers and bodies are not kept. Pure; nothing is run or contacted.",
        beginner: "See which web calls an app's code can make, which ones a recording actually made, and which of them line up.",
        toolset: Toolset::Javascript,
        effects: Effects::EVIDENCE,
        requires: Requires::Nothing,
        input_schema: schema_of::<CompareEndpointsParams>,
        run: web_endpoints_compare,
    }]
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CompareEndpointsParams {
    /// Static side: js_app_map evidence (an id, `{"kind":"saved",…}` or inline), or an absolute path to analyse.
    #[serde(default)]
    #[schemars(schema_with = "evidence_or_path_schema")]
    pub static_graph: Option<Value>,
    /// Static side: an absolute path to an OpenAPI 3 or Swagger 2 file, JSON or YAML (YAML is converted to JSON data first; bounded size, nesting and alias expansion).
    #[serde(default)]
    pub openapi_path: Option<String>,
    /// Static side: more URLs or paths (up to 5000), for example ones found with a strings search.
    #[serde(default)]
    pub static_urls: Vec<String>,
    /// Observed side: web_recording_show evidence of a HAR (an id, `{"kind":"saved",…}` or inline).
    #[serde(default)]
    #[schemars(schema_with = "evidence_or_path_schema")]
    pub observed_recording: Option<Value>,
    /// Observed side: an absolute path to a HAR file (browser tools export one).
    #[serde(default)]
    pub observed_har_path: Option<String>,
    /// Values to hide wherever they appear in the recording (tokens, ids). Only their count is kept.
    #[serde(default)]
    pub hidden_values: Vec<String>,
    /// The origin the recording exercised, for example `https://app.example.com`. Root-relative
    /// static targets (`/api/items`) are matched to this host only. Never contacted.
    #[serde(default)]
    pub origin: Option<String>,
    /// Most rows in each list of the result (1-2000).
    #[serde(default = "default_limit")]
    pub limit: usize,
}

fn default_limit() -> usize {
    200
}

fn evidence_or_path_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
    schemars::json_schema!({ "anyOf": [ { "type": "string" }, { "type": "object" } ] })
}

// ---------------------------------------------------------------------------------------------
// Targets

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Seg {
    Lit(String),
    Param,
}

/// A request target reduced to what can be compared: host (when known), path segments.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Target {
    /// Lower-case host without port or credentials; `{}` stands for a label that is a parameter.
    host: Option<String>,
    segs: Vec<Seg>,
}

impl Target {
    fn shape(&self) -> String {
        let path: String = self.segs.iter().map(|s| format!("/{}", if let Seg::Lit(l) = s { l.as_str() } else { "{}" })).collect();
        format!("{}{}", self.host.as_deref().unwrap_or(""), if path.is_empty() { "/".to_string() } else { path })
    }
}

/// Why a static string could not be made into a target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Unresolved {
    Empty,
    Scheme,
    Relative,
}

impl Unresolved {
    fn why(self) -> &'static str {
        match self {
            Unresolved::Empty => "nothing but a placeholder",
            Unresolved::Scheme => "not an http(s) or websocket URL",
            Unresolved::Relative => "a relative path with no leading slash: its base is not known",
        }
    }
}

/// Whether a path segment is a value that changes from request to request.
fn is_param_segment(s: &str) -> bool {
    let b = s.as_bytes();
    if s.contains("{}") || (s.starts_with(':') && s.len() > 1) || (s.starts_with('[') && s.ends_with(']')) || (s.starts_with('<') && s.ends_with('>')) {
        return true;
    }
    if !s.is_empty() && b.iter().all(u8::is_ascii_digit) {
        return true;
    }
    let hexish = |t: &str| t.bytes().all(|c| c.is_ascii_hexdigit());
    let dashed: Vec<&str> = s.split('-').collect();
    if dashed.len() == 5 && dashed.iter().zip([8, 4, 4, 4, 12]).all(|(p, n)| p.len() == n && hexish(p)) {
        return true;
    }
    if s.len() >= 16 && hexish(s) {
        return true;
    }
    // 2026-01-31
    if s.len() == 10 && b.get(4) == Some(&b'-') && b.get(7) == Some(&b'-') && s.bytes().filter(u8::is_ascii_digit).count() == 8 {
        return true;
    }
    // A long token with a digit in it is an identifier, not a route name.
    s.len() >= 20 && b.iter().any(u8::is_ascii_digit) && !s.contains('.')
}

fn replace_holes(s: &str) -> String {
    // `${expr}` and `{name}` and `{…}` all become `{}`.
    let mut out = String::with_capacity(s.len());
    let mut depth = 0usize;
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '$' if chars.peek() == Some(&'{') => {}
            '{' => {
                if depth == 0 {
                    out.push_str("{}");
                }
                depth += 1;
            }
            '}' if depth > 0 => depth -= 1,
            _ if depth > 0 => {}
            _ => out.push(c),
        }
    }
    out
}

/// Parse a URL, a root-relative path or a template of either. The query, fragment and any
/// credentials are dropped here, before anything is stored.
fn parse_target(raw: &str) -> Result<(Target, Option<String>), Unresolved> {
    let t = replace_holes(raw.trim());
    let t = t.split('#').next().unwrap_or("");
    let t = t.split('?').next().unwrap_or("");
    if t.is_empty() || t == "{}" {
        return Err(Unresolved::Empty);
    }
    let (scheme, host, path) = if let Some((sch, rest)) = t.split_once("://") {
        let sch = sch.to_ascii_lowercase();
        if !matches!(sch.as_str(), "http" | "https" | "ws" | "wss") {
            return Err(Unresolved::Scheme);
        }
        let (auth, path) = match rest.find('/') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, ""),
        };
        (Some(sch), host_of(auth), path.to_string())
    } else if let Some(rest) = t.strip_prefix("//") {
        let (auth, path) = match rest.find('/') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, ""),
        };
        (None, host_of(auth), path.to_string())
    } else if t.starts_with('/') {
        (None, None, t.to_string())
    } else if let Some(rest) = t.strip_prefix("{}/") {
        // An unknown base followed by a path: only the path is known.
        (None, None, format!("/{rest}"))
    } else if t.split_once(':').is_some_and(|(pre, _)| !pre.is_empty() && pre.chars().all(|c| c.is_ascii_alphabetic())) {
        return Err(Unresolved::Scheme);
    } else {
        return Err(Unresolved::Relative);
    };
    let segs = path.split('/').filter(|s| !s.is_empty()).map(|s| if is_param_segment(s) { Seg::Param } else { Seg::Lit(s.to_string()) }).collect();
    Ok((Target { host, segs }, scheme))
}

/// Host of an authority: credentials and port dropped, lower case; `None` when it is only a hole.
fn host_of(authority: &str) -> Option<String> {
    let a = authority.rsplit('@').next().unwrap_or(authority);
    let a = if a.starts_with('[') { a.split(']').next().map(|h| format!("{h}]")).unwrap_or_default() } else { a.split(':').next().unwrap_or("").to_string() };
    let a = a.to_ascii_lowercase();
    (!a.is_empty() && a != "{}").then_some(a)
}

fn hosts_match(pattern: &str, host: &str) -> bool {
    let (p, h): (Vec<&str>, Vec<&str>) = (pattern.split('.').collect(), host.split('.').collect());
    p.len() == h.len() && p.iter().zip(&h).all(|(a, b)| a == b || a.contains("{}"))
}

fn segs_match(s: &[Seg], o: &[Seg]) -> Option<bool> {
    if s.len() != o.len() {
        return None;
    }
    let mut exact = true;
    for (a, b) in s.iter().zip(o) {
        match (a, b) {
            (Seg::Lit(x), Seg::Lit(y)) if x == y => {}
            (Seg::Lit(_), Seg::Lit(_)) => return None,
            _ => exact = false,
        }
    }
    Some(exact)
}

// ---------------------------------------------------------------------------------------------
// The two sides

#[derive(Debug, Clone)]
struct Static {
    method: Option<String>,
    target: Target,
    /// Where it came from, at most 5, and how many in all.
    sources: Vec<Value>,
    source_count: usize,
}

#[derive(Debug, Clone)]
struct Observed {
    method: String,
    target: Target,
    operation: String,
    count: u64,
    statuses: Vec<u64>,
}

#[derive(Default)]
struct StaticSet {
    by_key: BTreeMap<(Option<String>, Target), Static>,
    unresolved: BTreeMap<(String, &'static str), (Vec<Value>, usize)>,
}

impl StaticSet {
    fn add(&mut self, method: Option<&str>, raw: &str, source: Value) {
        let method = method.map(str::trim).filter(|m| !m.is_empty() && *m != "*").map(str::to_ascii_uppercase);
        match parse_target(raw) {
            Ok((target, _)) => {
                let e = self.by_key.entry((method.clone(), target.clone())).or_insert_with(|| Static { method, target, sources: Vec::new(), source_count: 0 });
                e.source_count += 1;
                if e.sources.len() < 5 {
                    e.sources.push(source);
                }
            }
            Err(why) => {
                let shown: String = raw.split(['?', '#']).next().unwrap_or("").chars().take(160).collect();
                // A credential in the user-info position never reaches the result.
                let shown = match shown.split_once("://") {
                    Some((s, rest)) if rest.split('/').next().is_some_and(|a| a.contains('@')) => format!("{s}://<hidden>"),
                    _ => shown,
                };
                let e = self.unresolved.entry((shown, why.why())).or_default();
                e.1 += 1;
                if e.0.len() < 5 {
                    e.0.push(source);
                }
            }
        }
    }
}

fn add_graph(set: &mut StaticSet, graph: &craft_anything_analysis::js_app::AppGraph) {
    for e in &graph.endpoints {
        let Some(url) = e.get("url").and_then(Value::as_str) else { continue };
        let api = e.get("api").and_then(Value::as_str).unwrap_or("");
        // Only a URL that looks like one: a bare word or a file path is not an endpoint.
        if !(url.contains("://") || url.starts_with('/') || url.starts_with("{}") || url.starts_with("${") || url.starts_with("{…}")) {
            continue;
        }
        set.add(
            e.get("method").and_then(Value::as_str),
            url,
            json!({"source": "code", "api": api, "mention_only": api == "literal", "module": e.get("module"), "line": e.get("line")}),
        );
    }
}

const HTTP_METHODS: [&str; 7] = ["get", "put", "post", "delete", "patch", "head", "options"];

fn add_openapi(set: &mut StaticSet, doc: &Value) -> Result<usize, ToolError> {
    let paths = doc.get("paths").and_then(Value::as_object).ok_or_else(|| {
        ToolError::new(ErrorCode::GarbledOutput, "the API description has no `paths` object")
            .with_remediation("Pass an OpenAPI 3 or Swagger 2 file, JSON or YAML.")
    })?;
    // Where the API lives: OpenAPI 3 servers, or Swagger 2 host + basePath. None means root-relative.
    let mut bases: Vec<String> =
        doc.get("servers").and_then(Value::as_array).into_iter().flatten().filter_map(|s| s.get("url").and_then(Value::as_str)).map(str::to_string).collect();
    if bases.is_empty()
        && let Some(host) = doc.get("host").and_then(Value::as_str)
    {
        let base = doc.get("basePath").and_then(Value::as_str).unwrap_or("");
        bases.push(format!("https://{host}{base}"));
    } else if bases.is_empty()
        && let Some(base) = doc.get("basePath").and_then(Value::as_str)
    {
        bases.push(base.to_string());
    }
    if bases.is_empty() {
        bases.push(String::new());
    }
    bases.truncate(10);
    let mut n = 0;
    for (path, item) in paths {
        for m in HTTP_METHODS {
            if item.get(m).is_none() {
                continue;
            }
            for base in &bases {
                let base = base.trim_end_matches('/');
                // A relative server url with no leading slash is still a path.
                let base = if !base.is_empty() && !base.contains("://") && !base.starts_with('/') { format!("/{base}") } else { base.to_string() };
                set.add(Some(m), &format!("{base}/{}", path.trim_start_matches('/')), json!({"source": "openapi"}));
                n += 1;
            }
        }
    }
    Ok(n)
}

/// Observed operations from the `api_surface` of a web_recording_show result.
fn observed_from(result: &Value) -> Vec<Observed> {
    result
        .get("api_surface")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|o| {
            let operation = o.get("operation")?.as_str()?;
            let (method, url) = operation.split_once(' ')?;
            let (target, _) = parse_target(url).ok()?;
            Some(Observed {
                method: method.to_ascii_uppercase(),
                target,
                operation: operation.to_string(),
                count: o.get("count").and_then(Value::as_u64).unwrap_or(0),
                statuses: o.get("statuses").and_then(Value::as_array).map(|a| a.iter().filter_map(Value::as_u64).collect()).unwrap_or_default(),
            })
        })
        .collect()
}

fn observed_view(o: &Observed) -> Value {
    json!({"operation": o.operation, "count": o.count, "statuses": o.statuses})
}

fn static_view(s: &Static) -> Value {
    json!({"method": s.method, "target": s.target.shape(), "sources": s.sources, "source_count": s.source_count})
}

// ---------------------------------------------------------------------------------------------

fn web_endpoints_compare(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: CompareEndpointsParams = parse_params(params)?;
    if p.static_graph.is_none() && p.openapi_path.is_none() && p.static_urls.is_empty() {
        return Err(ToolError::invalid("give at least one static side: static_graph, openapi_path or static_urls"));
    }
    if p.observed_recording.is_some() == p.observed_har_path.is_some() {
        return Err(ToolError::invalid("give exactly one observed side: observed_recording or observed_har_path"));
    }
    if p.static_urls.len() > 5000 {
        return Err(ToolError::invalid("static_urls: at most 5000"));
    }
    let limit = p.limit.clamp(1, 2000);
    let origin_host = match &p.origin {
        None => None,
        Some(o) => match parse_target(o) {
            Ok((t, Some(_))) if t.host.is_some() => t.host,
            _ => return Err(ToolError::invalid("origin must be an http(s) or ws(s) URL with a host, for example https://app.example.com")),
        },
    };

    let mut set = StaticSet::default();
    let mut links = Vec::new();
    let mut limitations: Vec<Limitation> = Vec::new();
    let mut kinds: Vec<&str> = Vec::new();
    if let Some(v) = &p.static_graph {
        let (graph, id, lims) = load_graph_with_limitations(ctx, v)?;
        links.extend(id);
        limitations.extend(lims);
        add_graph(&mut set, &graph);
        kinds.push("code");
    }
    if let Some(path) = &p.openapi_path {
        let path = abs_path(path, "openapi_path")?;
        let bytes = read_capped(&path, 64 * 1024 * 1024)?;
        let doc: Value = craft_anything_formats::api_contract::read_document(&bytes).map_err(|e| {
            ToolError::new(ErrorCode::GarbledOutput, format!("the API description is neither valid JSON nor valid YAML ({e})"))
                .with_remediation("Pass an OpenAPI 3 or Swagger 2 file, JSON or YAML.")
        })?;
        add_openapi(&mut set, &doc)?;
        kinds.push("openapi");
    }
    for u in &p.static_urls {
        set.add(None, u, json!({"source": "listed"}));
    }
    if !p.static_urls.is_empty() {
        kinds.push("listed urls");
    }

    // Observed side.
    let (observed, observed_complete, observed_name, observed_hash) = if let Some(v) = &p.observed_recording {
        let ev = resolve_evidence_input(ctx, v, &["web_recording_show"])?;
        links.push(ev.id.clone());
        let complete = !ev.result.get("truncated").and_then(Value::as_bool).unwrap_or(false);
        (observed_from(&ev.result), complete, ev.subject.name.clone(), ev.subject.sha256.clone())
    } else {
        let path = p.observed_har_path.clone().unwrap_or_default();
        let (pb, bytes) = read_har_file(&path, CaptureFormat::Auto, &p.hidden_values)?;
        let opts = HarOptions { hidden_values: p.hidden_values.clone(), offset: 0, limit: 1, record_numbers: None, max_entries: 500_000 };
        let r = inspect_har(&bytes, &opts)
            .map_err(|_| ToolError::new(ErrorCode::GarbledOutput, "the capture is not a readable HAR").with_remediation("Pass a HAR 1.2 file."))?;
        let complete = !r.get("truncated").and_then(Value::as_bool).unwrap_or(false);
        let name =
            pb.file_name().map(|n| n.to_string_lossy().into_owned()).filter(|n| !craft_anything_analysis::web_har::contains_hidden_value(n, &p.hidden_values));
        (observed_from(&r), complete, name, Some(sha256_hex(&bytes)))
    };

    // Join.
    let statics: Vec<&Static> = set.by_key.values().collect();
    let mut matched_obs = vec![false; observed.len()];
    let (mut matched, mut only_static) = (Vec::new(), Vec::new());
    let exercised_hosts: std::collections::BTreeSet<String> = observed.iter().filter_map(|o| o.target.host.clone()).collect();
    for s in &statics {
        let mut hits: Vec<(usize, bool, bool)> = Vec::new(); // (observed index, exact, host verified)
        for (i, o) in observed.iter().enumerate() {
            if s.method.as_deref().is_some_and(|m| m != o.method) {
                continue;
            }
            let host_verified = match (&s.target.host, &origin_host, &o.target.host) {
                (Some(h), _, Some(oh)) => {
                    if !hosts_match(h, oh) {
                        continue;
                    }
                    true
                }
                (None, Some(origin), Some(oh)) => {
                    if origin != oh {
                        continue;
                    }
                    true
                }
                // No host on one side to hold against the other: the path alone decides.
                _ => false,
            };
            if let Some(exact) = segs_match(&s.target.segs, &o.target.segs) {
                hits.push((i, exact && host_verified && s.method.is_some(), host_verified));
            }
        }
        if hits.is_empty() {
            let exercised = match (&s.target.host, &origin_host) {
                (Some(h), _) => Some(exercised_hosts.iter().any(|oh| hosts_match(h, oh))),
                (None, Some(origin)) => Some(exercised_hosts.contains(origin)),
                (None, None) => None,
            };
            let (status, reason) = match exercised {
                Some(true) if observed_complete => ("not_observed", None),
                Some(true) => ("unknown", Some("the recording was cut short, so a request may be missing from it")),
                Some(false) => ("unknown", Some("the recording has no request to that host, so it was not exercised")),
                None => ("unknown", Some("no origin was declared, so it is not known which host this path belongs to")),
            };
            let mut v = static_view(s);
            v["status"] = json!(status);
            v["reason"] = json!(reason);
            only_static.push(v);
            continue;
        }
        for (i, ..) in &hits {
            matched_obs[*i] = true;
        }
        let exact = hits.iter().any(|h| h.1);
        let mut v = static_view(s);
        v["match"] = json!(if exact { "exact" } else { "template" });
        v["host_verified"] = json!(hits.iter().any(|h| h.2));
        v["method_known"] = json!(s.method.is_some());
        v["observed"] = json!(hits.iter().take(10).map(|(i, ..)| observed_view(&observed[*i])).collect::<Vec<_>>());
        matched.push(v);
    }
    let only_observed: Vec<Value> = observed.iter().zip(&matched_obs).filter(|(_, m)| !**m).map(|(o, _)| observed_view(o)).collect();
    let unresolved: Vec<Value> =
        set.unresolved.iter().map(|((shown, why), (sources, n))| json!({"target": shown, "reason": why, "sources": sources, "source_count": n})).collect();

    let counts = json!({
        "static_endpoints": statics.len(), "observed_operations": observed.len(),
        "matched": matched.len(), "only_static": only_static.len(), "only_observed": only_observed.len(),
        "static_unresolved": unresolved.len(),
        "matched_exact": matched.iter().filter(|m| m["match"] == "exact").count(),
        "not_observed": only_static.iter().filter(|m| m["status"] == "not_observed").count(),
    });
    let cut = [matched.len(), only_static.len(), only_observed.len(), unresolved.len()].iter().any(|n| *n > limit);
    let take = |v: Vec<Value>| -> Vec<Value> { v.into_iter().take(limit).collect() };
    let summary = format!(
        "{} coded endpoint(s) against {} observed operation(s): {} matched, {} only in the code, {} only in the recording.",
        statics.len(),
        observed.len(),
        matched.len(),
        only_static.len(),
        only_observed.len()
    );
    let result = json!({
        "counts": counts,
        "origin": origin_host,
        "static_sides": kinds,
        "matched": take(matched),
        "only_static": take(only_static),
        "only_observed": take(only_observed),
        "static_unresolved": take(unresolved),
        "lists_cut_at": cut.then_some(limit),
    });

    let mut b = EvidenceBuilder::new(
        "web_endpoints_compare",
        Subject { kind: "endpoint-comparison".into(), sha256: observed_hash, name: observed_name },
        env(ctx),
    )
    .params(json!({
        "static_sides": kinds, "static_url_count": p.static_urls.len(), "origin": origin_host,
        "observed": if p.observed_recording.is_some() { "recording" } else { "har" },
        "sensitive_value_declarations": p.hidden_values.len(), "limit": limit,
    }))
    .result(result)
    .summary(summary)
    .confidence(Confidence::Derived)
    .authority(Authority::EarlierRecord)
    .coverage(if observed_complete && !cut {
        Coverage::complete(observed.len() as u64)
    } else {
        Coverage { status: CoverageStatus::Partial, examined: Some(observed.len() as u64), total: None, next_offset: None }
    })
    .limitations(limitations)
    .limitation(Limitation::new(
        "not_observed_is_not_unused",
        "Only in the code means the recording did not make that request. It does not mean the code never makes it, or that the server has no such route.",
    ))
    .limitation(Limitation::new(
        "inferred_matches",
        "A match by template pairs a parameter with whatever the recording had in that place. Two routes that differ only by a literal word, or a word read as an id, can be paired wrongly. Methods are compared when the code names one; hosts without a port; schemes are ignored.",
    ))
    .limitation(Limitation::new(
        "static_reading",
        "Code endpoints come from literals and templates the analyser could read. URLs built at run time, from configuration or from another file's constants are missing; a mention of a URL in a string is listed too.",
    ))
    .limitation(Limitation::new(
        "values_not_kept",
        "Query strings, fragments, credentials, headers and bodies are not read into the result; only method, host and path shape.",
    ));
    if !observed_complete {
        b = b.limitation(Limitation::new("recording_cut", "The recording was cut short by its entry limit; nothing is reported as not observed."));
    }
    if cut {
        b = b.limitation(Limitation::new("lists_cut", format!("Each list shows at most {limit} rows; the counts are for all of them.")));
    }
    if origin_host.is_none() {
        b = b.limitation(Limitation::new(
            "no_origin",
            "No origin was declared: root-relative paths were matched on path alone, across every host in the recording, and are never reported as not observed.",
        ));
    }
    for l in links {
        b = b.link(l);
    }
    Ok(ToolOutput::evidence(b.build()?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CallOptions, Caller, Engine};

    fn call(e: &Engine, p: Value) -> Result<Value, ToolError> {
        e.call("web_endpoints_compare", p, CallOptions::new(Caller::Cli)).map(|o| o.to_json())
    }

    fn har(urls: &[(&str, &str, u16)]) -> Value {
        let entries: Vec<Value> = urls
            .iter()
            .map(|(m, u, s)| {
                json!({"request": {"method": m, "url": u, "headers": []},
                       "response": {"status": s, "headers": [], "content": {"size": 0, "mimeType": "application/json"}}})
            })
            .collect();
        json!({"log": {"version": "1.2", "entries": entries}})
    }

    fn write(dir: &std::path::Path, name: &str, v: &Value) -> String {
        let p = dir.join(name);
        std::fs::write(&p, serde_json::to_vec(v).unwrap()).unwrap();
        p.display().to_string()
    }

    fn targets(r: &Value, list: &str) -> Vec<String> {
        r["result"][list].as_array().unwrap().iter().map(|x| x["target"].as_str().or(x["operation"].as_str()).unwrap().to_string()).collect()
    }

    #[test]
    fn parameters_are_read_the_same_on_both_sides() {
        let shape = |s: &str| parse_target(s).unwrap().0.shape();
        assert_eq!(shape("https://API.test:8443/v1/users/42?token=abc#x"), "api.test/v1/users/{}");
        assert_eq!(shape("https://api.test/v1/users/${id}/posts"), "api.test/v1/users/{}/posts");
        assert_eq!(shape("/v1/users/:id"), "/v1/users/{}");
        assert_eq!(shape("/v1/users/{userId}"), "/v1/users/{}");
        assert_eq!(shape("/v1/users/123e4567-e89b-12d3-a456-426614174000"), "/v1/users/{}");
        assert_eq!(shape("{}/v1/ping"), "/v1/ping");
        assert_eq!(shape("https://user:pw@api.test/x"), "api.test/x");
        assert_eq!(parse_target("v1/ping").unwrap_err(), Unresolved::Relative);
        assert_eq!(parse_target("file:///etc/passwd").unwrap_err(), Unresolved::Scheme);
        assert_eq!(parse_target("${base}").unwrap_err(), Unresolved::Empty);
    }

    #[test]
    fn code_and_recording_are_joined_by_template() {
        let dir = tempfile::tempdir().unwrap();
        let har_path = write(
            dir.path(),
            "cap.har",
            &har(&[
                ("GET", "https://app.test/api/notes/12?token=SECRETQ", 200),
                ("GET", "https://app.test/api/notes/13", 200),
                ("POST", "https://app.test/api/login", 401),
                ("GET", "https://app.test/api/extra", 200),
            ]),
        );
        let spec = json!({"openapi": "3.0.0", "servers": [{"url": "https://app.test/api"}], "paths": {
            "/notes/{id}": {"get": {}}, "/login": {"post": {}}, "/export": {"get": {}}}});
        let spec_path = write(dir.path(), "api.json", &spec);
        let e = Engine::new(crate::testing::session());
        let r = call(&e, json!({"openapi_path": spec_path, "observed_har_path": har_path})).unwrap();
        assert_eq!(r["result"]["counts"]["matched"], 2);
        let matched: Vec<_> = r["result"]["matched"].as_array().unwrap().iter().collect();
        let notes = matched.iter().find(|m| m["target"] == "app.test/api/notes/{}").unwrap();
        assert_eq!(notes["match"], "template");
        assert_eq!(notes["observed"].as_array().unwrap().len(), 1, "two ids, one operation");
        let login = matched.iter().find(|m| m["target"] == "app.test/api/login").unwrap();
        assert_eq!(login["match"], "exact");
        // The only-static route sits on a host the recording used, and the recording is whole.
        assert_eq!(targets(&r, "only_static"), ["app.test/api/export"]);
        assert_eq!(r["result"]["only_static"][0]["status"], "not_observed");
        assert_eq!(targets(&r, "only_observed"), ["GET https://app.test/api/extra"]);
        // No query value reaches the result.
        assert!(!r.to_string().contains("SECRETQ"));
        // A method the code names must be the method seen.
        let wrong = call(&e, json!({"observed_har_path": har_path, "static_urls": ["/api/login"], "origin": "https://app.test"})).unwrap();
        assert_eq!(wrong["result"]["counts"]["matched"], 1);
        let spec = json!({"openapi": "3.0.0", "paths": {"/api/login": {"get": {}}}});
        let sp = write(dir.path(), "wrong.json", &spec);
        let none = call(&e, json!({"openapi_path": sp, "observed_har_path": har_path, "origin": "https://app.test"})).unwrap();
        assert_eq!(none["result"]["counts"]["matched"], 0);
        assert_eq!(none["result"]["counts"]["only_static"], 1);
    }

    #[test]
    fn not_observed_needs_an_exercised_origin() {
        let dir = tempfile::tempdir().unwrap();
        let har_path = write(dir.path(), "cap.har", &har(&[("GET", "https://app.test/api/a", 200)]));
        let e = Engine::new(crate::testing::session());
        let urls = json!(["/api/b", "https://other.test/api/c"]);
        let none = call(&e, json!({"static_urls": urls, "observed_har_path": har_path})).unwrap();
        let st = |r: &Value, t: &str| r["result"]["only_static"].as_array().unwrap().iter().find(|x| x["target"] == t).unwrap()["status"].clone();
        // No origin: a root-relative path is never "not observed"; another host was never exercised.
        assert_eq!(st(&none, "/api/b"), "unknown");
        assert_eq!(st(&none, "other.test/api/c"), "unknown");
        assert!(none["limitations"].to_string().contains("no_origin"));
        let with = call(&e, json!({"static_urls": urls, "observed_har_path": har_path, "origin": "https://app.test"})).unwrap();
        assert_eq!(st(&with, "/api/b"), "not_observed");
        assert_eq!(st(&with, "other.test/api/c"), "unknown");
        // The wrong origin pins the path to a host the recording never used.
        let wrong = call(&e, json!({"static_urls": ["/api/a"], "observed_har_path": har_path, "origin": "https://elsewhere.test"})).unwrap();
        assert_eq!(wrong["result"]["counts"]["matched"], 0);
        assert_eq!(st(&wrong, "/api/a"), "unknown");
    }

    #[test]
    fn code_graph_and_saved_recording_work_together() {
        let dir = tempfile::tempdir().unwrap();
        let app = dir.path().join("app");
        std::fs::create_dir(&app).unwrap();
        std::fs::write(
            app.join("main.js"),
            "fetch('https://app.test/api/items/' + 1);\nfetch(`https://app.test/api/users/${uid}`, {method: 'POST'});\nfetch('/api/health');\nconst u = 'https://admin:pw@app.test/hidden?key=SECRETKEY';\n",
        )
        .unwrap();
        let har_path = write(dir.path(), "cap.har", &har(&[("POST", "https://app.test/api/users/7", 200), ("GET", "https://app.test/api/health", 200)]));
        let e = Engine::new(crate::testing::session());
        let rec = e.call("web_recording_show", json!({"path": har_path}), CallOptions::new(Caller::Cli)).unwrap().to_json();
        let g = e.call("js_app_map", json!({"input_path": app}), CallOptions::new(Caller::Cli)).unwrap().to_json();
        let r = call(&e, json!({"static_graph": g["id"], "observed_recording": rec["id"], "origin": "https://app.test"})).unwrap();
        let matched = targets(&r, "matched");
        assert!(matched.contains(&"app.test/api/users/{}".to_string()), "{matched:?}");
        assert!(matched.contains(&"/api/health".to_string()), "{matched:?}");
        assert_eq!(r["links"].as_array().unwrap().len(), 2);
        let text = r.to_string();
        assert!(!text.contains("SECRETKEY") && !text.contains("admin:pw"), "{text}");
    }

    #[test]
    fn a_yaml_api_description_matches_like_the_json_one() {
        let dir = tempfile::tempdir().unwrap();
        let har_path = write(dir.path(), "cap.har", &har(&[("GET", "https://app.test/api/notes/12", 200), ("POST", "https://app.test/api/login", 401)]));
        let yaml =
            "openapi: 3.0.0\nservers:\n  - url: https://app.test/api\npaths:\n  /notes/{id}:\n    get: {}\n  /login:\n    post: {}\n  /export:\n    get: {}\n";
        let e = Engine::new(crate::testing::session());
        // Both file names, and YAML text under a name that says nothing, read the same.
        let counts: Vec<Value> = ["api.yaml", "api.yml", "api.txt"]
            .iter()
            .map(|n| {
                let p = dir.path().join(n);
                std::fs::write(&p, yaml).unwrap();
                call(&e, json!({"openapi_path": p, "observed_har_path": har_path})).unwrap()["result"]["counts"].clone()
            })
            .collect();
        assert!(counts.windows(2).all(|w| w[0] == w[1]));
        assert_eq!(counts[0]["matched"], 2);
        assert_eq!(counts[0]["only_static"], 1);
        let broken = dir.path().join("broken.yaml");
        std::fs::write(&broken, "openapi: 3.0.0\npaths: [").unwrap();
        assert!(call(&e, json!({"openapi_path": broken, "observed_har_path": har_path})).is_err());
    }

    #[test]
    fn inputs_are_checked() {
        let e = Engine::new(crate::testing::session());
        assert!(call(&e, json!({"static_urls": ["/a"]})).is_err(), "no observed side");
        let dir = tempfile::tempdir().unwrap();
        let har_path = write(dir.path(), "cap.har", &har(&[]));
        assert!(call(&e, json!({"observed_har_path": har_path})).is_err(), "no static side");
        assert!(call(&e, json!({"static_urls": ["/a"], "observed_har_path": har_path, "origin": "not a url"})).is_err());
        assert!(call(&e, json!({"static_urls": ["/a"], "observed_har_path": "relative.har"})).is_err());
        let bad = write(dir.path(), "bad.json", &json!({"nothing": 1}));
        assert!(call(&e, json!({"openapi_path": bad, "observed_har_path": har_path})).is_err());
        assert!(call(&e, json!({"static_urls": ["/a"], "observed_har_path": har_path, "bogus": 1})).is_err());
    }
}
