//! Playwright trace archives (`trace.zip`, trace format versions 7 to 10): newline-delimited JSON
//! event streams (`*.trace`, `*.network`) beside `resources/` bodies and screencast frames. Read
//! offline; nothing is replayed or requested.
//!
//! Credential handling: request and response headers, cookies and bodies are never copied out.
//! URLs lose any user-info and fragment, and query values whose key looks like a credential are
//! replaced. Values typed into fields are reported as lengths only.

use crate::{FormatError, zip};
use serde::Serialize;
use serde_json::Value;

const MAX_MEMBER: u64 = 128 << 20;
const MAX_LINES_PER_MEMBER: usize = 1_000_000;
const MAX_MEMBERS: usize = 200_000;
/// Longest text preview, in UTF-16 code units.
pub const PREVIEW_UNITS: usize = 256;

#[derive(Debug, Clone, Serialize)]
pub struct Text {
    pub preview: String,
    pub length_utf16: usize,
    pub truncated: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct Action {
    pub id: String,
    pub call_id: String,
    pub api_name: Option<String>,
    pub class: Option<String>,
    pub method: Option<String>,
    pub page_id: Option<String>,
    pub start_time_ms: Option<f64>,
    pub end_time_ms: Option<f64>,
    pub duration_ms: Option<f64>,
    pub selector: Option<String>,
    pub url: Option<String>,
    /// Lengths of typed values (the values themselves are never copied).
    pub value_lengths: Vec<usize>,
    pub param_keys: Vec<String>,
    pub error: Option<Text>,
    pub log_lines: usize,
    pub source: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Navigation {
    pub source: &'static str,
    pub time_ms: Option<f64>,
    pub page_id: Option<String>,
    pub url: String,
    pub trace_member: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct NetworkEntry {
    pub method: Option<String>,
    pub url: String,
    pub status: Option<i64>,
    pub mime_type: Option<String>,
    pub body_size: Option<i64>,
    pub started: Option<String>,
    pub duration_ms: Option<f64>,
    pub monotonic_time_ms: Option<f64>,
    pub frame: Option<String>,
    /// `resources/<sha1>` of the stored body, when the archive has one.
    pub body_resource: Option<String>,
    pub body_in_archive: bool,
    pub member: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ConsoleEntry {
    pub kind: String,
    pub time_ms: Option<f64>,
    pub page_id: Option<String>,
    pub location: Option<String>,
    pub text: Text,
    pub member: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ErrorEntry {
    pub source: &'static str,
    pub time_ms: Option<f64>,
    pub text: Text,
}

#[derive(Debug, Clone, Serialize)]
pub struct MemberInfo {
    pub name: String,
    pub size: u64,
    pub kind: &'static str,
    pub lines: Option<usize>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Trace {
    pub versions: Vec<u64>,
    /// First `context-options` event, trimmed to what identifies the run.
    pub context: Value,
    pub members: Vec<MemberInfo>,
    pub actions: Vec<Action>,
    pub navigations: Vec<Navigation>,
    pub network: Vec<NetworkEntry>,
    pub console: Vec<ConsoleEntry>,
    pub errors: Vec<ErrorEntry>,
    pub screenshots: usize,
    pub snapshots: usize,
    pub diagnostics: Vec<String>,
}

pub fn text(s: &str) -> Text {
    let mut units = 0usize;
    let mut end = 0usize;
    for (i, c) in s.char_indices() {
        let u = c.len_utf16();
        if units + u > PREVIEW_UNITS {
            return Text { preview: s.get(..i).unwrap_or("").to_string(), length_utf16: s.encode_utf16().count(), truncated: true };
        }
        units += u;
        end = i + c.len_utf8();
    }
    Text { preview: s.get(..end).unwrap_or("").to_string(), length_utf16: units, truncated: false }
}

/// Drop user-info and fragment from a URL and replace credential-looking query values.
pub fn sanitize_url(url: &str) -> String {
    let (no_frag, had_frag) = match url.split_once('#') {
        Some((a, _)) => (a, true),
        None => (url, false),
    };
    let (base, query) = match no_frag.split_once('?') {
        Some((b, q)) => (b, Some(q)),
        None => (no_frag, None),
    };
    let mut base = base.to_string();
    if let Some(i) = base.find("://") {
        let after = i + 3;
        let auth_end = base.get(after..).and_then(|r| r.find('/')).map_or(base.len(), |p| p + after);
        if let Some(at) = base.get(after..auth_end).and_then(|a| a.rfind('@')) {
            base.replace_range(after..after + at + 1, "");
        }
    }
    let mut out = base;
    if let Some(q) = query {
        out.push('?');
        let parts: Vec<String> = q
            .split('&')
            .map(|kv| match kv.split_once('=') {
                Some((k, _)) if is_secret_key(k) => format!("{k}=<redacted>"),
                _ => kv.to_string(),
            })
            .collect();
        out.push_str(&parts.join("&"));
    }
    if had_frag {
        out.push_str("#<fragment omitted>");
    }
    out
}

fn is_secret_key(k: &str) -> bool {
    let k = k.to_ascii_lowercase();
    ["token", "key", "secret", "passw", "auth", "session", "sig", "cred", "code", "jwt", "bearer"].iter().any(|w| k.contains(w))
}

fn f(v: &Value, k: &str) -> Option<f64> {
    v.get(k).and_then(Value::as_f64)
}

fn s(v: &Value, k: &str) -> Option<String> {
    v.get(k).and_then(Value::as_str).map(str::to_string)
}

fn kind_of(name: &str) -> &'static str {
    let base = name.rsplit('/').next().unwrap_or(name);
    if base.ends_with(".trace") {
        "trace-events"
    } else if base.ends_with(".network") {
        "network-events"
    } else if base.ends_with(".stacks") {
        "stacks"
    } else if name.starts_with("resources/") {
        "resource"
    } else {
        "other"
    }
}

fn read_lines(bytes: &[u8], member: &str, diagnostics: &mut Vec<String>) -> Vec<(usize, Value)> {
    let mut out = Vec::new();
    let mut bad = 0usize;
    let text = String::from_utf8_lossy(bytes);
    for (i, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        if out.len() >= MAX_LINES_PER_MEMBER {
            diagnostics.push(format!("{member}: stopped at {MAX_LINES_PER_MEMBER} lines (limit); later events are not listed"));
            break;
        }
        match serde_json::from_str::<Value>(line) {
            Ok(v) => out.push((i + 1, v)),
            Err(e) => {
                bad += 1;
                if bad <= 3 {
                    diagnostics.push(format!("{member} line {}: not JSON ({e})", i + 1));
                }
            }
        }
    }
    if bad > 3 {
        diagnostics.push(format!("{member}: {bad} lines in all were not JSON"));
    }
    out
}

/// Read a trace archive.
pub fn parse(data: &[u8]) -> Result<Trace, FormatError> {
    if !zip::looks_like_zip(data) {
        return Err(FormatError::Malformed("not a ZIP archive".into()));
    }
    let z = zip::parse(data, MAX_MEMBERS).map_err(|e| FormatError::Malformed(e.to_string()))?;
    let mut t = Trace {
        versions: Vec::new(),
        context: Value::Null,
        members: Vec::new(),
        actions: Vec::new(),
        navigations: Vec::new(),
        network: Vec::new(),
        console: Vec::new(),
        errors: Vec::new(),
        screenshots: 0,
        snapshots: 0,
        diagnostics: Vec::new(),
    };
    let resources: std::collections::HashSet<&str> = z.entries.iter().map(|e| e.name.as_str()).filter(|n| n.starts_with("resources/")).collect();
    let mut any_stream = false;
    for e in z.entries.iter().filter(|e| !e.is_dir) {
        let kind = kind_of(&e.name);
        let mut info = MemberInfo { name: e.name.clone(), size: e.uncompressed_size, kind, lines: None };
        if matches!(kind, "trace-events" | "network-events") {
            any_stream = true;
            if e.encrypted {
                t.diagnostics.push(format!("{} is encrypted and was not read", e.name));
            } else {
                match zip::read_entry(data, e, MAX_MEMBER) {
                    Ok(bytes) => {
                        let lines = read_lines(&bytes, &e.name, &mut t.diagnostics);
                        info.lines = Some(lines.len());
                        if kind == "trace-events" {
                            trace_events(&mut t, &e.name, lines);
                        } else {
                            network_events(&mut t, &e.name, lines, &resources);
                        }
                    }
                    Err(err) => t.diagnostics.push(format!("{}: {err}", e.name)),
                }
            }
        }
        t.members.push(info);
    }
    if !any_stream {
        return Err(FormatError::Unsupported("the archive has no *.trace or *.network member, so it isn't a Playwright trace".into()));
    }
    t.versions.sort_unstable();
    t.versions.dedup();
    if let Some(v) = t.versions.iter().find(|v| !(7..=10).contains(*v)) {
        t.diagnostics.push(format!("trace format version {v} is outside 7 to 10; fields may be missing or mean something else"));
    }
    if t.context.is_null() {
        t.diagnostics.push("no context-options event was found".into());
    }
    Ok(t)
}

fn trace_events(t: &mut Trace, member: &str, lines: Vec<(usize, Value)>) {
    let mut index: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    for (line, ev) in lines {
        let Some(kind) = ev.get("type").and_then(Value::as_str) else { continue };
        match kind {
            "context-options" => {
                if let Some(v) = ev.get("version").and_then(Value::as_u64) {
                    t.versions.push(v);
                }
                if t.context.is_null() {
                    t.context = serde_json::json!({
                        "browser": s(&ev, "browserName"), "channel": s(&ev, "channel"), "platform": s(&ev, "platform"),
                        "sdk_language": s(&ev, "sdkLanguage"), "title": s(&ev, "title"), "origin": s(&ev, "origin"),
                        "wall_time_ms": f(&ev, "wallTime"), "monotonic_time_ms": f(&ev, "monotonicTime"),
                    });
                }
            }
            "before" => {
                let call_id = s(&ev, "callId").unwrap_or_default();
                let params = ev.get("params");
                let sel = params.and_then(|p| s(p, "selector"));
                let url = params.and_then(|p| s(p, "url")).map(|u| sanitize_url(&u));
                let mut value_lengths = Vec::new();
                for key in ["value", "text", "password"] {
                    if let Some(v) = params.and_then(|p| p.get(key)).and_then(Value::as_str) {
                        value_lengths.push(v.encode_utf16().count());
                    }
                }
                let param_keys = params.and_then(Value::as_object).map(|o| o.keys().cloned().collect()).unwrap_or_default();
                let api_name = s(&ev, "apiName");
                if let (Some(u), Some(name)) = (&url, &api_name)
                    && name.ends_with(".goto")
                {
                    t.navigations.push(Navigation {
                        source: "goto-call",
                        time_ms: f(&ev, "startTime"),
                        page_id: s(&ev, "pageId"),
                        url: u.clone(),
                        trace_member: member.to_string(),
                    });
                }
                index.insert(call_id.clone(), t.actions.len());
                t.actions.push(Action {
                    id: format!("{member}:{line}"),
                    call_id,
                    api_name,
                    class: s(&ev, "class"),
                    method: s(&ev, "method"),
                    page_id: s(&ev, "pageId"),
                    start_time_ms: f(&ev, "startTime"),
                    end_time_ms: None,
                    duration_ms: None,
                    selector: sel,
                    url,
                    value_lengths,
                    param_keys,
                    error: None,
                    log_lines: 0,
                    source: member.to_string(),
                });
            }
            "after" => {
                let Some(a) = s(&ev, "callId").and_then(|c| index.get(&c).copied()).and_then(|i| t.actions.get_mut(i)) else {
                    t.diagnostics.push(format!("{member} line {line}: an 'after' event names no action seen before it"));
                    continue;
                };
                a.end_time_ms = f(&ev, "endTime");
                a.duration_ms = a.start_time_ms.zip(a.end_time_ms).map(|(s, e)| e - s);
                if let Some(err) = ev.get("error") {
                    let msg = s(err, "message").or_else(|| err.as_str().map(str::to_string)).unwrap_or_else(|| "(error without a message)".into());
                    let msg = msg.lines().next().unwrap_or("").to_string();
                    a.error = Some(text(&msg));
                    t.errors.push(ErrorEntry { source: "action", time_ms: a.end_time_ms, text: text(&msg) });
                }
            }
            "log" => {
                if let Some(a) = s(&ev, "callId").and_then(|c| index.get(&c).copied()).and_then(|i| t.actions.get_mut(i)) {
                    a.log_lines += 1;
                }
            }
            "console" => {
                let loc = ev
                    .get("location")
                    .map(|l| format!("{}:{}", sanitize_url(&s(l, "url").unwrap_or_default()), l.get("lineNumber").and_then(Value::as_i64).unwrap_or(0)));
                let kind = s(&ev, "messageType").unwrap_or_else(|| "log".into());
                let entry_text = s(&ev, "text").unwrap_or_default();
                if kind == "error" {
                    t.errors.push(ErrorEntry { source: "console", time_ms: f(&ev, "time"), text: text(&entry_text) });
                }
                t.console.push(ConsoleEntry {
                    kind,
                    time_ms: f(&ev, "time"),
                    page_id: s(&ev, "pageId"),
                    location: loc,
                    text: text(&entry_text),
                    member: member.to_string(),
                });
            }
            "stdout" | "stderr" => {
                let body = s(&ev, "text").or_else(|| s(&ev, "base64").map(|b| format!("(base64, {} characters)", b.len()))).unwrap_or_default();
                t.console.push(ConsoleEntry {
                    kind: kind.to_string(),
                    time_ms: f(&ev, "timestamp"),
                    page_id: None,
                    location: None,
                    text: text(&body),
                    member: member.to_string(),
                });
            }
            "error" => {
                let msg = s(&ev, "message").unwrap_or_default();
                t.errors.push(ErrorEntry { source: "page-error", time_ms: f(&ev, "time"), text: text(msg.lines().next().unwrap_or("")) });
            }
            "event" => {
                if s(&ev, "method").as_deref() == Some("navigated")
                    && let Some(u) = ev.get("params").and_then(|p| s(p, "url"))
                {
                    t.navigations.push(Navigation {
                        source: "navigated-event",
                        time_ms: f(&ev, "time"),
                        page_id: s(&ev, "pageId"),
                        url: sanitize_url(&u),
                        trace_member: member.to_string(),
                    });
                }
            }
            "screencast-frame" => t.screenshots += 1,
            "frame-snapshot" | "resource-snapshot" => t.snapshots += 1,
            _ => {}
        }
    }
}

fn network_events(t: &mut Trace, member: &str, lines: Vec<(usize, Value)>, resources: &std::collections::HashSet<&str>) {
    for (_, ev) in lines {
        if ev.get("type").and_then(Value::as_str) != Some("resource-snapshot") {
            continue;
        }
        let Some(snap) = ev.get("snapshot") else { continue };
        let (req, resp) = (snap.get("request"), snap.get("response"));
        let content = resp.and_then(|r| r.get("content"));
        let sha = content.and_then(|c| s(c, "_sha1"));
        let resource = sha.map(|h| format!("resources/{h}"));
        t.network.push(NetworkEntry {
            method: req.and_then(|r| s(r, "method")),
            url: req.and_then(|r| s(r, "url")).map(|u| sanitize_url(&u)).unwrap_or_default(),
            status: resp.and_then(|r| r.get("status")).and_then(Value::as_i64),
            mime_type: content.and_then(|c| s(c, "mimeType")),
            body_size: content.and_then(|c| c.get("size")).and_then(Value::as_i64),
            started: s(snap, "startedDateTime"),
            duration_ms: f(snap, "time"),
            monotonic_time_ms: f(snap, "_monotonicTime"),
            frame: s(snap, "_frameref"),
            body_in_archive: resource.as_deref().is_some_and(|r| resources.iter().any(|n| n.starts_with(r))),
            body_resource: resource,
            member: member.to_string(),
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use craft_anything_testkit::electron::zip_stored;

    fn ndjson(lines: &[Value]) -> Vec<u8> {
        lines.iter().map(|l| l.to_string()).collect::<Vec<_>>().join("\n").into_bytes()
    }

    fn sample() -> Vec<u8> {
        let trace = ndjson(&[
            serde_json::json!({"type":"context-options","version":8,"browserName":"chromium","platform":"linux","sdkLanguage":"javascript","wallTime":1.0,"monotonicTime":10.0}),
            serde_json::json!({"type":"before","callId":"call@1","startTime":100.0,"apiName":"page.goto","class":"Page","method":"goto","params":{"url":"https://u:p@example.invalid/a?token=abc&x=1#frag"}}),
            serde_json::json!({"type":"after","callId":"call@1","endTime":160.0}),
            serde_json::json!({"type":"before","callId":"call@2","startTime":170.0,"apiName":"locator.fill","params":{"selector":"#pw","value":"hunter2"}}),
            serde_json::json!({"type":"after","callId":"call@2","endTime":175.0,"error":{"message":"Timeout 30000ms exceeded.\ncall log"}}),
            serde_json::json!({"type":"console","messageType":"error","text":"boom","time":180.0,"location":{"url":"https://example.invalid/app.js","lineNumber":7}}),
            serde_json::json!({"type":"screencast-frame","sha1":"aa"}),
        ]);
        let network = ndjson(&[serde_json::json!({"type":"resource-snapshot","snapshot":{"startedDateTime":"2024-01-01T00:00:00Z","time":12.5,
            "request":{"method":"GET","url":"https://example.invalid/api?apikey=zzz","headers":[{"name":"Authorization","value":"Bearer SECRET"}]},
            "response":{"status":200,"content":{"size":5,"mimeType":"text/plain","_sha1":"bb11"},"headers":[]}}})]);
        zip_stored(&[("trace.trace", &trace), ("trace.network", &network), ("resources/bb11.txt", b"hello")])
    }

    #[test]
    fn actions_have_timing_and_errors_and_nothing_secret_is_copied() {
        let t = parse(&sample()).unwrap();
        assert_eq!(t.actions.len(), 2);
        let d = t.actions[0].duration_ms.unwrap();
        assert!(d > 0.0 && (d - 60.0).abs() < 1e-9);
        assert!(t.actions[1].error.as_ref().unwrap().preview.starts_with("Timeout"));
        assert_eq!(t.actions[1].value_lengths, vec![7]);
        let everything = serde_json::to_string(&t).unwrap();
        for secret in ["hunter2", "SECRET", "abc", "zzz", "u:p@", "#frag"] {
            assert!(!everything.contains(secret), "{secret} leaked");
        }
        assert_eq!(t.navigations.len(), 1);
        assert_eq!(t.errors.len(), 2);
        assert!(t.network[0].body_in_archive);
        assert_eq!(t.screenshots, 1);
    }

    #[test]
    fn long_text_is_previewed_in_utf16_units_and_non_traces_fail() {
        let long = "é".repeat(300);
        let p = text(&long);
        assert!(p.truncated && p.preview.encode_utf16().count() <= PREVIEW_UNITS && p.length_utf16 == 300);
        assert!(parse(&zip_stored(&[("a.txt", b"x")])).is_err());
        assert!(parse(b"nope").is_err());
    }
}
