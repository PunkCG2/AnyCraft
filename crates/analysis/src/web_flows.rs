//! Network recordings other than HAR, read into the same records the HAR view uses: mitmproxy
//! flow dumps (a run of tnetstring-encoded dictionaries), Fiddler session archives (a ZIP of raw
//! request and response messages plus small metadata files) and qlog traces for QUIC and HTTP/3
//! (JSON, or the record-separated JSON-SEQ form).
//!
//! Written from the public format descriptions. Nothing is replayed or decrypted. Bodies stay as
//! recorded bytes (still compressed if the traffic was); credentials are not removed here, the
//! caller's view does that.

use craft_anything_formats::har::{Har, HarBody, HarEntry, HarRequest, HarResponse};
use craft_anything_formats::zip;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

/// A recording read into HAR-shaped records, with the bodies kept as bytes.
#[derive(Debug, Default)]
pub struct Capture {
    pub har: Har,
    /// Format label: `har`, `mitmproxy`, `saz` or `qlog`.
    pub format: &'static str,
    /// Recorded bodies by (entry ordinal, is_response); entries absent here use the HAR text.
    pub bodies: BTreeMap<(usize, bool), Vec<u8>>,
    /// Facts about the whole recording that HAR has no place for.
    pub details: Value,
    /// What the reader left out or could not read, as readable lines.
    pub notes: Vec<String>,
}

impl Capture {
    /// The recorded request or response body of an entry, if one was kept.
    pub fn body(&self, e: &HarEntry, response: bool) -> Option<Vec<u8>> {
        if let Some(b) = self.bodies.get(&(e.ordinal, response)) {
            return Some(b.clone());
        }
        if response {
            let text = e.response.text.as_deref()?;
            if e.response.encoding.as_deref() == Some("base64") {
                craft_anything_formats::sourcemap::base64_decode(text)
            } else {
                Some(text.as_bytes().to_vec())
            }
        } else {
            e.request.post.as_ref()?.text.as_deref().map(|t| t.as_bytes().to_vec())
        }
    }
}

/// Which recording format `bytes` look like, by content first and name second.
pub fn detect(bytes: &[u8], name: &str) -> Option<&'static str> {
    let text = bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(bytes);
    if zip::looks_like_zip(text) {
        return Some("saz");
    }
    if text.first() == Some(&0x1e) {
        return Some("qlog");
    }
    let first = text.iter().find(|b| !b.is_ascii_whitespace()).copied();
    if first == Some(b'{') {
        let head = String::from_utf8_lossy(text.get(..text.len().min(1 << 16)).unwrap_or(text)).into_owned();
        if head.contains("\"qlog_version\"") || head.contains("\"qlog_format\"") || head.contains("\"traces\"") {
            return Some("qlog");
        }
        return Some("har");
    }
    let digits = text.iter().take_while(|b| b.is_ascii_digit()).count();
    if digits > 0 && digits < 13 && text.get(digits) == Some(&b':') {
        return Some("mitmproxy");
    }
    let lower = name.to_ascii_lowercase();
    if lower.ends_with(".saz") {
        Some("saz")
    } else if lower.ends_with(".qlog") || lower.ends_with(".sqlog") {
        Some("qlog")
    } else if lower.ends_with(".mitm") || lower.ends_with(".flow") || lower.ends_with(".flows") {
        Some("mitmproxy")
    } else {
        None
    }
}

/// Read a recording of the named format (`har`, `mitmproxy`, `saz`, `qlog`).
pub fn parse_capture(bytes: &[u8], format: &str, max_entries: usize) -> Result<Capture, String> {
    match format {
        "har" => {
            let har = craft_anything_formats::har::parse(bytes, max_entries.max(1)).map_err(|e| e.to_string())?;
            let bodies = har_base64_posts(bytes, &har);
            Ok(Capture { har, format: "har", bodies, ..Default::default() })
        }
        "mitmproxy" => parse_mitmproxy(bytes, max_entries),
        "saz" => parse_saz(bytes, max_entries),
        "qlog" => parse_qlog(bytes, max_entries),
        other => Err(format!("unknown recording format {other:?}")),
    }
}

/// Request bodies a HAR marks `"encoding": "base64"`. HAR 1.2 names that field only for response
/// content, but browsers and gRPC tools write it on binary posts too; the shared HAR record has no
/// place for it, so those bodies are decoded here, by entry ordinal.
fn har_base64_posts(bytes: &[u8], har: &Har) -> BTreeMap<(usize, bool), Vec<u8>> {
    let mut out = BTreeMap::new();
    let text = bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(bytes);
    let Ok(doc) = serde_json::from_slice::<Value>(text) else { return out };
    let Some(raw) = doc.pointer("/log/entries").and_then(Value::as_array) else { return out };
    for e in &har.entries {
        let post = raw.get(e.ordinal).and_then(|r| r.pointer("/request/postData"));
        if post.and_then(|p| p.get("encoding")).and_then(Value::as_str) == Some("base64")
            && let Some(decoded) = post.and_then(|p| p.get("text")).and_then(Value::as_str).and_then(craft_anything_formats::sourcemap::base64_decode)
        {
            out.insert((e.ordinal, false), decoded);
        }
    }
    out
}

// ---------------------------------------------------------------------------------------------
// tnetstring

#[derive(Debug, Clone, PartialEq)]
enum Tn {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Bytes(Vec<u8>),
    Str(String),
    List(Vec<Tn>),
    Dict(Vec<(String, Tn)>),
}

impl Tn {
    fn get(&self, key: &str) -> Option<&Tn> {
        match self {
            Tn::Dict(d) => d.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }
    fn text(&self) -> Option<String> {
        match self {
            Tn::Str(s) => Some(s.clone()),
            Tn::Bytes(b) => Some(String::from_utf8_lossy(b).into_owned()),
            _ => None,
        }
    }
    fn bytes(&self) -> Option<&[u8]> {
        match self {
            Tn::Bytes(b) => Some(b),
            Tn::Str(s) => Some(s.as_bytes()),
            _ => None,
        }
    }
    fn int(&self) -> Option<i64> {
        match self {
            Tn::Int(i) => Some(*i),
            Tn::Float(f) => Some(*f as i64),
            _ => None,
        }
    }
    fn float(&self) -> Option<f64> {
        match self {
            Tn::Float(f) => Some(*f),
            Tn::Int(i) => Some(*i as f64),
            _ => None,
        }
    }
}

/// One tnetstring item at `pos`: `<length>:<payload><type>`. Returns the item and the next position.
fn tn_item(b: &[u8], pos: usize, depth: usize) -> Result<(Tn, usize), String> {
    if depth > 48 {
        return Err("nested more than 48 levels".into());
    }
    let colon = b.get(pos..).and_then(|r| r.iter().take(13).position(|c| *c == b':')).ok_or("a length prefix is missing")?;
    let digits = b.get(pos..pos + colon).ok_or("short")?;
    if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
        return Err("a length prefix is not a number".into());
    }
    let len: usize = std::str::from_utf8(digits).ok().and_then(|s| s.parse().ok()).ok_or("bad length")?;
    let start = pos + colon + 1;
    let end = start.checked_add(len).ok_or("length overflow")?;
    let payload = b.get(start..end).ok_or("an item runs past the end of the file")?;
    let kind = *b.get(end).ok_or("the type tag is missing")?;
    let item = match kind {
        b',' => Tn::Bytes(payload.to_vec()),
        b';' => Tn::Str(String::from_utf8_lossy(payload).into_owned()),
        b'#' => Tn::Int(std::str::from_utf8(payload).ok().and_then(|s| s.parse().ok()).ok_or("a number is not an integer")?),
        b'^' => Tn::Float(std::str::from_utf8(payload).ok().and_then(|s| s.parse().ok()).ok_or("a number is not a float")?),
        b'!' => Tn::Bool(payload == b"true"),
        b'~' => Tn::Null,
        b']' => {
            let mut items = Vec::new();
            let mut p = 0;
            while p < payload.len() {
                let (v, n) = tn_item(payload, p, depth + 1)?;
                items.push(v);
                p = n;
            }
            Tn::List(items)
        }
        b'}' => {
            let mut items = Vec::new();
            let mut p = 0;
            while p < payload.len() {
                let (k, n) = tn_item(payload, p, depth + 1)?;
                let (v, n2) = tn_item(payload, n, depth + 1)?;
                items.push((k.text().ok_or("a dictionary key is not text")?, v));
                p = n2;
            }
            Tn::Dict(items)
        }
        other => return Err(format!("unknown type tag 0x{other:02x}")),
    };
    Ok((item, end + 1))
}

fn tn_headers(v: Option<&Tn>) -> Vec<(String, String)> {
    let Some(Tn::List(items)) = v else { return Vec::new() };
    items
        .iter()
        .filter_map(|p| match p {
            Tn::List(pair) if pair.len() >= 2 => Some((pair.first()?.text()?, pair.get(1)?.text()?)),
            _ => None,
        })
        .collect()
}

fn header<'a>(h: &'a [(String, String)], name: &str) -> Option<&'a str> {
    h.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
}

fn cookie_names(h: &[(String, String)], request: bool) -> Vec<String> {
    let mut out = Vec::new();
    for (k, v) in h {
        if request && k.eq_ignore_ascii_case("cookie") {
            out.extend(v.split(';').filter_map(|c| c.split('=').next()).map(|c| c.trim().to_string()).filter(|c| !c.is_empty()));
        } else if !request && k.eq_ignore_ascii_case("set-cookie") {
            out.extend(v.split(';').next().and_then(|c| c.split('=').next()).map(|c| c.trim().to_string()).filter(|c| !c.is_empty()));
        }
    }
    out
}

fn secs_iso(secs: f64) -> String {
    crate::web_har::utc_iso_secs(secs.max(0.0) as u64)
}

fn default_port(scheme: &str, port: i64) -> bool {
    (scheme == "https" && port == 443) || (scheme == "http" && port == 80)
}

fn parse_mitmproxy(bytes: &[u8], max_entries: usize) -> Result<Capture, String> {
    let mut cap = Capture { format: "mitmproxy", ..Default::default() };
    let mut pos = 0usize;
    let (mut flows, mut skipped, mut errors, mut no_response, mut versions) = (0u64, BTreeMap::<String, u64>::new(), 0u64, 0u64, BTreeSet::new());
    let mut websockets = 0u64;
    while pos < bytes.len() {
        let (item, next) = tn_item(bytes, pos, 0).map_err(|e| format!("not a mitmproxy flow file: {e} (at byte {pos})"))?;
        pos = next;
        flows += 1;
        if !matches!(item, Tn::Dict(_)) {
            return Err(format!("not a mitmproxy flow file: item {flows} is not a dictionary"));
        }
        if let Some(v) = item.get("version").and_then(Tn::int) {
            versions.insert(v);
        }
        let kind = item.get("type").and_then(Tn::text).unwrap_or_else(|| "http".into());
        let Some(req) = item.get("request").filter(|_| kind == "http") else {
            *skipped.entry(kind).or_default() += 1;
            continue;
        };
        if cap.har.entries.len() >= max_entries {
            cap.har.truncated = true;
            continue;
        }
        if matches!(item.get("error"), Some(Tn::Dict(_))) {
            errors += 1;
        }
        if matches!(item.get("websocket"), Some(Tn::Dict(_))) {
            websockets += 1;
        }
        let ordinal = cap.har.entries.len();
        let rh = tn_headers(req.get("headers").or_else(|| req.get("fields")));
        let scheme = req.get("scheme").and_then(Tn::text).unwrap_or_else(|| "http".into());
        let host = header(&rh, "host")
            .map(String::from)
            .or_else(|| req.get("authority").and_then(Tn::text).filter(|a| !a.is_empty()))
            .or_else(|| {
                let h = req.get("host").and_then(Tn::text)?;
                let p = req.get("port").and_then(Tn::int)?;
                Some(if default_port(&scheme, p) { h } else { format!("{h}:{p}") })
            })
            .unwrap_or_default();
        let path = req.get("path").and_then(Tn::text).unwrap_or_else(|| "/".into());
        let url = if path.starts_with("http://") || path.starts_with("https://") { path } else { format!("{scheme}://{host}{path}") };
        let (rs, re) = (req.get("timestamp_start").and_then(Tn::float), req.get("timestamp_end").and_then(Tn::float));
        let mut entry = HarEntry {
            ordinal,
            started: rs.map(secs_iso),
            request: HarRequest {
                method: req.get("method").and_then(Tn::text).unwrap_or_default(),
                url,
                http_version: req.get("http_version").and_then(Tn::text),
                cookie_names: cookie_names(&rh, true),
                headers: rh.clone(),
                post: None,
                body_size: None,
            },
            ..Default::default()
        };
        let req_body = req.get("content").and_then(Tn::bytes).map(<[u8]>::to_vec);
        if let Some(b) = req_body.filter(|b| !b.is_empty()) {
            entry.request.body_size = Some(b.len() as i64);
            entry.request.post = Some(HarBody { mime: header(&rh, "content-type").map(String::from), text: None, params: Vec::new() });
            cap.bodies.insert((ordinal, false), b);
        }
        match item.get("response").filter(|r| matches!(r, Tn::Dict(_))) {
            Some(res) => {
                let mut hh = tn_headers(res.get("headers").or_else(|| res.get("fields")));
                // HAR has no trailers; they are listed with the headers and named as trailers by position only.
                hh.extend(tn_headers(res.get("trailers")));
                let (ps, pe) = (res.get("timestamp_start").and_then(Tn::float), res.get("timestamp_end").and_then(Tn::float));
                entry.response = HarResponse {
                    status: res.get("status_code").and_then(Tn::int).unwrap_or(0),
                    status_text: res.get("reason").and_then(Tn::text),
                    http_version: res.get("http_version").and_then(Tn::text),
                    cookie_names: cookie_names(&hh, false),
                    redirect_url: header(&hh, "location").map(String::from),
                    mime: header(&hh, "content-type").map(String::from),
                    headers: hh,
                    ..Default::default()
                };
                if let Some(b) = res.get("content").and_then(Tn::bytes) {
                    entry.response.content_size = Some(b.len() as i64);
                    cap.bodies.insert((ordinal, true), b.to_vec());
                }
                entry.time_ms = rs.zip(pe.or(ps)).map(|(a, z)| ((z - a) * 1000.0).max(0.0));
                if let (Some(a), Some(b), Some(c), Some(d)) = (rs, re, ps, pe) {
                    entry.timings = vec![
                        ("send".into(), ((b - a) * 1000.0).max(0.0)),
                        ("wait".into(), ((c - b) * 1000.0).max(0.0)),
                        ("receive".into(), ((d - c) * 1000.0).max(0.0)),
                    ];
                }
            }
            None => {
                no_response += 1;
                entry.response.status = 0;
            }
        }
        cap.har.entries.push(entry);
    }
    cap.har.declared_entries = cap.har.entries.len();
    cap.har.creator = Some("mitmproxy flow dump".into());
    cap.har.version = versions.iter().next_back().map(|v| format!("flow format {v}"));
    if flows == 0 {
        return Err("the file holds no flows".into());
    }
    if !skipped.is_empty() {
        cap.notes.push(format!(
            "Flows that are not HTTP were counted and left out: {}.",
            skipped.iter().map(|(k, v)| format!("{k} x{v}")).collect::<Vec<_>>().join(", ")
        ));
    }
    if no_response > 0 {
        cap.notes.push(format!("{no_response} request(s) have no response (status 0): the connection failed or the capture ended first."));
    }
    cap.notes.push("Response trailers are listed with the response headers.".into());
    cap.details = json!({"flows_in_file": flows, "non_http_flows": skipped, "flows_with_errors": errors, "websocket_flows": websockets, "flow_format_versions": versions});
    Ok(cap)
}

// ---------------------------------------------------------------------------------------------
// Fiddler session archive

fn dechunk(b: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    loop {
        let eol = b.get(pos..)?.windows(2).position(|w| w == b"\r\n")?;
        let line = std::str::from_utf8(b.get(pos..pos + eol)?).ok()?;
        let size = usize::from_str_radix(line.split(';').next()?.trim(), 16).ok()?;
        pos += eol + 2;
        if size == 0 {
            return Some(out);
        }
        out.extend_from_slice(b.get(pos..pos.checked_add(size)?)?);
        pos += size + 2;
    }
}

struct RawMessage {
    first_line: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

fn parse_raw_http(b: &[u8]) -> Option<RawMessage> {
    let split = b.windows(4).position(|w| w == b"\r\n\r\n").map(|p| (p, 4)).or_else(|| b.windows(2).position(|w| w == b"\n\n").map(|p| (p, 2)))?;
    let head = String::from_utf8_lossy(b.get(..split.0)?).into_owned();
    let mut lines = head.lines();
    let first_line = lines.next()?.trim().to_string();
    let headers: Vec<(String, String)> = lines.filter_map(|l| l.split_once(':')).map(|(k, v)| (k.trim().to_string(), v.trim().to_string())).collect();
    let rest = b.get(split.0 + split.1..).unwrap_or_default();
    let body = if header(&headers, "transfer-encoding").is_some_and(|t| t.to_ascii_lowercase().contains("chunked")) {
        dechunk(rest).unwrap_or_else(|| rest.to_vec())
    } else if let Some(n) = header(&headers, "content-length").and_then(|v| v.parse::<usize>().ok()) {
        rest.get(..n.min(rest.len())).unwrap_or_default().to_vec()
    } else {
        rest.to_vec()
    };
    Some(RawMessage { first_line, headers, body })
}

fn attr(xml: &str, tag: &str, name: &str) -> Option<String> {
    let t = xml.find(&format!("<{tag}"))?;
    let rest = xml.get(t..)?;
    let end = rest.find('>')?;
    let tagtext = rest.get(..end)?;
    let key = format!("{name}=\"");
    let s = tagtext.find(&key)? + key.len();
    let v = tagtext.get(s..)?;
    Some(v.get(..v.find('"')?)?.to_string())
}

/// Seconds since midnight in an ISO time such as `2026-01-01T10:00:01.5000000+01:00` (the date and zone are ignored).
fn clock_secs(t: &str) -> Option<f64> {
    let time = t.split('T').nth(1)?;
    let time = time.split(['+', 'Z']).next()?;
    let time = time.rsplit_once('-').map_or(time, |(a, _)| a);
    let mut it = time.split(':');
    let (h, m, s) = (it.next()?.parse::<f64>().ok()?, it.next()?.parse::<f64>().ok()?, it.next()?.parse::<f64>().ok()?);
    Some(h * 3600.0 + m * 60.0 + s)
}

fn parse_saz(bytes: &[u8], max_entries: usize) -> Result<Capture, String> {
    let z = zip::parse(bytes, 200_000).map_err(|e| format!("not a Fiddler session archive: {e}"))?;
    if z.entries.iter().any(|e| e.encrypted) {
        return Err("the archive is password-protected; encrypted session archives are not supported".into());
    }
    #[derive(Default)]
    struct Session {
        c: Option<Vec<u8>>,
        s: Option<Vec<u8>>,
        m: Option<String>,
    }
    let mut sessions: BTreeMap<u64, Session> = BTreeMap::new();
    let mut unread = 0u64;
    let mut other = 0u64;
    for e in z.entries.iter().filter(|e| !e.is_dir) {
        let name = e.name.rsplit('/').next().unwrap_or(&e.name);
        let Some((num, kind)) = name.split_once('_').and_then(|(n, k)| Some((n.parse::<u64>().ok()?, k))) else {
            other += 1;
            continue;
        };
        if !e.name.starts_with("raw/") {
            other += 1;
            continue;
        }
        let data = match zip::read_entry(bytes, e, 64 << 20) {
            Ok(d) => d,
            Err(_) => {
                unread += 1;
                continue;
            }
        };
        let s = sessions.entry(num).or_default();
        match kind {
            "c.txt" => s.c = Some(data),
            "s.txt" => s.s = Some(data),
            "m.xml" => s.m = Some(String::from_utf8_lossy(&data).into_owned()),
            _ => other += 1,
        }
    }
    if sessions.is_empty() {
        return Err("no raw/NN_c.txt sessions found: this is not a Fiddler session archive".into());
    }
    // Hosts that had a CONNECT tunnel were decrypted by the capturing tool: path-only requests to them were HTTPS.
    let mut tunnels: BTreeSet<String> = BTreeSet::new();
    let mut parsed: Vec<(u64, RawMessage, Option<RawMessage>, Option<String>)> = Vec::new();
    let mut connects = 0u64;
    let mut no_request = 0u64;
    for (num, s) in sessions {
        let Some(req) = s.c.as_deref().and_then(parse_raw_http) else {
            no_request += 1;
            continue;
        };
        let mut parts = req.first_line.split_whitespace();
        let (method, target) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
        if method.eq_ignore_ascii_case("CONNECT") {
            connects += 1;
            tunnels.insert(target.split(':').next().unwrap_or(target).to_ascii_lowercase());
            continue;
        }
        parsed.push((num, req, s.s.as_deref().and_then(parse_raw_http), s.m));
    }
    let mut cap = Capture { format: "saz", ..Default::default() };
    for (num, req, res, meta) in parsed {
        if cap.har.entries.len() >= max_entries {
            cap.har.truncated = true;
            break;
        }
        let ordinal = cap.har.entries.len();
        let mut parts = req.first_line.split_whitespace();
        let (method, target, version) = (parts.next().unwrap_or("").to_string(), parts.next().unwrap_or("/").to_string(), parts.next().map(String::from));
        let host = header(&req.headers, "host").unwrap_or_default().to_string();
        let url = if target.starts_with("http://") || target.starts_with("https://") {
            target
        } else {
            let bare = host.split(':').next().unwrap_or(&host).to_ascii_lowercase();
            let scheme = if tunnels.contains(&bare) { "https" } else { "http" };
            format!("{scheme}://{host}{target}")
        };
        let timers = meta.as_deref().map(|m| (attr(m, "SessionTimers", "ClientBeginRequest"), attr(m, "SessionTimers", "ClientDoneResponse")));
        let started = timers.as_ref().and_then(|t| t.0.clone());
        let time_ms = timers
            .as_ref()
            .and_then(|t| Some((clock_secs(t.1.as_deref()?)? - clock_secs(t.0.as_deref()?)?, ())))
            .map(|(d, _)| (if d < 0.0 { d + 86_400.0 } else { d }) * 1000.0);
        let mut entry = HarEntry {
            ordinal,
            started,
            time_ms,
            request: HarRequest {
                method,
                url,
                http_version: version,
                cookie_names: cookie_names(&req.headers, true),
                headers: req.headers.clone(),
                post: None,
                body_size: None,
            },
            ..Default::default()
        };
        if !req.body.is_empty() {
            entry.request.body_size = Some(req.body.len() as i64);
            entry.request.post = Some(HarBody { mime: header(&req.headers, "content-type").map(String::from), text: None, params: Vec::new() });
            cap.bodies.insert((ordinal, false), req.body);
        }
        if let Some(res) = res {
            let mut p = res.first_line.splitn(3, ' ');
            let version = p.next().map(String::from);
            let status = p.next().and_then(|s| s.parse().ok()).unwrap_or(0);
            entry.response = HarResponse {
                status,
                status_text: p.next().map(String::from),
                http_version: version,
                cookie_names: cookie_names(&res.headers, false),
                redirect_url: header(&res.headers, "location").map(String::from),
                mime: header(&res.headers, "content-type").map(String::from),
                content_size: Some(res.body.len() as i64),
                headers: res.headers.clone(),
                ..Default::default()
            };
            cap.bodies.insert((ordinal, true), res.body);
        }
        let _ = num;
        cap.har.entries.push(entry);
    }
    cap.har.declared_entries = cap.har.entries.len();
    cap.har.creator = Some("Fiddler session archive".into());
    if connects > 0 {
        cap.notes.push(format!("{connects} CONNECT tunnel(s) were left out; requests to those hosts were read as HTTPS."));
    }
    if no_request > 0 {
        cap.notes.push(format!("{no_request} session(s) have no readable request and were left out."));
    }
    if unread > 0 {
        cap.notes.push(format!("{unread} archive member(s) could not be read."));
    }
    cap.notes.push("Raw messages are read as recorded: bodies still carry their content encoding (gzip, brotli), and a body on a decrypted tunnel may be cut by the capturing tool.".into());
    cap.details = json!({"sessions_in_archive": cap.har.entries.len() as u64 + connects + no_request, "connect_tunnels": connects, "other_members": other});
    Ok(cap)
}

// ---------------------------------------------------------------------------------------------
// qlog

/// One event: (time in ms, "category:name", data).
fn qlog_events(events: &[Value]) -> Vec<(f64, String, Value)> {
    events
        .iter()
        .filter_map(|e| match e {
            Value::Object(o) => {
                let name = o
                    .get("name")
                    .and_then(Value::as_str)
                    .map(String::from)
                    .or_else(|| Some(format!("{}:{}", o.get("category")?.as_str()?, o.get("event").or_else(|| o.get("type"))?.as_str()?)))?;
                Some((o.get("time").and_then(Value::as_f64).unwrap_or(0.0), name, o.get("data").cloned().unwrap_or(Value::Null)))
            }
            Value::Array(a) if a.len() >= 3 => {
                let t = a.first()?.as_f64().unwrap_or(0.0);
                let (cat, ev) = (a.get(1)?.as_str()?, a.get(2)?.as_str()?);
                Some((t, format!("{cat}:{ev}"), a.get(3).cloned().unwrap_or(Value::Null)))
            }
            _ => None,
        })
        .collect()
}

fn union_len(mut iv: Vec<(u64, u64)>) -> u64 {
    iv.sort_unstable();
    let (mut total, mut end) = (0u64, 0u64);
    for (s, e) in iv {
        let s = s.max(end);
        if e > s {
            total += e - s;
            end = e;
        }
    }
    total
}

fn headers_of(frame: &Value) -> Vec<(String, String)> {
    frame
        .get("headers")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|h| Some((h.get("name")?.as_str()?.to_string(), h.get("value").and_then(Value::as_str).unwrap_or_default().to_string())))
        .collect()
}

fn parse_qlog(bytes: &[u8], max_entries: usize) -> Result<Capture, String> {
    let text = String::from_utf8_lossy(bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(bytes)).into_owned();
    // Each trace: vantage point name/type and its events.
    let mut traces: Vec<(Value, Vec<Value>)> = Vec::new();
    if text.contains('\u{1e}') {
        let mut current: Option<(Value, Vec<Value>)> = None;
        for rec in text.split('\u{1e}').map(str::trim).filter(|r| !r.is_empty()) {
            let v: Value = serde_json::from_str(rec).map_err(|e| format!("a JSON-SEQ record is not JSON: {e}"))?;
            if let Some(tr) = v.get("trace") {
                if let Some(c) = current.take() {
                    traces.push(c);
                }
                current =
                    Some((tr.get("vantage_point").cloned().unwrap_or(Value::Null), tr.get("events").and_then(Value::as_array).cloned().unwrap_or_default()));
            } else if let Some((_, ev)) = current.as_mut() {
                ev.push(v);
            } else {
                current = Some((Value::Null, vec![v]));
            }
        }
        traces.extend(current);
    } else {
        let doc: Value = match serde_json::from_str(&text) {
            Ok(d) => d,
            Err(_) => {
                // Newline-delimited records without the separator byte.
                let mut recs = text.lines().filter(|l| !l.trim().is_empty()).map(serde_json::from_str::<Value>);
                let header = recs.next().ok_or("empty file")?.map_err(|e| format!("not a qlog file: {e}"))?;
                let ev: Vec<Value> = recs.filter_map(Result::ok).collect();
                json!({"traces": [{"vantage_point": header.get("trace").and_then(|t| t.get("vantage_point")), "events": ev}]})
            }
        };
        if let Some(arr) = doc.get("traces").and_then(Value::as_array) {
            for t in arr {
                traces.push((t.get("vantage_point").cloned().unwrap_or(Value::Null), t.get("events").and_then(Value::as_array).cloned().unwrap_or_default()));
            }
        } else if doc.get("events").is_some() {
            traces.push((doc.get("vantage_point").cloned().unwrap_or(Value::Null), doc.get("events").and_then(Value::as_array).cloned().unwrap_or_default()));
        } else {
            return Err("not a qlog file: no \"traces\" or \"events\"".into());
        }
    }
    if traces.is_empty() {
        return Err("not a qlog file: no traces".into());
    }
    let mut cap = Capture { format: "qlog", ..Default::default() };
    let mut names: BTreeMap<String, u64> = BTreeMap::new();
    let (mut sent, mut received, mut lost, mut total_events) = (0u64, 0u64, 0u64, 0u64);
    let mut stream_rows: Vec<Value> = Vec::new();
    let mut vantages: Vec<Value> = Vec::new();
    let mut streams_without_request = 0u64;
    for (ti, (vantage, raw)) in traces.iter().enumerate() {
        let vtype = vantage.get("type").and_then(Value::as_str).unwrap_or("unknown").to_string();
        vantages.push(json!({"trace": ti, "type": vtype}));
        let events = qlog_events(raw);
        total_events += events.len() as u64;
        let mut ivs: BTreeMap<(u64, bool), Vec<(u64, u64)>> = BTreeMap::new(); // (stream, sent?)
        #[derive(Default)]
        struct Http {
            req: Option<(f64, Vec<(String, String)>)>,
            res: Option<(f64, Vec<(String, String)>)>,
        }
        let mut http: BTreeMap<u64, Http> = BTreeMap::new();
        for (t, name, data) in &events {
            *names.entry(name.clone()).or_default() += 1;
            let is_sent = name.ends_with("packet_sent");
            if is_sent || name.ends_with("packet_received") {
                if is_sent {
                    sent += 1;
                } else {
                    received += 1;
                }
                for f in data.get("frames").and_then(Value::as_array).into_iter().flatten() {
                    if f.get("frame_type").and_then(Value::as_str) == Some("stream") {
                        let (Some(id), Some(off), Some(len)) = (
                            f.get("stream_id").and_then(Value::as_u64),
                            f.get("offset").and_then(Value::as_u64).or(Some(0)),
                            f.get("length").and_then(Value::as_u64),
                        ) else {
                            continue;
                        };
                        ivs.entry((id, is_sent)).or_default().push((off, off.saturating_add(len)));
                    }
                }
            } else if name.ends_with("packet_lost") {
                lost += 1;
            } else if name == "http:frame_created" || name == "http:frame_parsed" {
                let (Some(id), Some(frame)) = (data.get("stream_id").and_then(Value::as_u64), data.get("frame")) else { continue };
                if frame.get("frame_type").and_then(Value::as_str) != Some("headers") {
                    continue;
                }
                let h = headers_of(frame);
                let slot = http.entry(id).or_default();
                if header(&h, ":method").is_some() {
                    slot.req.get_or_insert((*t, h));
                } else if header(&h, ":status").is_some() {
                    slot.res.get_or_insert((*t, h));
                }
            }
        }
        let client_side = vtype == "client";
        for (id, h) in http {
            let Some((t0, rh)) = h.req else {
                streams_without_request += 1;
                continue;
            };
            if cap.har.entries.len() >= max_entries {
                cap.har.truncated = true;
                break;
            }
            let ordinal = cap.har.entries.len();
            let direction_of_response = !client_side; // a client receives the response; a server sends it
            let resp_bytes = ivs.get(&(id, direction_of_response)).cloned().map(union_len);
            let req_bytes = ivs.get(&(id, !direction_of_response)).cloned().map(union_len);
            let pseudo = |n: &str| header(&rh, n).unwrap_or_default().to_string();
            let plain: Vec<(String, String)> = rh.iter().filter(|(k, _)| !k.starts_with(':')).cloned().collect();
            let mut entry = HarEntry {
                ordinal,
                started: None,
                request: HarRequest {
                    method: pseudo(":method"),
                    url: format!("{}://{}{}", header(&rh, ":scheme").unwrap_or("https"), pseudo(":authority"), pseudo(":path")),
                    http_version: Some("h3".into()),
                    cookie_names: cookie_names(&plain, true),
                    headers: plain,
                    post: None,
                    body_size: req_bytes.map(|b| b as i64),
                },
                ..Default::default()
            };
            if let Some((t1, resh)) = h.res {
                let plain: Vec<(String, String)> = resh.iter().filter(|(k, _)| !k.starts_with(':')).cloned().collect();
                entry.time_ms = Some((t1 - t0).max(0.0));
                entry.response = HarResponse {
                    status: header(&resh, ":status").and_then(|s| s.parse().ok()).unwrap_or(0),
                    http_version: Some("h3".into()),
                    cookie_names: cookie_names(&plain, false),
                    mime: header(&plain, "content-type").map(String::from),
                    // Stream bytes include HTTP/3 framing and compressed headers: an upper bound on the body.
                    content_size: resp_bytes.map(|b| b as i64),
                    headers: plain,
                    ..Default::default()
                };
            }
            cap.har.entries.push(entry);
        }
        for ((id, was_sent), iv) in ivs.iter().filter(|(_, v)| !v.is_empty()).take(200) {
            stream_rows
                .push(json!({"trace": ti, "stream": id, "direction": if *was_sent { "sent" } else { "received" }, "bytes_union": union_len(iv.clone())}));
        }
    }
    cap.har.declared_entries = cap.har.entries.len();
    cap.har.creator = Some("qlog trace".into());
    let mut top: Vec<(String, u64)> = names.into_iter().collect();
    top.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    top.truncate(25);
    cap.details = json!({
        "traces": vantages,
        "events": total_events,
        "event_names": top.into_iter().collect::<BTreeMap<_, _>>(),
        "packets": {"sent": sent, "received": received, "declared_lost_by_endpoint": lost},
        "stream_byte_intervals": stream_rows,
    });
    cap.notes.push("qlog records what an endpoint logged, not bodies: no request or response body is available, and a response size is the union of stream byte ranges seen (HTTP/3 framing included).".into());
    cap.notes.push("Loss counts are what the endpoint declared, not packets proven missing on the network. Times are the log's own clock (milliseconds), so entries have no wall-clock start.".into());
    if streams_without_request > 0 {
        cap.notes.push(format!(
            "{streams_without_request} stream(s) had no request headers in the log (control or push streams, or a log without HTTP events) and are not listed."
        ));
    }
    Ok(cap)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tn(kind: char, payload: &[u8]) -> Vec<u8> {
        let mut v = format!("{}:", payload.len()).into_bytes();
        v.extend_from_slice(payload);
        v.push(kind as u8);
        v
    }

    #[test]
    fn detection_prefers_content_over_name() {
        assert_eq!(detect(b"{\"log\":{}}", "x.qlog"), Some("har"));
        assert_eq!(detect(b"{\"qlog_version\":\"0.3\",\"traces\":[]}", "x.har"), Some("qlog"));
        assert_eq!(detect(&tn('}', b""), "x.bin"), Some("mitmproxy"));
        assert_eq!(detect(b"nothing", "x.bin"), None);
    }

    #[test]
    fn tnetstring_garbage_is_refused() {
        assert!(parse_mitmproxy(b"3:ab", 10).is_err());
        assert!(parse_mitmproxy(b"1:x?", 10).is_err());
        assert!(parse_mitmproxy(b"", 10).is_err());
    }

    #[test]
    fn interval_union_does_not_count_a_retransmit_twice() {
        assert_eq!(union_len(vec![(0, 100), (50, 150), (300, 310)]), 160);
    }

    #[test]
    fn a_base64_request_body_in_a_har_is_decoded() {
        let har = br#"{"log":{"entries":[{"startedDateTime":"2026-01-01T00:00:00Z","time":1,"request":{"method":"POST","url":"https://h.test/s.S/M","headers":[],"postData":{"mimeType":"application/grpc-web+proto","encoding":"base64","text":"AAAAAAYKBHBpbmc="}},"response":{"status":200,"headers":[],"content":{"size":0,"mimeType":"application/grpc-web+proto"}},"timings":{}}]}}"#;
        let cap = parse_capture(har, "har", 10).unwrap();
        let e = cap.har.entries.first().unwrap();
        let body = cap.body(e, false).unwrap();
        assert_eq!(body.first(), Some(&0u8), "a gRPC frame, not base64 text");
        assert!(body.ends_with(b"ping"));
    }

    #[test]
    fn chunked_bodies_are_joined() {
        assert_eq!(dechunk(b"3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n"), Some(b"abcde".to_vec()));
    }
}
