//! Schema-less reading of Protocol Buffers messages and gRPC framing, for recorded HTTP bodies.
//!
//! Built from the public wire-format description: a message is a run of (tag, payload) pairs where
//! the tag is a varint `field_number << 3 | wire_type`. Without a schema the reader can only say what
//! the bytes allow: wire types 0 (varint), 1 (64-bit), 2 (length-delimited), 5 (32-bit); groups
//! (3 and 4) are treated as invalid. A length-delimited payload may be a string, raw bytes or a
//! nested message; the reader guesses and keeps the other readings as `candidates`.
//!
//! gRPC messages are framed as `flag (1 byte) | length (4 bytes, big-endian) | message`; flag bit 0
//! marks a compressed message, and in the browser-friendly variant a frame with bit 7 set carries
//! the trailers (`grpc-status: 0`) as header text. That variant may also be base64 text.
//!
//! By default only the shape is reported (field numbers, wire types, guessed kinds, lengths).
//! Values are included only on request, and then text is cut and redacted against caller-named
//! secrets.

use crate::web_har::replace_needles_with;
use serde_json::{Value, json};

const MAX_DEPTH: usize = 8;
const MAX_FIELDS: usize = 2000;
const MAX_TEXT: usize = 80;

/// What to put in the report.
#[derive(Debug, Clone, Default)]
pub struct ProtoOptions {
    /// Include decoded values (numbers, short text) beside the shape.
    pub include_values: bool,
    /// Secrets to redact from included text.
    pub hidden_values: Vec<String>,
}

fn varint(b: &[u8], mut pos: usize) -> Option<(u64, usize)> {
    let mut v = 0u64;
    for i in 0..10 {
        let byte = *b.get(pos)?;
        pos += 1;
        v |= u64::from(byte & 0x7f).checked_shl(7 * i as u32).unwrap_or(0);
        if byte & 0x80 == 0 {
            return Some((v, pos));
        }
    }
    None
}

fn printable(s: &str) -> bool {
    !s.is_empty() && s.chars().all(|c| !c.is_control() || matches!(c, '\n' | '\r' | '\t'))
}

fn text_value(s: &str, o: &ProtoOptions) -> String {
    let cut: String = s.chars().take(MAX_TEXT).collect();
    replace_needles_with(&cut, &o.hidden_values, "[hidden]").0
}

/// Parse `b` completely as one message. `None` when any byte is left over or malformed.
fn parse_message(b: &[u8], depth: usize, o: &ProtoOptions) -> Option<Value> {
    if b.is_empty() || depth > MAX_DEPTH {
        return None;
    }
    struct Agg {
        wire: u8,
        count: u32,
        kind: &'static str,
        info: Value,
        candidates: Vec<&'static str>,
        children: Option<Value>,
        values: Vec<Value>,
    }
    let mut fields: std::collections::BTreeMap<u64, Agg> = std::collections::BTreeMap::new();
    let mut pos = 0usize;
    let mut seen = 0usize;
    while pos < b.len() {
        seen += 1;
        if seen > MAX_FIELDS {
            return None;
        }
        let (tag, p) = varint(b, pos)?;
        pos = p;
        let (num, wire) = (tag >> 3, (tag & 7) as u8);
        if num == 0 || num > 536_870_911 {
            return None;
        }
        let (kind, info, cands, child, val): (&'static str, Value, Vec<&'static str>, Option<Value>, Value) = match wire {
            0 => {
                let (v, p) = varint(b, pos)?;
                pos = p;
                let mut c = vec!["uint"];
                if v <= 1 {
                    c.push("bool");
                }
                c.push("sint (zigzag)");
                ("varint", json!({}), c, None, json!({"uint": v, "sint": ((v >> 1) as i64) ^ -((v & 1) as i64), "int64": v as i64}))
            }
            1 => {
                let raw: [u8; 8] = b.get(pos..pos + 8)?.try_into().ok()?;
                pos += 8;
                ("fixed64", json!({}), vec!["fixed64", "sfixed64", "double"], None, json!({"uint": u64::from_le_bytes(raw), "double": f64::from_le_bytes(raw)}))
            }
            5 => {
                let raw: [u8; 4] = b.get(pos..pos + 4)?.try_into().ok()?;
                pos += 4;
                ("fixed32", json!({}), vec!["fixed32", "sfixed32", "float"], None, json!({"uint": u32::from_le_bytes(raw), "float": f32::from_le_bytes(raw)}))
            }
            2 => {
                let (len, p) = varint(b, pos)?;
                let len = usize::try_from(len).ok()?;
                let payload = b.get(p..p.checked_add(len)?)?;
                pos = p + len;
                let nested = parse_message(payload, depth + 1, o);
                let text = std::str::from_utf8(payload).ok().filter(|s| printable(s));
                let mut cands: Vec<&'static str> = Vec::new();
                let kind = match (&nested, text.is_some()) {
                    (_, true) => {
                        cands.push("string");
                        if nested.is_some() {
                            cands.push("message");
                        }
                        cands.push("bytes");
                        "string"
                    }
                    (Some(_), false) => {
                        cands.push("message");
                        cands.push("bytes");
                        if len > 0 && len % 4 == 0 {
                            cands.push("packed fixed32/float");
                        }
                        "message"
                    }
                    (None, false) => {
                        cands.push("bytes");
                        if payload.iter().all(|c| c & 0x80 != 0 || true) && packed_varints(payload) {
                            cands.push("packed varints");
                        }
                        "bytes"
                    }
                };
                let val = match text {
                    Some(s) if o.include_values => json!(text_value(s, o)),
                    _ => Value::Null,
                };
                (kind, json!({"length": len}), cands, if kind == "message" { nested } else { None }, val)
            }
            _ => return None,
        };
        let e = fields.entry(num).or_insert_with(|| Agg {
            wire,
            count: 0,
            kind,
            info: info.clone(),
            candidates: cands.clone(),
            children: None,
            values: Vec::new(),
        });
        if e.wire != wire {
            // The same number with another wire type: keep the first and say so.
            e.candidates.push("mixed wire types");
        }
        e.count += 1;
        if e.children.is_none() {
            e.children = child;
        }
        if o.include_values && e.values.len() < 5 && !val.is_null() {
            e.values.push(val);
        }
        e.info = info;
    }
    let list: Vec<Value> = fields
        .into_iter()
        .map(|(n, a)| {
            let mut f = json!({"number": n, "wire_type": a.wire, "occurrences": a.count, "guess": a.kind, "candidates": a.candidates});
            if let Value::Object(m) = &mut f {
                if let Value::Object(i) = a.info {
                    m.extend(i);
                }
                if let Some(c) = a.children {
                    m.insert("message".into(), c);
                }
                if o.include_values && !a.values.is_empty() {
                    m.insert("sample_values".into(), json!(a.values));
                }
            }
            f
        })
        .collect();
    Some(json!({"fields": list, "bytes": b.len()}))
}

fn packed_varints(b: &[u8]) -> bool {
    let mut pos = 0;
    let mut n = 0;
    while pos < b.len() {
        match varint(b, pos) {
            Some((_, p)) => {
                pos = p;
                n += 1;
            }
            None => return false,
        }
    }
    n > 1
}

/// Read `bytes` as one protobuf message, schema-less. `None` when they do not parse as one.
pub fn decode_message(bytes: &[u8], o: &ProtoOptions) -> Option<Value> {
    parse_message(bytes, 0, o)
}

/// How the body is framed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Framing {
    Auto,
    Raw,
    Grpc,
    GrpcWeb,
    GrpcWebText,
}

impl Framing {
    pub fn name(self) -> &'static str {
        match self {
            Framing::Auto => "auto",
            Framing::Raw => "raw",
            Framing::Grpc => "grpc",
            Framing::GrpcWeb => "grpc-web",
            Framing::GrpcWebText => "grpc-web-text",
        }
    }
}

/// True when a content type names protobuf or gRPC.
pub fn is_proto_mime(mime: &str) -> bool {
    let m = mime.to_ascii_lowercase();
    m.contains("grpc") || m.contains("protobuf") || m.contains("x-proto") || m.contains("application/proto")
}

/// Undo a `Content-Encoding` (gzip, deflate); `Err` names why it could not be.
pub fn decode_content_encoding(body: &[u8], encoding: Option<&str>) -> Result<Vec<u8>, String> {
    use craft_anything_formats::firmware::{gunzip, inflate};
    const MAX: u64 = 64 << 20;
    match encoding.map(|e| e.trim().to_ascii_lowercase()).as_deref() {
        None | Some("") | Some("identity") => Ok(body.to_vec()),
        Some("gzip") | Some("x-gzip") => gunzip(body, MAX).map(|(d, _)| d).map_err(|e| format!("gzip: {e}")),
        Some("deflate") => {
            inflate(body, true, MAX, true).or_else(|_| inflate(body, false, MAX, true)).map(|i| i.data.unwrap_or_default()).map_err(|e| format!("deflate: {e}"))
        }
        Some(other) => Err(format!("content encoding {other:?} is not decoded here")),
    }
}

fn b64(text: &[u8]) -> Option<Vec<u8>> {
    let s: String = String::from_utf8_lossy(text).chars().filter(|c| !c.is_whitespace()).collect();
    craft_anything_formats::sourcemap::base64_decode(&s)
}

struct Frame<'a> {
    flag: u8,
    payload: &'a [u8],
}

/// Split length-prefixed frames; `None` when the bytes are not exactly a run of frames.
fn frames(b: &[u8]) -> Option<Vec<Frame<'_>>> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < b.len() {
        let head = b.get(pos..pos + 5)?;
        let len = u32::from_be_bytes([head[1], head[2], head[3], head[4]]) as usize;
        if head[0] & 0x7e != 0 {
            return None;
        }
        let payload = b.get(pos + 5..pos + 5 + len)?;
        out.push(Frame { flag: head[0], payload });
        pos += 5 + len;
        if out.len() > 10_000 {
            return None;
        }
    }
    (!out.is_empty()).then_some(out)
}

fn trailer_fields(payload: &[u8], o: &ProtoOptions) -> Value {
    let text = String::from_utf8_lossy(payload);
    let mut m = serde_json::Map::new();
    let mut others = 0u64;
    for line in text.split("\r\n").filter(|l| !l.is_empty()) {
        if let Some((k, v)) = line.split_once(':') {
            let k = k.trim().to_ascii_lowercase();
            // Only the status code and message are kept; other trailers may carry anything.
            if k == "grpc-status" || k == "grpc-message" {
                m.insert(k, json!(text_value(v.trim(), o)));
            } else {
                others += 1;
            }
        }
    }
    if others > 0 {
        m.insert("other_trailers".into(), json!(others));
    }
    Value::Object(m)
}

/// Decode a recorded body. `mime` and `grpc_encoding` come from its headers.
pub fn decode_body(body: &[u8], mime: &str, framing: Framing, grpc_encoding: Option<&str>, o: &ProtoOptions) -> Value {
    let lower = mime.to_ascii_lowercase();
    let mut notes: Vec<String> = Vec::new();
    let chosen = match framing {
        Framing::Auto => {
            if lower.contains("grpc-web-text") {
                Framing::GrpcWebText
            } else if lower.contains("grpc-web") {
                Framing::GrpcWeb
            } else if lower.contains("grpc") {
                Framing::Grpc
            } else if lower.contains("protobuf") || lower.contains("proto") {
                Framing::Raw
            } else if frames(body).is_some() {
                notes.push("The content type does not say protobuf or gRPC; the body parses as gRPC frames, so it was read that way.".into());
                Framing::Grpc
            } else {
                notes.push("The content type does not say protobuf or gRPC; the body was tried as one raw message.".into());
                Framing::Raw
            }
        }
        f => f,
    };
    let mut decoded_text;
    let data: &[u8] = if chosen == Framing::GrpcWebText {
        match b64(body) {
            Some(d) => {
                decoded_text = d;
                &decoded_text
            }
            None => {
                return json!({"framing": chosen.name(), "decoded": false, "notes": ["The body is not valid base64, so no frames could be read."]});
            }
        }
    } else {
        decoded_text = Vec::new();
        let _ = &mut decoded_text;
        body
    };
    if chosen == Framing::Raw {
        return match parse_message(data, 0, o) {
            Some(m) => json!({"framing": "raw", "decoded": true, "message": m, "notes": notes}),
            None => {
                json!({"framing": "raw", "decoded": false, "body_bytes": data.len(), "notes": notes.into_iter().chain(["The bytes do not parse as one protobuf message (bad tag, length or wire type, or bytes left over).".to_string()]).collect::<Vec<_>>()})
            }
        };
    }
    let Some(fs) = frames(data) else {
        notes.push("The bytes are not a whole run of length-prefixed gRPC frames (truncated capture, or not gRPC).".into());
        return json!({"framing": chosen.name(), "decoded": false, "body_bytes": data.len(), "notes": notes});
    };
    let mut out_frames = Vec::new();
    let mut trailers = Value::Null;
    let mut undecoded = 0u32;
    for (i, f) in fs.iter().enumerate() {
        if f.flag & 0x80 != 0 {
            trailers = trailer_fields(f.payload, o);
            continue;
        }
        let compressed = f.flag & 1 != 0;
        let payload: Result<Vec<u8>, String> = if compressed {
            decode_content_encoding(f.payload, grpc_encoding.or(Some("gzip"))).map_err(|e| format!("compressed message ({e})"))
        } else {
            Ok(f.payload.to_vec())
        };
        match payload {
            Ok(p) => {
                let m = if p.is_empty() { Some(json!({"fields": [], "bytes": 0})) } else { parse_message(&p, 0, o) };
                if m.is_none() {
                    undecoded += 1;
                }
                out_frames.push(json!({"index": i, "compressed": compressed, "length": f.payload.len(), "message": m}));
            }
            Err(why) => {
                undecoded += 1;
                out_frames.push(json!({"index": i, "compressed": true, "length": f.payload.len(), "message": null, "unknown": why}));
            }
        }
    }
    if undecoded > 0 {
        notes.push(format!("{undecoded} frame(s) could not be read as a protobuf message; their content is unknown, not empty."));
    }
    json!({"framing": chosen.name(), "decoded": true, "frame_count": fs.len(), "frames": out_frames, "trailers": trailers, "notes": notes})
}

/// Value-free shape of a body for the recording view; `None` when it cannot be read.
pub fn outline_for_view(body: &[u8], mime: &str, content_encoding: Option<&str>) -> Value {
    let plain = match decode_content_encoding(body, content_encoding) {
        Ok(p) => p,
        Err(why) => return json!({"kind": "protobuf-encoded", "bytes": body.len(), "unknown": why}),
    };
    let r = decode_body(&plain, mime, Framing::Auto, None, &ProtoOptions::default());
    json!({"kind": if mime.to_ascii_lowercase().contains("grpc") { "grpc" } else { "protobuf" }, "bytes": body.len(), "outline": r})
}

/// Decode the request or response body of one recorded entry, schema-less.
pub fn decode_entry(
    cap: &crate::web_flows::Capture,
    ordinal: usize,
    response: bool,
    framing: Framing,
    include_values: bool,
    hidden_values: &[String],
) -> Result<Value, String> {
    use crate::web_har::{path_template, split_url};
    let e = cap.har.entries.iter().find(|e| e.ordinal == ordinal).ok_or_else(|| format!("the recording has no entry {ordinal}"))?;
    let hide = |s: &str| replace_needles_with(s, hidden_values, "[hidden]").0;
    let (headers, mime) =
        if response { (&e.response.headers, e.response.mime.clone()) } else { (&e.request.headers, e.request.post.as_ref().and_then(|p| p.mime.clone())) };
    let find = |n: &str| headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(n)).map(|(_, v)| v.clone());
    let mime = mime.or_else(|| find("content-type")).unwrap_or_default();
    let raw = cap.body(e, response).ok_or_else(|| format!("entry {ordinal} has no recorded {} body", if response { "response" } else { "request" }))?;
    let plain = decode_content_encoding(&raw, find("content-encoding").as_deref()).map_err(|why| format!("the body could not be decoded: {why}"))?;
    let o = ProtoOptions { include_values, hidden_values: hidden_values.to_vec() };
    let mut r = decode_body(&plain, &mime, framing, find("grpc-encoding").as_deref(), &o);
    let (_, host, path, _, _) = split_url(&e.request.url);
    if let Value::Object(m) = &mut r {
        m.insert(
            "entry".into(),
            json!({
                "ordinal": ordinal,
                "method": hide(&e.request.method),
                "host": hide(&host),
                "path_template": hide(&path_template(&path)),
                "status": e.response.status,
                "mime": hide(&mime),
                "grpc_status": e.response.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("grpc-status")).map(|(_, v)| hide(v)),
                "side": if response { "response" } else { "request" },
                "stored_bytes": raw.len(),
                "decoded_bytes": plain.len(),
                "values_included": include_values,
            }),
        );
    }
    Ok(r)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn field_varint(n: u64, v: u64) -> Vec<u8> {
        let mut out = vec![((n << 3) as u8)];
        let mut x = v;
        loop {
            let b = (x & 0x7f) as u8;
            x >>= 7;
            if x == 0 {
                out.push(b);
                break;
            }
            out.push(b | 0x80);
        }
        out
    }

    fn field_len(n: u64, payload: &[u8]) -> Vec<u8> {
        let mut out = vec![((n << 3) | 2) as u8, payload.len() as u8];
        out.extend_from_slice(payload);
        out
    }

    #[test]
    fn nested_message_string_and_varint_are_told_apart() {
        let inner = [field_varint(1, 300), field_len(2, b"hello")].concat();
        let msg = [field_varint(1, 7), field_len(2, &inner), field_len(3, &[0xff, 0xfe, 0x80])].concat();
        let r = decode_message(&msg, &ProtoOptions::default()).unwrap_or_default();
        let fields = r["fields"].as_array().cloned().unwrap_or_default();
        assert_eq!(fields.len(), 3);
        assert_eq!(fields[0]["guess"], "varint");
        assert_eq!(fields[1]["guess"], "message");
        assert!(fields[1]["message"]["fields"].as_array().is_some_and(|f| f.len() == 2));
        assert_eq!(fields[2]["guess"], "bytes");
        // Shape only by default: nothing of the text appears.
        assert!(!r.to_string().contains("hello"));
    }

    #[test]
    fn values_are_opt_in_and_redacted() {
        let msg = field_len(1, b"tok-123 and more");
        let o = ProtoOptions { include_values: true, hidden_values: vec!["tok-123".into()] };
        let text = decode_message(&msg, &o).unwrap_or_default().to_string();
        assert!(text.contains("and more") && !text.contains("tok-123"), "{text}");
    }

    #[test]
    fn grpc_frames_and_trailers_are_read() {
        let m = field_varint(1, 5);
        let mut body = vec![0u8, 0, 0, 0, m.len() as u8];
        body.extend_from_slice(&m);
        let t = b"grpc-status: 7\r\ngrpc-message: denied\r\n";
        body.extend_from_slice(&[0x80, 0, 0, 0, t.len() as u8]);
        body.extend_from_slice(t);
        let r = decode_body(&body, "application/grpc-web+proto", Framing::Auto, None, &ProtoOptions::default());
        assert_eq!(r["framing"], "grpc-web");
        assert_eq!(r["frame_count"], 2);
        assert_eq!(r["trailers"]["grpc-status"], "7");
    }

    #[test]
    fn truncated_frames_and_garbage_are_refused_not_guessed() {
        let r = decode_body(&[0, 0, 0, 0, 9, 1, 2], "application/grpc", Framing::Auto, None, &ProtoOptions::default());
        assert_eq!(r["decoded"], false);
        let r = decode_body(&[0x0b, 0x01], "application/x-protobuf", Framing::Auto, None, &ProtoOptions::default());
        assert_eq!(r["decoded"], false);
    }
}
