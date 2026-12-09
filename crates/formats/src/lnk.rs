//! Windows shortcut (`.lnk`, the Shell Link binary format of MS-SHLLINK) parser.
//!
//! Nothing is resolved or opened: the target is only text read from the file. Every string and
//! list is bounded; a malformed part ends the walk with a note that says where, and what was
//! read before it is kept (`complete == false`).

use crate::bytes::Reader;
use serde::Serialize;
use serde_json::{Value, json};

pub const MAX_ID_ITEMS: usize = 256;
pub const MAX_EXTRA_BLOCKS: usize = 64;
pub const MAX_STRING_BYTES: usize = 64 * 1024;
const MAX_PROPERTIES: usize = 512;

/// A FILETIME (100 ns ticks since 1601) as an ISO 8601 text, `None` for zero or before 1970.
pub fn filetime_iso8601(ft: u64) -> Option<String> {
    let ticks = ft.checked_sub(116_444_736_000_000_000).filter(|_| ft != 0)?;
    let ns = ticks.checked_mul(100)?;
    Some(crate::pcap::iso8601(ns)).filter(|s| !s.is_empty())
}

/// `{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}` style GUID text (without braces) from 16 stored bytes.
pub fn guid_text(b: &[u8]) -> Option<String> {
    let b: &[u8; 16] = b.get(..16)?.try_into().ok()?;
    Some(format!(
        "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
        u16::from_le_bytes([b[4], b[5]]),
        u16::from_le_bytes([b[6], b[7]]),
        b[8],
        b[9],
        b[10],
        b[11],
        b[12],
        b[13],
        b[14],
        b[15]
    ))
}

#[derive(Debug, Clone, Serialize)]
pub struct Shortcut {
    pub header: Value,
    pub link_flags: Vec<&'static str>,
    pub id_list: Option<Value>,
    pub link_info: Option<Value>,
    pub strings: Value,
    pub extra_blocks: Vec<Value>,
    pub tracker: Option<Value>,
    pub property_stores: Vec<Value>,
    pub notes: Vec<String>,
    /// False when parsing stopped early; `stopped_at` is the offset.
    pub complete: bool,
    pub stopped_at: Option<usize>,
    pub bytes_parsed: usize,
}

const FLAG_NAMES: [(u32, &str); 20] = [
    (1 << 0, "HasLinkTargetIDList"),
    (1 << 1, "HasLinkInfo"),
    (1 << 2, "HasName"),
    (1 << 3, "HasRelativePath"),
    (1 << 4, "HasWorkingDir"),
    (1 << 5, "HasArguments"),
    (1 << 6, "HasIconLocation"),
    (1 << 7, "IsUnicode"),
    (1 << 8, "ForceNoLinkInfo"),
    (1 << 9, "HasExpString"),
    (1 << 10, "RunInSeparateProcess"),
    (1 << 12, "HasDarwinID"),
    (1 << 13, "RunAsUser"),
    (1 << 14, "HasExpIcon"),
    (1 << 15, "NoPidlAlias"),
    (1 << 17, "RunWithShimLayer"),
    (1 << 18, "ForceNoLinkTrack"),
    (1 << 19, "EnableTargetMetadata"),
    (1 << 20, "DisableLinkPathTracking"),
    (1 << 21, "DisableKnownFolderTracking"),
];

fn show_command(v: u32) -> &'static str {
    match v {
        1 => "normal",
        3 => "maximized",
        7 => "minimized, not activated",
        _ => "other",
    }
}

fn hotkey_text(v: u16) -> Option<String> {
    if v == 0 {
        return None;
    }
    let key = (v & 0xff) as u8;
    let mods = v >> 8;
    let mut parts = Vec::new();
    for (bit, n) in [(1, "Shift"), (2, "Ctrl"), (4, "Alt")] {
        if mods & bit != 0 {
            parts.push(n.to_string());
        }
    }
    parts.push(match key {
        b'0'..=b'9' | b'A'..=b'Z' => (key as char).to_string(),
        0x70..=0x87 => format!("F{}", key - 0x6f),
        k => format!("key {k:#x}"),
    });
    Some(parts.join("+"))
}

fn drive_type(v: u32) -> &'static str {
    match v {
        1 => "no root directory",
        2 => "removable",
        3 => "fixed",
        4 => "network",
        5 => "optical",
        6 => "ram disk",
        _ => "unknown",
    }
}

fn ansi(b: &[u8]) -> String {
    let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    // Windows code-page text: keep the ASCII range and show the rest as replacement characters.
    b[..end].iter().map(|&c| if c < 0x80 { c as char } else { '\u{fffd}' }).collect()
}

/// UTF-16LE text up to the first NUL, lossily decoded.
pub fn utf16(b: &[u8]) -> String {
    let units: Vec<u16> = b.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c)).take_while(|u| *u != 0).collect();
    String::from_utf16_lossy(&units)
}

/// Whether the file starts like a shortcut: header size 0x4c and the shell-link class id.
pub fn is_shortcut(data: &[u8]) -> bool {
    data.get(..4) == Some(&[0x4c, 0, 0, 0]) && data.get(4..20) == Some(&[0x01, 0x14, 0x02, 0, 0, 0, 0, 0, 0xc0, 0, 0, 0, 0, 0, 0, 0x46])
}

pub fn parse(data: &[u8]) -> Result<Shortcut, String> {
    if !is_shortcut(data) {
        return Err("not a Windows shortcut: the header size or class id does not match".into());
    }
    let r = Reader::new(data);
    let g = |o: usize| r.u32_le(o).ok_or_else(|| format!("the header ends early at offset {o:#x}"));
    let flags = g(0x14)?;
    let attrs = g(0x18)?;
    let ft = |o: usize| r.u64_le(o).unwrap_or(0);
    let show = g(0x3c)?;
    let hotkey = r.u16_le(0x40).unwrap_or(0);
    let header = json!({
        "link_flags": format!("{flags:#x}"),
        "file_attributes": format!("{attrs:#x}"),
        "creation_time": filetime_iso8601(ft(0x1c)),
        "access_time": filetime_iso8601(ft(0x24)),
        "write_time": filetime_iso8601(ft(0x2c)),
        "creation_filetime": ft(0x1c),
        "access_filetime": ft(0x24),
        "write_filetime": ft(0x2c),
        "target_size": g(0x34)?,
        "icon_index": r.u32_le(0x38).map(|v| v as i32),
        "show_command": show,
        "show_command_name": show_command(show),
        "hotkey": hotkey_text(hotkey),
    });
    let link_flags: Vec<&'static str> = FLAG_NAMES.iter().filter(|(b, _)| flags & b != 0).map(|(_, n)| *n).collect();
    let unicode = flags & (1 << 7) != 0;
    let mut out = Shortcut {
        header,
        link_flags,
        id_list: None,
        link_info: None,
        strings: json!({}),
        extra_blocks: Vec::new(),
        tracker: None,
        property_stores: Vec::new(),
        notes: Vec::new(),
        complete: true,
        stopped_at: None,
        bytes_parsed: 0x4c,
    };
    let mut at = 0x4cusize;
    let stop = |out: &mut Shortcut, at: usize, why: String| {
        out.complete = false;
        out.stopped_at = Some(at);
        out.notes.push(format!("{why} (at offset {at:#x})"));
    };

    // Target id list.
    if flags & 1 != 0 {
        let Some(size) = r.u16_le(at).map(usize::from) else {
            stop(&mut out, at, "the target id list size is missing".into());
            return Ok(out);
        };
        let end = at + 2 + size;
        if end > data.len() {
            stop(&mut out, at, "the target id list runs past the end of the file".into());
            return Ok(out);
        }
        let mut items = Vec::new();
        let mut p = at + 2;
        let mut truncated = false;
        while p + 2 <= end {
            let Some(isz) = r.u16_le(p).map(usize::from) else { break };
            if isz == 0 {
                break;
            }
            if isz < 2 || p + isz > end {
                out.notes.push(format!("an id-list item at {p:#x} has an invalid size {isz}"));
                break;
            }
            if items.len() >= MAX_ID_ITEMS {
                truncated = true;
                break;
            }
            items.push(id_item(&data[p + 2..p + isz], p));
            p += isz;
        }
        out.id_list = Some(json!({"offset": at, "size": size, "items": items, "truncated": truncated}));
        at = end;
        out.bytes_parsed = at;
    }

    // Link info.
    if flags & 2 != 0 && flags & (1 << 8) == 0 {
        let Some(size) = r.u32_le(at).map(|v| v as usize) else {
            stop(&mut out, at, "the link info size is missing".into());
            return Ok(out);
        };
        if size < 0x1c || at + size > data.len() {
            stop(&mut out, at, format!("the link info size {size} is invalid"));
            return Ok(out);
        }
        out.link_info = Some(link_info(&data[at..at + size]));
        at += size;
        out.bytes_parsed = at;
    }

    // String data.
    let mut strings = serde_json::Map::new();
    for (bit, name) in [(2u32, "name"), (3, "relative_path"), (4, "working_dir"), (5, "arguments"), (6, "icon_location")] {
        if flags & (1 << bit) == 0 {
            continue;
        }
        let Some(count) = r.u16_le(at).map(usize::from) else {
            stop(&mut out, at, format!("the {name} string is missing"));
            out.strings = Value::Object(strings);
            return Ok(out);
        };
        let bytes = if unicode { count * 2 } else { count };
        let cut = bytes > MAX_STRING_BYTES;
        let Some(raw) = r.slice(at + 2, bytes) else {
            stop(&mut out, at, format!("the {name} string runs past the end of the file"));
            out.strings = Value::Object(strings);
            return Ok(out);
        };
        let shown = &raw[..raw.len().min(MAX_STRING_BYTES)];
        let text = if unicode { utf16(shown) } else { ansi(shown) };
        strings.insert(name.into(), json!({"value": text, "characters": count, "truncated": cut}));
        at += 2 + bytes;
        out.bytes_parsed = at;
    }
    out.strings = Value::Object(strings);

    // Extra data blocks.
    let mut n = 0usize;
    loop {
        let Some(size) = r.u32_le(at) else {
            if at < data.len() {
                out.notes.push(format!("{} trailing byte(s) after the last block are shorter than a block header", data.len() - at));
            }
            break;
        };
        if size < 4 {
            at += 4;
            out.bytes_parsed = at;
            if at < data.len() {
                out.notes.push(format!("{} byte(s) follow the terminal block", data.len() - at));
            }
            break;
        }
        let size = size as usize;
        if size < 8 || at + size > data.len() {
            stop(&mut out, at, format!("an extra data block declares size {size} that does not fit"));
            break;
        }
        if n >= MAX_EXTRA_BLOCKS {
            stop(&mut out, at, format!("more than {MAX_EXTRA_BLOCKS} extra data blocks; the rest were not read"));
            break;
        }
        n += 1;
        let sig = r.u32_le(at + 4).unwrap_or(0);
        let body = &data[at + 8..at + size];
        out.extra_blocks.push(extra_block(sig, body, at, size, &mut out.tracker, &mut out.property_stores));
        at += size;
        out.bytes_parsed = at;
    }
    derive_notes(&mut out, flags);
    Ok(out)
}

fn id_item(b: &[u8], offset: usize) -> Value {
    let class = b.first().copied().unwrap_or(0);
    let kind = match class & 0x7f {
        0x1f => "root folder (shell class id)",
        0x2f => "drive",
        0x30..=0x3f => match class & 0x03 {
            1 => "folder",
            2 => "file",
            _ => "file system entry",
        },
        0x40..=0x4f => "network location",
        0x61 => "uniform resource locator",
        _ => "other",
    };
    let mut v = json!({"offset": offset, "size": b.len() + 2, "class": format!("{class:#04x}"), "kind": kind});
    if class & 0x7f == 0x1f
        && let Some(g) = b.get(2..18).and_then(guid_text)
        && let Some(m) = v.as_object_mut()
    {
        m.insert("class_id".into(), json!(g));
    }
    if class & 0x7f == 0x2f
        && let Some(m) = v.as_object_mut()
    {
        m.insert("name".into(), json!(ansi(b.get(1..).unwrap_or(&[]))));
    }
    if matches!(class & 0x7f, 0x30..=0x3f) && b.len() > 12 {
        // Best effort: file size at +2, short name at +12 (ASCII, NUL-terminated).
        if let Some(m) = v.as_object_mut() {
            m.insert("short_name".into(), json!(ansi(&b[12..])));
            m.insert("file_size".into(), json!(u32::from_le_bytes([b[2], b[3], b[4], b[5]])));
        }
    }
    v
}

fn link_info(b: &[u8]) -> Value {
    let r = Reader::new(b);
    let header_size = r.u32_le(4).unwrap_or(0) as usize;
    let flags = r.u32_le(8).unwrap_or(0);
    let off = |o: usize| r.u32_le(o).map(|v| v as usize).filter(|v| *v != 0 && *v < b.len());
    let mut m = serde_json::Map::new();
    m.insert("flags".into(), json!(format!("{flags:#x}")));
    if flags & 1 != 0
        && let Some(v) = off(0x0c)
    {
        let vid = &b[v..];
        let vr = Reader::new(vid);
        let label_off = vr.u32_le(0x0c).map(|x| x as usize).unwrap_or(0);
        let label = if label_off == 0x14 {
            vr.u32_le(0x10).map(|x| x as usize).and_then(|u| vid.get(u..)).map(utf16)
        } else {
            vid.get(label_off..).filter(|_| label_off != 0).map(ansi)
        };
        m.insert(
            "volume".into(),
            json!({
                "drive_type": drive_type(vr.u32_le(4).unwrap_or(0)),
                "drive_serial": vr.u32_le(8).map(|s| format!("{:04X}-{:04X}", s >> 16, s & 0xffff)),
                "label": label,
            }),
        );
        let base = if header_size >= 0x24 { off(0x1c).map(|o| utf16(&b[o..])) } else { None };
        m.insert("local_base_path".into(), json!(base.or_else(|| off(0x10).map(|o| ansi(&b[o..])))));
    }
    if flags & 2 != 0
        && let Some(n) = off(0x14)
    {
        let nb = &b[n..];
        let nr = Reader::new(nb);
        let net_off = nr.u32_le(8).map(|x| x as usize).unwrap_or(0);
        let dev_off = nr.u32_le(12).map(|x| x as usize).unwrap_or(0);
        let unicode_names = net_off > 0x14;
        let net =
            if unicode_names { nr.u32_le(0x14).and_then(|u| nb.get(u as usize..)).map(utf16) } else { nb.get(net_off..).filter(|_| net_off != 0).map(ansi) };
        let dev = if unicode_names {
            nr.u32_le(0x18).and_then(|u| nb.get(u as usize..)).map(utf16).filter(|s| !s.is_empty())
        } else {
            nb.get(dev_off..).filter(|_| dev_off != 0).map(ansi)
        };
        m.insert("network".into(), json!({"share_name": net, "device_name": dev, "provider_type": nr.u32_le(16).map(|v| format!("{v:#x}"))}));
    }
    let suffix = if header_size >= 0x24 { off(0x20).map(|o| utf16(&b[o..])) } else { None };
    m.insert("common_path_suffix".into(), json!(suffix.or_else(|| off(0x18).map(|o| ansi(&b[o..])))));
    Value::Object(m)
}

fn extra_block(sig: u32, body: &[u8], at: usize, size: usize, tracker: &mut Option<Value>, stores: &mut Vec<Value>) -> Value {
    let name = match sig {
        0xA000_0001 => "environment variable path",
        0xA000_0002 => "console properties",
        0xA000_0003 => "distributed link tracker",
        0xA000_0004 => "console code page",
        0xA000_0005 => "special folder",
        0xA000_0006 => "Darwin (installer) properties",
        0xA000_0007 => "icon environment path",
        0xA000_0008 => "shim layer",
        0xA000_0009 => "property store",
        0xA000_000B => "known folder",
        0xA000_000C => "shell item id list (Vista and later)",
        _ => "unknown",
    };
    let mut v = json!({"signature": format!("{sig:#010x}"), "name": name, "offset": at, "size": size});
    let put = |v: &mut Value, k: &str, x: Value| {
        if let Some(m) = v.as_object_mut() {
            m.insert(k.into(), x);
        }
    };
    match sig {
        0xA000_0001 | 0xA000_0007 if body.len() >= 260 => {
            put(&mut v, "target", json!(ansi(&body[..260])));
            if let Some(u) = body.get(260..780) {
                put(&mut v, "target_unicode", json!(utf16(u)));
            }
        }
        0xA000_0003 if body.len() >= 88 => {
            let r = Reader::new(body);
            let t = json!({
                "version": r.u32_le(4),
                "machine_id": body.get(8..24).map(ansi),
                "volume_id": body.get(24..40).and_then(guid_text),
                "file_id": body.get(40..56).and_then(guid_text),
                "birth_volume_id": body.get(56..72).and_then(guid_text),
                "birth_file_id": body.get(72..88).and_then(guid_text),
            });
            put(&mut v, "tracker", t.clone());
            *tracker = Some(t);
        }
        0xA000_000B if body.len() >= 16 => put(&mut v, "folder_id", json!(guid_text(body))),
        0xA000_0005 if body.len() >= 4 => put(&mut v, "folder_index", json!(u32::from_le_bytes([body[0], body[1], body[2], body[3]]))),
        0xA000_0009 => {
            let s = property_store(body);
            put(&mut v, "storages", json!(s.len()));
            stores.extend(s);
        }
        0xA000_0008 => put(&mut v, "layer_name", json!(utf16(body))),
        0xA000_0004 if body.len() >= 4 => put(&mut v, "code_page", json!(u32::from_le_bytes([body[0], body[1], body[2], body[3]]))),
        _ => {
            if !matches!(sig, 0xA000_0001..=0xA000_000C) {
                put(&mut v, "sha256_not_computed", json!(true));
                put(&mut v, "first_bytes", json!(body.iter().take(16).map(|b| format!("{b:02x}")).collect::<String>()));
            }
        }
    }
    v
}

/// Serialized property storages (MS-PROPSTORE): format id plus the ids and simple values.
fn property_store(b: &[u8]) -> Vec<Value> {
    let r = Reader::new(b);
    let mut out = Vec::new();
    let mut at = 0usize;
    while let Some(sz) = r.u32_le(at).map(|v| v as usize) {
        if sz < 24 || at + sz > b.len() {
            break;
        }
        if r.u32_le(at + 4) != Some(0x5350_5331) {
            break;
        }
        let fmt = b.get(at + 8..at + 24).and_then(guid_text);
        let named = fmt.as_deref() == Some("d5cdd505-2e9c-101b-9397-08002b2cf9ae");
        let mut props = Vec::new();
        let mut p = at + 24;
        let end = at + sz;
        while p + 4 <= end && props.len() < MAX_PROPERTIES {
            let Some(vsz) = r.u32_le(p).map(|v| v as usize) else { break };
            if vsz == 0 {
                break;
            }
            if vsz < 9 || p + vsz > end {
                break;
            }
            let (id, name, body_at) = if named {
                let nlen = r.u32_le(p + 4).unwrap_or(0) as usize;
                let nm = b.get(p + 9..p + 9 + nlen.min(512)).map(utf16);
                (None, nm, p + 9 + nlen)
            } else {
                (r.u32_le(p + 4), None, p + 9)
            };
            let ty = r.u16_le(body_at);
            let val = match ty {
                Some(0x1f) => r.u32_le(body_at + 4).and_then(|n| b.get(body_at + 8..body_at + 8 + (n as usize * 2).min(4096))).map(|s| json!(utf16(s))),
                Some(0x13) | Some(0x03) => r.u32_le(body_at + 4).map(|v| json!(v)),
                Some(0x0b) => r.u16_le(body_at + 4).map(|v| json!(v != 0)),
                _ => None,
            };
            props.push(json!({"id": id, "name": name, "type": ty.map(|t| format!("{t:#06x}")), "value": val}));
            p += vsz;
        }
        out.push(json!({"format_id": fmt, "properties": props}));
        at += sz;
    }
    out
}

fn derive_notes(out: &mut Shortcut, flags: u32) {
    let text = |k: &str| out.strings.get(k).and_then(|v| v.get("value")).and_then(Value::as_str).map(str::to_lowercase);
    let args = text("arguments");
    let mut targets: Vec<String> = Vec::new();
    if let Some(p) = out.link_info.as_ref().and_then(|li| li.get("local_base_path")).and_then(Value::as_str) {
        targets.push(p.to_lowercase());
    }
    for b in &out.extra_blocks {
        if let Some(t) = b.get("target_unicode").or_else(|| b.get("target")).and_then(Value::as_str) {
            targets.push(t.to_lowercase());
        }
    }
    if let Some(r) = text("relative_path") {
        targets.push(r);
    }
    let interpreters = ["cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe", "msiexec.exe"];
    for t in &targets {
        if let Some(i) =
            interpreters.iter().find(|i| t.ends_with(**i) || t.contains(&format!("\\{i}")) || t.contains(&format!("%{}", i.trim_end_matches(".exe"))))
        {
            out.notes.push(format!("The target is a command interpreter or script host ({i}); read the arguments before trusting this shortcut."));
            break;
        }
    }
    if let Some(a) = &args {
        if a.chars().count() > 260 {
            out.notes.push(format!("The arguments are long ({} characters), which is unusual for a hand-made shortcut.", a.chars().count()));
        }
        if a.contains("-enc") || a.contains("-encodedcommand") || a.contains("frombase64string") {
            out.notes.push("The arguments mention an encoded command.".into());
        }
    }
    if flags & (1 << 13) != 0 {
        out.notes.push("The shortcut asks to run as another user (RunAsUser).".into());
    }
    if out.tracker.is_some() {
        out.notes.push("A distributed link tracker block names the machine that created the shortcut.".into());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use craft_anything_testkit::shortcut;

    #[test]
    fn reads_target_arguments_times_and_tracker() {
        let s = parse(&shortcut::lnk()).unwrap();
        assert!(s.complete, "{:?}", s.notes);
        assert_eq!(s.strings["arguments"]["value"], "/c echo hi");
        assert_eq!(s.strings["working_dir"]["value"], "C:\\Work");
        let li = s.link_info.unwrap();
        assert_eq!(li["local_base_path"], "C:\\Windows\\System32\\cmd.exe");
        assert_eq!(li["volume"]["drive_type"], "fixed");
        assert!(s.header["write_time"].as_str().is_some());
        assert_eq!(s.tracker.unwrap()["machine_id"], "testhost");
        assert!(s.notes.iter().any(|n| n.contains("command interpreter")));
    }

    #[test]
    fn truncation_keeps_what_was_read_and_names_the_offset() {
        let full = shortcut::lnk();
        let cut = &full[..full.len() - 40];
        let s = parse(cut).unwrap();
        assert!(!s.complete && s.stopped_at.is_some());
        assert!(s.link_info.is_some());
        assert!(parse(&full[..30]).is_err());
    }
}
