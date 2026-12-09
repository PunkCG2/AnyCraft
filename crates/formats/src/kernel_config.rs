//! The build configuration a Linux kernel embeds (`IKCFG_ST` ... `IKCFG_ED` around a gzip stream),
//! and the version banner. Nothing is executed.

use crate::common::find_bytes;
use crate::firmware::{gzip_header, inflate};
use serde::Serialize;
use sha2::{Digest, Sha256};

const START: &[u8] = b"IKCFG_ST";
const END: &[u8] = b"IKCFG_ED";
/// Largest decompressed payload searched or kept.
const MAX_INFLATED: u64 = 256 << 20;
const MAX_CANDIDATES: usize = 64;

#[derive(Debug, Clone, Serialize)]
pub struct ConfigOption {
    pub name: String,
    /// `enabled` (=y), `module` (=m), `not_set`, or `value` for strings and numbers.
    pub state: &'static str,
    pub value: Option<String>,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct KernelConfig {
    pub banner: Option<String>,
    pub config_found: bool,
    /// The marker pair framed a gzip stream that inflated fully.
    pub config_complete: bool,
    /// `image` or `gzip_payload`.
    pub source: Option<&'static str>,
    pub marker_offset: Option<u64>,
    pub compressed_len: Option<u64>,
    pub config_sha256: Option<String>,
    pub header_lines: Vec<String>,
    pub options: Vec<ConfigOption>,
    pub issues: Vec<String>,
}

fn banner_in(d: &[u8]) -> Option<String> {
    let needle = b"Linux version ";
    let mut from = 0usize;
    while let Some(p) = d.get(from..).and_then(|s| find_bytes(s, needle, s.len())) {
        let at = from + p;
        let rest = d.get(at..)?;
        let end = rest.iter().take(512).position(|&b| b == 0 || b == b'\n').unwrap_or(rest.len().min(512));
        if rest.get(needle.len()).is_some_and(u8::is_ascii_digit) {
            return Some(String::from_utf8_lossy(rest.get(..end)?).into_owned());
        }
        from = at + needle.len();
    }
    None
}

fn parse_options(text: &str, out: &mut KernelConfig) {
    for line in text.lines() {
        let line = line.trim();
        if let Some(name) = line.strip_prefix("# CONFIG_").and_then(|r| r.strip_suffix(" is not set")) {
            out.options.push(ConfigOption { name: format!("CONFIG_{name}"), state: "not_set", value: None });
            continue;
        }
        if line.starts_with('#') {
            if out.header_lines.len() < 8 {
                out.header_lines.push(line.to_string());
            }
            continue;
        }
        if let Some((k, v)) = line.split_once('=')
            && k.starts_with("CONFIG_")
        {
            let (state, value) = match v {
                "y" => ("enabled", None),
                "m" => ("module", None),
                other => ("value", Some(other.trim_matches('"').to_string())),
            };
            out.options.push(ConfigOption { name: k.to_string(), state, value });
        }
    }
}

/// Try the marker pair in `d`; true when a complete configuration was read into `out`.
fn try_markers(d: &[u8], source: &'static str, out: &mut KernelConfig) -> bool {
    let mut from = 0usize;
    while let Some(p) = d.get(from..).and_then(|s| find_bytes(s, START, s.len())) {
        let at = from + p;
        from = at + START.len();
        let rest = d.get(at + START.len()..).unwrap_or(&[]);
        out.config_found = true;
        out.marker_offset = Some(at as u64);
        out.source = Some(source);
        let Some(h) = gzip_header(rest) else {
            out.issues.push("the start marker is not followed by a gzip header".into());
            continue;
        };
        let Some(end_rel) = find_bytes(rest, END, rest.len()) else {
            out.issues.push("the start marker has no end marker after it (the image may be cut short)".into());
            continue;
        };
        let stream = rest.get(h.header_len..end_rel).unwrap_or(&[]);
        match inflate(stream, false, MAX_INFLATED, true) {
            Ok(i) => {
                let text = i.data.unwrap_or_default();
                out.compressed_len = Some(end_rel as u64);
                out.config_sha256 = Some(crate::elf_static::hex_of(&Sha256::digest(&text)));
                parse_options(&String::from_utf8_lossy(&text), out);
                out.config_complete = true;
                return true;
            }
            Err(e) => out.issues.push(format!("the framed gzip stream could not be inflated ({e})")),
        }
    }
    false
}

/// Find the embedded configuration and banner in a kernel image or module.
pub fn kernel_config(data: &[u8]) -> KernelConfig {
    let mut out = KernelConfig { banner: banner_in(data), ..Default::default() };
    if try_markers(data, "image", &mut out) || out.config_found {
        return out;
    }
    // Compressed images (bzImage and friends) keep the kernel inside a gzip payload.
    let mut tried = 0usize;
    let mut from = 0usize;
    while tried < MAX_CANDIDATES {
        let Some(p) = data.get(from..).and_then(|s| find_bytes(s, &[0x1f, 0x8b, 0x08], s.len())) else { break };
        let at = from + p;
        from = at + 3;
        let Some(h) = data.get(at..).and_then(gzip_header) else { continue };
        tried += 1;
        let Some(stream) = data.get(at + h.header_len..) else { continue };
        if let Ok(i) = inflate(stream, false, MAX_INFLATED, true) {
            let inner = i.data.unwrap_or_default();
            if out.banner.is_none() {
                out.banner = banner_in(&inner);
            }
            if try_markers(&inner, "gzip_payload", &mut out) {
                out.marker_offset = Some(at as u64);
                return out;
            }
            if out.config_found {
                return out;
            }
        }
    }
    out.issues.push(format!(
        "no embedded configuration was found; {tried} gzip payload(s) were searched. This is an observation about this image only: the kernel may have been built without IKCONFIG, or hold it in a module."
    ));
    out
}
