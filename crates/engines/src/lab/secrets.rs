//! Finding declared secrets in files that are about to be published, whatever the encoding.
//!
//! A secret is looked for as it is, base64 (standard and URL alphabet, at every alignment so a
//! secret inside a longer encoded blob is found), hex (both cases), percent-encoded, and UTF-16 in
//! both byte orders. A hit names the file, the secret's handle and the encoding, never the value.

use base64::Engine as _;
use serde::Serialize;

/// A declared secret: the handle it is known by, and its value (never printed or logged).
pub struct Secret {
    pub handle: String,
    value: Vec<u8>,
}

impl Secret {
    /// `None` for an empty value.
    pub fn new(handle: impl Into<String>, value: &[u8]) -> Option<Secret> {
        (!value.is_empty()).then(|| Secret { handle: handle.into(), value: value.to_vec() })
    }
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Secret").field("handle", &self.handle).finish_non_exhaustive()
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        // Best effort: overwrite before the memory is freed.
        self.value.fill(0);
    }
}

/// One place a secret was found.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Leak {
    pub file: String,
    pub handle: String,
    pub encoding: &'static str,
}

fn base64_forms(v: &[u8]) -> Vec<Vec<u8>> {
    let mut forms = Vec::new();
    for offset in 0..3usize {
        let mut data = vec![0u8; offset];
        data.extend_from_slice(v);
        let enc = base64::engine::general_purpose::STANDARD_NO_PAD.encode(&data);
        let skip = [0usize, 2, 3][offset];
        let rem = data.len() % 3;
        let drop_end = usize::from(rem != 0);
        let b = enc.as_bytes();
        let end = b.len().saturating_sub(drop_end);
        if let Some(mid) = b.get(skip..end).filter(|m| m.len() >= 4) {
            forms.push(mid.to_vec());
            forms.push(
                mid.iter()
                    .map(|c| match c {
                        b'+' => b'-',
                        b'/' => b'_',
                        o => *o,
                    })
                    .collect(),
            );
        }
    }
    forms
}

fn percent(v: &[u8], upper: bool) -> Vec<u8> {
    let mut out = Vec::new();
    for &b in v {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b);
        } else {
            let s = if upper { format!("%{b:02X}") } else { format!("%{b:02x}") };
            out.extend_from_slice(s.as_bytes());
        }
    }
    out
}

fn utf16(v: &[u8], big: bool) -> Option<Vec<u8>> {
    let s = std::str::from_utf8(v).ok()?;
    let mut out = Vec::new();
    for u in s.encode_utf16() {
        out.extend_from_slice(&if big { u.to_be_bytes() } else { u.to_le_bytes() });
    }
    Some(out)
}

fn needles(v: &[u8]) -> Vec<(&'static str, Vec<u8>)> {
    let mut n: Vec<(&'static str, Vec<u8>)> = vec![("raw", v.to_vec())];
    for f in base64_forms(v) {
        n.push(("base64", f));
    }
    n.push(("hex", hex::encode(v).into_bytes()));
    n.push(("hex", hex::encode_upper(v).into_bytes()));
    n.push(("url_encoded", percent(v, true)));
    n.push(("url_encoded", percent(v, false)));
    if let Some(x) = utf16(v, false) {
        n.push(("utf16le", x));
    }
    if let Some(x) = utf16(v, true) {
        n.push(("utf16be", x));
    }
    n
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && hay.windows(needle.len()).any(|w| w == needle)
}

/// Every secret found in any of `files` (path, content). A path's own name is scanned too.
pub fn scan(files: &[(String, Vec<u8>)], secrets: &[Secret]) -> Vec<Leak> {
    let mut leaks = Vec::new();
    for s in secrets {
        let n = needles(&s.value);
        for (path, bytes) in files {
            let hit = n.iter().find(|(_, needle)| contains(bytes, needle) || contains(path.as_bytes(), needle));
            if let Some((encoding, _)) = hit {
                leaks.push(Leak { file: path.clone(), handle: s.handle.clone(), encoding });
            }
        }
    }
    leaks
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &[u8] = b"s3cr3t-Passw0rd!";

    fn found(content: &[u8]) -> Option<&'static str> {
        let s = Secret::new("login", SECRET).unwrap();
        scan(&[("f.txt".to_string(), content.to_vec())], &[s]).first().map(|l| l.encoding)
    }

    #[test]
    fn a_secret_is_found_in_every_encoding_and_alignment() {
        assert_eq!(found(b"x s3cr3t-Passw0rd! y"), Some("raw"));
        let b64 = base64::engine::general_purpose::STANDARD;
        for pad in 0..3 {
            let mut d = vec![b'a'; pad];
            d.extend_from_slice(SECRET);
            d.extend_from_slice(b"tail");
            let blob = format!("token={}", b64.encode(&d));
            assert_eq!(found(blob.as_bytes()), Some("base64"), "alignment {pad}");
        }
        assert_eq!(found(hex::encode(SECRET).as_bytes()), Some("hex"));
        assert_eq!(found(hex::encode_upper(SECRET).as_bytes()), Some("hex"));
        assert_eq!(found(b"pw=s3cr3t-Passw0rd%21"), Some("url_encoded"));
        let le: Vec<u8> = std::str::from_utf8(SECRET).unwrap().encode_utf16().flat_map(u16::to_le_bytes).collect();
        let be: Vec<u8> = std::str::from_utf8(SECRET).unwrap().encode_utf16().flat_map(u16::to_be_bytes).collect();
        assert_eq!(found(&le), Some("utf16le"));
        assert_eq!(found(&be), Some("utf16be"));
        assert_eq!(found(b"nothing here"), None);
    }

    #[test]
    fn a_hit_names_the_file_and_handle_but_never_the_value() {
        let s = Secret::new("login", SECRET).unwrap();
        let leaks = scan(&[("a/b.cfg".to_string(), SECRET.to_vec())], &[s]);
        let text = format!("{leaks:?}");
        assert!(text.contains("a/b.cfg") && text.contains("login"));
        assert!(!text.contains("Passw0rd"));
        assert!(!format!("{:?}", Secret::new("h", SECRET).unwrap()).contains("Passw0rd"));
    }
}
