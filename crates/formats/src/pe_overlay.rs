//! The overlay of a PE file: the bytes after the image the section table describes.
//!
//! The image ends at the larger of `SizeOfHeaders` and each section's raw pointer plus raw size;
//! a section with no raw data (uninitialised data) does not extend it. Layouts follow the public
//! PE/COFF specification. Nothing here runs a packer, unpacks an installer or checks a signature.

use crate::{FormatError, entropy};
use serde::Serialize;
use sha2::{Digest, Sha256};

/// Entropy is measured on at most this many bytes from the start of a part, so the figure does not
/// depend on how big the part is.
pub const ENTROPY_SAMPLE_BYTES: usize = 64 * 1024;

/// Index of the security (Authenticode) data directory. Its "address" is a file offset.
const SECURITY_DIR: usize = 4;

/// A run of bytes in the file with the facts we report about it.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct OverlayPart {
    pub offset: u64,
    pub size: u64,
    pub sha256: String,
    /// Bits per byte of the first [`ENTROPY_SAMPLE_BYTES`] bytes.
    pub entropy: f64,
    pub entropy_sample_bytes: usize,
    /// Hex of the first 16 bytes.
    pub first_bytes: String,
    /// What the start of the part looks like, from a fixed list of markers.
    pub format_guess: &'static str,
}

/// The security directory, when it lies inside the overlay.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct CertificateRange {
    pub offset: u64,
    pub size: u64,
    pub sha256: String,
    pub ends_at_file_end: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct PeOverlay {
    pub file_size: u64,
    pub image_end: u64,
    pub present: bool,
    /// The whole overlay (including a certificate table inside it).
    pub overlay: Option<OverlayPart>,
    /// The security directory when it lies inside the overlay.
    pub certificate_table: Option<CertificateRange>,
    /// The overlay without the certificate table: what comes before it and after it.
    pub data_before_certificate: Option<OverlayPart>,
    pub data_after_certificate: Option<OverlayPart>,
    /// The security directory lies elsewhere (inside the image, or past the end of the file).
    pub certificate_outside_overlay: Option<(u64, u64)>,
    pub warnings: Vec<String>,
}

fn hex(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        s.push_str(&format!("{x:02x}"));
    }
    s
}

/// Name the format a run of bytes starts like, from fixed markers. `unknown` when none matches.
pub fn guess_format(b: &[u8]) -> &'static str {
    let at = |o: usize, m: &[u8]| b.get(o..o + m.len()) == Some(m);
    if at(0, b"PK\x03\x04") || at(0, b"PK\x05\x06") {
        "zip"
    } else if at(0, b"7z\xbc\xaf\x27\x1c") {
        "7z"
    } else if at(0, b"MSCF") {
        "cab"
    } else if at(0, b"Rar!\x1a\x07") {
        "rar"
    } else if at(0, b"\x1f\x8b") {
        "gzip"
    } else if at(0, b"\xfd7zXZ\0") {
        "xz"
    } else if at(0, b"BZh") {
        "bzip2"
    } else if at(4, b"\xef\xbe\xad\xdeNullsoftInst") {
        "nsis"
    } else if at(4, b"\x00\x02\x02\x00") {
        // A signature table entry: length, revision 0x0200, type 2 (PKCS#7 signed data).
        "win-certificate-table"
    } else if at(0, b"rDlPtS") {
        "inno-setup"
    } else if at(0, b"MZ") {
        "pe-or-dos-executable"
    } else if at(0, b"\x7fELF") {
        "elf"
    } else if at(0, b"%PDF") {
        "pdf"
    } else if at(0, b"\x30\x82") {
        "der-sequence"
    } else {
        "unknown"
    }
}

fn part(data: &[u8], offset: u64, size: u64) -> Option<OverlayPart> {
    let start = usize::try_from(offset).ok()?;
    let end = usize::try_from(offset.checked_add(size)?).ok()?;
    let body = data.get(start..end)?;
    let sample = body.get(..ENTROPY_SAMPLE_BYTES.min(body.len())).unwrap_or(&[]);
    let e = (f64::from(entropy(sample)) * 1000.0).round() / 1000.0;
    Some(OverlayPart {
        offset,
        size,
        sha256: hex(&Sha256::digest(body)),
        entropy: e,
        entropy_sample_bytes: sample.len(),
        first_bytes: hex(body.get(..16.min(body.len())).unwrap_or(&[])),
        format_guess: guess_format(body),
    })
}

/// Find the overlay of a PE file.
pub fn pe_overlay(data: &[u8]) -> Result<PeOverlay, FormatError> {
    let h = crate::pe::headers(data)?;
    let file_size = data.len() as u64;
    let mut warnings = Vec::new();
    let mut image_end = u64::from(h.size_of_headers);
    for s in &h.sections {
        if s.raw_size == 0 {
            continue;
        }
        let end = u64::from(s.raw_offset) + u64::from(s.raw_size);
        image_end = image_end.max(end);
    }
    if image_end > file_size {
        warnings.push(format!(
            "the section table says the image ends at byte {image_end}, but the file has {file_size} bytes; the image is cut short and there is no overlay"
        ));
    }
    let present = file_size > image_end;
    let mut out = PeOverlay {
        file_size,
        image_end,
        present,
        overlay: None,
        certificate_table: None,
        data_before_certificate: None,
        data_after_certificate: None,
        certificate_outside_overlay: None,
        warnings,
    };
    let cert = h.dir(SECURITY_DIR).map(|(o, s)| (u64::from(o), u64::from(s)));
    if !present {
        out.certificate_outside_overlay = cert;
        return Ok(out);
    }
    let size = file_size - image_end;
    out.overlay = part(data, image_end, size);
    match cert {
        Some((o, s)) if o >= image_end && o.checked_add(s).is_some_and(|e| e <= file_size) => {
            out.certificate_table = part(data, o, s).map(|p| CertificateRange { offset: o, size: s, sha256: p.sha256, ends_at_file_end: o + s == file_size });
            if o > image_end {
                out.data_before_certificate = part(data, image_end, o - image_end);
            }
            if o + s < file_size {
                out.data_after_certificate = part(data, o + s, file_size - (o + s));
            }
        }
        Some(c) => out.certificate_outside_overlay = Some(c),
        None => {}
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A minimal PE32+ with one section of `raw` bytes at 0x200 and an optional security
    /// directory; the file is padded to the image end and then `tail` is appended.
    fn pe(raw: u32, bss: bool, security: Option<(u32, u32)>, tail: &[u8]) -> Vec<u8> {
        let mut b = vec![0u8; 0x200];
        b[0] = b'M';
        b[1] = b'Z';
        b[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        b[0x80..0x84].copy_from_slice(b"PE\0\0");
        b[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
        let nsec: u16 = if bss { 2 } else { 1 };
        b[0x86..0x88].copy_from_slice(&nsec.to_le_bytes());
        b[0x94..0x96].copy_from_slice(&240u16.to_le_bytes());
        let o = 0x98;
        b[o..o + 2].copy_from_slice(&0x20bu16.to_le_bytes());
        b[o + 24..o + 32].copy_from_slice(&0x1_4000_0000u64.to_le_bytes());
        b[o + 60..o + 64].copy_from_slice(&0x200u32.to_le_bytes());
        b[o + 108..o + 112].copy_from_slice(&16u32.to_le_bytes());
        if let Some((off, size)) = security {
            b[o + 112 + 32..o + 112 + 36].copy_from_slice(&off.to_le_bytes());
            b[o + 112 + 36..o + 112 + 40].copy_from_slice(&size.to_le_bytes());
        }
        let mut sec = 0x98 + 240;
        let mut add = |name: &[u8], vsize: u32, rva: u32, rsize: u32, roff: u32| {
            b[sec..sec + name.len()].copy_from_slice(name);
            b[sec + 8..sec + 12].copy_from_slice(&vsize.to_le_bytes());
            b[sec + 12..sec + 16].copy_from_slice(&rva.to_le_bytes());
            b[sec + 16..sec + 20].copy_from_slice(&rsize.to_le_bytes());
            b[sec + 20..sec + 24].copy_from_slice(&roff.to_le_bytes());
            sec += 40;
        };
        add(b".text", raw, 0x1000, raw, 0x200);
        if bss {
            // Uninitialised data: a raw pointer far past the end but no raw size.
            add(b".bss", 0x1000, 0x2000, 0, 0x9000);
        }
        b.resize(0x200 + raw as usize, 0x90);
        b.extend_from_slice(tail);
        b
    }

    #[test]
    fn overlay_starts_where_the_image_ends_and_ignores_uninitialised_sections() {
        let plain = pe(0x200, false, None, &[]);
        let r = pe_overlay(&plain).unwrap();
        assert!(!r.present);
        assert!(r.overlay.is_none());
        let with_tail = pe(0x200, true, None, b"PK\x03\x04hello world, a zip start");
        let r = pe_overlay(&with_tail).unwrap();
        assert!(r.present);
        let o = r.overlay.unwrap();
        assert_eq!(o.offset, r.image_end);
        assert_eq!(o.offset + o.size, with_tail.len() as u64);
        assert_eq!(o.format_guess, "zip");
        assert!(o.entropy < 8.0);
    }

    #[test]
    fn certificate_inside_the_overlay_is_split_out() {
        let mut tail = b"7z\xbc\xaf\x27\x1c payload".to_vec();
        let cert_off = 0x400 + tail.len() as u32;
        tail.extend_from_slice(&[0xab; 24]);
        let data = pe(0x200, false, Some((cert_off, 24)), &tail);
        let r = pe_overlay(&data).unwrap();
        let c = r.certificate_table.unwrap();
        assert_eq!(c.offset, u64::from(cert_off));
        assert!(c.ends_at_file_end);
        let before = r.data_before_certificate.unwrap();
        assert_eq!(before.offset, r.image_end);
        assert_eq!(before.offset + before.size, c.offset);
        assert_eq!(before.format_guess, "7z");
        assert!(r.data_after_certificate.is_none());
    }

    #[test]
    fn certificate_past_the_file_is_reported_outside_the_overlay() {
        let data = pe(0x200, false, Some((0x10_0000, 64)), b"tail bytes of an overlay");
        let r = pe_overlay(&data).unwrap();
        assert!(r.certificate_table.is_none());
        assert_eq!(r.certificate_outside_overlay, Some((0x10_0000, 64)));
        assert!(r.overlay.is_some());
    }

    #[test]
    fn truncated_image_has_no_overlay_and_says_so() {
        let mut data = pe(0x200, false, None, &[]);
        data.truncate(0x300);
        let r = pe_overlay(&data).unwrap();
        assert!(!r.present);
        assert!(!r.warnings.is_empty());
    }

    #[test]
    fn non_pe_input_is_refused() {
        assert!(pe_overlay(b"not a pe file at all").is_err());
    }
}
