//! What a picture file or an ICC colour profile is, read from public format specifications
//! (PNG, JPEG/JFIF, GIF89a, BMP, WebP, ICO, and the ICC profile header). Header reads only:
//! nothing here decodes pixels. Every read is bounds-checked and never panics.

use crate::bytes::Reader;
use serde::Serialize;

/// Most JPEG marker segments walked while looking for the frame header.
const MAX_JPEG_SEGMENTS: usize = 512;

/// A picture's header facts. `None` fields were not stated or could not be read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ImageInfo {
    /// `png`, `jpeg`, `gif`, `bmp`, `webp` or `ico`.
    pub format: &'static str,
    pub width: Option<u32>,
    pub height: Option<u32>,
    /// Bits per colour channel, or per pixel for BMP and ICO (see `bit_depth_unit`).
    pub bit_depth: Option<u32>,
    /// What the file adds: `JFIF`, `Exif`, `lossy`, `lossless`, `animated`, `N images`…
    pub notes: Vec<String>,
}

fn info(format: &'static str, width: Option<u32>, height: Option<u32>) -> ImageInfo {
    ImageInfo { format, width, height, bit_depth: None, notes: Vec::new() }
}

/// Read a still picture's header. `None` when the bytes are none of PNG, JPEG, GIF, BMP, WebP or
/// ICO (or are too short to tell).
pub fn image_info(data: &[u8]) -> Option<ImageInfo> {
    let r = Reader::new(data);
    if r.slice(0, 8) == Some(b"\x89PNG\r\n\x1a\n") {
        return png(&r);
    }
    if r.slice(0, 3) == Some(&[0xff, 0xd8, 0xff]) {
        return jpeg(&r);
    }
    if matches!(r.slice(0, 6), Some(b"GIF87a" | b"GIF89a")) {
        return Some(info("gif", r.u16_le(6).map(u32::from), r.u16_le(8).map(u32::from)));
    }
    if r.slice(0, 2) == Some(b"BM") {
        return bmp(&r);
    }
    if r.slice(0, 4) == Some(b"RIFF") && r.slice(8, 4) == Some(b"WEBP") {
        return webp(&r);
    }
    if r.slice(0, 4) == Some(&[0, 0, 1, 0]) {
        return ico(&r);
    }
    None
}

fn png(r: &Reader<'_>) -> Option<ImageInfo> {
    if r.slice(12, 4) != Some(b"IHDR") {
        return None;
    }
    let mut i = info("png", r.u32_be(16), r.u32_be(20));
    i.bit_depth = r.u8(24).map(u32::from);
    let colour = match r.u8(25)? {
        0 => "greyscale",
        2 => "RGB",
        3 => "palette",
        4 => "greyscale with alpha",
        6 => "RGBA",
        _ => return None,
    };
    i.notes.push(colour.into());
    Some(i)
}

fn jpeg(r: &Reader<'_>) -> Option<ImageInfo> {
    let mut i = info("jpeg", None, None);
    let mut pos = 2usize;
    for _ in 0..MAX_JPEG_SEGMENTS {
        // Skip fill bytes, then read the marker.
        while r.u8(pos) == Some(0xff) && r.u8(pos + 1) == Some(0xff) {
            pos += 1;
        }
        if r.u8(pos)? != 0xff {
            return Some(i);
        }
        let marker = r.u8(pos + 1)?;
        // Standalone markers have no length: TEM, RSTn, SOI.
        if marker == 0x01 || (0xd0..=0xd8).contains(&marker) {
            pos += 2;
            continue;
        }
        if marker == 0xd9 || marker == 0xda {
            // End of image, or start of the entropy-coded data: no frame header came first.
            return Some(i);
        }
        let len = usize::from(r.u16_be(pos + 2)?);
        if len < 2 {
            return Some(i);
        }
        let body = pos + 4;
        match marker {
            0xe0 if r.slice(body, 5) == Some(b"JFIF\0") => i.notes.push("JFIF".into()),
            0xe1 if r.slice(body, 6) == Some(b"Exif\0\0") => i.notes.push("Exif".into()),
            // Frame headers (SOFn), except DHT (c4), JPG (c8) and DAC (cc).
            0xc0..=0xcf if !matches!(marker, 0xc4 | 0xc8 | 0xcc) => {
                i.bit_depth = r.u8(body).map(u32::from);
                i.height = r.u16_be(body + 1).map(u32::from);
                i.width = r.u16_be(body + 3).map(u32::from);
                let kind = match marker {
                    0xc0 => "baseline",
                    0xc1 => "extended sequential",
                    0xc2 => "progressive",
                    0xc3 => "lossless",
                    _ => "arithmetic-coded",
                };
                i.notes.push(kind.into());
                return Some(i);
            }
            _ => {}
        }
        pos = pos.checked_add(2)?.checked_add(len)?;
    }
    Some(i)
}

fn bmp(r: &Reader<'_>) -> Option<ImageInfo> {
    let dib = r.u32_le(14)?;
    let mut i = match dib {
        12 => {
            let mut i = info("bmp", r.u16_le(18).map(u32::from), r.u16_le(20).map(u32::from));
            i.bit_depth = r.u16_le(24).map(u32::from);
            i
        }
        40 | 52 | 56 | 64 | 108 | 124 => {
            let height = r.u32_le(22).map(|h| (h as i32).unsigned_abs());
            let mut i = info("bmp", r.u32_le(18).map(|w| (w as i32).unsigned_abs()), height);
            i.bit_depth = r.u16_le(28).map(u32::from);
            i
        }
        _ => return None,
    };
    i.notes.push("bit_depth is bits per pixel".into());
    Some(i)
}

fn webp(r: &Reader<'_>) -> Option<ImageInfo> {
    let chunk = r.slice(12, 4)?;
    let body = 20usize;
    let mut i = info("webp", None, None);
    match chunk {
        b"VP8 " => {
            if r.slice(body + 3, 3) != Some(&[0x9d, 0x01, 0x2a]) {
                return None;
            }
            i.width = r.u16_le(body + 6).map(|v| u32::from(v & 0x3fff));
            i.height = r.u16_le(body + 8).map(|v| u32::from(v & 0x3fff));
            i.notes.push("lossy".into());
        }
        b"VP8L" => {
            if r.u8(body)? != 0x2f {
                return None;
            }
            let bits = r.u32_le(body + 1)?;
            i.width = Some((bits & 0x3fff) + 1);
            i.height = Some(((bits >> 14) & 0x3fff) + 1);
            i.notes.push("lossless".into());
        }
        b"VP8X" => {
            let flags = r.u8(body)?;
            let le24 = |o: usize| Some(u32::from(r.u8(o)?) | u32::from(r.u8(o + 1)?) << 8 | u32::from(r.u8(o + 2)?) << 16);
            i.width = le24(body + 4)?.checked_add(1);
            i.height = le24(body + 7)?.checked_add(1);
            if flags & 0x02 != 0 {
                i.notes.push("animated".into());
            }
            if flags & 0x10 != 0 {
                i.notes.push("has transparency".into());
            }
        }
        _ => return None,
    }
    Some(i)
}

fn ico(r: &Reader<'_>) -> Option<ImageInfo> {
    let count = usize::from(r.u16_le(4)?);
    if count == 0 || count > 256 {
        return None;
    }
    // Each 16-byte entry must point inside the file, or this is not an icon.
    let mut largest = (0u32, 0u32);
    for n in 0..count {
        let e = 6 + n * 16;
        let w = r.u8(e).map(|v| if v == 0 { 256 } else { u32::from(v) })?;
        let h = r.u8(e + 1).map(|v| if v == 0 { 256 } else { u32::from(v) })?;
        let size = r.u32_le(e + 8)? as usize;
        let off = r.u32_le(e + 12)? as usize;
        if size == 0 || off < 6 + count * 16 || off.checked_add(size)? > r.len() {
            return None;
        }
        if w * h > largest.0 * largest.1 {
            largest = (w, h);
        }
    }
    let mut i = info("ico", Some(largest.0), Some(largest.1));
    i.notes.push(format!("{count} image{}; the size is the largest", if count == 1 { "" } else { "s" }));
    Some(i)
}

/// An ICC colour profile's header (ICC.1 specification, 128 bytes, big-endian).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct IccProfile {
    /// The profile's declared size in bytes.
    pub size: u32,
    /// `major.minor.bugfix`, for example `4.3.0`.
    pub version: String,
    /// The four-letter device class, for example `mntr`.
    pub device_class: String,
    /// What the class means: `display device`, `input device`…
    pub device_class_name: &'static str,
    /// The four-letter data colour space, for example `RGB `.
    pub colour_space: String,
    /// The four-letter profile connection space (`XYZ ` or `Lab `).
    pub connection_space: String,
    pub preferred_cmm: String,
    pub platform: String,
    pub tag_count: Option<u32>,
    /// The profile's description tag text, when it is a readable `desc` or `mluc` tag.
    pub description: Option<String>,
}

fn four(r: &Reader<'_>, off: usize) -> Option<String> {
    let b = r.slice(off, 4)?;
    b.iter().all(|c| (0x20..0x7f).contains(c) || *c == 0).then(|| String::from_utf8_lossy(b).trim_end_matches('\0').to_string())
}

/// Read an ICC profile header. `None` unless `acsp` sits at offset 36 and the header fields are
/// plausible (declared size at least 128 and within the bytes given, known class and spaces).
pub fn icc_profile(data: &[u8]) -> Option<IccProfile> {
    let r = Reader::new(data);
    if r.slice(36, 4)? != b"acsp" {
        return None;
    }
    let size = r.u32_be(0)?;
    if size < 128 || size as usize > data.len() {
        return None;
    }
    let class = four(&r, 12)?;
    let class_name = match class.as_str() {
        "scnr" => "input device (scanner or camera)",
        "mntr" => "display device",
        "prtr" => "output device (printer)",
        "link" => "device link",
        "spac" => "colour space conversion",
        "abst" => "abstract",
        "nmcl" => "named colours",
        _ => return None,
    };
    let colour_space = four(&r, 16)?;
    let connection_space = four(&r, 20)?;
    if !matches!(connection_space.as_str(), "XYZ " | "Lab ") {
        return None;
    }
    let major = r.u8(8)?;
    if !(1..=9).contains(&major) {
        return None;
    }
    let minor_bugfix = r.u8(9)?;
    let tag_count = r.u32_be(128);
    let description = tag_count.and_then(|n| description_text(&r, n, size as usize));
    Some(IccProfile {
        size,
        version: format!("{major}.{}.{}", minor_bugfix >> 4, minor_bugfix & 0xf),
        device_class: class,
        device_class_name: class_name,
        colour_space,
        connection_space,
        preferred_cmm: four(&r, 4).unwrap_or_default(),
        platform: four(&r, 40).unwrap_or_default(),
        tag_count,
        description,
    })
}

/// The `desc` tag as text: an ICC v2 `desc` (ASCII) or v4 `mluc` (UTF-16BE) record.
fn description_text(r: &Reader<'_>, tags: u32, size: usize) -> Option<String> {
    for n in 0..tags.min(256) as usize {
        let e = 132 + n * 12;
        if r.slice(e, 4)? != b"desc" {
            continue;
        }
        let off = r.u32_be(e + 4)? as usize;
        let len = r.u32_be(e + 8)? as usize;
        if off.checked_add(len)? > size {
            return None;
        }
        return match r.slice(off, 4)? {
            b"desc" => {
                let n = r.u32_be(off + 8)? as usize;
                let text = r.slice(off + 12, n.min(len))?;
                Some(String::from_utf8_lossy(text).trim_end_matches('\0').to_string()).filter(|s| !s.is_empty())
            }
            b"mluc" => {
                // First record: length and offset of a UTF-16BE string, offset from the tag start.
                let rlen = r.u32_be(off + 20)? as usize;
                let roff = r.u32_be(off + 24)? as usize;
                let raw = r.slice(off.checked_add(roff)?, rlen.min(512))?;
                let units: Vec<u16> = raw.as_chunks::<2>().0.iter().map(|c| u16::from_be_bytes(*c)).collect();
                Some(String::from_utf16_lossy(&units)).filter(|s| !s.is_empty())
            }
            _ => None,
        };
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn jfif(width: u16, height: u16) -> Vec<u8> {
        let mut v = vec![0xff, 0xd8, 0xff, 0xe0, 0, 16];
        v.extend_from_slice(b"JFIF\0\x01\x01\0\0\x01\0\x01\0\0");
        // A comment segment before the frame, so the walk has to skip something.
        v.extend_from_slice(&[0xff, 0xfe, 0, 5, b'h', b'i', b'!']);
        v.extend_from_slice(&[0xff, 0xc0, 0, 17, 8]);
        v.extend_from_slice(&height.to_be_bytes());
        v.extend_from_slice(&width.to_be_bytes());
        v.extend_from_slice(&[3, 1, 0x22, 0, 2, 0x11, 1, 3, 0x11, 1]);
        v
    }

    #[test]
    fn jpeg_size_is_found_past_other_segments() {
        let i = image_info(&jfif(600, 800)).unwrap();
        assert_eq!((i.format, i.width, i.height), ("jpeg", Some(600), Some(800)));
        assert!(i.notes.iter().any(|n| n == "JFIF"));
    }

    #[test]
    fn png_gif_bmp_webp_ico_sizes() {
        let mut png = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR".to_vec();
        png.extend_from_slice(&[0, 0, 1, 0, 0, 0, 0, 32, 8, 6, 0, 0, 0]);
        let i = image_info(&png).unwrap();
        assert_eq!((i.width, i.height, i.bit_depth), (Some(256), Some(32), Some(8)));

        let mut gif = b"GIF89a".to_vec();
        gif.extend_from_slice(&[10, 0, 20, 0]);
        assert_eq!(image_info(&gif).map(|i| (i.width, i.height)), Some((Some(10), Some(20))));

        let mut bmp = b"BM".to_vec();
        bmp.resize(14, 0);
        bmp.extend_from_slice(&40u32.to_le_bytes());
        bmp.extend_from_slice(&7i32.to_le_bytes());
        bmp.extend_from_slice(&(-5i32).to_le_bytes());
        bmp.extend_from_slice(&[1, 0, 24, 0]);
        let i = image_info(&bmp).unwrap();
        assert_eq!((i.width, i.height, i.bit_depth), (Some(7), Some(5), Some(24)), "a top-down BMP has a negative height");

        let mut webp = b"RIFF\0\0\0\0WEBPVP8L".to_vec();
        webp.extend_from_slice(&5u32.to_le_bytes());
        webp.push(0x2f);
        webp.extend_from_slice(&((63u32) | (31 << 14)).to_le_bytes());
        assert_eq!(image_info(&webp).map(|i| (i.width, i.height)), Some((Some(64), Some(32))));

        let mut ico = vec![0, 0, 1, 0, 1, 0, 16, 16, 0, 0, 1, 0, 32, 0];
        ico.extend_from_slice(&4u32.to_le_bytes());
        ico.extend_from_slice(&22u32.to_le_bytes());
        ico.extend_from_slice(&[0; 4]);
        assert_eq!(image_info(&ico).map(|i| (i.format, i.width)), Some(("ico", Some(16))));
    }

    #[test]
    fn not_pictures() {
        assert!(image_info(b"").is_none());
        assert!(image_info(b"plain text, not a picture").is_none());
        // Starts like an icon but its entry points outside the file.
        let mut ico = vec![0, 0, 1, 0, 1, 0, 16, 16, 0, 0, 1, 0, 32, 0];
        ico.extend_from_slice(&1000u32.to_le_bytes());
        ico.extend_from_slice(&22u32.to_le_bytes());
        assert!(image_info(&ico).is_none());
        for len in 0..64 {
            let junk: Vec<u8> = (0..len).map(|i| (i * 53 % 256) as u8).collect();
            let _ = image_info(&junk);
            let _ = icc_profile(&junk);
        }
    }

    fn profile(class: &[u8; 4]) -> Vec<u8> {
        let mut p = vec![0u8; 132];
        p[..4].copy_from_slice(&132u32.to_be_bytes());
        p[8] = 4;
        p[9] = 0x30;
        p[12..16].copy_from_slice(class);
        p[16..20].copy_from_slice(b"RGB ");
        p[20..24].copy_from_slice(b"XYZ ");
        p[36..40].copy_from_slice(b"acsp");
        p
    }

    #[test]
    fn icc_header_fields() {
        let p = icc_profile(&profile(b"mntr")).unwrap();
        assert_eq!((p.device_class.as_str(), p.colour_space.as_str(), p.version.as_str()), ("mntr", "RGB ", "4.3.0"));
        assert!(p.device_class_name.contains("display"));
    }

    #[test]
    fn icc_needs_signature_and_known_class() {
        let mut bad = profile(b"mntr");
        bad[36] = b'x';
        assert!(icc_profile(&bad).is_none());
        assert!(icc_profile(&profile(b"zzzz")).is_none());
        let mut big = profile(b"mntr");
        big[..4].copy_from_slice(&9999u32.to_be_bytes());
        assert!(icc_profile(&big).is_none(), "a declared size past the file is not a profile");
    }
}
