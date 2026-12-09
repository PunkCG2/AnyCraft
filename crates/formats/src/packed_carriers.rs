//! Single-file carriers that need only a header read to list their contents: U-Boot legacy
//! images, flattened-image-tree (FIT) images, iNES / NES 2.0 ROM files, Apple disk images
//! (listing only) and the trailer of a compiled Deno program (regions only).
//!
//! Written from the public descriptions of each layout. Nothing is executed. Integrity values a
//! file declares are checked and reported; a mismatch is a note, and the members are still listed,
//! because the listing is what the person asked for (the note says the file contradicts itself).

use crate::bytes::Reader;
use crate::common::{FormatError, find_bytes};
use crate::devicetree;
use crate::firmware::crc32;
use crate::packed::{Compression, MAX_ENTRIES, PackedEntry, PackedFormat, PackedListing};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

fn entry(path: impl Into<String>, offset: usize, stored: usize, size: Option<u64>, compression: Compression, kind: &str) -> PackedEntry {
    PackedEntry { path: path.into(), offset: offset as u64, stored_size: stored as u64, size, compression, kind: Some(kind.into()) }
}

fn fixed_text(b: &[u8]) -> String {
    let end = b.iter().position(|c| *c == 0).unwrap_or(b.len());
    String::from_utf8_lossy(b.get(..end).unwrap_or(&[])).into_owned()
}

// ---------------------------------------------------------------------------------------------
// U-Boot legacy image

/// A legacy U-Boot image: a 64-byte big-endian header, then the payload.
pub struct UImage;

const UIMAGE_MAGIC: u32 = 0x2705_1956;
const UIMAGE_HEADER: usize = 64;
const UIMAGE_MULTI: u8 = 4;

fn uimage_os(v: u8) -> &'static str {
    match v {
        1 => "openbsd",
        2 => "netbsd",
        3 => "freebsd",
        5 => "linux",
        8 => "solaris",
        14 => "vxworks",
        16 => "qnx",
        17 => "u-boot",
        18 => "rtems",
        21 => "integrity",
        22 => "efi",
        _ => "other",
    }
}

fn uimage_arch(v: u8) -> &'static str {
    match v {
        1 => "alpha",
        2 => "arm",
        3 => "x86",
        4 => "ia64",
        5 => "mips",
        6 => "mips64",
        7 | 8 => "powerpc",
        9 => "s390",
        10 => "sh",
        11 => "sparc",
        12 => "sparc64",
        13 => "m68k",
        14 => "microblaze",
        15 => "nios2",
        19 => "sandbox",
        21 => "openrisc",
        22 => "arm64",
        23 => "arc",
        24 => "x86_64",
        25 => "xtensa",
        26 => "riscv",
        _ => "other",
    }
}

fn uimage_type(v: u8) -> &'static str {
    match v {
        1 => "standalone",
        2 => "kernel",
        3 => "ramdisk",
        4 => "multi",
        5 => "firmware",
        6 => "script",
        7 => "filesystem",
        8 => "flat_dt",
        _ => "other",
    }
}

fn uimage_compression(v: u8) -> (&'static str, Compression) {
    match v {
        0 => ("none", Compression::None),
        1 => ("gzip", Compression::Gzip),
        2 => ("bzip2", Compression::Unreadable),
        3 => ("lzma", Compression::Unreadable),
        4 => ("lzo", Compression::Unreadable),
        5 => ("lz4", Compression::Unreadable),
        6 => ("zstd", Compression::Zstd),
        _ => ("unknown", Compression::Unreadable),
    }
}

impl PackedFormat for UImage {
    fn id(&self) -> &'static str {
        "uimage"
    }

    fn title(&self) -> &'static str {
        "U-Boot legacy image"
    }

    fn detect(&self, data: &[u8]) -> bool {
        Reader::new(data).u32_be(0) == Some(UIMAGE_MAGIC) && data.len() >= UIMAGE_HEADER
    }

    fn list(&self, data: &[u8]) -> Result<PackedListing, FormatError> {
        let r = Reader::new(data);
        let short = || FormatError::Truncated("the U-Boot image header".into());
        let h = r.slice(0, UIMAGE_HEADER).ok_or_else(short)?;
        let (stored_crc, time, size, load, entry_point, data_crc) = (
            r.u32_be(4).ok_or_else(short)?,
            r.u32_be(8).ok_or_else(short)?,
            r.u32_be(12).ok_or_else(short)?,
            r.u32_be(16).ok_or_else(short)?,
            r.u32_be(20).ok_or_else(short)?,
            r.u32_be(24).ok_or_else(short)?,
        );
        let (os, arch, itype, comp) = (h[28], h[29], h[30], h[31]);
        let name = fixed_text(&h[32..64]);
        let mut notes = Vec::new();
        let mut header = h.to_vec();
        header[4..8].copy_from_slice(&[0; 4]);
        let header_ok = crc32(&header) == stored_crc;
        if !header_ok {
            notes.push("The header checksum does not match the header; the file contradicts itself, so the listed ranges may be wrong.".into());
        }
        let size = size as usize;
        let payload = data.get(UIMAGE_HEADER..).unwrap_or(&[]);
        let have = payload.len().min(size);
        if payload.len() < size {
            notes.push(format!("The header declares {size} payload bytes but the file has {}; the payload is cut short.", payload.len()));
        }
        let body = payload.get(..have).unwrap_or(&[]);
        let data_ok = payload.len() >= size && crc32(body) == data_crc;
        if payload.len() >= size && !data_ok {
            notes.push("The payload checksum does not match the payload.".into());
        }
        let (comp_name, compression) = uimage_compression(comp);
        let mut entries = Vec::new();
        if itype == UIMAGE_MULTI {
            // A list of big-endian sizes ending in zero, then each image, each starting on a 4-byte boundary.
            let br = Reader::new(body);
            let mut sizes = Vec::new();
            let mut at = 0usize;
            while let Some(s) = br.u32_be(at) {
                at += 4;
                if s == 0 {
                    break;
                }
                if sizes.len() >= MAX_ENTRIES.min(4096) {
                    notes.push("The size list was cut at the entry limit.".into());
                    break;
                }
                sizes.push(s as usize);
            }
            for (i, s) in sizes.iter().enumerate() {
                let end = at.saturating_add(*s);
                if end > body.len() {
                    notes.push(format!("Image {i} of the multi-file image runs past the payload."));
                    break;
                }
                entries.push(entry(format!("image-{i}"), UIMAGE_HEADER + at, *s, Some(*s as u64), Compression::None, "multi_member"));
                at = end.div_ceil(4) * 4;
            }
        } else {
            let unpacked = (compression == Compression::None).then_some(have as u64);
            entries.push(entry(
                if name.is_empty() { "payload".to_string() } else { name.clone() },
                UIMAGE_HEADER,
                have,
                unpacked,
                compression,
                uimage_type(itype),
            ));
        }
        let facts = json!({
            "name": name, "os": uimage_os(os), "arch": uimage_arch(arch), "type": uimage_type(itype), "compression": comp_name,
            "payload_size_declared": size, "load_address": format!("{load:#x}"), "entry_point": format!("{entry_point:#x}"),
            "time_stamp": time, "header_crc_ok": header_ok, "data_crc_ok": (payload.len() >= size).then_some(data_ok),
        });
        Ok(PackedListing { facts, entries, notes, truncated: false })
    }
}

// ---------------------------------------------------------------------------------------------
// FIT image

/// A flattened image tree: a devicetree blob whose `/images` nodes hold (or point to) the payloads.
pub struct FitImage;

fn fit_tree(data: &[u8]) -> Option<devicetree::Tree> {
    let t = devicetree::parse(data).ok()?;
    t.nodes.iter().any(|n| n.path == "/images").then_some(t)
}

fn prop<'a>(n: &'a devicetree::DtNode, name: &str) -> Option<&'a [u8]> {
    n.properties.iter().find(|p| p.name == name).map(|p| p.raw.as_slice())
}

fn prop_text(n: &devicetree::DtNode, name: &str) -> Option<String> {
    prop(n, name).map(fixed_text)
}

fn prop_u32(n: &devicetree::DtNode, name: &str) -> Option<u32> {
    let p = prop(n, name)?;
    Some(u32::from_be_bytes(p.get(..4)?.try_into().ok()?))
}

fn fit_compression(name: &str) -> Compression {
    match name {
        "none" | "" => Compression::None,
        "gzip" => Compression::Gzip,
        "zstd" => Compression::Zstd,
        _ => Compression::Unreadable,
    }
}

impl PackedFormat for FitImage {
    fn id(&self) -> &'static str {
        "fit_image"
    }

    fn title(&self) -> &'static str {
        "FIT image (flattened image tree)"
    }

    fn detect(&self, data: &[u8]) -> bool {
        Reader::new(data).u32_be(0) == Some(devicetree::MAGIC) && fit_tree(data).is_some()
    }

    fn list(&self, data: &[u8]) -> Result<PackedListing, FormatError> {
        let t = fit_tree(data).ok_or_else(|| FormatError::Malformed("no flattened tree with an /images node".into()))?;
        let blob_end = (t.header.total_size as usize).min(data.len());
        let struct_from = (t.header.off_dt_struct as usize).min(blob_end);
        let blob = data.get(struct_from..blob_end).unwrap_or(&[]);
        let mut notes = Vec::new();
        let mut entries = Vec::new();
        let mut images = Vec::new();
        for n in t.nodes.iter().filter(|n| n.parent.is_some() && n.path.matches('/').count() == 2 && n.path.starts_with("/images/")) {
            if entries.len() >= MAX_ENTRIES {
                notes.push("The image list was cut at the entry limit.".into());
                break;
            }
            let comp_name = prop_text(n, "compression").unwrap_or_else(|| "none".into());
            let compression = fit_compression(&comp_name);
            // Embedded data, external data after the tree (offset relative to its aligned end) or at an absolute position.
            let (offset, len) = if let Some(raw) = prop(n, "data") {
                match find_bytes(blob, raw, blob.len()) {
                    Some(at) => (Some(struct_from + at), raw.len()),
                    None if raw.is_empty() => (Some(struct_from), 0),
                    None => (None, raw.len()),
                }
            } else {
                let size = prop_u32(n, "data-size").unwrap_or(0) as usize;
                let off = prop_u32(n, "data-offset")
                    .map(|o| (blob_end.div_ceil(4) * 4).saturating_add(o as usize))
                    .or_else(|| prop_u32(n, "data-position").map(|p| p as usize));
                (off, size)
            };
            let Some(offset) = offset.filter(|o| o.saturating_add(len) <= data.len()) else {
                notes.push(format!("{} has no data inside the file.", n.path));
                continue;
            };
            let stored = data.get(offset..offset + len).unwrap_or(&[]);
            // Declared digests are over the stored bytes.
            let mut checks = Vec::new();
            for h in t.nodes.iter().filter(|h| h.parent.is_some() && h.path.starts_with(&format!("{}/hash", n.path))) {
                let algo = prop_text(h, "algo").unwrap_or_default();
                let want = prop(h, "value").unwrap_or(&[]);
                let ok = match algo.as_str() {
                    "crc32" => Some(want.len() == 4 && crc32(stored).to_be_bytes() == *want),
                    "sha256" => Some(Sha256::digest(stored).as_slice() == want),
                    "sha1" => Some(crate::codesign::sha1(stored).as_slice() == want),
                    _ => None,
                };
                if ok == Some(false) {
                    notes.push(format!("The {algo} digest declared for {} does not match its data.", n.path));
                }
                checks.push(json!({"algo": algo, "matches": ok}));
            }
            let name = n.path.trim_start_matches("/images/").to_string();
            let unpacked = (compression == Compression::None).then_some(len as u64);
            images.push(json!({
                "name": name, "description": prop_text(n, "description"), "type": prop_text(n, "type"), "arch": prop_text(n, "arch"),
                "os": prop_text(n, "os"), "compression": comp_name, "load": prop_u32(n, "load").map(|v| format!("{v:#x}")),
                "entry": prop_u32(n, "entry").map(|v| format!("{v:#x}")), "external_data": prop(n, "data").is_none(), "hashes": checks,
            }));
            entries.push(entry(name, offset, len, unpacked, compression, &prop_text(n, "type").unwrap_or_else(|| "image".into())));
        }
        let configurations: Vec<String> = t
            .nodes
            .iter()
            .filter(|n| n.path.starts_with("/configurations/") && n.path.matches('/').count() == 2)
            .map(|n| n.path.trim_start_matches("/configurations/").to_string())
            .collect();
        let default_config = t.nodes.iter().find(|n| n.path == "/configurations").and_then(|n| prop_text(n, "default"));
        let facts = json!({"images": images, "configurations": configurations, "default_configuration": default_config, "tree_size": t.header.total_size});
        Ok(PackedListing { facts, entries, notes, truncated: false })
    }
}

// ---------------------------------------------------------------------------------------------
// iNES / NES 2.0

/// A console ROM file with the 16-byte iNES header; lists its file regions only.
pub struct InesRom;

impl PackedFormat for InesRom {
    fn id(&self) -> &'static str {
        "nes_rom"
    }

    fn title(&self) -> &'static str {
        "NES ROM (iNES / NES 2.0)"
    }

    fn detect(&self, data: &[u8]) -> bool {
        data.starts_with(b"NES\x1a") && data.len() >= 16
    }

    fn list(&self, data: &[u8]) -> Result<PackedListing, FormatError> {
        let h = data.get(..16).ok_or_else(|| FormatError::Truncated("the iNES header".into()))?;
        let (f6, f7) = (h[6], h[7]);
        let v2 = f7 & 0x0c == 0x08;
        // Sizes: 16 KiB and 8 KiB units; NES 2.0 adds high nibbles and an exponent form.
        let size_of = |lsb: u8, msb: u8, unit: usize| -> Option<usize> {
            if v2 && msb == 0x0f {
                let exp = u32::from(lsb >> 2);
                let mul = usize::from(lsb & 3) * 2 + 1;
                1usize.checked_shl(exp)?.checked_mul(mul)
            } else {
                let units = if v2 { (usize::from(msb) << 8) | usize::from(lsb) } else { usize::from(lsb) };
                units.checked_mul(unit)
            }
        };
        let prg = size_of(h[4], if v2 { h[9] & 0x0f } else { 0 }, 16 * 1024).ok_or_else(|| FormatError::Malformed("the PRG size overflows".into()))?;
        let chr = size_of(h[5], if v2 { h[9] >> 4 } else { 0 }, 8 * 1024).ok_or_else(|| FormatError::Malformed("the CHR size overflows".into()))?;
        let trainer = if f6 & 4 != 0 { 512 } else { 0 };
        let mapper = u16::from(f6 >> 4) | u16::from(f7 & 0xf0) | if v2 { u16::from(h[8] & 0x0f) << 8 } else { 0 };
        let mut notes = Vec::new();
        if !v2 && h[8..16].iter().any(|b| *b != 0) {
            notes.push("The header bytes 8-15 are not zero; old dumping tools left text there, and the mapper number may be wrong.".into());
        }
        let mut entries = Vec::new();
        let mut at = 16usize;
        for (name, len, kind) in [("trainer", trainer, "trainer"), ("prg_rom", prg, "prg_rom"), ("chr_rom", chr, "chr_rom")] {
            if len == 0 {
                continue;
            }
            match at.checked_add(len).filter(|e| *e <= data.len()) {
                Some(end) => {
                    entries.push(entry(name, at, len, Some(len as u64), Compression::None, kind));
                    at = end;
                }
                None => {
                    notes.push(format!("The {name} region ({len} bytes at {at:#x}) runs past the end of the file and is not listed."));
                    break;
                }
            }
        }
        if at < data.len() {
            notes.push(format!("{} bytes follow the declared regions (some dumps append title text or misc ROM).", data.len() - at));
        }
        let facts = json!({
            "format": if v2 { "NES 2.0" } else { "iNES" }, "mapper": mapper, "submapper": v2.then_some(h[8] >> 4),
            "mirroring": if f6 & 8 != 0 { "four_screen" } else if f6 & 1 != 0 { "vertical" } else { "horizontal" },
            "battery_backed_ram": f6 & 2 != 0, "trainer": trainer != 0,
            "console_type": f7 & 3, "prg_rom_bytes": prg, "chr_rom_bytes": chr, "chr_ram": chr == 0,
        });
        Ok(PackedListing { facts, entries, notes, truncated: false })
    }
}

// ---------------------------------------------------------------------------------------------
// Apple disk image (listing only)

/// A disk image with the 512-byte trailer: lists its partitions; members are not extractable.
pub struct DiskImage;

const KOLY: &[u8; 4] = b"koly";

fn dmg_trailer(data: &[u8]) -> Option<usize> {
    let at = data.len().checked_sub(512)?;
    (data.get(at..at + 4)? == KOLY && Reader::new(data).u32_be(at + 8) == Some(512)).then_some(at)
}

fn dict_get<'a>(d: &'a [(String, crate::plist::Value)], key: &str) -> Option<&'a crate::plist::Value> {
    d.iter().find(|(k, _)| k == key).map(|(_, v)| v)
}

impl PackedFormat for DiskImage {
    fn id(&self) -> &'static str {
        "dmg"
    }

    fn title(&self) -> &'static str {
        "Apple disk image"
    }

    fn detect(&self, data: &[u8]) -> bool {
        dmg_trailer(data).is_some()
    }

    fn list(&self, data: &[u8]) -> Result<PackedListing, FormatError> {
        let at = dmg_trailer(data).ok_or_else(|| FormatError::Malformed("no 'koly' trailer in the last 512 bytes".into()))?;
        let r = Reader::new(data);
        let short = || FormatError::Truncated("the disk image trailer".into());
        let data_fork = (r.u64_be(at + 24).ok_or_else(short)?, r.u64_be(at + 32).ok_or_else(short)?);
        let xml = (r.u64_be(at + 216).ok_or_else(short)?, r.u64_be(at + 224).ok_or_else(short)?);
        let sectors = r.u64_be(at + 492).ok_or_else(short)?;
        let mut notes = vec!["Members are listed from the partition map only; the image is not mounted and its files are not extracted.".to_string()];
        let mut entries = Vec::new();
        let mut parts = Vec::new();
        let xml_bytes = usize::try_from(xml.0).ok().zip(usize::try_from(xml.1).ok()).and_then(|(o, l)| data.get(o..o.checked_add(l)?));
        match xml_bytes.map(crate::plist::parse_xml) {
            Some(Ok(crate::plist::Value::Dict(root))) => {
                let blkx = dict_get(&root, "resource-fork").and_then(|v| if let crate::plist::Value::Dict(d) = v { dict_get(d, "blkx") } else { None });
                if let Some(crate::plist::Value::Array(list)) = blkx {
                    for item in list.iter().take(MAX_ENTRIES.min(4096)) {
                        let crate::plist::Value::Dict(d) = item else { continue };
                        let name = match dict_get(d, "Name") {
                            Some(crate::plist::Value::String(s)) => s.clone(),
                            _ => format!("partition-{}", entries.len()),
                        };
                        let Some(crate::plist::Value::Data(mish)) = dict_get(d, "Data") else { continue };
                        let m = Reader::new(mish);
                        if m.slice(0, 4) != Some(b"mish") {
                            notes.push(format!("{name}: the block map has no 'mish' signature."));
                            continue;
                        }
                        let (first, count, base, nchunks) =
                            (m.u64_be(8).unwrap_or(0), m.u64_be(16).unwrap_or(0), m.u64_be(24).unwrap_or(0), m.u32_be(200).unwrap_or(0));
                        let (mut lo, mut hi, mut methods) = (u64::MAX, 0u64, std::collections::BTreeSet::new());
                        for i in 0..(nchunks as usize).min(1 << 20) {
                            let c = 204 + i * 40;
                            let Some(kind) = m.u32_be(c) else { break };
                            if kind == 0xffff_ffff {
                                break;
                            }
                            let (off, len) = (m.u64_be(c + 24).unwrap_or(0), m.u64_be(c + 32).unwrap_or(0));
                            methods.insert(match kind {
                                0 => "zero",
                                1 => "raw",
                                2 => "ignore",
                                0x8000_0004 => "adc",
                                0x8000_0005 => "zlib",
                                0x8000_0006 => "bzip2",
                                0x8000_0007 => "lzfse",
                                0x8000_0008 => "lzma",
                                _ => "other",
                            });
                            if len > 0 {
                                lo = lo.min(off.saturating_add(base));
                                hi = hi.max(off.saturating_add(base).saturating_add(len));
                            }
                        }
                        let (start, stored) = if lo == u64::MAX { (0, 0) } else { (lo, hi - lo) };
                        parts.push(json!({"name": name, "first_sector": first, "sectors": count, "chunks": nchunks, "methods": methods}));
                        entries.push(PackedEntry {
                            path: name,
                            offset: start,
                            stored_size: stored,
                            size: count.checked_mul(512),
                            compression: Compression::Unreadable,
                            kind: Some("partition".into()),
                        });
                    }
                }
            }
            Some(Ok(_)) => notes.push("The embedded property list is not a dictionary.".into()),
            Some(Err(e)) => notes.push(format!("The embedded property list could not be read: {e}")),
            None => notes.push("The trailer's property list range is outside the file; no partitions are listed.".into()),
        }
        let facts = json!({
            "version": r.u32_be(at + 4), "flags": r.u32_be(at + 12), "data_fork_offset": data_fork.0, "data_fork_length": data_fork.1,
            "xml_offset": xml.0, "xml_length": xml.1, "sector_count": sectors, "partitions": parts,
        });
        Ok(PackedListing { facts, entries, notes, truncated: false })
    }
}

// ---------------------------------------------------------------------------------------------
// Deno compiled program

/// A program built by `deno compile`. Two layouts are read:
///
/// - Deno 2 (observed in builds from 2025 on): a payload bounded by the magic `d3n0l4nd` at both
///   ends, kept in a resource or section of the program. It opens with a 64-bit little-endian
///   length and a JSON metadata object; further on, a JSON file list (`[{"File":{"n":…,"o":[offset,
///   length]}}, {"Dir":{"n":…,"e":[…]}}]`) whose offsets point into the data block that follows it.
///   Each listed file is a member that can be taken out.
/// - Older releases: a trailer at the very end, the magic then four big-endian 64-bit positions.
///   The regions are located; their contents are not decoded.
pub struct DenoProgram;

const DENO_MAGIC: &[u8; 8] = b"d3n0l4nd";
/// Magic plus four 64-bit positions.
const DENO_TRAILER: usize = 8 + 32;
/// How far before the closing magic the opening one is looked for.
const DENO_PAYLOAD_SEARCH: usize = 512 << 20;

fn deno_regions(data: &[u8]) -> Option<(usize, [usize; 4])> {
    let at = data.len().checked_sub(DENO_TRAILER)?;
    if data.get(at..at + 8)? != DENO_MAGIC {
        return None;
    }
    let r = Reader::new(data);
    let mut p = [0usize; 4];
    for (i, slot) in p.iter_mut().enumerate() {
        *slot = usize::try_from(r.u64_be(at + 8 + i * 8)?).ok()?;
    }
    // Positions rise and stay inside the file before the trailer.
    (p.windows(2).all(|w| w[0] <= w[1]) && p[3] <= at).then_some((at, p))
}

/// The Deno 2 payload: (start of the opening magic, start of the closing magic). The closing magic
/// ends the file or its last section; the opening one is the nearest earlier magic followed by a
/// length that fits and a JSON object.
fn deno2_payload(data: &[u8]) -> Option<(usize, usize)> {
    let r = Reader::new(data);
    // The closing magic is the last one in the file; section padding may follow it.
    let tail_from = data.len().saturating_sub(4096);
    let close = tail_from + data.get(tail_from..)?.windows(8).rposition(|w| w == DENO_MAGIC)?;
    let lo = close.saturating_sub(DENO_PAYLOAD_SEARCH);
    let mut hi = close;
    while hi > lo {
        let window = data.get(lo..hi)?;
        let rel = window.windows(8).rposition(|w| w == DENO_MAGIC)?;
        let open = lo + rel;
        let len = usize::try_from(r.u64_le(open + 8)?).ok()?;
        let body = open + 16;
        if body.checked_add(len).is_some_and(|e| e <= close)
            && data.get(body) == Some(&b'{')
            && serde_json::from_slice::<Value>(&data[body..body + len]).is_ok_and(|v| v.is_object())
        {
            return Some((open, close));
        }
        hi = open;
    }
    None
}

/// A JSON value with every non-null field whose name mentions `env` hidden: the metadata can carry
/// environment values from an env file.
fn without_env_values(v: Value) -> Value {
    match v {
        Value::Object(m) => Value::Object(
            m.into_iter()
                .map(|(k, v)| {
                    let hide = k.to_ascii_lowercase().contains("env") && !v.is_null() && !v.is_boolean();
                    (k, if hide { json!("[hidden]") } else { without_env_values(v) })
                })
                .collect(),
        ),
        Value::Array(a) => Value::Array(a.into_iter().map(without_env_values).collect()),
        other => other,
    }
}

/// Walk a Deno file list: files become entries at `blob + offset`.
fn deno_files(list: &Value, prefix: &str, blob: usize, blob_len: usize, out: &mut Vec<PackedEntry>, notes: &mut Vec<String>, depth: usize) {
    let Some(items) = list.as_array() else { return };
    if depth > 64 {
        notes.push("The file list nests deeper than 64 folders; deeper entries are not listed.".into());
        return;
    }
    for item in items {
        if let Some(f) = item.get("File") {
            let name = f.get("n").and_then(Value::as_str).unwrap_or("?");
            let path = if prefix.is_empty() { name.to_string() } else { format!("{prefix}/{name}") };
            let range = f
                .get("o")
                .and_then(Value::as_array)
                .and_then(|o| Some((usize::try_from(o.first()?.as_u64()?).ok()?, usize::try_from(o.get(1)?.as_u64()?).ok()?)));
            match range {
                Some((off, len)) if off.checked_add(len).is_some_and(|e| e <= blob_len) => {
                    out.push(entry(path, blob + off, len, Some(len as u64), Compression::None, "file"))
                }
                _ => notes.push(format!("{path}: its data range is missing or falls outside the data block, so it is not listed.")),
            }
        } else if let Some(d) = item.get("Dir") {
            let name = d.get("n").and_then(Value::as_str).unwrap_or("?");
            let path = if prefix.is_empty() { name.to_string() } else { format!("{prefix}/{name}") };
            deno_files(d.get("e").unwrap_or(&Value::Null), &path, blob, blob_len, out, notes, depth + 1);
        } else if let Some(l) = item.get("Symlink") {
            let name = l.get("n").and_then(Value::as_str).unwrap_or("?");
            notes.push(format!("{prefix}/{name} is a link; links are not listed as members."));
        }
    }
}

fn deno2_list(data: &[u8], open: usize, close: usize) -> Result<PackedListing, FormatError> {
    let r = Reader::new(data);
    let meta_len = r.u64_le(open + 8).and_then(|n| usize::try_from(n).ok()).ok_or_else(|| FormatError::Malformed("Deno metadata length".into()))?;
    let meta_at = open + 16;
    let metadata: Value =
        serde_json::from_slice(data.get(meta_at..meta_at + meta_len).unwrap_or(&[])).map_err(|e| FormatError::Malformed(format!("Deno metadata: {e}")))?;
    let mut entries = vec![entry("metadata.json", meta_at, meta_len, Some(meta_len as u64), Compression::None, "json")];
    let mut notes = vec!["Deno 2 layout read from observed programs, not a specification: the metadata, the file list and the data block are located; anything between them (package snapshots, source maps) is not decoded.".to_string()];
    // The file list: a 64-bit length then a JSON array, followed by the data block's 64-bit length.
    let mut found = None;
    let mut q = meta_at + meta_len;
    while q + 8 < close {
        if data.get(q + 8) == Some(&b'[')
            && let Some(n) = r.u64_le(q).and_then(|n| usize::try_from(n).ok())
            && q + 8 + n <= close
            && let Ok(list) = serde_json::from_slice::<Value>(&data[q + 8..q + 8 + n])
            && list.as_array().is_some_and(|a| a.iter().any(|i| i.get("File").is_some() || i.get("Dir").is_some()))
        {
            let blob_len_at = q + 8 + n;
            let blob_len = r.u64_le(blob_len_at).and_then(|m| usize::try_from(m).ok()).unwrap_or(0);
            let blob = blob_len_at + 8;
            if blob + blob_len <= close {
                found = Some((list, blob, blob_len, q));
                break;
            }
        }
        q += 1;
    }
    match &found {
        Some((list, blob, blob_len, at)) => {
            entries.push(entry("file_list.json", at + 8, list_len(*at, data), None, Compression::None, "json"));
            let before = entries.len();
            deno_files(list, "", *blob, *blob_len, &mut entries, &mut notes, 0);
            if entries.len() == before {
                notes.push("The file list names no files.".into());
            }
        }
        None => notes.push("No file list was found in the payload; only the metadata is listed.".into()),
    }
    let facts = json!({
        "layout": "deno2",
        "payload_offset": open,
        "payload_end": close + 8,
        "metadata": without_env_values(metadata),
    });
    Ok(PackedListing { facts, entries, notes, truncated: false })
}

/// The file list's own length (the 64-bit word at `at`).
fn list_len(at: usize, data: &[u8]) -> usize {
    Reader::new(data).u64_le(at).and_then(|n| usize::try_from(n).ok()).unwrap_or(0)
}

impl PackedFormat for DenoProgram {
    fn id(&self) -> &'static str {
        "deno_program"
    }

    fn title(&self) -> &'static str {
        "Deno compiled program"
    }

    fn detect(&self, data: &[u8]) -> bool {
        deno_regions(data).is_some() || deno2_payload(data).is_some()
    }

    fn list(&self, data: &[u8]) -> Result<PackedListing, FormatError> {
        if deno_regions(data).is_none()
            && let Some((open, close)) = deno2_payload(data)
        {
            return deno2_list(data, open, close);
        }
        let (at, p) = deno_regions(data).ok_or_else(|| FormatError::Malformed("no Deno trailer with rising positions at the end of the file".into()))?;
        let names = ["module_graph", "metadata", "package_snapshot", "extra"];
        let ends = [p[1], p[2], p[3], at];
        let mut entries = Vec::new();
        let mut notes = vec!["The trailer layout is inferred from the magic and four rising positions; region names go by order, and the module graph and package snapshot are opaque binary that this reader does not decode.".to_string()];
        for i in 0..4 {
            if ends[i] > p[i] {
                let bytes = data.get(p[i]..ends[i]).unwrap_or(&[]);
                let kind = if bytes.first() == Some(&b'{') { "json" } else { "opaque" };
                entries.push(entry(names[i], p[i], ends[i] - p[i], Some((ends[i] - p[i]) as u64), Compression::None, kind));
            }
        }
        if p[0] == 0 {
            notes.push("The first position is zero; the file may not be a compiled program.".into());
        }
        let metadata_json: Option<Value> = entries
            .iter()
            .find(|e| e.path == "metadata")
            .and_then(|e| data.get(e.offset as usize..(e.offset + e.stored_size) as usize))
            .and_then(|b| serde_json::from_slice(b).ok())
            .map(without_env_values);
        Ok(PackedListing {
            facts: json!({"layout": "trailer", "host_program_bytes": p[0], "positions": p, "metadata": metadata_json}),
            entries,
            notes,
            truncated: false,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packed;

    fn uimage(itype: u8, comp: u8, payload: &[u8]) -> Vec<u8> {
        let mut h = vec![0u8; 64];
        h[0..4].copy_from_slice(&UIMAGE_MAGIC.to_be_bytes());
        h[12..16].copy_from_slice(&(payload.len() as u32).to_be_bytes());
        h[16..20].copy_from_slice(&0x8000u32.to_be_bytes());
        h[24..28].copy_from_slice(&crc32(payload).to_be_bytes());
        h[28] = 5;
        h[29] = 22;
        h[30] = itype;
        h[31] = comp;
        h[32..36].copy_from_slice(b"test");
        let c = crc32(&h);
        h[4..8].copy_from_slice(&c.to_be_bytes());
        h.extend_from_slice(payload);
        h
    }

    #[test]
    fn uimage_payload_is_listed_and_checksums_are_judged() {
        let img = uimage(2, 0, b"kernel bytes");
        assert!(packed::detect(&img).is_some_and(|r| r.id() == "uimage"));
        let l = UImage.list(&img).unwrap();
        assert_eq!(l.facts["header_crc_ok"], true);
        assert_eq!(l.facts["data_crc_ok"], true);
        assert_eq!(UImage.read(&img, &l.entries[0], 100).unwrap(), b"kernel bytes");
        // Damage the payload: still listed, with a note and a failed check.
        let mut bad = img.clone();
        let last = bad.len() - 1;
        bad[last] ^= 1;
        let l = UImage.list(&bad).unwrap();
        assert_eq!(l.facts["data_crc_ok"], false);
        assert!(!l.notes.is_empty());
    }

    #[test]
    fn multi_file_images_split_into_members_on_word_boundaries() {
        let mut payload = Vec::new();
        for s in [5u32, 3, 0] {
            payload.extend(s.to_be_bytes());
        }
        payload.extend(b"hello\0\0\0");
        payload.extend(b"abc\0");
        let img = uimage(UIMAGE_MULTI, 0, &payload);
        let l = UImage.list(&img).unwrap();
        assert_eq!(l.entries.len(), 2);
        assert_eq!(UImage.read(&img, &l.entries[0], 10).unwrap(), b"hello");
        assert_eq!(UImage.read(&img, &l.entries[1], 10).unwrap(), b"abc");
    }

    #[test]
    fn a_cut_short_uimage_says_so() {
        let img = uimage(2, 0, &[7u8; 100]);
        let l = UImage.list(&img[..img.len() - 40]).unwrap();
        assert!(l.entries[0].stored_size < 100 && !l.notes.is_empty());
    }

    fn fit(embedded: &[u8], external: &[u8]) -> Vec<u8> {
        use crate::devicetree::build::{Item::*, blob, text};
        let digest = Sha256::digest(embedded).to_vec();
        let mut v = blob(
            vec![
                Node(
                    "images",
                    vec![
                        Node(
                            "kernel-1",
                            vec![
                                Prop("description", text("kernel")),
                                Prop("type", text("kernel")),
                                Prop("compression", text("none")),
                                Prop("data", embedded.to_vec()),
                                Node("hash-1", vec![Prop("algo", text("sha256")), Prop("value", digest)]),
                            ],
                        ),
                        Node(
                            "ramdisk-1",
                            vec![
                                Prop("type", text("ramdisk")),
                                Prop("data-offset", 0u32.to_be_bytes().to_vec()),
                                Prop("data-size", (external.len() as u32).to_be_bytes().to_vec()),
                            ],
                        ),
                    ],
                ),
                Node("configurations", vec![Prop("default", text("conf-1")), Node("conf-1", vec![Prop("kernel", text("kernel-1"))])]),
            ],
            &[],
        );
        while !v.len().is_multiple_of(4) {
            v.push(0);
        }
        v.extend_from_slice(external);
        v
    }

    #[test]
    fn fit_images_embedded_and_external_are_found_and_hashes_judged() {
        let img = fit(b"embedded kernel payload", b"external ramdisk");
        assert!(packed::detect(&img).is_some_and(|r| r.id() == "fit_image"));
        let l = FitImage.list(&img).unwrap();
        assert_eq!(l.entries.len(), 2);
        let k = l.entries.iter().find(|e| e.path == "kernel-1").unwrap();
        assert_eq!(FitImage.read(&img, k, 100).unwrap(), b"embedded kernel payload");
        let rd = l.entries.iter().find(|e| e.path == "ramdisk-1").unwrap();
        assert_eq!(FitImage.read(&img, rd, 100).unwrap(), b"external ramdisk");
        assert_eq!(l.facts["default_configuration"], "conf-1");
        assert_eq!(l.facts["images"][0]["hashes"][0]["matches"], true);
        assert!(l.notes.is_empty());
        // Flip a payload byte: the file now contradicts its digest, and that is reported.
        let mut bad = img.clone();
        let at = k.offset as usize;
        bad[at] ^= 1;
        let l = FitImage.list(&bad).unwrap();
        assert_eq!(l.facts["images"][0]["hashes"][0]["matches"], false);
        assert!(!l.notes.is_empty());
    }

    fn nes(prg_units: u8, chr_units: u8, flags6: u8, flags7: u8) -> Vec<u8> {
        let mut v = b"NES\x1a".to_vec();
        v.extend([prg_units, chr_units, flags6, flags7, 0, 0, 0, 0, 0, 0, 0, 0]);
        if flags6 & 4 != 0 {
            v.extend([1u8; 512]);
        }
        v.extend(vec![0xaau8; prg_units as usize * 16384]);
        v.extend(vec![0x55u8; chr_units as usize * 8192]);
        v
    }

    #[test]
    fn nes_regions_follow_the_header_and_the_mapper_joins_two_nibbles() {
        let rom = nes(2, 1, 0x14 | 1, 0x20);
        assert!(packed::detect(&rom).is_some_and(|r| r.id() == "nes_rom"));
        let l = InesRom.list(&rom).unwrap();
        assert_eq!(l.facts["mapper"], 0x21);
        assert_eq!(l.facts["mirroring"], "vertical");
        let names: Vec<_> = l.entries.iter().map(|e| e.path.as_str()).collect();
        assert_eq!(names, ["trainer", "prg_rom", "chr_rom"]);
        assert!(l.entries.windows(2).all(|w| w[0].offset + w[0].stored_size == w[1].offset));
        assert_eq!(InesRom.read(&rom, &l.entries[1], 1 << 20).unwrap()[0], 0xaa);
        // A truncated dump drops the region that does not fit and says so.
        let l = InesRom.list(&rom[..rom.len() - 100]).unwrap();
        assert!(l.entries.len() < 3 && !l.notes.is_empty());
        // NES 2.0 sizes use extra bits.
        let mut v2 = nes(1, 0, 0, 0x08);
        v2[8] = 0x30;
        assert_eq!(InesRom.list(&v2).unwrap().facts["submapper"], 3);
    }

    #[test]
    fn disk_image_partitions_come_from_the_trailer_property_list() {
        let mut mish = b"mish".to_vec();
        mish.extend(1u32.to_be_bytes());
        mish.extend(0u64.to_be_bytes());
        mish.extend(8u64.to_be_bytes());
        mish.extend(0u64.to_be_bytes());
        mish.resize(200, 0);
        mish.extend(1u32.to_be_bytes());
        mish.extend(0x8000_0005u32.to_be_bytes());
        mish.extend(0u32.to_be_bytes());
        mish.extend(0u64.to_be_bytes());
        mish.extend(8u64.to_be_bytes());
        mish.extend(0u64.to_be_bytes());
        mish.extend(100u64.to_be_bytes());
        mish.extend(0xffff_ffffu32.to_be_bytes());
        mish.resize(mish.len() + 36, 0);
        let b64 = {
            const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
            let mut s = String::new();
            for c in mish.chunks(3) {
                let n = (u32::from(c[0]) << 16) | (u32::from(*c.get(1).unwrap_or(&0)) << 8) | u32::from(*c.get(2).unwrap_or(&0));
                for i in 0..4 {
                    if i <= c.len() {
                        s.push(T[((n >> (18 - 6 * i)) & 63) as usize] as char);
                    } else {
                        s.push('=');
                    }
                }
            }
            s
        };
        let xml = format!(
            "<?xml version=\"1.0\"?><plist version=\"1.0\"><dict><key>resource-fork</key><dict><key>blkx</key><array><dict><key>Name</key><string>disk image (Apple_HFS : 1)</string><key>Data</key><data>{b64}</data></dict></array></dict></dict></plist>"
        );
        let mut img = vec![0xeeu8; 300];
        let xml_off = img.len();
        img.extend(xml.as_bytes());
        let mut t = vec![0u8; 512];
        t[0..4].copy_from_slice(b"koly");
        t[4..8].copy_from_slice(&4u32.to_be_bytes());
        t[8..12].copy_from_slice(&512u32.to_be_bytes());
        t[32..40].copy_from_slice(&300u64.to_be_bytes());
        t[216..224].copy_from_slice(&(xml_off as u64).to_be_bytes());
        t[224..232].copy_from_slice(&(xml.len() as u64).to_be_bytes());
        t[492..500].copy_from_slice(&8u64.to_be_bytes());
        img.extend(t);
        assert!(packed::detect(&img).is_some_and(|r| r.id() == "dmg"));
        let l = DiskImage.list(&img).unwrap();
        assert_eq!(l.entries.len(), 1);
        assert_eq!(l.entries[0].path, "disk image (Apple_HFS : 1)");
        assert_eq!(l.entries[0].size, Some(8 * 512));
        assert!(l.facts["partitions"][0]["methods"].as_array().unwrap().iter().any(|m| m == "zlib"));
        assert!(DiskImage.read(&img, &l.entries[0], 100).is_err(), "extraction is not offered");
    }

    #[test]
    fn a_deno2_payload_lists_its_files_and_hides_env_values() {
        fn le(n: usize) -> [u8; 8] {
            (n as u64).to_le_bytes()
        }
        let meta = br#"{"argv":[],"env_vars_from_env_file":{"TOKEN":"abc"},"entrypoint_key":"app.js"}"#;
        let list = br#"[{"File":{"n":"app.js","o":[0,5]}},{"Dir":{"n":"lib","e":[{"File":{"n":"x.js","o":[5,3]}}]}}]"#;
        let blob = b"hellobye";
        let mut f = vec![0x4du8, 0x5a];
        f.resize(256, 0);
        f.extend(DENO_MAGIC);
        f.extend(le(meta.len()));
        f.extend(meta);
        f.extend([0u8; 12]);
        f.extend(le(list.len()));
        f.extend(list);
        f.extend(le(blob.len()));
        f.extend(blob);
        f.extend(DENO_MAGIC);
        assert!(packed::detect(&f).is_some_and(|r| r.id() == "deno_program"));
        let l = DenoProgram.list(&f).unwrap();
        let app = l.entries.iter().find(|e| e.path == "app.js").unwrap();
        assert_eq!(&f[app.offset as usize..(app.offset + app.stored_size) as usize], b"hello");
        let x = l.entries.iter().find(|e| e.path == "lib/x.js").unwrap();
        assert_eq!(&f[x.offset as usize..(x.offset + x.stored_size) as usize], b"bye");
        let facts = l.facts.to_string();
        assert!(!facts.contains("abc"), "env values stay out: {facts}");
    }

    #[test]
    fn deno_regions_need_rising_positions_inside_the_file() {
        let mut f = vec![0x90u8; 100];
        f.extend(b"{\"entrypoint\":\"x\"}");
        let meta_end = f.len();
        f.extend([1u8; 20]);
        let end = f.len();
        let mut trailer = DENO_MAGIC.to_vec();
        for p in [100u64, 100, meta_end as u64, end as u64] {
            trailer.extend(p.to_be_bytes());
        }
        f.extend(&trailer);
        assert!(packed::detect(&f).is_some_and(|r| r.id() == "deno_program"));
        let l = DenoProgram.list(&f).unwrap();
        assert!(l.entries.iter().any(|e| e.path == "metadata" && e.kind.as_deref() == Some("json")));
        // Descending positions are not a trailer.
        let n = f.len();
        f[n - 8..].copy_from_slice(&5u64.to_be_bytes());
        assert!(!DenoProgram.detect(&f));
    }
}
