//! The resource container behind LabVIEW files (`.vi`, `.ctl`, `.vit`, `.llb`, and the VI tree a
//! LabVIEW-built program carries): a 32-byte big-endian header, a block table (four-letter block
//! names, each with one or more sections) and a data area. This reads the container only: header
//! facts, the LabVIEW version, and for each section its coding and (for zlib) the decoded byte
//! count. No section payload is returned and no block-diagram or front-panel heap is decoded.
//!
//! The block-table layout is read from the community's public descriptions and is checked against
//! the file itself (every offset must land inside the file); a file whose table does not check out
//! under any of the layouts tried is reported with its header only. It has not been compared with
//! files from every LabVIEW release.

use crate::FormatError;
use crate::bytes::Reader;
use crate::firmware;
use serde::Serialize;

const MAGIC: &[u8] = b"RSRC\r\n";
/// Most blocks and sections read.
const MAX_BLOCKS: usize = 10_000;
const MAX_SECTIONS: usize = 100_000;
/// Cap on the decoded size counted per section.
const MAX_DECODED: u64 = 256 << 20;

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Header {
    pub format_version: u16,
    /// Four-letter file type: `LVIN` (VI), `LVCC` (control), `LVAR` (library) and others.
    pub file_type: String,
    /// Four-letter creator, `LBVW` for LabVIEW.
    pub creator: String,
    pub info_offset: u32,
    pub info_size: u32,
    pub data_offset: u32,
    pub data_size: u32,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Section {
    pub index: i32,
    pub flags: u32,
    pub data_offset: u32,
    /// The size the data area states for this section's payload.
    pub payload_size: u32,
    /// `raw`, `zlib` (length-prefixed zlib, the common form), `zlib-bare` or `empty`.
    pub coding: &'static str,
    /// Bytes the zlib stream decodes to; `None` for other codings or a stream that does not decode.
    pub decoded_bytes: Option<u64>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Block {
    pub name: String,
    pub sections: Vec<Section>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Version {
    pub raw: String,
    pub major: u32,
    pub minor: u32,
    pub bugfix: u32,
    /// `development`, `alpha`, `beta`, `release` or `stage <n>`.
    pub stage: String,
    pub build: u32,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Limitation {
    pub code: &'static str,
    pub message: String,
}

fn lim(code: &'static str, message: impl Into<String>) -> Limitation {
    Limitation { code, message: message.into() }
}

#[derive(Debug, Clone, Serialize)]
pub struct Report {
    /// Where the container starts in the file (0 for a plain VI).
    pub container_offset: u64,
    pub header: Header,
    pub blocks: Vec<Block>,
    pub version: Option<Version>,
    pub block_table_read: bool,
    pub limitations: Vec<Limitation>,
}

/// True when `data` starts with the container signature.
pub fn looks_like_rsrc(data: &[u8]) -> bool {
    data.starts_with(MAGIC)
        && data.get(8..12).is_some_and(|t| t.iter().all(u8::is_ascii_uppercase))
        && data.get(12..16).is_some_and(|t| t.iter().all(u8::is_ascii_graphic))
}

/// Offsets of container signatures inside a larger file (a LabVIEW-built program keeps its VI tree
/// in a resource), at most `max` of them.
pub fn find_containers(data: &[u8], max: usize) -> Vec<usize> {
    let mut out = Vec::new();
    let mut from = 0usize;
    while out.len() < max {
        let Some(p) = crate::find_bytes(data.get(from..).unwrap_or(&[]), MAGIC, usize::MAX).map(|p| p + from) else { break };
        if looks_like_rsrc(data.get(p..).unwrap_or(&[])) && data.get(p + 6..p + 8) == Some(&[0, 3]) {
            out.push(p);
            // The info section repeats the header; don't count that copy as another container.
            let r = Reader::new(data.get(p..).unwrap_or(&[]));
            let span = r.u32_be(16).zip(r.u32_be(20)).and_then(|(o, n)| (o as usize).checked_add(n as usize));
            from = span.map_or(p + 1, |s| p.saturating_add(s).max(p + 1));
            continue;
        }
        from = p + 1;
    }
    out
}

fn four(b: &[u8]) -> String {
    b.iter().map(|&c| if c.is_ascii_graphic() { c as char } else { '?' }).collect()
}

fn bcd(n: u32) -> u32 {
    (n >> 4) * 10 + (n & 0xf)
}

fn decode_version(raw: u32) -> Version {
    let stage = match (raw >> 13) & 7 {
        1 => "development".to_string(),
        2 => "alpha".to_string(),
        3 => "beta".to_string(),
        4 => "release".to_string(),
        n => format!("stage {n}"),
    };
    Version {
        raw: format!("{raw:#010x}"),
        major: bcd(raw >> 24),
        minor: (raw >> 20) & 0xf,
        bugfix: (raw >> 16) & 0xf,
        stage,
        build: ((raw >> 8) & 0xf) * 100 + bcd(raw & 0xff),
    }
}

/// Classify one payload (the bytes after the 4-byte size) and count what a zlib stream decodes to.
fn coding_of(payload: &[u8]) -> (&'static str, Option<u64>, Option<Vec<u8>>, bool) {
    if payload.is_empty() {
        return ("empty", None, None, false);
    }
    let zlib_head = |b: &[u8]| matches!(b.get(..2), Some([0x78, f]) if (0x7800u32 + u32::from(*f)).is_multiple_of(31));
    let try_decode = |b: &[u8], keep: bool| firmware::inflate(b, true, MAX_DECODED, keep).ok();
    let small = |n: u64| n <= 4096;
    if payload.len() > 6 && zlib_head(payload.get(4..).unwrap_or(&[])) {
        let stated = Reader::new(payload).u32_be(0).map(u64::from);
        if let Some(inf) = try_decode(payload.get(4..).unwrap_or(&[]), false)
            && stated == Some(inf.produced)
        {
            let kept = small(inf.produced).then(|| try_decode(payload.get(4..).unwrap_or(&[]), true).and_then(|i| i.data)).flatten();
            return ("zlib", Some(inf.produced), kept, true);
        }
    }
    if zlib_head(payload)
        && let Some(inf) = try_decode(payload, false)
    {
        let kept = small(inf.produced).then(|| try_decode(payload, true).and_then(|i| i.data)).flatten();
        return ("zlib-bare", Some(inf.produced), kept, true);
    }
    ("raw", None, None, false)
}

struct Table {
    blocks: Vec<Block>,
    version: Option<Version>,
}

/// Try one layout of the block table; `None` unless every offset checks out.
fn read_table(r: &Reader<'_>, info: usize, h: &Header, list_at: usize, shift: usize, bias: u32) -> Option<Table> {
    let blockinfo_offset = r.u32_be(list_at + 12)? as usize;
    let at = info.checked_add(blockinfo_offset)?;
    let count = r.u32_be(at)?.checked_add(bias)? as usize;
    if count == 0 || count > MAX_BLOCKS {
        return None;
    }
    let headers = at.checked_add(4)?;
    let data_base = h.data_offset as usize;
    let data_end = data_base.checked_add(h.data_size as usize)?;
    let mut blocks = Vec::new();
    let mut sections_total = 0usize;
    let mut version = None;
    for i in 0..count {
        let hdr = headers.checked_add(i.checked_mul(12)?)?;
        let name = r.slice(hdr, 4)?;
        if !name.iter().all(|c| c.is_ascii_graphic() || *c == b' ') {
            return None;
        }
        let n = r.u32_be(hdr + 4)?.checked_add(bias)? as usize;
        let table = at.checked_add(shift)?.checked_add(r.u32_be(hdr + 8)? as usize)?;
        sections_total = sections_total.checked_add(n)?;
        if n == 0 || sections_total > MAX_SECTIONS {
            return None;
        }
        let mut sections = Vec::new();
        for s in 0..n {
            let e = table.checked_add(s.checked_mul(20)?)?;
            let index = r.u32_be(e)? as i32;
            let flags = r.u32_be(e + 8)?;
            let data_offset = r.u32_be(e + 12)?;
            let start = data_base.checked_add(data_offset as usize)?;
            let size = r.u32_be(start)?;
            let end = start.checked_add(4)?.checked_add(size as usize)?;
            if end > data_end || end > r.len() {
                return None;
            }
            let payload = r.slice(start + 4, size as usize)?;
            let (coding, decoded_bytes, kept, _) = coding_of(payload);
            if name == b"vers" && version.is_none() {
                let bytes = kept.as_deref().unwrap_or(if coding == "raw" { payload } else { &[] });
                version = Reader::new(bytes).u32_be(0).map(decode_version);
            }
            sections.push(Section { index, flags, data_offset, payload_size: size, coding, decoded_bytes });
        }
        blocks.push(Block { name: four(name).trim_end().to_string(), sections });
    }
    Some(Table { blocks, version })
}

/// Read the container that starts at `base` in `data`.
pub fn inspect(data: &[u8], base: usize) -> Result<Report, FormatError> {
    let whole = data.get(base..).ok_or_else(|| FormatError::Truncated("the container offset is past the end".into()))?;
    if !looks_like_rsrc(whole) {
        return Err(FormatError::Malformed("no RSRC signature at the start".into()));
    }
    let r = Reader::new(whole);
    let header = Header {
        format_version: r.u16_be(6).ok_or_else(|| FormatError::Truncated("header".into()))?,
        file_type: four(whole.get(8..12).unwrap_or(&[])),
        creator: four(whole.get(12..16).unwrap_or(&[])),
        info_offset: r.u32_be(16).ok_or_else(|| FormatError::Truncated("header".into()))?,
        info_size: r.u32_be(20).ok_or_else(|| FormatError::Truncated("header".into()))?,
        data_offset: r.u32_be(24).ok_or_else(|| FormatError::Truncated("header".into()))?,
        data_size: r.u32_be(28).ok_or_else(|| FormatError::Truncated("header".into()))?,
    };
    let mut limitations = vec![lim(
        "container_only",
        "Only the container is read: block names, section codings and decoded sizes. No section payload, and no block-diagram or front-panel heap, is decoded.",
    )];
    if header.format_version != 3 {
        limitations.push(lim("format_version", format!("the container says format version {}; version 3 is the one this reads", header.format_version)));
    }
    let info = header.info_offset as usize;
    let in_file = info.checked_add(header.info_size as usize).is_some_and(|e| e <= whole.len())
        && (header.data_offset as usize).checked_add(header.data_size as usize).is_some_and(|e| e <= whole.len());
    let mut table = None;
    if !in_file {
        limitations.push(lim("sections_outside_file", "the header's info or data section runs past the end of the file; the block table was not read"));
    } else {
        // The info section may repeat the 32-byte header before its table.
        let copy = whole.get(info..info + 16).is_some_and(|c| c == whole.get(..16).unwrap_or(&[]));
        let list_at = if copy { info + 32 } else { info };
        'search: for bias in [1u32, 0] {
            for shift in [0usize, 4] {
                if let Some(t) = read_table(&r, info, &header, list_at, shift, bias) {
                    table = Some(t);
                    break 'search;
                }
            }
        }
        if table.is_none() {
            limitations.push(lim("block_table_not_recognised", "the block table does not check out under any layout tried, so only the header is reported"));
        }
    }
    let (blocks, version, read) = match table {
        Some(t) => (t.blocks, t.version, true),
        None => (Vec::new(), None, false),
    };
    if read {
        let has = |p: &str| blocks.iter().any(|b| b.name.starts_with(p));
        if !has("BDH") {
            limitations.push(lim(
                "no_block_diagram_heap",
                "no block-diagram heap block (BDH*) is present: the file may have been saved without its block diagram, or it is not a VI",
            ));
        }
        if !has("FPH") {
            limitations.push(lim("no_front_panel_heap", "no front-panel heap block (FPH*) is present: the file may have no front panel, or it is not a VI"));
        }
        if version.is_none() {
            limitations.push(lim("no_version_block", "no readable vers block, so the LabVIEW version is unknown"));
        }
        if blocks.iter().flat_map(|b| &b.sections).any(|s| s.coding == "zlib-bare" || s.coding == "raw") {
            limitations.push(lim("coding_guess", "a section is called raw when it does not decode as zlib; the container stores no flag for this, so compressed data of another kind would also be called raw"));
        }
    }
    Ok(Report { container_offset: base as u64, header, blocks, version, block_table_read: read, limitations })
}

#[cfg(test)]
mod tests {
    use super::*;
    use craft_anything_testkit::firmware::zlib;

    /// A container with the given blocks (name, payloads). `shift` picks where the section tables
    /// are measured from, `copy` whether the info section repeats the header.
    fn build(blocks: &[(&str, Vec<Vec<u8>>)], shift: usize, copy: bool) -> Vec<u8> {
        let mut data = Vec::new();
        let mut offsets = Vec::new();
        for (_, payloads) in blocks {
            let mut o = Vec::new();
            for p in payloads {
                o.push(data.len() as u32);
                data.extend_from_slice(&(p.len() as u32).to_be_bytes());
                data.extend_from_slice(p);
                while data.len() % 4 != 0 {
                    data.push(0);
                }
            }
            offsets.push(o);
        }
        let data_offset = 32u32;
        let info_offset = data_offset + data.len() as u32;
        let mut info = Vec::new();
        let head_len = if copy { 32 } else { 0 };
        let list_len = 20;
        let at = head_len + list_len; // block info starts here, relative to the info section
        let mut hdrs = Vec::new();
        let mut tables = Vec::new();
        let table_base = at + shift + 4 + blocks.len() * 12;
        // Offsets in headers are relative to `at + shift`.
        let mut table_pos = table_base - (at + shift);
        for (i, (name, payloads)) in blocks.iter().enumerate() {
            hdrs.extend_from_slice(name.as_bytes());
            hdrs.extend_from_slice(&(payloads.len() as u32 - 1).to_be_bytes());
            hdrs.extend_from_slice(&(table_pos as u32).to_be_bytes());
            for (s, _) in payloads.iter().enumerate() {
                tables.extend_from_slice(&(s as i32).to_be_bytes());
                tables.extend_from_slice(&0xffff_ffffu32.to_be_bytes());
                tables.extend_from_slice(&0u32.to_be_bytes());
                tables.extend_from_slice(&offsets[i][s].to_be_bytes());
                tables.extend_from_slice(&0u32.to_be_bytes());
            }
            table_pos += payloads.len() * 20;
        }
        let mut head = b"RSRC\r\n\0\x03LVINLBVW".to_vec();
        let mut out_head = |info_size: u32| {
            head.extend_from_slice(&info_offset.to_be_bytes());
            head.extend_from_slice(&info_size.to_be_bytes());
            head.extend_from_slice(&data_offset.to_be_bytes());
            head.extend_from_slice(&(data.len() as u32).to_be_bytes());
        };
        let info_size = (at + 4 + hdrs.len() + tables.len()) as u32;
        out_head(info_size);
        if copy {
            info.extend_from_slice(&head);
        }
        info.extend_from_slice(&[0u8; 12]);
        info.extend_from_slice(&(at as u32).to_be_bytes());
        info.extend_from_slice(&((4 + hdrs.len() + tables.len()) as u32).to_be_bytes());
        info.extend_from_slice(&(blocks.len() as u32 - 1).to_be_bytes());
        info.extend(hdrs);
        info.extend(tables);
        let mut out = head;
        out.extend(data);
        out.extend(info);
        out
    }

    fn vi() -> Vec<Vec<u8>> {
        vec![vec![0x20, 0x10, 0x80, 0x04, 0, 0, 0, 0]]
    }

    fn sample(shift: usize, copy: bool) -> Vec<u8> {
        let heap = vec![9u8; 300];
        let mut z = (heap.len() as u32).to_be_bytes().to_vec();
        z.extend(zlib(&heap));
        build(&[("vers", vi()), ("BDHb", vec![z]), ("FPHb", vec![vec![1, 2, 3, 4, 5, 6, 7, 8]])], shift, copy)
    }

    #[test]
    fn version_blocks_codings_and_decoded_sizes_are_reported() {
        for (shift, copy) in [(0, true), (4, true), (0, false)] {
            let r = inspect(&sample(shift, copy), 0).unwrap();
            assert!(r.block_table_read, "shift {shift} copy {copy}");
            assert_eq!((r.header.file_type.as_str(), r.header.creator.as_str()), ("LVIN", "LBVW"));
            let v = r.version.unwrap();
            assert_eq!((v.major, v.minor, v.bugfix, v.stage.as_str()), (20, 1, 0, "release"));
            let bdh = r.blocks.iter().find(|b| b.name == "BDHb").unwrap();
            assert_eq!((bdh.sections[0].coding, bdh.sections[0].decoded_bytes), ("zlib", Some(300)));
            assert_eq!(r.blocks.iter().find(|b| b.name == "FPHb").unwrap().sections[0].coding, "raw");
            assert!(!r.limitations.iter().any(|l| l.code == "no_block_diagram_heap"));
        }
    }

    #[test]
    fn a_missing_heap_is_a_limitation_and_a_damaged_table_keeps_the_header() {
        let r = inspect(&build(&[("vers", vi()), ("icl4", vec![vec![0; 8]])], 0, true), 0).unwrap();
        assert!(r.limitations.iter().any(|l| l.code == "no_block_diagram_heap"));
        assert!(r.limitations.iter().any(|l| l.code == "no_front_panel_heap"));
        let mut bad = sample(0, true);
        let n = bad.len();
        bad.truncate(n - 30);
        let r = inspect(&bad, 0).unwrap();
        assert!(!r.block_table_read && r.blocks.is_empty());
        assert_eq!(r.header.file_type, "LVIN");
        assert!(inspect(b"MZ not labview", 0).is_err());
    }

    #[test]
    fn a_container_inside_a_larger_file_is_found_and_read_at_its_offset() {
        let mut host = vec![0xAAu8; 100];
        let at = host.len();
        // Section offsets are relative to the container, so a container embedded as-is still reads.
        host.extend(sample(0, true));
        host.extend([0u8; 16]);
        assert_eq!(find_containers(&host, 4), vec![at]);
        let r = inspect(&host, at).unwrap();
        assert!(r.block_table_read);
        assert_eq!(r.container_offset, at as u64);
    }

    #[test]
    fn hostile_inputs_do_not_panic() {
        let s = sample(0, true);
        for len in 0..s.len() {
            let _ = inspect(s.get(..len).unwrap_or(&[]), 0);
        }
        for i in 0..s.len() {
            let mut m = s.clone();
            if let Some(b) = m.get_mut(i) {
                *b ^= 0xff;
            }
            let _ = inspect(&m, 0);
        }
    }
}
