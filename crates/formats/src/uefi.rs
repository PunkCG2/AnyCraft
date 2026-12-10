//! UEFI firmware volume tree: volumes, firmware-file-system files and their section chains.
//!
//! Built from the UEFI Platform Initialization specification (volume 3: firmware volumes,
//! firmware file systems, firmware file sections). Nothing here runs code. Sections wrapped in
//! LZMA (the custom GUID-defined form), x86-filtered LZMA, Brotli, zlib behind a padded prefix
//! and the standard EFI/Tiano compression are decoded and walked.

use crate::bytes::Reader;
use crate::decompress;
use crate::efi_compress::{self, EfiVariant};
use crate::firmware::{UefiVolume, crc32};
use crate::lnk::{guid_text, utf16 as utf16z};
use serde::Serialize;
use serde_json::{Value, json};

pub const MAX_FILES_PER_VOLUME: usize = 50_000;
pub const MAX_SECTIONS: usize = 200_000;
/// Largest one decoded section payload.
pub const MAX_DECODED_SECTION: u64 = 128 << 20;

pub const GUID_FFS2: &str = "8c8ce578-8a3d-4f1c-9935-896185c32dd3";
pub const GUID_FFS3: &str = "5473c07a-3dcb-4dca-bd6f-1e9689e7349a";
const GUID_LZMA: &str = "ee4e5898-3914-4259-9d6e-dc7bd79403cf";
const GUID_LZMA_X86: &str = "d42ae6bd-1352-4bfb-909a-ca72a6eae889";
const GUID_TIANO: &str = "a31280ad-481e-41b6-95e8-127f4c984779";
const GUID_CRC32: &str = "fc1bcdb0-7d31-49aa-936a-a4600d9dd083";
const GUID_BROTLI: &str = "3d532050-5cda-4fd0-879e-0f7f630d5afb";
/// Seen on real vendor images: a zlib stream behind a fixed-size zero-filled prefix.
const GUID_ZLIB_PREFIXED: &str = "ce3233f5-2cd6-4d87-9152-4a238bb6d1c4";
/// Most bytes of a GUID-defined payload scanned for the start of a zlib stream.
const ZLIB_SCAN: usize = 1024;

/// Names of GUIDs from the PI/UEFI specifications and the public EDK II module list.
pub fn guid_name(g: &str) -> Option<&'static str> {
    Some(match g {
        GUID_FFS2 => "EFI_FIRMWARE_FILE_SYSTEM2_GUID",
        GUID_FFS3 => "EFI_FIRMWARE_FILE_SYSTEM3_GUID",
        GUID_LZMA => "LZMA custom compression (GUID-defined section)",
        GUID_LZMA_X86 => "LZMA with x86 filter (GUID-defined section)",
        GUID_TIANO => "Tiano custom compression (GUID-defined section)",
        GUID_CRC32 => "CRC-32 checked section",
        GUID_BROTLI => "Brotli custom compression (GUID-defined section)",
        GUID_ZLIB_PREFIXED => "zlib compression behind a padded prefix (GUID-defined section, vendor layout)",
        "8be4df61-93ca-11d2-aa0d-00e098032b8c" => "EFI_GLOBAL_VARIABLE",
        "d719b2cb-3d3a-4596-a3bc-dad00e67656f" => "EFI_IMAGE_SECURITY_DATABASE (db, dbx)",
        "aaf32c78-947b-439a-a180-2e144ec37792" => "EFI_VARIABLE_GUID (variable store)",
        "ddcf3616-3275-4164-98b6-fe85707ffe7d" => "EFI_AUTHENTICATED_VARIABLE_GUID (variable store)",
        "d6a2cb7f-6a18-4e2f-b43b-9920a733700a" => "DxeMain (DXE core)",
        "52c05b14-0b98-496c-bc3b-04b50211d680" => "PeiMain (PEI core)",
        "462caa21-7614-4503-836e-8ab6f4662331" => "UiApp (boot manager menu)",
        "6d33944a-ec75-4855-a54d-809c75241f6c" => "BdsDxe (boot device selection)",
        "7c04a583-9e3e-4f1c-ad65-e05268d0b4d1" => "UEFI Shell",
        "9e21fd93-9c72-4c15-8c4b-e77f1db2d792" => "EFI_FIRMWARE_VOLUME_TOP_FILE (volume top file)",
        _ => return None,
    })
}

pub fn file_type_name(t: u8) -> &'static str {
    match t {
        0x00 => "all",
        0x01 => "raw",
        0x02 => "freeform",
        0x03 => "security core",
        0x04 => "PEI core",
        0x05 => "DXE core",
        0x06 => "PEIM",
        0x07 => "driver",
        0x08 => "combined PEIM driver",
        0x09 => "application",
        0x0a => "SMM (MM)",
        0x0b => "firmware volume image",
        0x0c => "combined SMM DXE",
        0x0d => "SMM core",
        0x0e => "MM standalone",
        0x0f => "MM core standalone",
        0xc0..=0xdf => "OEM",
        0xe0..=0xef => "debug or test",
        0xf0 => "pad",
        0xf1..=0xff => "firmware file system specific",
        _ => "reserved",
    }
}

pub fn section_type_name(t: u8) -> &'static str {
    match t {
        0x01 => "compression",
        0x02 => "GUID-defined",
        0x03 => "disposable",
        0x10 => "PE32 image",
        0x11 => "position-independent image",
        0x12 => "TE image",
        0x13 => "DXE dependency expression",
        0x14 => "version",
        0x15 => "user interface name",
        0x16 => "16-bit compatibility code",
        0x17 => "firmware volume image",
        0x18 => "free-form subtype GUID",
        0x19 => "raw",
        0x1b => "PEI dependency expression",
        0x1c => "MM dependency expression",
        _ => "unknown",
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Stream {
    pub id: usize,
    /// How the bytes came to be: the input image, or the decoded payload of a section.
    pub label: String,
    pub length: u64,
    /// Which stream and offset the encoded bytes came from (None for the input).
    pub derived_from: Option<(usize, u64)>,
    #[serde(skip)]
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Section {
    pub stream: usize,
    pub offset: u64,
    pub header_length: u64,
    pub size: u64,
    pub section_type: u8,
    pub type_name: &'static str,
    pub data_offset: u64,
    pub data_length: u64,
    pub details: Value,
    pub children: Vec<Section>,
    pub volumes: Vec<Volume>,
    /// Stream id of the decoded payload, when this section was decoded.
    pub decoded_stream: Option<usize>,
    /// Why the section's payload was not opened (a limitation, not an error).
    pub not_decoded: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct FfsFile {
    pub stream: usize,
    pub offset: u64,
    pub header_length: u64,
    pub size: u64,
    pub data_offset: u64,
    pub data_length: u64,
    pub guid: String,
    pub guid_name: Option<&'static str>,
    pub file_type: u8,
    pub type_name: &'static str,
    pub attributes: u8,
    pub state: &'static str,
    pub header_checksum_ok: bool,
    /// `Some(true/false)` when the file declares a data checksum; `None` when it does not.
    pub data_checksum_ok: Option<bool>,
    pub sections: Vec<Section>,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Volume {
    pub stream: usize,
    pub offset: u64,
    pub length: u64,
    pub header_length: u64,
    pub file_system: String,
    pub file_system_name: Option<&'static str>,
    pub volume_name: Option<String>,
    pub attributes: u32,
    pub revision: u8,
    pub erase_polarity_ones: bool,
    pub checksum_ok: bool,
    pub truncated: bool,
    pub files: Vec<FfsFile>,
    /// Offset of the first erased byte after the last file, when the volume ends in free space.
    pub free_space_offset: Option<u64>,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Tree {
    pub streams: Vec<Stream>,
    pub volumes: Vec<Volume>,
    pub notes: Vec<String>,
    pub section_count: usize,
    pub decoded_bytes: u64,
    pub limit_hit: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct Options {
    pub max_depth: usize,
    pub max_decoded_bytes: u64,
}

impl Default for Options {
    fn default() -> Self {
        Options { max_depth: 6, max_decoded_bytes: 512 << 20 }
    }
}

struct State {
    streams: Vec<Stream>,
    notes: Vec<String>,
    sections: usize,
    decoded: u64,
    limit_hit: bool,
    opts: Options,
}

fn align(v: usize, a: usize) -> usize {
    v.saturating_add(a - 1) / a * a
}

/// Parse the given volumes (offsets into `data`), nesting into firmware volume images and
/// decodable compressed sections.
pub fn parse_image(data: &[u8], volumes: &[UefiVolume], opts: Options) -> Tree {
    let mut st = State {
        streams: vec![Stream { id: 0, label: "input image".into(), length: data.len() as u64, derived_from: None, data: Vec::new() }],
        notes: Vec::new(),
        sections: 0,
        decoded: 0,
        limit_hit: false,
        opts,
    };
    let mut out = Vec::new();
    for v in volumes {
        if let (Ok(off), Ok(len)) = (usize::try_from(v.offset), usize::try_from(v.length)) {
            out.push(parse_volume(&mut st, data, 0, off, len, 0));
        }
    }
    Tree { streams: st.streams, volumes: out, notes: st.notes, section_count: st.sections, decoded_bytes: st.decoded, limit_hit: st.limit_hit }
}

/// Parse one volume at `off` in `data` (a stream); public for nested use and tests.
fn parse_volume(st: &mut State, data: &[u8], stream: usize, off: usize, len: usize, depth: usize) -> Volume {
    let r = Reader::new(data);
    let end = off.saturating_add(len).min(data.len());
    let header_len = usize::from(r.u16_le(off + 0x30).unwrap_or(0));
    let attributes = r.u32_le(off + 0x2c).unwrap_or(0);
    let revision = r.u8(off + 0x37).unwrap_or(0);
    let fs = r.slice(off + 0x10, 16).and_then(guid_text).unwrap_or_default();
    let polarity = attributes & 0x800 != 0;
    let sum_ok = r.slice(off, header_len).map(|h| h.as_chunks::<2>().0.iter().fold(0u16, |a, c| a.wrapping_add(u16::from_le_bytes(*c))) == 0).unwrap_or(false);
    let mut v = Volume {
        stream,
        offset: off as u64,
        length: (end - off.min(end)) as u64,
        header_length: header_len as u64,
        file_system_name: guid_name(&fs),
        file_system: fs.clone(),
        volume_name: None,
        attributes,
        revision,
        erase_polarity_ones: polarity,
        checksum_ok: sum_ok,
        truncated: off.saturating_add(len) > data.len(),
        files: Vec::new(),
        free_space_offset: None,
        notes: Vec::new(),
    };
    // Where files start: after the extended header when there is one, else after the header.
    let ext = usize::from(r.u16_le(off + 0x34).unwrap_or(0));
    let mut first = off + header_len;
    if ext != 0 && ext >= 0x38 {
        let at = off + ext;
        v.volume_name = r.slice(at, 16).and_then(guid_text);
        if let Some(sz) = r.u32_le(at + 16) {
            first = at.saturating_add(sz as usize);
        }
    }
    let ffs3 = fs == GUID_FFS3;
    if fs != GUID_FFS2 && !ffs3 {
        v.notes.push("The volume uses a file system other than the firmware file system 2 or 3; its files are not parsed.".into());
        return v;
    }
    let erased = if polarity { 0xffu8 } else { 0 };
    let mut pos = off + align(first - off, 8);
    while pos.saturating_add(24) <= end {
        if v.files.len() >= MAX_FILES_PER_VOLUME {
            v.notes.push(format!("Stopped after {MAX_FILES_PER_VOLUME} files in this volume."));
            st.limit_hit = true;
            break;
        }
        let Some(h) = r.slice(pos, 24) else { break };
        if h.iter().all(|b| *b == erased) {
            v.free_space_offset = Some(pos as u64);
            break;
        }
        let attrs = h[19];
        let ftype = h[18];
        let size24 = u32::from_le_bytes([h[20], h[21], h[22], 0]) as usize;
        let large = attrs & 1 != 0 && ffs3 && (size24 == 0 || size24 == 0xff_ffff);
        let (hl, size) = if large {
            match r.u64_le(pos + 24).and_then(|s| usize::try_from(s).ok()) {
                Some(s) => (32usize, s),
                None => {
                    v.notes.push(format!("The large-file header at {pos:#x} is cut off."));
                    break;
                }
            }
        } else {
            (24usize, size24)
        };
        if size < hl || pos.checked_add(size).is_none_or(|e| e > end) {
            v.notes.push(format!("The file header at {pos:#x} declares size {size:#x}, which does not fit in the volume; the walk stopped there."));
            break;
        }
        // Header checksum: every header byte except the file-checksum byte and the state byte sums to zero.
        let hdr = r.slice(pos, hl).unwrap_or(h);
        let hsum = hdr.iter().enumerate().filter(|(i, _)| *i != 17 && *i != 23).fold(0u8, |a, (_, b)| a.wrapping_add(*b));
        let state_raw = if polarity { !h[23] } else { h[23] };
        let state = if state_raw & 0x20 != 0 {
            "header invalid"
        } else if state_raw & 0x10 != 0 {
            "deleted"
        } else if state_raw & 0x08 != 0 {
            "marked for update"
        } else if state_raw & 0x04 != 0 {
            "valid"
        } else if state_raw & 0x02 != 0 {
            "header valid, data not valid"
        } else {
            "under construction"
        };
        let body = r.slice(pos + hl, size - hl).unwrap_or(&[]);
        let data_checksum_ok = (attrs & 0x40 != 0).then(|| body.iter().fold(h[17], |a, b| a.wrapping_add(*b)) == 0);
        let guid = guid_text(h).unwrap_or_default();
        let mut file = FfsFile {
            stream,
            offset: pos as u64,
            header_length: hl as u64,
            size: size as u64,
            data_offset: (pos + hl) as u64,
            data_length: (size - hl) as u64,
            guid_name: guid_name(&guid),
            guid,
            file_type: ftype,
            type_name: file_type_name(ftype),
            attributes: attrs,
            state,
            header_checksum_ok: hsum == 0,
            data_checksum_ok,
            sections: Vec::new(),
            notes: Vec::new(),
        };
        let has_sections = !matches!(ftype, 0x00 | 0x01 | 0xf0..=0xff);
        if has_sections && st.sections < MAX_SECTIONS {
            file.sections = parse_sections(st, data, stream, pos + hl, pos + size, depth, &mut file.notes);
        }
        v.files.push(file);
        pos = off + align(pos + size - off, 8);
    }
    v
}

fn depex_text(b: &[u8]) -> (String, bool) {
    let mut parts = Vec::new();
    let mut i = 0usize;
    let mut ended = false;
    while i < b.len() {
        let op = b[i];
        i += 1;
        match op {
            0x00..=0x02 => {
                let name = ["BEFORE", "AFTER", "PUSH"][usize::from(op)];
                match b.get(i..i + 16).and_then(guid_text) {
                    Some(g) => {
                        parts.push(match guid_name(&g) {
                            Some(n) => format!("{name} {g} ({n})"),
                            None => format!("{name} {g}"),
                        });
                        i += 16;
                    }
                    None => {
                        parts.push(format!("{name} <cut off>"));
                        break;
                    }
                }
            }
            0x03 => parts.push("AND".into()),
            0x04 => parts.push("OR".into()),
            0x05 => parts.push("NOT".into()),
            0x06 => parts.push("TRUE".into()),
            0x07 => parts.push("FALSE".into()),
            0x08 => {
                parts.push("END".into());
                ended = true;
                break;
            }
            0x09 => parts.push("SOR".into()),
            other => {
                parts.push(format!("<unknown opcode {other:#04x}>"));
                break;
            }
        }
    }
    (parts.join(" "), ended)
}

fn machine_name(m: u16) -> &'static str {
    match m {
        0x014c => "x86",
        0x8664 => "x86-64",
        0xaa64 => "ARM64",
        0x01c4 => "ARM (Thumb-2)",
        0x0ebc => "EFI byte code",
        0x5064 => "RISC-V 64",
        _ => "other",
    }
}

fn image_details(b: &[u8], te: bool) -> Value {
    if te {
        let r = Reader::new(b);
        if b.get(..2) != Some(b"VZ") {
            return json!({"image": "TE", "valid": false});
        }
        return json!({
            "image": "TE",
            "machine": r.u16_le(2).map(|m| format!("{m:#06x}")),
            "machine_name": r.u16_le(2).map(machine_name),
            "sections": r.u8(4),
            "subsystem": r.u8(5),
            "stripped_size": r.u16_le(6),
            "entry_rva": r.u32_le(8).map(|v| format!("{v:#x}")),
            "image_base": r.u64_le(16).map(|v| format!("{v:#x}")),
        });
    }
    match crate::pe::headers(b) {
        Ok(h) => json!({
            "image": if h.pe32_plus { "PE32+" } else { "PE32" },
            "machine": format!("{:#06x}", h.machine),
            "machine_name": machine_name(h.machine),
            "subsystem": crate::pe::subsystem_name(h.subsystem),
            "entry_rva": format!("{:#x}", h.entry_rva),
            "image_base": format!("{:#x}", h.image_base),
            "sections": h.sections.len(),
            "timestamp": h.timestamp,
        }),
        Err(e) => json!({"image": "PE32", "valid": false, "error": e.to_string()}),
    }
}

/// Walk the sections in `data[start..end]`.
fn parse_sections(st: &mut State, data: &[u8], stream: usize, start: usize, end: usize, depth: usize, notes: &mut Vec<String>) -> Vec<Section> {
    let r = Reader::new(data);
    let end = end.min(data.len());
    let mut out = Vec::new();
    let mut p = start;
    loop {
        p = start + align(p - start, 4);
        if p.saturating_add(4) > end {
            break;
        }
        if st.sections >= MAX_SECTIONS {
            st.limit_hit = true;
            notes.push(format!("Stopped after {MAX_SECTIONS} sections."));
            break;
        }
        let Some(h) = r.slice(p, 4) else { break };
        let mut size = u32::from_le_bytes([h[0], h[1], h[2], 0]) as usize;
        let stype = h[3];
        let mut hl = 4usize;
        if size == 0xff_ffff {
            let Some(ext) = r.u32_le(p + 4) else { break };
            size = ext as usize;
            hl = 8;
        }
        if h == [0xff; 4] {
            break;
        }
        if size < hl || p.checked_add(size).is_none_or(|e| e > end) {
            // Trailing erased or zero bytes are padding, not damage.
            if r.slice(p, end - p).is_some_and(|rest| rest.iter().all(|b| *b == 0xff || *b == 0)) {
                break;
            }
            notes.push(format!("A section header at {p:#x} (type {stype:#04x}) declares size {size:#x}, which does not fit; the walk stopped there."));
            break;
        }
        st.sections += 1;
        let body_at = p + hl;
        let body = r.slice(body_at, size - hl).unwrap_or(&[]);
        let mut sec = Section {
            stream,
            offset: p as u64,
            header_length: hl as u64,
            size: size as u64,
            section_type: stype,
            type_name: section_type_name(stype),
            data_offset: body_at as u64,
            data_length: body.len() as u64,
            details: json!({}),
            children: Vec::new(),
            volumes: Vec::new(),
            decoded_stream: None,
            not_decoded: None,
        };
        match stype {
            0x10..=0x12 => sec.details = image_details(body, stype == 0x12),
            0x13 | 0x1b | 0x1c => {
                let (text, ended) = depex_text(body);
                sec.details = json!({"expression": text, "terminated": ended});
            }
            0x14 => {
                let build = r.u16_le(body_at);
                let text = body.get(2..).map(utf16z);
                sec.details = json!({"build_number": build, "version_string": text});
            }
            0x15 => sec.details = json!({"name": utf16z(body)}),
            0x18 => {
                let g = body.get(..16).and_then(guid_text);
                sec.details = json!({"subtype_guid": g, "subtype_name": g.as_deref().and_then(guid_name)});
                sec.data_offset += 16;
                sec.data_length = sec.data_length.saturating_sub(16);
            }
            0x17 => {
                if depth < st.opts.max_depth {
                    if let Some(v) = crate::firmware::uefi_volume_at(data, body_at) {
                        sec.volumes.push(parse_volume(st, data, stream, body_at, usize::try_from(v.length).unwrap_or(0), depth + 1));
                    } else {
                        sec.not_decoded = Some("the payload does not start with a valid firmware volume header".into());
                    }
                } else {
                    sec.not_decoded = Some("nesting depth limit reached".into());
                }
            }
            0x01 => {
                let uncompressed = r.u32_le(body_at);
                let ctype = r.u8(body_at + 4);
                sec.details = json!({"uncompressed_length": uncompressed, "compression_type": ctype});
                sec.data_offset = (body_at + 5) as u64;
                sec.data_length = body.len().saturating_sub(5) as u64;
                match ctype {
                    Some(0) => {
                        if depth < st.opts.max_depth {
                            sec.children = parse_sections(st, data, stream, body_at + 5, p + size, depth + 1, notes);
                        } else {
                            sec.not_decoded = Some("nesting depth limit reached".into());
                        }
                    }
                    Some(1) => {
                        if depth < st.opts.max_depth {
                            let payload = body.get(5..).unwrap_or(&[]);
                            efi_decode_section(st, payload, EfiVariant::Efi11, Place { stream, p, size, hl, depth }, body_at + 5, &mut sec, notes);
                        } else {
                            sec.not_decoded = Some("nesting depth limit reached".into());
                        }
                    }
                    Some(n) => sec.not_decoded = Some(format!("compression type {n} is not supported")),
                    None => sec.not_decoded = Some("the compression header is cut off".into()),
                }
            }
            0x02 => guid_defined(st, data, Place { stream, p, size, hl, depth }, &mut sec, notes),
            _ => {}
        }
        out.push(sec);
        p += size;
    }
    out
}

/// Where a section sits: its stream, offset, size, header length and nesting depth.
struct Place {
    stream: usize,
    p: usize,
    size: usize,
    hl: usize,
    depth: usize,
}

fn guid_defined(st: &mut State, data: &[u8], pl: Place, sec: &mut Section, notes: &mut Vec<String>) {
    let Place { stream, p, size, hl, depth } = pl;
    let r = Reader::new(data);
    let at = p + hl;
    let guid = r.slice(at, 16).and_then(guid_text).unwrap_or_default();
    let data_off = usize::from(r.u16_le(at + 16).unwrap_or(0));
    let attrs = r.u16_le(at + 18).unwrap_or(0);
    sec.details = json!({
        "guid": guid,
        "guid_name": guid_name(&guid),
        "data_offset": data_off,
        "attributes": format!("{attrs:#06x}"),
        "processing_required": attrs & 1 != 0,
        "authentication_status_valid": attrs & 2 != 0,
    });
    let payload_start = p + data_off;
    let end = p + size;
    if data_off < hl + 20 || payload_start > end {
        sec.not_decoded = Some("the GUID-defined section's data offset is outside the section".into());
        return;
    }
    sec.data_offset = payload_start as u64;
    sec.data_length = (end - payload_start) as u64;
    let payload = r.slice(payload_start, end - payload_start).unwrap_or(&[]);
    match guid.as_str() {
        GUID_LZMA => {
            if depth >= st.opts.max_depth {
                sec.not_decoded = Some("nesting depth limit reached".into());
                return;
            }
            let remaining = st.opts.max_decoded_bytes.saturating_sub(st.decoded).min(MAX_DECODED_SECTION);
            match decompress::lzma(payload, remaining) {
                Ok(bytes) => adopt_decoded(st, bytes, "LZMA", Place { stream, p, size, hl, depth }, payload_start, sec, notes),
                Err(e) => sec.not_decoded = Some(format!("the LZMA payload could not be decoded: {e}")),
            }
        }
        GUID_LZMA_X86 => {
            if depth >= st.opts.max_depth {
                sec.not_decoded = Some("nesting depth limit reached".into());
                return;
            }
            let remaining = st.opts.max_decoded_bytes.saturating_sub(st.decoded).min(MAX_DECODED_SECTION);
            match decompress::lzma(payload, remaining) {
                Ok(mut bytes) => {
                    crate::efi_compress::x86_filter_decode(&mut bytes);
                    adopt_decoded(st, bytes, "LZMA with x86 filter", Place { stream, p, size, hl, depth }, payload_start, sec, notes);
                }
                Err(e) => sec.not_decoded = Some(format!("the LZMA payload could not be decoded: {e}")),
            }
        }
        GUID_TIANO => {
            if depth >= st.opts.max_depth {
                sec.not_decoded = Some("nesting depth limit reached".into());
                return;
            }
            // The payload carries the standard 8-byte size header, then the compressed bits.
            efi_decode_section(st, payload, EfiVariant::Tiano, Place { stream, p, size, hl, depth }, payload_start, sec, notes);
        }
        GUID_BROTLI => {
            if depth >= st.opts.max_depth {
                sec.not_decoded = Some("nesting depth limit reached".into());
                return;
            }
            let remaining = st.opts.max_decoded_bytes.saturating_sub(st.decoded).min(MAX_DECODED_SECTION);
            match brotli_section(payload, remaining) {
                Ok(bytes) => adopt_decoded(st, bytes, "Brotli", Place { stream, p, size, hl, depth }, payload_start, sec, notes),
                Err(e) => sec.not_decoded = Some(format!("the Brotli payload could not be decoded: {e}")),
            }
        }
        GUID_ZLIB_PREFIXED => {
            if depth >= st.opts.max_depth {
                sec.not_decoded = Some("nesting depth limit reached".into());
                return;
            }
            let remaining = st.opts.max_decoded_bytes.saturating_sub(st.decoded).min(MAX_DECODED_SECTION);
            match zlib_prefixed(payload, remaining) {
                Ok((bytes, prefix)) => {
                    if let Some(m) = sec.details.as_object_mut() {
                        m.insert("zlib_prefix_bytes".into(), json!(prefix));
                    }
                    adopt_decoded(st, bytes, "zlib", Place { stream, p, size, hl, depth }, payload_start + prefix, sec, notes);
                }
                Err(e) => sec.not_decoded = Some(format!("the zlib payload could not be decoded: {e}")),
            }
        }
        GUID_CRC32 => {
            let stored = r.u32_le(at + 20);
            let calc = crc32(payload);
            if let Some(m) = sec.details.as_object_mut() {
                m.insert("crc32_stored".into(), json!(stored.map(|v| format!("{v:#010x}"))));
                m.insert("crc32_ok".into(), json!(stored == Some(calc)));
            }
            if depth < st.opts.max_depth {
                sec.children = parse_sections(st, data, stream, payload_start, end, depth + 1, notes);
            }
        }
        _ if attrs & 1 != 0 => {
            sec.not_decoded = Some("the section needs processing by a GUID this tool does not know".into());
        }
        _ => {
            if depth < st.opts.max_depth {
                sec.children = parse_sections(st, data, stream, payload_start, end, depth + 1, notes);
            }
        }
    }
}

/// Brotli GUID-defined payload: an 8-byte little-endian original size, then the Brotli stream.
/// A payload whose first bytes do not give a plausible size is tried as a bare stream. The
/// decoded length must equal the stated size when there is one.
fn brotli_section(payload: &[u8], max_out: u64) -> Result<Vec<u8>, String> {
    let stated = payload.get(..8).and_then(|b| b.try_into().ok()).map(u64::from_le_bytes);
    if let Some(n) = stated.filter(|n| *n <= max_out)
        && let Some(body) = payload.get(8..)
        && let Ok(out) = brotli_capped(body, max_out)
        && out.len() as u64 == n
    {
        return Ok(out);
    }
    brotli_capped(payload, max_out)
}

fn brotli_capped(input: &[u8], max_out: u64) -> Result<Vec<u8>, String> {
    use std::io::Read;
    let cap = usize::try_from(max_out).unwrap_or(usize::MAX);
    let mut dec = brotli_decompressor::Decompressor::new(input, 64 * 1024);
    let mut out = Vec::new();
    let mut chunk = vec![0u8; 64 * 1024];
    loop {
        match dec.read(&mut chunk) {
            Ok(0) => return Ok(out),
            Ok(n) => {
                if out.len().saturating_add(n) > cap {
                    return Err("the output would exceed the size limit".into());
                }
                out.extend_from_slice(chunk.get(..n).unwrap_or(&[]));
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return Err("the compressed stream is damaged".into()),
        }
    }
}

/// Find a zlib stream near the start of the payload (the checksum must verify) and inflate it.
/// Returns the bytes and where the stream began. Layout read from observed images, not a
/// specification: zero padding, a 4-byte length, more padding, then the zlib stream.
fn zlib_prefixed(payload: &[u8], max_out: u64) -> Result<(Vec<u8>, usize), String> {
    let limit = payload.len().min(ZLIB_SCAN);
    let mut last = None;
    for i in 0..limit {
        let (Some(&cmf), Some(&flg)) = (payload.get(i), payload.get(i + 1)) else { break };
        if cmf & 0x0f != 8 || (u16::from(cmf) << 8 | u16::from(flg)) % 31 != 0 {
            continue;
        }
        match crate::firmware::inflate(payload.get(i..).unwrap_or(&[]), true, max_out, true) {
            Ok(inf) => return Ok((inf.data.unwrap_or_default(), i)),
            Err(e) => last = Some(e.to_string()),
        }
    }
    Err(last.unwrap_or_else(|| "no zlib stream header near the start of the payload".into()))
}

/// Decode a standard-compressed payload (either variant) and adopt the result as a stream.
fn efi_decode_section(st: &mut State, payload: &[u8], first: EfiVariant, pl: Place, payload_start: usize, sec: &mut Section, notes: &mut Vec<String>) {
    let remaining = st.opts.max_decoded_bytes.saturating_sub(st.decoded).min(MAX_DECODED_SECTION);
    match efi_compress::efi_auto(payload, remaining, first) {
        Ok((bytes, variant)) => {
            if let Some(m) = sec.details.as_object_mut() {
                m.insert("compression_variant".into(), json!(variant.name()));
            }
            adopt_decoded(st, bytes, &format!("{} compression", variant.name()), pl, payload_start, sec, notes);
        }
        Err(e) => sec.not_decoded = Some(format!("the EFI/Tiano compressed payload could not be decoded: {e}")),
    }
}

/// Record decoded bytes as a new stream and walk their sections (or a volume) as children.
fn adopt_decoded(st: &mut State, bytes: Vec<u8>, what: &str, pl: Place, payload_start: usize, sec: &mut Section, notes: &mut Vec<String>) {
    let Place { stream, p, depth, .. } = pl;
    st.decoded += bytes.len() as u64;
    let id = st.streams.len();
    st.streams.push(Stream {
        id,
        label: format!("{what} payload of the section at {p:#x} in stream {stream}"),
        length: bytes.len() as u64,
        derived_from: Some((stream, payload_start as u64)),
        data: Vec::new(),
    });
    sec.decoded_stream = Some(id);
    sec.children = parse_sections(st, &bytes, id, 0, bytes.len(), depth + 1, notes);
    // Firmware volumes can also sit directly in the decoded bytes.
    if sec.children.is_empty()
        && let Some(v) = crate::firmware::uefi_volume_at(&bytes, 0)
    {
        let vol = parse_volume(st, &bytes, id, 0, usize::try_from(v.length).unwrap_or(0), depth + 1);
        sec.volumes.push(vol);
    }
    if let Some(s) = st.streams.get_mut(id) {
        s.data = bytes;
    }
}

/// The bytes of a stream: the input for 0, the decoded payload otherwise.
pub fn stream_bytes<'a>(tree: &'a Tree, input: &'a [u8], id: usize) -> Option<&'a [u8]> {
    if id == 0 { Some(input) } else { tree.streams.get(id).map(|s| s.data.as_slice()) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::firmware::platform_firmware;
    use craft_anything_testkit::uefi;

    fn tree(img: &[u8]) -> Tree {
        let pf = platform_firmware(img).expect("volume");
        parse_image(img, &pf.volumes, Options::default())
    }

    #[test]
    fn walks_volume_files_and_sections() {
        let img = uefi::image();
        let t = tree(&img);
        let v = &t.volumes[0];
        assert!(v.checksum_ok);
        assert!(v.files.len() >= 3);
        assert!(v.files.iter().all(|f| f.header_checksum_ok));
        let driver = v.files.iter().find(|f| f.file_type == 0x07).unwrap();
        assert_eq!(driver.guid, uefi::DRIVER_GUID);
        let kinds: Vec<u8> = driver.sections.iter().map(|s| s.section_type).collect();
        assert!(kinds.contains(&0x10) && kinds.contains(&0x15) && kinds.contains(&0x13));
        let ui = driver.sections.iter().find(|s| s.section_type == 0x15).unwrap();
        assert_eq!(ui.details["name"], uefi::DRIVER_NAME);
        let depex = driver.sections.iter().find(|s| s.section_type == 0x13).unwrap();
        assert!(depex.details["expression"].as_str().unwrap().contains("END"));
        // Sections lie inside their file.
        for s in &driver.sections {
            assert!(s.offset >= driver.data_offset && s.offset + s.size <= driver.offset + driver.size);
        }
    }

    #[test]
    fn lzma_section_is_decoded_and_nested_volume_found() {
        let img = uefi::image();
        let t = tree(&img);
        let packed = t.volumes[0].files.iter().find(|f| f.guid == uefi::PACKED_GUID).unwrap();
        let outer = &packed.sections[0];
        let id = outer.decoded_stream.expect("decoded");
        assert!(t.streams[id].length > 0 && !t.streams[id].data.is_empty());
        assert!(outer.children.iter().any(|c| c.section_type == 0x10) || !outer.volumes.is_empty());
    }

    #[test]
    fn a_tiano_section_that_does_not_decode_is_listed_as_not_decoded() {
        let img = uefi::image();
        let t = tree(&img);
        let f = t.volumes[0].files.iter().find(|f| f.guid == uefi::TIANO_GUID).unwrap();
        assert!(f.sections[0].not_decoded.is_some() && f.sections[0].children.is_empty());
    }

    /// Inner sections shared by the compression tests: a PE32 image and a user-interface name.
    fn inner_sections() -> Vec<u8> {
        let pe = {
            let img = uefi::image();
            let t = tree(&img);
            let driver = t.volumes[0].files.iter().find(|f| f.guid == uefi::DRIVER_GUID).unwrap();
            let s = driver.sections.iter().find(|s| s.section_type == 0x10).unwrap();
            img[s.data_offset as usize..(s.data_offset + s.data_length) as usize].to_vec()
        };
        uefi::sections(&[uefi::section(0x10, &pe), uefi::section(0x15, &[b'Z', 0, b'Q', 0, 0, 0])])
    }

    fn image_with(body: Vec<u8>) -> Vec<u8> {
        let vol = uefi::volume(&[uefi::ffs_file("abababab-0000-0000-0000-000000000001", 0x07, &uefi::sections(&[body]))], 0x4000);
        let mut img = vec![0xffu8; 0x1000];
        img.extend_from_slice(&vol);
        img.resize(0x10000, 0xff);
        img
    }

    fn first_section(t: &Tree) -> &Section {
        &t.volumes[0].files[0].sections[0]
    }

    #[test]
    fn tiano_guid_defined_sections_are_decoded_and_walked() {
        use crate::efi_compress::{EfiVariant, encoder::encode_literals};
        for variant in [EfiVariant::Tiano, EfiVariant::Efi11] {
            let packed = encode_literals(&inner_sections(), variant);
            let t = tree(&image_with(uefi::guid_defined(GUID_TIANO, 1, &packed)));
            let s = first_section(&t);
            let id = s.decoded_stream.expect("decoded");
            assert!(s.not_decoded.is_none());
            assert!(t.streams[id].derived_from.is_some() && t.streams[id].length > 0);
            let kinds: Vec<u8> = s.children.iter().map(|c| c.section_type).collect();
            assert_eq!(kinds, [0x10, 0x15], "{variant:?}");
            assert_eq!(s.children[1].details["name"], "ZQ");
            // Children point into the decoded stream, not the input.
            assert!(s.children.iter().all(|c| c.stream == id));
            assert_eq!(s.details["compression_variant"], variant.name());
        }
    }

    #[test]
    fn standard_compressed_sections_are_decoded_and_a_damaged_one_is_not() {
        use crate::efi_compress::{EfiVariant, encoder::encode_literals};
        let inner = inner_sections();
        let packed = encode_literals(&inner, EfiVariant::Efi11);
        let mut body = (inner.len() as u32).to_le_bytes().to_vec();
        body.push(1);
        body.extend_from_slice(&packed);
        let t = tree(&image_with(uefi::section(0x01, &body)));
        let s = first_section(&t);
        assert!(s.decoded_stream.is_some());
        assert_eq!(s.children.len(), 2);
        // Flip the declared original size so the stream cannot satisfy it.
        let mut bad = body.clone();
        bad[5 + 4..5 + 8].copy_from_slice(&0x7fff_0000u32.to_le_bytes());
        let t = tree(&image_with(uefi::section(0x01, &bad)));
        let s = first_section(&t);
        assert!(s.decoded_stream.is_none() && s.children.is_empty() && s.not_decoded.is_some());
    }

    /// A Brotli stream holding `data` in one stored (uncompressed) meta-block, built by hand from
    /// the format's bit layout: window bits, meta-block header, raw bytes, empty last block.
    fn brotli_stored(data: &[u8]) -> Vec<u8> {
        assert!(!data.is_empty() && data.len() <= 0x1_0000);
        // Bit 0: window 16. Bit 1: not last. Bits 2-3: 4 nibbles. Bits 4-19: length - 1. Bit 20: stored.
        let head = (((data.len() - 1) as u32) << 4) | (1 << 20);
        let mut v = head.to_le_bytes()[..3].to_vec();
        v.extend_from_slice(data);
        v.push(0x03);
        v
    }

    #[test]
    fn brotli_sections_are_decoded_with_and_without_the_size_header() {
        let inner = inner_sections();
        let stream = brotli_stored(&inner);
        let mut with_size = (inner.len() as u64).to_le_bytes().to_vec();
        with_size.extend_from_slice(&stream);
        for payload in [with_size, stream] {
            let t = tree(&image_with(uefi::guid_defined(GUID_BROTLI, 1, &payload)));
            let s = first_section(&t);
            let id = s.decoded_stream.expect("decoded");
            assert_eq!(t.streams[id].data, inner);
            assert_eq!(s.children.len(), 2);
        }
        let t = tree(&image_with(uefi::guid_defined(GUID_BROTLI, 1, &[0xff; 40])));
        let s = first_section(&t);
        assert!(s.decoded_stream.is_none() && s.not_decoded.is_some());
    }

    #[test]
    fn prefixed_zlib_sections_are_decoded_and_a_bad_checksum_is_not() {
        let inner = inner_sections();
        let z = miniz_oxide::deflate::compress_to_vec_zlib(&inner, 6);
        let mut payload = vec![0u8; 256];
        payload[20..24].copy_from_slice(&(z.len() as u32).to_le_bytes());
        payload.extend_from_slice(&z);
        let t = tree(&image_with(uefi::guid_defined(GUID_ZLIB_PREFIXED, 1, &payload)));
        let s = first_section(&t);
        let id = s.decoded_stream.expect("decoded");
        assert_eq!(t.streams[id].data, inner);
        assert_eq!(s.children.len(), 2);
        assert_eq!(s.details["zlib_prefix_bytes"], 256);
        // The checksum at the end of the stream no longer matches.
        let last = payload.len() - 1;
        payload[last] ^= 0xff;
        let t = tree(&image_with(uefi::guid_defined(GUID_ZLIB_PREFIXED, 1, &payload)));
        let s = first_section(&t);
        assert!(s.decoded_stream.is_none() && s.not_decoded.is_some());
    }

    #[test]
    fn x86_filtered_lzma_sections_are_decoded_after_undoing_the_filter() {
        let mut inner = inner_sections();
        // Code with calls in a section's PE bytes would not survive a filter round trip unless it is undone.
        let before = inner.clone();
        crate::efi_compress::x86_filter(&mut inner, true);
        let mut lz = Vec::new();
        lzma_rs::lzma_compress(&mut std::io::Cursor::new(&inner), &mut lz).unwrap();
        let t = tree(&image_with(uefi::guid_defined(GUID_LZMA_X86, 1, &lz)));
        let s = first_section(&t);
        let id = s.decoded_stream.expect("decoded");
        assert_eq!(t.streams[id].data, before);
        assert_eq!(s.children.len(), 2);
    }

    #[test]
    fn a_damaged_file_size_stops_the_walk_without_losing_earlier_files() {
        let mut img = uefi::image();
        let good = tree(&img).volumes[0].files.len();
        // Corrupt the size of the last file header by walking the tree for its offset.
        let last = tree(&img).volumes[0].files.last().unwrap().offset as usize;
        img[last + 20..last + 23].copy_from_slice(&[0xf0, 0xff, 0x7f]);
        let t = tree(&img);
        assert!(t.volumes[0].files.len() < good);
        assert!(!t.volumes[0].notes.is_empty());
    }
}
