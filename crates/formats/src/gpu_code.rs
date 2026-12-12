//! GPU code objects found inside any file: CUDA fat binary containers (and their wrapper
//! record), standalone cubins (ELF, machine 190), PTX text, AMD GPU code objects (ELF, machine
//! 224) and clang offload bundles. The reader lists what is there, with the stored location of
//! every object, and can list the kernels an object declares. It never disassembles GPU code and
//! never relates kernels to the host code that launches them.
//!
//! Written from the publicly documented container layouts and from measuring real files as data:
//!
//! - Fat binary container: `u32 0xBA55ED50`, `u16 version`, `u16 header_size`, `u64 payload_size`;
//!   entries follow, each with a header (`u16 kind` 1 = PTX, 2 = cubin; `u16 version`; `u32
//!   header_size`; `u64 stored_size`; `u32 compressed_size`; `u32 unknown`; `u16 minor`; `u16
//!   major`; `u32 arch`; `u32 name_offset`; `u32 name_len`; `u64 flags`; `u64 zero`; `u64
//!   decompressed_size`; PTX entries carry a longer header whose size field says so).
//! - Compression: flag 0x2000 marks an entry stored as one LZ4 block; an entry whose payload
//!   starts with the Zstandard frame magic (flag 0x1000 or a declared decompressed size) is one
//!   Zstandard frame. We decode either, and keep the result only when its length equals the
//!   declared decompressed size and it is a valid ELF or PTX text. Any other compression is
//!   reported as encoded, with its location, never guessed.
//! - Offload bundle: the 24-byte magic `__CLANG_OFFLOAD_BUNDLE__`, `u64 count`, then per entry
//!   `u64 offset`, `u64 size`, `u64 id_len` and the id text. A compressed bundle starts with
//!   `CCOB`, `u16 version` (1..=3), `u16 method` (0 zlib, 1 Zstandard), then a total size (`u32`
//!   in version 2, `u64` in version 3; none in version 1), the uncompressed size (`u32` in
//!   versions 1 and 2, `u64` in version 3) and a `u64` hash. The compressed stream follows; the
//!   hash is recorded and not verified. The decoded bytes must start with the bundle magic, and
//!   the entries inside are listed with offsets relative to the decoded bytes.
//! - Wrapper record: `u32 0x466243B1`, `u32 version`, then a pointer to the fat binary (and a
//!   second pointer), each 8 bytes in 64-bit images and 4 in PE32. The pointer is a virtual
//!   address: PE images map it through the section table, ELF images through the loadable
//!   segments, using a relative relocation when the stored pointer is zero.

use crate::bytes::Reader;
use serde::Serialize;
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;

pub const FATBIN_MAGIC: [u8; 4] = [0x50, 0xed, 0x55, 0xba];
pub const WRAPPER_MAGIC: [u8; 4] = [0xb1, 0x43, 0x62, 0x46];
pub const BUNDLE_MAGIC: &[u8; 24] = b"__CLANG_OFFLOAD_BUNDLE__";
pub const EM_CUDA: u16 = 190;
pub const EM_AMDGPU: u16 = 224;
const FLAG_LZ4: u64 = 0x2000;
const FLAG_OTHER_COMPRESSION: u64 = 0x1000;
const ZSTD_MAGIC: [u8; 4] = [0x28, 0xb5, 0x2f, 0xfd];
/// Largest Zstandard window (log2) accepted; the format's own limit for decoders is 27.
const MAX_ZSTD_WINDOW_LOG: u32 = 27;
/// Most entries read from one container.
const MAX_ENTRIES_PER_CONTAINER: usize = 65_536;

#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Most objects listed (the scan stops and says so).
    pub max_objects: usize,
    /// Largest decoded size accepted for one compressed entry.
    pub max_decoded_object: u64,
    /// Decoded bytes the whole scan may produce while checking compressed entries.
    pub max_decoded_total: u64,
    /// Largest PTX text object.
    pub max_ptx_bytes: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Limits { max_objects: 50_000, max_decoded_object: 256 << 20, max_decoded_total: 1 << 30, max_ptx_bytes: 64 << 20 }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    FatbinContainer,
    FatbinWrapper,
    FatbinEntry,
    Cubin,
    PtxText,
    AmdCodeObject,
    OffloadBundle,
    BundleEntry,
    CompressedBundle,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Content {
    Ptx,
    Cubin,
    AmdCode,
    /// Holds other objects, or only points at them.
    Container,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "encoding", rename_all = "snake_case")]
pub enum Encoding {
    /// The bytes at the location are the object.
    Stored,
    /// One LZ4 block that decoded to the declared size and checked out as ELF or PTX.
    Lz4 { decoded_size: u64 },
    /// One Zstandard frame that decoded to the declared size and checked out.
    Zstd { decoded_size: u64 },
    /// One zlib stream (compressed offload bundle) that decoded to the declared size.
    Zlib { decoded_size: u64 },
    /// Stored inside the decoded bytes of another object: `offset` and `size` are positions in
    /// the decoded bytes of object `container`, not in the file.
    Within { container: usize },
    /// Not decoded; the location is where the encoded bytes are.
    Encoded { reason: String },
}

#[derive(Debug, Clone, Serialize)]
pub struct GpuObject {
    /// Position in the list; the tool binds it to the file hash as `<sha8>:<index>`.
    pub index: usize,
    pub kind: Kind,
    pub content: Content,
    pub parent: Option<usize>,
    /// File offset of the stored bytes (the encoded bytes when compressed).
    pub offset: u64,
    pub size: u64,
    #[serde(flatten)]
    pub encoding: Encoding,
    /// `sm_75`, `compute_90`, `gfx90a`...
    pub target: Option<String>,
    /// Entry id or object name when the container gives one.
    pub name: Option<String>,
    pub flags: Option<u64>,
    /// For a wrapper record: the fat binary container its data pointer lands on.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub points_to: Option<usize>,
    pub notes: Vec<String>,
}

impl Encoding {
    /// The object's bytes come from decoding something, not straight from the file.
    pub fn is_decoded(&self) -> bool {
        matches!(self, Encoding::Lz4 { .. } | Encoding::Zstd { .. } | Encoding::Zlib { .. } | Encoding::Within { .. })
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct HostSection {
    pub name: String,
    pub offset: u64,
    pub size: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct Inventory {
    pub host_format: &'static str,
    pub host_sections: Vec<HostSection>,
    pub objects: Vec<GpuObject>,
    /// The object cap stopped the scan.
    pub truncated: bool,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct TargetRow {
    pub target: String,
    pub content: Content,
    pub objects: usize,
    /// Object indexes, up to 64.
    pub object_indexes: Vec<usize>,
}

fn rd(b: &[u8]) -> Reader<'_> {
    Reader::new(b)
}

// ---------------------------------------------------------------------------------------------
// LZ4 block

/// Decode one LZ4 block that must produce exactly `expected` bytes.
pub fn lz4_block(src: &[u8], expected: usize) -> Result<Vec<u8>, &'static str> {
    let mut out: Vec<u8> = Vec::with_capacity(expected);
    let mut i = 0usize;
    while i < src.len() {
        let token = *src.get(i).ok_or("truncated")?;
        i += 1;
        let mut lit = usize::from(token >> 4);
        if lit == 15 {
            loop {
                let b = *src.get(i).ok_or("truncated length")?;
                i += 1;
                lit = lit.checked_add(usize::from(b)).ok_or("length overflow")?;
                if b != 255 {
                    break;
                }
            }
        }
        let end = i.checked_add(lit).ok_or("length overflow")?;
        let chunk = src.get(i..end).ok_or("literal runs past the input")?;
        if out.len() + chunk.len() > expected {
            return Err("output longer than declared");
        }
        out.extend_from_slice(chunk);
        i = end;
        if i >= src.len() {
            break;
        }
        let lo = *src.get(i).ok_or("truncated")?;
        let hi = *src.get(i + 1).ok_or("truncated offset")?;
        i += 2;
        let off = usize::from(lo) | (usize::from(hi) << 8);
        let mut mlen = usize::from(token & 15);
        if mlen == 15 {
            loop {
                let b = *src.get(i).ok_or("truncated length")?;
                i += 1;
                mlen = mlen.checked_add(usize::from(b)).ok_or("length overflow")?;
                if b != 255 {
                    break;
                }
            }
        }
        mlen += 4;
        if off == 0 || off > out.len() {
            return Err("match offset outside the output");
        }
        if out.len() + mlen > expected {
            return Err("output longer than declared");
        }
        for _ in 0..mlen {
            let at = out.len() - off;
            let byte = *out.get(at).ok_or("match offset outside the output")?;
            out.push(byte);
        }
    }
    if out.len() != expected {
        return Err("output shorter than declared");
    }
    Ok(out)
}

// ---------------------------------------------------------------------------------------------
// Zstandard and zlib streams that must produce exactly the declared size

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Codec {
    Lz4,
    Zstd,
    Zlib,
}

/// Window size log2 a Zstandard frame header declares (single-segment frames have no window
/// field; their window is the content size, which the caller bounds).
fn zstd_window_log(frame: &[u8]) -> Option<u32> {
    let desc = *frame.get(4)?;
    if desc & 0x20 != 0 {
        return Some(0);
    }
    Some(10 + u32::from(*frame.get(5)? >> 3))
}

/// Decode one Zstandard frame at the start of `src` into exactly `expected` bytes. Returns the
/// bytes and how many input bytes the frame used.
fn zstd_frame(src: &[u8], expected: usize) -> Result<(Vec<u8>, usize), String> {
    if src.get(..4) != Some(&ZSTD_MAGIC) {
        return Err("no Zstandard frame magic".into());
    }
    if zstd_window_log(src).is_none_or(|w| w > MAX_ZSTD_WINDOW_LOG) {
        return Err(format!("the frame declares a window over 2^{MAX_ZSTD_WINDOW_LOG} bytes"));
    }
    let mut input = src;
    let mut dec = ruzstd::decoding::StreamingDecoder::new(&mut input).map_err(|e| format!("Zstandard header: {e}"))?;
    let mut out = Vec::new();
    // One byte more than declared proves the frame is longer than it says.
    (&mut dec).take(expected as u64 + 1).read_to_end(&mut out).map_err(|e| format!("Zstandard decode failed: {e}"))?;
    drop(dec);
    if out.len() != expected {
        return Err(if out.len() > expected { "output longer than declared".into() } else { "output shorter than declared".into() });
    }
    Ok((out, src.len() - input.len()))
}

/// Decode one zlib stream at the start of `src` into exactly `expected` bytes.
fn zlib_stream(src: &[u8], expected: usize) -> Result<(Vec<u8>, usize), String> {
    use miniz_oxide::inflate::TINFLStatus;
    use miniz_oxide::inflate::core::{DecompressorOxide, decompress, inflate_flags as f};
    // Deflate cannot expand beyond about 1032 to 1.
    if expected as u64 > (src.len() as u64).saturating_mul(1100).saturating_add(64) {
        return Err("the declared size is larger than the stream can produce".into());
    }
    let mut out = vec![0u8; expected];
    let mut d = DecompressorOxide::new();
    let (status, used, written) =
        decompress(&mut d, src, &mut out, 0, f::TINFL_FLAG_PARSE_ZLIB_HEADER | f::TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF | f::TINFL_FLAG_COMPUTE_ADLER32);
    if status != TINFLStatus::Done {
        return Err(format!("zlib decode failed: {status:?}"));
    }
    if written != expected {
        return Err("output shorter than declared".into());
    }
    Ok((out, used))
}

fn decode_stream(codec: Codec, src: &[u8], expected: usize) -> Result<(Vec<u8>, usize), String> {
    match codec {
        Codec::Lz4 => lz4_block(src, expected).map(|v| (v, src.len())).map_err(|e| format!("LZ4 decode failed: {e}")),
        Codec::Zstd => zstd_frame(src, expected),
        Codec::Zlib => zlib_stream(src, expected),
    }
}

/// A compressed offload bundle header.
#[derive(Debug, Clone, Copy)]
struct CcobHeader {
    version: u16,
    method: u16,
    /// Declared size of the whole compressed bundle (versions 2 and 3).
    total: Option<u64>,
    decoded: u64,
    hash: u64,
    header_len: usize,
}

fn ccob_header(b: &[u8]) -> Option<CcobHeader> {
    let r = rd(b);
    if b.get(..4)? != b"CCOB" {
        return None;
    }
    let version = r.u16_le(4)?;
    let method = r.u16_le(6)?;
    if !(1..=3).contains(&version) || method > 1 {
        return None;
    }
    let (total, decoded, hash, header_len) = match version {
        1 => (None, u64::from(r.u32_le(8)?), r.u64_le(12)?, 20),
        2 => (Some(u64::from(r.u32_le(8)?)), u64::from(r.u32_le(12)?), r.u64_le(16)?, 24),
        _ => (Some(r.u64_le(8)?), r.u64_le(16)?, r.u64_le(24)?, 32),
    };
    Some(CcobHeader { version, method, total, decoded, hash, header_len })
}

/// Decode the compressed offload bundle at the start of `b`. The result must start with the
/// bundle magic. Returns the decoded bytes and the bytes of `b` the bundle occupies.
fn ccob_decode(b: &[u8], max_decoded: u64) -> Result<(Vec<u8>, usize), String> {
    let h = ccob_header(b).ok_or("not a compressed offload bundle header")?;
    if h.decoded == 0 || h.decoded > max_decoded {
        return Err(format!("declared decompressed size {} is zero or over the cap {max_decoded}", h.decoded));
    }
    let end = match h.total {
        Some(t) => usize::try_from(t).ok().filter(|&t| t >= h.header_len && t <= b.len()).ok_or("the declared total size does not fit the file")?,
        None => b.len(),
    };
    let payload = b.get(h.header_len..end).ok_or("the header runs past the file")?;
    let codec = if h.method == 0 { Codec::Zlib } else { Codec::Zstd };
    let (out, used) = decode_stream(codec, payload, h.decoded as usize)?;
    if out.get(..BUNDLE_MAGIC.len()) != Some(BUNDLE_MAGIC.as_slice()) {
        return Err("the decoded bytes do not start with the offload bundle magic; not trusted".into());
    }
    Ok((out, if h.total.is_some() { end } else { h.header_len + used }))
}

// ---------------------------------------------------------------------------------------------
// ELF (64-bit little-endian only: what GPU code objects use)

struct Elf<'a> {
    b: &'a [u8],
    machine: u16,
    flags: u32,
    shoff: usize,
    shentsize: usize,
    shnum: usize,
    shstrndx: usize,
}

struct Sec {
    name: u32,
    ty: u32,
    offset: usize,
    size: usize,
    link: usize,
}

const MAX_SECTIONS: usize = 65_535;

impl<'a> Elf<'a> {
    fn parse(b: &'a [u8]) -> Option<Elf<'a>> {
        let r = rd(b);
        if b.get(..4)? != b"\x7fELF" || r.u8(4)? != 2 || r.u8(5)? != 1 {
            return None;
        }
        let shoff = usize::try_from(r.u64_le(40)?).ok()?;
        let shentsize = usize::from(r.u16_le(58)?);
        let shnum = usize::from(r.u16_le(60)?);
        Some(Elf { b, machine: r.u16_le(18)?, flags: r.u32_le(48)?, shoff, shentsize, shnum, shstrndx: usize::from(r.u16_le(62)?) })
    }

    fn sections(&self) -> Vec<Sec> {
        let r = rd(self.b);
        let mut out = Vec::new();
        if self.shoff == 0 || self.shentsize < 64 {
            return out;
        }
        for i in 0..self.shnum.min(MAX_SECTIONS) {
            let Some(at) = i.checked_mul(self.shentsize).and_then(|x| x.checked_add(self.shoff)) else { break };
            let (Some(name), Some(ty), Some(off), Some(size), Some(link)) =
                (r.u32_le(at), r.u32_le(at + 4), r.u64_le(at + 24), r.u64_le(at + 32), r.u32_le(at + 40))
            else {
                break;
            };
            let (Ok(offset), Ok(size)) = (usize::try_from(off), usize::try_from(size)) else { break };
            out.push(Sec { name, ty, offset, size, link: link as usize });
        }
        out
    }

    fn sec_data(&self, s: &Sec) -> &'a [u8] {
        if s.ty == 8 {
            return &[];
        }
        s.offset.checked_add(s.size).and_then(|e| self.b.get(s.offset..e)).unwrap_or(&[])
    }

    fn name_of(&self, secs: &[Sec], s: &Sec) -> String {
        self.str_in(secs.get(self.shstrndx), s.name as usize)
    }

    fn str_in(&self, strsec: Option<&Sec>, off: usize) -> String {
        let Some(st) = strsec else { return String::new() };
        let data = self.sec_data(st);
        let Some(tail) = data.get(off..) else { return String::new() };
        let end = tail.iter().position(|&c| c == 0).unwrap_or(tail.len()).min(4096);
        String::from_utf8_lossy(tail.get(..end).unwrap_or(&[])).into_owned()
    }

    /// Bytes the image occupies according to its own headers, and whether all of it is present.
    fn extent(&self) -> (usize, bool) {
        let r = rd(self.b);
        let mut end = 64usize;
        let phoff = r.u64_le(32).and_then(|v| usize::try_from(v).ok()).unwrap_or(0);
        let phentsize = usize::from(r.u16_le(54).unwrap_or(0));
        let phnum = usize::from(r.u16_le(56).unwrap_or(0));
        if phoff != 0 && phentsize >= 56 {
            end = end.max(phoff.saturating_add(phnum.saturating_mul(phentsize)));
            for i in 0..phnum.min(MAX_SECTIONS) {
                let at = phoff.saturating_add(i.saturating_mul(phentsize));
                if let (Some(o), Some(f)) = (r.u64_le(at + 8), r.u64_le(at + 32)) {
                    end = end.max(usize::try_from(o.saturating_add(f)).unwrap_or(usize::MAX));
                }
            }
        }
        if self.shoff != 0 {
            end = end.max(self.shoff.saturating_add(self.shnum.saturating_mul(self.shentsize)));
            for s in self.sections() {
                if s.ty != 8 {
                    end = end.max(s.offset.saturating_add(s.size));
                }
            }
        }
        (end.min(self.b.len()), end <= self.b.len())
    }
}

/// The SM number a CUDA ELF names in `e_flags`: the low byte in older files, bits 8..16 in newer
/// ones (measured: a file whose flags are 0x06007802 pairs with PTX for sm_120).
pub fn cuda_sm_from_flags(flags: u32) -> Option<u32> {
    let low = flags & 0xff;
    if low >= 20 {
        return Some(low);
    }
    let mid = (flags >> 8) & 0xff;
    (mid >= 20).then_some(mid)
}

/// AMD GPU machine (`e_flags & 0xff`) to its target name; only values we are sure of.
pub fn amdgpu_target(flags: u32) -> Option<&'static str> {
    Some(match flags & 0xff {
        0x20 => "gfx600",
        0x21 => "gfx601",
        0x22 => "gfx700",
        0x23 => "gfx701",
        0x24 => "gfx702",
        0x25 => "gfx703",
        0x26 => "gfx704",
        0x28 => "gfx801",
        0x29 => "gfx802",
        0x2a => "gfx803",
        0x2b => "gfx810",
        0x2c => "gfx900",
        0x2d => "gfx902",
        0x2e => "gfx904",
        0x2f => "gfx906",
        0x30 => "gfx908",
        0x31 => "gfx909",
        0x32 => "gfx90c",
        0x33 => "gfx1010",
        0x34 => "gfx1011",
        0x35 => "gfx1012",
        0x36 => "gfx1030",
        0x37 => "gfx1031",
        0x38 => "gfx1032",
        0x39 => "gfx1033",
        0x3a => "gfx602",
        0x3b => "gfx705",
        0x3c => "gfx805",
        0x3d => "gfx1035",
        0x3e => "gfx1034",
        0x3f => "gfx90a",
        0x41 => "gfx1100",
        0x42 => "gfx1101",
        0x43 => "gfx1102",
        0x44 => "gfx1103",
        0x4c => "gfx942",
        _ => return None,
    })
}

// ---------------------------------------------------------------------------------------------
// PTX text

fn is_text_byte(c: u8) -> bool {
    c == b'\t' || c == b'\n' || c == b'\r' || (0x20..0x7f).contains(&c)
}

/// The text of `bytes` as PTX when it declares `.version`.
fn looks_like_ptx(bytes: &[u8]) -> bool {
    let head = bytes.get(..bytes.len().min(4096)).unwrap_or(&[]);
    find(head, b".version ").is_some_and(|at| find(head.get(at..).unwrap_or(&[]), b".target").is_some())
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() {
        return None;
    }
    hay.windows(needle.len()).position(|w| w == needle)
}

/// `.target` value (the first name when several are listed).
fn ptx_target(text: &str) -> Option<String> {
    let at = text.find(".target")?;
    let rest = text.get(at + 7..)?;
    let name: String = rest.trim_start().chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_').collect();
    (!name.is_empty()).then_some(name)
}

/// PTX with comments removed, so a commented-out `.entry` is not read.
fn strip_comments(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '/' && chars.peek() == Some(&'/') {
            for d in chars.by_ref() {
                if d == '\n' {
                    out.push('\n');
                    break;
                }
            }
        } else if c == '/' && chars.peek() == Some(&'*') {
            chars.next();
            let mut prev = ' ';
            for d in chars.by_ref() {
                if prev == '*' && d == '/' {
                    break;
                }
                prev = d;
            }
            out.push(' ');
        } else {
            out.push(c);
        }
    }
    out
}

// ---------------------------------------------------------------------------------------------
// Virtual addresses of the host image (PE and 64-bit ELF)

struct Seg {
    va: u64,
    off: u64,
    len: u64,
}

struct AddrMap {
    /// Bytes in a pointer of this image (8, or 4 for PE32).
    ptr_size: usize,
    segs: Vec<Seg>,
    /// ELF: pointer slot address to the addend of the relative relocation that fills it.
    rel_values: BTreeMap<u64, u64>,
    /// PE: addresses covered by a base relocation.
    relocated: BTreeSet<u64>,
}

/// One offload bundle table row: offset from the bundle start, size, id.
type BundleRow = (usize, usize, String);

const MAX_RELOCS: usize = 4_000_000;

impl AddrMap {
    fn to_off(&self, va: u64) -> Option<usize> {
        let s = self.segs.iter().find(|s| va >= s.va && va - s.va < s.len)?;
        usize::try_from(s.off + (va - s.va)).ok()
    }

    fn to_va(&self, off: usize) -> Option<u64> {
        let off = off as u64;
        let s = self.segs.iter().find(|s| off >= s.off && off - s.off < s.len)?;
        Some(s.va + (off - s.off))
    }
}

fn pe_map(file: &[u8]) -> Option<AddrMap> {
    let r = rd(file);
    let pe = usize::try_from(r.u32_le(0x3c)?).ok()?;
    if file.get(pe..pe + 4)? != b"PE\0\0" {
        return None;
    }
    let nsec = usize::from(r.u16_le(pe + 6)?);
    let optsz = usize::from(r.u16_le(pe + 20)?);
    let opt = pe + 24;
    let (base, ptr_size, dirs) = match r.u16_le(opt)? {
        0x20b => (r.u64_le(opt + 24)?, 8, opt + 112),
        0x10b => (u64::from(r.u32_le(opt + 28)?), 4, opt + 96),
        _ => return None,
    };
    let hdrs = u64::from(r.u32_le(opt + 60)?).min(file.len() as u64);
    let mut segs = vec![Seg { va: base, off: 0, len: hdrs }];
    for i in 0..nsec.min(96) {
        let at = opt + optsz + i * 40;
        let (Some(vsize), Some(rva), Some(rawsz), Some(raw)) = (r.u32_le(at + 8), r.u32_le(at + 12), r.u32_le(at + 16), r.u32_le(at + 20)) else { break };
        let len = if vsize == 0 { rawsz } else { rawsz.min(vsize) };
        let len = u64::from(len).min((file.len() as u64).saturating_sub(u64::from(raw)));
        segs.push(Seg { va: base.wrapping_add(u64::from(rva)), off: u64::from(raw), len });
    }
    let mut m = AddrMap { ptr_size, segs, rel_values: BTreeMap::new(), relocated: BTreeSet::new() };
    // Base relocation directory (directory 5): blocks of a page address and 16-bit entries.
    if let (Some(rva), Some(size)) = (r.u32_le(dirs + 40), r.u32_le(dirs + 44))
        && let Some(start) = m.to_off(base.wrapping_add(u64::from(rva)))
    {
        let end = start.saturating_add(size as usize).min(file.len());
        let mut p = start;
        while p + 8 <= end && m.relocated.len() < MAX_RELOCS {
            let (Some(page), Some(bsz)) = (r.u32_le(p), r.u32_le(p + 4)) else { break };
            let bsz = bsz as usize;
            if bsz < 8 {
                break;
            }
            for e in (p + 8..(p + bsz).min(end)).step_by(2) {
                let Some(v) = r.u16_le(e) else { break };
                if matches!(v >> 12, 3 | 10) {
                    m.relocated.insert(base.wrapping_add(u64::from(page)).wrapping_add(u64::from(v & 0xfff)));
                }
            }
            p += bsz;
        }
    }
    Some(m)
}

fn elf_map(file: &[u8]) -> Option<AddrMap> {
    let e = Elf::parse(file)?;
    let r = rd(file);
    let phoff = usize::try_from(r.u64_le(32)?).ok()?;
    let phentsize = usize::from(r.u16_le(54)?);
    let phnum = usize::from(r.u16_le(56)?);
    let mut segs = Vec::new();
    if phoff != 0 && phentsize >= 56 {
        for i in 0..phnum.min(MAX_SECTIONS) {
            let at = phoff.checked_add(i.checked_mul(phentsize)?)?;
            if r.u32_le(at) == Some(1)
                && let (Some(off), Some(va), Some(filesz)) = (r.u64_le(at + 8), r.u64_le(at + 16), r.u64_le(at + 32))
            {
                segs.push(Seg { va, off, len: filesz.min((file.len() as u64).saturating_sub(off)) });
            }
        }
    }
    let relative = match e.machine {
        62 => Some(8u64),
        183 => Some(1027),
        243 => Some(3),
        _ => None,
    };
    let mut rel_values = BTreeMap::new();
    if let Some(rel) = relative {
        for sec in e.sections().iter().filter(|s| s.ty == 4) {
            for j in 0..(sec.size / 24).min(MAX_RELOCS) {
                let at = sec.offset.saturating_add(j * 24);
                if let (Some(off), Some(info), Some(add)) = (r.u64_le(at), r.u64_le(at + 8), r.u64_le(at + 16))
                    && info & 0xffff_ffff == rel
                {
                    rel_values.insert(off, add);
                }
            }
        }
    }
    Some(AddrMap { ptr_size: 8, segs, rel_values, relocated: BTreeSet::new() })
}

fn addr_map(file: &[u8]) -> Option<AddrMap> {
    if file.get(..2) == Some(b"MZ") { pe_map(file) } else { elf_map(file) }
}

// ---------------------------------------------------------------------------------------------
// Scan

struct Scan<'a> {
    file: &'a [u8],
    lim: Limits,
    objects: Vec<GpuObject>,
    decoded_total: u64,
    truncated: bool,
    warnings: Vec<String>,
    map: Option<AddrMap>,
    /// (wrapper object, file offset its data pointer lands on), resolved after the scan.
    links: Vec<(usize, usize)>,
}

impl Scan<'_> {
    fn full(&self) -> bool {
        self.objects.len() >= self.lim.max_objects
    }

    fn push(&mut self, mut o: GpuObject) -> Option<usize> {
        if self.full() {
            self.truncated = true;
            return None;
        }
        o.index = self.objects.len();
        let i = o.index;
        self.objects.push(o);
        Some(i)
    }

    fn obj(kind: Kind, content: Content, parent: Option<usize>, offset: usize, size: usize) -> GpuObject {
        GpuObject {
            index: 0,
            kind,
            content,
            parent,
            offset: offset as u64,
            size: size as u64,
            encoding: Encoding::Stored,
            target: None,
            name: None,
            flags: None,
            points_to: None,
            notes: Vec::new(),
        }
    }

    /// A standalone ELF at `at`; returns its length.
    fn elf_at(&mut self, at: usize, parent: Option<usize>, kind_override: Option<Kind>, limit: usize) -> Option<usize> {
        let b = self.file.get(at..)?;
        let b = b.get(..b.len().min(limit))?;
        let elf = Elf::parse(b)?;
        let (len, complete) = elf.extent();
        let (kind, content, target) = match elf.machine {
            EM_CUDA => (Kind::Cubin, Content::Cubin, cuda_sm_from_flags(elf.flags).map(|s| format!("sm_{s}"))),
            EM_AMDGPU => (Kind::AmdCodeObject, Content::AmdCode, amdgpu_target(elf.flags).map(str::to_string)),
            _ => return None,
        };
        let mut o = Self::obj(kind_override.unwrap_or(kind), content, parent, at, len);
        o.target = target;
        o.flags = Some(u64::from(elf.flags));
        if elf.machine == EM_AMDGPU && o.target.is_none() {
            o.notes.push(format!("machine value {:#x} is not in our table of AMD GPU targets", elf.flags & 0xff));
        }
        if !complete {
            o.notes.push("the file ends before the image's own headers say it does".into());
        }
        self.push(o);
        Some(len.max(1))
    }

    fn fatbin_at(&mut self, at: usize) -> Option<usize> {
        let r = rd(self.file);
        if r.u16_le(at + 4)? != 1 {
            return None;
        }
        let hs = usize::from(r.u16_le(at + 6)?);
        if !(16..=4096).contains(&hs) {
            return None;
        }
        let size = usize::try_from(r.u64_le(at + 8)?).ok()?;
        let start = at.checked_add(hs)?;
        // The first entry header must be there before this counts as a container.
        let kind0 = r.u16_le(start)?;
        let ehs0 = r.u32_le(start + 4)?;
        if !(1..=8).contains(&kind0) || !(32..=4096).contains(&ehs0) {
            return None;
        }
        let want_end = start.checked_add(size)?;
        let end = want_end.min(self.file.len());
        let mut c = Self::obj(Kind::FatbinContainer, Content::Container, None, at, end - at);
        c.notes.push(format!("header declares {size} payload bytes after a {hs}-byte header"));
        if want_end > self.file.len() {
            c.notes.push("the file ends inside the container; entries after that point are not listed".into());
        }
        let cidx = self.push(c)?;
        let mut p = start;
        let mut n = 0usize;
        while p + 40 <= end && n < MAX_ENTRIES_PER_CONTAINER {
            n += 1;
            let (Some(kind), Some(ehs), Some(psz), Some(csz), Some(minor), Some(major), Some(arch), Some(noff), Some(nlen), Some(flags)) = (
                r.u16_le(p),
                r.u32_le(p + 4),
                r.u64_le(p + 8),
                r.u32_le(p + 16),
                r.u16_le(p + 24),
                r.u16_le(p + 26),
                r.u32_le(p + 28),
                r.u32_le(p + 32),
                r.u32_le(p + 36),
                r.u64_le(p + 40),
            ) else {
                break;
            };
            let ehs = ehs as usize;
            if !(40..=4096).contains(&ehs) {
                self.warn(format!("fat binary at {at:#x}: entry at {p:#x} has header size {ehs}; the rest of the container is not read"));
                break;
            }
            let dsz = if ehs >= 64 { r.u64_le(p + 56).unwrap_or(0) } else { 0 };
            let payload = p + ehs;
            let Ok(psz) = usize::try_from(psz) else { break };
            let padded_end = payload.saturating_add(psz);
            let content = match kind {
                1 => Content::Ptx,
                2 => Content::Cubin,
                _ => Content::Unknown,
            };
            let lz4 = flags & FLAG_LZ4 != 0;
            let payload_magic = self.file.get(payload..payload.saturating_add(4));
            let zstd = !lz4 && payload_magic == Some(ZSTD_MAGIC.as_slice()) && (flags & FLAG_OTHER_COMPRESSION != 0 || dsz != 0);
            let stored = if lz4 || (zstd && csz > 0 && (csz as usize) <= psz) { csz as usize } else { psz };
            let mut o = Self::obj(Kind::FatbinEntry, content, Some(cidx), payload, stored.min(self.file.len().saturating_sub(payload)));
            o.flags = Some(flags);
            if nlen > 0
                && let Some(s) = r.slice(at.saturating_add(noff as usize), (nlen as usize).min(512))
            {
                o.name = Some(String::from_utf8_lossy(s).trim_end_matches('\0').to_string());
            }
            o.target = match kind {
                1 => Some(format!("compute_{arch}")),
                2 => Some(format!("sm_{arch}")),
                _ => None,
            };
            o.notes.push(format!("entry header: kind {kind}, producer {major}.{minor}, arch {arch}, flags {flags:#x}"));
            if padded_end > end {
                o.notes.push("the entry runs past the end of the container".into());
                o.size = o.size.min(end.saturating_sub(payload) as u64);
            }
            if lz4 {
                self.check_compressed(&mut o, Codec::Lz4, payload, csz as usize, dsz, kind);
            } else if zstd {
                let src_len = if csz > 0 && (csz as usize) <= psz { csz as usize } else { psz };
                self.check_compressed(&mut o, Codec::Zstd, payload, src_len, dsz, kind);
            } else if flags & FLAG_OTHER_COMPRESSION != 0 {
                o.encoding = Encoding::Encoded {
                    reason: format!(
                        "compression flag {FLAG_OTHER_COMPRESSION:#x} is set and the payload does not start with a Zstandard frame; not a scheme we have verified"
                    ),
                };
            } else if kind == 2 {
                let slice = self.file.get(payload..payload.saturating_add(psz).min(end)).unwrap_or(&[]);
                match Elf::parse(slice) {
                    Some(e) if e.machine == EM_CUDA => {
                        let (len, _) = e.extent();
                        o.size = len as u64;
                        if let Some(sm) = cuda_sm_from_flags(e.flags)
                            && sm != arch
                        {
                            o.notes.push(format!("the ELF flags name sm_{sm}; the entry header says {arch}"));
                        }
                    }
                    _ => o.notes.push("the stored bytes are not a CUDA ELF image".into()),
                }
            } else if kind == 1 {
                let slice = self.file.get(payload..payload.saturating_add(psz).min(end)).unwrap_or(&[]);
                let take = slice.iter().position(|&c| !is_text_byte(c)).unwrap_or(slice.len());
                o.size = take as u64;
                let text = String::from_utf8_lossy(slice.get(..take).unwrap_or(&[])).into_owned();
                if let Some(t) = ptx_target(&text) {
                    o.target = Some(t);
                }
                if !looks_like_ptx(slice) {
                    o.notes.push("the stored bytes do not look like PTX text".into());
                }
            }
            if self.push(o).is_none() {
                break;
            }
            let next = padded_end;
            if next <= p {
                break;
            }
            p = next;
        }
        if n >= MAX_ENTRIES_PER_CONTAINER {
            self.truncated = true;
        }
        Some(end - at)
    }

    fn check_compressed(&mut self, o: &mut GpuObject, codec: Codec, payload: usize, csz: usize, dsz: u64, kind: u16) {
        let enc = |why: String| Encoding::Encoded { reason: why };
        if dsz == 0 || dsz > self.lim.max_decoded_object {
            o.encoding = enc(format!("declared decompressed size {dsz} is zero or over the per-object cap {}", self.lim.max_decoded_object));
            return;
        }
        if self.decoded_total.saturating_add(dsz) > self.lim.max_decoded_total {
            o.encoding = enc("the scan's total decode budget is used up; not decoded".into());
            return;
        }
        let Some(src) = payload.checked_add(csz).and_then(|e| self.file.get(payload..e)) else {
            o.encoding = enc("the compressed bytes run past the end of the file".into());
            return;
        };
        let name = if codec == Codec::Zstd { "Zstandard" } else { "LZ4" };
        match decode_stream(codec, src, dsz as usize) {
            Ok((out, _)) => {
                self.decoded_total += dsz;
                let valid = match kind {
                    2 => Elf::parse(&out).is_some_and(|e| e.machine == EM_CUDA),
                    1 => looks_like_ptx(&out),
                    _ => false,
                };
                if valid {
                    o.encoding = if codec == Codec::Zstd { Encoding::Zstd { decoded_size: dsz } } else { Encoding::Lz4 { decoded_size: dsz } };
                    if kind == 1 {
                        let text = String::from_utf8_lossy(&out);
                        if let Some(t) = ptx_target(&text) {
                            o.target = Some(t);
                        }
                    }
                } else {
                    o.encoding = enc(format!("the {name} data decoded to the declared size but the result is not a CUDA ELF or PTX text; not trusted"));
                }
            }
            Err(e) => o.encoding = enc(e),
        }
    }

    fn warn(&mut self, w: String) {
        if self.warnings.len() < 100 {
            self.warnings.push(w);
        }
    }

    fn wrapper_at(&mut self, at: usize) -> Option<usize> {
        let r = rd(self.file);
        let version = r.u32_le(at + 4)?;
        if !(1..=2).contains(&version) {
            return None;
        }
        let ptr = self.map.as_ref().map_or(8, |m| m.ptr_size);
        let data = if ptr == 4 { u64::from(r.u32_le(at + 8)?) } else { r.u64_le(at + 8)? };
        let len = 8 + 2 * ptr;
        let mut o = Self::obj(Kind::FatbinWrapper, Content::Container, None, at, len.min(self.file.len() - at));
        let mut land = None;
        match &self.map {
            None => o.notes.push(format!("wrapper version {version}; the data pointer {data:#x} is a virtual address and this file has no address map (PE or 64-bit ELF), so it is not followed")),
            Some(m) => {
                let mut value = data;
                if value == 0
                    && let Some(slot) = m.to_va(at + 8)
                    && let Some(&a) = m.rel_values.get(&slot)
                {
                    value = a;
                    o.notes.push(format!("the stored pointer is zero; the relative relocation at {slot:#x} supplies {a:#x}"));
                } else if let Some(slot) = m.to_va(at + 8)
                    && m.relocated.contains(&slot)
                {
                    o.notes.push("the pointer slot is covered by a base relocation; the stored value is for the preferred image base".into());
                }
                match m.to_off(value) {
                    None => o.notes.push(format!("wrapper version {version}; the data pointer {value:#x} does not map to bytes stored in the file")),
                    Some(off) if self.file.get(off..off + 4) == Some(FATBIN_MAGIC.as_slice()) => {
                        o.notes.push(format!("wrapper version {version}; the data pointer {value:#x} maps to file offset {off:#x}, which starts a fat binary"));
                        land = Some(off);
                    }
                    Some(off) => o.notes.push(format!(
                        "wrapper version {version}; the data pointer {value:#x} maps to file offset {off:#x}, which does not start a fat binary (first bytes {:02x?})",
                        self.file.get(off..off.saturating_add(4)).unwrap_or(&[])
                    )),
                }
            }
        }
        let idx = self.push(o)?;
        if let Some(off) = land {
            self.links.push((idx, off));
        }
        Some(len)
    }

    /// Entries of a bundle table read from `b` (the bundle starts at `at`). Returns the size of
    /// the table and the entries as (offset from the bundle start, size, id).
    fn bundle_table(b: &[u8], at: usize) -> Option<(usize, Vec<BundleRow>)> {
        let r = rd(b);
        let count = usize::try_from(r.u64_le(at + 24)?).ok()?;
        if count > 4096 {
            return None;
        }
        let mut p = at + 32;
        let mut entries = Vec::new();
        for _ in 0..count {
            let off = usize::try_from(r.u64_le(p)?).ok()?;
            let size = usize::try_from(r.u64_le(p + 8)?).ok()?;
            let idlen = usize::try_from(r.u64_le(p + 16)?).ok()?;
            if idlen > 512 {
                return None;
            }
            let id = String::from_utf8_lossy(r.slice(p + 24, idlen)?).into_owned();
            entries.push((off, size, id));
            p = p.checked_add(24)?.checked_add(idlen)?;
        }
        Some((p - at, entries))
    }

    /// List bundle entries. `data` holds the bundle from `base`; `within` names the object whose
    /// decoded bytes `data` is, when it is not the file.
    fn bundle_entries(&mut self, cidx: usize, entries: Vec<BundleRow>, data: &[u8], base: usize, within: Option<usize>) {
        for (off, size, id) in entries {
            let start = base.saturating_add(off);
            let mut o = Self::obj(Kind::BundleEntry, Content::Unknown, Some(cidx), start, size);
            if let Some(container) = within {
                o.encoding = Encoding::Within { container };
            }
            o.name = Some(id.clone());
            o.target = id.rsplit('-').next().filter(|t| t.starts_with("gfx") || t.starts_with("sm_")).map(str::to_string);
            match start.checked_add(size).and_then(|e| data.get(start..e)) {
                None => o.notes.push("the entry's range is outside the data".into()),
                Some(_) if size == 0 => o.notes.push("empty entry (a placeholder for the host)".into()),
                Some(bytes) => {
                    if let Some(e) = Elf::parse(bytes) {
                        match e.machine {
                            EM_AMDGPU => {
                                o.content = Content::AmdCode;
                                if let (Some(t), Some(id_t)) = (amdgpu_target(e.flags), o.target.as_deref())
                                    && t != id_t
                                    && !id_t.starts_with(t)
                                {
                                    o.notes.push(format!("the ELF flags name {t}; the entry id says {id_t}"));
                                }
                                o.flags = Some(u64::from(e.flags));
                            }
                            EM_CUDA => {
                                o.content = Content::Cubin;
                                o.flags = Some(u64::from(e.flags));
                            }
                            _ => o.notes.push(format!("ELF machine {}", e.machine)),
                        }
                    } else if looks_like_ptx(bytes) {
                        o.content = Content::Ptx;
                    } else {
                        o.notes.push("the payload is not a GPU code format we read".into());
                    }
                }
            }
            if self.push(o).is_none() {
                break;
            }
        }
    }

    fn bundle_at(&mut self, at: usize) -> Option<usize> {
        let (table, entries) = Self::bundle_table(self.file, at)?;
        let mut extent = table;
        for (off, size, _) in &entries {
            extent = extent.max(off.saturating_add(*size));
        }
        let end = at.saturating_add(extent).min(self.file.len());
        let c = Self::obj(Kind::OffloadBundle, Content::Container, None, at, end - at);
        let cidx = self.push(c)?;
        let file = self.file;
        self.bundle_entries(cidx, entries, file, at, None);
        Some(end - at)
    }

    fn compressed_bundle_at(&mut self, at: usize) -> Option<usize> {
        let tail = self.file.get(at..)?;
        let h = ccob_header(tail)?;
        let method = if h.method == 0 { "zlib" } else { "Zstandard" };
        let mut size = h.total.and_then(|t| usize::try_from(t).ok()).filter(|&t| t >= h.header_len && t <= tail.len()).unwrap_or(h.header_len.min(tail.len()));
        let mut o = Self::obj(Kind::CompressedBundle, Content::Container, None, at, size);
        o.flags = Some(h.hash);
        o.notes.push(format!(
            "compressed offload bundle: version {}, method {method}, {} bytes uncompressed, header hash {:#018x} (recorded, not verified)",
            h.version, h.decoded, h.hash
        ));
        let mut inner = None;
        if self.decoded_total.saturating_add(h.decoded) > self.lim.max_decoded_total {
            o.encoding = Encoding::Encoded { reason: "the scan's total decode budget is used up; not decoded".into() };
        } else {
            match ccob_decode(tail, self.lim.max_decoded_object) {
                Ok((dec, used)) => {
                    self.decoded_total += h.decoded;
                    size = used;
                    o.size = used as u64;
                    o.encoding = if h.method == 0 { Encoding::Zlib { decoded_size: h.decoded } } else { Encoding::Zstd { decoded_size: h.decoded } };
                    inner = Some(dec);
                }
                Err(e) => o.encoding = Encoding::Encoded { reason: format!("compressed offload bundle ({method}) not decoded: {e}") },
            }
        }
        let cidx = self.push(o)?;
        if let Some(dec) = inner {
            match Self::bundle_table(&dec, 0) {
                Some((_, entries)) => self.bundle_entries(cidx, entries, &dec, 0, Some(cidx)),
                None => self.warn(format!("compressed offload bundle at {at:#x}: the decoded bundle's table is not readable")),
            }
        }
        Some(size.max(1))
    }

    fn ptx_at(&mut self, at: usize) -> Option<usize> {
        let tail = self.file.get(at..)?;
        let cap = usize::try_from(self.lim.max_ptx_bytes).unwrap_or(usize::MAX);
        let end = tail.iter().take(cap).position(|&c| !is_text_byte(c)).unwrap_or(tail.len().min(cap));
        let bytes = tail.get(..end)?;
        // Needs the target directive close by, or it is only a version string.
        let head = bytes.get(..bytes.len().min(1024))?;
        let t = find(head, b".target")?;
        let text = String::from_utf8_lossy(bytes.get(t..bytes.len().min(t + 128))?).into_owned();
        let mut o = Self::obj(Kind::PtxText, Content::Ptx, None, at, end);
        o.target = ptx_target(&text);
        o.notes.push("starts at the .version directive; leading comment lines are not included".into());
        self.push(o);
        Some(end.max(1))
    }
}

fn host_sections(file: &[u8]) -> (&'static str, Vec<HostSection>) {
    let r = rd(file);
    let mut out = Vec::new();
    if file.get(..2) == Some(b"MZ") {
        let Some(pe) = r.u32_le(0x3c).and_then(|v| usize::try_from(v).ok()) else { return ("pe", out) };
        if file.get(pe..pe + 4) != Some(b"PE\0\0") {
            return ("raw", out);
        }
        let (Some(n), Some(opt)) = (r.u16_le(pe + 6), r.u16_le(pe + 20)) else { return ("pe", out) };
        let table = pe + 24 + usize::from(opt);
        for i in 0..usize::from(n).min(96) {
            let at = table + i * 40;
            let Some(name) = r.slice(at, 8) else { break };
            let name = String::from_utf8_lossy(name).trim_end_matches('\0').to_string();
            if name.to_ascii_lowercase().starts_with(".nv") {
                out.push(HostSection { name, offset: u64::from(r.u32_le(at + 20).unwrap_or(0)), size: u64::from(r.u32_le(at + 16).unwrap_or(0)) });
            }
        }
        return ("pe", out);
    }
    if let Some(e) = Elf::parse(file) {
        let secs = e.sections();
        for s in &secs {
            let name = e.name_of(&secs, s);
            if name.starts_with(".nv") || name.contains("nv_fatbin") {
                out.push(HostSection { name, offset: s.offset as u64, size: s.size as u64 });
            }
        }
        let fmt = if e.machine == EM_CUDA {
            "cubin"
        } else if e.machine == EM_AMDGPU {
            "amdgpu_elf"
        } else {
            "elf"
        };
        return (fmt, out);
    }
    let magic = r.u32_le(0).unwrap_or(0);
    if matches!(magic, 0xfeed_face | 0xfeed_facf | 0xcefa_edfe | 0xcffa_edfe | 0xcafe_babe) {
        return ("macho", out);
    }
    ("raw", out)
}

/// Find every GPU code object in `file`.
pub fn inventory(file: &[u8], lim: Limits) -> Inventory {
    let (host_format, host_sections) = host_sections(file);
    let mut s = Scan { file, lim, objects: Vec::new(), decoded_total: 0, truncated: false, warnings: Vec::new(), map: addr_map(file), links: Vec::new() };
    let mut i = 0usize;
    while i < file.len() && !s.full() {
        let Some(&c) = file.get(i) else { break };
        let adv = match c {
            0x50 if file.get(i..i + 4) == Some(&FATBIN_MAGIC) => s.fatbin_at(i),
            0xb1 if file.get(i..i + 4) == Some(&WRAPPER_MAGIC) => s.wrapper_at(i),
            0x7f if file.get(i..i + 4) == Some(b"\x7fELF") => s.elf_at(i, None, None, usize::MAX),
            b'_' if file.get(i..i + 24) == Some(BUNDLE_MAGIC.as_slice()) => s.bundle_at(i),
            b'C' if file.get(i..i + 4) == Some(b"CCOB") => s.compressed_bundle_at(i),
            b'.' if file.get(i..i + 9) == Some(b".version ") && (i == 0 || file.get(i - 1).is_some_and(|&p| !p.is_ascii_alphanumeric())) => s.ptx_at(i),
            _ => None,
        };
        i += adv.unwrap_or(1);
    }
    if s.full() {
        s.truncated = true;
    }
    for (w, off) in std::mem::take(&mut s.links) {
        let target = s.objects.iter().position(|o| o.kind == Kind::FatbinContainer && o.offset == off as u64);
        match target {
            Some(t) => {
                if let Some(o) = s.objects.get_mut(w) {
                    o.points_to = Some(t);
                }
                let woff = s.objects.get(w).map_or(0, |w| w.offset);
                if let Some(o) = s.objects.get_mut(t) {
                    o.notes.push(format!("described by the wrapper record at {woff:#x}"));
                }
            }
            None => {
                if let Some(o) = s.objects.get_mut(w) {
                    o.notes.push(format!("no fat binary container was listed at file offset {off:#x}; its header or the object cap stopped it"));
                }
            }
        }
    }
    Inventory { host_format, host_sections, objects: s.objects, truncated: s.truncated, warnings: s.warnings }
}

/// Distinct targets with the objects that carry each.
pub fn targets(inv: &Inventory) -> Vec<TargetRow> {
    let mut map: BTreeMap<(String, u8), TargetRow> = BTreeMap::new();
    for o in &inv.objects {
        if matches!(o.content, Content::Container) {
            continue;
        }
        let Some(t) = &o.target else { continue };
        let rank = match o.content {
            Content::Ptx => 0,
            Content::Cubin => 1,
            Content::AmdCode => 2,
            _ => 3,
        };
        let row = map.entry((t.clone(), rank)).or_insert_with(|| TargetRow { target: t.clone(), content: o.content, objects: 0, object_indexes: Vec::new() });
        row.objects += 1;
        if row.object_indexes.len() < 64 {
            row.object_indexes.push(o.index);
        }
    }
    map.into_values().collect()
}

/// The bytes of one object, decoded when it is stored compressed and the scheme is known.
pub fn object_bytes<'a>(file: &'a [u8], inv: &Inventory, o: &GpuObject, max_decoded: u64) -> Result<Cow<'a, [u8]>, String> {
    object_bytes_cached(file, inv, o, max_decoded, &mut None)
}

/// Like `object_bytes`; `cache` keeps the last decoded container so entries of one compressed
/// bundle are not decoded again for each.
fn object_bytes_cached<'a>(
    file: &'a [u8],
    inv: &Inventory,
    o: &GpuObject,
    max_decoded: u64,
    cache: &mut Option<(usize, Vec<u8>)>,
) -> Result<Cow<'a, [u8]>, String> {
    let range = |len: usize| -> Result<(usize, usize), String> {
        let off = usize::try_from(o.offset).map_err(|_| "offset out of range".to_string())?;
        let end = off.checked_add(usize::try_from(o.size).unwrap_or(usize::MAX)).ok_or("range overflow")?;
        if end > len {
            return Err("the object's range is outside the file".to_string());
        }
        Ok((off, end))
    };
    match &o.encoding {
        Encoding::Encoded { reason } => Err(reason.clone()),
        _ if o.content == Content::Container => Err("a container; select its entries".into()),
        Encoding::Stored => {
            let (off, end) = range(file.len())?;
            file.get(off..end).map(Cow::Borrowed).ok_or_else(|| "the object's range is outside the file".to_string())
        }
        Encoding::Lz4 { decoded_size } | Encoding::Zstd { decoded_size } | Encoding::Zlib { decoded_size } => {
            if *decoded_size > max_decoded {
                return Err(format!("decoded size {decoded_size} is over the cap {max_decoded}"));
            }
            let (off, end) = range(file.len())?;
            let src = file.get(off..end).ok_or("the object's range is outside the file")?;
            let codec = match o.encoding {
                Encoding::Zstd { .. } => Codec::Zstd,
                Encoding::Zlib { .. } => Codec::Zlib,
                _ => Codec::Lz4,
            };
            decode_stream(codec, src, *decoded_size as usize).map(|(v, _)| Cow::Owned(v))
        }
        Encoding::Within { container } => {
            let c = inv.objects.get(*container).ok_or("the container object is missing")?;
            if cache.as_ref().is_none_or(|(i, _)| i != container) {
                let start = usize::try_from(c.offset).map_err(|_| "offset out of range".to_string())?;
                let tail = file.get(start..).ok_or("the container is outside the file")?;
                let (dec, _) = ccob_decode(tail, max_decoded)?;
                *cache = Some((*container, dec));
            }
            let dec = &cache.as_ref().ok_or("no decoded container")?.1;
            let (off, end) = range(dec.len()).map_err(|_| "the entry's range is outside the decoded bundle".to_string())?;
            Ok(Cow::Owned(dec.get(off..end).ok_or("the entry's range is outside the decoded bundle")?.to_vec()))
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Kernels

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum KernelSource {
    PtxEntry,
    CubinSymbol,
    AmdKernelDescriptor,
}

#[derive(Debug, Clone, Serialize)]
pub struct Kernel {
    /// Raw name as written (not demangled).
    pub name: String,
    pub source: KernelSource,
    /// Parameter count when the source states one (PTX parameter list, cubin attribute).
    pub params: Option<u32>,
    pub objects: Vec<usize>,
    pub targets: Vec<String>,
    /// `stored` (read from the bytes as they are in the file), `decoded` (after decompressing) or `both`.
    pub provenance: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub struct ObjectKernelCoverage {
    pub object: usize,
    /// `complete`, `partial` (a cap or a malformed table cut the list) or `unsupported`.
    pub status: &'static str,
    pub kernels: usize,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct KernelReport {
    pub kernels: Vec<Kernel>,
    pub coverage: Vec<ObjectKernelCoverage>,
}

struct Found {
    name: String,
    params: Option<u32>,
}

fn ptx_kernels(text: &str, max: usize) -> (Vec<Found>, bool) {
    let clean = strip_comments(text);
    let mut out = Vec::new();
    let mut rest = clean.as_str();
    while let Some(at) = rest.find(".entry") {
        let after = rest.get(at + 6..).unwrap_or("");
        rest = after;
        if !after.starts_with(|c: char| c.is_whitespace()) {
            continue;
        }
        let trimmed = after.trim_start();
        let name: String = trimmed.chars().take_while(|c| !c.is_whitespace() && *c != '(' && *c != '{' && *c != ';').collect();
        if name.is_empty() {
            continue;
        }
        let tail = trimmed.get(name.len()..).unwrap_or("").trim_start();
        let params = if let Some(list) = tail.strip_prefix('(') {
            let close = list.find(')').unwrap_or(list.len());
            let body = list.get(..close).unwrap_or("");
            Some(body.matches(".param").count() as u32)
        } else {
            Some(0)
        };
        if out.len() >= max {
            return (out, true);
        }
        out.push(Found { name, params });
    }
    (out, false)
}

fn elf_symbols(e: &Elf<'_>, secs: &[Sec]) -> Vec<(String, u8, u16, u8, usize)> {
    // (name, type, section index, st_other, size)
    let r = rd(e.b);
    let mut out = Vec::new();
    for s in secs.iter().filter(|s| s.ty == 2 || s.ty == 11) {
        let strsec = secs.get(s.link);
        let n = s.size / 24;
        for j in 0..n.min(2_000_000) {
            let at = s.offset.saturating_add(j * 24);
            let (Some(nm), Some(info), Some(other), Some(shndx), Some(size)) = (r.u32_le(at), r.u8(at + 4), r.u8(at + 5), r.u16_le(at + 6), r.u64_le(at + 16))
            else {
                break;
            };
            out.push((e.str_in(strsec, nm as usize), info & 15, shndx, other, size as usize));
        }
    }
    out
}

fn cubin_kernels(bytes: &[u8], max: usize) -> Result<(Vec<Found>, bool), String> {
    let e = Elf::parse(bytes).ok_or("not a 64-bit little-endian ELF")?;
    let secs = e.sections();
    if secs.is_empty() {
        return Err("no section table".into());
    }
    let names: Vec<String> = secs.iter().map(|s| e.name_of(&secs, s)).collect();
    let mut out: Vec<Found> = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for (name, ty, _shndx, other, _) in elf_symbols(&e, &secs) {
        if ty != 2 || name.is_empty() {
            continue;
        }
        let info_name = format!(".nv.info.{name}");
        let info_sec = names.iter().position(|n| *n == info_name);
        // Entry kernels carry the entry bit in st_other (0x10) and their own .nv.info section.
        if other & 0x10 == 0 && info_sec.is_none() {
            continue;
        }
        if !seen.insert(name.clone()) {
            continue;
        }
        if out.len() >= max {
            return Ok((out, true));
        }
        let params = info_sec.and_then(|i| secs.get(i)).map(|s| kparam_count(e.sec_data(s)));
        out.push(Found { name, params });
    }
    Ok((out, false))
}

/// Parameters named by the `.nv.info.<kernel>` parameter-info attributes (attribute 0x17, a
/// 12-byte record whose bytes 4..6 are the parameter ordinal): the count of distinct ordinals.
fn kparam_count(data: &[u8]) -> u32 {
    let r = rd(data);
    let mut p = 0usize;
    let mut ords = std::collections::BTreeSet::new();
    while p + 4 <= data.len() {
        let (Some(fmt), Some(attr), Some(sz)) = (r.u8(p), r.u8(p + 1), r.u16_le(p + 2)) else { break };
        p += 4;
        if fmt == 4 {
            if attr == 0x17
                && let Some(o) = r.u16_le(p + 4)
            {
                ords.insert(o);
            }
            p = p.saturating_add(usize::from(sz));
        }
    }
    ords.len() as u32
}

fn amd_kernels(bytes: &[u8], max: usize) -> Result<(Vec<Found>, bool), String> {
    let e = Elf::parse(bytes).ok_or("not a 64-bit little-endian ELF")?;
    let secs = e.sections();
    if secs.is_empty() {
        return Err("no section table".into());
    }
    let mut out: Vec<Found> = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for (name, _ty, _shndx, _other, _) in elf_symbols(&e, &secs) {
        let Some(k) = name.strip_suffix(".kd") else { continue };
        if k.is_empty() || !seen.insert(k.to_string()) {
            continue;
        }
        if out.len() >= max {
            return Ok((out, true));
        }
        out.push(Found { name: k.to_string(), params: None });
    }
    Ok((out, false))
}

/// The kernels the chosen objects declare. Containers and objects whose encoding is not known are
/// reported as unsupported with their location kept in the inventory.
pub fn kernels(file: &[u8], inv: &Inventory, chosen: &[usize], max_kernels: usize, max_decoded: u64) -> KernelReport {
    type Key = (String, KernelSource);
    let mut map: BTreeMap<Key, Kernel> = BTreeMap::new();
    let mut coverage = Vec::new();
    let mut cache: Option<(usize, Vec<u8>)> = None;
    for &idx in chosen {
        let Some(o) = inv.objects.get(idx) else { continue };
        if o.content == Content::Container {
            coverage.push(ObjectKernelCoverage { object: idx, status: "unsupported", kernels: 0, reason: Some("a container; choose its entries".into()) });
            continue;
        }
        let bytes = match object_bytes_cached(file, inv, o, max_decoded, &mut cache) {
            Ok(b) => b,
            Err(reason) => {
                coverage.push(ObjectKernelCoverage { object: idx, status: "unsupported", kernels: 0, reason: Some(reason) });
                continue;
            }
        };
        let decoded = o.encoding.is_decoded();
        let remaining = max_kernels.saturating_sub(map.len()).max(1);
        let res = match o.content {
            Content::Ptx => {
                let text = String::from_utf8_lossy(&bytes);
                let (f, cut) = ptx_kernels(&text, remaining);
                Ok((f, cut, KernelSource::PtxEntry))
            }
            Content::Cubin => cubin_kernels(&bytes, remaining).map(|(f, c)| (f, c, KernelSource::CubinSymbol)),
            Content::AmdCode => amd_kernels(&bytes, remaining).map(|(f, c)| (f, c, KernelSource::AmdKernelDescriptor)),
            _ => Err("no kernel reader for this content".to_string()),
        };
        match res {
            Err(reason) => coverage.push(ObjectKernelCoverage { object: idx, status: "unsupported", kernels: 0, reason: Some(reason) }),
            Ok((found, cut, source)) => {
                let n = found.len();
                let mut capped = cut;
                for f in found {
                    if map.len() >= max_kernels && !map.contains_key(&(f.name.clone(), source)) {
                        capped = true;
                        continue;
                    }
                    let k = map.entry((f.name.clone(), source)).or_insert_with(|| Kernel {
                        name: f.name.clone(),
                        source,
                        params: f.params,
                        objects: Vec::new(),
                        targets: Vec::new(),
                        provenance: if decoded { "decoded" } else { "stored" },
                    });
                    if k.params.is_none() {
                        k.params = f.params;
                    }
                    if !k.objects.contains(&idx) {
                        k.objects.push(idx);
                    }
                    if let Some(t) = &o.target
                        && !k.targets.contains(t)
                    {
                        k.targets.push(t.clone());
                    }
                    let this = if decoded { "decoded" } else { "stored" };
                    if k.provenance != this {
                        k.provenance = "both";
                    }
                }
                coverage.push(ObjectKernelCoverage {
                    object: idx,
                    status: if capped { "partial" } else { "complete" },
                    kernels: n,
                    reason: capped.then(|| format!("stopped at the kernel cap {max_kernels}")),
                });
            }
        }
    }
    KernelReport { kernels: map.into_values().collect(), coverage }
}

/// PTX text of an object (decoded when needed), as UTF-16 units from `offset`, at most `limit`
/// units, never splitting a surrogate pair. Returns the slice and the total unit count.
pub fn utf16_page(text: &str, offset: usize, limit: usize) -> (String, usize) {
    let mut pos = 0usize;
    let mut out = String::new();
    for c in text.chars() {
        let w = c.len_utf16();
        if pos >= offset && pos + w <= offset.saturating_add(limit) {
            out.push(c);
        }
        pos += w;
    }
    (out, pos)
}
