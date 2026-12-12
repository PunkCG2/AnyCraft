//! Types, global variables, functions and locals from a Microsoft PDB file, mapped into the
//! model [`crate::dwarf_types`] uses so layouts, address lookup and C declaration text work
//! unchanged.
//!
//! Written from the public description of the formats: the MSF 7.00 container (superblock, block
//! map, stream directory), the TPI stream's type records, the IPI stream's id records (function
//! ids, the source line of a type), the DBI stream's substreams and the CodeView symbol records.
//! Addresses are relative virtual addresses; [`crate::dwarf_types::DwarfTypes::apply_image_base`]
//! makes them virtual addresses. Entry "offsets" in the model are type indices (one per TPI record,
//! simple built-in types included); typedefs, which a PDB keeps as symbols, get offsets from
//! [`SYNTHETIC_BASE`]. Every read is bounds-checked, every count capped, and nothing recurses.

use crate::FormatError;
use crate::dwarf_locations::{LocRange, MAX_RANGES, cv_register_name, ranges_text};
use crate::dwarf_types::{
    Access, Die, Dim, DwarfTypes, Encoding, Enumerator, Extra, ExtraKind, Function, Global, Kind, Limits, Local, LocalLocation, MAX_LOCALS, MAX_MEMBERS,
    MAX_RETAINED, Member, RawValue, SourceLoc, UnitInfo,
};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

/// The MSF 7.00 magic that starts every modern PDB.
pub const MSF_MAGIC: &[u8; 32] = b"Microsoft C/C++ MSF 7.00\r\n\x1a\x44\x53\0\0\0";
/// Offsets of entries that are not type records (typedefs from symbols) start here.
pub const SYNTHETIC_BASE: u64 = 1 << 32;
/// Largest single stream read.
const MAX_STREAM: usize = 1 << 30;
const MAX_DIRECTORY: usize = 256 << 20;
const MAX_STREAMS: usize = 1 << 20;
const MAX_NAME: usize = 1024;
/// Longest field list continuation chain followed for one type.
const MAX_FIELDLIST_CHAIN: usize = 64;

/// Whether `data` starts like a PDB (MSF 7.00) file.
pub fn is_pdb(data: &[u8]) -> bool {
    data.starts_with(MSF_MAGIC)
}

/// What the PDB file says about itself and how much of it was read.
#[derive(Debug, Clone, Default, Serialize)]
pub struct PdbInfo {
    pub block_size: u32,
    pub streams: usize,
    pub guid: Option<String>,
    pub age: Option<u32>,
    pub machine: Option<String>,
    pub type_index_begin: u32,
    pub type_index_end: u32,
    pub type_records_read: usize,
    pub symbol_records_read: u64,
    pub modules: usize,
    pub modules_read: usize,
    pub section_headers: usize,
    /// Type records of kinds this reader does not map (kind, count), the most common first.
    pub unmapped_type_records: Vec<(String, usize)>,
    pub forward_references_resolved: usize,
    pub forward_references_unresolved: usize,
    pub typedefs_from_symbols: usize,
    pub member_pointers: usize,
    /// Records read from the IPI (id) stream.
    pub id_records_read: usize,
    /// Types that got a source file and line from the IPI stream.
    pub source_lines: usize,
    /// Functions named by a `LF_FUNC_ID` or `LF_MFUNC_ID` record.
    pub function_ids: usize,
}

/// The CodeView debug record a PE file holds about its PDB.
#[derive(Debug, Clone, Serialize)]
pub struct PdbReference {
    pub path: String,
    pub guid: String,
    pub age: u32,
}

/// Where a PE file says its PDB is (the CodeView debug directory entry), without opening it.
pub fn pe_pdb_reference(data: &[u8]) -> Option<PdbReference> {
    use object::Object;
    let file = object::File::parse(data).ok()?;
    if !matches!(file.format(), object::BinaryFormat::Pe) {
        return None;
    }
    let cv = file.pdb_info().ok().flatten()?;
    Some(PdbReference { path: String::from_utf8_lossy(cv.path()).into_owned(), guid: guid_text(&cv.guid()), age: cv.age() })
}

/// The image base a PE file asks to be loaded at (its optional header's `ImageBase`).
pub fn pe_image_base(data: &[u8]) -> Option<u64> {
    use object::Object;
    let file = object::File::parse(data).ok()?;
    matches!(file.format(), object::BinaryFormat::Pe).then(|| file.relative_address_base())
}

fn guid_text(g: &[u8; 16]) -> String {
    let d1 = u32::from_le_bytes([g[0], g[1], g[2], g[3]]);
    let d2 = u16::from_le_bytes([g[4], g[5]]);
    let d3 = u16::from_le_bytes([g[6], g[7]]);
    let tail: String = g[8..].iter().map(|b| format!("{b:02x}")).collect();
    format!("{d1:08x}-{d2:04x}-{d3:04x}-{}-{}", &tail[..4], &tail[4..])
}

// ---------------------------------------------------------------------------------------------
// Bounds-checked reading

struct Rd<'a> {
    b: &'a [u8],
    p: usize,
}

enum Num {
    I(i64),
    U(u64),
}

impl Num {
    fn as_u64(&self) -> Option<u64> {
        match *self {
            Num::U(v) => Some(v),
            Num::I(v) => u64::try_from(v).ok(),
        }
    }
}

impl<'a> Rd<'a> {
    fn new(b: &'a [u8]) -> Self {
        Rd { b, p: 0 }
    }
    fn left(&self) -> usize {
        self.b.len().saturating_sub(self.p)
    }
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.p.checked_add(n)?;
        let s = self.b.get(self.p..end)?;
        self.p = end;
        Some(s)
    }
    fn u8(&mut self) -> Option<u8> {
        self.take(1).and_then(|s| s.first().copied())
    }
    fn u16(&mut self) -> Option<u16> {
        self.take(2).and_then(|s| Some(u16::from_le_bytes(s.try_into().ok()?)))
    }
    fn u32(&mut self) -> Option<u32> {
        self.take(4).and_then(|s| Some(u32::from_le_bytes(s.try_into().ok()?)))
    }
    fn i32(&mut self) -> Option<i32> {
        self.u32().map(|v| v as i32)
    }
    fn peek(&self) -> Option<u8> {
        self.b.get(self.p).copied()
    }
    fn skip(&mut self, n: usize) -> Option<()> {
        self.take(n).map(|_| ())
    }
    fn cstr(&mut self) -> Option<String> {
        let rest = self.b.get(self.p..)?;
        let n = rest.iter().position(|b| *b == 0)?;
        self.p += n + 1;
        let raw = rest.get(..n)?;
        let raw = if raw.len() > MAX_NAME { raw.get(..MAX_NAME)? } else { raw };
        Some(String::from_utf8_lossy(raw).into_owned())
    }
    /// A numeric leaf: a value below 0x8000 or a typed integer after its leaf kind.
    fn numeric(&mut self) -> Option<Num> {
        let k = self.u16()?;
        if k < 0x8000 {
            return Some(Num::U(u64::from(k)));
        }
        Some(match k {
            0x8000 => Num::I(i64::from(self.u8()? as i8)),
            0x8001 => Num::I(i64::from(self.u16()? as i16)),
            0x8002 => Num::U(u64::from(self.u16()?)),
            0x8003 => Num::I(i64::from(self.i32()?)),
            0x8004 => Num::U(u64::from(self.u32()?)),
            0x8009 => Num::I(i64::from_le_bytes(self.take(8)?.try_into().ok()?)),
            0x800a => Num::U(u64::from_le_bytes(self.take(8)?.try_into().ok()?)),
            _ => return None,
        })
    }
}

// ---------------------------------------------------------------------------------------------
// The MSF container

struct StreamEntry {
    size: usize,
    blocks: Vec<u32>,
}

struct Msf<'a> {
    data: &'a [u8],
    block_size: usize,
    streams: Vec<Option<StreamEntry>>,
}

impl<'a> Msf<'a> {
    fn open(data: &'a [u8]) -> Result<Msf<'a>, FormatError> {
        let bad = |m: &str| FormatError::Malformed(format!("PDB container: {m}"));
        if !is_pdb(data) {
            return Err(bad("not an MSF 7.00 file"));
        }
        let mut r = Rd::new(data);
        r.skip(MSF_MAGIC.len()).ok_or_else(|| bad("truncated"))?;
        let block_size = r.u32().ok_or_else(|| bad("truncated superblock"))? as usize;
        let _free_map = r.u32().ok_or_else(|| bad("truncated superblock"))?;
        let _num_blocks = r.u32().ok_or_else(|| bad("truncated superblock"))?;
        let dir_bytes = r.u32().ok_or_else(|| bad("truncated superblock"))? as usize;
        let _unknown = r.u32().ok_or_else(|| bad("truncated superblock"))?;
        let map_block = r.u32().ok_or_else(|| bad("truncated superblock"))? as usize;
        if !(512..=65536).contains(&block_size) || !block_size.is_power_of_two() {
            return Err(bad("the block size is not a power of two from 512 to 65536"));
        }
        if dir_bytes > MAX_DIRECTORY {
            return Err(FormatError::TooLarge(format!("the stream directory claims {dir_bytes} bytes")));
        }
        let avail_blocks = data.len() / block_size;
        let block = |i: u32| -> Option<&'a [u8]> {
            let i = i as usize;
            if i >= avail_blocks {
                return None;
            }
            data.get(i.checked_mul(block_size)?..i.checked_add(1)?.checked_mul(block_size)?)
        };
        let dir_blocks = dir_bytes.div_ceil(block_size);
        if dir_blocks.checked_mul(4).is_none_or(|n| n > block_size) {
            return Err(FormatError::Unsupported("a stream directory whose block list spans more than one block".into()));
        }
        let map = block(map_block as u32).ok_or_else(|| bad("the block map lies outside the file"))?;
        let mut mr = Rd::new(map);
        let mut dir = Vec::with_capacity(dir_bytes);
        for _ in 0..dir_blocks {
            let b = mr.u32().ok_or_else(|| bad("the block map is short"))?;
            dir.extend_from_slice(block(b).ok_or_else(|| bad("a directory block lies outside the file"))?);
        }
        dir.truncate(dir_bytes);
        let mut d = Rd::new(&dir);
        let n = d.u32().ok_or_else(|| bad("the stream directory is empty"))? as usize;
        if n > MAX_STREAMS || n.checked_mul(4).is_none_or(|b| b > d.left()) {
            return Err(bad("the stream count does not fit the directory"));
        }
        let mut sizes = Vec::with_capacity(n);
        for _ in 0..n {
            let s = d.u32().ok_or_else(|| bad("the stream sizes are short"))?;
            sizes.push(if s == u32::MAX { None } else { Some(s as usize) });
        }
        let mut streams = Vec::with_capacity(n);
        let mut total_blocks = 0usize;
        for s in sizes {
            let Some(size) = s else {
                streams.push(None);
                continue;
            };
            let count = size.div_ceil(block_size);
            total_blocks = total_blocks.saturating_add(count);
            // Blocks are never shared between streams, so the streams together cannot hold more
            // than the file does: a hostile directory cannot make us build more than that.
            if total_blocks > avail_blocks || count.checked_mul(4).is_none_or(|b| b > d.left()) {
                return Err(bad("the stream directory claims more blocks than the file holds"));
            }
            let mut blocks = Vec::with_capacity(count);
            for _ in 0..count {
                blocks.push(d.u32().ok_or_else(|| bad("a block list is short"))?);
            }
            streams.push(Some(StreamEntry { size, blocks }));
        }
        Ok(Msf { data, block_size, streams })
    }

    fn stream(&self, i: usize) -> Result<Vec<u8>, String> {
        let e = self.streams.get(i).and_then(Option::as_ref).ok_or_else(|| format!("stream {i} does not exist"))?;
        if e.size > MAX_STREAM {
            return Err(format!("stream {i} is {} bytes, over the {MAX_STREAM} byte cap", e.size));
        }
        let mut out = Vec::with_capacity(e.size);
        for b in &e.blocks {
            let start = (*b as usize).checked_mul(self.block_size).ok_or("a block index overflows")?;
            let end = start.checked_add(self.block_size).ok_or("a block index overflows")?;
            let slice = self.data.get(start..end).ok_or_else(|| format!("stream {i} uses a block beyond the end of the file"))?;
            out.extend_from_slice(slice);
        }
        out.truncate(e.size);
        Ok(out)
    }
}

// ---------------------------------------------------------------------------------------------
// Simple (built-in) types

struct SimpleBase {
    name: &'static str,
    size: u64,
    enc: Encoding,
}

fn simple_base(kind: u32) -> Option<SimpleBase> {
    let b = |name, size, enc| Some(SimpleBase { name, size, enc });
    match kind {
        0x08 => b("HRESULT", 4, Encoding::Signed),
        0x10 => b("signed char", 1, Encoding::SignedChar),
        0x11 => b("short", 2, Encoding::Signed),
        0x12 => b("long", 4, Encoding::Signed),
        0x13 => b("__int64", 8, Encoding::Signed),
        0x14 => b("__int128", 16, Encoding::Signed),
        0x20 => b("unsigned char", 1, Encoding::UnsignedChar),
        0x21 => b("unsigned short", 2, Encoding::Unsigned),
        0x22 => b("unsigned long", 4, Encoding::Unsigned),
        0x23 => b("unsigned __int64", 8, Encoding::Unsigned),
        0x24 => b("unsigned __int128", 16, Encoding::Unsigned),
        0x30 => b("bool", 1, Encoding::Boolean),
        0x31 => b("bool16", 2, Encoding::Boolean),
        0x32 => b("bool32", 4, Encoding::Boolean),
        0x33 => b("bool64", 8, Encoding::Boolean),
        0x40 => b("float", 4, Encoding::Float),
        0x41 => b("double", 8, Encoding::Float),
        0x42 => b("long double", 10, Encoding::Float),
        0x43 => b("__float128", 16, Encoding::Float),
        0x44 => b("float48", 6, Encoding::Float),
        0x50 => b("_Complex float", 8, Encoding::Complex),
        0x51 => b("_Complex double", 16, Encoding::Complex),
        0x52 => b("_Complex long double", 20, Encoding::Complex),
        0x53 => b("_Complex __float128", 32, Encoding::Complex),
        0x68 => b("__int8", 1, Encoding::Signed),
        0x69 => b("unsigned __int8", 1, Encoding::Unsigned),
        0x70 => b("char", 1, Encoding::SignedChar),
        0x71 => b("wchar_t", 2, Encoding::Unsigned),
        0x72 => b("short", 2, Encoding::Signed),
        0x73 => b("unsigned short", 2, Encoding::Unsigned),
        0x74 => b("int", 4, Encoding::Signed),
        0x75 => b("unsigned int", 4, Encoding::Unsigned),
        0x76 => b("__int64", 8, Encoding::Signed),
        0x77 => b("unsigned __int64", 8, Encoding::Unsigned),
        0x78 => b("__int128", 16, Encoding::Signed),
        0x79 => b("unsigned __int128", 16, Encoding::Unsigned),
        0x7a => b("char16_t", 2, Encoding::Utf),
        0x7b => b("char32_t", 4, Encoding::Utf),
        0x7c => b("char8_t", 1, Encoding::Utf),
        _ => None,
    }
}

fn simple_pointer_size(mode: u32) -> Option<u64> {
    Some(match mode {
        1 => 2,
        2..=4 => 4,
        5 => 6,
        6 => 8,
        _ => return None,
    })
}

/// A name with its enclosing scopes split off: (last component, the whole name when it has more).
fn split_scope(full: &str) -> (String, Option<String>) {
    let b = full.as_bytes();
    let mut depth = 0i32;
    let mut last = None;
    let mut i = 0usize;
    while i < b.len() {
        match b[i] {
            b'<' | b'(' => depth += 1,
            b'>' | b')' => depth = depth.saturating_sub(1),
            b':' if depth == 0 && b.get(i + 1) == Some(&b':') => {
                last = Some(i);
                i += 1;
            }
            _ => {}
        }
        i += 1;
    }
    match last {
        Some(i) if i + 2 < full.len() => (full.get(i + 2..).unwrap_or(full).to_string(), Some(full.to_string())),
        _ => (full.to_string(), None),
    }
}

fn anonymous(name: &str) -> bool {
    name.starts_with("<unnamed") || name.starts_with("<anonymous") || name.starts_with("__unnamed") || name.is_empty()
}

/// The register a frame-pointer-relative location is relative to, from the procedure's
/// `S_FRAMEPROC` encoding (1 stack pointer, 2 frame pointer, 3 the third choice).
fn frame_register(machine: u16, code: u8) -> Option<&'static str> {
    Some(match (machine, code) {
        (0x8664, 1) => "rsp",
        (0x8664, 2) => "rbp",
        (0x8664, 3) => "r13",
        (0x14c, 1) => "esp",
        (0x14c, 2) => "ebp",
        (0x14c, 3) => "ebx",
        (0xaa64, 1) => "sp",
        (0xaa64, 2) => "fp",
        _ => return None,
    })
}

fn signed_text(base: &str, off: i64) -> String {
    match off {
        0 => format!("[{base}]"),
        o if o > 0 => format!("[{base}+{o:#x}]"),
        o => format!("[{base}-{:#x}]", o.unsigned_abs()),
    }
}

fn access_of(attr: u16) -> Option<Access> {
    match attr & 3 {
        1 => Some(Access::Private),
        2 => Some(Access::Protected),
        3 => Some(Access::Public),
        _ => None,
    }
}

fn parse_id_record(kind: u16, body: &[u8]) -> Option<IdRec> {
    let mut r = Rd::new(body);
    Some(match kind {
        0x1601 => {
            let _scope = r.u32()?;
            IdRec::Func { ty: r.u32()?, name: r.cstr()? }
        }
        0x1602 => IdRec::MFunc { class: r.u32()?, ty: r.u32()?, name: r.cstr()? },
        0x1605 => IdRec::Str { sub: r.u32()?, text: r.cstr()? },
        0x1604 => {
            let n = r.u32()? as usize;
            let mut v = Vec::new();
            for _ in 0..n.min(256) {
                v.push(r.u32()?);
            }
            IdRec::Substr(v)
        }
        0x1606 | 0x1607 => IdRec::UdtSrc { ty: r.u32()?, file: r.u32()?, line: r.u32()? },
        _ => return None,
    })
}

fn push_extra(die: &mut Die, x: Extra) {
    if die.extras.len() >= MAX_MEMBERS {
        die.items_capped = true;
    } else {
        die.extras.push(x);
    }
}

/// One record of the IPI (id) stream.
#[derive(Clone)]
enum IdRec {
    Func { ty: u32, name: String },
    MFunc { class: u32, ty: u32, name: String },
    Str { sub: u32, text: String },
    Substr(Vec<u32>),
    UdtSrc { ty: u32, file: u32, line: u32 },
}

// ---------------------------------------------------------------------------------------------
// Type records

/// A forward declaration or a definition seen while converting: (type index, kind, name, unique name).
type Named = (u32, Kind, Option<String>, Option<String>);

struct Builder<'a> {
    /// The TPI record area.
    tpi: &'a [u8],
    /// Offset of each record's length field in `tpi`; entry `i` is type index `begin + i`.
    recs: Vec<u32>,
    begin: u32,
    out: DwarfTypes,
    simple_used: BTreeSet<u32>,
    unmapped: BTreeMap<u16, usize>,
    fwd: Vec<Named>,
    defs: Vec<Named>,
    next_synthetic: u64,
    machine: u16,
    ptr_default: u64,
    member_pointers: usize,
    ipi: Vec<Option<IdRec>>,
    ipi_begin: u32,
    /// Function type index to the id records that name functions of that type.
    ipi_funcs: HashMap<u32, Vec<u32>>,
    // symbols
    sections: Vec<u32>,
    seen: HashSet<(u16, u32, u64)>,
    typedef_seen: HashSet<(String, Option<u64>)>,
    want_locals: bool,
    symbol_records: u64,
}

/// Where the symbol walk is: scope depth, the function being read, the last `S_LOCAL`.
struct Scope {
    depth: usize,
    func: Option<usize>,
    last_local: Option<(usize, u32)>,
    /// The procedure's frame pointer registers: (for locals, for parameters), encoded.
    frame: (u8, u8),
}

impl<'a> Builder<'a> {
    fn rec(&self, idx: u32) -> Option<(u16, &'a [u8])> {
        let i = idx.checked_sub(self.begin)? as usize;
        let at = *self.recs.get(i)? as usize;
        let tpi: &'a [u8] = self.tpi;
        let mut r = Rd::new(tpi);
        r.p = at;
        let len = r.u16()? as usize;
        let kind = r.u16()?;
        let body = r.take(len.checked_sub(2)?)?;
        Some((kind, body))
    }

    /// A type index as a model reference; none is `void`.
    fn tref(&mut self, idx: u32) -> Option<u64> {
        if idx == 0 || (idx < 0x1000 && idx & 0xff == 3 && idx & 0x700 == 0) {
            return None;
        }
        if idx < 0x1000 {
            self.simple_used.insert(idx);
        }
        Some(u64::from(idx))
    }

    fn synthetic(&mut self) -> u64 {
        let v = self.next_synthetic;
        self.next_synthetic = self.next_synthetic.saturating_add(1);
        v
    }

    fn new_die(&self, offset: u64, kind: Kind, name: Option<String>) -> Die {
        let (name, qualified_name) = match name {
            Some(n) => {
                let (short, q) = split_scope(&n);
                (Some(short), q)
            }
            None => (None, None),
        };
        let mut d = Die::blank(offset, 0, kind);
        d.name = name;
        d.qualified_name = qualified_name;
        d
    }

    /// `(underlying type, bit length, bit position)` when `idx` is a bit-field record.
    fn bitfield(&self, idx: u32) -> Option<(u32, u8, u8)> {
        let (kind, body) = self.rec(idx)?;
        if kind != 0x1205 {
            return None;
        }
        let mut r = Rd::new(body);
        Some((r.u32()?, r.u8()?, r.u8()?))
    }

    /// Fill members or enumerators from the field list at `idx`, following continuations.
    fn fields_into(&mut self, mut idx: u32, die: &mut Die) {
        for _ in 0..MAX_FIELDLIST_CHAIN {
            let Some((0x1203, body)) = self.rec(idx) else { return };
            let mut r = Rd::new(body);
            let mut next = None;
            while r.left() > 0 {
                if let Some(b) = r.peek()
                    && b >= 0xf0
                {
                    // A pad leaf names how many bytes it covers, itself included; 0 would never advance.
                    // Padding that runs past the record's end ends the list; skipping nothing would repeat forever.
                    if r.skip(usize::from(b & 0xf).max(1)).is_none() {
                        break;
                    }
                    continue;
                }
                let Some(k) = r.u16() else { break };
                if self.field_entry(k, &mut r, die, &mut next).is_none() {
                    break;
                }
            }
            match next {
                Some(n) => idx = n,
                None => return,
            }
        }
    }

    fn field_entry(&mut self, k: u16, r: &mut Rd<'_>, die: &mut Die, next: &mut Option<u32>) -> Option<()> {
        match k {
            0x150d => {
                let _attr = r.u16()?;
                let ty = r.u32()?;
                let off = r.numeric()?.as_u64()?;
                let name = r.cstr()?;
                if die.members.len() >= MAX_MEMBERS {
                    die.items_capped = true;
                    return Some(());
                }
                let mut m = Member { name: Some(name), location: Some(off), ..Default::default() };
                match self.bitfield(ty) {
                    Some((base, len, pos)) => {
                        m.ty = self.tref(base);
                        m.bit_size = Some(u64::from(len));
                        m.data_bit_offset = off.checked_mul(8)?.checked_add(u64::from(pos));
                    }
                    None => m.ty = self.tref(ty),
                }
                die.members.push(m);
            }
            0x1400..=0x1402 => {
                let attr = r.u16()?;
                let ty = r.u32()?;
                if k != 0x1400 {
                    // A virtual base takes no fixed offset: where its table pointer sits and the
                    // base's index in that table say where it is.
                    let _vbptr = r.u32()?;
                    let vbpoff = r.numeric()?.as_u64();
                    let vboff = r.numeric()?.as_u64();
                    let ty = self.tref(ty);
                    let mut x = Extra::new(ExtraKind::VirtualBase, None, ty);
                    x.access = access_of(attr);
                    x.is_virtual = true;
                    x.vbptr_offset = vbpoff;
                    x.vbtable_index = vboff;
                    push_extra(die, x);
                    return Some(());
                }
                let location = Some(r.numeric()?.as_u64()?);
                if die.members.len() >= MAX_MEMBERS {
                    die.items_capped = true;
                    return Some(());
                }
                let ty = self.tref(ty);
                die.members.push(Member { ty, location, base_class: true, ..Default::default() });
            }
            0x1502 => {
                let _attr = r.u16()?;
                let raw = match r.numeric()? {
                    Num::I(v) => RawValue::Signed(v),
                    Num::U(v) => RawValue::Unsigned { value: v, bits: 64 },
                };
                let name = r.cstr()?;
                if die.enumerators.len() >= MAX_MEMBERS {
                    die.items_capped = true;
                    return Some(());
                }
                die.enumerators.push(Enumerator { name, raw });
            }
            // A static data member lives outside the object.
            0x150e => {
                let attr = r.u16()?;
                let ty = r.u32()?;
                let name = r.cstr()?;
                let ty = self.tref(ty);
                let mut x = Extra::new(ExtraKind::StaticMember, Some(name), ty);
                x.access = access_of(attr);
                push_extra(die, x);
            }
            // Member functions: one record per name (a list of overloads) or per single function.
            0x150f => {
                let _count = r.u16()?;
                let list = r.u32()?;
                let name = r.cstr()?;
                if let Some((0x1206, body)) = self.rec(list) {
                    let mut lr = Rd::new(body);
                    while lr.left() >= 8 {
                        let (Some(attr), Some(_pad), Some(ty)) = (lr.u16(), lr.u16(), lr.u32()) else { break };
                        let vt = if matches!((attr >> 2) & 7, 4 | 6) { lr.u32() } else { None };
                        let x = self.method(&name, attr, ty, vt);
                        push_extra(die, x);
                    }
                }
            }
            0x1511 => {
                let attr = r.u16()?;
                let ty = r.u32()?;
                let vt = if matches!((attr >> 2) & 7, 4 | 6) { Some(r.u32()?) } else { None };
                let name = r.cstr()?;
                let x = self.method(&name, attr, ty, vt);
                push_extra(die, x);
            }
            // A type declared inside the record.
            0x1510 | 0x1512 => {
                let attr = r.u16()?;
                let ty = r.u32()?;
                let name = r.cstr()?;
                let ty = self.tref(ty);
                let mut x = Extra::new(ExtraKind::NestedType, Some(name), ty);
                if k == 0x1512 {
                    x.access = access_of(attr);
                }
                push_extra(die, x);
            }
            // The pointer to the virtual function table: real storage, at the start of the
            // object where a class that introduces virtual functions keeps it.
            0x1409 => {
                let _pad = r.u16()?;
                let ty = r.u32()?;
                if die.members.len() >= MAX_MEMBERS {
                    die.items_capped = true;
                    return Some(());
                }
                let ty = self.tref(ty);
                die.members.push(Member { name: Some("__vfptr".into()), ty, location: Some(0), artificial: true, ..Default::default() });
            }
            0x140c => r.skip(10)?,
            // Friends and member access changes: nothing to list.
            0x140a => r.skip(6)?,
            0x150c | 0x1513 => {
                r.skip(6)?;
                r.cstr()?;
            }
            0x1404 => {
                r.skip(2)?;
                *next = Some(r.u32()?);
            }
            _ => return None,
        }
        Some(())
    }

    /// A member function from its attribute bits (access, property, compiler-generated).
    fn method(&mut self, name: &str, attr: u16, ty: u32, vtable_offset: Option<u32>) -> Extra {
        let ty = self.tref(ty);
        let prop = (attr >> 2) & 7;
        let mut x = Extra::new(ExtraKind::Method, Some(name.to_string()), ty);
        x.access = access_of(attr);
        x.is_virtual = matches!(prop, 1 | 4 | 5 | 6);
        x.pure = matches!(prop, 5 | 6);
        x.is_static = prop == 2;
        x.artificial = attr & 0x20 != 0;
        x.vtable_offset = vtable_offset.map(u64::from);
        x
    }

    fn record_named(&mut self, mut d: Die, idx: u32, prop: u16, unique: Option<String>) {
        d.declaration = prop & 0x80 != 0;
        let entry = (idx, d.kind, d.qualified_name.clone().or_else(|| d.name.clone()), unique);
        if d.declaration {
            self.fwd.push(entry);
        } else {
            self.defs.push(entry);
        }
        self.out.add_die(d);
    }

    /// Convert one record. `Some(true)` mapped, `Some(false)` a kind this reader does not map,
    /// `None` malformed.
    fn convert(&mut self, idx: u32, kind: u16, body: &[u8]) -> Option<bool> {
        let mut r = Rd::new(body);
        let off = u64::from(idx);
        match kind {
            0x1504 | 0x1505 | 0x1519 => {
                let _count = r.u16()?;
                let prop = r.u16()?;
                let field = r.u32()?;
                r.skip(8)?;
                let size = r.numeric()?.as_u64()?;
                let name = r.cstr()?;
                let unique = if prop & 0x200 != 0 { r.cstr() } else { None };
                let mut d = self.new_die(off, if kind == 0x1504 { Kind::Class } else { Kind::Struct }, Some(name));
                if prop & 0x80 == 0 {
                    d.byte_size = Some(size);
                    self.fields_into(field, &mut d);
                }
                self.record_named(d, idx, prop, unique);
            }
            0x1506 => {
                let _count = r.u16()?;
                let prop = r.u16()?;
                let field = r.u32()?;
                let size = r.numeric()?.as_u64()?;
                let name = r.cstr()?;
                let unique = if prop & 0x200 != 0 { r.cstr() } else { None };
                let mut d = self.new_die(off, Kind::Union, Some(name));
                if prop & 0x80 == 0 {
                    d.byte_size = Some(size);
                    self.fields_into(field, &mut d);
                }
                self.record_named(d, idx, prop, unique);
            }
            0x1507 => {
                let _count = r.u16()?;
                let prop = r.u16()?;
                let utype = r.u32()?;
                let field = r.u32()?;
                let name = r.cstr()?;
                let unique = if prop & 0x200 != 0 { r.cstr() } else { None };
                let mut d = self.new_die(off, Kind::Enum, Some(name));
                d.target = self.tref(utype);
                if prop & 0x80 == 0 {
                    self.fields_into(field, &mut d);
                }
                self.record_named(d, idx, prop, unique);
            }
            0x1002 => {
                let ty = r.u32()?;
                let attr = r.u32()?;
                let mode = (attr >> 5) & 7;
                let size = u64::from((attr >> 13) & 0x3f);
                let by_type = match attr & 0x1f {
                    0..=2 => Some(2),
                    0x0a => Some(4),
                    0x0b => Some(6),
                    0x0c => Some(8),
                    _ => None,
                };
                let size = if size != 0 { size } else { by_type.unwrap_or(self.ptr_default) };
                let (konst, volatile) = (attr & 0x400 != 0, attr & 0x200 != 0);
                let mut d = if matches!(mode, 2 | 3) {
                    self.member_pointers += 1;
                    let class = r.u32()?;
                    let repr = r.u16()?;
                    let mut d = self.new_die(off, Kind::MemberPointer, None);
                    d.target = self.tref(ty);
                    d.container = self.tref(class);
                    d.representation = Some(match repr {
                        2 => "data member, single inheritance",
                        3 => "data member, multiple inheritance",
                        4 => "data member, virtual inheritance",
                        5 => "data member, most general",
                        6 => "member function, single inheritance",
                        7 => "member function, multiple inheritance",
                        8 => "member function, virtual inheritance",
                        9 => "member function, most general",
                        _ => "undefined",
                    });
                    d.byte_size = Some(size);
                    d
                } else {
                    let k = match mode {
                        1 => Kind::Reference,
                        4 => Kind::RvalueReference,
                        _ => Kind::Pointer,
                    };
                    let mut d = self.new_die(off, k, None);
                    d.target = self.tref(ty);
                    d.byte_size = Some(size);
                    d
                };
                if konst || volatile {
                    // The pointer moves to a synthetic entry; the type index names the
                    // qualifier around it.
                    let inner = self.synthetic();
                    d.offset = inner;
                    self.out.add_die(d);
                    let mut chain = Vec::new();
                    if konst {
                        chain.push(Kind::Const);
                    }
                    if volatile {
                        chain.push(Kind::Volatile);
                    }
                    let mut top = inner;
                    while let Some(k) = chain.pop() {
                        let o = if chain.is_empty() { off } else { self.synthetic() };
                        let mut q = self.new_die(o, k, None);
                        q.target = Some(top);
                        self.out.add_die(q);
                        top = o;
                    }
                } else {
                    self.out.add_die(d);
                }
            }
            0x1001 => {
                let ty = r.u32()?;
                let mods = r.u16()?;
                let mut top = self.tref(ty);
                let kinds: Vec<Kind> = [(1u16, Kind::Const), (2, Kind::Volatile)].into_iter().filter(|(b, _)| mods & b != 0).map(|(_, k)| k).collect();
                if kinds.is_empty() {
                    // Only `unaligned`: a name for the type itself.
                    let mut d = self.new_die(off, Kind::Typedef, None);
                    d.target = top;
                    self.out.add_die(d);
                    return Some(true);
                }
                for (i, k) in kinds.iter().enumerate() {
                    let o = if i + 1 == kinds.len() { off } else { self.synthetic() };
                    let mut d = self.new_die(o, *k, None);
                    d.target = top;
                    self.out.add_die(d);
                    top = Some(o);
                }
            }
            0x1503 => {
                let elem = r.u32()?;
                let _index = r.u32()?;
                let size = r.numeric()?.as_u64()?;
                let mut d = self.new_die(off, Kind::Array, None);
                d.target = self.tref(elem);
                d.byte_size = Some(size);
                d.dims.push(Dim { count: None, variable_length: false });
                self.out.add_die(d);
            }
            0x1008 | 0x1009 => {
                let ret = r.u32()?;
                let mut class = None;
                if kind == 0x1009 {
                    class = Some(r.u32()?);
                    r.skip(4)?;
                }
                r.skip(2)?;
                let _count = r.u16()?;
                let args = r.u32()?;
                let mut d = self.new_die(off, Kind::Subroutine, None);
                d.target = self.tref(ret);
                d.container = class.and_then(|c| self.tref(c));
                if let Some((0x1201, b)) = self.rec(args) {
                    let mut ar = Rd::new(b);
                    let n = ar.u32()? as usize;
                    for i in 0..n {
                        let Some(t) = ar.u32() else { break };
                        if i >= MAX_MEMBERS {
                            d.items_capped = true;
                            break;
                        }
                        if t == 0 && i + 1 == n {
                            d.variadic = true;
                        } else {
                            let t = self.tref(t);
                            d.params.push(t);
                        }
                    }
                }
                self.out.add_die(d);
            }
            // The shape of a virtual function table: only its size is known.
            0x000a => {
                let count = u64::from(r.u16()?);
                let mut d = self.new_die(off, Kind::Struct, Some("__vtable_shape".into()));
                d.byte_size = Some(count.saturating_mul(self.ptr_default));
                d.declaration = true;
                self.out.add_die(d);
            }
            // Helper records the entries above refer to, and records with nothing to map.
            0x1203 | 0x1201 | 0x1205 | 0x1206 | 0x1500 | 0x1501 => {}
            _ => return Some(false),
        }
        Some(true)
    }

    /// The entries for the simple type indices that were referenced.
    fn add_simple_types(&mut self) {
        let used: Vec<u32> = self.simple_used.iter().copied().collect();
        for idx in used {
            let kind = idx & 0xff;
            let mode = (idx >> 8) & 7;
            if mode != 0 {
                let mut d = self.new_die(u64::from(idx), Kind::Pointer, None);
                d.byte_size = Some(simple_pointer_size(mode).unwrap_or(self.ptr_default));
                if kind != 3 {
                    d.target = Some(u64::from(kind));
                    self.add_simple_base(kind);
                }
                self.out.add_die(d);
            } else {
                self.add_simple_base(kind);
            }
        }
    }

    fn add_simple_base(&mut self, kind: u32) {
        if self.out.die(u64::from(kind)).is_some() {
            return;
        }
        let d = match simple_base(kind) {
            Some(b) => {
                let mut d = self.new_die(u64::from(kind), Kind::Base, Some(b.name.into()));
                d.byte_size = Some(b.size);
                d.encoding = Some(b.enc);
                d
            }
            None => self.new_die(u64::from(kind), Kind::Base, Some(format!("<simple type {kind:#x}>"))),
        };
        self.out.add_die(d);
    }

    // -----------------------------------------------------------------------------------------
    // The IPI (id) stream

    /// Read the id stream: function ids, strings and the source line of each type. A stream that
    /// is absent or not shaped like a type stream is left alone (old files have no id stream).
    fn read_ipi(&mut self, data: &[u8], max: usize, info: &mut PdbInfo) {
        let mut r = Rd::new(data);
        let (Some(version), Some(header), Some(begin), Some(end), Some(bytes)) = (r.u32(), r.u32(), r.u32(), r.u32(), r.u32()) else { return };
        if !matches!(version, 19_990_903 | 20_040_203) || begin < 0x1000 || end < begin || header < 20 {
            return;
        }
        let header = header as usize;
        let area_end = header.checked_add(bytes as usize).map_or(data.len(), |e| e.min(data.len()));
        let Some(area) = data.get(header..area_end) else { return };
        let expected = (end - begin) as usize;
        let mut p = 0usize;
        while p + 4 <= area.len() && self.ipi.len() < expected.min(max) {
            let mut h = Rd::new(area);
            h.p = p;
            let (Some(len), Some(kind)) = (h.u16(), h.u16()) else { break };
            let len = usize::from(len);
            let Some(body) = len.checked_sub(2).and_then(|n| h.take(n)) else { break };
            self.ipi.push(parse_id_record(kind, body));
            p += 2 + len;
        }
        self.ipi_begin = begin;
        info.id_records_read = self.ipi.len();
        let mut lines: Vec<(u32, u32, u32)> = Vec::new();
        for (i, rec) in self.ipi.iter().enumerate() {
            let Some(rec) = rec else { continue };
            match rec {
                IdRec::UdtSrc { ty, file, line } => lines.push((*ty, *file, *line)),
                IdRec::Func { ty, .. } | IdRec::MFunc { ty, .. } => {
                    info.function_ids += 1;
                    self.ipi_funcs.entry(*ty).or_default().push(begin.saturating_add(i as u32));
                }
                _ => {}
            }
        }
        for (ty, file, line) in lines {
            if let Some(f) = self.id_string(file)
                && let Some(d) = self.out.die_mut(u64::from(ty))
            {
                d.source = Some(SourceLoc { file: f, line });
                info.source_lines += 1;
            }
        }
    }

    // -----------------------------------------------------------------------------------------
    // Symbols

    fn id_rec(&self, idx: u32) -> Option<&IdRec> {
        self.ipi.get(idx.checked_sub(self.ipi_begin)? as usize)?.as_ref()
    }

    /// The text of an IPI string record, with the pieces a long string was split into.
    fn id_string(&self, idx: u32) -> Option<String> {
        let Some(IdRec::Str { sub, text }) = self.id_rec(idx) else { return None };
        let mut s = String::new();
        if *sub != 0
            && let Some(IdRec::Substr(list)) = self.id_rec(*sub)
        {
            for p in list.iter().take(64) {
                if let Some(IdRec::Str { text, .. }) = self.id_rec(*p) {
                    s.push_str(text);
                }
            }
        }
        s.push_str(text);
        Some(s)
    }

    fn rva(&self, sec: u16, off: u32) -> Option<u64> {
        let va = *self.sections.get(usize::from(sec).checked_sub(1)?)?;
        Some(u64::from(va) + u64::from(off))
    }

    fn room(&self) -> bool {
        self.out.dies.len() + self.out.globals.len() < MAX_RETAINED
    }

    /// Walk one symbol stream's records. `tag` identifies the module (0 for the global stream).
    fn symbols(&mut self, data: &[u8], tag: u64, global: bool) {
        let mut r = Rd::new(data);
        let mut scope = Scope { depth: 0, func: None, last_local: None, frame: (0, 0) };
        while r.left() >= 4 {
            let start = r.p;
            let (Some(len), Some(kind)) = (r.u16(), r.u16()) else { break };
            let Some(body) = usize::from(len).checked_sub(2).and_then(|n| r.take(n)) else { break };
            self.symbol_records += 1;
            let id = (tag << 32) | start as u64;
            let mut b = Rd::new(body);
            // A damaged record is skipped: its length still frames the next one.
            let _ = self.symbol(kind, &mut b, id, global, &mut scope);
        }
    }

    fn symbol(&mut self, kind: u16, b: &mut Rd<'_>, id: u64, global: bool, sc: &mut Scope) -> Option<()> {
        let machine = self.machine;
        let want = self.want_locals.then_some(sc.func).flatten();
        match kind {
            0x110c | 0x110d => {
                let ty = b.u32()?;
                let off = b.u32()?;
                let seg = b.u16()?;
                let name = b.cstr()?;
                if sc.depth > 0 {
                    if let Some(fi) = want {
                        let ty = self.tref(ty);
                        let location = self.rva(seg, off).map_or(LocalLocation::NoLocation, |address| LocalLocation::FixedAddress { address });
                        self.push_local(fi, id, name, ty, Some(false), location, None);
                    }
                    return Some(());
                }
                if !self.room() {
                    self.out.retention_cap_hit = true;
                    return Some(());
                }
                if name.is_empty() || !self.seen.insert((seg, off, fnv(&name))) {
                    return Some(());
                }
                match self.rva(seg, off) {
                    Some(address) => {
                        let ty = self.tref(ty);
                        self.out.globals.push(Global { offset: id, unit: 0, name: Some(name), linkage_name: None, address, ty, external: kind == 0x110d });
                    }
                    None => self.out.variables_without_fixed_address += 1,
                }
            }
            0x1112 | 0x1113 => {
                if sc.depth == 0 {
                    self.out.variables_without_fixed_address += 1;
                }
            }
            0x1108 if global => {
                let ty = b.u32()?;
                let name = b.cstr()?;
                if !self.room() {
                    self.out.retention_cap_hit = true;
                    return Some(());
                }
                if name.is_empty() {
                    return Some(());
                }
                let target = self.tref(ty);
                // A record or enum that carries its own name needs no typedef.
                let named_itself = target
                    .and_then(|t| self.out.die(t))
                    .is_some_and(|d| (d.kind.is_record() || d.kind == Kind::Enum) && d.qualified_name.as_deref().or(d.name.as_deref()) == Some(name.as_str()));
                if named_itself || !self.typedef_seen.insert((name.clone(), target)) {
                    return Some(());
                }
                let o = self.synthetic();
                let mut d = self.new_die(o, Kind::Typedef, Some(name));
                d.target = target;
                self.out.add_die(d);
            }
            0x110f | 0x1110 | 0x1146 | 0x1147 => {
                b.skip(24)?;
                let ty = b.u32()?;
                let off = b.u32()?;
                let seg = b.u16()?;
                let _flags = b.u8()?;
                let name = b.cstr()?;
                if sc.depth == 0 && self.want_locals {
                    if self.out.functions.len() + self.out.locals.len() >= MAX_LOCALS {
                        self.out.locals_cap_hit = true;
                    } else {
                        let mut f = Function::new(id, 0, Some(name), self.rva(seg, off), kind == 0x1110 || kind == 0x1147);
                        if matches!(kind, 0x1146 | 0x1147) {
                            // The type field names a function id record in the IPI stream.
                            f.id_index = Some(ty);
                            let rec = self.id_rec(ty).cloned();
                            match rec {
                                Some(IdRec::Func { ty: t, name: n }) => {
                                    f.ty = self.tref(t);
                                    f.name = f.name.take().filter(|x| !x.is_empty()).or(Some(n));
                                }
                                Some(IdRec::MFunc { ty: t, class, name: n }) => {
                                    f.ty = self.tref(t);
                                    f.class = self.tref(class);
                                    f.name = f.name.take().filter(|x| !x.is_empty()).or(Some(n));
                                }
                                _ => {}
                            }
                        } else {
                            f.ty = self.tref(ty);
                            // A plain procedure record: find the id record that names this function
                            // by its type and name.
                            let full = f.name.clone().unwrap_or_default();
                            let hit = self.ipi_funcs.get(&ty).into_iter().flatten().find_map(|idx| match self.id_rec(*idx) {
                                Some(IdRec::Func { name, .. }) if full == *name || full.ends_with(&format!("::{name}")) => Some((*idx, None)),
                                Some(IdRec::MFunc { name, class, .. }) if full == *name || full.ends_with(&format!("::{name}")) => Some((*idx, Some(*class))),
                                _ => None,
                            });
                            if let Some((idx, class)) = hit {
                                f.id_index = Some(idx);
                                f.class = class.and_then(|c| self.tref(c));
                            }
                        }
                        sc.func = Some(self.out.functions.len());
                        self.out.functions.push(f);
                    }
                }
                sc.depth += 1;
                sc.last_local = None;
            }
            0x1012 => {
                b.skip(22)?;
                let flags = b.u32()?;
                sc.frame = (((flags >> 14) & 3) as u8, ((flags >> 16) & 3) as u8);
            }
            0x1102..=0x1105 | 0x114d | 0x115d | 0x1155 | 0x1156 => {
                sc.depth += 1;
                sc.last_local = None;
            }
            0x0006 | 0x114e | 0x114f => {
                sc.depth = sc.depth.saturating_sub(1);
                sc.last_local = None;
                if sc.depth == 0 {
                    sc.func = None;
                }
            }
            0x113e => {
                let ty = b.u32()?;
                let flags = b.u16()?;
                let name = b.cstr()?;
                sc.last_local = None;
                if let Some(fi) = want {
                    let ty = self.tref(ty);
                    if let Some(i) = self.push_local(fi, id, name, ty, Some(flags & 1 != 0), LocalLocation::NoLocation, None) {
                        sc.last_local = Some((i, 0));
                    }
                }
            }
            0x113f..=0x1145 | 0x1150 => {
                let (i, n) = sc.last_local?;
                let is_param = self.out.locals.get(i).and_then(|l| l.parameter) == Some(true);
                let fp = if is_param { sc.frame.1 } else { sc.frame.0 };
                let fp_name = frame_register(machine, fp);
                let fp_rel = |off: i64| signed_text(fp_name.unwrap_or("frame pointer"), off);
                // The program-counter range every record but the full-scope one carries.
                let range = |b: &mut Rd<'_>, this: &Self| -> Option<(u64, u64)> {
                    let start = b.u32()?;
                    let sec = b.u16()?;
                    let len = b.u16()?;
                    let a = this.rva(sec, start)?;
                    Some((a, a + u64::from(len)))
                };
                let reg_name = |reg: u16| cv_register_name(machine, reg);
                let reg_text = |reg: u16| reg_name(reg).unwrap_or_else(|| format!("reg{reg}"));
                let (loc, text, rng) = match kind {
                    0x1141 => {
                        let reg = b.u16()?;
                        let _may = b.u16()?;
                        (LocalLocation::Register { register: reg, register_name: reg_name(reg) }, reg_text(reg), range(b, self))
                    }
                    0x1143 => {
                        let reg = b.u16()?;
                        let _may = b.u16()?;
                        let parent = b.u32()?;
                        (
                            LocalLocation::Register { register: reg, register_name: reg_name(reg) },
                            format!("{} (part at +{:#x} of the variable)", reg_text(reg), parent & 0xfff),
                            range(b, self),
                        )
                    }
                    0x1142 => {
                        let off = i64::from(b.i32()?);
                        (LocalLocation::FrameOffset { offset: off }, fp_rel(off), range(b, self))
                    }
                    0x1144 => {
                        let off = i64::from(b.i32()?);
                        (LocalLocation::FrameOffset { offset: off }, fp_rel(off), None)
                    }
                    0x1145 => {
                        let reg = b.u16()?;
                        let _flags = b.u16()?;
                        let off = i64::from(b.i32()?);
                        (
                            LocalLocation::RegisterOffset { register: reg, offset: off, register_name: reg_name(reg) },
                            signed_text(&reg_text(reg), off),
                            range(b, self),
                        )
                    }
                    0x1140 => {
                        let _program = b.u32()?;
                        let parent = b.u32()?;
                        (LocalLocation::Expression, format!("part at +{parent:#x} of a computed value"), range(b, self))
                    }
                    0x113f => {
                        let _program = b.u32()?;
                        (LocalLocation::Expression, "computed value (debug-interface program)".to_string(), range(b, self))
                    }
                    _ => (LocalLocation::Expression, "register-relative indirect value".to_string(), None),
                };
                if let Some(l) = self.out.locals.get_mut(i) {
                    l.location = if n == 0 { loc } else { LocalLocation::LocationList };
                    if let Some((start, end)) = rng {
                        l.ranges_total += 1;
                        if l.ranges.len() < MAX_RANGES {
                            l.ranges.push(LocRange { start, end, text: text.clone() });
                        }
                    }
                    l.location_text = Some(if l.ranges_total > 1 { ranges_text(&l.ranges, l.ranges_total) } else { text });
                }
                sc.last_local = Some((i, n + 1));
            }
            0x110b => {
                let off = b.i32()?;
                let ty = b.u32()?;
                let name = b.cstr()?;
                if let Some(fi) = want {
                    let ty = self.tref(ty);
                    self.push_local(
                        fi,
                        id,
                        name,
                        ty,
                        None,
                        LocalLocation::FrameOffset { offset: i64::from(off) },
                        Some(signed_text(frame_register(machine, sc.frame.0).unwrap_or("frame pointer"), i64::from(off))),
                    );
                }
            }
            0x1111 => {
                let off = b.i32()?;
                let ty = b.u32()?;
                let reg = b.u16()?;
                let name = b.cstr()?;
                if let Some(fi) = want {
                    let ty = self.tref(ty);
                    let rn = cv_register_name(machine, reg);
                    let text = signed_text(&rn.clone().unwrap_or_else(|| format!("reg{reg}")), i64::from(off));
                    let loc = LocalLocation::RegisterOffset { register: reg, offset: i64::from(off), register_name: rn };
                    self.push_local(fi, id, name, ty, None, loc, Some(text));
                }
            }
            0x1106 => {
                let ty = b.u32()?;
                let reg = b.u16()?;
                let name = b.cstr()?;
                if let Some(fi) = want {
                    let ty = self.tref(ty);
                    let rn = cv_register_name(machine, reg);
                    let text = rn.clone().unwrap_or_else(|| format!("reg{reg}"));
                    let loc = LocalLocation::Register { register: reg, register_name: rn };
                    self.push_local(fi, id, name, ty, None, loc, Some(text));
                }
            }
            _ => {}
        }
        Some(())
    }

    #[allow(clippy::too_many_arguments)]
    fn push_local(
        &mut self,
        func: usize,
        id: u64,
        name: String,
        ty: Option<u64>,
        parameter: Option<bool>,
        location: LocalLocation,
        text: Option<String>,
    ) -> Option<usize> {
        if self.out.functions.len() + self.out.locals.len() >= MAX_LOCALS {
            self.out.locals_cap_hit = true;
            return None;
        }
        if let Some(f) = self.out.functions.get_mut(func) {
            f.locals += 1;
        }
        let mut l = Local::new(id, 0, func, Some(name), ty, parameter, location);
        l.location_text = text;
        self.out.locals.push(l);
        Some(self.out.locals.len() - 1)
    }

    // -----------------------------------------------------------------------------------------
    // After everything is read

    /// Point references to forward declarations at their definitions.
    fn resolve_forward_references(&mut self, info: &mut PdbInfo) {
        let cat = |k: Kind| match k {
            Kind::Enum => 1u8,
            Kind::Union => 2,
            _ => 0,
        };
        let mut by_unique: HashMap<&str, u32> = HashMap::new();
        let mut by_name: HashMap<(u8, &str), Vec<u32>> = HashMap::new();
        for (idx, kind, name, unique) in &self.defs {
            if let Some(u) = unique {
                by_unique.entry(u.as_str()).or_insert(*idx);
            }
            if let Some(n) = name.as_deref().filter(|n| !anonymous(n)) {
                by_name.entry((cat(*kind), n)).or_default().push(*idx);
            }
        }
        let mut alias: HashMap<u64, u64> = HashMap::new();
        for (idx, kind, name, unique) in &self.fwd {
            let def = match unique {
                Some(u) => by_unique.get(u.as_str()).copied(),
                None => name
                    .as_deref()
                    .filter(|n| !anonymous(n))
                    .and_then(|n| by_name.get(&(cat(*kind), n)))
                    .filter(|v| v.len() == 1)
                    .and_then(|v| v.first().copied()),
            };
            match def {
                Some(d) => {
                    alias.insert(u64::from(*idx), u64::from(d));
                    info.forward_references_resolved += 1;
                }
                None => info.forward_references_unresolved += 1,
            }
        }
        if alias.is_empty() {
            return;
        }
        let fix = |o: &mut Option<u64>| {
            if let Some(t) = o.as_ref().and_then(|v| alias.get(v)) {
                *o = Some(*t);
            }
        };
        for d in &mut self.out.dies {
            fix(&mut d.target);
            d.params.iter_mut().for_each(fix);
            d.members.iter_mut().for_each(|m| fix(&mut m.ty));
        }
        self.out.globals.iter_mut().for_each(|g| fix(&mut g.ty));
        self.out.locals.iter_mut().for_each(|l| fix(&mut l.ty));
    }

    /// Array records give a total size; the element count follows from the element size.
    fn array_counts(&mut self) {
        let mut counts: Vec<(usize, Option<u64>)> = Vec::new();
        for (i, d) in self.out.dies.iter().enumerate() {
            if d.kind != Kind::Array {
                continue;
            }
            let total = d.byte_size.unwrap_or(0);
            let count = match self.out.size_of(d.target) {
                Some(e) if e > 0 && total % e == 0 => Some(total / e),
                _ if total == 0 => Some(0),
                _ => None,
            };
            counts.push((i, count));
        }
        for (i, c) in counts {
            if let Some(d) = self.out.dies.get_mut(i)
                && let Some(dim) = d.dims.first_mut()
            {
                dim.count = c;
            }
        }
    }
}

fn fnv(s: &str) -> u64 {
    let mut h = 0xcbf2_9ce5_4842_2325u64;
    for b in s.bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x100_0000_01b3);
    }
    h
}

fn machine_name(m: u16) -> String {
    match m {
        0x8664 => "x86-64".into(),
        0x14c => "x86".into(),
        0xaa64 => "arm64".into(),
        0x1c4 => "arm".into(),
        0x200 => "ia64".into(),
        0 => "unknown".into(),
        n => format!("machine {n:#x}"),
    }
}

/// What the DBI stream says that the reader needs.
#[derive(Default)]
struct Dbi {
    machine: u16,
    sym_stream: Option<usize>,
    /// (stream, symbol bytes including the 4-byte signature) per module.
    modules: Vec<(usize, usize)>,
}

fn read_dbi(dbi: &[u8]) -> Option<Dbi> {
    let mut r = Rd::new(dbi);
    let mut out = Dbi::default();
    r.skip(20)?;
    let sym = r.u16()?;
    r.skip(36)?;
    out.machine = r.u16()?;
    if sym != u16::MAX {
        out.sym_stream = Some(usize::from(sym));
    }
    Some(out)
}

/// Read types, global variables and (when `limits.locals`) functions and their locals from a
/// PDB file. `limits.max_dies` caps the type records converted.
pub fn read(data: &[u8], limits: Limits) -> Result<DwarfTypes, FormatError> {
    let msf = Msf::open(data)?;
    let mut info = PdbInfo { block_size: msf.block_size as u32, streams: msf.streams.len(), ..Default::default() };
    let mut issues: Vec<String> = Vec::new();

    // PDB information stream: version, signature, age, GUID.
    if let Ok(s) = msf.stream(1) {
        let mut r = Rd::new(&s);
        let _ = (r.u32(), r.u32());
        if let (Some(age), Some(g)) = (r.u32(), r.take(16).and_then(|g| <&[u8; 16]>::try_from(g).ok())) {
            info.age = Some(age);
            info.guid = Some(guid_text(g));
        }
    }

    // DBI stream: machine, the symbol record stream, the modules and the section headers.
    let mut dbi_info = Dbi::default();
    let mut section_stream: Option<usize> = None;
    match msf.stream(3) {
        Ok(dbi) => {
            let ok = (|| -> Option<()> {
                dbi_info = read_dbi(&dbi)?;
                let mut r = Rd::new(&dbi);
                r.skip(24)?;
                let mod_size = r.i32()?.max(0) as usize;
                let contrib = r.i32()?.max(0) as usize;
                let map = r.i32()?.max(0) as usize;
                let src = r.i32()?.max(0) as usize;
                let tsm = r.i32()?.max(0) as usize;
                let _mfc = r.u32()?;
                let dbg = r.i32()?.max(0) as usize;
                let ec = r.i32()?.max(0) as usize;
                let mod_start = 64usize;
                let mod_bytes = dbi.get(mod_start..mod_start.checked_add(mod_size)?)?;
                let dbg_start = [mod_size, contrib, map, src, tsm, ec].iter().try_fold(mod_start, |a, n| a.checked_add(*n))?;
                if let Some(h) = dbi.get(dbg_start..dbg_start.checked_add(dbg)?) {
                    let mut hr = Rd::new(h);
                    let mut idx = Vec::new();
                    while let Some(v) = hr.u16() {
                        idx.push(v);
                        if idx.len() >= 16 {
                            break;
                        }
                    }
                    section_stream = [5usize, 10].iter().filter_map(|i| idx.get(*i).copied()).find(|v| *v != u16::MAX).map(usize::from);
                }
                let mut mr = Rd::new(mod_bytes);
                while mr.left() >= 64 && dbi_info.modules.len() < MAX_STREAMS {
                    mr.skip(32)?;
                    let _flags = mr.u16()?;
                    let stream = mr.u16()?;
                    let sym_bytes = mr.u32()? as usize;
                    mr.skip(24)?;
                    let _name = mr.cstr()?;
                    let _obj = mr.cstr()?;
                    let pad = (4 - mr.p % 4) % 4;
                    let _ = mr.skip(pad);
                    if stream != u16::MAX && sym_bytes > 4 {
                        dbi_info.modules.push((usize::from(stream), sym_bytes));
                    }
                }
                Some(())
            })();
            if ok.is_none() {
                issues.push("the DBI stream is damaged; modules and some symbols may be missing".into());
            }
        }
        Err(e) => issues.push(format!("no DBI stream ({e}): global variables, functions and locals are not read")),
    }
    let machine = dbi_info.machine;
    info.machine = Some(machine_name(machine));
    info.modules = dbi_info.modules.len();

    let mut sections: Vec<u32> = Vec::new();
    if let Some(si) = section_stream {
        match msf.stream(si) {
            Ok(s) => {
                for h in s.as_chunks::<40>().0.iter().take(65_535) {
                    let mut hr = Rd::new(h.as_slice());
                    let _ = hr.skip(12);
                    sections.push(hr.u32().unwrap_or(0));
                }
            }
            Err(e) => issues.push(format!("the section header stream could not be read ({e}); variable addresses cannot be converted")),
        }
    } else {
        issues.push("the PDB names no section header stream, so variable addresses cannot be converted to relative virtual addresses".into());
    }
    info.section_headers = sections.len();

    // TPI stream.
    let tpi = msf.stream(2).map_err(|e| FormatError::Malformed(format!("no type stream ({e})")))?;
    let mut tr = Rd::new(&tpi);
    let bad = || FormatError::Malformed("the type stream header is damaged".into());
    let version = tr.u32().ok_or_else(bad)?;
    let header_size = tr.u32().ok_or_else(bad)? as usize;
    let begin = tr.u32().ok_or_else(bad)?;
    let end = tr.u32().ok_or_else(bad)?;
    let record_bytes = tr.u32().ok_or_else(bad)? as usize;
    if !matches!(version, 19_990_903 | 20_040_203) {
        issues.push(format!("type stream version {version} is not one this reader knows; records may be misread"));
    }
    if begin < 0x1000 || end < begin {
        return Err(FormatError::Malformed("the type stream's index range is invalid".into()));
    }
    let area_end = header_size.checked_add(record_bytes).map_or(tpi.len(), |e| e.min(tpi.len()));
    let area = tpi.get(header_size..area_end).unwrap_or(&[]);
    let expected = (end - begin) as usize;

    let mut b = Builder {
        tpi: area,
        recs: Vec::new(),
        begin,
        out: DwarfTypes::new_pdb(),
        simple_used: BTreeSet::new(),
        unmapped: BTreeMap::new(),
        fwd: Vec::new(),
        defs: Vec::new(),
        next_synthetic: SYNTHETIC_BASE,
        machine,
        ptr_default: if matches!(machine, 0x14c | 0x1c4) { 4 } else { 8 },
        member_pointers: 0,
        ipi: Vec::new(),
        ipi_begin: 0,
        ipi_funcs: HashMap::new(),
        sections,
        seen: HashSet::new(),
        typedef_seen: HashSet::new(),
        want_locals: limits.locals,
        symbol_records: 0,
    };
    // Frame the records first, so one can refer to another by index.
    let mut p = 0usize;
    while p + 4 <= area.len() && b.recs.len() < expected {
        if b.recs.len() >= limits.max_dies {
            b.out.die_cap_hit = true;
            break;
        }
        let len = usize::from(u16::from_le_bytes([area.get(p).copied().unwrap_or(0), area.get(p + 1).copied().unwrap_or(0)]));
        if len < 2 || p + 2 + len > area.len() {
            issues.push(format!("type record {} is damaged; later type records were not read", begin as usize + b.recs.len()));
            break;
        }
        b.recs.push(p as u32);
        p += 2 + len;
    }
    info.type_index_begin = begin;
    info.type_index_end = begin.saturating_add(b.recs.len() as u32);
    let count = b.recs.len();
    for i in 0..count {
        let idx = begin + i as u32;
        let Some((kind, body)) = b.rec(idx) else { continue };
        b.out.dies_read += 1;
        if b.out.dies.len() >= MAX_RETAINED {
            b.out.retention_cap_hit = true;
            break;
        }
        match b.convert(idx, kind, body) {
            Some(true) => {}
            Some(false) => *b.unmapped.entry(kind).or_default() += 1,
            None => *b.unmapped.entry(0xffff).or_default() += 1,
        }
    }
    info.type_records_read = count;

    // The id stream (function ids, source lines), before the symbols that name its records.
    if let Ok(ipi) = msf.stream(4) {
        b.read_ipi(&ipi, limits.max_dies, &mut info);
    }

    // Symbols: the symbol record stream (globals, typedefs), then every module's own stream.
    if let Some(si) = dbi_info.sym_stream {
        match msf.stream(si) {
            Ok(s) => b.symbols(&s, 0, true),
            Err(e) => issues.push(format!("the symbol record stream could not be read ({e}); global variables and typedefs from it are missing")),
        }
    }
    let mut module_failures = 0usize;
    for (n, (stream, sym_bytes)) in dbi_info.modules.iter().enumerate() {
        if b.out.locals_cap_hit || !b.room() {
            break;
        }
        match msf.stream(*stream) {
            Ok(s) => {
                let end = (*sym_bytes).min(s.len());
                if let Some(syms) = s.get(4..end) {
                    b.symbols(syms, n as u64 + 1, false);
                }
                info.modules_read += 1;
            }
            Err(_) => module_failures += 1,
        }
    }
    if module_failures > 0 {
        issues.push(format!("{module_failures} module symbol stream(s) could not be read"));
    }
    info.symbol_records_read = b.symbol_records;

    b.add_simple_types();
    b.resolve_forward_references(&mut info);
    b.array_counts();
    info.typedefs_from_symbols = b.out.dies.iter().filter(|d| d.kind == Kind::Typedef && d.offset >= SYNTHETIC_BASE).count();
    info.member_pointers = b.member_pointers;
    info.unmapped_type_records = {
        let mut v: Vec<(String, usize)> =
            b.unmapped.iter().map(|(k, n)| (if *k == 0xffff { "damaged".to_string() } else { format!("{k:#06x}") }, *n)).collect();
        v.sort_by_key(|a| std::cmp::Reverse(a.1));
        v.truncate(16);
        v
    };
    let address_size = if matches!(machine, 0x14c | 0x1c4) { 4 } else { 8 };
    b.out.units.push(UnitInfo::new(0, Some("PDB".into()), 0, address_size, false));
    b.out.isa = crate::dwarf_locations::Isa::from_machine(machine);
    b.out.pdb = Some(info);
    b.out.issues.extend(issues);
    Ok(b.out)
}
