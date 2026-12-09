//! The non-volatile storage (NVS) partition of an ESP32 device: a log-structured key-value store
//! kept in 4096-byte pages, as Espressif's public documentation describes it (format version 1
//! and 2). Written from that description alone.
//!
//! Page: a 32-byte header (state, sequence number, format version, CRC-32), a 32-byte bitmap with
//! two bits per slot, and 126 slots of 32 bytes. A slot holds an entry header (namespace index,
//! type, span, chunk index, CRC-32, 16-byte key, 8 bytes of data); strings and blobs continue in
//! the following `span - 1` slots. All checksums are CRC-32 (IEEE polynomial) with the seed value
//! `0xFFFFFFFF` as the zlib call convention takes it, i.e. a register that starts at zero and is
//! inverted at the end ([`nvs_crc`]).
//!
//! Decoding goes slot by slot: a slot that fails its checksum is recorded as an issue and skipped,
//! the next one is still read. Nothing is decrypted: a partition encrypted with XTS-AES only
//! shows as pages of noise, which are flagged.

use crate::FormatError;
use crate::bytes::Reader;
use crate::common::entropy;
use crate::firmware::crc32_raw;
use std::collections::{BTreeMap, HashMap, HashSet};

pub const PAGE_SIZE: usize = 4096;
const BITMAP_AT: usize = 32;
const SLOTS_AT: usize = 64;
const SLOT: usize = 32;
const SLOTS: usize = 126;
/// Most pages decoded (64 MiB of partition).
pub const MAX_PAGES: usize = 16_384;
const MAX_ISSUES: usize = 500;
/// Partition table of an ESP32 flash image.
pub const PARTITION_TABLE_AT: usize = 0x8000;

/// The format's CRC-32: IEEE polynomial, seed `0xFFFFFFFF` in the zlib convention.
pub fn nvs_crc(data: &[u8]) -> u32 {
    !crc32_raw(0, data)
}

/// The value kinds an entry can have.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    U8,
    I8,
    U16,
    I16,
    U32,
    I32,
    U64,
    I64,
    Str,
    /// Version 1 blob, whole in one entry.
    Blob,
    /// Version 2 blob chunk.
    BlobData,
    /// Version 2 blob index (size, chunk count, first chunk).
    BlobIdx,
}

impl Kind {
    fn from_code(c: u8) -> Option<Kind> {
        Some(match c {
            0x01 => Kind::U8,
            0x11 => Kind::I8,
            0x02 => Kind::U16,
            0x12 => Kind::I16,
            0x04 => Kind::U32,
            0x14 => Kind::I32,
            0x08 => Kind::U64,
            0x18 => Kind::I64,
            0x21 => Kind::Str,
            0x41 => Kind::Blob,
            0x42 => Kind::BlobData,
            0x48 => Kind::BlobIdx,
            _ => return None,
        })
    }

    fn name(self) -> &'static str {
        match self {
            Kind::U8 => "u8",
            Kind::I8 => "i8",
            Kind::U16 => "u16",
            Kind::I16 => "i16",
            Kind::U32 => "u32",
            Kind::I32 => "i32",
            Kind::U64 => "u64",
            Kind::I64 => "i64",
            Kind::Str => "string",
            Kind::Blob | Kind::BlobIdx | Kind::BlobData => "blob",
        }
    }
}

/// A decoded value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    Uint(u64),
    Int(i64),
    /// A string without its terminating NUL (lossy when not UTF-8, see [`Item::valid_utf8`]).
    Text(String),
    Bytes(Vec<u8>),
}

/// One key-value pair as stored.
#[derive(Debug, Clone)]
pub struct Item {
    pub namespace_index: u8,
    /// `None` when no namespace entry defines the index.
    pub namespace: Option<String>,
    pub key: String,
    /// `u8`..`i64`, `string` or `blob`.
    pub item_type: &'static str,
    pub value: Value,
    /// Bytes of a string or blob as stored; the width of a number.
    pub size: usize,
    pub page: usize,
    pub slot: usize,
    pub page_seq: Option<u32>,
    /// A later entry has the same namespace and key: this one is stale.
    pub superseded: bool,
    /// Version 2 blobs: chunks the index names.
    pub chunks: Option<u8>,
    /// `false` for a version 2 blob with a missing chunk or a size that does not add up.
    pub complete: bool,
    /// A string with bytes that are not UTF-8.
    pub valid_utf8: bool,
}

#[derive(Debug, Clone)]
pub struct Namespace {
    pub index: u8,
    pub name: String,
}

/// A problem found while decoding, at page and slot level.
#[derive(Debug, Clone)]
pub struct Issue {
    pub code: &'static str,
    pub page: Option<usize>,
    pub slot: Option<usize>,
    pub detail: String,
}

#[derive(Debug, Clone)]
pub struct PageInfo {
    pub index: usize,
    pub offset: usize,
    /// `uninitialized`, `active`, `full`, `freeing`, `corrupt` or `unknown`.
    pub state: &'static str,
    pub blank: bool,
    pub seq: Option<u32>,
    /// 1 or 2 (header byte 0xFF or 0xFE); `None` for anything else.
    pub version: Option<u8>,
    pub header_crc_ok: bool,
    /// Slots read (their entries were decoded or found damaged).
    pub written: usize,
    pub erased: usize,
    pub empty: usize,
    pub damaged: usize,
    /// Not blank, no usable state and nearly random: what an XTS-AES encrypted page looks like.
    pub looks_encrypted: bool,
}

#[derive(Debug, Clone)]
pub struct Nvs {
    pub pages: Vec<PageInfo>,
    pub namespaces: Vec<Namespace>,
    pub items: Vec<Item>,
    pub issues: Vec<Issue>,
    pub issues_total: usize,
    /// Blob chunks that no index entry claims (an older version's leftovers).
    pub orphan_chunks: usize,
    /// `v1`, `v2` or `mixed`; `None` when no page had a readable header.
    pub format_version: Option<&'static str>,
    pub likely_encrypted: bool,
}

struct Rec {
    page: usize,
    slot: usize,
    seq: u32,
    ns: u8,
    key: String,
    kind: Kind,
    chunk: u8,
    value: Value,
    size: usize,
    idx: Option<(u32, u8, u8)>,
    utf8: bool,
}

struct Sink {
    issues: Vec<Issue>,
    total: usize,
}

impl Sink {
    fn add(&mut self, code: &'static str, page: Option<usize>, slot: Option<usize>, detail: impl Into<String>) {
        self.total += 1;
        if self.issues.len() < MAX_ISSUES {
            self.issues.push(Issue { code, page, slot, detail: detail.into() });
        }
    }
}

fn state_name(state: u32) -> &'static str {
    match state {
        0xFFFF_FFFF => "uninitialized",
        0xFFFF_FFFE => "active",
        0xFFFF_FFFC => "full",
        0xFFFF_FFF8 => "freeing",
        0xFFFF_FFF0 => "corrupt",
        _ => "unknown",
    }
}

fn key_text(b: &[u8]) -> String {
    let end = b.iter().position(|c| *c == 0).unwrap_or(b.len());
    String::from_utf8_lossy(b.get(..end).unwrap_or(&[])).into_owned()
}

/// Whether `data` (a whole partition or a slice of a dump starting on a page) opens with a valid
/// NVS page header: a known state, a version byte and a correct header checksum, in one of the
/// first eight pages.
pub fn looks_like_partition(data: &[u8]) -> bool {
    if data.len() < 2 * PAGE_SIZE || !data.len().is_multiple_of(PAGE_SIZE) {
        return false;
    }
    data.chunks(PAGE_SIZE).take(8).any(|p| {
        let r = Reader::new(p);
        let (Some(state), Some(crc), Some(ver)) = (r.u32_le(0), r.u32_le(28), r.u8(8)) else { return false };
        matches!(state, 0xFFFF_FFFE | 0xFFFF_FFFC) && matches!(ver, 0xFF | 0xFE) && p.get(4..28).is_some_and(|h| nvs_crc(h) == crc)
    })
}

/// Decode a partition. `data` must hold at least one whole page; bytes after the last whole page
/// are ignored.
pub fn decode(data: &[u8]) -> Result<Nvs, FormatError> {
    let pages = data.len() / PAGE_SIZE;
    if pages == 0 {
        return Err(FormatError::Truncated("an NVS partition is made of 4096-byte pages".into()));
    }
    if pages > MAX_PAGES {
        return Err(FormatError::TooLarge(format!("{pages} pages; at most {MAX_PAGES} are read")));
    }
    let mut sink = Sink { issues: Vec::new(), total: 0 };
    let mut infos = Vec::with_capacity(pages);
    let mut recs: Vec<Rec> = Vec::new();
    let mut ns_defs: Vec<(usize, usize, u8, String)> = Vec::new();
    for (pi, page) in data.as_chunks::<PAGE_SIZE>().0.iter().enumerate() {
        let info = read_page(pi, page, &mut recs, &mut ns_defs, &mut sink);
        infos.push(info);
    }

    // Storage order: by page sequence number, then slot. Later wins.
    recs.sort_by_key(|r| (r.seq, r.page, r.slot));
    ns_defs.sort_by_key(|d| (d.0, d.1));
    let mut ns_map: BTreeMap<u8, String> = BTreeMap::new();
    for (page, slot, idx, name) in ns_defs {
        if let Some(old) = ns_map.get(&idx)
            && *old != name
        {
            sink.add(
                "namespace_index_reused",
                Some(page),
                Some(slot),
                format!("namespace index {idx} named {old:?} is redefined as {name:?}; the later entry wins"),
            );
        }
        ns_map.insert(idx, name);
    }

    let mut chunks: HashMap<(u8, String), Vec<usize>> = HashMap::new();
    for (i, r) in recs.iter().enumerate() {
        if r.kind == Kind::BlobData {
            chunks.entry((r.ns, r.key.clone())).or_default().push(i);
        }
    }
    let mut used: HashSet<usize> = HashSet::new();
    let mut items: Vec<Item> = Vec::new();
    for r in &recs {
        let namespace = ns_map.get(&r.ns).cloned();
        let seq = Some(r.seq).filter(|s| *s != u32::MAX);
        match r.kind {
            Kind::BlobData => {}
            Kind::BlobIdx => {
                let (total, count, start) = r.idx.unwrap_or((0, 0, 0));
                let mut bytes: Vec<u8> = Vec::new();
                let mut missing: Vec<u8> = Vec::new();
                for i in 0..count {
                    let ci = start.wrapping_add(i);
                    let found = chunks.get(&(r.ns, r.key.clone())).and_then(|v| v.iter().rev().find(|j| recs.get(**j).is_some_and(|c| c.chunk == ci)));
                    match found.and_then(|j| recs.get(*j).map(|c| (*j, c))) {
                        Some((j, c)) => {
                            used.insert(j);
                            if let Value::Bytes(b) = &c.value {
                                bytes.extend_from_slice(b);
                            }
                        }
                        None => missing.push(ci),
                    }
                }
                let mut complete = missing.is_empty();
                if !missing.is_empty() {
                    sink.add(
                        "blob_chunk_missing",
                        Some(r.page),
                        Some(r.slot),
                        format!("blob {:?} lists {count} chunk(s) from index {start:#x}; missing {missing:02x?}", r.key),
                    );
                } else if bytes.len() as u64 != u64::from(total) {
                    complete = false;
                    sink.add(
                        "blob_size_mismatch",
                        Some(r.page),
                        Some(r.slot),
                        format!("blob {:?} says {total} bytes but its chunks hold {}", r.key, bytes.len()),
                    );
                }
                items.push(Item {
                    namespace_index: r.ns,
                    namespace,
                    key: r.key.clone(),
                    item_type: "blob",
                    size: bytes.len(),
                    value: Value::Bytes(bytes),
                    page: r.page,
                    slot: r.slot,
                    page_seq: seq,
                    superseded: false,
                    chunks: Some(count),
                    complete,
                    valid_utf8: true,
                });
            }
            _ => items.push(Item {
                namespace_index: r.ns,
                namespace,
                key: r.key.clone(),
                item_type: r.kind.name(),
                value: r.value.clone(),
                size: r.size,
                page: r.page,
                slot: r.slot,
                page_seq: seq,
                superseded: false,
                chunks: None,
                complete: true,
                valid_utf8: r.utf8,
            }),
        }
    }
    let orphan_chunks = recs.iter().enumerate().filter(|(i, r)| r.kind == Kind::BlobData && !used.contains(i)).count();
    if orphan_chunks > 0 {
        sink.add(
            "blob_chunks_unclaimed",
            None,
            None,
            format!("{orphan_chunks} blob chunk(s) belong to no blob index (leftovers of an older version, or a lost index)"),
        );
    }
    // A later entry with the same namespace and key makes earlier ones stale.
    let mut last: HashMap<(u8, &str), usize> = HashMap::new();
    for (i, it) in items.iter().enumerate() {
        last.insert((it.namespace_index, it.key.as_str()), i);
    }
    let stale: Vec<bool> = items.iter().enumerate().map(|(i, it)| last.get(&(it.namespace_index, it.key.as_str())) != Some(&i)).collect();
    for (it, s) in items.iter_mut().zip(stale) {
        it.superseded = s;
    }
    for it in &items {
        if it.namespace.is_none() {
            sink.add(
                "namespace_unknown",
                Some(it.page),
                Some(it.slot),
                format!("{:?} uses namespace index {} that no namespace entry defines", it.key, it.namespace_index),
            );
            break;
        }
    }

    let readable = infos.iter().filter(|p| p.version.is_some()).collect::<Vec<_>>();
    let v1 = readable.iter().any(|p| p.version == Some(1));
    let v2 = readable.iter().any(|p| p.version == Some(2));
    let format_version = match (v1, v2) {
        (true, true) => Some("mixed"),
        (true, false) => Some("v1"),
        (false, true) => Some("v2"),
        _ => None,
    };
    let non_blank = infos.iter().filter(|p| !p.blank).count();
    let enc = infos.iter().filter(|p| p.looks_encrypted).count();
    let likely_encrypted = enc > 0 && enc * 2 >= non_blank;
    Ok(Nvs {
        pages: infos,
        namespaces: ns_map.into_iter().map(|(index, name)| Namespace { index, name }).collect(),
        items,
        issues: sink.issues,
        issues_total: sink.total,
        orphan_chunks,
        format_version,
        likely_encrypted,
    })
}

fn read_page(pi: usize, page: &[u8], recs: &mut Vec<Rec>, ns_defs: &mut Vec<(usize, usize, u8, String)>, sink: &mut Sink) -> PageInfo {
    let r = Reader::new(page);
    let blank = page.iter().all(|b| *b == 0xFF);
    let state_raw = r.u32_le(0).unwrap_or(u32::MAX);
    let state = state_name(state_raw);
    let seq_raw = r.u32_le(4).unwrap_or(u32::MAX);
    let version = match r.u8(8) {
        Some(0xFF) => Some(1),
        Some(0xFE) => Some(2),
        _ => None,
    };
    let header_crc_ok = page.get(4..28).is_some_and(|h| nvs_crc(h) == r.u32_le(28).unwrap_or(0));
    let mut info = PageInfo {
        index: pi,
        offset: pi * PAGE_SIZE,
        state,
        blank,
        seq: None,
        version: version.filter(|_| header_crc_ok),
        header_crc_ok,
        written: 0,
        erased: 0,
        empty: 0,
        damaged: 0,
        looks_encrypted: false,
    };
    if blank {
        return info;
    }
    let parse = matches!(state, "active" | "full" | "freeing");
    if !parse {
        info.looks_encrypted = entropy(page) > 7.5;
        let code = match state {
            "corrupt" => "page_marked_corrupt",
            "uninitialized" => "page_not_initialized_but_not_blank",
            _ if info.looks_encrypted => "page_looks_encrypted",
            _ => "page_state_unknown",
        };
        sink.add(code, Some(pi), None, format!("page {pi} at {:#x}: state word {state_raw:#010x} ({state}); its entries are not read", pi * PAGE_SIZE));
        return info;
    }
    if header_crc_ok {
        info.seq = Some(seq_raw);
    } else {
        sink.add(
            "page_header_crc_mismatch",
            Some(pi),
            None,
            format!("page {pi}: header checksum does not match; entries are still read, their own checksums decide"),
        );
    }
    let seq = if header_crc_ok { seq_raw } else { u32::MAX };
    let bitmap = page.get(BITMAP_AT..BITMAP_AT + 32).unwrap_or(&[]);
    let mut slot = 0usize;
    while slot < SLOTS {
        let st = bitmap.get(slot / 4).map_or(3, |b| (b >> ((slot % 4) * 2)) & 3);
        if st == 3 {
            info.empty += 1;
            slot += 1;
            continue;
        }
        let at = SLOTS_AT + slot * SLOT;
        let Some(e) = page.get(at..at + SLOT) else { break };
        let stored = Reader::new(e).u32_le(4).unwrap_or(0);
        let crc_ok = {
            let mut h = Vec::with_capacity(28);
            h.extend_from_slice(e.get(..4).unwrap_or(&[]));
            h.extend_from_slice(e.get(8..).unwrap_or(&[]));
            nvs_crc(&h) == stored
        };
        let erased = st == 0;
        if !crc_ok {
            if erased {
                info.erased += 1;
            } else {
                info.damaged += 1;
                info.written += 1;
                sink.add("entry_header_crc_mismatch", Some(pi), Some(slot), format!("page {pi} slot {slot}: entry header checksum does not match; skipped"));
            }
            slot += 1;
            continue;
        }
        let ns = e.first().copied().unwrap_or(0);
        let ty = e.get(1).copied().unwrap_or(0);
        let span = usize::from(e.get(2).copied().unwrap_or(0));
        let chunk = e.get(3).copied().unwrap_or(0xFF);
        let key = key_text(e.get(8..24).unwrap_or(&[]));
        let data = e.get(24..32).unwrap_or(&[]);
        if span == 0 || slot + span > SLOTS {
            if erased {
                info.erased += 1;
            } else {
                info.damaged += 1;
                info.written += 1;
                sink.add(
                    "entry_span_invalid",
                    Some(pi),
                    Some(slot),
                    format!("page {pi} slot {slot}: {key:?} spans {span} slot(s), which does not fit the page"),
                );
            }
            slot += 1;
            continue;
        }
        if erased {
            info.erased += 1;
            slot += span;
            continue;
        }
        info.written += 1;
        let d = Reader::new(data);
        let kind = Kind::from_code(ty);
        let mut rec = Rec { page: pi, slot, seq, ns, key: key.clone(), kind: Kind::U8, chunk, value: Value::Uint(0), size: 0, idx: None, utf8: true };
        let mut ok = true;
        match kind {
            None => {
                ok = false;
                sink.add("entry_type_unknown", Some(pi), Some(slot), format!("page {pi} slot {slot}: {key:?} has unknown type {ty:#04x}"));
            }
            Some(k @ (Kind::U8 | Kind::I8 | Kind::U16 | Kind::I16 | Kind::U32 | Kind::I32 | Kind::U64 | Kind::I64)) => {
                rec.kind = k;
                let (v, size) = match k {
                    Kind::U8 => (Value::Uint(u64::from(d.u8(0).unwrap_or(0))), 1),
                    Kind::I8 => (Value::Int(i64::from(d.u8(0).unwrap_or(0) as i8)), 1),
                    Kind::U16 => (Value::Uint(u64::from(d.u16_le(0).unwrap_or(0))), 2),
                    Kind::I16 => (Value::Int(i64::from(d.u16_le(0).unwrap_or(0) as i16)), 2),
                    Kind::U32 => (Value::Uint(u64::from(d.u32_le(0).unwrap_or(0))), 4),
                    Kind::I32 => (Value::Int(i64::from(d.u32_le(0).unwrap_or(0) as i32)), 4),
                    Kind::U64 => (Value::Uint(d.u64_le(0).unwrap_or(0)), 8),
                    _ => (Value::Int(d.u64_le(0).unwrap_or(0) as i64), 8),
                };
                rec.value = v;
                rec.size = size;
                if ns == 0 {
                    if k == Kind::U8 {
                        ns_defs.push((pi, slot, data.first().copied().unwrap_or(0), key));
                        slot += span;
                        continue;
                    }
                    ok = false;
                    sink.add("namespace_entry_wrong_type", Some(pi), Some(slot), format!("page {pi} slot {slot}: namespace entry {key:?} is not a u8"));
                }
            }
            Some(k @ (Kind::Str | Kind::Blob | Kind::BlobData)) => {
                rec.kind = k;
                let size = usize::from(d.u16_le(0).unwrap_or(0));
                let crc = d.u32_le(4).unwrap_or(0);
                match page.get(at + SLOT..at + SLOT + size).filter(|_| size <= (span - 1) * SLOT) {
                    None => {
                        ok = false;
                        sink.add(
                            "entry_size_invalid",
                            Some(pi),
                            Some(slot),
                            format!("page {pi} slot {slot}: {key:?} claims {size} bytes in {} slot(s)", span - 1),
                        );
                    }
                    Some(payload) if nvs_crc(payload) != crc => {
                        ok = false;
                        sink.add(
                            "payload_crc_mismatch",
                            Some(pi),
                            Some(slot),
                            format!("page {pi} slot {slot}: data checksum of {key:?} does not match; value skipped"),
                        );
                    }
                    Some(payload) => {
                        rec.size = size;
                        if k == Kind::Str {
                            let body = payload.strip_suffix(&[0]).unwrap_or(payload);
                            rec.utf8 = std::str::from_utf8(body).is_ok();
                            rec.value = Value::Text(String::from_utf8_lossy(body).into_owned());
                        } else {
                            rec.value = Value::Bytes(payload.to_vec());
                        }
                    }
                }
            }
            Some(Kind::BlobIdx) => {
                rec.kind = Kind::BlobIdx;
                rec.idx = Some((d.u32_le(0).unwrap_or(0), data.get(4).copied().unwrap_or(0), data.get(5).copied().unwrap_or(0)));
            }
        }
        if ok {
            recs.push(rec);
        } else {
            info.damaged += 1;
        }
        slot += span;
    }
    info
}

// ---------------------------------------------------------------------------------------------
// Partition table of a full flash dump

/// One row of the partition table (at 0x8000 unless the build moved it).
#[derive(Debug, Clone)]
pub struct PartitionEntry {
    pub index: usize,
    pub label: String,
    pub kind: u8,
    pub subtype: u8,
    pub offset: u32,
    pub size: u32,
    pub flags: u32,
}

impl PartitionEntry {
    /// A data partition of subtype nvs (0x02): what [`decode`] reads.
    pub fn is_nvs(&self) -> bool {
        self.kind == 1 && self.subtype == 2
    }

    /// A data partition of subtype nvs_keys (0x04): holds the keys of an encrypted NVS, not NVS.
    pub fn is_nvs_keys(&self) -> bool {
        self.kind == 1 && self.subtype == 4
    }

    pub fn kind_name(&self) -> &'static str {
        match self.kind {
            0 => "app",
            1 => "data",
            _ => "other",
        }
    }

    pub fn subtype_name(&self) -> &'static str {
        match (self.kind, self.subtype) {
            (0, 0) => "factory",
            (0, 0x10..=0x1f) => "ota",
            (0, 0x20) => "test",
            (1, 0) => "ota_data",
            (1, 1) => "phy",
            (1, 2) => "nvs",
            (1, 3) => "coredump",
            (1, 4) => "nvs_keys",
            (1, 5) => "efuse",
            (1, 0x81) => "fat",
            (1, 0x82) => "spiffs",
            (1, 0x83) => "littlefs",
            _ => "other",
        }
    }
}

/// How far into a dump a moved partition table is looked for.
const PARTITION_TABLE_SEARCH: usize = 0x10_0000;

/// Where the partition table is: 0x8000, or (when a build sets another partition-table offset)
/// the first 4096-byte boundary before 1 MiB whose first row is a plausible entry: the AA 50
/// marker, a 4096-byte aligned offset and a non-zero size that end within 64 MiB.
pub fn partition_table_offset(data: &[u8]) -> Option<usize> {
    let plausible = |at: usize| {
        let Some(row) = data.get(at..at + 32) else { return false };
        let r = Reader::new(row);
        let (off, size) = (r.u32_le(4).unwrap_or(0) as u64, r.u32_le(8).unwrap_or(0) as u64);
        row.get(..2) == Some(&[0xAA, 0x50]) && off % 0x1000 == 0 && size > 0 && off + size <= 64 << 20
    };
    if plausible(PARTITION_TABLE_AT) {
        return Some(PARTITION_TABLE_AT);
    }
    (0x1000..PARTITION_TABLE_SEARCH.min(data.len())).step_by(0x1000).find(|at| plausible(*at))
}

/// The partition table, when there is one (entries start with the bytes AA 50); see
/// [`partition_table_offset`]. Reading stops at the first blank row or the checksum row.
pub fn partition_table(data: &[u8]) -> Vec<PartitionEntry> {
    let mut out = Vec::new();
    let Some(table) = partition_table_offset(data).and_then(|at| data.get(at..)) else { return out };
    for (i, row) in table.as_chunks::<32>().0.iter().take(95).enumerate() {
        if row.get(..2) != Some(&[0xAA, 0x50]) {
            break;
        }
        let r = Reader::new(row);
        out.push(PartitionEntry {
            index: i,
            label: key_text(row.get(12..28).unwrap_or(&[])),
            kind: row.get(2).copied().unwrap_or(0xFF),
            subtype: row.get(3).copied().unwrap_or(0xFF),
            offset: r.u32_le(4).unwrap_or(0),
            size: r.u32_le(8).unwrap_or(0),
            flags: r.u32_le(28).unwrap_or(0),
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use craft_anything_testkit::esp_nvs as fx;

    fn items<'a>(n: &'a Nvs, key: &str) -> Vec<&'a Item> {
        n.items.iter().filter(|i| i.key == key).collect()
    }

    #[test]
    fn numbers_strings_and_namespaces_round_trip() {
        let mut b = fx::Builder::new(2);
        b.namespace("wifi", 1);
        b.int(1, "chan", 0x01, 6u64);
        b.int(1, "offset", 0x11, (-5i64) as u64);
        b.int(1, "big", 0x08, u64::MAX - 1);
        b.string(1, "ssid", "home-net");
        let n = decode(&b.finish()).unwrap();
        assert_eq!(n.namespaces.len(), 1);
        assert_eq!(n.namespaces[0].name, "wifi");
        assert_eq!(items(&n, "chan")[0].value, Value::Uint(6));
        assert_eq!(items(&n, "offset")[0].value, Value::Int(-5));
        assert_eq!(items(&n, "big")[0].value, Value::Uint(u64::MAX - 1));
        assert_eq!(items(&n, "ssid")[0].value, Value::Text("home-net".into()));
        assert_eq!(items(&n, "ssid")[0].namespace.as_deref(), Some("wifi"));
        assert_eq!(n.issues_total, 0, "{:?}", n.issues);
        assert_eq!(n.format_version, Some("v2"));
    }

    #[test]
    fn v2_blob_in_several_chunks_is_joined_and_v1_blob_is_whole() {
        let big: Vec<u8> = (0..5000u32).map(|i| (i % 251) as u8).collect();
        let mut b = fx::Builder::new(3);
        b.namespace("data", 1);
        b.blob_v2(1, "cfg", &big, 0, 1200);
        b.blob_v1(1, "old", &[1, 2, 3, 4, 5]);
        let n = decode(&b.finish()).unwrap();
        let cfg = items(&n, "cfg");
        assert_eq!(cfg.len(), 1, "chunks are folded into one item");
        assert_eq!(cfg[0].value, Value::Bytes(big.clone()));
        assert!(cfg[0].chunks.unwrap() > 1);
        assert!(cfg[0].complete);
        assert_eq!(items(&n, "old")[0].value, Value::Bytes(vec![1, 2, 3, 4, 5]));
        assert_eq!(n.orphan_chunks, 0);
    }

    #[test]
    fn a_damaged_entry_is_flagged_and_the_next_one_is_still_read() {
        let mut b = fx::Builder::new(2);
        b.namespace("n", 1);
        b.int(1, "first", 0x04, 1);
        b.int(1, "second", 0x04, 2);
        b.int(1, "third", 0x04, 3);
        let mut img = b.finish();
        // Flip one bit in the data of "second" (slot 2 of page 0; entry header CRC then fails).
        img[fx::slot_offset(0, 2) + 24] ^= 0x01;
        let n = decode(&img).unwrap();
        assert!(items(&n, "second").is_empty());
        assert_eq!(items(&n, "first")[0].value, Value::Uint(1));
        assert_eq!(items(&n, "third")[0].value, Value::Uint(3));
        assert!(n.issues.iter().any(|i| i.code == "entry_header_crc_mismatch" && i.slot == Some(2)));
        assert_eq!(n.pages[0].damaged, 1);
    }

    #[test]
    fn a_bad_string_payload_is_flagged_without_losing_neighbours() {
        let mut b = fx::Builder::new(2);
        b.namespace("n", 1);
        b.string(1, "name", "hello world, this is longer than eight bytes");
        b.int(1, "after", 0x01, 9);
        let mut img = b.finish();
        img[fx::slot_offset(0, 2) + 3] ^= 0x20; // inside the payload slot that follows the header
        let n = decode(&img).unwrap();
        assert!(items(&n, "name").is_empty());
        assert!(n.issues.iter().any(|i| i.code == "payload_crc_mismatch"));
        assert_eq!(items(&n, "after")[0].value, Value::Uint(9), "the span was skipped, not re-read as headers");
    }

    #[test]
    fn newer_entry_supersedes_older_and_erased_entries_are_dropped() {
        let mut b = fx::Builder::new(2);
        b.namespace("n", 1);
        b.int(1, "k", 0x04, 1);
        b.int(1, "gone", 0x04, 7);
        b.erase_last();
        b.int(1, "k", 0x04, 2);
        let n = decode(&b.finish()).unwrap();
        let k = items(&n, "k");
        assert_eq!(k.len(), 2);
        assert!(k[0].superseded && !k[1].superseded);
        assert_eq!(k[1].value, Value::Uint(2));
        assert!(items(&n, "gone").is_empty());
        assert_eq!(n.pages[0].erased, 1);
    }

    #[test]
    fn noise_pages_are_flagged_as_encrypted_and_corrupt_pages_as_corrupt() {
        let mut img = vec![0xFFu8; 3 * PAGE_SIZE];
        let mut x = 0x1234_5678u32;
        for byte in img.iter_mut().take(PAGE_SIZE) {
            x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            *byte = (x >> 24) as u8;
        }
        img[PAGE_SIZE..PAGE_SIZE + 4].copy_from_slice(&0xFFFF_FFF0u32.to_le_bytes());
        img[PAGE_SIZE + 100] = 1;
        let n = decode(&img).unwrap();
        assert!(n.pages[0].looks_encrypted && n.likely_encrypted);
        assert!(n.pages[1].state == "corrupt" && !n.pages[1].looks_encrypted);
        assert!(n.pages[2].blank);
        assert!(n.items.is_empty());
        assert!(n.issues.iter().any(|i| i.code == "page_marked_corrupt"));
    }

    #[test]
    fn partition_detection_and_table() {
        let mut b = fx::Builder::new(2);
        b.namespace("n", 1);
        let nvs = b.finish();
        assert!(looks_like_partition(&nvs));
        assert!(!looks_like_partition(&vec![0xFF; 2 * PAGE_SIZE]));
        assert!(!looks_like_partition(&nvs[..PAGE_SIZE + 5]));
        let dump = fx::flash_dump(&nvs);
        let t = partition_table(&dump);
        let part = t.iter().find(|p| p.is_nvs()).unwrap();
        assert_eq!(part.label, "nvs");
        assert!(t.iter().any(|p| p.is_nvs_keys()));
        let start = part.offset as usize;
        assert_eq!(decode(&dump[start..start + part.size as usize]).unwrap().namespaces.len(), 1);
    }

    #[test]
    fn a_partition_table_moved_off_0x8000_is_found() {
        let mut b = fx::Builder::new(2);
        b.namespace("n", 1);
        let dump = fx::flash_dump(&b.finish());
        let at_standard = partition_table(&dump).len();
        assert!(at_standard > 0);
        // Move the table to 0x10000 and leave code-like bytes at 0x8000, as a build with another
        // partition-table offset does.
        let mut moved = dump.clone();
        moved.resize(moved.len().max(0x11000), 0xFF);
        let table: Vec<u8> = dump[PARTITION_TABLE_AT..PARTITION_TABLE_AT + 0x1000].to_vec();
        moved[0x10000..0x11000].copy_from_slice(&table);
        moved[PARTITION_TABLE_AT..PARTITION_TABLE_AT + 0x1000].fill(0x5A);
        assert_eq!(partition_table_offset(&moved), Some(0x10000));
        assert_eq!(partition_table(&moved).len(), at_standard);
        assert_eq!(partition_table_offset(&vec![0xFFu8; 0x20000]), None);
    }

    #[test]
    fn hostile_input_never_panics() {
        let mut b = fx::Builder::new(2);
        b.namespace("n", 1);
        b.string(1, "s", "text that spans several slots of the page");
        let img = b.finish();
        for i in (0..img.len()).step_by(7) {
            let mut x = img.clone();
            x[i] ^= 0xA5;
            let _ = decode(&x);
        }
        assert!(decode(&[]).is_err());
        let _ = decode(&vec![0u8; PAGE_SIZE]);
    }
}
