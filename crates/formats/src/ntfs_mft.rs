//! NTFS master file table (`$MFT`) read from a saved file, and `$LogFile` page identification.
//!
//! Built from Microsoft's public description of the on-disk file record and attributes and from
//! public descriptions of the layout. Each record is read after its update sequence (fixup)
//! values are checked and undone. Data runs are decoded to cluster ranges; file contents are
//! never read. The log file is only identified: its log records are not replayed.

use crate::bytes::Reader;
use crate::lnk::{filetime_iso8601, utf16};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

pub const SECTOR: usize = 512;
const MAX_ATTRS: usize = 256;
pub const MAX_RUNS: usize = 4096;

pub const ATTR_STANDARD_INFORMATION: u32 = 0x10;
pub const ATTR_ATTRIBUTE_LIST: u32 = 0x20;
pub const ATTR_FILE_NAME: u32 = 0x30;
pub const ATTR_DATA: u32 = 0x80;

#[derive(Debug, Clone, Serialize)]
pub struct StandardInfo {
    pub created: Option<String>,
    pub modified: Option<String>,
    pub mft_modified: Option<String>,
    pub accessed: Option<String>,
    pub flags: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct FileName {
    pub name: String,
    /// 0 POSIX, 1 Win32, 2 DOS, 3 Win32 and DOS.
    pub namespace: u8,
    pub namespace_name: &'static str,
    pub parent_entry: u64,
    pub parent_sequence: u16,
    pub created: Option<String>,
    pub modified: Option<String>,
    pub mft_modified: Option<String>,
    pub accessed: Option<String>,
    pub allocated_size: u64,
    pub real_size: u64,
    pub flags: u32,
}

/// A decoded data run: clusters on the volume (`lcn` is `None` for a sparse hole).
#[derive(Debug, Clone, Serialize)]
pub struct Run {
    pub vcn: u64,
    pub lcn: Option<u64>,
    pub clusters: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct DataStream {
    /// Empty for the unnamed (main) stream; the name for an alternate data stream.
    pub name: String,
    pub resident: bool,
    /// Resident: content length. Non-resident: the stored real size.
    pub size: u64,
    pub allocated_size: Option<u64>,
    pub initialized_size: Option<u64>,
    pub start_vcn: Option<u64>,
    pub runs: Vec<Run>,
    /// The run list ended early or did not decode.
    pub runs_damaged: bool,
    pub compressed_or_sparse_flags: u16,
}

#[derive(Debug, Clone, Serialize)]
pub struct MftRecord {
    pub index: u64,
    pub offset: u64,
    pub signature: String,
    pub fixups_ok: bool,
    pub fixup_note: Option<String>,
    pub in_use: bool,
    pub is_directory: bool,
    pub sequence: u16,
    pub hard_links: u16,
    /// For an extension record: the base record's entry and sequence.
    pub base_entry: Option<u64>,
    pub base_sequence: Option<u16>,
    /// The record number stored in the record (NTFS 3.1+), when present.
    pub stored_number: Option<u32>,
    pub log_sequence: u64,
    pub used_size: u32,
    pub allocated_size: u32,
    pub standard_info: Option<StandardInfo>,
    pub file_names: Vec<FileName>,
    pub data_streams: Vec<DataStream>,
    pub has_attribute_list: bool,
    pub attribute_types: Vec<u32>,
    pub attributes_damaged: bool,
    pub path: Option<String>,
}

pub fn namespace_name(n: u8) -> &'static str {
    match n {
        0 => "POSIX",
        1 => "Win32",
        2 => "DOS",
        3 => "Win32 and DOS",
        _ => "unknown",
    }
}

/// Undo the update sequence array on a copy of a record. `Err` carries the note; the bytes are
/// still returned (best effort) by `unfix`.
fn unfix(rec: &[u8]) -> (Vec<u8>, Result<(), String>) {
    let mut v = rec.to_vec();
    let r = Reader::new(rec);
    let (Some(usa_off), Some(usa_count)) = (r.u16_le(4).map(usize::from), r.u16_le(6).map(usize::from)) else {
        return (v, Err("the record header is cut off".into()));
    };
    if usa_count < 2 || usa_off < 0x2a || usa_off + usa_count * 2 > rec.len() || usa_off + usa_count * 2 > SECTOR - 2 {
        return (v, Err(format!("the update sequence array (offset {usa_off:#x}, {usa_count} entries) is out of range")));
    }
    if (usa_count - 1) * SECTOR > rec.len() {
        return (v, Err("the update sequence array has more entries than the record has sectors".into()));
    }
    let check = r.u16_le(usa_off).unwrap_or(0);
    let mut bad = Vec::new();
    for i in 1..usa_count {
        let end = i * SECTOR;
        let (Some(tail), Some(fix)) = (r.u16_le(end - 2), r.u16_le(usa_off + i * 2)) else {
            return (v, Err("the record ends inside a sector".into()));
        };
        if tail != check {
            bad.push(i);
        }
        if let Some(dst) = v.get_mut(end - 2..end) {
            dst.copy_from_slice(&fix.to_le_bytes());
        }
    }
    if bad.is_empty() {
        (v, Ok(()))
    } else {
        (v, Err(format!("sector(s) {bad:?} do not end with the update sequence number {check:#06x}: torn write or damaged record")))
    }
}

/// Decode a run list into cluster ranges. The bool is true when it ended abnormally.
pub fn decode_runs(b: &[u8], start_vcn: u64) -> (Vec<Run>, bool) {
    let mut runs = Vec::new();
    let mut p = 0usize;
    let mut vcn = start_vcn;
    let mut lcn: i64 = 0;
    loop {
        let Some(&h) = b.get(p) else { return (runs, true) };
        if h == 0 {
            return (runs, false);
        }
        let (ls, os) = (usize::from(h & 0xf), usize::from(h >> 4));
        p += 1;
        if ls == 0 || ls > 8 || os > 8 || runs.len() >= MAX_RUNS {
            return (runs, true);
        }
        let Some(lb) = b.get(p..p + ls) else { return (runs, true) };
        let mut n = 0u64;
        for (i, x) in lb.iter().enumerate() {
            n |= u64::from(*x) << (8 * i);
        }
        p += ls;
        let Some(ob) = b.get(p..p + os) else { return (runs, true) };
        p += os;
        let lcn_now = if os == 0 {
            None
        } else {
            let mut d = 0i64;
            for (i, x) in ob.iter().enumerate() {
                d |= i64::from(*x) << (8 * i);
            }
            if ob.last().is_some_and(|x| x & 0x80 != 0) && os < 8 {
                d |= -1i64 << (8 * os);
            }
            lcn = lcn.wrapping_add(d);
            match u64::try_from(lcn) {
                Ok(v) => Some(v),
                Err(_) => return (runs, true),
            }
        };
        runs.push(Run { vcn, lcn: lcn_now, clusters: n });
        vcn = vcn.saturating_add(n);
    }
}

fn ft(r: &Reader<'_>, at: usize) -> Option<String> {
    r.u64_le(at).and_then(filetime_iso8601)
}

/// Parse one record (`rec` is its full size). `None` when it does not start with `FILE`.
pub fn parse_record(rec: &[u8], index: u64, offset: u64) -> Option<MftRecord> {
    let sig = rec.get(..4)?;
    if sig != b"FILE" {
        return None;
    }
    let (data, fx) = unfix(rec);
    let r = Reader::new(&data);
    let first = usize::from(r.u16_le(0x14)?);
    let flags = r.u16_le(0x16)?;
    let used = r.u32_le(0x18)?;
    let alloc = r.u32_le(0x1c)?;
    let base = r.u64_le(0x20)?;
    let usa_off = r.u16_le(4).unwrap_or(0);
    let mut out = MftRecord {
        index,
        offset,
        signature: "FILE".into(),
        fixups_ok: fx.is_ok(),
        fixup_note: fx.err(),
        in_use: flags & 1 != 0,
        is_directory: flags & 2 != 0,
        sequence: r.u16_le(0x10)?,
        hard_links: r.u16_le(0x12)?,
        base_entry: (base != 0).then_some(base & 0xffff_ffff_ffff),
        base_sequence: (base != 0).then_some((base >> 48) as u16),
        stored_number: if usa_off >= 0x30 { r.u32_le(0x2c) } else { None },
        log_sequence: r.u64_le(8)?,
        used_size: used,
        allocated_size: alloc,
        standard_info: None,
        file_names: Vec::new(),
        data_streams: Vec::new(),
        has_attribute_list: false,
        attribute_types: Vec::new(),
        attributes_damaged: false,
        path: None,
    };
    let mut p = first;
    for _ in 0..MAX_ATTRS {
        let Some(ty) = r.u32_le(p) else {
            out.attributes_damaged = true;
            break;
        };
        if ty == 0xffff_ffff {
            break;
        }
        let len = r.u32_le(p + 4).map(|v| v as usize).unwrap_or(0);
        if len < 0x18 || !len.is_multiple_of(8) || p + len > data.len() {
            out.attributes_damaged = true;
            break;
        }
        out.attribute_types.push(ty);
        let nonres = r.u8(p + 8).unwrap_or(0) != 0;
        let name_len = usize::from(r.u8(p + 9).unwrap_or(0));
        let name_off = usize::from(r.u16_le(p + 10).unwrap_or(0));
        let aflags = r.u16_le(p + 12).unwrap_or(0);
        let aname = if name_len > 0 { r.slice(p + name_off, name_len * 2).map(utf16).unwrap_or_default() } else { String::new() };
        let (c_len, c_off) = if nonres { (0, 0) } else { (r.u32_le(p + 0x10).unwrap_or(0) as usize, usize::from(r.u16_le(p + 0x14).unwrap_or(0))) };
        match ty {
            ATTR_STANDARD_INFORMATION if !nonres => {
                let c = p + c_off;
                if c_len >= 0x24 {
                    out.standard_info = Some(StandardInfo {
                        created: ft(&r, c),
                        modified: ft(&r, c + 8),
                        mft_modified: ft(&r, c + 16),
                        accessed: ft(&r, c + 24),
                        flags: r.u32_le(c + 32).unwrap_or(0),
                    });
                }
            }
            ATTR_ATTRIBUTE_LIST => out.has_attribute_list = true,
            ATTR_FILE_NAME if !nonres => {
                let c = p + c_off;
                let nl = usize::from(r.u8(c + 64).unwrap_or(0));
                if c_len >= 66
                    && let Some(nb) = r.slice(c + 66, nl * 2)
                {
                    let parent = r.u64_le(c).unwrap_or(0);
                    let ns = r.u8(c + 65).unwrap_or(0xff);
                    out.file_names.push(FileName {
                        name: utf16(nb),
                        namespace: ns,
                        namespace_name: namespace_name(ns),
                        parent_entry: parent & 0xffff_ffff_ffff,
                        parent_sequence: (parent >> 48) as u16,
                        created: ft(&r, c + 8),
                        modified: ft(&r, c + 16),
                        mft_modified: ft(&r, c + 24),
                        accessed: ft(&r, c + 32),
                        allocated_size: r.u64_le(c + 40).unwrap_or(0),
                        real_size: r.u64_le(c + 48).unwrap_or(0),
                        flags: r.u32_le(c + 56).unwrap_or(0),
                    });
                }
            }
            ATTR_DATA => {
                if nonres {
                    let start_vcn = r.u64_le(p + 0x10).unwrap_or(0);
                    let ro = usize::from(r.u16_le(p + 0x20).unwrap_or(0));
                    let (runs, damaged) = match r.slice(p + ro, (p + len).saturating_sub(p + ro)) {
                        Some(b) if ro >= 0x40 => decode_runs(b, start_vcn),
                        _ => (Vec::new(), true),
                    };
                    out.data_streams.push(DataStream {
                        name: aname,
                        resident: false,
                        size: r.u64_le(p + 0x30).unwrap_or(0),
                        allocated_size: r.u64_le(p + 0x28),
                        initialized_size: r.u64_le(p + 0x38),
                        start_vcn: Some(start_vcn),
                        runs,
                        runs_damaged: damaged,
                        compressed_or_sparse_flags: aflags & 0xc001,
                    });
                } else {
                    out.data_streams.push(DataStream {
                        name: aname,
                        resident: true,
                        size: c_len as u64,
                        allocated_size: None,
                        initialized_size: None,
                        start_vcn: None,
                        runs: Vec::new(),
                        runs_damaged: false,
                        compressed_or_sparse_flags: aflags & 0xc001,
                    });
                }
            }
            _ => {}
        }
        p += len;
    }
    Some(out)
}

/// Record size from the first record's allocated size field (1024 or 4096 are the usual).
pub fn detect_record_size(data: &[u8]) -> Option<usize> {
    let r = Reader::new(data);
    if data.get(..4)? != b"FILE" {
        return None;
    }
    let a = r.u32_le(0x1c)? as usize;
    (a.is_power_of_two() && (SECTOR..=65536).contains(&a)).then_some(a)
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Mft {
    pub record_size: usize,
    pub slots: u64,
    /// Slots that are all zero (never used) or do not start with `FILE` or `BAAD`.
    pub empty_slots: u64,
    pub baad_slots: u64,
    pub records: Vec<MftRecord>,
}

/// Parse every slot. Paths are built when `with_paths` is set.
pub fn parse(data: &[u8], record_size: usize, with_paths: bool) -> Mft {
    let mut m = Mft { record_size, ..Mft::default() };
    if record_size < SECTOR {
        return m;
    }
    m.slots = (data.len() / record_size) as u64;
    for i in 0..m.slots {
        let off = (i as usize) * record_size;
        let Some(rec) = data.get(off..off + record_size) else { break };
        match parse_record(rec, i, off as u64) {
            Some(r) => m.records.push(r),
            None => {
                if rec.get(..4) == Some(b"BAAD") {
                    m.baad_slots += 1;
                } else {
                    m.empty_slots += 1;
                }
            }
        }
    }
    if with_paths {
        build_paths(&mut m);
    }
    m
}

fn best_name(r: &MftRecord) -> Option<&FileName> {
    r.file_names.iter().min_by_key(|f| match f.namespace {
        1 | 3 => 0,
        0 => 1,
        _ => 2,
    })
}

/// A record's chosen name with its parent entry and the parent's sequence number.
type Named = (String, u64, u16);

fn build_paths(m: &mut Mft) {
    let table: BTreeMap<u64, (u16, Option<Named>)> = m
        .records
        .iter()
        .filter(|r| r.base_entry.is_none())
        .map(|r| (r.index, (r.sequence, best_name(r).map(|f| (f.name.clone(), f.parent_entry, f.parent_sequence)))))
        .collect();
    for r in &mut m.records {
        if r.base_entry.is_some() {
            continue;
        }
        let Some(first) = best_name(r) else { continue };
        let mut parts = vec![first.name.clone()];
        let (mut parent, mut pseq) = (first.parent_entry, first.parent_sequence);
        let mut seen = BTreeSet::new();
        let mut prefix = String::new();
        for _ in 0..256 {
            if parent == 5 {
                break;
            }
            if !seen.insert(parent) {
                prefix = "<loop>".into();
                break;
            }
            match table.get(&parent) {
                None => {
                    prefix = format!("<unknown {parent}>");
                    break;
                }
                Some((seq, _)) if *seq != pseq => {
                    prefix = format!("<reused {parent}>");
                    break;
                }
                Some((_, None)) => {
                    prefix = format!("<unnamed {parent}>");
                    break;
                }
                Some((_, Some((n, pp, ps)))) => {
                    parts.push(n.clone());
                    parent = *pp;
                    pseq = *ps;
                }
            }
        }
        if parts.len() >= 256 && prefix.is_empty() {
            prefix = "<too deep>".into();
        }
        parts.reverse();
        let joined = parts.join("\\");
        r.path = Some(if prefix.is_empty() { format!("\\{joined}") } else { format!("{prefix}\\{joined}") });
    }
}

// --- $LogFile identification ---------------------------------------------------------------

#[derive(Debug, Clone, Default, Serialize)]
pub struct LogRestart {
    pub offset: u64,
    pub fixups_ok: bool,
    pub chkdsk_lsn: u64,
    pub system_page_size: u32,
    pub log_page_size: u32,
    pub major_version: i16,
    pub minor_version: i16,
    pub current_lsn: Option<u64>,
    pub client_count: Option<u16>,
    pub log_file_size: Option<u64>,
    pub sequence_number_bits: Option<u32>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct LogView {
    pub page_size: usize,
    pub pages: u64,
    pub restart_pages: u64,
    pub record_pages: u64,
    pub baad_pages: u64,
    pub chkd_pages: u64,
    /// Pages of 0x00 or 0xff only.
    pub blank_pages: u64,
    pub other_pages: u64,
    pub record_pages_bad_fixups: u64,
    pub restarts: Vec<LogRestart>,
    /// Highest "last LSN" value stored in a record page header.
    pub max_record_page_lsn: Option<u64>,
}

pub fn looks_like_logfile(d: &[u8]) -> bool {
    matches!(d.get(..4), Some(b"RSTR")) && Reader::new(d).u32_le(0x14).is_some_and(|ps| ps.is_power_of_two() && (512..=65536).contains(&ps))
}

fn page_fixups_ok(page: &[u8]) -> bool {
    let r = Reader::new(page);
    let (Some(off), Some(cnt)) = (r.u16_le(4).map(usize::from), r.u16_le(6).map(usize::from)) else { return false };
    if cnt < 2 || off + cnt * 2 > page.len() {
        return false;
    }
    let check = r.u16_le(off);
    (1..cnt).all(|i| r.u16_le(i * SECTOR - 2) == check)
}

/// Identify the pages of a `$LogFile`. Nothing in the log records is decoded or replayed.
pub fn identify_logfile(d: &[u8]) -> Option<LogView> {
    if !looks_like_logfile(d) {
        return None;
    }
    let r = Reader::new(d);
    let page = usize::try_from(r.u32_le(0x14)?).ok()?;
    let mut v = LogView { page_size: page, ..LogView::default() };
    for (i, pg) in d.chunks_exact(page).enumerate() {
        v.pages += 1;
        let pr = Reader::new(pg);
        match pg.get(..4) {
            Some(b"RSTR") => {
                v.restart_pages += 1;
                if v.restarts.len() < 8 {
                    let ra = usize::from(pr.u16_le(0x18).unwrap_or(0));
                    let ok_area = ra >= 0x20 && ra + 0x18 <= pg.len();
                    v.restarts.push(LogRestart {
                        offset: (i * page) as u64,
                        fixups_ok: page_fixups_ok(pg),
                        chkdsk_lsn: pr.u64_le(8).unwrap_or(0),
                        system_page_size: pr.u32_le(0x10).unwrap_or(0),
                        log_page_size: pr.u32_le(0x14).unwrap_or(0),
                        major_version: pr.u16_le(0x1c).unwrap_or(0) as i16,
                        minor_version: pr.u16_le(0x1a).unwrap_or(0) as i16,
                        current_lsn: if ok_area { pr.u64_le(ra) } else { None },
                        client_count: if ok_area { pr.u16_le(ra + 8) } else { None },
                        sequence_number_bits: if ok_area { pr.u32_le(ra + 0x10) } else { None },
                        log_file_size: if ok_area { pr.u64_le(ra + 0x18) } else { None },
                    });
                }
            }
            Some(b"RCRD") => {
                v.record_pages += 1;
                if !page_fixups_ok(pg) {
                    v.record_pages_bad_fixups += 1;
                }
                if let Some(l) = pr.u64_le(8) {
                    v.max_record_page_lsn = Some(v.max_record_page_lsn.map_or(l, |m| m.max(l)));
                }
            }
            Some(b"BAAD") => v.baad_pages += 1,
            Some(b"CHKD") => v.chkd_pages += 1,
            _ if pg.iter().all(|b| *b == 0) || pg.iter().all(|b| *b == 0xff) => v.blank_pages += 1,
            _ => v.other_pages += 1,
        }
    }
    Some(v)
}

#[cfg(test)]
mod tests {
    use super::*;
    use craft_anything_testkit::ntfs;

    #[test]
    fn records_are_read_after_fixups_and_paths_follow_parents() {
        let m = parse(&ntfs::mft(), 1024, true);
        assert_eq!(detect_record_size(&ntfs::mft()), Some(1024));
        assert!(m.records.iter().all(|r| r.fixups_ok));
        let by_name = |n: &str| m.records.iter().find(|r| r.file_names.iter().any(|f| f.name == n)).expect(n);
        let doc = by_name("report.txt");
        assert_eq!(doc.path.as_deref(), Some("\\Docs\\report.txt"));
        assert!(doc.in_use && !doc.is_directory);
        let docs = by_name("Docs");
        assert!(docs.is_directory && doc.file_names[0].parent_entry == docs.index);
        // The long name wins over the DOS name, which is still listed.
        assert!(doc.file_names.len() == 2 && doc.file_names.iter().any(|f| f.namespace == 2));
        assert!(doc.standard_info.as_ref().is_some_and(|s| s.created.is_some() && s.modified > s.created));
    }

    #[test]
    fn data_streams_resident_nonresident_ads_and_runs() {
        let m = parse(&ntfs::mft(), 1024, false);
        let big = m.records.iter().find(|r| r.file_names.iter().any(|f| f.name == "big.bin")).unwrap();
        let main = big.data_streams.iter().find(|s| s.name.is_empty()).unwrap();
        assert!(!main.resident && !main.runs_damaged);
        // Runs cover the allocated clusters, contiguous in the file, and the second is relative to the first.
        let total: u64 = main.runs.iter().map(|r| r.clusters).sum();
        assert!(total * 4096 >= main.size && main.runs.len() >= 2);
        assert!(main.runs[1].vcn == main.runs[0].clusters);
        assert!(main.runs[1].lcn.unwrap() != main.runs[0].lcn.unwrap());
        assert!(big.has_attribute_list);
        let small = m.records.iter().find(|r| r.file_names.iter().any(|f| f.name == "report.txt")).unwrap();
        assert!(small.data_streams.iter().any(|s| s.resident && s.name.is_empty()));
        assert!(small.data_streams.iter().any(|s| s.name == "Zone.Identifier" && s.resident));
    }

    #[test]
    fn a_negative_run_delta_moves_backwards_and_a_sparse_run_has_no_cluster() {
        // 3 clusters at 0x100, then 2 clusters 0x10 back, then a 4-cluster hole.
        let (runs, bad) = decode_runs(&[0x21, 3, 0x00, 0x01, 0x11, 2, 0xf0, 0x01, 4, 0x00], 0);
        assert!(!bad && runs.len() == 3);
        assert!(runs[1].lcn < runs[0].lcn && runs[2].lcn.is_none() && runs[2].vcn == 5);
        let (_, bad) = decode_runs(&[0x21, 3, 0x00], 0);
        assert!(bad);
    }

    #[test]
    fn deleted_records_and_bad_fixups_are_flagged_not_dropped() {
        let mut raw = ntfs::mft();
        let m = parse(&raw, 1024, true);
        let gone = m.records.iter().find(|r| r.file_names.iter().any(|f| f.name == "old.log")).unwrap();
        assert!(!gone.in_use);
        let idx = m.records.iter().find(|r| r.file_names.iter().any(|f| f.name == "report.txt")).unwrap().index as usize;
        raw[idx * 1024 + 510] ^= 0x55;
        let m2 = parse(&raw, 1024, true);
        let r = m2.records.iter().find(|r| r.index == idx as u64).unwrap();
        assert!(!r.fixups_ok && r.fixup_note.is_some());
        assert!(m2.records.iter().filter(|r| !r.fixups_ok).count() == 1);
    }

    #[test]
    fn a_parent_that_was_reused_is_not_followed() {
        let m = parse(&ntfs::mft_with_stale_parent(), 1024, true);
        let r = m.records.iter().find(|r| r.file_names.iter().any(|f| f.name == "orphan.txt")).unwrap();
        assert!(r.path.as_deref().is_some_and(|p| p.starts_with("<reused")));
    }

    #[test]
    fn log_file_pages_are_counted_and_not_replayed() {
        let v = identify_logfile(&ntfs::logfile()).expect("log file");
        assert!(v.restart_pages == 2 && v.record_pages == 3 && v.blank_pages == 1);
        assert!(v.restarts[0].fixups_ok && v.restarts[0].log_page_size as usize == v.page_size);
        assert!(v.restarts[0].log_file_size.is_some_and(|s| s >= v.pages * v.page_size as u64 / 2));
        assert!(identify_logfile(&ntfs::mft()).is_none());
    }
}
