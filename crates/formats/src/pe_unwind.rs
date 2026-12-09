//! Function table (`.pdata`) of an x64 PE file: one `RUNTIME_FUNCTION` per function or per
//! chained fragment, with the unwind header each points at. Layouts follow the public PE/COFF
//! specification and the x64 exception-handling documentation. Unwind codes are not evaluated.

use crate::FormatError;
use crate::bytes::Reader;
use craft_pe::PeHeaders;
use serde::Serialize;
use std::collections::BTreeSet;

const MACHINE_AMD64: u16 = 0x8664;
const EXCEPTION_DIR: usize = 3;
const ENTRY: usize = 12;
const UNW_FLAG_EHANDLER: u8 = 1;
const UNW_FLAG_UHANDLER: u8 = 2;
const UNW_FLAG_CHAININFO: u8 = 4;
const MAX_CHAIN: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Parent {
    pub begin: u32,
    pub end: u32,
    pub unwind: u32,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct PdataEntry {
    pub index: usize,
    pub begin: u32,
    pub end: u32,
    pub unwind: u32,
    /// `primary` or `chained` (the unwind header has UNW_FLAG_CHAININFO).
    pub kind: &'static str,
    /// The entry this fragment chains to directly.
    pub parent: Option<Parent>,
    /// Start of the primary function at the end of the chain, when it could be followed.
    pub primary_begin: Option<u32>,
    pub unwind_version: Option<u8>,
    pub unwind_flags: Option<u8>,
    pub prolog_size: Option<u8>,
    pub code_count: Option<u8>,
    pub has_handler: Option<bool>,
    pub issues: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct PdataTable {
    pub directory_rva: u32,
    pub directory_size: u32,
    pub entries: Vec<PdataEntry>,
    pub total_entries: usize,
    pub truncated: bool,
    pub primary: usize,
    pub chained: usize,
    pub with_issues: usize,
    pub warnings: Vec<String>,
}

fn in_image(h: &PeHeaders, rva: u32) -> bool {
    rva < h.size_of_headers || h.sections.iter().any(|s| rva >= s.rva && rva - s.rva < s.virtual_size.max(s.raw_size))
}

struct Unwind {
    version: u8,
    flags: u8,
    prolog: u8,
    codes: u8,
    chain: Option<(u32, u32, u32)>,
}

fn read_unwind(data: &[u8], h: &PeHeaders, rva: u32) -> Result<Unwind, String> {
    let off = h.rva_to_offset(rva).ok_or_else(|| format!("the unwind header at {rva:#x} is not backed by file data"))?;
    let r = Reader::new(data);
    let (Some(b0), Some(prolog), Some(codes)) = (r.u8(off), r.u8(off + 1), r.u8(off + 2)) else {
        return Err(format!("the unwind header at {rva:#x} is cut off"));
    };
    let (version, flags) = (b0 & 7, b0 >> 3);
    let mut chain = None;
    if flags & UNW_FLAG_CHAININFO != 0 {
        // The codes array is padded to an even count; the chained entry follows it.
        let padded = (usize::from(codes) + 1) & !1;
        let at = off + 4 + padded * 2;
        match (r.u32_le(at), r.u32_le(at + 4), r.u32_le(at + 8)) {
            (Some(a), Some(b), Some(c)) => chain = Some((a, b, c)),
            _ => return Err(format!("the chained entry of the unwind header at {rva:#x} is cut off")),
        }
    }
    Ok(Unwind { version, flags, prolog, codes, chain })
}

/// Read the x64 function table. Other machines are refused as unsupported.
pub fn pdata(data: &[u8], max_entries: usize) -> Result<PdataTable, FormatError> {
    let h = crate::pe::headers(data)?;
    if h.machine != MACHINE_AMD64 {
        return Err(FormatError::Unsupported(format!(
            "the function table layout is read for x64 (machine 0x8664) only; this file's machine is {:#06x}",
            h.machine
        )));
    }
    let (rva, size) = h.dir(EXCEPTION_DIR).unwrap_or((0, 0));
    let mut t = PdataTable {
        directory_rva: rva,
        directory_size: size,
        entries: Vec::new(),
        total_entries: 0,
        truncated: false,
        primary: 0,
        chained: 0,
        with_issues: 0,
        warnings: Vec::new(),
    };
    if size == 0 {
        return Ok(t);
    }
    if !(size as usize).is_multiple_of(ENTRY) {
        t.warnings.push(format!("the exception directory size {size} is not a multiple of {ENTRY}; the last {} byte(s) are ignored", size as usize % ENTRY));
    }
    let Some(start) = h.rva_to_offset(rva) else {
        t.warnings.push(format!("the exception directory at {rva:#x} is not backed by file data"));
        return Ok(t);
    };
    let avail = data.len().saturating_sub(start);
    let declared = size as usize / ENTRY;
    let readable = declared.min(avail / ENTRY);
    if readable < declared {
        t.warnings.push(format!("the directory declares {declared} entries but the file holds only {readable}"));
    }
    t.total_entries = readable;
    let r = Reader::new(data);
    let mut prev_begin: Option<u32> = None;
    let mut max_end = 0u32;
    let mut known_begins: BTreeSet<u32> = BTreeSet::new();
    for i in 0..readable.min(max_entries) {
        let o = start + i * ENTRY;
        let (Some(begin), Some(end), Some(unwind)) = (r.u32_le(o), r.u32_le(o + 4), r.u32_le(o + 8)) else { break };
        known_begins.insert(begin);
        let mut e = PdataEntry {
            index: i,
            begin,
            end,
            unwind,
            kind: "primary",
            parent: None,
            primary_begin: None,
            unwind_version: None,
            unwind_flags: None,
            prolog_size: None,
            code_count: None,
            has_handler: None,
            issues: Vec::new(),
        };
        if begin == 0 && end == 0 && unwind == 0 {
            e.issues.push("the entry is all zeros (padding)".into());
        } else {
            if end <= begin {
                e.issues.push(format!("the end {end:#x} is not after the begin {begin:#x}"));
            }
            if !in_image(&h, begin) {
                e.issues.push(format!("the begin {begin:#x} is outside the image"));
            }
            if end > begin && !in_image(&h, end - 1) {
                e.issues.push(format!("the end {end:#x} is outside the image"));
            }
            if let Some(pb) = prev_begin {
                if begin < pb {
                    e.issues.push(format!("not sorted: begin {begin:#x} is before the previous begin {pb:#x}"));
                } else if begin == pb {
                    e.issues.push("duplicates the previous begin".into());
                } else if begin < max_end {
                    e.issues.push(format!("overlaps an earlier entry, which ends at {max_end:#x}"));
                }
            }
            prev_begin = Some(begin);
            if end > begin {
                max_end = max_end.max(end);
            }
            if unwind & 1 != 0 {
                e.issues.push(format!("the unwind address {unwind:#x} has its low bit set (indirect form); it is not followed"));
            } else {
                match read_unwind(data, &h, unwind) {
                    Ok(u) => {
                        e.unwind_version = Some(u.version);
                        e.unwind_flags = Some(u.flags);
                        e.prolog_size = Some(u.prolog);
                        e.code_count = Some(u.codes);
                        e.has_handler = Some(u.flags & (UNW_FLAG_EHANDLER | UNW_FLAG_UHANDLER) != 0);
                        if u.version != 1 && u.version != 2 {
                            e.issues.push(format!("unwind version {} is not 1 or 2", u.version));
                        }
                        if let Some((pbg, pen, pun)) = u.chain {
                            e.kind = "chained";
                            e.parent = Some(Parent { begin: pbg, end: pen, unwind: pun });
                            e.primary_begin = follow_chain(data, &h, (pbg, pen, pun), &mut e.issues);
                        }
                    }
                    Err(m) => e.issues.push(m),
                }
            }
        }
        if e.kind == "primary" && e.issues.iter().all(|s| !s.contains("unwind header")) {
            e.primary_begin = Some(begin);
        }
        match e.kind {
            "chained" => t.chained += 1,
            _ => t.primary += 1,
        }
        if !e.issues.is_empty() {
            t.with_issues += 1;
        }
        t.entries.push(e);
    }
    t.truncated = readable > max_entries;
    // A chain target must be a function-table entry.
    if !t.truncated {
        for e in &mut t.entries {
            if let Some(p) = &e.parent
                && !known_begins.contains(&p.begin)
            {
                e.issues.push(format!("the chained parent begins at {:#x}, which is not in the function table", p.begin));
                t.with_issues += 1;
            }
        }
    }
    Ok(t)
}

/// Walk parents until an entry whose unwind header is not chained.
fn follow_chain(data: &[u8], h: &PeHeaders, first: (u32, u32, u32), issues: &mut Vec<String>) -> Option<u32> {
    let mut cur = first;
    let mut seen = BTreeSet::new();
    for _ in 0..MAX_CHAIN {
        if !seen.insert(cur.0) {
            issues.push("the chain loops back on itself".into());
            return None;
        }
        if cur.2 & 1 != 0 {
            return Some(cur.0);
        }
        match read_unwind(data, h, cur.2) {
            Ok(u) => match u.chain {
                Some(next) => cur = next,
                None => return Some(cur.0),
            },
            Err(m) => {
                issues.push(format!("while following the chain: {m}"));
                return None;
            }
        }
    }
    issues.push(format!("the chain is longer than {MAX_CHAIN} links; it is not followed further"));
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    /// x64 PE with a `.text` (rva 0x1000, file 0x200) holding unwind headers and a `.pdata`
    /// (rva 0x2000, file 0x400) holding `entries`. `text` is the content of `.text`.
    fn pe(entries: &[(u32, u32, u32)], text: &[u8], machine: u16) -> Vec<u8> {
        let mut b = vec![0u8; 0x200];
        b[0] = b'M';
        b[1] = b'Z';
        b[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        b[0x80..0x84].copy_from_slice(b"PE\0\0");
        b[0x84..0x86].copy_from_slice(&machine.to_le_bytes());
        b[0x86..0x88].copy_from_slice(&2u16.to_le_bytes());
        b[0x94..0x96].copy_from_slice(&240u16.to_le_bytes());
        let o = 0x98;
        b[o..o + 2].copy_from_slice(&0x20bu16.to_le_bytes());
        b[o + 24..o + 32].copy_from_slice(&0x1_4000_0000u64.to_le_bytes());
        b[o + 60..o + 64].copy_from_slice(&0x200u32.to_le_bytes());
        b[o + 108..o + 112].copy_from_slice(&16u32.to_le_bytes());
        let dir = o + 112 + 3 * 8;
        b[dir..dir + 4].copy_from_slice(&0x2000u32.to_le_bytes());
        b[dir + 4..dir + 8].copy_from_slice(&((entries.len() * 12) as u32).to_le_bytes());
        let mut sec = o + 240;
        let mut add = |name: &[u8], rva: u32, size: u32, roff: u32| {
            b[sec..sec + name.len()].copy_from_slice(name);
            b[sec + 8..sec + 12].copy_from_slice(&size.to_le_bytes());
            b[sec + 12..sec + 16].copy_from_slice(&rva.to_le_bytes());
            b[sec + 16..sec + 20].copy_from_slice(&size.to_le_bytes());
            b[sec + 20..sec + 24].copy_from_slice(&roff.to_le_bytes());
            sec += 40;
        };
        add(b".text", 0x1000, 0x200, 0x200);
        add(b".pdata", 0x2000, 0x200, 0x400);
        b.resize(0x600, 0);
        b[0x200..0x200 + text.len()].copy_from_slice(text);
        for (i, (a, e, u)) in entries.iter().enumerate() {
            let p = 0x400 + i * 12;
            b[p..p + 4].copy_from_slice(&a.to_le_bytes());
            b[p + 4..p + 8].copy_from_slice(&e.to_le_bytes());
            b[p + 8..p + 12].copy_from_slice(&u.to_le_bytes());
        }
        b
    }

    /// Unwind headers in `.text`: at rva 0x1100 a plain one (version 1, no flags, 0 codes); at
    /// 0x1110 a chained one (flags 4, 2 codes) whose parent entry is (0x1000, 0x1040, 0x1100).
    fn text() -> Vec<u8> {
        let mut t = vec![0u8; 0x200];
        t[0x100..0x104].copy_from_slice(&[1, 4, 0, 0]);
        t[0x110..0x114].copy_from_slice(&[1 | (4 << 3), 4, 2, 0]);
        t[0x118..0x124].copy_from_slice(&[0x00, 0x10, 0, 0, 0x40, 0x10, 0, 0, 0x00, 0x11, 0, 0]);
        t
    }

    #[test]
    fn chained_fragment_names_its_parent_and_primary() {
        let data = pe(&[(0x1000, 0x1040, 0x1100), (0x1040, 0x1060, 0x1110)], &text(), MACHINE_AMD64);
        let t = pdata(&data, 100).unwrap();
        assert_eq!((t.primary, t.chained, t.with_issues), (1, 1, 0));
        let c = &t.entries[1];
        assert_eq!(c.kind, "chained");
        assert_eq!(c.parent.as_ref().map(|p| p.begin), Some(0x1000));
        assert_eq!(c.primary_begin, Some(0x1000));
        assert_eq!(t.entries[0].primary_begin, Some(0x1000));
    }

    #[test]
    fn unsorted_overlapping_and_malformed_entries_are_flagged() {
        let data = pe(&[(0x1040, 0x1060, 0x1100), (0x1000, 0x1050, 0x1100), (0x1060, 0x1060, 0x1100), (0x1070, 0x1080, 0x1)], &text(), MACHINE_AMD64);
        let t = pdata(&data, 100).unwrap();
        assert!(t.entries[0].issues.is_empty());
        assert!(t.entries[1].issues.iter().any(|s| s.contains("not sorted")));
        assert!(t.entries[2].issues.iter().any(|s| s.contains("not after")));
        assert!(t.entries[3].issues.iter().any(|s| s.contains("indirect")));
        assert_eq!(t.with_issues, 3);
        // An overlap with a sorted predecessor.
        let data = pe(&[(0x1000, 0x1050, 0x1100), (0x1040, 0x1060, 0x1100)], &text(), MACHINE_AMD64);
        assert!(pdata(&data, 100).unwrap().entries[1].issues.iter().any(|s| s.contains("overlaps")));
    }

    #[test]
    fn a_chain_to_an_entry_outside_the_table_is_flagged() {
        let data = pe(&[(0x1040, 0x1060, 0x1110)], &text(), MACHINE_AMD64);
        let t = pdata(&data, 100).unwrap();
        assert!(t.entries[0].issues.iter().any(|s| s.contains("not in the function table")));
    }

    #[test]
    fn other_machines_are_unsupported_and_the_cap_is_reported() {
        let arm = pe(&[(0x1000, 0x1040, 0x1100)], &text(), 0xaa64);
        assert!(matches!(pdata(&arm, 10), Err(FormatError::Unsupported(_))));
        let data = pe(&[(0x1000, 0x1040, 0x1100), (0x1040, 0x1060, 0x1100)], &text(), MACHINE_AMD64);
        let t = pdata(&data, 1).unwrap();
        assert!(t.truncated);
        assert_eq!(t.entries.len(), 1);
        assert_eq!(t.total_entries, 2);
    }
}
