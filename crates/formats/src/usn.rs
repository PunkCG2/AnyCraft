//! NTFS change journal (`$UsnJrnl:$J`) records, versions 2 and 3, read from a saved stream.
//!
//! The stream is sparse: its early part is usually zeros and each record sits at the offset
//! equal to its update sequence number when the whole stream was saved. Version 4 range records
//! (reference numbers, reason and the changed byte ranges; no name and no time) are decoded too.

use crate::bytes::Reader;
use crate::lnk::{filetime_iso8601, utf16};
use serde::Serialize;

/// One changed byte range of a version 4 record.
#[derive(Debug, Clone, Serialize)]
pub struct Extent {
    pub offset: i64,
    pub length: i64,
}

pub const REASONS: [(u32, &str); 22] = [
    (0x1, "DATA_OVERWRITE"),
    (0x2, "DATA_EXTEND"),
    (0x4, "DATA_TRUNCATION"),
    (0x10, "NAMED_DATA_OVERWRITE"),
    (0x20, "NAMED_DATA_EXTEND"),
    (0x40, "NAMED_DATA_TRUNCATION"),
    (0x100, "FILE_CREATE"),
    (0x200, "FILE_DELETE"),
    (0x400, "EA_CHANGE"),
    (0x800, "SECURITY_CHANGE"),
    (0x1000, "RENAME_OLD_NAME"),
    (0x2000, "RENAME_NEW_NAME"),
    (0x4000, "INDEXABLE_CHANGE"),
    (0x8000, "BASIC_INFO_CHANGE"),
    (0x1_0000, "HARD_LINK_CHANGE"),
    (0x2_0000, "COMPRESSION_CHANGE"),
    (0x4_0000, "ENCRYPTION_CHANGE"),
    (0x8_0000, "OBJECT_ID_CHANGE"),
    (0x10_0000, "REPARSE_POINT_CHANGE"),
    (0x20_0000, "STREAM_CHANGE"),
    (0x40_0000, "TRANSACTED_CHANGE"),
    (0x8000_0000, "CLOSE"),
];

#[derive(Debug, Clone, Serialize)]
pub struct Record {
    pub offset: u64,
    pub length: u32,
    pub major: u16,
    pub minor: u16,
    /// Hex of the whole reference (64 bits for version 2, 128 for version 3).
    pub file_reference: String,
    pub parent_reference: String,
    /// Version 2 only: the MFT entry number and sequence number inside the reference.
    pub file_entry: Option<u64>,
    pub file_sequence: Option<u16>,
    pub parent_entry: Option<u64>,
    pub parent_sequence: Option<u16>,
    pub usn: i64,
    pub filetime: u64,
    pub time: Option<String>,
    pub reason: u32,
    pub reasons: Vec<&'static str>,
    pub source_info: u32,
    pub security_id: u32,
    pub file_attributes: u32,
    pub file_name: String,
    /// Version 4 only: the changed ranges listed in this record.
    pub extents: Vec<Extent>,
    /// Version 4 only: records that continue this one's extent list.
    pub remaining_extents: Option<u32>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Parsed {
    pub records: Vec<Record>,
    /// Where a next call should start when `truncated`.
    pub next_offset: Option<u64>,
    pub truncated: bool,
    /// Bytes read as zeros (the sparse part).
    pub zero_bytes: u64,
    /// Non-zero regions that were not a record: (offset, length).
    pub unparsed: Vec<(u64, u64)>,
    pub unparsed_bytes: u64,
    pub scanned_to: u64,
}

fn decode(r: &Reader<'_>, at: usize, len: usize) -> Option<Record> {
    let major = r.u16_le(at + 4)?;
    let minor = r.u16_le(at + 6)?;
    match major {
        2 => {
            let frn = r.u64_le(at + 8)?;
            let prn = r.u64_le(at + 16)?;
            let (name_len, name_off) = (usize::from(r.u16_le(at + 56)?), usize::from(r.u16_le(at + 58)?));
            if name_off < 60 || name_off.checked_add(name_len)? > len {
                return None;
            }
            let filetime = r.u64_le(at + 32)?;
            let reason = r.u32_le(at + 40)?;
            Some(Record {
                offset: at as u64,
                length: len as u32,
                major,
                minor,
                file_reference: format!("{frn:#018x}"),
                parent_reference: format!("{prn:#018x}"),
                file_entry: Some(frn & 0xffff_ffff_ffff),
                file_sequence: Some((frn >> 48) as u16),
                parent_entry: Some(prn & 0xffff_ffff_ffff),
                parent_sequence: Some((prn >> 48) as u16),
                usn: r.u64_le(at + 24)? as i64,
                filetime,
                time: filetime_iso8601(filetime),
                reason,
                reasons: REASONS.iter().filter(|(b, _)| reason & b != 0).map(|(_, n)| *n).collect(),
                source_info: r.u32_le(at + 44)?,
                security_id: r.u32_le(at + 48)?,
                file_attributes: r.u32_le(at + 52)?,
                file_name: utf16(r.slice(at + name_off, name_len)?),
                extents: Vec::new(),
                remaining_extents: None,
            })
        }
        3 => {
            let frn = r.slice(at + 8, 16)?;
            let prn = r.slice(at + 24, 16)?;
            let hex = |b: &[u8]| format!("0x{}", b.iter().rev().map(|x| format!("{x:02x}")).collect::<String>());
            let (name_len, name_off) = (usize::from(r.u16_le(at + 72)?), usize::from(r.u16_le(at + 74)?));
            if name_off < 76 || name_off.checked_add(name_len)? > len {
                return None;
            }
            let filetime = r.u64_le(at + 48)?;
            let reason = r.u32_le(at + 56)?;
            Some(Record {
                offset: at as u64,
                length: len as u32,
                major,
                minor,
                file_reference: hex(frn),
                parent_reference: hex(prn),
                file_entry: None,
                file_sequence: None,
                parent_entry: None,
                parent_sequence: None,
                usn: r.u64_le(at + 40)? as i64,
                filetime,
                time: filetime_iso8601(filetime),
                reason,
                reasons: REASONS.iter().filter(|(b, _)| reason & b != 0).map(|(_, n)| *n).collect(),
                source_info: r.u32_le(at + 60)?,
                security_id: r.u32_le(at + 64)?,
                file_attributes: r.u32_le(at + 68)?,
                file_name: utf16(r.slice(at + name_off, name_len)?),
                extents: Vec::new(),
                remaining_extents: None,
            })
        }
        4 => {
            let hex = |b: &[u8]| format!("0x{}", b.iter().rev().map(|x| format!("{x:02x}")).collect::<String>());
            let reason = r.u32_le(at + 48)?;
            let (count, size) = (usize::from(r.u16_le(at + 60)?), usize::from(r.u16_le(at + 62)?));
            if size != 16 || count.checked_mul(size)?.checked_add(64)? > len {
                return None;
            }
            let mut extents = Vec::with_capacity(count);
            for i in 0..count {
                extents.push(Extent { offset: r.u64_le(at + 64 + i * 16)? as i64, length: r.u64_le(at + 72 + i * 16)? as i64 });
            }
            Some(Record {
                offset: at as u64,
                length: len as u32,
                major,
                minor,
                file_reference: hex(r.slice(at + 8, 16)?),
                parent_reference: hex(r.slice(at + 24, 16)?),
                file_entry: None,
                file_sequence: None,
                parent_entry: None,
                parent_sequence: None,
                usn: r.u64_le(at + 40)? as i64,
                filetime: 0,
                time: None,
                reason,
                reasons: REASONS.iter().filter(|(b, _)| reason & b != 0).map(|(_, n)| *n).collect(),
                source_info: r.u32_le(at + 52)?,
                security_id: 0,
                file_attributes: 0,
                file_name: String::new(),
                extents,
                remaining_extents: Some(r.u32_le(at + 56)?),
            })
        }
        _ => None,
    }
}

/// Read records from `start` (a multiple of 8), at most `max_records`.
pub fn parse(data: &[u8], start: u64, max_records: usize) -> Parsed {
    let r = Reader::new(data);
    let mut out = Parsed::default();
    let mut p = usize::try_from(start).unwrap_or(usize::MAX) & !7;
    let mut bad_start: Option<usize> = None;
    let close_bad = |out: &mut Parsed, bad: &mut Option<usize>, end: usize| {
        if let Some(s) = bad.take() {
            out.unparsed_bytes += (end - s) as u64;
            if out.unparsed.len() < 64 {
                out.unparsed.push((s as u64, (end - s) as u64));
            }
        }
    };
    while p + 8 <= data.len() {
        // Zero run: skip quickly.
        if r.slice(p, 8) == Some(&[0u8; 8]) {
            close_bad(&mut out, &mut bad_start, p);
            let zeros = data[p..].iter().position(|b| *b != 0).unwrap_or(data.len() - p);
            out.zero_bytes += zeros as u64;
            p = (p + zeros) & !7;
            if zeros < 8 {
                p += 8;
            }
            continue;
        }
        let len = r.u32_le(p).map(|v| v as usize).unwrap_or(0);
        let plausible = (60..=0x10000).contains(&len) && len.is_multiple_of(8) && p + len <= data.len();
        let decoded = if plausible { decode(&r, p, len) } else { None };
        match decoded {
            Some(rec) => {
                close_bad(&mut out, &mut bad_start, p);
                if out.records.len() >= max_records {
                    out.truncated = true;
                    out.next_offset = Some(p as u64);
                    out.scanned_to = p as u64;
                    return out;
                }
                out.records.push(rec);
                p += len;
            }
            None => {
                bad_start.get_or_insert(p);
                p += 8;
            }
        }
    }
    close_bad(&mut out, &mut bad_start, p.min(data.len()));
    out.scanned_to = data.len() as u64;
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use craft_anything_testkit::usn;

    #[test]
    fn reads_v2_and_v3_records_in_order_with_reasons_and_names() {
        let j = usn::journal();
        let p = parse(&j, 0, 100);
        assert_eq!(p.records.len(), 6);
        assert!(p.zero_bytes >= usn::SPARSE as u64 && p.unparsed.is_empty());
        let names: Vec<_> = p.records.iter().map(|r| r.file_name.as_str()).collect();
        assert_eq!(names, ["a.txt", "a.txt", "a.txt", "b.txt", "b.txt", "v3file.dat"]);
        assert!(p.records.windows(2).all(|w| w[0].offset < w[1].offset && w[0].usn < w[1].usn));
        // The USN of each record is its position in the stream.
        assert!(p.records.iter().all(|r| r.usn as u64 == r.offset));
        assert_eq!(p.records[0].file_entry, Some(0x1234));
        assert_eq!(p.records[0].file_sequence, Some(7));
        assert!(p.records[2].reasons.contains(&"RENAME_OLD_NAME") && p.records[3].reasons.contains(&"RENAME_NEW_NAME"));
        assert!(p.records[4].reasons.contains(&"CLOSE") && p.records[4].reasons.contains(&"FILE_DELETE"));
        assert!(p.records[5].file_entry.is_none() && p.records[5].major == 3);
        assert!(p.records[1].time > p.records[0].time);
    }

    #[test]
    fn paging_resumes_where_it_stopped_and_garbage_is_reported_not_swallowed() {
        let j = usn::journal();
        let first = parse(&j, 0, 2);
        assert!(first.truncated);
        let rest = parse(&j, first.next_offset.unwrap(), 100);
        assert_eq!(first.records.len() + rest.records.len(), 6);
        let mut bad = j.clone();
        let at = first.records[1].offset as usize;
        bad[at..at + 4].copy_from_slice(&7u32.to_le_bytes());
        let p = parse(&bad, 0, 100);
        assert!(p.records.len() < 6 && p.unparsed_bytes > 0);
    }

    #[test]
    fn version_4_records_give_references_reason_and_extents() {
        let p = parse(&usn::journal_with_v4(), 0, 100);
        assert_eq!(p.records.len(), 8);
        let v4: Vec<_> = p.records.iter().filter(|r| r.major == 4).collect();
        assert_eq!(v4.len(), 2);
        assert!(v4[0].extents.len() == 2 && v4[1].extents.len() == 1);
        assert!(v4[0].extents[1].offset > v4[0].extents[0].offset + v4[0].extents[0].length - 1);
        assert!(v4[0].remaining_extents > v4[1].remaining_extents);
        assert!(v4[0].reasons.contains(&"DATA_OVERWRITE") && v4[0].file_name.is_empty() && v4[0].time.is_none());
        assert!(v4[1].file_reference == v4[0].file_reference && p.unparsed_bytes == 0);
    }
}
