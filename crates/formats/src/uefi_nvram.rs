//! UEFI variable stores found inside a flash image: the standard variable store (plain and
//! authenticated headers, from the PI/UEFI specifications) and the NVAR record format used by
//! some vendors. Nothing is interpreted beyond names, GUIDs, attributes and sizes.
//!
//! The NVAR layout is read from observed images and public notes rather than a specification,
//! so its results are labelled best effort by the tool that reports them.

use crate::bytes::Reader;
use crate::find_bytes;
use crate::lnk::{guid_text, utf16 as utf16z};
use crate::uefi::guid_name;
use serde::Serialize;

pub const MAX_VARIABLES: usize = 20_000;
const VSS_GUID: &str = "aaf32c78-947b-439a-a180-2e144ec37792";
const VSS_AUTH_GUID: &str = "ddcf3616-3275-4164-98b6-fe85707ffe7d";

#[derive(Debug, Clone, Serialize)]
pub struct Variable {
    /// `vss`, `vss-authenticated` or `nvar`.
    pub format: &'static str,
    /// Offset of the record header in the input.
    pub offset: u64,
    pub header_length: u64,
    /// Whole record length.
    pub size: u64,
    pub state: String,
    /// True for a record the format marks removed or not valid.
    pub deleted: bool,
    pub attributes: u32,
    pub attribute_names: Vec<&'static str>,
    pub guid: Option<String>,
    pub guid_name: Option<&'static str>,
    /// NVAR records without an inline GUID name an entry of the store's GUID table.
    pub guid_index: Option<u8>,
    pub name: Option<String>,
    pub data_offset: u64,
    pub data_length: u64,
    /// NVAR link to a newer record: the raw 24-bit displacement (`None` = no link).
    pub next_link: Option<u32>,
    /// A record with neither name nor GUID of its own.
    pub data_only: bool,
    /// Offset of the record that holds this one inside its data: AMI keeps default values
    /// (`StdDefaults`, `MfgDefaults`) as an NVAR record whose data is a run of NVAR records.
    pub parent: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Store {
    pub format: &'static str,
    pub offset: u64,
    pub length: u64,
    pub store_guid: String,
    pub healthy: bool,
    pub variables: Vec<Variable>,
    pub truncated: bool,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Nvram {
    pub stores: Vec<Store>,
    /// NVAR records, in physical order.
    pub nvar: Vec<Variable>,
    pub notes: Vec<String>,
}

fn efi_attr_names(a: u32) -> Vec<&'static str> {
    [
        (1, "non-volatile"),
        (2, "boot service access"),
        (4, "runtime access"),
        (8, "hardware error record"),
        (0x10, "authenticated write (deprecated)"),
        (0x20, "time-based authenticated write"),
        (0x40, "append write"),
        (0x80, "enhanced authenticated access"),
    ]
    .into_iter()
    .filter(|(b, _)| a & b != 0)
    .map(|(_, n)| n)
    .collect()
}

fn guid_bytes(g: &str) -> Vec<u8> {
    let h: Vec<u8> = g.replace('-', "").as_bytes().chunks(2).filter_map(|c| u8::from_str_radix(std::str::from_utf8(c).ok()?, 16).ok()).collect();
    if h.len() != 16 {
        return Vec::new();
    }
    [&[h[3], h[2], h[1], h[0], h[5], h[4], h[7], h[6]][..], &h[8..]].concat()
}

/// Find every variable store and NVAR record run in `data`.
pub fn scan(data: &[u8], max_variables: usize) -> Nvram {
    let mut out = Nvram::default();
    let mut budget = max_variables;
    for (guid, auth) in [(VSS_GUID, false), (VSS_AUTH_GUID, true)] {
        let needle = guid_bytes(guid);
        let mut from = 0usize;
        while let Some(rel) = data.get(from..).and_then(|h| find_bytes(h, &needle, usize::MAX)) {
            let at = from + rel;
            from = at + 1;
            if let Some(store) = vss_store(data, at, auth, &mut budget) {
                out.stores.push(store);
            }
        }
    }
    out.stores.sort_by_key(|s| s.offset);
    out.nvar = nvar_records(data, &mut budget, &mut out.notes);
    out
}

fn vss_store(data: &[u8], at: usize, auth: bool, budget: &mut usize) -> Option<Store> {
    let r = Reader::new(data);
    let size = r.u32_le(at + 16)? as usize;
    let format = r.u8(at + 20)?;
    let state = r.u8(at + 21)?;
    if format != 0x5a || size < 28 || at.checked_add(size)? > data.len() {
        return None;
    }
    let end = at + size;
    let mut store = Store {
        format: if auth { "vss-authenticated" } else { "vss" },
        offset: at as u64,
        length: size as u64,
        store_guid: r.slice(at, 16).and_then(guid_text)?,
        healthy: state == 0xfe,
        variables: Vec::new(),
        truncated: false,
        notes: Vec::new(),
    };
    if !store.healthy {
        store.notes.push(format!("The store state byte is {state:#04x}, not the healthy value 0xfe."));
    }
    let header = if auth { 60usize } else { 32 };
    let mut p = at + 28;
    while p + header <= end {
        if r.u16_le(p) != Some(0x55aa) {
            // Erased space ends the list; anything else is damage worth a note.
            if r.slice(p, (end - p).min(64)).is_some_and(|b| b.iter().any(|x| *x != 0xff)) {
                store.notes.push(format!("No variable header at {p:#x}; the walk stopped there."));
            }
            break;
        }
        if *budget == 0 {
            store.truncated = true;
            break;
        }
        let st = r.u8(p + 2)?;
        let attrs = r.u32_le(p + 4)?;
        let (name_size, data_size, guid_at) = if auth {
            (r.u32_le(p + 36)? as usize, r.u32_le(p + 40)? as usize, p + 44)
        } else {
            (r.u32_le(p + 8)? as usize, r.u32_le(p + 12)? as usize, p + 16)
        };
        let total = header.checked_add(name_size)?.checked_add(data_size)?;
        if name_size == 0 || name_size % 2 != 0 || p.checked_add(total)? > end {
            store.notes.push(format!("The variable header at {p:#x} declares sizes that do not fit the store; the walk stopped there."));
            break;
        }
        let guid = r.slice(guid_at, 16).and_then(guid_text);
        let deleted = st != 0x3f;
        let state_text = match st {
            0x3f => "added".to_string(),
            0x7f => "header valid only".to_string(),
            s if s & 0x02 == 0 => "deleted".to_string(),
            s if s & 0x01 == 0 => "being deleted".to_string(),
            s => format!("state {s:#04x}"),
        };
        store.variables.push(Variable {
            format: store.format,
            offset: p as u64,
            header_length: header as u64,
            size: total as u64,
            state: state_text,
            deleted,
            attributes: attrs,
            attribute_names: efi_attr_names(attrs),
            guid_name: guid.as_deref().and_then(guid_name),
            guid,
            guid_index: None,
            name: r.slice(p + header, name_size).map(utf16z),
            data_offset: (p + header + name_size) as u64,
            data_length: data_size as u64,
            next_link: None,
            data_only: false,
            parent: None,
        });
        *budget -= 1;
        p = (p + total + 3) & !3;
    }
    Some(store)
}

fn printable_ascii(b: &[u8]) -> bool {
    !b.is_empty() && b.iter().all(|c| (0x20..0x7f).contains(c))
}

fn nvar_records(data: &[u8], budget: &mut usize, notes: &mut Vec<String>) -> Vec<Variable> {
    let r = Reader::new(data);
    let mut out: Vec<Variable> = Vec::new();
    let mut from = 0usize;
    let mut prev_end = usize::MAX;
    // Records whose data is itself a run of records: (data start, record end, record offset).
    let mut holders: Vec<(usize, usize, usize)> = Vec::new();
    while let Some(rel) = data.get(from..).and_then(|h| find_bytes(h, b"NVAR", usize::MAX)) {
        let at = from + rel;
        from = at + 1;
        let (Some(size), Some(next), Some(attrs)) = (r.u16_le(at + 4).map(usize::from), r.slice(at + 6, 3), r.u8(at + 9)) else { continue };
        if size < 10 || at + size > data.len() {
            continue;
        }
        let next = u32::from_le_bytes([next[0], next[1], next[2], 0]);
        let body = &data[at + 10..at + size];
        let data_only = attrs & 0x08 != 0;
        let (guid, guid_index, name, data_start) = if data_only {
            (None, None, None, 0usize)
        } else {
            let (guid, index, mut q) = if attrs & 0x04 != 0 {
                match body.get(..16) {
                    Some(g) => (guid_text(g), None, 16usize),
                    None => continue,
                }
            } else {
                match body.first() {
                    Some(i) => (None, Some(*i), 1usize),
                    None => continue,
                }
            };
            let rest = body.get(q..).unwrap_or(&[]);
            let name = if attrs & 0x02 != 0 {
                let end = rest.iter().position(|c| *c == 0);
                let Some(end) = end else { continue };
                let n = &rest[..end];
                if !printable_ascii(n) {
                    continue;
                }
                q += end + 1;
                String::from_utf8_lossy(n).into_owned()
            } else {
                let units = rest.as_chunks::<2>().0.iter().position(|c| *c == [0, 0]);
                let Some(units) = units else { continue };
                let n = utf16z(&rest[..units * 2]);
                if n.is_empty() || !n.chars().all(|c| !c.is_control()) {
                    continue;
                }
                q += units * 2 + 2;
                n
            };
            (guid, index, Some(name), q)
        };
        // A data-only record is believed only next to another record.
        let neighbour = prev_end == at || data.get(at + size..at + size + 4) == Some(b"NVAR");
        if data_only && !neighbour {
            continue;
        }
        if *budget == 0 {
            notes.push("Stopped reading NVAR records at the variable limit.".into());
            break;
        }
        *budget -= 1;
        holders.retain(|(_, end, _)| at < *end);
        let parent = holders.last().map(|(_, _, off)| *off as u64);
        let valid = attrs & 0x80 != 0;
        out.push(Variable {
            format: "nvar",
            offset: at as u64,
            header_length: 10,
            size: size as u64,
            state: if valid { "valid".into() } else { "not valid (removed or superseded)".into() },
            deleted: !valid,
            attributes: u32::from(attrs),
            attribute_names: [
                (0x01, "runtime access"),
                (0x02, "ASCII name"),
                (0x04, "GUID stored in the record"),
                (0x08, "data only"),
                (0x10, "extended header"),
                (0x20, "hardware error record"),
                (0x40, "authenticated write"),
                (0x80, "valid"),
            ]
            .into_iter()
            .filter(|(b, _)| attrs & b != 0)
            .map(|(_, n)| n)
            .collect(),
            guid_name: guid.as_deref().and_then(guid_name),
            guid,
            guid_index,
            name,
            data_offset: (at + 10 + data_start) as u64,
            data_length: (body.len() - data_start.min(body.len())) as u64,
            next_link: (next != 0x00ff_ffff).then_some(next),
            data_only,
            parent,
        });
        let data_at = at + 10 + data_start;
        if data_at < at + size && data.get(data_at..data_at + 4) == Some(b"NVAR") {
            // A defaults record: read the records inside its data instead of skipping them.
            holders.push((data_at, at + size, at));
            prev_end = data_at;
            from = data_at;
        } else {
            prev_end = at + size;
            from = at + size;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use craft_anything_testkit::uefi;

    #[test]
    fn standard_store_lists_names_guids_and_flags_deleted() {
        for auth in [false, true] {
            let mut img = vec![0xffu8; 0x100];
            let off = img.len();
            img.extend(uefi::vss_store(auth));
            let n = scan(&img, 100);
            assert_eq!(n.stores.len(), 1, "auth={auth}");
            let s = &n.stores[0];
            assert_eq!(s.offset as usize, off);
            assert!(s.healthy);
            let names: Vec<_> = s.variables.iter().map(|v| v.name.clone().unwrap()).collect();
            assert_eq!(names, ["Boot0001", "Timeout", "OldVar"]);
            assert!(s.variables[2].deleted && !s.variables[0].deleted);
            assert_eq!(s.variables[0].guid.as_deref(), Some(uefi::VAR_GUID));
            let v = &s.variables[0];
            assert_eq!(&img[v.data_offset as usize..(v.data_offset + v.data_length) as usize], b"\x01\x00\x00\x00hello");
            assert!(v.attribute_names.contains(&"runtime access"));
        }
    }

    #[test]
    fn nvar_records_distinguish_inline_guid_index_and_data_only() {
        let n = scan(&uefi::nvar_store(), 100);
        assert_eq!(n.nvar.len(), 3);
        assert_eq!(n.nvar[0].name.as_deref(), Some("Setup"));
        assert_eq!(n.nvar[0].guid.as_deref(), Some(uefi::VAR_GUID));
        assert_eq!(n.nvar[1].guid_index, Some(3));
        assert!(n.nvar[1].guid.is_none());
        assert!(n.nvar[2].data_only && n.nvar[2].name.is_none());
        assert!(n.nvar.windows(2).all(|w| w[0].offset + w[0].size <= w[1].offset));
    }

    #[test]
    fn records_inside_a_defaults_record_are_read_and_point_to_it() {
        fn record(name: &str, data: &[u8]) -> Vec<u8> {
            // ASCII name, GUID-table index 0, valid.
            let mut body = vec![0u8];
            body.extend(name.as_bytes());
            body.push(0);
            body.extend(data);
            let mut r = b"NVAR".to_vec();
            r.extend(((10 + body.len()) as u16).to_le_bytes());
            r.extend([0xff, 0xff, 0xff, 0x83]);
            r.extend(body);
            r
        }
        let inner = [record("Setup", &[1, 2, 3]), record("Lang", b"eng")].concat();
        let mut img = vec![0xffu8; 32];
        let holder_at = img.len();
        img.extend(record("StdDefaults", &inner));
        img.extend(record("BootOrder", &[0, 0]));
        img.extend([0xffu8; 32]);
        let n = scan(&img, 100);
        let names: Vec<_> = n.nvar.iter().map(|v| v.name.clone().unwrap_or_default()).collect();
        assert_eq!(names, ["StdDefaults", "Setup", "Lang", "BootOrder"]);
        assert_eq!(n.nvar[1].parent, Some(holder_at as u64));
        assert_eq!(n.nvar[2].parent, Some(holder_at as u64));
        assert_eq!(n.nvar[0].parent, None);
        assert_eq!(n.nvar[3].parent, None, "the record after the holder is outside it");
    }

    #[test]
    fn noise_and_a_lone_marker_are_not_reported() {
        let mut junk = vec![0x55u8; 256];
        junk[100..104].copy_from_slice(b"NVAR");
        let n = scan(&junk, 100);
        assert!(n.nvar.is_empty() && n.stores.is_empty());
    }
}
