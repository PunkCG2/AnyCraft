//! Function starts (`LC_FUNCTION_STARTS`) and data-in-code ranges (`LC_DATA_IN_CODE`) of a Mach-O
//! image. Layouts follow the public Mach-O header documentation: the function-starts blob is a
//! run of ULEB128 deltas from the start of the `__TEXT` segment, ended by a zero byte; each
//! data-in-code entry is an offset from the start of the image, a 16-bit length and a 16-bit kind.

use crate::FormatError;
use crate::bytes::Reader;
use crate::macho::En;
use serde::Serialize;

const MH_MAGIC: u32 = 0xfeed_face;
const MH_MAGIC_64: u32 = 0xfeed_facf;
const MH_CIGAM: u32 = 0xcefa_edfe;
const MH_CIGAM_64: u32 = 0xcffa_edfe;
const LC_SEGMENT: u32 = 0x1;
const LC_SEGMENT_64: u32 = 0x19;
const LC_FUNCTION_STARTS: u32 = 0x26;
const LC_DATA_IN_CODE: u32 = 0x29;
const MAX_LOAD_COMMANDS: u32 = 4096;
const DICE_ENTRY: usize = 8;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Range {
    pub start: u64,
    pub size: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct TableInfo {
    /// File offset inside the image (not the whole file).
    pub data_offset: u32,
    pub data_size: u32,
    pub inside_linkedit: Option<bool>,
    pub entries: usize,
    pub truncated: bool,
    pub issues: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct StartRow {
    pub index: usize,
    pub address: u64,
    pub in_text: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct DiceRow {
    pub index: usize,
    /// Offset from the start of the image, as stored.
    pub offset: u32,
    pub length: u16,
    pub kind: u16,
    pub kind_name: &'static str,
    /// VM address of the range, when a segment maps the offset.
    pub address: Option<u64>,
    /// Greatest function start at or below the address (needs the function-starts table).
    pub owner_function: Option<u64>,
    pub issues: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct MachoStarts {
    pub architecture: Option<String>,
    pub image_offset: u64,
    pub image_size: u64,
    pub is_64_bit: bool,
    /// The image stores its numbers big-endian (PowerPC and other old big-endian CPUs).
    pub big_endian: bool,
    /// CPU named from the header (`x86_64`, `arm64`, `ppc`, `ppc64`, ...).
    pub cpu: Option<String>,
    pub text_segment: Option<Range>,
    pub linkedit_file_range: Option<Range>,
    pub function_starts: Option<TableInfo>,
    pub starts: Vec<StartRow>,
    pub data_in_code: Option<TableInfo>,
    pub data_in_code_rows: Vec<DiceRow>,
    pub issues: Vec<String>,
}

fn kind_name(k: u16) -> &'static str {
    match k {
        1 => "data",
        2 => "jump_table_8",
        3 => "jump_table_16",
        4 => "jump_table_32",
        5 => "absolute_jump_table_32",
        _ => "unknown",
    }
}

struct Seg {
    vmaddr: u64,
    vmsize: u64,
    fileoff: u64,
    filesize: u64,
}

/// Decode one ULEB128 value; `Err` text says why it failed.
fn uleb(b: &[u8], pos: &mut usize) -> Result<u64, &'static str> {
    let mut v = 0u64;
    let mut shift = 0u32;
    loop {
        let Some(&byte) = b.get(*pos) else { return Err("the table ends in the middle of a value") };
        *pos += 1;
        let low = u64::from(byte & 0x7f);
        if shift >= 64 || (shift == 63 && low > 1) {
            return Err("a value does not fit in 64 bits");
        }
        v |= low << shift;
        if byte & 0x80 == 0 {
            return Ok(v);
        }
        shift += 7;
    }
}

/// Read the function starts and data-in-code tables. `architecture` picks a slice of a universal
/// file and is required there; a thin file ignores it.
pub fn macho_starts(data: &[u8], architecture: Option<&str>, max_entries: usize) -> Result<MachoStarts, FormatError> {
    let r0 = Reader::new(data);
    let magic = r0.u32_le(0).ok_or_else(|| FormatError::Truncated("Mach-O header".into()))?;
    let (image_offset, image_size, arch) = if matches!(magic.swap_bytes(), 0xcafe_babe | 0xcafe_babf) {
        let slices = crate::macho::fat_slices(data)?;
        let names: Vec<String> = slices.iter().map(|s| s.arch.clone()).collect();
        let Some(want) = architecture else {
            return Err(FormatError::Unsupported(format!("this is a universal file; pass architecture, one of: {}", names.join(", "))));
        };
        let Some(s) = slices.iter().find(|s| s.arch.eq_ignore_ascii_case(want)) else {
            return Err(FormatError::Unsupported(format!("no {want} slice; this file has: {}", names.join(", "))));
        };
        (s.offset, s.size, Some(s.arch.clone()))
    } else {
        (0, data.len() as u64, None)
    };
    let start = usize::try_from(image_offset).map_err(|_| FormatError::Malformed("slice offset".into()))?;
    let len = usize::try_from(image_size).map_err(|_| FormatError::Malformed("slice size".into()))?;
    let img = data
        .get(start..start.checked_add(len).ok_or_else(|| FormatError::Malformed("slice range".into()))?)
        .ok_or_else(|| FormatError::Truncated("the slice runs past the end of the file".into()))?;
    let magic = Reader::new(img).u32_le(0).ok_or_else(|| FormatError::Truncated("Mach-O header".into()))?;
    let (is64, be) = match magic {
        MH_MAGIC => (false, false),
        MH_MAGIC_64 => (true, false),
        MH_CIGAM => (false, true),
        MH_CIGAM_64 => (true, true),
        _ => return Err(FormatError::Malformed("not a Mach-O image (bad magic)".into())),
    };
    let r = En { r: Reader::new(img), be };
    let header: usize = if is64 { 32 } else { 28 };
    let ncmds = r.u32(16).ok_or_else(|| FormatError::Truncated("Mach-O header".into()))?;
    let sizeofcmds = r.u32(20).ok_or_else(|| FormatError::Truncated("Mach-O header".into()))? as usize;
    let mut out = MachoStarts {
        architecture: arch,
        image_offset,
        image_size,
        is_64_bit: is64,
        big_endian: be,
        cpu: r.u32(4).zip(r.u32(8)).map(|(c, sub)| crate::macho::cpu_name(c, sub)),
        text_segment: None,
        linkedit_file_range: None,
        function_starts: None,
        starts: Vec::new(),
        data_in_code: None,
        data_in_code_rows: Vec::new(),
        issues: Vec::new(),
    };
    if ncmds > MAX_LOAD_COMMANDS {
        out.issues.push(format!("{ncmds} load commands declared; only the first {MAX_LOAD_COMMANDS} are read"));
    }
    let cmds_end = header.saturating_add(sizeofcmds).min(img.len());
    let mut pos = header;
    let mut segs: Vec<Seg> = Vec::new();
    let mut text: Option<Seg> = None;
    let mut linkedit: Option<Seg> = None;
    let mut fs: Option<(u32, u32)> = None;
    let mut dic: Option<(u32, u32)> = None;
    for _ in 0..ncmds.min(MAX_LOAD_COMMANDS) {
        let (Some(cmd), Some(size)) = (r.u32(pos), r.u32(pos + 4)) else { break };
        let size = size as usize;
        if size < 8 || pos + size > cmds_end {
            out.issues.push(format!("a load command at byte {pos} has size {size} and does not fit the command area; the rest are not read"));
            break;
        }
        match cmd {
            LC_SEGMENT | LC_SEGMENT_64 => {
                let name = r.slice(pos + 8, 16).map(|n| n.split(|&c| c == 0).next().unwrap_or(&[]).to_vec()).unwrap_or_default();
                let seg = if cmd == LC_SEGMENT_64 {
                    (r.u64(pos + 24), r.u64(pos + 32), r.u64(pos + 40), r.u64(pos + 48))
                } else {
                    (r.u32(pos + 24).map(u64::from), r.u32(pos + 28).map(u64::from), r.u32(pos + 32).map(u64::from), r.u32(pos + 36).map(u64::from))
                };
                if let (Some(vmaddr), Some(vmsize), Some(fileoff), Some(filesize)) = seg {
                    let s = Seg { vmaddr, vmsize, fileoff, filesize };
                    if name == b"__TEXT" && text.is_none() {
                        text = Some(Seg { ..s });
                    } else if name == b"__LINKEDIT" && linkedit.is_none() {
                        linkedit = Some(Seg { ..s });
                    }
                    segs.push(s);
                }
            }
            LC_FUNCTION_STARTS => {
                if let (Some(o), Some(s)) = (r.u32(pos + 8), r.u32(pos + 12)) {
                    if fs.is_some() {
                        out.issues.push("more than one LC_FUNCTION_STARTS; the first is read".into());
                    } else {
                        fs = Some((o, s));
                    }
                }
            }
            LC_DATA_IN_CODE => {
                if let (Some(o), Some(s)) = (r.u32(pos + 8), r.u32(pos + 12)) {
                    if dic.is_some() {
                        out.issues.push("more than one LC_DATA_IN_CODE; the first is read".into());
                    } else {
                        dic = Some((o, s));
                    }
                }
            }
            _ => {}
        }
        pos += size;
    }
    out.text_segment = text.as_ref().map(|t| Range { start: t.vmaddr, size: t.vmsize });
    out.linkedit_file_range = linkedit.as_ref().map(|l| Range { start: l.fileoff, size: l.filesize });
    let inside_linkedit = |o: u32, s: u32| linkedit.as_ref().map(|l| u64::from(o) >= l.fileoff && u64::from(o) + u64::from(s) <= l.fileoff + l.filesize);

    if let Some((o, s)) = fs {
        let mut info = TableInfo { data_offset: o, data_size: s, inside_linkedit: inside_linkedit(o, s), entries: 0, truncated: false, issues: Vec::new() };
        if info.inside_linkedit == Some(false) {
            info.issues.push("the table lies outside the __LINKEDIT segment".into());
        }
        if linkedit.is_none() {
            info.issues.push("the image has no __LINKEDIT segment to hold the table".into());
        }
        let blob = img.get(o as usize..(o as usize).saturating_add(s as usize));
        match (blob, text.as_ref()) {
            (None, _) => info.issues.push("the table runs past the end of the image".into()),
            (_, None) => info.issues.push("the image has no __TEXT segment, so the deltas have no base address".into()),
            (Some(blob), Some(t)) => {
                let mut p = 0usize;
                let mut addr = t.vmaddr;
                let mut terminated = false;
                let mut last: Option<u64> = None;
                while p < blob.len() {
                    match uleb(blob, &mut p) {
                        Ok(0) => {
                            terminated = true;
                            break;
                        }
                        Ok(d) => {
                            let Some(next) = addr.checked_add(d) else {
                                info.issues.push("an address overflows 64 bits; the rest are not read".into());
                                break;
                            };
                            addr = next;
                            if last == Some(addr) {
                                info.issues.push(format!("duplicate start {addr:#x}"));
                            }
                            last = Some(addr);
                            info.entries += 1;
                            if out.starts.len() < max_entries {
                                let in_text = addr >= t.vmaddr && addr < t.vmaddr.saturating_add(t.vmsize);
                                out.starts.push(StartRow { index: out.starts.len(), address: addr, in_text });
                            } else {
                                info.truncated = true;
                            }
                        }
                        Err(m) => {
                            info.issues.push(format!("truncated or malformed value at byte {p} of the table: {m}"));
                            break;
                        }
                    }
                }
                if !terminated && info.issues.iter().all(|i| !i.contains("truncated") && !i.contains("overflow")) {
                    info.issues.push("the table has no zero terminator".into());
                }
                if terminated && blob.get(p..).is_some_and(|rest| rest.iter().any(|&b| b != 0)) {
                    info.issues.push("non-zero bytes follow the terminator".into());
                }
                let outside = out.starts.iter().filter(|s| !s.in_text).count();
                if outside > 0 {
                    info.issues.push(format!("{outside} start(s) lie outside the __TEXT segment"));
                }
            }
        }
        out.function_starts = Some(info);
    }

    if let Some((o, s)) = dic {
        let mut info = TableInfo { data_offset: o, data_size: s, inside_linkedit: inside_linkedit(o, s), entries: 0, truncated: false, issues: Vec::new() };
        if info.inside_linkedit == Some(false) {
            info.issues.push("the table lies outside the __LINKEDIT segment".into());
        }
        if !(s as usize).is_multiple_of(DICE_ENTRY) {
            info.issues.push(format!("the table size {s} is not a multiple of {DICE_ENTRY}; the last {} byte(s) are ignored", s as usize % DICE_ENTRY));
        }
        let blob = img.get(o as usize..(o as usize).saturating_add(s as usize));
        match blob {
            None => info.issues.push("the table runs past the end of the image".into()),
            Some(blob) => {
                let total = blob.len() / DICE_ENTRY;
                info.entries = total;
                let br = En { r: Reader::new(blob), be };
                let owners: Vec<u64> = out.starts.iter().map(|s| s.address).collect();
                let have_starts = out.function_starts.is_some();
                let mut seen = std::collections::BTreeSet::new();
                for i in 0..total.min(max_entries) {
                    let (Some(off), Some(length), Some(kind)) = (br.u32(i * 8), br.u16(i * 8 + 4), br.u16(i * 8 + 6)) else { break };
                    let mut row =
                        DiceRow { index: i, offset: off, length, kind, kind_name: kind_name(kind), address: None, owner_function: None, issues: Vec::new() };
                    if row.kind_name == "unknown" {
                        row.issues.push(format!("kind {kind} is not one of the five defined kinds"));
                    }
                    if length == 0 {
                        row.issues.push("the length is zero".into());
                    }
                    if !seen.insert((off, length)) {
                        row.issues.push("duplicate of an earlier entry".into());
                    }
                    let seg = segs.iter().find(|g| u64::from(off) >= g.fileoff && u64::from(off) < g.fileoff + g.filesize);
                    match seg {
                        Some(g) => {
                            let a = g.vmaddr + (u64::from(off) - g.fileoff);
                            row.address = Some(a);
                            if let Some(t) = &text {
                                let end = a + u64::from(length);
                                if a < t.vmaddr || end > t.vmaddr + t.vmsize {
                                    row.issues.push("the range is not inside the __TEXT segment".into());
                                }
                            }
                            if have_starts {
                                let idx = owners.partition_point(|&s| s <= a);
                                row.owner_function = idx.checked_sub(1).and_then(|k| owners.get(k)).copied();
                                if row.owner_function.is_none() {
                                    row.issues.push("no function start at or below this range".into());
                                }
                            }
                        }
                        None => row.issues.push("no segment maps this offset".into()),
                    }
                    out.data_in_code_rows.push(row);
                }
                info.truncated = total > max_entries;
            }
        }
        out.data_in_code = Some(info);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn put32(b: &mut [u8], at: usize, v: u32) {
        b[at..at + 4].copy_from_slice(&v.to_le_bytes());
    }

    /// A 64-bit image: __TEXT at vm 0x1_0000_0000 (file 0..0x400), __LINKEDIT at file 0x400..0x500,
    /// with `fs` and `dic` blobs placed at the given file offsets.
    fn image(fs: Option<(u32, &[u8])>, dic: Option<(u32, &[u8])>) -> Vec<u8> {
        let mut b = vec![0u8; 0x500];
        put32(&mut b, 0, MH_MAGIC_64);
        put32(&mut b, 4, 0x0100_000c);
        let ncmds = 2 + u32::from(fs.is_some()) + u32::from(dic.is_some());
        put32(&mut b, 16, ncmds);
        let mut pos = 32;
        let mut seg = |b: &mut Vec<u8>, name: &[u8], vm: u64, vmsize: u64, off: u64, fsz: u64| {
            put32(b, pos, LC_SEGMENT_64);
            put32(b, pos + 4, 72);
            b[pos + 8..pos + 8 + name.len()].copy_from_slice(name);
            b[pos + 24..pos + 32].copy_from_slice(&vm.to_le_bytes());
            b[pos + 32..pos + 40].copy_from_slice(&vmsize.to_le_bytes());
            b[pos + 40..pos + 48].copy_from_slice(&off.to_le_bytes());
            b[pos + 48..pos + 56].copy_from_slice(&fsz.to_le_bytes());
            pos += 72;
        };
        seg(&mut b, b"__TEXT", 0x1_0000_0000, 0x400, 0, 0x400);
        seg(&mut b, b"__LINKEDIT", 0x1_0000_1000, 0x100, 0x400, 0x100);
        for (cmd, t) in [(LC_FUNCTION_STARTS, &fs), (LC_DATA_IN_CODE, &dic)] {
            if let Some((o, blob)) = t {
                put32(&mut b, pos, cmd);
                put32(&mut b, pos + 4, 16);
                put32(&mut b, pos + 8, *o);
                put32(&mut b, pos + 12, blob.len() as u32);
                b[*o as usize..*o as usize + blob.len()].copy_from_slice(blob);
                pos += 16;
            }
        }
        put32(&mut b, 20, (pos - 32) as u32);
        b
    }

    #[test]
    fn deltas_become_addresses_and_data_in_code_finds_its_function() {
        // 0x100 (from __TEXT start), +0x40, +0x100, end.
        let starts = [0x80, 0x02, 0x40, 0x80, 0x02, 0x00];
        // One 16-byte jump table at file offset 0x150.
        let mut dic = Vec::new();
        dic.extend_from_slice(&0x150u32.to_le_bytes());
        dic.extend_from_slice(&16u16.to_le_bytes());
        dic.extend_from_slice(&4u16.to_le_bytes());
        let img = image(Some((0x400, &starts)), Some((0x440, &dic)));
        let r = macho_starts(&img, None, 100).unwrap();
        let a: Vec<u64> = r.starts.iter().map(|s| s.address).collect();
        assert_eq!(a, vec![0x1_0000_0100, 0x1_0000_0140, 0x1_0000_0240]);
        assert!(a.windows(2).all(|w| w[0] < w[1]));
        assert!(r.function_starts.as_ref().unwrap().issues.is_empty());
        let d = &r.data_in_code_rows[0];
        assert_eq!(d.kind_name, "jump_table_32");
        assert_eq!(d.address, Some(0x1_0000_0150));
        assert_eq!(d.owner_function, Some(0x1_0000_0140));
    }

    #[test]
    fn broken_tables_are_flagged_not_trusted() {
        // Truncated ULEB (continuation bit, then nothing), table placed outside __LINKEDIT.
        let img = image(Some((0x100, &[0x80, 0x10, 0x85])), None);
        let r = macho_starts(&img, None, 100).unwrap();
        let t = r.function_starts.unwrap();
        assert_eq!(t.inside_linkedit, Some(false));
        assert!(t.issues.iter().any(|i| i.contains("outside the __LINKEDIT")));
        assert!(t.issues.iter().any(|i| i.contains("truncated")));
        // A start beyond the __TEXT segment.
        let img = image(Some((0x400, &[0x80, 0x80, 0x04, 0x00])), None);
        let t = macho_starts(&img, None, 100).unwrap();
        assert!(!t.starts[0].in_text);
        assert!(t.function_starts.unwrap().issues.iter().any(|i| i.contains("outside the __TEXT")));
    }

    #[test]
    fn data_in_code_outside_text_and_odd_sizes_are_flagged() {
        let mut dic = vec![0u8; 12];
        dic[0..4].copy_from_slice(&0x420u32.to_le_bytes());
        dic[4..6].copy_from_slice(&8u16.to_le_bytes());
        dic[6..8].copy_from_slice(&9u16.to_le_bytes());
        let img = image(None, Some((0x440, &dic)));
        let r = macho_starts(&img, None, 100).unwrap();
        let t = r.data_in_code.unwrap();
        assert!(t.issues.iter().any(|i| i.contains("multiple of 8")));
        let row = &r.data_in_code_rows[0];
        assert!(row.issues.iter().any(|i| i.contains("not one of")));
        assert!(row.issues.iter().any(|i| i.contains("not inside the __TEXT")));
    }

    #[test]
    fn universal_files_need_an_architecture() {
        let thin = image(Some((0x400, &[0x80, 0x10, 0x00])), None);
        // A fat header with one x86_64 slice at offset 0x1000.
        let mut fat = vec![0u8; 0x1000];
        fat[0..4].copy_from_slice(&0xcafe_babeu32.to_be_bytes());
        fat[4..8].copy_from_slice(&1u32.to_be_bytes());
        fat[8..12].copy_from_slice(&0x0100_0007u32.to_be_bytes());
        fat[12..16].copy_from_slice(&3u32.to_be_bytes());
        fat[16..20].copy_from_slice(&0x1000u32.to_be_bytes());
        fat[20..24].copy_from_slice(&(thin.len() as u32).to_be_bytes());
        fat[24..28].copy_from_slice(&12u32.to_be_bytes());
        fat.extend_from_slice(&thin);
        let e = macho_starts(&fat, None, 10).unwrap_err();
        assert!(e.to_string().contains("x86_64"));
        let r = macho_starts(&fat, Some("x86_64"), 10).unwrap();
        assert_eq!(r.starts.len(), 1);
        assert_eq!(r.image_offset, 0x1000);
        assert!(macho_starts(&fat, Some("arm64"), 10).is_err());
    }

    #[test]
    fn not_a_macho_is_refused() {
        assert!(macho_starts(b"definitely not mach-o data....", None, 10).is_err());
    }
}
