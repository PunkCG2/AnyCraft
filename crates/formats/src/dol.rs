//! GameCube/Wii `.dol` executables: a 256-byte big-endian header that places up to seven text and
//! eleven data sections in memory, plus a zero-filled block (bss) and an entry address. There is no
//! magic number, so a file is recognised only by its header agreeing with itself and with the file.
//!
//! Written from the public description of the header layout. Nothing is executed.

use crate::FormatError;
use crate::bytes::Reader;
use serde::Serialize;

pub const HEADER_SIZE: usize = 0x100;
const TEXT_SECTIONS: usize = 7;
const DATA_SECTIONS: usize = 11;
const SECTIONS: usize = TEXT_SECTIONS + DATA_SECTIONS;
/// Console main memory as the cached mirror addresses it.
const MEM_START: u32 = 0x8000_0000;
const MEM_END: u32 = 0x8200_0000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DolSection {
    /// `text` or `data`.
    pub kind: &'static str,
    /// Slot in the header (0-6 for text, 0-10 for data).
    pub index: usize,
    pub file_offset: u32,
    pub address: u32,
    pub size: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Dol {
    /// Sections with a non-zero size.
    pub sections: Vec<DolSection>,
    pub bss_address: u32,
    pub bss_size: u32,
    pub entry: u32,
    /// Where the file disagrees with its own header.
    pub problems: Vec<String>,
}

impl Dol {
    /// Whether the header is consistent enough to call the file a DOL (problems may still exist).
    pub fn plausible(&self) -> bool {
        !self.sections.is_empty() && self.entry >= MEM_START && self.entry < MEM_END
    }
}

/// Read the header and check every section against the file and against each other.
pub fn parse(data: &[u8]) -> Result<Dol, FormatError> {
    let r = Reader::new(data);
    if data.len() < HEADER_SIZE {
        return Err(FormatError::Truncated("the DOL header".into()));
    }
    let word = |base: usize, i: usize| r.u32_be(base + i * 4).unwrap_or(0);
    let mut sections = Vec::new();
    for i in 0..SECTIONS {
        let (offset, address, size) = (word(0, i), word(0x48, i), word(0x90, i));
        if size == 0 {
            continue;
        }
        let (kind, index) = if i < TEXT_SECTIONS { ("text", i) } else { ("data", i - TEXT_SECTIONS) };
        sections.push(DolSection { kind, index, file_offset: offset, address, size });
    }
    let (bss_address, bss_size, entry) = (r.u32_be(0xd8).unwrap_or(0), r.u32_be(0xdc).unwrap_or(0), r.u32_be(0xe0).unwrap_or(0));
    let mut problems = Vec::new();
    for s in &sections {
        let name = format!("{} section {}", s.kind, s.index);
        match (s.file_offset as usize).checked_add(s.size as usize) {
            Some(end) if end <= data.len() && s.file_offset as usize >= HEADER_SIZE => {}
            Some(end) if s.file_offset as usize >= HEADER_SIZE => {
                problems.push(format!("{name} ends at file offset {end:#x}, past the end of the file ({:#x})", data.len()))
            }
            _ => problems.push(format!("{name} starts at file offset {:#x}, inside the header or out of range", s.file_offset)),
        }
        if s.address < MEM_START || u64::from(s.address) + u64::from(s.size) > u64::from(MEM_END) {
            problems.push(format!("{name} loads at {:#x}..{:#x}, outside main memory", s.address, u64::from(s.address) + u64::from(s.size)));
        }
    }
    // Overlaps, in the file and in memory.
    for (i, a) in sections.iter().enumerate() {
        for b in sections.iter().skip(i + 1) {
            let file_overlap = u64::from(a.file_offset) < u64::from(b.file_offset) + u64::from(b.size)
                && u64::from(b.file_offset) < u64::from(a.file_offset) + u64::from(a.size);
            let mem_overlap =
                u64::from(a.address) < u64::from(b.address) + u64::from(b.size) && u64::from(b.address) < u64::from(a.address) + u64::from(a.size);
            if file_overlap {
                problems.push(format!("{} {} and {} {} share file bytes", a.kind, a.index, b.kind, b.index));
            }
            if mem_overlap {
                problems.push(format!("{} {} and {} {} load over each other", a.kind, a.index, b.kind, b.index));
            }
        }
    }
    if bss_size > 0 && (bss_address < MEM_START || u64::from(bss_address) + u64::from(bss_size) > u64::from(MEM_END)) {
        problems.push(format!("bss at {bss_address:#x} (+{bss_size:#x}) is outside main memory"));
    }
    if !sections.iter().any(|s| s.kind == "text" && entry >= s.address && entry - s.address < s.size) {
        problems.push(format!("entry {entry:#x} is not inside any text section"));
    }
    if sections.iter().any(|s| s.file_offset % 32 != 0) {
        problems.push("a section's file offset is not 32-byte aligned (tools normally align them)".into());
    }
    Ok(Dol { sections, bss_address, bss_size, entry, problems })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_consistent_header_has_no_problems() {
        let d = parse(&craft_anything_testkit::games::dol_image()).unwrap();
        assert!(d.plausible() && d.problems.is_empty(), "{:?}", d.problems);
        assert_eq!(d.sections.len(), 2);
        assert_eq!((d.sections[0].kind, d.sections[1].kind), ("text", "data"));
    }

    #[test]
    fn contradictions_with_the_file_are_named() {
        let mut cut = craft_anything_testkit::games::dol_image();
        cut.truncate(cut.len() - 0x20);
        assert!(parse(&cut).unwrap().problems.iter().any(|p| p.contains("past the end")));
        let mut moved = craft_anything_testkit::games::dol_image();
        moved[0xe0..0xe4].copy_from_slice(&0x8020_0000u32.to_be_bytes());
        assert!(parse(&moved).unwrap().problems.iter().any(|p| p.contains("entry")));
        let mut overlap = craft_anything_testkit::games::dol_image();
        overlap[0x48 + 7 * 4..0x48 + 8 * 4].copy_from_slice(&0x8000_3140u32.to_be_bytes());
        assert!(parse(&overlap).unwrap().problems.iter().any(|p| p.contains("over each other")));
    }

    #[test]
    fn arbitrary_bytes_are_not_plausible_and_never_panic() {
        for seed in 0..32u32 {
            let junk: Vec<u8> = (0..600u32).map(|i| (i.wrapping_mul(seed | 1) >> 3) as u8).collect();
            let _ = parse(&junk);
        }
        assert!(parse(&[0u8; 64]).is_err());
        assert!(!parse(&[0u8; 512]).unwrap().plausible());
    }
}
