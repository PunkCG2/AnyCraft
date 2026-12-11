//! DWARF compile units: header facts, the root entry's identifying attributes, address ranges and
//! the line program's file list. Child entries, types and line rows are not read.

use crate::{FormatError, hex_addr};
use object::{Object, ObjectSection};
use serde::Serialize;
use std::borrow::Cow;

const MAX_RANGES: usize = 256;
const MAX_FILES: usize = 4096;
/// Largest section kept after inflating a compressed debug section.
const MAX_SECTION: u64 = 1 << 30;

#[derive(Debug, Clone, Serialize)]
pub struct DwarfUnit {
    #[serde(with = "hex_addr")]
    pub offset: u64,
    pub version: u16,
    pub address_size: u8,
    pub unit_type: String,
    pub name: Option<String>,
    pub comp_dir: Option<String>,
    pub producer: Option<String>,
    pub language: Option<String>,
    pub split_object: Option<String>,
    pub ranges: Vec<(String, String)>,
    pub ranges_truncated: bool,
    pub files: Vec<String>,
    pub issue: Option<String>,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct DwarfUnits {
    pub units: Vec<DwarfUnit>,
    /// Units whose header could be framed (may exceed `units` when capped).
    pub total_units: usize,
    pub truncated: bool,
    pub relocatable_object: bool,
    pub sections_found: Vec<String>,
    pub issues: Vec<String>,
}

pub(crate) fn section<'d>(file: &object::File<'d>, name: &str, issues: &mut Vec<String>) -> Cow<'d, [u8]> {
    let mach = format!("__{}", name.trim_start_matches('.'));
    let Some(s) = file.section_by_name(name).or_else(|| file.section_by_name(&mach)) else { return Cow::Borrowed(&[]) };
    match s.compressed_data() {
        Ok(cd) => match cd.format {
            object::CompressionFormat::None => Cow::Borrowed(cd.data),
            object::CompressionFormat::Zlib => match crate::firmware::inflate(cd.data, true, MAX_SECTION, true) {
                Ok(i) => Cow::Owned(i.data.unwrap_or_default()),
                Err(e) => {
                    issues.push(format!("{name}: compressed section could not be inflated ({e})"));
                    Cow::Borrowed(&[])
                }
            },
            _ => {
                issues.push(format!("{name}: compression format not supported"));
                Cow::Borrowed(&[])
            }
        },
        Err(e) => {
            issues.push(format!("{name}: {e}"));
            Cow::Borrowed(&[])
        }
    }
}

/// Read compile units from an ELF, Mach-O or PE file (a single-architecture one).
pub fn dwarf_units(data: &[u8], max_units: usize) -> Result<DwarfUnits, FormatError> {
    let file = object::File::parse(data).map_err(|e| FormatError::Malformed(format!("not a readable object file: {e}")))?;
    let mut out = DwarfUnits { relocatable_object: file.kind() == object::ObjectKind::Relocatable, ..Default::default() };
    let endian = if file.is_little_endian() { gimli::RunTimeEndian::Little } else { gimli::RunTimeEndian::Big };
    let mut issues = Vec::new();
    let loaded: Result<gimli::DwarfSections<Cow<'_, [u8]>>, gimli::Error> =
        gimli::DwarfSections::load(|id| Ok::<_, gimli::Error>(section(&file, id.name(), &mut issues)));
    let loaded = loaded.map_err(|e| FormatError::Malformed(format!("debug sections: {e}")))?;
    out.issues.append(&mut issues);
    for n in [
        ".debug_info",
        ".debug_abbrev",
        ".debug_str",
        ".debug_line",
        ".debug_line_str",
        ".debug_str_offsets",
        ".debug_addr",
        ".debug_rnglists",
        ".debug_ranges",
    ] {
        if file.section_by_name(n).or_else(|| file.section_by_name(&format!("__{}", n.trim_start_matches('.')))).is_some() {
            out.sections_found.push(n.to_string());
        }
    }
    let dwarf = loaded.borrow(|s| gimli::EndianSlice::new(s, endian));
    let mut headers = dwarf.units();
    loop {
        let header = match headers.next() {
            Ok(Some(h)) => h,
            Ok(None) => break,
            Err(e) => {
                out.issues.push(format!("a unit header could not be framed ({e}); later units are not listed"));
                break;
            }
        };
        out.total_units += 1;
        if out.units.len() >= max_units {
            out.truncated = true;
            continue;
        }
        let offset = header.offset().0 as u64;
        let mut u = DwarfUnit {
            offset,
            version: header.version(),
            address_size: header.address_size(),
            unit_type: format!("{:?}", header.type_()),
            name: None,
            comp_dir: None,
            producer: None,
            language: None,
            split_object: None,
            ranges: Vec::new(),
            ranges_truncated: false,
            files: Vec::new(),
            issue: None,
        };
        match dwarf.unit(header) {
            Err(e) => u.issue = Some(format!("the unit's root entry could not be read ({e})")),
            Ok(unit) => fill_unit(&dwarf, &unit, &mut u),
        }
        out.units.push(u);
    }
    Ok(out)
}

type R<'a> = gimli::EndianSlice<'a, gimli::RunTimeEndian>;

fn fill_unit(dwarf: &gimli::Dwarf<R<'_>>, unit: &gimli::Unit<R<'_>>, u: &mut DwarfUnit) {
    let mut entries = unit.entries();
    let root = match entries.next_dfs() {
        Ok(Some(e)) => e.clone(),
        Ok(None) => {
            u.issue = Some("the unit has no entries".into());
            return;
        }
        Err(e) => {
            u.issue = Some(format!("the root entry is damaged ({e})"));
            return;
        }
    };
    let text = |at: gimli::DwAt| -> Option<String> {
        let v = root.attr_value(at)?;
        dwarf.attr_string(unit, v).ok().map(|s| s.to_string_lossy().into_owned())
    };
    u.name = text(gimli::DW_AT_name);
    u.comp_dir = text(gimli::DW_AT_comp_dir);
    u.producer = text(gimli::DW_AT_producer);
    u.split_object = text(gimli::DW_AT_dwo_name).or_else(|| text(gimli::DW_AT_GNU_dwo_name));
    if let Some(gimli::AttributeValue::Language(l)) = root.attr_value(gimli::DW_AT_language) {
        u.language = Some(l.static_string().map(str::to_string).unwrap_or_else(|| format!("{:#x}", l.0)));
    }
    match dwarf.die_ranges(unit, &root) {
        Ok(mut it) => loop {
            match it.next() {
                Ok(Some(r)) => {
                    if u.ranges.len() >= MAX_RANGES {
                        u.ranges_truncated = true;
                        break;
                    }
                    u.ranges.push((format!("{:#x}", r.begin), format!("{:#x}", r.end)));
                }
                Ok(None) => break,
                Err(e) => {
                    u.issue = Some(format!("address ranges could not be read ({e})"));
                    break;
                }
            }
        },
        Err(e) => u.issue = Some(format!("address ranges could not be read ({e})")),
    }
    if let Some(lp) = unit.line_program.clone() {
        let h = lp.header();
        for f in h.file_names().iter().take(MAX_FILES) {
            let name = dwarf.attr_string(unit, f.path_name()).ok().map(|s| s.to_string_lossy().into_owned());
            let dir = f.directory(h).and_then(|d| dwarf.attr_string(unit, d).ok()).map(|s| s.to_string_lossy().into_owned());
            if let Some(n) = name {
                u.files.push(match dir {
                    Some(d) if !d.is_empty() && !n.starts_with('/') => format!("{d}/{n}"),
                    _ => n,
                });
            }
        }
    }
}
