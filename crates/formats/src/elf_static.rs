//! Static ELF inspectors written from the public ELF/gABI and DWARF exception-frame descriptions:
//! dynamic dependencies and version tables, debug links, notes, Linux kernel module facts,
//! initializer/finalizer slots and exception-frame function ranges. Nothing is executed and every
//! read is bounds checked; a malformed header is refused, never half reported.

use crate::bytes::Reader;
use crate::firmware::crc32;
use crate::{FormatError, hex_addr};
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

const MAX_SECTIONS: usize = 65_535;
const MAX_PHDRS: usize = 8_192;
const MAX_DYNAMIC: usize = 8_192;
const MAX_SYMS: usize = 1_000_000;
const MAX_VERSION_ROWS: usize = 65_536;

fn malformed(s: impl Into<String>) -> FormatError {
    FormatError::Malformed(s.into())
}

/// One program header.
#[derive(Debug, Clone)]
pub struct Ph {
    pub p_type: u32,
    pub flags: u32,
    pub offset: u64,
    pub vaddr: u64,
    pub filesz: u64,
    pub memsz: u64,
    pub align: u64,
}

/// One section header with its name resolved.
#[derive(Debug, Clone)]
pub struct Sh {
    pub name: String,
    pub sh_type: u32,
    pub flags: u64,
    pub addr: u64,
    pub offset: u64,
    pub size: u64,
    pub link: u32,
    pub info: u32,
    pub align: u64,
    pub entsize: u64,
}

/// One symbol of `.symtab` or `.dynsym`.
#[derive(Debug, Clone)]
pub struct Sym {
    pub name: String,
    pub value: u64,
    pub size: u64,
    pub info: u8,
    pub shndx: u16,
    pub from_dynsym: bool,
}

impl Sym {
    pub fn kind(&self) -> u8 {
        self.info & 0xf
    }
}

/// A parsed ELF header, program headers and section headers over the file bytes.
pub struct ElfImage<'a> {
    pub data: &'a [u8],
    pub is64: bool,
    pub le: bool,
    pub e_type: u16,
    pub machine: u16,
    pub entry: u64,
    pub phdrs: Vec<Ph>,
    pub sections: Vec<Sh>,
}

impl<'a> ElfImage<'a> {
    pub fn parse(data: &'a [u8]) -> Result<ElfImage<'a>, FormatError> {
        if !data.starts_with(b"\x7fELF") {
            return Err(malformed("no ELF magic"));
        }
        let r = Reader::new(data);
        let class = r.u8(4).ok_or_else(|| FormatError::Truncated("ELF ident".into()))?;
        let enc = r.u8(5).ok_or_else(|| FormatError::Truncated("ELF ident".into()))?;
        if !matches!(class, 1 | 2) || !matches!(enc, 1 | 2) {
            return Err(malformed("bad ELF class or data encoding"));
        }
        let mut img = ElfImage { data, is64: class == 2, le: enc == 1, e_type: 0, machine: 0, entry: 0, phdrs: Vec::new(), sections: Vec::new() };
        let hdr = if img.is64 { 64 } else { 52 };
        if data.len() < hdr {
            return Err(FormatError::Truncated("ELF header".into()));
        }
        img.e_type = img.u16(16).unwrap_or(0);
        img.machine = img.u16(18).unwrap_or(0);
        let (phoff, shoff, phentsize, phnum, shentsize, shnum, shstrndx);
        if img.is64 {
            img.entry = img.u64(24).unwrap_or(0);
            phoff = img.u64(32).unwrap_or(0);
            shoff = img.u64(40).unwrap_or(0);
            phentsize = img.u16(54).unwrap_or(0);
            phnum = img.u16(56).unwrap_or(0);
            shentsize = img.u16(58).unwrap_or(0);
            shnum = img.u16(60).unwrap_or(0);
            shstrndx = img.u16(62).unwrap_or(0);
        } else {
            img.entry = u64::from(img.u32(24).unwrap_or(0));
            phoff = u64::from(img.u32(28).unwrap_or(0));
            shoff = u64::from(img.u32(32).unwrap_or(0));
            phentsize = img.u16(42).unwrap_or(0);
            phnum = img.u16(44).unwrap_or(0);
            shentsize = img.u16(46).unwrap_or(0);
            shnum = img.u16(48).unwrap_or(0);
            shstrndx = img.u16(50).unwrap_or(0);
        }
        // Program headers.
        if phoff != 0 && phnum != 0 {
            let want = if img.is64 { 56 } else { 32 };
            if usize::from(phentsize) < want || usize::from(phnum) > MAX_PHDRS {
                return Err(malformed("bad program header size or count"));
            }
            for i in 0..usize::from(phnum) {
                let at =
                    usize::try_from(phoff).ok().and_then(|o| o.checked_add(i * usize::from(phentsize))).ok_or_else(|| malformed("program header offset"))?;
                let ph = img.read_ph(at).ok_or_else(|| FormatError::Truncated("program headers".into()))?;
                img.phdrs.push(ph);
            }
        }
        // Section headers.
        if shoff != 0 && shnum != 0 {
            let want = if img.is64 { 64 } else { 40 };
            if usize::from(shentsize) < want || usize::from(shnum) > MAX_SECTIONS {
                return Err(malformed("bad section header size or count"));
            }
            let mut raw = Vec::new();
            for i in 0..usize::from(shnum) {
                let at =
                    usize::try_from(shoff).ok().and_then(|o| o.checked_add(i * usize::from(shentsize))).ok_or_else(|| malformed("section header offset"))?;
                raw.push(img.read_sh(at).ok_or_else(|| FormatError::Truncated("section headers".into()))?);
            }
            let strs = raw.get(usize::from(shstrndx)).map(|(_, s)| (s.offset, s.size));
            for (name_off, mut sh) in raw {
                if let Some((so, ss)) = strs
                    && u64::from(name_off) < ss
                    && let Some(start) = usize::try_from(so.saturating_add(u64::from(name_off))).ok()
                {
                    sh.name = r.cstr(start, 256).unwrap_or_default();
                }
                img.sections.push(sh);
            }
        }
        Ok(img)
    }

    pub fn u16(&self, off: usize) -> Option<u16> {
        let r = Reader::new(self.data);
        if self.le { r.u16_le(off) } else { r.u16_be(off) }
    }
    pub fn u32(&self, off: usize) -> Option<u32> {
        let r = Reader::new(self.data);
        if self.le { r.u32_le(off) } else { r.u32_be(off) }
    }
    pub fn u64(&self, off: usize) -> Option<u64> {
        let r = Reader::new(self.data);
        if self.le { r.u64_le(off) } else { r.u64_be(off) }
    }
    pub fn word(&self, off: usize) -> Option<u64> {
        if self.is64 { self.u64(off) } else { self.u32(off).map(u64::from) }
    }
    pub fn ptr_size(&self) -> usize {
        if self.is64 { 8 } else { 4 }
    }

    fn read_ph(&self, at: usize) -> Option<Ph> {
        let f = |d: usize| at.checked_add(d);
        Some(if self.is64 {
            Ph {
                p_type: self.u32(at)?,
                flags: self.u32(f(4)?)?,
                offset: self.u64(f(8)?)?,
                vaddr: self.u64(f(16)?)?,
                filesz: self.u64(f(32)?)?,
                memsz: self.u64(f(40)?)?,
                align: self.u64(f(48)?)?,
            }
        } else {
            Ph {
                p_type: self.u32(at)?,
                offset: u64::from(self.u32(f(4)?)?),
                vaddr: u64::from(self.u32(f(8)?)?),
                filesz: u64::from(self.u32(f(16)?)?),
                memsz: u64::from(self.u32(f(20)?)?),
                flags: self.u32(f(24)?)?,
                align: u64::from(self.u32(f(28)?)?),
            }
        })
    }

    fn read_sh(&self, at: usize) -> Option<(u32, Sh)> {
        let f = |d: usize| at.checked_add(d);
        let name = self.u32(at)?;
        let sh_type = self.u32(f(4)?)?;
        let sh = if self.is64 {
            Sh {
                name: String::new(),
                sh_type,
                flags: self.u64(f(8)?)?,
                addr: self.u64(f(16)?)?,
                offset: self.u64(f(24)?)?,
                size: self.u64(f(32)?)?,
                link: self.u32(f(40)?)?,
                info: self.u32(f(44)?)?,
                align: self.u64(f(48)?)?,
                entsize: self.u64(f(56)?)?,
            }
        } else {
            Sh {
                name: String::new(),
                sh_type,
                flags: u64::from(self.u32(f(8)?)?),
                addr: u64::from(self.u32(f(12)?)?),
                offset: u64::from(self.u32(f(16)?)?),
                size: u64::from(self.u32(f(20)?)?),
                link: self.u32(f(24)?)?,
                info: self.u32(f(28)?)?,
                align: u64::from(self.u32(f(32)?)?),
                entsize: u64::from(self.u32(f(36)?)?),
            }
        };
        Some((name, sh))
    }

    pub fn section(&self, name: &str) -> Option<&Sh> {
        self.sections.iter().find(|s| s.name == name)
    }

    /// The file bytes of a section (none for `SHT_NOBITS` or when it lies outside the file).
    pub fn sec_data(&self, s: &Sh) -> Option<&'a [u8]> {
        if s.sh_type == 8 {
            return None;
        }
        let off = usize::try_from(s.offset).ok()?;
        let len = usize::try_from(s.size).ok()?;
        self.data.get(off..off.checked_add(len)?)
    }

    pub fn named_data(&self, name: &str) -> Option<&'a [u8]> {
        self.sec_data(self.section(name)?)
    }

    /// Map a virtual address to a file offset through the load segments.
    pub fn va_to_off(&self, va: u64) -> Option<u64> {
        self.phdrs.iter().filter(|p| p.p_type == 1).find_map(|p| {
            let d = va.checked_sub(p.vaddr)?;
            (d < p.filesz).then(|| p.offset.checked_add(d))?
        })
    }

    /// Map an address to a file offset, using sections when there are no load segments.
    pub fn addr_to_off(&self, va: u64) -> Option<u64> {
        if let Some(o) = self.va_to_off(va) {
            return Some(o);
        }
        self.sections.iter().find_map(|s| {
            if s.addr == 0 || s.sh_type == 8 {
                return None;
            }
            let d = va.checked_sub(s.addr)?;
            (d < s.size).then(|| s.offset.checked_add(d))?
        })
    }

    pub fn cstr_at(&self, off: u64, max: usize) -> Option<String> {
        Reader::new(self.data).cstr(usize::try_from(off).ok()?, max)
    }

    /// `(tag, value)` pairs of the dynamic section, from `PT_DYNAMIC` else `.dynamic`.
    pub fn dynamic_entries(&self) -> Vec<(u64, u64)> {
        let range = self
            .phdrs
            .iter()
            .find(|p| p.p_type == 2)
            .map(|p| (p.offset, p.filesz))
            .or_else(|| self.sections.iter().find(|s| s.sh_type == 6).map(|s| (s.offset, s.size)));
        let Some((off, len)) = range else { return Vec::new() };
        let (Ok(off), Ok(len)) = (usize::try_from(off), usize::try_from(len)) else { return Vec::new() };
        let step = self.ptr_size() * 2;
        let mut out = Vec::new();
        for i in 0..(len / step).min(MAX_DYNAMIC) {
            let at = off + i * step;
            let (Some(t), Some(v)) = (self.word(at), self.word(at + self.ptr_size())) else { break };
            if t == 0 {
                break;
            }
            out.push((t, v));
        }
        out
    }

    /// Symbols of `.symtab` and `.dynsym` (names resolved), capped.
    pub fn symbols(&self) -> Vec<Sym> {
        let mut out = Vec::new();
        for s in self.sections.iter().filter(|s| s.sh_type == 2 || s.sh_type == 11) {
            let Some(bytes) = self.sec_data(s) else { continue };
            let Some(strs) = self.sections.get(s.link as usize).and_then(|t| self.sec_data(t)) else { continue };
            let esz = if self.is64 { 24 } else { 16 };
            let r = Reader::new(bytes);
            let sr = Reader::new(strs);
            for i in 1..(bytes.len() / esz) {
                if out.len() >= MAX_SYMS {
                    return out;
                }
                let at = i * esz;
                let rd32 = |o: usize| if self.le { r.u32_le(o) } else { r.u32_be(o) };
                let rd16 = |o: usize| if self.le { r.u16_le(o) } else { r.u16_be(o) };
                let rd64 = |o: usize| if self.le { r.u64_le(o) } else { r.u64_be(o) };
                let Some(name_off) = rd32(at) else { break };
                let (info, shndx, value, size) = if self.is64 {
                    (r.u8(at + 4), rd16(at + 6), rd64(at + 8), rd64(at + 16))
                } else {
                    (r.u8(at + 12), rd16(at + 14), rd32(at + 4).map(u64::from), rd32(at + 8).map(u64::from))
                };
                let (Some(info), Some(shndx), Some(value), Some(size)) = (info, shndx, value, size) else { break };
                let name = sr.cstr(name_off as usize, 1024).unwrap_or_default();
                out.push(Sym { name, value, size, info, shndx, from_dynsym: s.sh_type == 11 });
            }
        }
        out
    }
}

// ---------------------------------------------------------------------------------------------
// Dependencies

/// Names of the set bits of a `DT_FLAGS` word.
pub fn dt_flag_names(v: u64) -> Vec<&'static str> {
    const T: &[(u64, &str)] = &[(1, "ORIGIN"), (2, "SYMBOLIC"), (4, "TEXTREL"), (8, "BIND_NOW"), (0x10, "STATIC_TLS")];
    T.iter().filter(|(b, _)| v & b != 0).map(|(_, n)| *n).collect()
}

/// Names of the set bits of a `DT_FLAGS_1` word.
pub fn dt_flag1_names(v: u64) -> Vec<&'static str> {
    const T: &[(u64, &str)] = &[
        (0x1, "NOW"),
        (0x2, "GLOBAL"),
        (0x4, "GROUP"),
        (0x8, "NODELETE"),
        (0x10, "LOADFLTR"),
        (0x20, "INITFIRST"),
        (0x40, "NOOPEN"),
        (0x80, "ORIGIN"),
        (0x100, "DIRECT"),
        (0x200, "TRANS"),
        (0x400, "INTERPOSE"),
        (0x800, "NODEFLIB"),
        (0x1000, "NODUMP"),
        (0x2000, "CONFALT"),
        (0x4000, "ENDFILTEE"),
        (0x8000, "DISPRELDNE"),
        (0x10000, "DISPRELPND"),
        (0x20000, "NODIRECT"),
        (0x40000, "IGNMULTIDEF"),
        (0x80000, "NOKSYMS"),
        (0x100000, "NOHDR"),
        (0x200000, "EDITED"),
        (0x400000, "NORELOC"),
        (0x800000, "SYMINTPOSE"),
        (0x1000000, "GLOBAUDIT"),
        (0x2000000, "SINGLETON"),
        (0x4000000, "STUB"),
        (0x8000000, "PIE"),
    ];
    T.iter().filter(|(b, _)| v & b != 0).map(|(_, n)| *n).collect()
}

#[derive(Debug, Clone, Serialize)]
pub struct VerDef {
    pub index: u16,
    pub flags: u16,
    pub names: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct VerNeedEntry {
    pub name: String,
    pub index: u16,
    pub flags: u16,
    pub hash: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct VerNeed {
    pub library: String,
    pub versions: Vec<VerNeedEntry>,
}

#[derive(Debug, Clone, Serialize)]
pub struct VersionMax {
    pub library: String,
    pub namespace: String,
    pub max_version: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ImportRef {
    pub name: String,
    pub library: Option<String>,
    pub version: Option<String>,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct ElfDependencies {
    pub class: u8,
    pub little_endian: bool,
    pub elf_type: u16,
    pub machine: u16,
    pub has_dynamic_section: bool,
    pub interpreter: Option<String>,
    /// `DT_NEEDED` in file order, duplicates kept.
    pub needed: Vec<String>,
    pub soname: Option<String>,
    pub rpath: Option<String>,
    pub runpath: Option<String>,
    pub flags: Option<u64>,
    pub flags_names: Vec<&'static str>,
    pub flags_1: Option<u64>,
    pub flags_1_names: Vec<&'static str>,
    pub version_definitions: Vec<VerDef>,
    pub version_requirements: Vec<VerNeed>,
    pub max_versions: Vec<VersionMax>,
    pub undefined_symbols: Vec<ImportRef>,
    pub warnings: Vec<String>,
}

/// Split `GLIBC_2.17` into (`GLIBC`, [2, 17]).
fn parse_version(name: &str) -> Option<(String, Vec<u64>)> {
    let (ns, ver) = name.rsplit_once('_')?;
    let nums: Option<Vec<u64>> = ver.split('.').map(|p| p.parse::<u64>().ok()).collect();
    let nums = nums?;
    (!nums.is_empty() && !ns.is_empty()).then(|| (ns.to_string(), nums))
}

fn read_verdefs(img: &ElfImage<'_>, base: usize, count: usize, strs: usize, warnings: &mut Vec<String>) -> Vec<VerDef> {
    let mut out = Vec::new();
    let mut pos = base;
    for _ in 0..count.min(MAX_VERSION_ROWS) {
        let (Some(flags), Some(ndx), Some(cnt), Some(aux), Some(next)) =
            (img.u16(pos + 2), img.u16(pos + 4), img.u16(pos + 6), img.u32(pos + 12), img.u32(pos + 16))
        else {
            warnings.push("version definition table is cut short".into());
            break;
        };
        let mut names = Vec::new();
        let mut a = pos + aux as usize;
        for _ in 0..cnt.min(64) {
            let Some(n) = img.u32(a) else { break };
            if let Some(s) = img.cstr_at((strs + n as usize) as u64, 1024) {
                names.push(s);
            }
            match img.u32(a + 4) {
                Some(0) | None => break,
                Some(d) => a += d as usize,
            }
        }
        out.push(VerDef { index: ndx & 0x7fff, flags, names });
        if next == 0 {
            break;
        }
        pos += next as usize;
    }
    out
}

fn read_verneeds(img: &ElfImage<'_>, base: usize, count: usize, strs: usize, warnings: &mut Vec<String>) -> Vec<VerNeed> {
    let mut out = Vec::new();
    let mut pos = base;
    for _ in 0..count.min(MAX_VERSION_ROWS) {
        let (Some(cnt), Some(file), Some(aux), Some(next)) = (img.u16(pos + 2), img.u32(pos + 4), img.u32(pos + 8), img.u32(pos + 12)) else {
            warnings.push("version requirement table is cut short".into());
            break;
        };
        let library = img.cstr_at((strs + file as usize) as u64, 1024).unwrap_or_default();
        let mut versions = Vec::new();
        let mut a = pos + aux as usize;
        for _ in 0..cnt.min(4096) {
            let (Some(hash), Some(flags), Some(other), Some(name), Some(anext)) = (img.u32(a), img.u16(a + 4), img.u16(a + 6), img.u32(a + 8), img.u32(a + 12))
            else {
                break;
            };
            let n = img.cstr_at((strs + name as usize) as u64, 1024).unwrap_or_default();
            versions.push(VerNeedEntry { name: n, index: other & 0x7fff, flags, hash });
            if anext == 0 {
                break;
            }
            a += anext as usize;
        }
        out.push(VerNeed { library, versions });
        if next == 0 {
            break;
        }
        pos += next as usize;
    }
    out
}

/// Needed libraries, SONAME, search paths, flags, interpreter and symbol-version tables.
pub fn dependencies(data: &[u8]) -> Result<ElfDependencies, FormatError> {
    let img = ElfImage::parse(data)?;
    let mut d =
        ElfDependencies { class: if img.is64 { 64 } else { 32 }, little_endian: img.le, elf_type: img.e_type, machine: img.machine, ..Default::default() };
    if let Some(p) = img.phdrs.iter().find(|p| p.p_type == 3) {
        d.interpreter = img.cstr_at(p.offset, usize::try_from(p.filesz).unwrap_or(0).min(4096));
    }
    let dynv = img.dynamic_entries();
    d.has_dynamic_section = !dynv.is_empty();
    let get = |tag: u64| dynv.iter().find(|(t, _)| *t == tag).map(|(_, v)| *v);
    let strtab = get(5).and_then(|v| img.addr_to_off(v)).or_else(|| img.section(".dynstr").map(|s| s.offset));
    if !dynv.is_empty() && strtab.is_none() {
        d.warnings.push("the dynamic section has no readable string table".into());
    }
    let strsz = get(10);
    let dstr = |v: u64| -> Option<String> {
        if strsz.is_some_and(|z| v >= z) {
            return None;
        }
        img.cstr_at(strtab?.checked_add(v)?, 4096)
    };
    for (tag, val) in &dynv {
        match *tag {
            1 => match dstr(*val) {
                Some(s) => d.needed.push(s),
                None => d.warnings.push(format!("DT_NEEDED name at string offset {val:#x} is unreadable")),
            },
            14 => d.soname = dstr(*val),
            15 => d.rpath = dstr(*val),
            29 => d.runpath = dstr(*val),
            30 => d.flags = Some(*val),
            0x6fff_fffb => d.flags_1 = Some(*val),
            _ => {}
        }
    }
    d.flags_names = d.flags.map(dt_flag_names).unwrap_or_default();
    d.flags_1_names = d.flags_1.map(dt_flag1_names).unwrap_or_default();
    // Version tables: dynamic tags first, then sections.
    let strs_off = strtab.and_then(|s| usize::try_from(s).ok());
    let verdef = get(0x6fff_fffc)
        .and_then(|v| img.addr_to_off(v))
        .map(|o| (o, get(0x6fff_fffd).unwrap_or(0)))
        .or_else(|| img.sections.iter().find(|s| s.sh_type == 0x6fff_fffd).map(|s| (s.offset, u64::from(s.info))));
    let verneed = get(0x6fff_fffe)
        .and_then(|v| img.addr_to_off(v))
        .map(|o| (o, get(0x6fff_ffff).unwrap_or(0)))
        .or_else(|| img.sections.iter().find(|s| s.sh_type == 0x6fff_fffe).map(|s| (s.offset, u64::from(s.info))));
    if let Some(strs) = strs_off {
        if let Some((off, n)) = verdef
            && let Ok(off) = usize::try_from(off)
        {
            d.version_definitions = read_verdefs(&img, off, usize::try_from(n).unwrap_or(0), strs, &mut d.warnings);
        }
        if let Some((off, n)) = verneed
            && let Ok(off) = usize::try_from(off)
        {
            d.version_requirements = read_verneeds(&img, off, usize::try_from(n).unwrap_or(0), strs, &mut d.warnings);
        }
    }
    // Per-library, per-namespace maxima.
    let mut best: BTreeMap<(String, String), (Vec<u64>, String)> = BTreeMap::new();
    for need in &d.version_requirements {
        for v in &need.versions {
            if let Some((ns, nums)) = parse_version(&v.name) {
                let slot = best.entry((need.library.clone(), ns)).or_insert_with(|| (nums.clone(), v.name.clone()));
                if nums > slot.0 {
                    *slot = (nums, v.name.clone());
                }
            }
        }
    }
    d.max_versions = best.into_iter().map(|((library, namespace), (_, max_version))| VersionMax { library, namespace, max_version }).collect();
    // Undefined dynamic symbols with their version and library.
    if let Ok(bin) = crate::binary::parse_binary(data)
        && let Some(ds) = crate::elf::dynamic_symbols(data, &bin)
    {
        d.undefined_symbols = ds.imports.into_iter().map(|s| ImportRef { name: s.name, library: s.library, version: s.version }).collect();
        d.warnings.extend(ds.warnings);
    }
    Ok(d)
}

// ---------------------------------------------------------------------------------------------
// Notes

#[derive(Debug, Clone, Serialize)]
pub struct NoteRecord {
    /// `segment` or `section`.
    pub source: &'static str,
    pub section: Option<String>,
    #[serde(with = "hex_addr")]
    pub file_offset: u64,
    pub owner: String,
    pub note_type: u32,
    pub type_name: Option<&'static str>,
    pub descriptor_size: usize,
    pub descriptor_sha256: String,
    pub descriptor_preview_hex: String,
    /// What we decoded it as (`build_id`, `abi_tag`, `unknown`…).
    pub kind: &'static str,
    pub decoded: Option<Value>,
    /// Claims we could not check (packaging metadata is only JSON the producer wrote).
    pub unverified: bool,
    pub issue: Option<String>,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct ElfNotes {
    pub elf_type: u16,
    pub notes: Vec<NoteRecord>,
    pub segments: usize,
    pub sections: usize,
    pub truncated: bool,
    pub warnings: Vec<String>,
}

/// Lower-case hex of bytes.
pub fn hex_of(b: &[u8]) -> String {
    hexs(b)
}

fn hexs(b: &[u8]) -> String {
    use std::fmt::Write;
    b.iter().fold(String::new(), |mut s, x| {
        let _ = write!(s, "{x:02x}");
        s
    })
}

fn gnu_type_name(t: u32) -> Option<&'static str> {
    Some(match t {
        1 => "NT_GNU_ABI_TAG",
        2 => "NT_GNU_HWCAP",
        3 => "NT_GNU_BUILD_ID",
        4 => "NT_GNU_GOLD_VERSION",
        5 => "NT_GNU_PROPERTY_TYPE_0",
        _ => return None,
    })
}

fn core_type_name(t: u32) -> Option<&'static str> {
    Some(match t {
        1 => "NT_PRSTATUS",
        2 => "NT_PRFPREG",
        3 => "NT_PRPSINFO",
        4 => "NT_TASKSTRUCT",
        6 => "NT_AUXV",
        0x4650_4558 => "NT_PRXFPREG",
        0x4649_4c45 => "NT_FILE",
        0x5349_4749 => "NT_SIGINFO",
        _ => return None,
    })
}

fn os_name(n: u32) -> &'static str {
    match n {
        0 => "Linux",
        1 => "GNU",
        2 => "Solaris",
        3 => "FreeBSD",
        _ => "unknown",
    }
}

fn text_of(desc: &[u8]) -> String {
    let end = desc.iter().position(|&b| b == 0).unwrap_or(desc.len());
    String::from_utf8_lossy(desc.get(..end).unwrap_or(&[])).into_owned()
}

fn decode_note(
    img: &ElfImage<'_>,
    owner: &str,
    t: u32,
    desc: &[u8],
    align: usize,
) -> (&'static str, Option<&'static str>, Option<Value>, bool, Option<String>) {
    let rd = |o: usize| -> Option<u32> {
        let r = Reader::new(desc);
        if img.le { r.u32_le(o) } else { r.u32_be(o) }
    };
    match (owner, t) {
        ("GNU", 1) => match (rd(0), rd(4), rd(8), rd(12)) {
            (Some(os), Some(a), Some(b), Some(c)) if desc.len() == 16 => {
                ("abi_tag", Some("NT_GNU_ABI_TAG"), Some(json!({"os": os_name(os), "os_code": os, "version": format!("{a}.{b}.{c}")})), false, None)
            }
            _ => ("abi_tag", Some("NT_GNU_ABI_TAG"), None, false, Some("an ABI tag is 16 bytes; this descriptor is not".into())),
        },
        ("GNU", 3) => {
            if desc.is_empty() || desc.len() > 64 {
                ("build_id", Some("NT_GNU_BUILD_ID"), None, false, Some(format!("a build id of {} bytes is not plausible", desc.len())))
            } else {
                ("build_id", Some("NT_GNU_BUILD_ID"), Some(json!({"build_id": hexs(desc)})), false, None)
            }
        }
        ("GNU", 4) => ("gold_version", Some("NT_GNU_GOLD_VERSION"), Some(json!({"version": text_of(desc)})), false, None),
        ("GNU", 5) => {
            let step = if align >= 8 { 8 } else { 4 };
            let mut props = Vec::new();
            let mut pos = 0usize;
            let mut issue = None;
            while pos < desc.len() {
                let (Some(pt), Some(sz)) = (rd(pos), rd(pos + 4)) else {
                    issue = Some("a property header is cut short".to_string());
                    break;
                };
                let Some(body) = desc.get(pos + 8..pos + 8 + sz as usize) else {
                    issue = Some("a property runs past the descriptor".to_string());
                    break;
                };
                let word = Reader::new(body).u32_le(0).filter(|_| body.len() >= 4).map(|w| if img.le { w } else { w.swap_bytes() });
                let (name, bits): (Option<&str>, Vec<&str>) = match (pt, word) {
                    (0xc000_0002, Some(w)) => {
                        (Some("x86 feature_1_and"), [(1u32, "IBT"), (2, "SHSTK")].iter().filter(|(b, _)| w & b != 0).map(|(_, n)| *n).collect())
                    }
                    (0xc000_0000, Some(w)) => {
                        (Some("aarch64 feature_1_and"), [(1u32, "BTI"), (2, "PAC")].iter().filter(|(b, _)| w & b != 0).map(|(_, n)| *n).collect())
                    }
                    (0xc000_8002, _) => (Some("x86 isa_1_needed"), Vec::new()),
                    (0xc001_0002, _) => (Some("x86 isa_1_used"), Vec::new()),
                    _ => (None, Vec::new()),
                };
                props.push(json!({"type": format!("{pt:#x}"), "name": name, "size": sz, "bits": bits, "data_hex": hexs(body.get(..body.len().min(32)).unwrap_or(&[]))}));
                let adv = (8 + sz as usize).div_ceil(step) * step;
                pos += adv.max(8);
            }
            ("gnu_property", Some("NT_GNU_PROPERTY_TYPE_0"), Some(json!({"properties": props})), false, issue)
        }
        ("GNU", 2) => ("gnu_hwcap", Some("NT_GNU_HWCAP"), None, false, None),
        ("Android", 1) => {
            if let Some(api) = rd(0) {
                let ndk = desc.get(4..68).map(text_of);
                let build = desc.get(68..132).map(text_of);
                ("android_ident", Some("NT_VERSION"), Some(json!({"api_level": api, "ndk_version": ndk, "ndk_build": build})), false, None)
            } else {
                ("android_ident", Some("NT_VERSION"), None, false, Some("the Android identity note is shorter than 4 bytes".into()))
            }
        }
        ("FreeBSD", 1) => match rd(0) {
            Some(v) => ("freebsd_abi_tag", Some("NT_FREEBSD_ABI_TAG"), Some(json!({"osrel": v})), false, None),
            None => ("freebsd_abi_tag", Some("NT_FREEBSD_ABI_TAG"), None, false, Some("too short".into())),
        },
        ("FreeBSD", 4) => ("freebsd_feature_ctl", Some("NT_FREEBSD_FEATURE_CTL"), rd(0).map(|v| json!({"value": v})), false, None),
        ("Go", 4) => ("go_build_id", Some("NT_GO_BUILD_ID"), Some(json!({"build_id": text_of(desc)})), false, None),
        ("FDO", 0xcafe_1a7e) | ("FDO", 0x407c_0c0a) => {
            let text = String::from_utf8_lossy(desc.get(..desc.len().min(65_536)).unwrap_or(&[])).trim_end_matches('\0').to_string();
            let valid = serde_json::from_str::<Value>(&text).is_ok();
            let (kind, name) = if t == 0xcafe_1a7e { ("packaging_metadata", "FDO_PACKAGING_METADATA") } else { ("dlopen_metadata", "FDO_DLOPEN_METADATA") };
            (kind, Some(name), Some(json!({"json_text": text, "valid_json": valid})), true, (!valid).then(|| "the text is not valid JSON".to_string()))
        }
        ("CORE", n) | ("LINUX", n) if img.e_type == 4 => ("core_note", core_type_name(n), None, false, None),
        _ => ("unknown", None, None, false, None),
    }
}

/// Where a run of notes sits and what it came from.
struct NoteRange {
    off: u64,
    len: u64,
    align: u64,
    source: &'static str,
    section: Option<String>,
}

fn walk_notes(img: &ElfImage<'_>, range: NoteRange, max: usize, out: &mut ElfNotes) {
    let NoteRange { off, len, align, source, section } = range;
    let (Ok(start), Ok(len)) = (usize::try_from(off), usize::try_from(len)) else { return };
    let Some(region) = img.data.get(start..start.saturating_add(len).min(img.data.len())) else { return };
    let al = if align >= 8 { 8 } else { 4 };
    let r = Reader::new(region);
    let rd = |o: usize| if img.le { r.u32_le(o) } else { r.u32_be(o) };
    let up = |n: usize| n.div_ceil(al) * al;
    let mut pos = 0usize;
    while pos + 12 <= region.len() {
        if out.notes.len() >= max {
            out.truncated = true;
            return;
        }
        let (Some(ns), Some(ds), Some(t)) = (rd(pos), rd(pos + 4), rd(pos + 8)) else { return };
        let name_at = pos + 12;
        let desc_at = name_at.saturating_add(up(ns as usize));
        let next = desc_at.saturating_add(up(ds as usize));
        let (Some(name_b), Some(desc)) = (region.get(name_at..name_at.saturating_add(ns as usize)), region.get(desc_at..desc_at.saturating_add(ds as usize)))
        else {
            out.warnings.push(format!("a note at file offset {:#x} runs past its range", start + pos));
            return;
        };
        let owner = text_of(name_b);
        let (kind, type_name, decoded, unverified, issue) = decode_note(img, &owner, t, desc, al);
        let type_name = type_name.or_else(|| if owner == "GNU" { gnu_type_name(t) } else { None });
        out.notes.push(NoteRecord {
            source,
            section: section.clone(),
            file_offset: (start + pos) as u64,
            owner,
            note_type: t,
            type_name,
            descriptor_size: desc.len(),
            descriptor_sha256: hexs(&Sha256::digest(desc)),
            descriptor_preview_hex: hexs(desc.get(..desc.len().min(32)).unwrap_or(&[])),
            kind,
            decoded,
            unverified,
            issue,
        });
        pos = next;
    }
}

/// Every note in the note segments and in note sections not covered by a segment.
pub fn notes(data: &[u8], max_entries: usize) -> Result<ElfNotes, FormatError> {
    let img = ElfImage::parse(data)?;
    let mut out = ElfNotes { elf_type: img.e_type, ..Default::default() };
    let mut covered: Vec<(u64, u64)> = Vec::new();
    for p in img.phdrs.iter().filter(|p| p.p_type == 4) {
        out.segments += 1;
        covered.push((p.offset, p.offset.saturating_add(p.filesz)));
        let sec = img.sections.iter().find(|s| s.sh_type == 7 && s.offset == p.offset).map(|s| s.name.clone());
        walk_notes(&img, NoteRange { off: p.offset, len: p.filesz, align: p.align, source: "segment", section: sec }, max_entries, &mut out);
    }
    for s in img.sections.iter().filter(|s| s.sh_type == 7) {
        out.sections += 1;
        if covered.iter().any(|(a, b)| s.offset >= *a && s.offset.saturating_add(s.size) <= *b) {
            continue;
        }
        walk_notes(&img, NoteRange { off: s.offset, len: s.size, align: s.align, source: "section", section: Some(s.name.clone()) }, max_entries, &mut out);
    }
    Ok(out)
}

/// The GNU build id as hex, when the file carries one.
pub fn build_id(data: &[u8]) -> Option<String> {
    let n = notes(data, 4096).ok()?;
    n.notes.iter().find(|n| n.kind == "build_id").and_then(|n| n.decoded.as_ref()?.get("build_id")?.as_str().map(str::to_string))
}

// ---------------------------------------------------------------------------------------------
// Debug links

#[derive(Debug, Clone, Serialize, Default)]
pub struct DebugLink {
    pub name: String,
    pub crc32: u32,
    pub section_offset: u64,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct DebugAltLink {
    pub name: String,
    pub build_id: String,
    pub section_offset: u64,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct DebugLinks {
    pub build_id: Option<String>,
    pub debuglink: Option<DebugLink>,
    pub debugaltlink: Option<DebugAltLink>,
    /// `.gnu_debugdata`: (file offset, size); the payload is not decoded.
    pub mini_debuginfo: Option<(u64, u64)>,
    /// Lookup path strings derived from the build id and link name; never opened.
    pub conventional_paths: Vec<String>,
    pub warnings: Vec<String>,
}

/// A directory as a POSIX path without a leading slash: drive letter and root removed.
fn posix_directory(dir: &str) -> String {
    let b = dir.as_bytes();
    let rest = if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' { dir.get(2..).unwrap_or("") } else { dir };
    rest.trim_matches('/').to_string()
}

pub fn debug_links(data: &[u8], file_dir: Option<&str>) -> Result<DebugLinks, FormatError> {
    let img = ElfImage::parse(data)?;
    let mut out = DebugLinks { build_id: build_id(data), ..Default::default() };
    if let Some(s) = img.section(".gnu_debuglink")
        && let Some(b) = img.sec_data(s)
    {
        match b.iter().position(|&c| c == 0) {
            Some(end) => {
                let crc_at = (end + 1).div_ceil(4) * 4;
                let r = Reader::new(b);
                let crc = if img.le { r.u32_le(crc_at) } else { r.u32_be(crc_at) };
                match crc {
                    Some(crc32) => {
                        out.debuglink =
                            Some(DebugLink { name: String::from_utf8_lossy(b.get(..end).unwrap_or(&[])).into_owned(), crc32, section_offset: s.offset })
                    }
                    None => out.warnings.push(".gnu_debuglink has a name but no room for the CRC".into()),
                }
            }
            None => out.warnings.push(".gnu_debuglink name has no terminator".into()),
        }
    }
    if let Some(s) = img.section(".gnu_debugaltlink")
        && let Some(b) = img.sec_data(s)
    {
        match b.iter().position(|&c| c == 0) {
            Some(end) => {
                let id = b.get(end + 1..).unwrap_or(&[]);
                out.debugaltlink = Some(DebugAltLink {
                    name: String::from_utf8_lossy(b.get(..end).unwrap_or(&[])).into_owned(),
                    build_id: hexs(id),
                    section_offset: s.offset,
                });
                if id.is_empty() {
                    out.warnings.push(".gnu_debugaltlink carries no build id".into());
                }
            }
            None => out.warnings.push(".gnu_debugaltlink name has no terminator".into()),
        }
    }
    if let Some(s) = img.section(".gnu_debugdata") {
        out.mini_debuginfo = Some((s.offset, s.size));
    }
    if let Some(id) = &out.build_id
        && id.len() > 2
    {
        out.conventional_paths.push(format!("/usr/lib/debug/.build-id/{}/{}.debug", &id[..2], &id[2..]));
    }
    if let Some(l) = &out.debuglink {
        let dir = file_dir.map(|d| d.replace('\\', "/").trim_end_matches('/').to_string());
        if let Some(d) = &dir {
            out.conventional_paths.push(format!("{d}/{}", l.name));
            out.conventional_paths.push(format!("{d}/.debug/{}", l.name));
            // The global debug directory mirrors the image's directory as a POSIX path: a host
            // drive letter is not part of it, so it is dropped rather than glued on.
            let posix = posix_directory(d);
            out.conventional_paths.push(if posix.is_empty() { format!("/usr/lib/debug/{}", l.name) } else { format!("/usr/lib/debug/{posix}/{}", l.name) });
        } else {
            out.conventional_paths.push(format!("<directory of the image>/{}", l.name));
            out.conventional_paths.push(format!("<directory of the image>/.debug/{}", l.name));
        }
    }
    Ok(out)
}

/// Compare a candidate debug file with the links: `(verdict, reasons)`.
pub fn debug_candidate_verdict(links: &DebugLinks, candidate: &[u8]) -> (&'static str, Vec<String>) {
    let mut matches = Vec::new();
    let mut mismatches = Vec::new();
    if let Some(l) = &links.debuglink {
        let crc = crc32(candidate);
        if crc == l.crc32 {
            matches.push(format!("CRC32 {crc:#010x} equals the link's"));
        } else {
            mismatches.push(format!("CRC32 is {crc:#010x}, the link says {:#010x}", l.crc32));
        }
    }
    let want = links.debugaltlink.as_ref().map(|a| a.build_id.clone()).filter(|s| !s.is_empty()).or_else(|| links.build_id.clone());
    if let (Some(want), Some(have)) = (want, build_id(candidate)) {
        if want == have {
            matches.push("build id is the same".to_string());
        } else {
            mismatches.push(format!("build id is {have}, expected {want}"));
        }
    }
    let verdict = if !mismatches.is_empty() {
        "does_not_match"
    } else if !matches.is_empty() {
        "matches"
    } else {
        "cannot_verify"
    };
    mismatches.extend(matches);
    (verdict, mismatches)
}

// ---------------------------------------------------------------------------------------------
// Kernel module

#[derive(Debug, Clone, Serialize)]
pub struct ModInfoEntry {
    pub key: String,
    pub value: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct CrcEntry {
    pub name: String,
    pub crc: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct ModSymbol {
    pub name: String,
    pub value: u64,
    pub size: u64,
    pub section_index: u16,
}

#[derive(Debug, Clone, Serialize)]
pub struct ModSignature {
    pub marker_offset: u64,
    pub algorithm: u8,
    pub hash: u8,
    pub id_type: u8,
    pub id_type_name: &'static str,
    pub signer_name_len: u8,
    pub key_id_len: u8,
    pub signature_len: u32,
    pub payload_offset: u64,
    pub payload_sha256: String,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct KernelModule {
    pub modinfo: Vec<ModInfoEntry>,
    pub required_symbol_crcs: Vec<CrcEntry>,
    pub exported_symbol_crcs: Vec<CrcEntry>,
    pub init_symbols: Vec<ModSymbol>,
    pub exit_symbols: Vec<ModSymbol>,
    pub sections: Vec<Value>,
    pub signature: Option<ModSignature>,
    pub warnings: Vec<String>,
}

const MODULE_SIG_MARKER: &[u8] = b"~Module signature appended~\n";

/// Facts of an uncompressed Linux kernel module (`.ko`).
pub fn kernel_module(data: &[u8]) -> Result<KernelModule, FormatError> {
    if data.starts_with(&[0x1f, 0x8b]) || data.starts_with(&[0xfd, b'7', b'z', b'X', b'Z', 0]) || data.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) {
        return Err(FormatError::Unsupported("this module is compressed (gzip, xz or zstd); decompress it first".into()));
    }
    let img = ElfImage::parse(data)?;
    if img.sections.is_empty() {
        return Err(malformed("the file has no section headers, so it is not a module"));
    }
    let mut m = KernelModule::default();
    if img.e_type != 1 {
        m.warnings.push("the file is not a relocatable object, which is what a module normally is".into());
    }
    match img.named_data(".modinfo") {
        Some(b) => {
            for part in b.split(|&c| c == 0).filter(|p| !p.is_empty()).take(100_000) {
                let s = String::from_utf8_lossy(part).into_owned();
                match s.split_once('=') {
                    Some((k, v)) => m.modinfo.push(ModInfoEntry { key: k.to_string(), value: v.to_string() }),
                    None => m.modinfo.push(ModInfoEntry { key: s, value: String::new() }),
                }
            }
        }
        None => m.warnings.push("no .modinfo section".into()),
    }
    if let Some(b) = img.named_data("__versions") {
        let word = img.ptr_size();
        for rec in b.as_chunks::<64>().0.iter().take(100_000) {
            let r = Reader::new(rec);
            let crc = if word == 8 {
                let v = if img.le { r.u64_le(0) } else { r.u64_be(0) };
                v.map(|v| v as u32)
            } else if img.le {
                r.u32_le(0)
            } else {
                r.u32_be(0)
            };
            if let Some(crc) = crc {
                m.required_symbol_crcs.push(CrcEntry { name: r.cstr(word, 64 - word).unwrap_or_default(), crc });
            }
        }
    }
    for s in img.symbols() {
        if let Some(rest) = s.name.strip_prefix("__crc_") {
            if s.shndx == 0xfff1 {
                m.exported_symbol_crcs.push(CrcEntry { name: rest.to_string(), crc: s.value as u32 });
            }
        } else if s.kind() == 2 && s.shndx != 0 {
            let row = || ModSymbol { name: s.name.clone(), value: s.value, size: s.size, section_index: s.shndx };
            if s.name == "init_module" || s.name.ends_with("_init") && m.init_symbols.len() < 64 {
                m.init_symbols.push(row());
            } else if s.name == "cleanup_module" || s.name.ends_with("_exit") && m.exit_symbols.len() < 64 {
                m.exit_symbols.push(row());
            }
        }
    }
    for want in [
        ".gnu.linkonce.this_module",
        ".init.text",
        ".exit.text",
        ".text",
        "__versions",
        ".modinfo",
        "__ksymtab",
        "__ksymtab_gpl",
        "__kcrctab",
        "__kcrctab_gpl",
        ".note.gnu.build-id",
    ] {
        if let Some(s) = img.section(want) {
            m.sections.push(json!({"name": s.name, "file_offset": s.offset, "size": s.size}));
        }
    }
    if m.exported_symbol_crcs.is_empty() && (img.section("__kcrctab").is_some() || img.section("__kcrctab_gpl").is_some()) {
        m.warnings.push("export CRCs are in __kcrctab (not decoded here); no absolute __crc_ symbols were present".into());
    }
    if data.ends_with(MODULE_SIG_MARKER) {
        let marker = data.len() - MODULE_SIG_MARKER.len();
        if let Some(hdr_at) = marker.checked_sub(12)
            && let Some(h) = data.get(hdr_at..marker)
        {
            let sig_len = u32::from_be_bytes([h[8], h[9], h[10], h[11]]);
            let id_type = h[2];
            if let Some(start) = hdr_at.checked_sub(sig_len as usize) {
                m.signature = Some(ModSignature {
                    marker_offset: marker as u64,
                    algorithm: h[0],
                    hash: h[1],
                    id_type,
                    id_type_name: if id_type == 2 { "PKCS#7" } else { "other" },
                    signer_name_len: h[3],
                    key_id_len: h[4],
                    signature_len: sig_len,
                    payload_offset: start as u64,
                    payload_sha256: hexs(&Sha256::digest(data.get(start..hdr_at).unwrap_or(&[]))),
                });
            } else {
                m.warnings.push("a module signature marker is present but its length runs before the file start".into());
            }
        }
    }
    Ok(m)
}

// ---------------------------------------------------------------------------------------------
// Initializers

#[derive(Debug, Clone, Serialize)]
pub struct InitSlot {
    pub kind: &'static str,
    pub index: usize,
    pub section: Option<String>,
    #[serde(with = "hex_addr")]
    pub slot_address: u64,
    pub slot_file_offset: Option<u64>,
    pub stored_value: Option<String>,
    pub target_address: Option<String>,
    pub target_file_offset: Option<u64>,
    pub symbol: Option<String>,
    pub symbol_exact: bool,
    /// `stored_value`, `relative_relocation`, `symbol_relocation`, `dynamic_tag` or `unresolved`.
    pub resolved_by: &'static str,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct Initializers {
    pub slots: Vec<InitSlot>,
    pub truncated: bool,
    pub warnings: Vec<String>,
}

fn relative_reloc_type(machine: u16) -> Option<u32> {
    Some(match machine {
        62 | 3 => 8,
        183 => 1027,
        40 => 23,
        243 => 3,
        21 => 22,
        22 => 12,
        _ => return None,
    })
}

fn absolute_reloc_type(machine: u16) -> Option<u32> {
    Some(match machine {
        62 => 1,
        3 => 1,
        183 => 257,
        40 => 2,
        243 => 2,
        _ => return None,
    })
}

struct Reloc {
    offset: u64,
    rtype: u32,
    sym: u32,
    addend: Option<i64>,
}

fn dynamic_relocs(img: &ElfImage<'_>, dynv: &[(u64, u64)]) -> Vec<Reloc> {
    let get = |tag: u64| dynv.iter().find(|(t, _)| *t == tag).map(|(_, v)| *v);
    let mut ranges: Vec<(u64, u64, bool)> = Vec::new();
    if let (Some(a), Some(sz)) = (get(7).and_then(|v| img.addr_to_off(v)), get(8)) {
        ranges.push((a, sz, true));
    }
    if let (Some(a), Some(sz)) = (get(17).and_then(|v| img.addr_to_off(v)), get(18)) {
        ranges.push((a, sz, false));
    }
    if ranges.is_empty() {
        for s in img.sections.iter().filter(|s| (s.sh_type == 4 || s.sh_type == 9) && (s.flags & 2) != 0) {
            ranges.push((s.offset, s.size, s.sh_type == 4));
        }
    }
    let mut out = Vec::new();
    for (off, size, rela) in ranges {
        let esz = match (img.is64, rela) {
            (true, true) => 24,
            (true, false) => 16,
            (false, true) => 12,
            (false, false) => 8,
        };
        let (Ok(off), Ok(size)) = (usize::try_from(off), usize::try_from(size)) else { continue };
        for i in 0..(size / esz).min(2_000_000) {
            let at = off + i * esz;
            let (Some(o), Some(info)) = (img.word(at), img.word(at + img.ptr_size())) else { break };
            let (rtype, sym) = if img.is64 { ((info & 0xffff_ffff) as u32, (info >> 32) as u32) } else { ((info & 0xff) as u32, (info >> 8) as u32) };
            let addend = if rela { if img.is64 { img.u64(at + 16).map(|v| v as i64) } else { img.u32(at + 8).map(|v| i64::from(v as i32)) } } else { None };
            out.push(Reloc { offset: o, rtype, sym, addend });
        }
    }
    out
}

/// A run of slots: one array section or one dynamic-tag array.
struct InitArray {
    kind: &'static str,
    section: Option<String>,
    addr: u64,
    size: u64,
    file_offset: Option<u64>,
}

/// Constructor and destructor slots of an ELF file with the targets they hold.
pub fn initializers(data: &[u8], max_slots: usize) -> Result<Initializers, FormatError> {
    let img = ElfImage::parse(data)?;
    let mut out = Initializers::default();
    let syms = img.symbols();
    let mut by_addr: BTreeMap<u64, String> = BTreeMap::new();
    for s in syms.iter().filter(|s| s.shndx != 0 && s.shndx != 0xfff1 && !s.name.is_empty() && matches!(s.kind(), 0 | 2 | 10)) {
        // The full symbol table is read first, so its names win over dynamic ones.
        if !s.from_dynsym || !by_addr.contains_key(&s.value) {
            by_addr.entry(s.value).or_insert_with(|| s.name.clone());
        }
    }
    let dynv = img.dynamic_entries();
    let get = |tag: u64| dynv.iter().find(|(t, _)| *t == tag).map(|(_, v)| *v);
    let relocs = if img.e_type == 1 { Vec::new() } else { dynamic_relocs(&img, &dynv) };
    let dyn_syms: Vec<&Sym> = syms.iter().filter(|s| s.from_dynsym).collect();
    // The dynamic symbol table is indexed from zero with a null entry first.
    let dyn_sym_at = |i: u32| -> Option<&Sym> { (i as usize).checked_sub(1).and_then(|k| dyn_syms.get(k)).copied() };
    let ptr = img.ptr_size();
    let mut arrays: Vec<InitArray> = Vec::new();
    let kind_of = |t: u32, name: &str| -> Option<&'static str> {
        match t {
            14 => Some("init_array"),
            15 => Some("fini_array"),
            16 => Some("preinit_array"),
            _ => match name {
                ".ctors" => Some("ctors"),
                ".dtors" => Some("dtors"),
                _ => None,
            },
        }
    };
    for s in &img.sections {
        if let Some(k) = kind_of(s.sh_type, &s.name) {
            arrays.push(InitArray { kind: k, section: Some(s.name.clone()), addr: s.addr, size: s.size, file_offset: Some(s.offset) });
        }
    }
    for (kind, tag, tsz) in [("init_array", 25u64, 27u64), ("fini_array", 26, 28), ("preinit_array", 32, 33)] {
        if let (Some(a), Some(sz)) = (get(tag), get(tsz))
            && !arrays.iter().any(|x| x.kind == kind && x.addr == a)
        {
            arrays.push(InitArray { kind, section: None, addr: a, size: sz, file_offset: img.addr_to_off(a) });
        }
    }
    let resolve = |va: u64| -> (Option<String>, bool, Option<u64>) {
        let off = img.addr_to_off(va);
        let exact = by_addr.get(&va).cloned();
        (exact, true, off)
    };
    for InitArray { kind, section, addr, size, file_offset: foff } in arrays {
        let count = usize::try_from(size).unwrap_or(0) / ptr;
        for i in 0..count {
            if out.slots.len() >= max_slots {
                out.truncated = true;
                break;
            }
            let slot_va = addr.wrapping_add((i * ptr) as u64);
            let file_off = foff.and_then(|o| o.checked_add((i * ptr) as u64));
            let stored = file_off.and_then(|o| img.word(usize::try_from(o).ok()?));
            let all_ones = if ptr == 8 { u64::MAX } else { 0xffff_ffff };
            if (matches!(kind, "ctors" | "dtors") && stored == Some(0)) || stored == Some(all_ones) {
                continue; // list terminators of the legacy format
            }
            let mut slot = InitSlot {
                kind,
                index: i,
                section: section.clone(),
                slot_address: slot_va,
                slot_file_offset: file_off,
                stored_value: stored.map(|v| format!("{v:#x}")),
                target_address: None,
                target_file_offset: None,
                symbol: None,
                symbol_exact: false,
                resolved_by: "unresolved",
            };
            if let Some(rel) = relocs.iter().find(|r| r.offset == slot_va) {
                if relative_reloc_type(img.machine) == Some(rel.rtype) {
                    let target = rel.addend.map(|a| a as u64).or(stored);
                    if let Some(t) = target {
                        let (sym, _, off) = resolve(t);
                        slot.target_address = Some(format!("{t:#x}"));
                        slot.target_file_offset = off;
                        slot.symbol_exact = sym.is_some();
                        slot.symbol = sym;
                        slot.resolved_by = "relative_relocation";
                    }
                } else if absolute_reloc_type(img.machine) == Some(rel.rtype)
                    && let Some(s) = dyn_sym_at(rel.sym)
                    && s.shndx != 0
                {
                    let t = s.value.wrapping_add(rel.addend.unwrap_or(0) as u64);
                    let (_, _, off) = resolve(t);
                    slot.target_address = Some(format!("{t:#x}"));
                    slot.target_file_offset = off;
                    slot.symbol = Some(s.name.clone());
                    slot.symbol_exact = rel.addend.unwrap_or(0) == 0;
                    slot.resolved_by = "symbol_relocation";
                }
            } else if img.e_type != 1
                && let Some(t) = stored.filter(|v| *v != 0)
            {
                let (sym, _, off) = resolve(t);
                slot.target_address = Some(format!("{t:#x}"));
                slot.target_file_offset = off;
                slot.symbol_exact = sym.is_some();
                slot.symbol = sym;
                slot.resolved_by = "stored_value";
            }
            out.slots.push(slot);
        }
    }
    for (kind, tag) in [("dt_init", 12u64), ("dt_fini", 13)] {
        if let Some(t) = get(tag) {
            let (sym, _, off) = resolve(t);
            out.slots.push(InitSlot {
                kind,
                index: 0,
                section: None,
                slot_address: 0,
                slot_file_offset: None,
                stored_value: Some(format!("{t:#x}")),
                target_address: Some(format!("{t:#x}")),
                target_file_offset: off,
                symbol_exact: sym.is_some(),
                symbol: sym,
                resolved_by: "dynamic_tag",
            });
        }
    }
    if img.e_type == 1 {
        out.warnings.push(
            "a relocatable object: slots hold relocation placeholders, so targets are not resolved (relocations against the slots are not followed)".into(),
        );
    }
    Ok(out)
}

// ---------------------------------------------------------------------------------------------
// Exception-frame ranges

#[derive(Debug, Clone, Serialize)]
pub struct UnwindRange {
    #[serde(with = "hex_addr")]
    pub start: u64,
    pub size: u64,
    #[serde(with = "hex_addr")]
    pub end: u64,
    pub fde_file_offset: u64,
    pub cie_file_offset: u64,
    pub augmentation: String,
    pub signal_frame: bool,
    pub lsda: Option<String>,
    pub personality: Option<String>,
    pub in_search_table: Option<bool>,
    pub symbol: Option<String>,
    pub symbol_exact: bool,
    pub symbol_size_matches: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct HdrInfo {
    pub source: &'static str,
    pub version: u8,
    pub frame_ptr_encoding: u8,
    pub count_encoding: u8,
    pub table_encoding: u8,
    pub declared_entries: Option<u64>,
    pub entries_read: usize,
    pub eh_frame_address: Option<String>,
    pub sorted: Option<bool>,
    /// Do the table's start addresses equal the frame entries' start addresses?
    pub agrees_with_eh_frame: Option<bool>,
    pub only_in_table: usize,
    pub only_in_eh_frame: usize,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct UnwindReport {
    pub eh_frame_present: bool,
    pub eh_frame_address: Option<String>,
    pub eh_frame_size: u64,
    pub debug_frame_present: bool,
    pub cie_count: usize,
    pub fde_count: usize,
    pub header: Option<HdrInfo>,
    pub ranges: Vec<UnwindRange>,
    pub truncated: bool,
    pub issues: Vec<String>,
}

#[derive(Clone, Default)]
struct Cie {
    aug: String,
    fde_enc: u8,
    lsda_enc: u8,
    personality: Option<u64>,
    has_z: bool,
    signal: bool,
    offset: u64,
}

struct Cur<'a> {
    d: &'a [u8],
    pos: usize,
    le: bool,
    ptr: usize,
}

impl Cur<'_> {
    fn u8(&mut self) -> Option<u8> {
        let v = *self.d.get(self.pos)?;
        self.pos += 1;
        Some(v)
    }
    fn take(&mut self, n: usize) -> Option<&[u8]> {
        let s = self.d.get(self.pos..self.pos.checked_add(n)?)?;
        self.pos += n;
        Some(s)
    }
    fn uint(&mut self, n: usize) -> Option<u64> {
        let d = self.d;
        let b = d.get(self.pos..self.pos.checked_add(n)?)?;
        self.pos += n;
        let mut v = 0u64;
        if self.le {
            for (i, x) in b.iter().enumerate() {
                v |= u64::from(*x) << (8 * i);
            }
        } else {
            for x in b {
                v = (v << 8) | u64::from(*x);
            }
        }
        Some(v)
    }
    fn uleb(&mut self) -> Option<u64> {
        let (v, n) = Reader::new(self.d).uleb128(self.pos)?;
        self.pos += n;
        Some(v)
    }
    fn sleb(&mut self) -> Option<i64> {
        let mut result = 0i64;
        let mut shift = 0u32;
        loop {
            let b = self.u8()?;
            if shift < 64 {
                result |= i64::from(b & 0x7f) << shift;
            }
            shift += 7;
            if b & 0x80 == 0 {
                if shift < 64 && b & 0x40 != 0 {
                    result |= -1i64 << shift;
                }
                return Some(result);
            }
            if shift > 70 {
                return None;
            }
        }
    }
}

/// Read an encoded pointer. `field_va` is the address of the field, `datarel_base` the base for
/// data-relative values. Returns `(value, indirect)`; `None` value means "omitted or unresolved".
fn read_encoded(c: &mut Cur<'_>, enc: u8, field_va: u64, datarel_base: Option<u64>) -> Option<(Option<u64>, bool)> {
    if enc == 0xff {
        return Some((None, false));
    }
    let raw: i64 = match enc & 0x0f {
        0x00 => c.uint(c.ptr)? as i64,
        0x01 => c.uleb()? as i64,
        0x02 => c.uint(2)? as i64,
        0x03 => c.uint(4)? as i64,
        0x04 => c.uint(8)? as i64,
        0x09 => c.sleb()?,
        0x0a => i64::from(c.uint(2)? as u16 as i16),
        0x0b => i64::from(c.uint(4)? as u32 as i32),
        0x0c => c.uint(8)? as i64,
        _ => return None,
    };
    let base = match enc & 0x70 {
        0x00 => Some(0u64),
        0x10 => Some(field_va),
        0x30 => datarel_base,
        _ => None,
    };
    let indirect = enc & 0x80 != 0;
    Some((base.map(|b| b.wrapping_add(raw as u64)), indirect))
}

fn parse_cie(c: &mut Cur<'_>, end: usize, off: u64, sec_va: u64, issues: &mut Vec<String>) -> Option<Cie> {
    let version = c.u8()?;
    let mut aug = String::new();
    loop {
        let b = c.u8()?;
        if b == 0 {
            break;
        }
        aug.push(b as char);
        if aug.len() > 16 {
            return None;
        }
    }
    if version >= 4 {
        c.take(2)?; // address size, segment size
    }
    c.uleb()?;
    c.sleb()?;
    if version == 1 {
        c.u8()?;
    } else {
        c.uleb()?;
    }
    let mut cie = Cie { aug: aug.clone(), offset: off, ..Default::default() };
    if aug.starts_with('z') {
        cie.has_z = true;
        let len = c.uleb()? as usize;
        let aug_end = c.pos.checked_add(len)?.min(end);
        for ch in aug.chars().skip(1) {
            match ch {
                'L' => cie.lsda_enc = c.u8()?,
                'R' => cie.fde_enc = c.u8()?,
                'P' => {
                    let enc = c.u8()?;
                    let at = sec_va.wrapping_add(c.pos as u64);
                    cie.personality = read_encoded(c, enc, at, None).and_then(|(v, ind)| if ind { None } else { v });
                }
                'S' => cie.signal = true,
                'B' | 'G' => {}
                other => {
                    issues.push(format!("a common entry uses the unknown augmentation letter {other:?}"));
                    break;
                }
            }
        }
        cie.lsda_enc = if aug.contains('L') { cie.lsda_enc } else { 0xff };
        c.pos = aug_end;
    } else if !aug.is_empty() {
        issues.push(format!("a common entry has the augmentation {aug:?} without a length; its frame entries are skipped"));
        return None;
    }
    Some(cie)
}

/// Function ranges from `.eh_frame`, checked against the `.eh_frame_hdr` search table.
pub fn unwind_ranges(data: &[u8], max_ranges: usize) -> Result<UnwindReport, FormatError> {
    let img = ElfImage::parse(data)?;
    let mut rep = UnwindReport { debug_frame_present: img.section(".debug_frame").is_some(), ..Default::default() };
    let le = img.le;
    let ptr = img.ptr_size();
    // Locate .eh_frame: section, else through the header's pointer.
    let hdr_sec = img.section(".eh_frame_hdr").cloned();
    let hdr_seg = img.phdrs.iter().find(|p| p.p_type == 0x6474_e550).cloned();
    let mut hdr_bytes: Option<(&[u8], u64, &'static str)> = None;
    if let Some(s) = &hdr_sec {
        hdr_bytes = img.sec_data(s).map(|b| (b, s.addr, "section"));
    } else if let Some(p) = &hdr_seg {
        let (o, l) = (usize::try_from(p.offset).unwrap_or(usize::MAX), usize::try_from(p.filesz).unwrap_or(0));
        hdr_bytes = data.get(o..o.saturating_add(l)).map(|b| (b, p.vaddr, "segment"));
    }
    let mut eh: Option<(&[u8], u64)> = img.section(".eh_frame").and_then(|s| img.sec_data(s).map(|b| (b, s.addr)));
    // Header.
    let mut table: Vec<(u64, u64)> = Vec::new();
    let mut info: Option<HdrInfo> = None;
    if let Some((hb, hva, source)) = hdr_bytes {
        let mut c = Cur { d: hb, pos: 0, le, ptr };
        if let (Some(version), Some(fe), Some(ce), Some(te)) = (c.u8(), c.u8(), c.u8(), c.u8()) {
            let mut h = HdrInfo { source, version, frame_ptr_encoding: fe, count_encoding: ce, table_encoding: te, ..Default::default() };
            if version != 1 {
                rep.issues.push(format!("the search-table header has version {version}; only version 1 is read"));
            } else {
                let at = hva.wrapping_add(c.pos as u64);
                let ehp = read_encoded(&mut c, fe, at, Some(hva)).and_then(|(v, i)| if i { None } else { v });
                h.eh_frame_address = ehp.map(|v| format!("{v:#x}"));
                let at = hva.wrapping_add(c.pos as u64);
                let count = read_encoded(&mut c, ce, at, Some(hva)).and_then(|(v, _)| v);
                h.declared_entries = count;
                if eh.is_none()
                    && let Some(a) = ehp
                    && let Some(o) = img.addr_to_off(a).and_then(|o| usize::try_from(o).ok())
                {
                    // Without section headers the walk runs to the end of the mapped file.
                    eh = data.get(o..).map(|b| (b, a));
                }
                if te != 0xff {
                    let n = count.unwrap_or(0).min(4_000_000);
                    for _ in 0..n {
                        let a1 = hva.wrapping_add(c.pos as u64);
                        let Some((Some(loc), _)) = read_encoded(&mut c, te, a1, Some(hva)) else { break };
                        let a2 = hva.wrapping_add(c.pos as u64);
                        let Some((fde, _)) = read_encoded(&mut c, te, a2, Some(hva)) else { break };
                        table.push((loc, fde.unwrap_or(0)));
                    }
                    if (table.len() as u64) < n {
                        rep.issues.push("the search table is shorter than its declared count".into());
                    }
                }
                h.entries_read = table.len();
                h.sorted = Some(table.windows(2).all(|w| w[0].0 <= w[1].0));
            }
            info = Some(h);
        } else {
            rep.issues.push("the search-table header is cut short".into());
        }
    }
    let Some((eb, eva)) = eh else {
        rep.header = info;
        rep.issues.push("no exception-frame data (.eh_frame) in this image; absence here says nothing about other unwind formats".into());
        return Ok(rep);
    };
    rep.eh_frame_present = true;
    rep.eh_frame_address = Some(format!("{eva:#x}"));
    rep.eh_frame_size = eb.len() as u64;
    let eh_off = img.section(".eh_frame").map(|s| s.offset).or_else(|| img.addr_to_off(eva)).unwrap_or(0);
    // Symbol lookup.
    let syms = img.symbols();
    let mut funcs: BTreeMap<u64, (String, u64)> = BTreeMap::new();
    for s in syms.iter().filter(|s| s.kind() == 2 && s.shndx != 0 && !s.name.is_empty()) {
        funcs.entry(s.value).or_insert_with(|| (s.name.clone(), s.size));
    }
    let table_starts: BTreeSet<u64> = table.iter().map(|t| t.0).collect();
    let mut cies: BTreeMap<usize, Option<Cie>> = BTreeMap::new();
    let mut fde_starts: BTreeSet<u64> = BTreeSet::new();
    let mut pos = 0usize;
    'walk: while pos + 4 <= eb.len() {
        let mut c = Cur { d: eb, pos, le, ptr };
        let Some(len32) = c.uint(4) else { break };
        if len32 == 0 {
            break; // terminator
        }
        let (len, hdr) = if len32 == 0xffff_ffff {
            let Some(l) = c.uint(8) else { break };
            (l as usize, 12usize)
        } else {
            (len32 as usize, 4usize)
        };
        let body = pos + hdr;
        let Some(end) = body.checked_add(len).filter(|e| *e <= eb.len()) else {
            rep.issues.push(format!("an entry at file offset {:#x} runs past the end of .eh_frame; the walk stopped", eh_off + pos as u64));
            break;
        };
        let id_at = body;
        c.pos = id_at;
        let Some(id) = c.uint(4) else { break };
        if id == 0 {
            rep.cie_count += 1;
            let cie = parse_cie(&mut c, end, eh_off + pos as u64, eva, &mut rep.issues);
            cies.insert(pos, cie);
        } else {
            rep.fde_count += 1;
            let Some(cie_pos) = id_at.checked_sub(id as usize) else {
                rep.issues.push("a frame entry points before the start of .eh_frame".into());
                pos = end;
                continue;
            };
            if let std::collections::btree_map::Entry::Vacant(slot) = cies.entry(cie_pos) {
                // A common entry that was not seen yet (they normally come first).
                let mut cc = Cur { d: eb, pos: cie_pos + 8, le, ptr };
                let parsed = if eb.get(cie_pos + 4..cie_pos + 8).is_some_and(|b| b == [0, 0, 0, 0]) {
                    let clen = Cur { d: eb, pos: cie_pos, le, ptr }.uint(4).unwrap_or(0) as usize;
                    parse_cie(&mut cc, cie_pos + 4 + clen, eh_off + cie_pos as u64, eva, &mut rep.issues)
                } else {
                    None
                };
                slot.insert(parsed);
            }
            let Some(Some(cie)) = cies.get(&cie_pos).cloned() else {
                pos = end;
                continue;
            };
            let at = eva.wrapping_add(c.pos as u64);
            let Some((Some(start), _)) = read_encoded(&mut c, cie.fde_enc, at, None) else {
                rep.issues.push(format!("a frame entry at file offset {:#x} has a start address this reader can't resolve", eh_off + pos as u64));
                pos = end;
                continue;
            };
            let Some((Some(size), _)) = read_encoded(&mut c, cie.fde_enc & 0x0f, 0, None) else {
                pos = end;
                continue;
            };
            let mut lsda = None;
            if cie.has_z {
                let Some(alen) = c.uleb() else { break 'walk };
                let aug_end = c.pos.saturating_add(alen as usize);
                if cie.lsda_enc != 0xff {
                    let at = eva.wrapping_add(c.pos as u64);
                    lsda = read_encoded(&mut c, cie.lsda_enc, at, None).and_then(|(v, ind)| if ind { None } else { v }).filter(|v| *v != 0);
                }
                let _ = aug_end;
            }
            fde_starts.insert(start);
            if rep.ranges.len() >= max_ranges {
                rep.truncated = true;
            } else {
                let exact = funcs.get(&start);
                let containing = funcs.range(..=start).next_back().filter(|(a, (_, sz))| start < a.saturating_add((*sz).max(1)));
                let (symbol, symbol_exact, size_matches) = match (exact, containing) {
                    (Some((n, sz)), _) => (Some(n.clone()), true, (*sz != 0).then_some(*sz == size)),
                    (None, Some((_, (n, _)))) => (Some(n.clone()), false, None),
                    _ => (None, false, None),
                };
                rep.ranges.push(UnwindRange {
                    start,
                    size,
                    end: start.wrapping_add(size),
                    fde_file_offset: eh_off + pos as u64,
                    cie_file_offset: cie.offset,
                    augmentation: cie.aug.clone(),
                    signal_frame: cie.signal,
                    lsda: lsda.map(|v| format!("{v:#x}")),
                    personality: cie.personality.map(|v| format!("{v:#x}")),
                    in_search_table: info.as_ref().filter(|_| !table.is_empty()).map(|_| table_starts.contains(&start)),
                    symbol,
                    symbol_exact,
                    symbol_size_matches: size_matches,
                });
            }
        }
        pos = end;
    }
    if let Some(h) = info.as_mut()
        && h.version == 1
        && !rep.truncated
    {
        h.only_in_table = table_starts.difference(&fde_starts).count();
        h.only_in_eh_frame = fde_starts.difference(&table_starts).count();
        h.agrees_with_eh_frame = Some(h.only_in_table == 0 && h.only_in_eh_frame == 0 && h.declared_entries == Some(fde_starts.len() as u64));
    }
    rep.header = info;
    Ok(rep)
}
