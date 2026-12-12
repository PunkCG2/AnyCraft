//! A small ELF64 little-endian writer for tests of the static inspectors (notes, debug links,
//! dynamic tables, unwind data, DWARF, kernel modules).
//!
//! Layout is fixed so a test can name addresses before it builds: header and program headers sit
//! in the first 4 KiB, section number `i` (1-based; 0 is the null section) starts at file offset
//! `0x1000 * i` and every section is at most 4 KiB. The section name table and the section
//! headers follow the last section. A single `PT_LOAD` maps the file at [`BASE`] when `load` is
//! set, so the address of file offset `o` is `BASE + o` for a section built with `alloc`.

pub const BASE: u64 = 0x40_0000;
pub const PAGE: u64 = 0x1000;

pub const SHT_PROGBITS: u32 = 1;
pub const SHT_SYMTAB: u32 = 2;
pub const SHT_STRTAB: u32 = 3;
pub const SHT_RELA: u32 = 4;
pub const SHT_DYNAMIC: u32 = 6;
pub const SHT_NOTE: u32 = 7;
pub const SHT_NOBITS: u32 = 8;
pub const SHT_INIT_ARRAY: u32 = 14;
pub const SHT_FINI_ARRAY: u32 = 15;
pub const SHT_DYNSYM: u32 = 11;
pub const SHT_VERDEF: u32 = 0x6fff_fffd;
pub const SHT_VERNEED: u32 = 0x6fff_fffe;

pub const PT_LOAD: u32 = 1;
pub const PT_DYNAMIC: u32 = 2;
pub const PT_INTERP: u32 = 3;
pub const PT_NOTE: u32 = 4;

/// One section to write.
#[derive(Clone)]
pub struct Sec {
    pub name: String,
    pub sh_type: u32,
    pub alloc: bool,
    pub data: Vec<u8>,
    pub link: u32,
    pub info: u32,
    pub entsize: u64,
}

impl Sec {
    pub fn new(name: &str, sh_type: u32, data: Vec<u8>) -> Sec {
        Sec { name: name.into(), sh_type, alloc: true, data, link: 0, info: 0, entsize: 0 }
    }
    pub fn link(mut self, link: u32) -> Sec {
        self.link = link;
        self
    }
    pub fn info(mut self, info: u32) -> Sec {
        self.info = info;
        self
    }
    pub fn entsize(mut self, n: u64) -> Sec {
        self.entsize = n;
        self
    }
    pub fn not_alloc(mut self) -> Sec {
        self.alloc = false;
        self
    }
}

/// A program header over a run of sections (`first..=last`, 1-based section numbers).
#[derive(Clone, Copy)]
pub struct Seg {
    pub p_type: u32,
    pub first: usize,
    pub last: usize,
}

#[derive(Clone)]
pub struct Spec {
    pub e_type: u16,
    pub machine: u16,
    pub entry: u64,
    pub sections: Vec<Sec>,
    pub segments: Vec<Seg>,
    /// Map the whole file with one `PT_LOAD` (executables and shared objects).
    pub load: bool,
    /// Bytes appended after the section headers (a module signature, for one).
    pub trailer: Vec<u8>,
    /// `e_flags` (CUDA and AMD GPU files carry their target here).
    pub flags: u32,
}

impl Spec {
    pub fn new(e_type: u16, machine: u16) -> Spec {
        Spec { e_type, machine, entry: 0, sections: Vec::new(), segments: Vec::new(), load: e_type != 1, trailer: Vec::new(), flags: 0 }
    }
    /// Add a section; returns its 1-based number.
    pub fn add(&mut self, s: Sec) -> usize {
        self.sections.push(s);
        self.sections.len()
    }
}

/// Address of section number `n` (1-based) in a spec that maps the file.
pub fn addr_of(n: usize) -> u64 {
    BASE + PAGE * n as u64
}

pub fn u16le(v: u16) -> [u8; 2] {
    v.to_le_bytes()
}
pub fn u32le(v: u32) -> [u8; 4] {
    v.to_le_bytes()
}
pub fn u64le(v: u64) -> [u8; 8] {
    v.to_le_bytes()
}

/// A string table: strings are added and their offsets returned; offset 0 is the empty string.
pub struct StrTab(pub Vec<u8>);

impl Default for StrTab {
    fn default() -> Self {
        StrTab(vec![0])
    }
}

impl StrTab {
    pub fn add(&mut self, s: &str) -> u32 {
        let at = self.0.len() as u32;
        self.0.extend_from_slice(s.as_bytes());
        self.0.push(0);
        at
    }
}

/// `.dynamic` bytes from (tag, value) pairs; a `DT_NULL` is appended.
pub fn dynamic(entries: &[(u64, u64)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (t, v) in entries.iter().chain(std::iter::once(&(0, 0))) {
        out.extend_from_slice(&u64le(*t));
        out.extend_from_slice(&u64le(*v));
    }
    out
}

/// One Elf64_Sym.
pub fn sym(name: u32, info: u8, shndx: u16, value: u64, size: u64) -> Vec<u8> {
    let mut o = Vec::new();
    o.extend_from_slice(&u32le(name));
    o.push(info);
    o.push(0);
    o.extend_from_slice(&u16le(shndx));
    o.extend_from_slice(&u64le(value));
    o.extend_from_slice(&u64le(size));
    o
}

/// One note: name and descriptor padded to 4 bytes.
pub fn note(name: &str, ntype: u32, desc: &[u8]) -> Vec<u8> {
    let mut o = Vec::new();
    o.extend_from_slice(&u32le(name.len() as u32 + 1));
    o.extend_from_slice(&u32le(desc.len() as u32));
    o.extend_from_slice(&u32le(ntype));
    o.extend_from_slice(name.as_bytes());
    o.push(0);
    while o.len() % 4 != 0 {
        o.push(0);
    }
    o.extend_from_slice(desc);
    while o.len() % 4 != 0 {
        o.push(0);
    }
    o
}

/// Write the file.
pub fn build(spec: &Spec) -> Vec<u8> {
    let nsec = spec.sections.len() + 1;
    // Names.
    let mut shstr = StrTab::default();
    let name_offs: Vec<u32> = spec.sections.iter().map(|s| shstr.add(&s.name)).collect();
    let shstr_name = shstr.add(".shstrtab");
    let nseg = spec.segments.len() + usize::from(spec.load);
    assert!(64 + 56 * nseg <= PAGE as usize, "too many program headers");
    let mut out = vec![0u8; PAGE as usize];
    let mut offsets = vec![0u64];
    for (i, s) in spec.sections.iter().enumerate() {
        assert!(s.data.len() <= PAGE as usize, "section {} larger than a page", s.name);
        let off = PAGE * (i as u64 + 1);
        offsets.push(off);
        if out.len() < off as usize {
            out.resize(off as usize, 0);
        }
        if s.sh_type != SHT_NOBITS {
            out.extend_from_slice(&s.data);
        }
    }
    let data_end = out.len().max((PAGE * nsec as u64) as usize);
    out.resize(data_end, 0);
    let shstr_off = out.len() as u64;
    out.extend_from_slice(&shstr.0);
    while out.len() % 8 != 0 {
        out.push(0);
    }
    let shoff = out.len() as u64;
    // Section headers.
    out.extend_from_slice(&[0u8; 64]);
    for (i, s) in spec.sections.iter().enumerate() {
        let off = offsets[i + 1];
        let addr = if s.alloc { BASE + off } else { 0 };
        let flags: u64 = if s.alloc { 2 } else { 0 };
        out.extend_from_slice(&u32le(name_offs[i]));
        out.extend_from_slice(&u32le(s.sh_type));
        out.extend_from_slice(&u64le(flags));
        out.extend_from_slice(&u64le(addr));
        out.extend_from_slice(&u64le(off));
        out.extend_from_slice(&u64le(s.data.len() as u64));
        out.extend_from_slice(&u32le(s.link));
        out.extend_from_slice(&u32le(s.info));
        out.extend_from_slice(&u64le(if s.sh_type == SHT_NOTE { 4 } else { 8 }));
        out.extend_from_slice(&u64le(s.entsize));
    }
    out.extend_from_slice(&u32le(shstr_name));
    out.extend_from_slice(&u32le(3));
    out.extend_from_slice(&u64le(0));
    out.extend_from_slice(&u64le(0));
    out.extend_from_slice(&u64le(shstr_off));
    out.extend_from_slice(&u64le(shstr.0.len() as u64));
    out.extend_from_slice(&u32le(0));
    out.extend_from_slice(&u32le(0));
    out.extend_from_slice(&u64le(1));
    out.extend_from_slice(&u64le(0));
    let total_secs = nsec + 1;
    // ELF header.
    let mut h = Vec::new();
    h.extend_from_slice(b"\x7fELF\x02\x01\x01\0\0\0\0\0\0\0\0\0");
    h.extend_from_slice(&u16le(spec.e_type));
    h.extend_from_slice(&u16le(spec.machine));
    h.extend_from_slice(&u32le(1));
    h.extend_from_slice(&u64le(spec.entry));
    h.extend_from_slice(&u64le(if nseg > 0 { 64 } else { 0 }));
    h.extend_from_slice(&u64le(shoff));
    h.extend_from_slice(&u32le(spec.flags));
    h.extend_from_slice(&u16le(64));
    h.extend_from_slice(&u16le(56));
    h.extend_from_slice(&u16le(nseg as u16));
    h.extend_from_slice(&u16le(64));
    h.extend_from_slice(&u16le(total_secs as u16));
    h.extend_from_slice(&u16le(nsec as u16));
    out[..h.len()].copy_from_slice(&h);
    // Program headers.
    let mut ph = Vec::new();
    let mut push_ph = |p_type: u32, flags: u32, off: u64, va: u64, filesz: u64, align: u64| {
        ph.extend_from_slice(&u32le(p_type));
        ph.extend_from_slice(&u32le(flags));
        ph.extend_from_slice(&u64le(off));
        ph.extend_from_slice(&u64le(va));
        ph.extend_from_slice(&u64le(va));
        ph.extend_from_slice(&u64le(filesz));
        ph.extend_from_slice(&u64le(filesz));
        ph.extend_from_slice(&u64le(align));
    };
    if spec.load {
        push_ph(PT_LOAD, 7, 0, BASE, shstr_off, PAGE);
    }
    for sg in &spec.segments {
        let first = offsets[sg.first];
        let end = offsets[sg.last] + spec.sections[sg.last - 1].data.len() as u64;
        push_ph(sg.p_type, 4, first, BASE + first, end - first, 4);
    }
    out[64..64 + ph.len()].copy_from_slice(&ph);
    out.extend_from_slice(&spec.trailer);
    out
}
