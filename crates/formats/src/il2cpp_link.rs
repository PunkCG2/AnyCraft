//! Link a Unity IL2CPP `global-metadata.dat` to the game's native program (GameAssembly.dll,
//! libil2cpp.so, or the Mach-O inside UnityFramework): which native address each method has.
//!
//! Nothing here is matched against a particular game. The program is searched for the structures
//! IL2CPP's generated code keeps in its data sections, and a candidate counts only when it agrees
//! with the metadata:
//!
//! - The code generation module table: a count equal to the metadata's number of assemblies, then a
//!   pointer to that many module pointers, each module starting with a pointer to a name that is one
//!   of the metadata's assembly names, every assembly named exactly once. Each module then gives a
//!   count and a pointer to its methods' native addresses, found by the method's token row
//!   (row 1 is slot 0). Modules exist from metadata 24.2 on; a version 24 program without them gives
//!   no link.
//! - For versions 27, 29, 31 and 39 the metadata registration: its types, field offsets and type sizes
//!   counts must equal the metadata's type count and its tables must lie inside the program. It gives
//!   the generic instances (method specs, the generic method table and the argument lists). The
//!   table of generic method addresses is a count and a pointer in the code registration, which ends
//!   with the module table; it's accepted only when it has the shape the generic method table needs.
//!
//! Version 39's module table was checked against one shipped game (Unity 6000.3, arm64 Android):
//! one table matched all 76 assemblies by name, every slot was zero or in code, every abstract method
//! had a zero slot, and the first slots' code read as those methods' bodies.
//!
//! Version 39's generic instances were measured on the same game (`libil2cpp.so`, 9,926 types,
//! 81,091 methods). The metadata registration there has the same shape as in versions 27 to 31: seven
//! (count, pointer) pairs in a row, generic classes (12,144), generic instances (8,937), generic
//! method table (118,662), types (36,417), method specs (136,594), field offsets (9,926) and type
//! sizes (9,926), found by the two 9,926 counts at `+0x50` and `+0x60` of the registration. Checked
//! together on that file: every method spec names a method below 81,091 and instance indexes below
//! 8,937; every table row (16 bytes: spec, pointer index, invoker index, adjustor index) has a spec
//! below the spec count, rows are sorted by spec, and their pointer indexes cover 0..118,390 exactly
//! once each; every type record's kind is a known element type, and class and value type records name
//! type indexes below 9,926; every field offset pointer is mapped. The table of generic method
//! addresses is not where older versions put it: it is the (count, pointer) pair `0x68` bytes before
//! the module count (older: `0x50` or `0x58`; the code registration has two more words in between
//! here, and the pair at `0x50` is the invoker table, 26,495 entries, which is smaller than the
//! table rows need and so is never taken for it). That pair's 118,390 slots are all in code but one,
//! which is zero, and the highest invoker index in the table rows (26,446) is inside the invoker
//! table. Only this one game was measured, and only the layout with the adjustor word.
//!
//! Version 24 generic instances in a native program are not read: no native version 24 game was
//! available to measure how its code registration and generic method table are laid out. They are
//! read in WebAssembly programs (below), where real builds were measured.
//!
//! # WebAssembly programs (Unity WebGL)
//!
//! A program that starts with the WebAssembly magic is read through [`WasmImage`]: its linear memory
//! is the active data segments laid over zeros, pointers and counts in it are 4 bytes, and the data
//! is scanned in 4-byte steps. The structures are the same as above with pointer-sized fields
//! halved: a module is its name pointer, its method count, and its method pointer table (at 0, 4
//! and 8), a (count, pointer) pair is 8 bytes, the metadata registration's field-offsets and type
//! sizes counts are 0x28 and 0x30 into it, a type record is its data word and then its bits. A
//! method's "address" is a function table index; [`Slot::Function`] gives the table index, the
//! function index the module's element segments put there, and the function's name when the module
//! has a `name` section. A slot counts as code when its table index leads to a function the module
//! defines (not one it imports); a nonzero slot that doesn't is [`Slot::OutsideCode`].
//!
//! Measured on 45 real Unity WebGL builds (metadata 24, 29, 31 and 39; Unity 2019 to 6; all linked):
//!
//! - Newer builds (29, 31, 39): the module table is found by its count and pointer where the code
//!   registration is in the data (all 29 builds but one, and 6 of the 14 version 39 builds), and
//!   otherwise as a run of pointers to module records that names every assembly once (some builds set
//!   the registrations up at start-up; their count words aren't in the data, but the module records
//!   and their table are). Every abstract method has a zero slot, and the parameter count of the
//!   function behind each slot agrees with the method (`this`, parameters, method info; one more for
//!   a returned structure's hidden pointer) in every method of every one of those builds: that check
//!   uses nothing the link read, so a wrong link would fail it. See [`SignatureCheck`].
//! - Generic instances were read from the builds that keep both registrations in their data:
//!   version 29 (code registration: the generic method pointer pair is 0x34 before the module count),
//!   version 39 (the same, 0x34, unlike native version 39's 0x68), and version 24 (0x30, or 0x34 with
//!   the adjustor word, and the generic method table's rows are 12 or 16 bytes). Each generic
//!   instance's function agrees with its generic method's parameter count in every one of them.
//!   Version 27 wasn't available and version 31 builds never had their registrations in the data, so
//!   those say why and give no instances. A generic argument that is itself a generic instance
//!   (Il2CppType kind GENERICINST) is named by reading its generic class record: the type definition
//!   (an index, or a pointer to a class or value type record that holds it; native version 39 uses
//!   the pointer) and the class instance's own argument list, to a depth of 6 and 4,096 records per
//!   instance, and a class that lists itself is `?`.
//! - The other builds (version 31: all 5; version 39: 8 of 14; 1 of 29) fill their registrations in
//!   when they start, or fold them into code: measured on those 14 builds, the module table's
//!   address is a constant of one inlined function and appears nowhere in memory and in no store, and
//!   the registrations' count words (the module count 57, the type count) are constants of that code
//!   too, not stored words. Nothing stores the structure that could be read as constants, so the
//!   generic instances of those builds aren't read: that needs running the code, not reading it.
//! - Version 24 builds of Unity 2019 and before (the older toolchain, which lays the function table
//!   out per signature, its element segment starting at the imported `tableBase`): a method's slot is
//!   an index inside its signature's part of the table, so many methods share the same value and the
//!   value alone doesn't say which function it is (only a few thousand distinct values for tens of
//!   thousands of methods). Such a slot is [`Slot::Indirect`] unless it can be placed:
//!   the method's wasm signature is derived from its C# types (a `this` pointer unless static, each
//!   parameter, a trailing method-info pointer; i32 for integers up to 32 bits, enums as their
//!   integer, references and pointers, and structures (passed by pointer); i64, f32, f64 for long,
//!   float and double; a returned structure becomes a hidden first pointer), which names one of the
//!   module's exported `dynCall_<signature>` functions. Each of those has a body of one fixed shape
//!   (`(index & mask) + base`, then a call through table 0; see [`WasmImage::dynamic_calls`]), which
//!   gives the part of the table that signature owns, and the slot's value is an index in it.
//!   Measured on all 17 version 24 builds (17 of 17 had the same result): every method with a slot
//!   had a derivable signature, 99.9% had an exported `dynCall_` of it (the rest are signatures
//!   whose exports the module doesn't have), and the function at the slot's place had exactly the
//!   derived parameter and result types for 99.9% of those (the others have a slot value past their
//!   part's size). A slot is resolved ([`Slot::SignatureFunction`]) only where those types agree, and
//!   only when at least 99% agree in a build ([`IndirectCheck`]); otherwise every slot stays
//!   [`Slot::Indirect`]. That the type equals the derived one is the check; which of several
//!   same-signature functions a slot value names rests on the value alone, with one more
//!   consistency measure: consecutive resolved methods of the same build have increasing function
//!   indexes 72% of the time (and decreasing 26%), where unrelated functions would split evenly.
//!   Generic instances' slots in these builds stay [`Slot::Indirect`]: their signatures depend on
//!   the type arguments.
//! - No build had a `name` section: functions have indexes, not names, unless a module has one.
//!
//! Not supported, and said so rather than guessed: native 32-bit and big-endian programs, Mach-O programs
//! using a chained fixups pointer format other than those below, and PE/ELF/Mach-O programs that
//! need a load-time step not described here. A slot holding zero is a method with no native body;
//! it stays in the list as such.
//!
//! Pointers in a program on disk are read as stored, plus these steps:
//!
//! - ELF `RELATIVE` relocations (x86-64 and arm64 `RELA` tables) are applied: their value is the
//!   stored addend, and a shared library often stores zero in place.
//! - ELF packed relative relocations (`SHT_RELR`, or `DT_RELR` when the table lies in a section) are
//!   decoded: an even word is an address to relocate, an odd word is a bitmap of the 63 following
//!   words (bit 1 is the next word), and the rest of the table continues after those 63 words. A
//!   relocated word's value is the value stored in place (the program is read at its preferred
//!   address, so the load bias is zero), which is the same as reading it as stored; decoding it
//!   checks the table is well-formed and counts the words in [`Relocations`]. A bitmap before any
//!   address, or a table past the limits, refuses the program.
//! - Mach-O chained fixups (`LC_DYLD_CHAINED_FIXUPS`) are decoded for the pointer formats
//!   `DYLD_CHAINED_PTR_64` (2) and `DYLD_CHAINED_PTR_64_OFFSET` (6), and the arm64e formats
//!   `DYLD_CHAINED_PTR_ARM64E` (1) and `DYLD_CHAINED_PTR_ARM64E_USERLAND` (9). A rebase becomes the
//!   address it points at (an offset format adds the image base, the vmaddr of the segment at file
//!   offset 0; the top eight bits of the target move to bits 56 to 63). A bind (an import from another
//!   library) has no address in this file: that word reads as not mapped, so a table whose
//!   pointers are binds isn't found. Any other pointer format refuses the program, naming it. The
//!   64 and 64-offset formats follow Apple's published description of the format; the two arm64e
//!   formats were written from the same description and are tested on fixtures only, no real arm64e
//!   binary was at hand. A binary of the older rebase-opcode kind stores plain addresses and needs
//!   no step.

use crate::bytes::Reader;
use crate::il2cpp::Metadata;
use crate::wasm_image::WasmImage;
use object::{Architecture, BinaryFormat, Endianness, Object, ObjectSection, RelocationFlags, SectionKind};
use std::collections::{HashMap, HashSet};

/// Longest assembly or module name read.
const MAX_NAME: usize = 4096;
/// Most assemblies linked.
const MAX_IMAGES: usize = 100_000;
/// Most methods linked (the metadata's own method count).
const MAX_METHODS: usize = 8 << 20;
/// Most rows read from a table of the program.
const MAX_TABLE: u64 = 8 << 20;
/// Most type arguments one generic instance may list.
const MAX_ARGS: u32 = 256;
/// Deepest nesting of array or pointer types named.
const MAX_TYPE_DEPTH: usize = 6;
/// Most competing structures reported before a program counts as ambiguous.
const MAX_CANDIDATES: usize = 4;
/// How many words are scanned between looks at the cancel check.
const CANCEL_EVERY: usize = 1 << 20;
/// `R_X86_64_RELATIVE` and `R_AARCH64_RELATIVE`.
const R_X86_64_RELATIVE: u32 = 8;
const R_AARCH64_RELATIVE: u32 = 1027;
/// ELF section type and dynamic tags of packed relative relocations.
const SHT_RELR: u32 = 19;
const DT_RELRSZ: u32 = 35;
const DT_RELR: u32 = 36;
/// Most words a packed relocation table may hold, and most pointers a chain walk may fix up.
const MAX_RELOCS: usize = (MAX_TABLE as usize) * 4;
/// Mach-O load commands and chained fixup pointer formats read.
const MH_MAGIC_64: u32 = 0xfeed_facf;
const LC_SEGMENT_64: u32 = 0x19;
const LC_DYLD_CHAINED_FIXUPS: u32 = 0x8000_0034;
const PTR_ARM64E: u16 = 1;
const PTR_64: u16 = 2;
const PTR_64_OFFSET: u16 = 6;
const PTR_ARM64E_USERLAND: u16 = 9;

/// What a method's slot in the program holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Slot {
    /// A native address inside the program's code.
    Address(u64),
    /// The slot holds zero: the method has no native body (abstract, extern or stripped).
    NoBody,
    /// A WebAssembly program: the slot holds a function table index, which the module's element
    /// segments resolve to a function the module defines.
    Function { table_index: u32, function_index: u32 },
    /// A WebAssembly program of the older toolchain: the slot is nonzero, so the method has a body,
    /// but the value is an index inside the table of one function signature, so which function it
    /// is isn't told by the value (see [`WasmImage::per_signature_tables`]).
    Indirect { table_index: u32 },
    /// A WebAssembly program of the older toolchain whose slot was resolved: the value is an index
    /// inside the table of the signature derived from the method's C# types, which places it at
    /// `table_index` of the whole table, which holds `function_index`. Given only where that
    /// function's own type equals the derived signature (see [`IndirectCheck`]).
    SignatureFunction { value: u32, table_index: u32, function_index: u32 },
    /// The slot holds a nonzero value outside every executable section (for a WebAssembly program:
    /// a table index that no defined function answers to).
    OutsideCode(u64),
    /// No slot could be found, for this reason.
    Unlisted(&'static str),
}

/// One generic method instance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GenericInstance {
    /// Row in the generic method table.
    pub index: usize,
    /// The method spec the row is for.
    pub method_spec: i32,
    /// The metadata method this is an instance of.
    pub method_index: i32,
    /// `Namespace.Type<class args>::Name<method args>`, with `?` for what couldn't be named.
    pub name: String,
    pub class_arguments: Vec<String>,
    pub method_arguments: Vec<String>,
    /// False when some type argument couldn't be named.
    pub arguments_resolved: bool,
    pub slot: Slot,
}

/// How many pointers the program's own relocation tables told us about.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Relocations {
    /// ELF `RELATIVE` relocations applied.
    pub relative: usize,
    /// Words listed by ELF packed relative relocations (`RELR`).
    pub packed: usize,
    /// Mach-O chained fixups that are rebases (decoded to an address).
    pub chained_rebases: usize,
    /// Mach-O chained fixups that are binds (imports; they read as not mapped).
    pub chained_binds: usize,
}

/// The result of a link.
#[derive(Debug)]
pub struct Link {
    /// "PE", "ELF", "Mach-O" or "WebAssembly".
    pub format: &'static str,
    /// Bytes in a pointer of the program: 8, or 4 for WebAssembly.
    pub pointer_bytes: u64,
    /// Address of the module count (none when the table was found without it, as in a WebAssembly
    /// program that sets the count up at start-up), and of the module pointers it counts.
    pub modules_count_at: Option<u64>,
    pub modules_at: u64,
    pub metadata_registration_at: Option<u64>,
    pub generic_pointers_at: Option<u64>,
    pub relocations: Relocations,
    /// One slot per metadata method, in metadata order.
    pub methods: Vec<Slot>,
    /// The generic method instances, or why they aren't given.
    pub generic: Result<Vec<GenericInstance>, String>,
    /// For a WebAssembly program: its function table, names and signatures (the memory is dropped).
    pub wasm: Option<WasmImage>,
    /// For a WebAssembly program: how the functions' signatures agree with the metadata.
    pub signatures: Option<SignatureCheck>,
    /// For a WebAssembly program of the older toolchain: how resolving each method's slot to a
    /// function by its signature went.
    pub indirect: Option<IndirectCheck>,
}

/// How resolving per-signature table slots (metadata 24, Unity 2019 and before) went.
///
/// A method's wasm signature is derived from its C# types (`this`, parameters, a method-info
/// pointer; a returned structure becomes a hidden first pointer; each type is i32, i64, f32 or f64),
/// which names a `dynCall_<signature>` export; that export's body gives the part of the function
/// table the signature owns, and the method's slot is an index inside it. A slot is resolved only
/// when the function there has exactly the derived signature.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct IndirectCheck {
    /// Methods whose slot was nonzero (a body whose function wasn't told).
    pub with_slot: usize,
    /// Of those, methods whose signature could be derived from the metadata and the type table.
    pub derived: usize,
    /// Of those, methods for which the build has a `dynCall_` export of the derived signature.
    pub with_region: usize,
    /// Of those, methods whose slot lies inside the region and names a function the module defines
    /// whose own parameter and result types equal the derived signature.
    pub matched: usize,
    /// Distinct functions the matched slots name.
    pub distinct_functions: usize,
    /// True when the matches were taken (otherwise every slot stays [`Slot::Indirect`]).
    pub accepted: bool,
    /// Why they weren't, or what limits them.
    pub note: String,
}

impl Link {
    /// A WebAssembly function's name from the module's `name` section, when it has one.
    pub fn function_name(&self, function_index: u32) -> Option<&str> {
        self.wasm.as_ref()?.function_names.get(&function_index).map(String::as_str)
    }

    /// A WebAssembly function's (parameters, results) count.
    pub fn function_signature(&self, function_index: u32) -> Option<(u32, u32)> {
        self.wasm.as_ref()?.signature(function_index)
    }
}

/// How the parameter counts of the linked WebAssembly functions agree with the metadata's methods.
///
/// A compiled IL2CPP method takes its `this` pointer (unless static), its parameters, and a trailing
/// method-info pointer; one that returns a structure by value takes a hidden result pointer first.
/// Linking to the wrong function would make these disagree at random, so the share that agree is a
/// check on the link that doesn't use the link's own tables.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SignatureCheck {
    /// Methods with a function (and a readable record).
    pub checked: usize,
    /// Function takes exactly `this?` + parameters + method info.
    pub exact: usize,
    /// Function takes one more (a returned structure's hidden pointer).
    pub one_more: usize,
    /// Anything else.
    pub other: usize,
    /// Abstract methods (they have no code) and how many of them have a zero slot.
    pub abstract_methods: usize,
    pub abstract_without_body: usize,
    /// The same parameter-count comparison for generic instances with a function, against the
    /// generic method they are an instance of (a static method's or an instance method's own count;
    /// a shared generic instance may also take a hidden generic-context pointer, which counts as
    /// one more).
    pub generic_checked: usize,
    pub generic_exact: usize,
    pub generic_one_more: usize,
    pub generic_other: usize,
}

/// Why no link was made.
#[derive(Debug, PartialEq, Eq)]
pub enum LinkError {
    /// The caller's cancel check fired.
    Cancelled,
    /// The program can't be linked to this metadata, for this reason.
    Failed(String),
}

fn fail<T>(why: impl Into<String>) -> Result<T, LinkError> {
    Err(LinkError::Failed(why.into()))
}

struct Sec {
    addr: u64,
    /// Bytes available in the file.
    len: u64,
    off: usize,
    code: bool,
    data: bool,
}

struct Program<'a> {
    /// Bytes in a pointer: 8, or 4 for WebAssembly.
    word: u64,
    wasm: Option<&'a WasmImage>,
    bytes: &'a [u8],
    secs: Vec<Sec>,
    /// Values relocations put at an address (ELF relative and packed, Mach-O chained rebases).
    reloc: HashMap<u64, u64>,
    /// Addresses of words that hold no readable pointer (Mach-O chained binds).
    unresolved: HashSet<u64>,
    relocations: Relocations,
    format: &'static str,
}

impl<'a> Program<'a> {
    fn load(bytes: &'a [u8]) -> Result<Self, String> {
        let file = object::File::parse(bytes).map_err(|e| format!("the program isn't a PE, ELF or Mach-O file that can be read ({e})"))?;
        let format = match file.format() {
            BinaryFormat::Pe => "PE",
            BinaryFormat::Elf => "ELF",
            BinaryFormat::MachO => "Mach-O",
            other => return Err(format!("the program is a {other:?} file; only PE, ELF and Mach-O are read")),
        };
        if !file.is_64() || file.endianness() != Endianness::Little {
            return Err("the program isn't a 64-bit little-endian one; only those are read".into());
        }
        let mut secs = Vec::new();
        for s in file.sections() {
            let Some((off, size)) = s.file_range() else { continue };
            let Ok(off) = usize::try_from(off) else { continue };
            let avail = bytes.len().saturating_sub(off) as u64;
            let kind = s.kind();
            secs.push(Sec {
                addr: s.address(),
                len: s.size().min(size).min(avail),
                off,
                code: kind == SectionKind::Text,
                data: matches!(kind, SectionKind::Data | SectionKind::ReadOnlyData | SectionKind::ReadOnlyDataWithRel),
            });
        }
        if secs.iter().all(|s| s.len == 0) {
            return Err("the program has no sections with contents to search".into());
        }
        let mut p =
            Program { word: 8, wasm: None, bytes, secs, reloc: HashMap::new(), unresolved: HashSet::new(), relocations: Relocations::default(), format };
        match file.format() {
            BinaryFormat::Elf => {
                p.apply_relative(&file);
                p.apply_packed()?;
            }
            BinaryFormat::MachO => p.apply_chained_fixups()?,
            _ => {}
        }
        Ok(p)
    }

    /// A WebAssembly module's linear memory, as one data section at address 0 with 4-byte pointers.
    fn from_wasm(image: &'a WasmImage) -> Result<Self, String> {
        if image.memory.is_empty() {
            return Err("the WebAssembly module has no data segments, so there is no memory to search".into());
        }
        let secs = vec![Sec { addr: 0, len: image.memory.len() as u64, off: 0, code: false, data: true }];
        Ok(Program {
            word: 4,
            wasm: Some(image),
            bytes: &image.memory,
            secs,
            reloc: HashMap::new(),
            unresolved: HashSet::new(),
            relocations: Relocations::default(),
            format: "WebAssembly",
        })
    }

    /// ELF `RELATIVE` relocations: the value at the address is the addend.
    fn apply_relative(&mut self, file: &object::File<'_>) {
        let wanted = match file.architecture() {
            Architecture::X86_64 => Some(R_X86_64_RELATIVE),
            Architecture::Aarch64 => Some(R_AARCH64_RELATIVE),
            _ => None,
        };
        if let (Some(wanted), Some(relocs)) = (wanted, file.dynamic_relocations()) {
            for (at, r) in relocs {
                if matches!(r.flags(), RelocationFlags::Elf { r_type } if r_type == wanted) && self.reloc.len() < MAX_RELOCS {
                    self.reloc.insert(at, r.addend() as u64);
                    self.relocations.relative += 1;
                }
            }
        }
    }

    /// ELF packed relative relocations, from `SHT_RELR` sections and from `DT_RELR` when that table
    /// lies in a section. Their value is what is stored in place.
    fn apply_packed(&mut self) -> Result<(), String> {
        use object::read::elf::{Dyn, ElfFile64, ProgramHeader, SectionHeader};
        let Ok(elf) = ElfFile64::<Endianness>::parse(self.bytes) else { return Ok(()) };
        let endian = elf.endian();
        let mut tables: Vec<&[u8]> = Vec::new();
        for sh in elf.elf_section_table().iter() {
            if sh.sh_type(endian) == SHT_RELR
                && let Ok(data) = sh.data(endian, self.bytes)
            {
                tables.push(data);
            }
        }
        for ph in elf.elf_program_headers() {
            let Ok(Some(dynamic)) = ph.dynamic(endian, self.bytes) else { continue };
            let (mut at, mut size) = (None, None);
            for d in dynamic {
                match d.tag32(endian) {
                    Some(DT_RELR) => at = Some(d.d_val(endian)),
                    Some(DT_RELRSZ) => size = Some(d.d_val(endian)),
                    _ => {}
                }
            }
            if let (Some(at), Some(size)) = (at, size)
                && let Some(data) = usize::try_from(size).ok().and_then(|n| self.slice(at, n))
            {
                tables.push(data);
            }
        }
        for table in tables {
            let words = table.as_chunks::<8>().0.iter().map(|w| u64::from_le_bytes(*w));
            let addresses = packed_addresses(words, MAX_RELOCS.saturating_sub(self.relocations.packed))?;
            for at in addresses {
                // A word outside the file's contents (zero-initialised data) has no stored value.
                if let Some(raw) = self.slice(at, 8) {
                    let value = u64::from_le_bytes(raw.try_into().unwrap_or_default());
                    if self.reloc.insert(at, value).is_none() {
                        self.relocations.packed += 1;
                    }
                }
            }
        }
        Ok(())
    }

    /// Mach-O chained fixups: walk every chain and record where each pointer really points.
    fn apply_chained_fixups(&mut self) -> Result<(), String> {
        let top = Reader::new(self.bytes);
        if top.u32_le(0) != Some(MH_MAGIC_64) {
            return Ok(());
        }
        let (Some(ncmds), Some(sizeofcmds)) = (top.u32_le(16), top.u32_le(20)) else { return Ok(()) };
        let (mut at, end) = (32usize, 32usize.saturating_add(sizeofcmds as usize));
        let (mut base, mut fixups) = (None, None);
        for _ in 0..ncmds.min(4096) {
            let (Some(cmd), Some(size)) = (top.u32_le(at), top.u32_le(at.wrapping_add(4))) else { break };
            if size < 8 || at.saturating_add(size as usize) > end {
                break;
            }
            match cmd {
                // The image base is the address the segment at file offset 0 starts at.
                LC_SEGMENT_64 if top.u64_le(at + 40) == Some(0) && top.u64_le(at + 48).is_some_and(|n| n > 0) && base.is_none() => base = top.u64_le(at + 24),
                LC_DYLD_CHAINED_FIXUPS => fixups = top.u32_le(at + 8).zip(top.u32_le(at + 12)),
                _ => {}
            }
            at += size as usize;
        }
        let Some((offset, size)) = fixups else { return Ok(()) };
        let data =
            self.bytes.get(offset as usize..(offset as usize).saturating_add(size as usize)).ok_or("the program's chained fixups lie outside the file")?;
        let base = base.ok_or("the program has chained fixups but no segment at file offset 0 to take the image base from")?;
        let r = Reader::new(data);
        let bad = || "the program's chained fixups table is cut short or inconsistent".to_string();
        let starts = r.u32_le(4).ok_or_else(bad)? as usize;
        let seg_count = r.u32_le(starts).ok_or_else(bad)? as usize;
        for k in 0..seg_count.min(1024) {
            let seg_off = r.u32_le(starts.saturating_add(4 + 4 * k)).ok_or_else(bad)? as usize;
            if seg_off == 0 {
                continue;
            }
            let seg = starts.checked_add(seg_off).ok_or_else(bad)?;
            let page_size = u64::from(r.u16_le(seg + 4).ok_or_else(bad)?);
            let format = r.u16_le(seg + 6).ok_or_else(bad)?;
            if !matches!(format, PTR_ARM64E | PTR_64 | PTR_64_OFFSET | PTR_ARM64E_USERLAND) {
                return Err(format!(
                    "the program's chained fixups use pointer format {format}; only DYLD_CHAINED_PTR_64 (2), DYLD_CHAINED_PTR_64_OFFSET (6), DYLD_CHAINED_PTR_ARM64E (1) and DYLD_CHAINED_PTR_ARM64E_USERLAND (9) are read"
                ));
            }
            let segment = base.wrapping_add(r.u64_le(seg + 8).ok_or_else(bad)?);
            let pages = usize::from(r.u16_le(seg + 20).ok_or_else(bad)?);
            for page in 0..pages {
                let start = r.u16_le(seg + 22 + 2 * page).ok_or_else(bad)?;
                let page_at = segment.wrapping_add(page as u64 * page_size);
                match start {
                    0xffff => {}
                    // Several chains start in this page: a list that ends at an entry with 0x8000 set.
                    s if s & 0x8000 != 0 => {
                        let mut j = usize::from(s & 0x7fff);
                        loop {
                            let entry = r.u16_le(seg + 22 + 2 * j).ok_or_else(bad)?;
                            self.walk_chain(format, base, page_at.wrapping_add(u64::from(entry & 0x7fff)))?;
                            if entry & 0x8000 != 0 {
                                break;
                            }
                            j += 1;
                        }
                    }
                    s => self.walk_chain(format, base, page_at.wrapping_add(u64::from(s)))?,
                }
            }
        }
        Ok(())
    }

    /// One chain of fixed-up pointers, starting at `at`.
    fn walk_chain(&mut self, format: u16, base: u64, mut at: u64) -> Result<(), String> {
        let (arm64e, offsets) = (matches!(format, PTR_ARM64E | PTR_ARM64E_USERLAND), matches!(format, PTR_64_OFFSET | PTR_ARM64E_USERLAND));
        let stride = if arm64e { 8 } else { 4 };
        loop {
            if self.reloc.len() + self.unresolved.len() >= MAX_RELOCS {
                return Err("the program has more chained fixups than are read".into());
            }
            let Some(raw) = self.slice(at, 8) else { return Ok(()) };
            let raw = u64::from_le_bytes(raw.try_into().unwrap_or_default());
            let (bind, next, value) = if arm64e {
                let (auth, bind) = (raw >> 63 & 1 == 1, raw >> 62 & 1 == 1);
                let value = if auth {
                    base.wrapping_add(raw & 0xffff_ffff)
                } else {
                    let (target, high8) = (raw & ((1 << 43) - 1), raw >> 43 & 0xff);
                    (high8 << 56) | if offsets { base.wrapping_add(target) } else { target }
                };
                (bind, raw >> 51 & 0x7ff, value)
            } else {
                let (target, high8) = (raw & ((1 << 36) - 1), raw >> 36 & 0xff);
                (raw >> 63 & 1 == 1, raw >> 51 & 0xfff, (high8 << 56) | if offsets { base.wrapping_add(target) } else { target })
            };
            if bind {
                self.unresolved.insert(at);
                self.relocations.chained_binds += 1;
            } else {
                self.reloc.insert(at, value);
                self.relocations.chained_rebases += 1;
            }
            if next == 0 {
                return Ok(());
            }
            at = at.wrapping_add(next * stride);
        }
    }

    fn sec_at(&self, va: u64) -> Option<&Sec> {
        self.secs.iter().find(|s| va >= s.addr && va - s.addr < s.len)
    }

    fn slice(&self, va: u64, len: usize) -> Option<&'a [u8]> {
        let s = self.sec_at(va)?;
        let rel = usize::try_from(va - s.addr).ok()?;
        let start = s.off.checked_add(rel)?;
        if (rel as u64).checked_add(len as u64)? > s.len {
            return None;
        }
        self.bytes.get(start..start.checked_add(len)?)
    }

    /// The pointer-sized word at `va`.
    fn word_at(&self, va: u64) -> Option<u64> {
        if self.word == 4 {
            return self.u32_at(va).map(u64::from);
        }
        if self.unresolved.contains(&va) {
            return None;
        }
        if let Some(v) = self.reloc.get(&va) {
            return Some(*v);
        }
        Some(u64::from_le_bytes(self.slice(va, 8)?.try_into().ok()?))
    }

    fn u32_at(&self, va: u64) -> Option<u32> {
        Some(u32::from_le_bytes(self.slice(va, 4)?.try_into().ok()?))
    }

    fn i32_at(&self, va: u64) -> Option<i32> {
        self.u32_at(va).map(|v| v as i32)
    }

    fn is_code(&self, va: u64) -> bool {
        match self.wasm {
            Some(image) if image.per_signature_tables => usize::try_from(va).is_ok_and(|v| v < image.table.len()),
            Some(image) => image.function_index(va).is_some_and(|f| image.is_defined(f)),
            None => self.sec_at(va).is_some_and(|s| s.code),
        }
    }

    fn is_mapped(&self, va: u64) -> bool {
        va != 0 && self.sec_at(va).is_some()
    }

    fn name_at(&self, va: u64) -> Option<String> {
        let s = self.sec_at(va)?;
        let rel = usize::try_from(va - s.addr).ok()?;
        let avail = usize::try_from(s.len).ok()?.checked_sub(rel)?;
        let start = s.off.checked_add(rel)?;
        let raw = self.bytes.get(start..start.checked_add(avail.min(MAX_NAME))?)?;
        let end = raw.iter().position(|b| *b == 0)?;
        std::str::from_utf8(raw.get(..end)?).ok().map(str::to_owned)
    }

    /// Every aligned word of the data sections, with its address; stops when `f` says so.
    fn scan(&self, cancelled: &dyn Fn() -> bool, mut f: impl FnMut(u64, u64)) -> Result<(), LinkError> {
        let mut seen = 0usize;
        for s in self.secs.iter().filter(|s| s.data) {
            let Some(raw) = usize::try_from(s.len).ok().and_then(|len| self.bytes.get(s.off..s.off.checked_add(len)?)) else { continue };
            let step = self.word as usize;
            for (i, w) in raw.chunks_exact(step).enumerate() {
                seen += 1;
                if seen.is_multiple_of(CANCEL_EVERY) && cancelled() {
                    return Err(LinkError::Cancelled);
                }
                let va = s.addr.wrapping_add((i * step) as u64);
                if self.unresolved.contains(&va) {
                    continue;
                }
                let value = match self.reloc.get(&va) {
                    Some(v) => *v,
                    None => match <[u8; 8]>::try_from(w) {
                        Ok(b) => u64::from_le_bytes(b),
                        Err(_) => <[u8; 4]>::try_from(w).map(|b| u64::from(u32::from_le_bytes(b))).unwrap_or(0),
                    },
                };
                f(va, value);
            }
        }
        Ok(())
    }
}

/// The addresses a packed relative relocation table lists. An even word is an address; an odd word
/// is a bitmap (bit 0 is the marker) of the 63 words that follow the previous address or bitmap.
fn packed_addresses(words: impl Iterator<Item = u64>, limit: usize) -> Result<Vec<u64>, String> {
    let (mut out, mut next) = (Vec::new(), None::<u64>);
    for w in words {
        if w & 1 == 0 {
            out.push(w);
            next = w.checked_add(8);
        } else {
            let base = next.ok_or("the program's packed relocation table has a bitmap before any address")?;
            for bit in 0..63u64 {
                if w >> (bit + 1) & 1 == 1 {
                    out.push(base.wrapping_add(bit * 8));
                }
            }
            next = base.checked_add(63 * 8);
        }
        if out.len() > limit {
            return Err("the program's packed relocation table lists more words than are read".into());
        }
    }
    Ok(out)
}

/// One code generation module as the program holds it.
#[derive(Clone, Copy)]
struct Module {
    count: u32,
    pointers: u64,
}

struct ModuleTable {
    /// The module count word that points at the table; none when only the table itself was found.
    count_at: Option<u64>,
    at: u64,
    /// By assembly index.
    modules: Vec<Module>,
}

/// The registration tables of the metadata registration, for versions 27, 29 and 31.
struct Registration {
    at: u64,
    types: (u64, u64),
    insts: (u64, u64),
    table: (u64, u64),
    specs: (u64, u64),
}

/// The word `count_at` as a plausible module table for `names` (assembly name to its index).
fn module_table(p: &Program<'_>, count_at: u64, names: &HashMap<String, usize>) -> Option<ModuleTable> {
    let w = p.word;
    let at = p.word_at(count_at.checked_add(w)?)?;
    if !p.is_mapped(at) {
        return None;
    }
    let mut modules: Vec<Option<Module>> = vec![None; names.len()];
    for k in 0..names.len() as u64 {
        let (image, module) = module_at(p, p.word_at(at.checked_add(k.checked_mul(w)?)?)?, names)?;
        let slot = modules.get_mut(image)?;
        if slot.is_some() {
            return None;
        }
        *slot = Some(module);
    }
    Some(ModuleTable { count_at: Some(count_at), at, modules: modules.into_iter().collect::<Option<Vec<_>>>()? })
}

/// The module record at `module`: which assembly it is named for, its method count and pointers.
fn module_at(p: &Program<'_>, module: u64, names: &HashMap<String, usize>) -> Option<(usize, Module)> {
    let w = p.word;
    let name = p.name_at(p.word_at(module)?)?;
    let image = *names.get(&name)?;
    let count = p.u32_at(module.checked_add(w)?)?;
    let pointers = p.word_at(module.checked_add(2 * w)?)?;
    if count > 0 && !p.is_mapped(pointers) {
        return None;
    }
    Some((image, Module { count, pointers }))
}

/// A WebAssembly module's code generation module table found by itself, as a run of pointers to
/// module records that names every assembly of the metadata once and nothing else. Some builds set
/// the registration that holds the module count up at start-up, so its count and pointer aren't in
/// the module's data; the module records and their table are.
fn module_run(p: &Program<'_>, names: &HashMap<String, usize>, cancelled: &dyn Fn() -> bool) -> Result<Vec<ModuleTable>, LinkError> {
    let (mut found, mut start, mut run, mut next): (Vec<ModuleTable>, u64, Vec<(usize, Module)>, u64) = (Vec::new(), 0, Vec::new(), 0);
    p.scan(cancelled, |va, value| {
        if found.len() >= MAX_CANDIDATES {
            return;
        }
        let entry = if p.is_mapped(value) { module_at(p, value, names) } else { None };
        match entry {
            Some(e) if run.is_empty() || va == next => {
                if run.is_empty() {
                    start = va;
                }
                run.push(e);
                next = va.wrapping_add(p.word);
            }
            Some(e) => {
                run.clear();
                start = va;
                run.push(e);
                next = va.wrapping_add(p.word);
            }
            None => run.clear(),
        }
        if run.len() == names.len() {
            let mut modules: Vec<Option<Module>> = vec![None; names.len()];
            let distinct = run.iter().all(|(image, module)| modules.get_mut(*image).is_some_and(|slot| slot.replace(*module).is_none()));
            if distinct && let Some(all) = modules.into_iter().collect::<Option<Vec<_>>>() {
                found.push(ModuleTable { count_at: None, at: start, modules: all });
            }
            run.clear();
        }
    })?;
    Ok(found)
}

/// A count and a pointer at `at`, when the pointer is mapped (or the count is zero).
fn pair(p: &Program<'_>, at: u64) -> Option<(u64, u64)> {
    let count = p.word_at(at)?;
    let ptr = p.word_at(at.checked_add(p.word)?)?;
    (count <= MAX_TABLE && (count == 0 || p.is_mapped(ptr))).then_some((count, ptr))
}

/// The registration at `at`, when its tables agree with `type_count` metadata types.
fn registration(p: &Program<'_>, at: u64, type_count: u64) -> Option<Registration> {
    // The registration is seven (count, pointer) pairs in a row: classes, instances, the generic
    // method table, types, method specs, field offsets and type sizes.
    let pair_at = |k: u64| at.checked_add(k.checked_mul(2 * p.word)?);
    let table = pair(p, pair_at(2)?)?;
    let types = pair(p, pair_at(3)?)?;
    let specs = pair(p, pair_at(4)?)?;
    let insts = pair(p, pair_at(1)?)?;
    let offsets = pair(p, pair_at(5)?)?;
    let sizes = pair(p, pair_at(6)?)?;
    if offsets.0 != type_count || sizes.0 != type_count || offsets.0 == 0 || types.0 < type_count || types.0 == 0 {
        return None;
    }
    // The first entries of the type table have to be pointers to type records with a known kind.
    for k in 0..types.0.min(32) {
        let record = p.word_at(types.1.checked_add(k * p.word)?)?;
        if !p.is_mapped(record) {
            return None;
        }
        let kind = (p.u32_at(record.checked_add(p.word)?)? >> 16) & 0xff;
        if kind > 0x45 {
            return None;
        }
    }
    Some(Registration { at, types, insts, table, specs })
}

/// Find the structures and read the methods' addresses and the generic instances.
///
/// `cancelled` is asked now and then during the search.
pub fn link(m: &Metadata<'_>, program: &[u8], cancelled: &dyn Fn() -> bool) -> Result<Link, LinkError> {
    let version = m.version();
    let (images, types, methods) = (m.image_count(), m.type_count(), m.method_count());
    if images == 0 || images > MAX_IMAGES {
        return fail(format!("the metadata names {images} assemblies, which can't be matched to a program's module table"));
    }
    if methods > MAX_METHODS {
        return fail(format!("the metadata has {methods} methods, more than the {MAX_METHODS} linked"));
    }
    let mut names: HashMap<String, usize> = HashMap::new();
    for i in 0..images {
        let Some(image) = m.image(i) else { return fail(format!("assembly {i} of the metadata can't be read")) };
        if names.insert(image.name.clone(), i).is_some() {
            return fail(format!("two assemblies of the metadata are named {:?}, so modules can't be matched to them by name", image.name));
        }
    }
    let mut owned: Option<WasmImage> = None;
    let p = if program.starts_with(b"\0asm") {
        let image = WasmImage::read(program).map_err(|e| LinkError::Failed(e.to_string()))?;
        Program::from_wasm(owned.insert(image)).map_err(LinkError::Failed)?
    } else {
        Program::load(program).map_err(LinkError::Failed)?
    };

    // Version 24's registration was measured on WebAssembly builds only, so only those are read.
    let generic_wanted = matches!(version, 27 | 29 | 31 | 39) || (version == 24 && p.word == 4);
    let (mut tables, mut regs): (Vec<ModuleTable>, Vec<Registration>) = (Vec::new(), Vec::new());
    p.scan(cancelled, |va, value| {
        if value == images as u64
            && tables.len() < MAX_CANDIDATES
            && let Some(t) = module_table(&p, va, &names)
            && !tables.iter().any(|x| x.at == t.at)
        {
            tables.push(t);
        }
        // The word is the field-offsets count, which is five pairs into the registration (0x50
        // for 8-byte pointers, 0x28 for 4-byte ones).
        if generic_wanted
            && value == types as u64
            && types > 0
            && regs.len() < MAX_CANDIDATES
            && let Some(r) = va.checked_sub(10 * p.word).and_then(|at| registration(&p, at, types as u64))
            && !regs.iter().any(|x| x.at == r.at)
        {
            regs.push(r);
        }
    })?;
    if tables.is_empty() && p.word == 4 {
        tables = module_run(&p, &names, cancelled)?;
    }
    let table = match tables.len() {
        0 => {
            return fail(format!(
                "no code generation module table matching the metadata's {images} assemblies was found in the program's data. The program isn't this game's, or it's an older IL2CPP (before 24.2), or its pointers can't be read (a Mach-O's binds, or a pointer format not decoded)"
            ));
        }
        1 => tables.remove(0),
        n => return fail(format!("{n} different structures in the program match the module table; which one is the game's can't be told, so none is used")),
    };

    let mut method_slots = method_slots(&p, m, &table, types, images, methods)?;
    let type_table = (regs.len() == 1).then(|| regs[0].types);
    let (generic, registration_at, pointers_at) = if !generic_wanted {
        (
            Err(format!(
                "generic instances aren't read for metadata version {version}: only versions 27, 29, 31 and 39 are (and 24 in WebAssembly programs). For version 24 in a native program no game was available to measure the registration layout, and nothing is guessed"
            )),
            None,
            None,
        )
    } else {
        match regs.len() {
            0 => (
                Err(if p.word == 4 {
                    "no metadata registration matching the metadata's type count was found in the module's data. Such builds don't keep the registration as data (some fill it in when they start, or fold it into code): the address of the module table is only a constant inside inlined code and no store writes the registration, so its tables can't be read without running the module".to_string()
                } else {
                    "no metadata registration matching the metadata's type count was found in the program".to_string()
                }),
                None,
                None,
            ),
            1 => {
                let reg = regs.remove(0);
                let at = reg.at;
                match generic_instances(&p, m, &reg, table.count_at, version) {
                    Ok((rows, pointers)) => (Ok(rows), Some(at), pointers),
                    Err(why) => (Err(why), Some(at), None),
                }
            }
            n => (
                Err(format!("{n} different structures in the program match the metadata registration; which one is the game's can't be told, so none is used")),
                None,
                None,
            ),
        }
    };
    let indirect = match (p.wasm, type_table) {
        (Some(image), Some(types)) if image.per_signature_tables => Some(resolve_indirect(&p, m, types, &mut method_slots)),
        (Some(image), None) if image.per_signature_tables => Some(IndirectCheck {
            note: "the program's type table wasn't found (no metadata registration matched), so no slot's signature could be derived".into(),
            ..IndirectCheck::default()
        }),
        _ => None,
    };
    let mut signatures = p.wasm.map(|image| signature_check(image, m, &method_slots));
    if let (Some(check), Some(image), Ok(rows)) = (signatures.as_mut(), p.wasm, &generic) {
        for g in rows {
            let Slot::Function { function_index, .. } = g.slot else { continue };
            let (Some(method), Some((params, _))) = (usize::try_from(g.method_index).ok().and_then(|k| m.method(k)), image.signature(function_index)) else {
                continue;
            };
            let expected = u32::from(method.parameter_count) + 1 + u32::from(method.flags & 0x10 == 0);
            check.generic_checked += 1;
            if params == expected {
                check.generic_exact += 1;
            } else if params == expected + 1 {
                check.generic_one_more += 1;
            } else {
                check.generic_other += 1;
            }
        }
    }
    let format = p.format;
    let pointer_bytes = p.word;
    let relocations = p.relocations;
    drop(p);
    let wasm = owned.map(|mut image| {
        image.memory = Vec::new();
        image
    });
    Ok(Link {
        format,
        pointer_bytes,
        wasm,
        signatures,
        indirect,
        modules_count_at: table.count_at,
        modules_at: table.at,
        metadata_registration_at: registration_at,
        generic_pointers_at: pointers_at,
        relocations,
        methods: method_slots,
        generic,
    })
}

/// Compare each linked WebAssembly function's parameter count with what its method needs.
fn signature_check(image: &WasmImage, m: &Metadata<'_>, slots: &[Slot]) -> SignatureCheck {
    let mut check = SignatureCheck::default();
    for (i, slot) in slots.iter().enumerate() {
        const ABSTRACT: u16 = 0x400;
        if m.method(i).is_some_and(|method| method.flags & ABSTRACT != 0) {
            check.abstract_methods += 1;
            check.abstract_without_body += usize::from(*slot == Slot::NoBody);
        }
        let (Slot::Function { function_index, .. } | Slot::SignatureFunction { function_index, .. }) = slot else { continue };
        let (Some(method), Some((params, _))) = (m.method(i), image.signature(*function_index)) else { continue };
        const STATIC: u16 = 0x10;
        let expected = u32::from(method.parameter_count) + 1 + u32::from(method.flags & STATIC == 0);
        check.checked += 1;
        if params == expected {
            check.exact += 1;
        } else if params == expected + 1 {
            check.one_more += 1;
        } else {
            check.other += 1;
        }
    }
    check
}

/// The wasm value type a signature letter stands for.
fn letter_value(letter: char) -> Option<u8> {
    match letter {
        'i' => Some(0x7f),
        'j' => Some(0x7e),
        'f' => Some(0x7d),
        'd' => Some(0x7c),
        _ => None,
    }
}

/// How one C# type travels in a compiled method's signature.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Passed {
    /// This signature letter ('v' only as a return).
    Letter(char),
    /// A structure by value: a pointer as a parameter, a hidden first pointer as a return.
    Structure,
}

/// The type table of the metadata registration, read for the types' kinds.
struct TypeTable<'p, 'a, 'm> {
    p: &'p Program<'a>,
    m: &'p Metadata<'m>,
    table: (u64, u64),
}

impl TypeTable<'_, '_, '_> {
    /// The record of type table entry `index`, its kind and its data word.
    fn record(&self, index: i32) -> Option<(u64, u64, u32)> {
        let index = u64::try_from(index).ok().filter(|i| *i < self.table.0)?;
        let record = self.p.word_at(self.table.1.checked_add(index.checked_mul(self.p.word)?)?)?;
        let bits = self.p.u32_at(record.checked_add(self.p.word)?)?;
        Some((record, self.p.word_at(record)?, bits))
    }

    fn passed(&self, index: i32, depth: usize) -> Option<Passed> {
        if depth > 2 {
            return None;
        }
        let (_, data, bits) = self.record(index)?;
        // The type's by-reference flag: passed as a pointer, whatever the type is.
        if bits >> 30 & 1 == 1 {
            return Some(Passed::Letter('i'));
        }
        Some(match (bits >> 16) & 0xff {
            0x01 => Passed::Letter('v'),
            0x02..=0x09 => Passed::Letter('i'),
            0x0a | 0x0b => Passed::Letter('j'),
            0x0c => Passed::Letter('f'),
            0x0d => Passed::Letter('d'),
            // string, pointer, by-reference, class, type and method parameters, array, typed
            // reference, native integers, function pointer, object, vector, multi-dimensional array
            0x0e | 0x0f | 0x10 | 0x12 | 0x13 | 0x14 | 0x16 | 0x18 | 0x19 | 0x1b | 0x1c | 0x1d | 0x1e => Passed::Letter('i'),
            0x11 => {
                let definition = usize::try_from(data).ok()?;
                let (_, underlying) = self.m.type_value_records(definition)?;
                if underlying < 0 {
                    Passed::Structure
                } else {
                    // An enum travels as its underlying integer.
                    match self.passed(underlying, depth + 1)? {
                        Passed::Letter(l) if l != 'v' => Passed::Letter(l),
                        _ => return None,
                    }
                }
            }
            0x15 => {
                // A generic class is a structure when its definition's own type record is one.
                let definition = generic_definition(self.p, self.m.type_count() as u64, data)?;
                let (by_value, _) = self.m.type_value_records(definition)?;
                match (self.record(by_value)?.2 >> 16) & 0xff {
                    0x11 => Passed::Structure,
                    0x12 => Passed::Letter('i'),
                    _ => return None,
                }
            }
            _ => return None,
        })
    }

    /// The `dynCall_` name of a method: return letter, `this`, parameters, method info.
    fn signature(&self, method: usize, is_static: bool) -> Option<String> {
        let signature = self.m.method_signature(method)?;
        let mut out = String::new();
        let mut parameters = String::new();
        match self.passed(signature.return_type, 0)? {
            Passed::Letter(l) => out.push(l),
            Passed::Structure => {
                out.push('v');
                parameters.push('i');
            }
        }
        if !is_static {
            parameters.push('i');
        }
        for t in &signature.parameter_types {
            match self.passed(*t, 0)? {
                Passed::Letter('v') => return None,
                Passed::Letter(l) => parameters.push(l),
                Passed::Structure => parameters.push('i'),
            }
        }
        parameters.push('i');
        out.push_str(&parameters);
        Some(out)
    }
}

/// Resolve slots of a per-signature table build: see [`IndirectCheck`].
fn resolve_indirect(p: &Program<'_>, m: &Metadata<'_>, types: (u64, u64), slots: &mut [Slot]) -> IndirectCheck {
    let mut check = IndirectCheck::default();
    let Some(image) = p.wasm else { return check };
    let table = TypeTable { p, m, table: types };
    let mut resolved: Vec<(usize, u32, u32, u32)> = Vec::new();
    for (i, slot) in slots.iter().enumerate() {
        let Slot::Indirect { table_index: value } = *slot else { continue };
        check.with_slot += 1;
        let Some(method) = m.method(i) else { continue };
        let Some(letters) = table.signature(i, method.flags & 0x10 != 0) else { continue };
        check.derived += 1;
        let Some(call) = image.dynamic_calls.get(&format!("dynCall_{letters}")) else { continue };
        check.with_region += 1;
        // The derived signature as wasm value types; the call goes through the same.
        let (result, params) = letters.split_at(1);
        let want_params: Option<Vec<u8>> = params.chars().map(letter_value).collect();
        let want_results: Option<Vec<u8>> = result.chars().filter(|c| *c != 'v').map(letter_value).collect();
        let (Some(want_params), Some(want_results)) = (want_params, want_results) else { continue };
        if image.type_values(call.call_type) != Some((&want_params[..], &want_results[..])) || value > call.mask {
            continue;
        }
        let Some(table_index) = call.base.checked_add(value) else { continue };
        let Some(function) = image.function_index(u64::from(table_index)).filter(|f| image.is_defined(*f)) else { continue };
        if image.signature_values(function) == Some((&want_params[..], &want_results[..])) {
            check.matched += 1;
            resolved.push((i, value, table_index, function));
        }
    }
    let distinct: HashSet<u32> = resolved.iter().map(|r| r.3).collect();
    check.distinct_functions = distinct.len();
    // Nearly all derivable methods have to agree: a wrong derivation or table layout would not.
    let share = |a: usize, b: usize| b > 0 && a * 100 >= b * 99;
    check.accepted = share(check.matched, check.with_region) && share(check.with_region, check.derived);
    check.note = if check.with_slot == 0 {
        "no method has a per-signature slot".into()
    } else if check.accepted {
        "slots resolved through each signature's dynCall_ export; a method whose derived signature found no export or no equal function keeps wasm_indirect"
            .into()
    } else {
        format!(
            "the derived signatures don't agree with the functions closely enough ({} methods with a slot, {} derivable, {} with a dynCall_ export of that signature, {} with an equal function), so no slot is resolved",
            check.with_slot, check.derived, check.with_region, check.matched
        )
    };
    if check.accepted {
        for (i, value, table_index, function_index) in resolved {
            if let Some(slot) = slots.get_mut(i) {
                *slot = Slot::SignatureFunction { value, table_index, function_index };
            }
        }
    }
    check
}

/// What a slot's value means.
fn classify(p: &Program<'_>, value: u64) -> Slot {
    if value == 0 {
        Slot::NoBody
    } else if let Some(image) = p.wasm {
        if image.per_signature_tables {
            return match u32::try_from(value) {
                Ok(table_index) if (value as usize) < image.table.len() => Slot::Indirect { table_index },
                _ => Slot::OutsideCode(value),
            };
        }
        match image.function_index(value).filter(|f| image.is_defined(*f)) {
            Some(function_index) => Slot::Function { table_index: value as u32, function_index },
            None => Slot::OutsideCode(value),
        }
    } else if p.is_code(value) {
        Slot::Address(value)
    } else {
        Slot::OutsideCode(value)
    }
}

fn method_slots(p: &Program<'_>, m: &Metadata<'_>, table: &ModuleTable, types: usize, images: usize, methods: usize) -> Result<Vec<Slot>, LinkError> {
    // Which assembly holds each type.
    let mut type_image: Vec<Option<usize>> = vec![None; types];
    for i in 0..images {
        let Some(image) = m.image(i) else { continue };
        let start = image.type_start as usize;
        for t in start..start.saturating_add(image.type_count as usize).min(types) {
            if let Some(slot) = type_image.get_mut(t) {
                slot.get_or_insert(i);
            }
        }
    }
    let mut out = Vec::with_capacity(methods);
    for i in 0..methods {
        let Some(method) = m.method(i) else {
            out.push(Slot::Unlisted("its metadata record can't be read"));
            continue;
        };
        let image = usize::try_from(method.type_index).ok().and_then(|t| type_image.get(t).copied().flatten());
        let Some(module) = image.and_then(|i| table.modules.get(i)) else {
            out.push(Slot::Unlisted("its declaring type is in no assembly"));
            continue;
        };
        let row = method.token & 0x00ff_ffff;
        if method.token >> 24 != 0x06 || row == 0 {
            out.push(Slot::Unlisted("its token isn't a method row"));
            continue;
        }
        let slot = u64::from(row - 1);
        if slot >= u64::from(module.count) {
            out.push(Slot::Unlisted("its row is past the end of its assembly's address table"));
            continue;
        }
        out.push(match module.pointers.checked_add(slot * p.word).and_then(|at| p.word_at(at)) {
            Some(value) => classify(p, value),
            None => Slot::Unlisted("its address table lies outside the program's contents"),
        });
    }
    Ok(out)
}

/// A `(generic method index, method pointer index)` row.
type TableRow = (i32, i32);

/// The generic method table's rows, for the row size the checks allow.
fn generic_rows(p: &Program<'_>, reg: &Registration, version: i32) -> Result<Vec<TableRow>, String> {
    let (count, at) = reg.table;
    let specs = reg.specs.0;
    let sizes: &[u64] = match version {
        27 | 24 => &[16, 12],
        _ => &[16],
    };
    let mut fitting = Vec::new();
    for size in sizes {
        let mut rows = Vec::with_capacity(count.min(1 << 16) as usize);
        let mut ok = true;
        for i in 0..count {
            let row = i.checked_mul(*size).and_then(|o| at.checked_add(o)).and_then(|row_at| Some((p.i32_at(row_at)?, p.i32_at(row_at.checked_add(4)?)?)));
            match row {
                Some((spec, pointer)) if u64::try_from(spec).is_ok_and(|s| s < specs) && (-1..1 << 24).contains(&pointer) => rows.push((spec, pointer)),
                _ => {
                    ok = false;
                    break;
                }
            }
        }
        if ok {
            fitting.push(rows);
        }
    }
    match fitting.len() {
        0 => Err("the generic method table doesn't have the shape of any layout known for this version".into()),
        1 => Ok(fitting.remove(0)),
        _ => {
            // 12- and 16-byte rows both read as plausible: only an identical result is safe.
            let first = fitting.remove(0);
            if fitting.iter().all(|r| *r == first) {
                Ok(first)
            } else {
                Err("the generic method table reads two ways (12- and 16-byte rows) and which is meant can't be told".into())
            }
        }
    }
}

/// Most type records visited to name one generic instance's arguments, so a hostile or cyclic
/// structure can't make naming run long.
const MAX_NAMING_STEPS: usize = 4096;

/// The type definition a generic class record names. Its first word is either the definition's
/// index or a pointer to a class or value type record that holds the index; when both readings
/// are possible and differ, nothing is claimed.
fn generic_definition(p: &Program<'_>, types: u64, class: u64) -> Option<usize> {
    let first = p.word_at(class)?;
    let below = |i: u64| usize::try_from(i).ok().filter(|_| i < types);
    let by_index = below(first);
    let by_record = p
        .is_mapped(first)
        .then(|| {
            let kind = (p.u32_at(first.checked_add(p.word)?)? >> 16) & 0xff;
            matches!(kind, 0x11 | 0x12).then(|| below(p.word_at(first)?)).flatten()
        })
        .flatten();
    match (by_index, by_record) {
        (Some(a), Some(b)) if a != b => None,
        (a, b) => a.or(b),
    }
}

struct TypeNames<'p, 'a, 'm> {
    p: &'p Program<'a>,
    m: &'p Metadata<'m>,
    types: u64,
    /// Names of records that were fully named (a name cut short by the depth or step limit isn't kept).
    cache: HashMap<u64, (String, bool)>,
    /// Records being named right now (a generic class that lists itself as an argument).
    visiting: HashSet<u64>,
    steps: usize,
}

impl TypeNames<'_, '_, '_> {
    /// A type record's name, and whether it could be named.
    fn name(&mut self, record: u64, depth: usize) -> (String, bool) {
        if let Some(hit) = self.cache.get(&record) {
            return hit.clone();
        }
        if depth > MAX_TYPE_DEPTH || self.steps >= MAX_NAMING_STEPS || !self.visiting.insert(record) {
            return ("?".to_string(), false);
        }
        self.steps += 1;
        let named = self.name_uncached(record, depth);
        self.visiting.remove(&record);
        // A name that couldn't be given may only have hit a limit that a shallower visit wouldn't.
        if named.1 {
            self.cache.insert(record, named.clone());
        }
        named
    }

    fn name_uncached(&mut self, record: u64, depth: usize) -> (String, bool) {
        let unknown = || ("?".to_string(), false);
        let (Some(data), Some(bits)) = (self.p.word_at(record), record.checked_add(self.p.word).and_then(|at| self.p.u32_at(at))) else { return unknown() };
        let kind = (bits >> 16) & 0xff;
        let primitive = match kind {
            0x01 => "void",
            0x02 => "bool",
            0x03 => "char",
            0x04 => "sbyte",
            0x05 => "byte",
            0x06 => "short",
            0x07 => "ushort",
            0x08 => "int",
            0x09 => "uint",
            0x0a => "long",
            0x0b => "ulong",
            0x0c => "float",
            0x0d => "double",
            0x0e => "string",
            0x18 => "IntPtr",
            0x19 => "UIntPtr",
            0x1c => "object",
            _ => "",
        };
        if !primitive.is_empty() {
            return (primitive.to_string(), true);
        }
        match kind {
            // A value type or a class: the data is the index of its type definition.
            0x11 | 0x12 => match usize::try_from(data).ok().filter(|i| (*i as u64) < self.types).and_then(|i| self.m.type_def(i)) {
                Some(t) => (t.full_name(), true),
                None => unknown(),
            },
            0x13 => (format!("!{data}"), true),
            0x1e => (format!("!!{data}"), true),
            0x0f | 0x1d if depth < MAX_TYPE_DEPTH => {
                let (inner, ok) = self.name(data, depth + 1);
                (format!("{inner}{}", if kind == 0x1d { "[]" } else { "*" }), ok)
            }
            // A generic class: the data points at its record, which names the type definition and
            // the instance that lists the type arguments (itself possibly nested).
            0x15 => self.generic_class(data, depth).unwrap_or_else(unknown),
            _ => unknown(),
        }
    }

    /// `Namespace.Type<arguments>` for the generic class record at `class`.
    ///
    /// The record is the type definition (see [`generic_definition`]) followed by the class
    /// instance pointer and the method instance pointer, then a cached class pointer.
    fn generic_class(&mut self, class: u64, depth: usize) -> Option<(String, bool)> {
        let w = self.p.word;
        let owner = self.m.type_def(generic_definition(self.p, self.types, class)?)?.full_name();
        let inst = self.p.word_at(class.checked_add(w)?)?;
        let (arguments, all) = self.inst_names(inst, depth + 1)?;
        if arguments.is_empty() {
            return None;
        }
        Some((format!("{owner}<{}>", arguments.join(",")), all))
    }

    /// The names of the type arguments of the generic instance record at `inst`.
    fn inst_names(&mut self, inst: u64, depth: usize) -> Option<(Vec<String>, bool)> {
        let argc = self.p.u32_at(inst)?;
        let argv = self.p.word_at(inst.checked_add(self.p.word)?)?;
        if argc > MAX_ARGS {
            return None;
        }
        let (mut out, mut all) = (Vec::new(), true);
        for k in 0..u64::from(argc) {
            let (name, ok) = match self.p.word_at(argv.checked_add(k * self.p.word)?) {
                Some(record) => self.name(record, depth),
                None => ("?".to_string(), false),
            };
            all &= ok;
            out.push(name);
        }
        Some((out, all))
    }

    /// The names of a generic instance's type arguments (`index` into the instance table).
    fn args(&mut self, reg: &Registration, index: i32) -> Option<(Vec<String>, bool)> {
        let index = u64::try_from(index).ok().filter(|i| *i < reg.insts.0)?;
        let inst = self.p.word_at(reg.insts.1.checked_add(index * self.p.word)?)?;
        self.steps = 0;
        self.inst_names(inst, 0)
    }
}

/// The generic instances, and where the table of their addresses was found.
fn generic_instances(
    p: &Program<'_>,
    m: &Metadata<'_>,
    reg: &Registration,
    modules_count_at: Option<u64>,
    version: i32,
) -> Result<(Vec<GenericInstance>, Option<u64>), String> {
    let modules_count_at = modules_count_at
        .ok_or("the module table was found without its count, so the code registration that holds the table of generic method addresses can't be located")?;
    let rows = generic_rows(p, reg, version)?;
    let needed = rows.iter().map(|r| i64::from(r.1) + 1).max().unwrap_or(0).max(0) as u64;
    // The addresses table is a count and a pointer 0x50 or 0x58 before the module count (the later
    // layout has one more pointer between them), 0x68 for version 39; only one of them reads as an
    // address table.
    let mut found = Vec::new();
    let backs: &[u64] = match (p.word, version) {
        // Measured on WebAssembly builds: version 24 has 0x30 bytes between the pair and the module
        // count (0x34 in later 24.x builds, which add the adjustor thunk word and a fourth word to
        // the generic method table's rows), versions 29 and 39 have 0x34 (the adjustor thunk word). Versions 27 and 31 weren't
        // measured: no build of them had its registration in its data.
        (4, 24) => &[0x30, 0x34],
        (4, 29 | 39) => &[0x34],
        (4, _) => {
            return Err(format!(
                "the code registration of a WebAssembly program with metadata version {version} wasn't measured (no build of that version had its registration in its data), so the table of generic method addresses isn't looked for"
            ));
        }
        (_, 39) => &[0x68],
        _ => &[0x50, 0x58],
    };
    for back in backs.iter().copied() {
        let Some(at) = modules_count_at.checked_sub(back) else { continue };
        let Some((count, ptr)) = pair(p, at) else { continue };
        if count < needed || count == 0 {
            continue;
        }
        let all_fit = (0..count.min(1 << 20)).all(|k| ptr.checked_add(k * p.word).and_then(|a| p.word_at(a)).is_some_and(|v| v == 0 || p.is_code(v)));
        if all_fit {
            found.push((at, count, ptr));
        }
    }
    let pointers = match found.as_slice() {
        [one] => Some(*one),
        [] => None,
        _ => return Err("the table of generic method addresses reads two ways and which is meant can't be told".into()),
    };
    let mut names = TypeNames { p, m, types: m.type_count() as u64, cache: HashMap::new(), visiting: HashSet::new(), steps: 0 };
    let mut out = Vec::with_capacity(rows.len());
    for (i, (spec, pointer)) in rows.iter().enumerate() {
        let spec_at = reg.specs.1.checked_add(u64::try_from(*spec).unwrap_or(0) * 12);
        let fields = spec_at.and_then(|at| Some((p.i32_at(at)?, p.i32_at(at.checked_add(4)?)?, p.i32_at(at.checked_add(8)?)?)));
        let Some((method_index, class_inst, method_inst)) = fields else {
            out.push(GenericInstance {
                index: i,
                method_spec: *spec,
                method_index: -1,
                name: "?".into(),
                class_arguments: Vec::new(),
                method_arguments: Vec::new(),
                arguments_resolved: false,
                slot: Slot::Unlisted("its method spec can't be read"),
            });
            continue;
        };
        let mut arguments = |inst: i32| if inst < 0 { (Vec::new(), true) } else { names.args(reg, inst).unwrap_or_default() };
        let (class_arguments, class_ok) = arguments(class_inst);
        let (method_arguments, method_ok) = arguments(method_inst);
        // An instance index that can't be read leaves its arguments unnamed, and says so.
        let arguments_resolved = class_ok && method_ok;
        let (owner, name) = match usize::try_from(method_index).ok().and_then(|k| m.method(k)) {
            Some(method) => (usize::try_from(method.type_index).ok().and_then(|t| m.type_def(t)).map(|t| t.full_name()).unwrap_or_default(), method.name),
            None => (String::new(), "?".to_string()),
        };
        let join = |a: &[String]| if a.is_empty() { String::new() } else { format!("<{}>", a.join(",")) };
        let full = format!("{owner}{}::{name}{}", join(&class_arguments), join(&method_arguments));
        let slot = match (pointers, *pointer) {
            (_, k) if k < 0 => Slot::Unlisted("the generic method table gives it no address slot"),
            (None, _) => Slot::Unlisted("the table of generic method addresses wasn't found"),
            (Some((_, count, ptr)), k) => {
                let k = u64::try_from(k).unwrap_or(u64::MAX);
                if k >= count {
                    Slot::Unlisted("its address slot is past the end of the table")
                } else {
                    match ptr.checked_add(k * p.word).and_then(|a| p.word_at(a)) {
                        Some(v) => classify(p, v),
                        None => Slot::Unlisted("its address table lies outside the program's contents"),
                    }
                }
            }
        };
        out.push(GenericInstance { index: i, method_spec: *spec, method_index, name: full, class_arguments, method_arguments, arguments_resolved, slot });
    }
    Ok((out, pointers.map(|f| f.0)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::il2cpp::{self, Reading};
    use craft_anything_testkit::games::{
        GenericArgument, Il2cppProgramSample, Il2cppSample, Il2cppWasmSample, il2cpp_elf, il2cpp_macho, il2cpp_metadata, il2cpp_wasm,
    };

    fn metadata(version: i32) -> Vec<u8> {
        let (header_size, type_size) = match version {
            24 => (264, 92),
            39 => (380, 82),
            _ => (256, 88),
        };
        il2cpp_metadata(&Il2cppSample { version, header_size, type_size, method_size: 32 })
    }

    fn run(version: i32, program: &[u8]) -> Result<Link, LinkError> {
        let data = metadata(version);
        let Reading::Readable(m) = il2cpp::read(&data) else { panic!("fixture reads") };
        link(&m, program, &|| false)
    }

    fn address(slot: Slot) -> u64 {
        match slot {
            Slot::Address(a) => a,
            other => panic!("not an address: {other:?}"),
        }
    }

    #[test]
    fn methods_get_their_own_addresses_and_a_zero_slot_is_no_body() {
        let prog = il2cpp_elf(&Il2cppProgramSample::default());
        let link = run(29, &prog.bytes).unwrap();
        assert_eq!(link.format, "ELF");
        assert_eq!(link.methods.len(), 4);
        assert_eq!(address(link.methods[0]), prog.first);
        assert_eq!(address(link.methods[1]), prog.shared);
        // Player.Update has a zero slot: it stays in the list, with no body.
        assert_eq!(link.methods[2], Slot::NoBody);
        // Shared addresses keep every method.
        assert_eq!(link.methods[3], link.methods[1]);
        assert_ne!(link.methods[0], link.methods[1]);
    }

    #[test]
    fn a_relocated_module_pointer_reads_the_same_as_a_stored_one() {
        let plain = run(29, &il2cpp_elf(&Il2cppProgramSample::default()).bytes).unwrap();
        let relocated = run(29, &il2cpp_elf(&Il2cppProgramSample { relocated: true, ..Default::default() }).bytes).unwrap();
        assert_eq!(plain.methods, relocated.methods);
        assert_eq!(plain.modules_at, relocated.modules_at);
    }

    #[test]
    fn generic_instances_name_their_arguments_and_find_addresses() {
        for adjustor in [true, false] {
            let prog = il2cpp_elf(&Il2cppProgramSample { adjustor, ..Default::default() });
            let link = run(29, &prog.bytes).unwrap();
            assert!(link.metadata_registration_at.is_some() && link.generic_pointers_at.is_some(), "adjustor {adjustor}");
            let rows = link.generic.unwrap();
            let names: Vec<&str> = rows.iter().map(|r| r.name.as_str()).collect();
            assert_eq!(names, ["Game.Player::Update<int>", "Game.Player::TakeDamage<Game.Player>", "Game.Enemy<string[]>::Update"]);
            assert!(rows.iter().all(|r| r.arguments_resolved));
            assert_eq!(address(rows[0].slot), prog.generic_first);
            assert_eq!(rows[1].slot, Slot::NoBody);
            assert_eq!(address(rows[2].slot), prog.generic_second);
            assert_eq!(rows[2].method_index, 0);
        }
    }

    #[test]
    fn without_a_metadata_registration_methods_still_link_and_generics_say_why_not() {
        let prog = il2cpp_elf(&Il2cppProgramSample { generic: false, ..Default::default() });
        let link = run(29, &prog.bytes).unwrap();
        assert_eq!(address(link.methods[0]), prog.first);
        assert!(link.generic.unwrap_err().contains("no metadata registration"));
    }

    #[test]
    fn version_24_links_addresses_and_says_why_generics_are_not_read() {
        let prog = il2cpp_elf(&Il2cppProgramSample::default());
        let link = run(24, &prog.bytes).unwrap();
        assert_eq!(address(link.methods[0]), prog.first);
        assert!(link.generic.unwrap_err().contains("version 24"));
    }

    fn names(link: Link) -> Vec<String> {
        link.generic.unwrap().into_iter().map(|r| r.name).collect()
    }

    #[test]
    fn version_39_finds_its_generic_addresses_where_its_registration_keeps_them() {
        let plain = il2cpp_elf(&Il2cppProgramSample::default());
        let later = il2cpp_elf(&Il2cppProgramSample { later_registration: true, ..Default::default() });
        let reference = names(run(29, &plain.bytes).unwrap());
        let link = run(39, &later.bytes).unwrap();
        assert!(link.generic_pointers_at.is_some());
        let rows = link.generic.unwrap();
        assert_eq!(rows.iter().map(|r| r.name.clone()).collect::<Vec<_>>(), reference);
        assert_eq!(address(rows[0].slot), later.generic_first);
        assert_eq!(rows[1].slot, Slot::NoBody);
        assert_eq!(address(rows[2].slot), later.generic_second);
        // A version's table isn't looked for where another version keeps it: the instances still
        // list, but their addresses say the table wasn't found.
        for (version, prog) in [(39, &plain), (29, &later)] {
            let link = run(version, &prog.bytes).unwrap();
            assert!(link.generic_pointers_at.is_none(), "version {version}");
            let rows = link.generic.unwrap();
            assert!(rows.iter().all(|r| matches!(r.slot, Slot::Unlisted(why) if why.contains("wasn't found"))), "version {version}");
        }
    }

    #[test]
    fn packed_relocations_are_decoded_and_counted_without_changing_the_link() {
        let plain = run(29, &il2cpp_elf(&Il2cppProgramSample::default()).bytes).unwrap();
        let packed = run(29, &il2cpp_elf(&Il2cppProgramSample { packed: true, ..Default::default() }).bytes).unwrap();
        assert_eq!(plain.methods, packed.methods);
        assert_eq!(plain.modules_at, packed.modules_at);
        assert_eq!((plain.relocations.packed, plain.relocations.relative), (0, 0));
        // Every pointer of the data is listed: more than the handful in one bitmap word.
        assert!(packed.relocations.packed > 20, "{:?}", packed.relocations);
    }

    #[test]
    fn packed_relocation_words_list_addresses_and_bitmaps() {
        // An address, a bitmap marking the words 0 and 2 after it, then a bitmap marking the word 1 of the next 63.
        let got = packed_addresses([0x1000u64, 1 | 1 << 1 | 1 << 3, 1 | 1 << 2].into_iter(), 100).unwrap();
        assert_eq!(got, [0x1000, 0x1008, 0x1018, 0x1008 + 63 * 8 + 8]);
        assert!(packed_addresses([1u64 | 1 << 1].into_iter(), 100).is_err(), "a bitmap needs an address first");
        assert!(packed_addresses([0x1000u64, u64::MAX].into_iter(), 10).is_err(), "the limit is enforced");
        assert!(packed_addresses([u64::MAX - 1, 1 | 1 << 1].into_iter(), 100).is_err(), "nothing follows an address at the end of the address space");
    }

    #[test]
    fn chained_fixups_decode_to_the_same_link_in_every_supported_format() {
        let elf = run(29, &il2cpp_elf(&Il2cppProgramSample::default()).bytes).unwrap();
        let elf_names = names(run(29, &il2cpp_elf(&Il2cppProgramSample::default()).bytes).unwrap());
        for format in [2u16, 6, 1, 9] {
            let prog = il2cpp_macho(&Il2cppProgramSample::default(), format);
            let link = run(29, &prog.bytes).unwrap();
            assert_eq!(link.format, "Mach-O");
            assert!(link.relocations.chained_rebases > 20 && link.relocations.chained_binds == 0, "format {format}: {:?}", link.relocations);
            assert_eq!(address(link.methods[0]), prog.first, "format {format}");
            assert_eq!(address(link.methods[1]), prog.shared);
            assert_eq!(link.methods[2], Slot::NoBody);
            // The same structures give the same shape wherever the image sits.
            assert_eq!(link.methods.len(), elf.methods.len());
            let rows = link.generic.unwrap();
            assert_eq!(rows.iter().map(|r| r.name.clone()).collect::<Vec<_>>(), elf_names, "format {format}");
            assert_eq!(address(rows[0].slot), prog.generic_first);
        }
    }

    #[test]
    fn a_bind_reads_as_not_mapped_and_unknown_pointer_formats_are_refused_by_name() {
        let bound = il2cpp_macho(&Il2cppProgramSample { bind_module_table: true, ..Default::default() }, 2);
        match run(29, &bound.bytes) {
            Err(LinkError::Failed(why)) => assert!(why.contains("no code generation module table"), "{why}"),
            other => panic!("{other:?}"),
        }
        for format in [3u16, 4, 5, 7, 8, 10, 11, 12] {
            match run(29, &il2cpp_macho(&Il2cppProgramSample::default(), format).bytes) {
                Err(LinkError::Failed(why)) => assert!(why.contains(&format!("pointer format {format};")), "{why}"),
                other => panic!("format {format}: {other:?}"),
            }
        }
    }

    #[test]
    fn a_program_of_another_game_is_refused() {
        let other = il2cpp_elf(&Il2cppProgramSample { module_names: ["mscorlib.dll", "Other.dll"], ..Default::default() });
        match run(29, &other.bytes) {
            Err(LinkError::Failed(why)) => assert!(why.contains("no code generation module table"), "{why}"),
            other => panic!("{other:?}"),
        }
        match run(29, b"not a program at all") {
            Err(LinkError::Failed(why)) => assert!(why.contains("PE, ELF or Mach-O")),
            other => panic!("{other:?}"),
        }
    }

    fn function(slot: Slot) -> (u32, u32) {
        match slot {
            Slot::Function { table_index, function_index } => (table_index, function_index),
            other => panic!("not a function: {other:?}"),
        }
    }

    #[test]
    fn a_wasm_method_slot_is_a_table_index_resolved_to_a_defined_function() {
        let prog = il2cpp_wasm(&Il2cppWasmSample::default());
        let link = run(29, &prog.bytes).unwrap();
        assert_eq!((link.format, link.pointer_bytes), ("WebAssembly", 4));
        assert_eq!(link.methods.len(), 4);
        assert_eq!(function(link.methods[0]), (prog.first, prog.function_of[0]));
        assert_eq!(function(link.methods[1]), (prog.shared, prog.function_of[1]));
        assert_eq!(link.methods[2], Slot::NoBody);
        assert_eq!(link.methods[3], link.methods[1]);
        // The module's name section names the functions.
        assert_eq!(link.function_name(prog.function_of[0]), Some(prog.names[0]));
        let plain = run(29, &il2cpp_wasm(&Il2cppWasmSample { names: false, ..Default::default() }).bytes).unwrap();
        assert_eq!(plain.methods, link.methods);
        assert_eq!(plain.function_name(prog.function_of[0]), None);
        assert!(link.signatures.is_some_and(|s| s.checked == 3));
    }

    #[test]
    fn a_wasm_generic_instance_resolves_like_a_method() {
        let prog = il2cpp_wasm(&Il2cppWasmSample::default());
        let link = run(29, &prog.bytes).unwrap();
        let native = names(run(29, &il2cpp_elf(&Il2cppProgramSample::default()).bytes).unwrap());
        let rows = link.generic.unwrap();
        // Pointers of 4 bytes read the same names as pointers of 8.
        assert_eq!(rows.iter().map(|r| r.name.clone()).collect::<Vec<_>>(), native);
        assert_eq!(function(rows[0].slot), (prog.generic_first, prog.function_of[2]));
        assert_eq!(rows[1].slot, Slot::NoBody);
        assert_eq!(function(rows[2].slot), (prog.generic_second, prog.function_of[3]));
        // Version 24's smaller code registration (no adjustor word) and its measured place.
        let old = il2cpp_wasm(&Il2cppWasmSample { adjustor_word: false, ..Default::default() });
        let rows = run(24, &old.bytes).unwrap().generic.unwrap();
        assert_eq!(function(rows[0].slot).0, old.generic_first);
        // A version whose registration wasn't measured in a wasm build is refused with a reason.
        let why = run(27, &prog.bytes).unwrap().generic.unwrap_err();
        assert!(why.contains("wasn't measured"), "{why}");
    }

    #[test]
    fn a_wasm_module_without_its_registrations_in_data_still_links_its_methods() {
        let prog = il2cpp_wasm(&Il2cppWasmSample { registrations: false, ..Default::default() });
        let link = run(29, &prog.bytes).unwrap();
        assert_eq!(function(link.methods[0]).0, prog.first);
        assert_eq!(link.modules_count_at, None);
        assert!(link.generic.unwrap_err().contains("start"));
    }

    #[test]
    fn the_older_toolchains_per_signature_tables_give_a_body_but_no_function() {
        let prog = il2cpp_wasm(&Il2cppWasmSample { per_signature_tables: true, ..Default::default() });
        let link = run(24, &prog.bytes).unwrap();
        assert_eq!(link.methods[0], Slot::Indirect { table_index: prog.first });
        assert_eq!(link.methods[2], Slot::NoBody);
        assert!(link.wasm.is_some_and(|w| w.per_signature_tables));
    }

    #[test]
    fn a_wasm_slot_that_no_defined_function_answers_to_is_outside_code() {
        let prog = il2cpp_wasm(&Il2cppWasmSample::default());
        // The method address array reads: Enemy.Update, shared, none, shared. Point the first at an
        // imported function's table index and the third past the end of the table.
        let words = |a: u32, b: u32, c: u32, d: u32| [a, b, c, d].iter().flat_map(|v| v.to_le_bytes()).collect::<Vec<u8>>();
        let (from, to) = (words(prog.first, prog.shared, 0, prog.shared), words(prog.imported, prog.shared, 99_999, prog.shared));
        let at = prog.bytes.windows(16).position(|w| w == from.as_slice()).unwrap();
        let mut bytes = prog.bytes.clone();
        bytes[at..at + 16].copy_from_slice(&to);
        let link = run(29, &bytes).unwrap();
        assert_eq!(link.methods[0], Slot::OutsideCode(u64::from(prog.imported)));
        assert_eq!(link.methods[2], Slot::OutsideCode(99_999));
        assert_eq!(function(link.methods[1]).0, prog.shared);
    }

    #[test]
    fn a_wasm_program_of_another_game_is_refused() {
        let other = il2cpp_wasm(&Il2cppWasmSample { module_names: ["mscorlib.dll", "Other.dll"], ..Default::default() });
        assert!(matches!(run(29, &other.bytes), Err(LinkError::Failed(why)) if why.contains("module table")));
    }

    fn nested_names(link: Link) -> (String, bool) {
        let row = link.generic.unwrap().remove(2);
        (row.name, row.arguments_resolved)
    }

    #[test]
    fn a_generic_argument_that_is_itself_a_generic_instance_is_named_inside_its_argument_list() {
        let native = |argument| run(29, &il2cpp_elf(&Il2cppProgramSample { generic_argument: argument, ..Default::default() }).bytes).unwrap();
        let wasm = |argument| run(29, &il2cpp_wasm(&Il2cppWasmSample { generic_argument: argument, ..Default::default() }).bytes).unwrap();
        for (name, resolved) in [nested_names(native(GenericArgument::Nested)), nested_names(wasm(GenericArgument::Nested))] {
            assert!(resolved, "{name}");
            assert!(name.contains("<Game.Player<int>>"), "{name}");
        }
        // The plain array argument is unchanged.
        assert!(nested_names(native(GenericArgument::Array)).0.contains("<string[]>"));
    }

    #[test]
    fn a_generic_argument_that_lists_itself_is_left_unnamed_instead_of_looping() {
        let native = run(29, &il2cpp_elf(&Il2cppProgramSample { generic_argument: GenericArgument::Cyclic, ..Default::default() }).bytes).unwrap();
        let wasm = run(29, &il2cpp_wasm(&Il2cppWasmSample { generic_argument: GenericArgument::Cyclic, ..Default::default() }).bytes).unwrap();
        for link in [native, wasm] {
            let (name, resolved) = nested_names(link);
            assert!(!resolved && name.contains('?'), "{name}");
        }
    }

    fn per_signature(edit: impl FnOnce(&mut Vec<u8>)) -> Link {
        let mut prog = il2cpp_wasm(&Il2cppWasmSample { per_signature_tables: true, signature_regions: true, ..Default::default() }).bytes;
        edit(&mut prog);
        run(24, &prog).unwrap()
    }

    #[test]
    fn per_signature_slots_resolve_through_the_signature_of_each_method() {
        let prog = il2cpp_wasm(&Il2cppWasmSample { per_signature_tables: true, signature_regions: true, ..Default::default() });
        let link = per_signature(|_| {});
        let check = link.indirect.clone().unwrap();
        assert!(check.accepted && check.matched == 3 && check.derived == 3, "{check:?}");
        // Methods 0, 1 (which returns a structure: a hidden first pointer) and 3 (two parameters)
        // each land in their own signature's part of the table, though 1 and 3 share a slot value.
        for (method, (value, table_index, function_index)) in [0usize, 1, 3].into_iter().zip(prog.signature_functions) {
            assert_eq!(link.methods[method], Slot::SignatureFunction { value, table_index, function_index });
        }
        assert_ne!(link.methods[1], link.methods[3]);
        assert_eq!(link.methods[2], Slot::NoBody);
        // The resolved function's own types are what the signature check counts.
        assert!(link.signatures.is_some_and(|s| s.checked == 3 && s.other == 0));
    }

    #[test]
    fn per_signature_slots_stay_unresolved_when_the_functions_do_not_agree_with_the_signatures() {
        // Table entry 5 (method 0's) names a function of another type: one of three methods
        // disagrees, which is too many to trust the derivation, so none is resolved.
        let table = [0u8, 0, 0, 0, 0, 1, 0, 0, 0, 0, 2, 0, 0, 0, 3, 0];
        let link = per_signature(|bytes| {
            let at = bytes.windows(16).position(|w| w == table).unwrap();
            bytes[at + 5] = 3;
        });
        let check = link.indirect.clone().unwrap();
        assert!(!check.accepted && check.matched == 2 && !check.note.is_empty(), "{check:?}");
        assert!(matches!(link.methods[0], Slot::Indirect { .. }) && matches!(link.methods[3], Slot::Indirect { .. }));
        // A dynCall_ whose body isn't the shape the toolchain emits names no part of the table.
        let link = per_signature(|bytes| {
            let at = bytes.windows(4).position(|w| w == [0x41, 3, 0x71, 0x41]).unwrap();
            bytes[at + 2] = 0x72;
        });
        let check = link.indirect.unwrap();
        assert!(check.with_region < check.derived && !check.accepted, "{check:?}");
    }

    #[test]
    fn every_cut_short_and_damaged_wasm_program_is_handled() {
        let regions = il2cpp_wasm(&Il2cppWasmSample { per_signature_tables: true, signature_regions: true, ..Default::default() }).bytes;
        for good in [il2cpp_wasm(&Il2cppWasmSample::default()).bytes, regions] {
            for n in 0..good.len() {
                if let Ok(l) = run(24, &good[..n]) {
                    assert_eq!(l.methods.len(), 4);
                }
            }
            for at in 0..good.len() {
                for value in [0u8, 0xff, 0x80, 0x7f] {
                    let mut data = good.clone();
                    data[at] = value;
                    let _ = run(24, &data);
                    let _ = run(29, &data);
                }
            }
        }
    }

    fn sweep_programs() -> Vec<Vec<u8>> {
        vec![
            il2cpp_elf(&Il2cppProgramSample::default()).bytes,
            il2cpp_elf(&Il2cppProgramSample { packed: true, ..Default::default() }).bytes,
            il2cpp_macho(&Il2cppProgramSample::default(), 2).bytes,
            il2cpp_macho(&Il2cppProgramSample::default(), 1).bytes,
        ]
    }

    #[test]
    fn every_cut_short_program_is_handled() {
        let mut programs = sweep_programs();
        programs.push(il2cpp_elf(&Il2cppProgramSample { relocated: true, ..Default::default() }).bytes);
        for prog in programs {
            for n in 0..prog.len() {
                if let Ok(l) = run(29, &prog[..n]) {
                    // A cut that still holds the tables is fine; it must not invent more methods.
                    assert_eq!(l.methods.len(), 4);
                }
            }
        }
    }

    #[test]
    fn hostile_words_in_the_program_do_not_panic() {
        // Every word of the first 1.5 KiB (headers, load commands, chained fixups and relocation
        // tables included) and of the last 0.5 KiB set to values that are huge, negative or zero.
        for bytes in sweep_programs() {
            let tail = bytes.len().saturating_sub(0x200);
            for at in (0..bytes.len().min(0x600)).chain(tail..bytes.len()).step_by(4) {
                for value in [u32::MAX, 0x8000_0000, 0x7fff_ffff, 0xffff, 0] {
                    let mut data = bytes.clone();
                    if let Some(slot) = data.get_mut(at..at + 4) {
                        slot.copy_from_slice(&value.to_le_bytes());
                    }
                    let _ = run(29, &data);
                }
            }
        }
    }
}
