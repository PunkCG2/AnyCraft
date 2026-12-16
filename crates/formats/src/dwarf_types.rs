//! DWARF type entries and global data objects: struct, class, union, enum, base, typedef,
//! pointer, reference, const, volatile, array and subroutine types with their members,
//! enumerators and array bounds, plus variables whose location is one fixed address.
//!
//! This is the reader; [`crate::dwarf_type_layout`] turns what it keeps into layouts, spellings
//! and C declarations. Written from the DWARF 2 to 5 specification and the `gimli` reader API.
//! The walk is flat and linear: it keeps DIE offsets, never follows a reference while reading, so a
//! cycle through pointers cannot loop here. Every count is capped and each cap that is hit is
//! reported. Type units (`.debug_types` in DWARF 4, `DW_UT_type` units in DWARF 5) are read and a
//! `DW_FORM_ref_sig8` reference is resolved by signature once every unit has been read; entries in
//! `.debug_types` are given offsets from [`TYPES_BASE`] so they cannot collide with `.debug_info`
//! ones. Split DWARF is followed when the caller gives the `.dwo` or `.dwp` files
//! ([`Companions::split`]): a skeleton unit in the main file names its split file and DWO id, and
//! the matching unit is read with offsets from [`SPLIT_BASE`]. A supplementary file
//! ([`Companions::sup`]) answers `DW_FORM_ref_sup` and `DW_FORM_strp_sup` references, with offsets
//! from [`SUP_BASE`]. Static data members, member functions, nested types and virtual bases of a
//! record are kept apart from its layout fields in [`Die::extras`]. Function-local variables and
//! parameters are kept only when [`Limits::locals`] asks, in [`DwarfTypes::locals`], apart from the
//! globals, each with a readable location ([`crate::dwarf_locations`]).
//! The same model also holds what [`crate::pdb_types`] reads from a PDB file.

use crate::dwarf_locations::{Cx, FrameBase, Isa, LocRange, MAX_RANGES, describe_expression, dwarf_register_name, ranges_text};
use crate::dwarf_units::section;
use crate::{FormatError, hex_addr};
use object::{Object, ObjectSection};
use serde::Serialize;
use std::borrow::Cow;
use std::collections::HashMap;

/// Deepest DIE nesting read; entries below it are skipped.
pub const MAX_DEPTH: usize = 256;
/// Most type entries and globals kept together.
pub const MAX_RETAINED: usize = 1_500_000;
/// Most members, enumerators or parameters kept for one type.
pub const MAX_MEMBERS: usize = 4096;
/// Most functions and local variables kept together.
pub const MAX_LOCALS: usize = 2_000_000;
/// Offsets of entries in `.debug_types` start here (`.debug_info` offsets are below it).
pub const TYPES_BASE: u64 = 1 << 40;
/// Placeholder offsets of a type signature not yet resolved start here (internal).
const SIG_BASE: u64 = 1 << 56;
const MAX_NAME: usize = 1024;

type R<'a> = gimli::EndianSlice<'a, gimli::RunTimeEndian>;

/// What a type entry is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Struct,
    Class,
    Union,
    Enum,
    Base,
    Typedef,
    Pointer,
    Reference,
    RvalueReference,
    Const,
    Volatile,
    Restrict,
    Atomic,
    Array,
    Subroutine,
    /// A pointer to a member of a class (`int C::*`, `void (C::*)()`).
    MemberPointer,
}

impl Kind {
    pub const ALL: [Kind; 16] = [
        Kind::Struct,
        Kind::Class,
        Kind::Union,
        Kind::Enum,
        Kind::Base,
        Kind::Typedef,
        Kind::Pointer,
        Kind::Reference,
        Kind::RvalueReference,
        Kind::Const,
        Kind::Volatile,
        Kind::Restrict,
        Kind::Atomic,
        Kind::Array,
        Kind::Subroutine,
        Kind::MemberPointer,
    ];

    /// The snake-case name used in results and filters.
    pub fn word(self) -> &'static str {
        match self {
            Kind::Struct => "struct",
            Kind::Class => "class",
            Kind::Union => "union",
            Kind::Enum => "enum",
            Kind::Base => "base",
            Kind::Typedef => "typedef",
            Kind::Pointer => "pointer",
            Kind::Reference => "reference",
            Kind::RvalueReference => "rvalue_reference",
            Kind::Const => "const",
            Kind::Volatile => "volatile",
            Kind::Restrict => "restrict",
            Kind::Atomic => "atomic",
            Kind::Array => "array",
            Kind::Subroutine => "subroutine",
            Kind::MemberPointer => "member_pointer",
        }
    }

    pub fn parse(s: &str) -> Option<Kind> {
        let s = s.trim().to_ascii_lowercase();
        Kind::ALL.into_iter().find(|k| k.word() == s)
    }

    /// A struct, class or union: has members.
    pub fn is_record(self) -> bool {
        matches!(self, Kind::Struct | Kind::Class | Kind::Union)
    }

    /// A kind that only wraps another type (typedef, pointer, qualifier...).
    pub fn is_chain(self) -> bool {
        matches!(self, Kind::Typedef | Kind::Pointer | Kind::Reference | Kind::RvalueReference | Kind::Const | Kind::Volatile | Kind::Restrict | Kind::Atomic)
    }
}

/// The kind of value a base type holds (`DW_AT_encoding`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Encoding {
    Signed,
    Unsigned,
    SignedChar,
    UnsignedChar,
    Float,
    Boolean,
    Complex,
    Utf,
    Address,
    Other,
}

impl Encoding {
    pub fn is_signed(self) -> bool {
        matches!(self, Encoding::Signed | Encoding::SignedChar)
    }
}

/// An enumerator's stored value, before the enum's signedness is known.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RawValue {
    Signed(i64),
    /// A fixed-width data form: `bits` is the form's width (8, 16, 32 or 64).
    Unsigned {
        value: u64,
        bits: u8,
    },
}

#[derive(Debug, Clone)]
pub struct Enumerator {
    pub name: String,
    pub raw: RawValue,
}

#[derive(Debug, Clone, Default)]
pub struct Member {
    pub name: Option<String>,
    pub ty: Option<u64>,
    /// `DW_AT_data_member_location`: the byte offset from the start of the record.
    pub location: Option<u64>,
    pub byte_size: Option<u64>,
    pub bit_size: Option<u64>,
    /// `DW_AT_data_bit_offset` (DWARF 4 and later): bits from the start of the record.
    pub data_bit_offset: Option<u64>,
    /// `DW_AT_bit_offset` (DWARF 2 and 3): bits from the storage unit's high end.
    pub legacy_bit_offset: Option<u64>,
    pub artificial: bool,
    /// A C++ base class (`DW_TAG_inheritance`).
    pub base_class: bool,
}

/// How a member is accessed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Access {
    Public,
    Protected,
    Private,
}

/// What a non-layout entry of a record is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ExtraKind {
    /// A static data member: it lives outside the object.
    StaticMember,
    /// A member function (one entry per overload).
    Method,
    /// A type declared inside the record.
    NestedType,
    /// A virtual base class: its subobject is placed through the virtual base table.
    VirtualBase,
}

/// A record entry that takes no storage in the object by itself (see [`ExtraKind`]); the
/// layout fields are in [`Die::members`].
#[derive(Debug, Clone)]
pub struct Extra {
    pub kind: ExtraKind,
    pub name: Option<String>,
    pub linkage_name: Option<String>,
    /// A static member's type; a method's function type (PDB); a nested type's entry; a virtual
    /// base's class.
    pub ty: Option<u64>,
    /// A method's return type when it has no function type entry (DWARF).
    pub ret: Option<u64>,
    /// A method's parameter types when it has no function type entry (DWARF), `this` included.
    pub params: Vec<Option<u64>>,
    pub access: Option<Access>,
    pub is_virtual: bool,
    pub pure: bool,
    pub is_static: bool,
    pub artificial: bool,
    /// For a method that introduces a virtual function: its slot's byte offset in the table.
    pub vtable_offset: Option<u64>,
    /// For a virtual base: where the base's table pointer sits in the object.
    pub vbptr_offset: Option<u64>,
    /// For a virtual base: its index in the virtual base table.
    pub vbtable_index: Option<u64>,
}

impl Extra {
    pub fn new(kind: ExtraKind, name: Option<String>, ty: Option<u64>) -> Extra {
        Extra {
            kind,
            name,
            linkage_name: None,
            ty,
            ret: None,
            params: Vec::new(),
            access: None,
            is_virtual: false,
            pure: false,
            is_static: false,
            artificial: false,
            vtable_offset: None,
            vbptr_offset: None,
            vbtable_index: None,
        }
    }
}

/// Where a type was declared (a PDB's IPI stream, `LF_UDT_SRC_LINE`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SourceLoc {
    pub file: String,
    pub line: u32,
}

/// One array dimension.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Dim {
    /// Element count, when the entry gives a constant bound or count.
    pub count: Option<u64>,
    /// The bound is a run-time expression or a reference (a variable-length array).
    pub variable_length: bool,
}

#[derive(Debug, Clone)]
pub struct Die {
    pub offset: u64,
    /// Index into [`DwarfTypes::units`].
    pub unit: usize,
    pub kind: Kind,
    pub name: Option<String>,
    /// The name with its enclosing C++ namespaces and records (`game::Player`), when it has any.
    pub qualified_name: Option<String>,
    pub byte_size: Option<u64>,
    /// `DW_AT_alignment` (DWARF 5), when present.
    pub alignment: Option<u64>,
    /// `DW_AT_type`: the pointee, aliased, element, underlying or return type; none means void.
    pub target: Option<u64>,
    /// `DW_AT_declaration`: the entry names a type defined elsewhere.
    pub declaration: bool,
    pub encoding: Option<Encoding>,
    pub members: Vec<Member>,
    pub enumerators: Vec<Enumerator>,
    pub dims: Vec<Dim>,
    pub params: Vec<Option<u64>>,
    pub variadic: bool,
    /// More members, enumerators or parameters than [`MAX_MEMBERS`] were present.
    pub items_capped: bool,
    /// Static members, methods, nested types and virtual bases of a record.
    pub extras: Vec<Extra>,
    /// The class a member pointer or member function type belongs to.
    pub container: Option<u64>,
    /// A PDB member pointer's representation (single, multiple or virtual inheritance...).
    pub representation: Option<&'static str>,
    pub source: Option<SourceLoc>,
}

impl Die {
    pub fn blank(offset: u64, unit: usize, kind: Kind) -> Die {
        Die {
            offset,
            unit,
            kind,
            name: None,
            qualified_name: None,
            byte_size: None,
            alignment: None,
            target: None,
            declaration: false,
            encoding: None,
            members: Vec::new(),
            enumerators: Vec::new(),
            dims: Vec::new(),
            params: Vec::new(),
            variadic: false,
            items_capped: false,
            extras: Vec::new(),
            container: None,
            representation: None,
            source: None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Global {
    pub offset: u64,
    pub unit: usize,
    pub name: Option<String>,
    pub linkage_name: Option<String>,
    pub address: u64,
    pub ty: Option<u64>,
    pub external: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct UnitInfo {
    #[serde(with = "hex_addr")]
    pub offset: u64,
    pub name: Option<String>,
    pub version: u16,
    pub address_size: u8,
    /// A type unit (its types are found by signature).
    #[serde(default)]
    pub type_unit: bool,
    /// A skeleton unit: its entries are in a separate `.dwo` or `.dwp` file, named here.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dwo_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dwo_id: Option<String>,
    /// The split unit this skeleton names was found in a file the caller gave.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub split_loaded: bool,
    /// The unit is from a given `.dwo` / `.dwp` file or the supplementary file, not the main one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<&'static str>,
}

impl UnitInfo {
    pub fn new(offset: u64, name: Option<String>, version: u16, address_size: u8, type_unit: bool) -> UnitInfo {
        UnitInfo { offset, name, version, address_size, type_unit, dwo_name: None, dwo_id: None, split_loaded: false, from: None }
    }
}

/// Where a local variable or parameter lives.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum LocalLocation {
    /// An offset from the frame base (DWARF `DW_OP_fbreg`, PDB frame-pointer-relative).
    FrameOffset { offset: i64 },
    Register {
        register: u16,
        #[serde(skip_serializing_if = "Option::is_none")]
        register_name: Option<String>,
    },
    /// An offset from the value of a register.
    RegisterOffset {
        register: u16,
        offset: i64,
        #[serde(skip_serializing_if = "Option::is_none")]
        register_name: Option<String>,
    },
    FixedAddress {
        #[serde(with = "hex_addr")]
        address: u64,
    },
    /// A location that depends on the program counter (a DWARF location list, several PDB ranges).
    LocationList,
    /// A computed location this reader does not interpret.
    Expression,
    /// The entry gives no location (optimised away, or not placed).
    NoLocation,
}

/// A function with a body (or an abstract inline instance) found in the debug data.
#[derive(Debug, Clone)]
pub struct Function {
    pub offset: u64,
    pub unit: usize,
    pub name: Option<String>,
    pub linkage_name: Option<String>,
    /// `DW_AT_low_pc` or the PDB procedure's address; none when the entry has only ranges.
    pub low_pc: Option<u64>,
    pub external: bool,
    /// Locals and parameters kept for it.
    pub locals: usize,
    origin: Option<u64>,
    /// The function's type: a PDB procedure or member function type.
    pub ty: Option<u64>,
    /// The PDB IPI record (`LF_FUNC_ID`, `LF_MFUNC_ID`) that names it.
    pub id_index: Option<u32>,
    /// For a member function, its class (`LF_MFUNC_ID`).
    pub class: Option<u64>,
    /// `DW_AT_frame_base`, for describing frame offsets.
    pub frame_base: Option<crate::dwarf_locations::FrameBase>,
}

/// A local variable or parameter.
#[derive(Debug, Clone)]
pub struct Local {
    pub offset: u64,
    pub unit: usize,
    /// Index into [`DwarfTypes::functions`].
    pub function: usize,
    pub name: Option<String>,
    pub ty: Option<u64>,
    /// Whether it is a parameter; none when the debug data does not say (old PDB records).
    pub parameter: Option<bool>,
    pub location: LocalLocation,
    origin: Option<u64>,
    /// The location as readable text (`[rbp-0x18]`, `rdi`, a list of ranges).
    pub location_text: Option<String>,
    /// The program-counter ranges of a location list (capped).
    pub ranges: Vec<crate::dwarf_locations::LocRange>,
    /// More ranges than were kept.
    pub ranges_total: usize,
}

impl Function {
    pub fn new(offset: u64, unit: usize, name: Option<String>, low_pc: Option<u64>, external: bool) -> Function {
        Function { offset, unit, name, linkage_name: None, low_pc, external, locals: 0, origin: None, ty: None, id_index: None, class: None, frame_base: None }
    }
}

impl Local {
    pub fn new(offset: u64, unit: usize, function: usize, name: Option<String>, ty: Option<u64>, parameter: Option<bool>, location: LocalLocation) -> Local {
        Local { offset, unit, function, name, ty, parameter, location, origin: None, location_text: None, ranges: Vec::new(), ranges_total: 0 }
    }
}

/// Which debug format the data came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DebugFormat {
    #[default]
    Dwarf,
    Pdb,
}

/// Caps for [`read`].
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Most DIEs read over all units.
    pub max_dies: usize,
    /// Also keep functions and their local variables and parameters.
    pub locals: bool,
}

impl Default for Limits {
    fn default() -> Self {
        Limits { max_dies: 5_000_000, locals: false }
    }
}

#[derive(Debug, Default)]
pub struct DwarfTypes {
    pub units: Vec<UnitInfo>,
    pub dies: Vec<Die>,
    pub globals: Vec<Global>,
    /// Functions with their locals; filled only when [`Limits::locals`] is set. Never part of
    /// the global address lookup.
    pub functions: Vec<Function>,
    pub locals: Vec<Local>,
    pub format: DebugFormat,
    /// What a PDB file said about itself (PDB only).
    pub pdb: Option<crate::pdb_types::PdbInfo>,
    pub little_endian: bool,
    pub relocatable_object: bool,
    pub sections_found: Vec<String>,
    /// Units whose header could be framed.
    pub total_units: usize,
    pub dies_read: usize,
    /// Reading stopped at the DIE cap; later entries and units were not read.
    pub die_cap_hit: bool,
    /// Reading stopped at [`MAX_RETAINED`] kept entries.
    pub retention_cap_hit: bool,
    /// Entries nested deeper than [`MAX_DEPTH`] that were skipped.
    pub too_deep: usize,
    /// Variables with a location that is not one fixed address (locals excluded).
    pub variables_without_fixed_address: usize,
    /// Variables at address 0 in a linked file: code the linker dropped.
    pub dropped_by_linker: usize,
    /// Type units read, and signature references that named none of them.
    pub type_units: usize,
    pub unresolved_signatures: usize,
    /// Reading stopped at [`MAX_LOCALS`] functions and locals.
    pub locals_cap_hit: bool,
    /// The instruction set, for register names.
    pub isa: crate::dwarf_locations::Isa,
    /// Skeleton units found, and how many of their split units were loaded from given files.
    pub skeleton_units: usize,
    pub split_units_loaded: usize,
    /// Given split files that matched no skeleton unit.
    pub split_files_unmatched: usize,
    /// A supplementary file was given and its units were read.
    pub sup_loaded: bool,
    /// The file name `.debug_sup` or `.gnu_debugaltlink` gives the supplementary file.
    pub sup_name: Option<String>,
    /// References into a supplementary file that no entry answered (no file, or not in it).
    pub sup_references: usize,
    /// For a PDB read with an image base: the base added to every address.
    pub image_base: Option<u64>,
    pub issues: Vec<String>,
    by_offset: HashMap<u64, usize>,
}

impl DwarfTypes {
    pub fn die(&self, offset: u64) -> Option<&Die> {
        self.by_offset.get(&offset).and_then(|i| self.dies.get(*i))
    }

    pub fn unit_of(&self, die: &Die) -> Option<&UnitInfo> {
        self.units.get(die.unit)
    }

    /// Whether any debug information was found at all.
    pub fn has_debug_info(&self) -> bool {
        self.format == DebugFormat::Pdb || self.sections_found.iter().any(|s| s == ".debug_info")
    }

    /// An empty set of entries for the PDB reader to fill.
    pub(crate) fn new_pdb() -> DwarfTypes {
        DwarfTypes { format: DebugFormat::Pdb, little_endian: true, total_units: 1, ..Default::default() }
    }

    /// Mutable access to the entry at `offset`.
    pub(crate) fn die_mut(&mut self, offset: u64) -> Option<&mut Die> {
        let i = *self.by_offset.get(&offset)?;
        self.dies.get_mut(i)
    }

    /// Turn the relative virtual addresses a PDB holds into virtual addresses by adding the
    /// image base: globals, function starts, static locals and location ranges.
    pub fn apply_image_base(&mut self, base: u64) {
        for g in &mut self.globals {
            g.address = g.address.wrapping_add(base);
        }
        for f in &mut self.functions {
            f.low_pc = f.low_pc.map(|a| a.wrapping_add(base));
        }
        for l in &mut self.locals {
            if let LocalLocation::FixedAddress { address } = &mut l.location {
                *address = address.wrapping_add(base);
            }
            for r in &mut l.ranges {
                r.start = r.start.wrapping_add(base);
                r.end = r.end.wrapping_add(base);
            }
            if matches!(l.location, LocalLocation::LocationList) && !l.ranges.is_empty() {
                l.location_text = Some(crate::dwarf_locations::ranges_text(&l.ranges, l.ranges_total));
            }
        }
        self.image_base = Some(base);
    }

    /// Add a type entry (used by the PDB reader).
    pub(crate) fn add_die(&mut self, die: Die) {
        self.by_offset.insert(die.offset, self.dies.len());
        self.dies.push(die);
    }

    /// Entries named `name`, by index into `dies`. `struct x`, `union x`, `enum x` and `class x`
    /// restrict the kind. Incomplete declarations are dropped when a definition has the name too.
    pub fn find_types(&self, name: &str, kind: Option<Kind>) -> Vec<usize> {
        let t = name.trim();
        let mut want = kind;
        let mut bare = t;
        for k in [Kind::Struct, Kind::Class, Kind::Union, Kind::Enum] {
            if let Some(rest) = t.strip_prefix(k.word())
                && rest.starts_with(char::is_whitespace)
            {
                want = want.or(Some(k));
                bare = rest.trim();
                break;
            }
        }
        let mut hits: Vec<usize> = Vec::new();
        for (i, d) in self.dies.iter().enumerate() {
            if (d.name.as_deref() == Some(bare) || d.qualified_name.as_deref() == Some(bare)) && want.is_none_or(|k| k == d.kind) {
                hits.push(i);
            }
        }
        if hits.iter().any(|i| self.dies.get(*i).is_some_and(|d| !d.declaration)) {
            hits.retain(|i| self.dies.get(*i).is_some_and(|d| !d.declaration));
        }
        hits
    }

    /// Globals at `addr`: those starting there, else those whose extent holds it. The second item
    /// is the byte offset inside the object.
    pub fn globals_at(&self, addr: u64) -> Vec<(&Global, u64)> {
        let exact: Vec<(&Global, u64)> = self.globals.iter().filter(|g| g.address == addr).map(|g| (g, 0)).collect();
        if !exact.is_empty() {
            return exact;
        }
        self.globals
            .iter()
            .filter_map(|g| {
                let size = self.size_of(g.ty)?;
                let rel = addr.checked_sub(g.address)?;
                (rel < size).then_some((g, rel))
            })
            .collect()
    }
}

struct Frame {
    die: Option<usize>,
    in_function: bool,
    /// The function this entry is inside, as an index into `functions`.
    func: Option<usize>,
    /// Enclosing namespaces and records, `a::b`, for the entries below this one.
    scope: Option<String>,
    /// A method declaration inside a record: (index into `dies`, index into its `extras`).
    method: Option<(usize, usize)>,
}

fn scoped(scope: Option<&str>, name: &str) -> String {
    match scope {
        Some(s) => clip(format!("{s}::{name}")),
        None => name.to_string(),
    }
}

fn clip(s: String) -> String {
    if s.len() <= MAX_NAME {
        return s;
    }
    let mut end = MAX_NAME;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

fn text(dwarf: &gimli::Dwarf<R<'_>>, unit: &gimli::Unit<R<'_>>, e: &gimli::DebuggingInformationEntry<R<'_>>, at: gimli::DwAt) -> Option<String> {
    let v = e.attr_value(at)?;
    dwarf.attr_string(unit, v).ok().map(|s| clip(s.to_string_lossy().into_owned()))
}

fn number(e: &gimli::DebuggingInformationEntry<R<'_>>, at: gimli::DwAt) -> Option<u64> {
    e.attr_value(at)?.udata_value()
}

fn flag(e: &gimli::DebuggingInformationEntry<R<'_>>, at: gimli::DwAt) -> bool {
    matches!(e.attr_value(at), Some(gimli::AttributeValue::Flag(true)))
}

/// The placeholder offset for a type signature: its low 56 bits under [`SIG_BASE`]. Two type
/// units whose signatures share those bits are treated as unresolvable.
fn sig_key(sig: u64) -> u64 {
    SIG_BASE | (sig & (SIG_BASE - 1))
}

/// What a reference needs to become an offset: the unit's start and the section's base.
#[derive(Clone, Copy)]
struct Refs {
    unit: u64,
    section: u64,
}

/// A reference attribute as an offset (see [`TYPES_BASE`]); a type signature becomes a
/// placeholder resolved after every unit has been read.
fn reference(rf: Refs, e: &gimli::DebuggingInformationEntry<R<'_>>, at: gimli::DwAt) -> Option<u64> {
    match e.attr_value(at)? {
        gimli::AttributeValue::UnitRef(o) => rf.unit.checked_add(o.0 as u64),
        gimli::AttributeValue::DebugInfoRef(o) => rf.section.checked_add(o.0 as u64),
        gimli::AttributeValue::DebugInfoRefSup(o) => SUP_BASE.checked_add(o.0 as u64),
        gimli::AttributeValue::DebugTypesRef(sig) => Some(sig_key(sig.0)),
        _ => None,
    }
}

/// `DW_AT_data_member_location`: a constant, or an expression that is one `DW_OP_plus_uconst`.
fn member_location(unit: &gimli::Unit<R<'_>>, e: &gimli::DebuggingInformationEntry<R<'_>>) -> Option<u64> {
    match e.attr_value(gimli::DW_AT_data_member_location)? {
        gimli::AttributeValue::Exprloc(expr) => {
            let mut ops = expr.operations(unit.encoding());
            let first = ops.next().ok()??;
            match first {
                gimli::Operation::PlusConstant { value } if ops.next().ok()?.is_none() => Some(value),
                _ => None,
            }
        }
        v => v.udata_value(),
    }
}

/// An array bound or count: Some((value, variable_length)).
fn bound(e: &gimli::DebuggingInformationEntry<R<'_>>, at: gimli::DwAt) -> Option<(Option<i64>, bool)> {
    let v = e.attr_value(at)?;
    Some(match v {
        gimli::AttributeValue::Sdata(n) => (Some(n), false),
        gimli::AttributeValue::Udata(n) => (i64::try_from(n).ok(), false),
        gimli::AttributeValue::Data1(n) => (Some(i64::from(n)), false),
        gimli::AttributeValue::Data2(n) => (Some(i64::from(n)), false),
        gimli::AttributeValue::Data4(n) => (Some(i64::from(n)), false),
        gimli::AttributeValue::Data8(n) => (i64::try_from(n).ok(), false),
        _ => (None, true),
    })
}

fn dim_of(e: &gimli::DebuggingInformationEntry<R<'_>>) -> Dim {
    if let Some((c, var)) = bound(e, gimli::DW_AT_count) {
        return Dim { count: c.and_then(|c| u64::try_from(c).ok()), variable_length: var };
    }
    let lower = match bound(e, gimli::DW_AT_lower_bound) {
        Some((Some(l), _)) => l,
        Some((None, _)) => return Dim { count: None, variable_length: true },
        None => 0,
    };
    match bound(e, gimli::DW_AT_upper_bound) {
        Some((Some(u), _)) => {
            let n = u.checked_sub(lower).and_then(|d| d.checked_add(1)).unwrap_or(0);
            Dim { count: Some(u64::try_from(n).unwrap_or(0)), variable_length: false }
        }
        Some((None, var)) => Dim { count: None, variable_length: var },
        None => Dim { count: None, variable_length: false },
    }
}

fn encoding_of(e: &gimli::DebuggingInformationEntry<R<'_>>) -> Option<Encoding> {
    let gimli::AttributeValue::Encoding(a) = e.attr_value(gimli::DW_AT_encoding)? else { return None };
    Some(match a {
        gimli::DW_ATE_signed => Encoding::Signed,
        gimli::DW_ATE_unsigned => Encoding::Unsigned,
        gimli::DW_ATE_signed_char => Encoding::SignedChar,
        gimli::DW_ATE_unsigned_char => Encoding::UnsignedChar,
        gimli::DW_ATE_float => Encoding::Float,
        gimli::DW_ATE_boolean => Encoding::Boolean,
        gimli::DW_ATE_complex_float => Encoding::Complex,
        gimli::DW_ATE_UTF => Encoding::Utf,
        gimli::DW_ATE_address => Encoding::Address,
        _ => Encoding::Other,
    })
}

fn enumerator_value(e: &gimli::DebuggingInformationEntry<R<'_>>) -> Option<RawValue> {
    Some(match e.attr_value(gimli::DW_AT_const_value)? {
        gimli::AttributeValue::Sdata(n) => RawValue::Signed(n),
        gimli::AttributeValue::Udata(n) => RawValue::Unsigned { value: n, bits: 64 },
        gimli::AttributeValue::Data1(n) => RawValue::Unsigned { value: u64::from(n), bits: 8 },
        gimli::AttributeValue::Data2(n) => RawValue::Unsigned { value: u64::from(n), bits: 16 },
        gimli::AttributeValue::Data4(n) => RawValue::Unsigned { value: u64::from(n), bits: 32 },
        gimli::AttributeValue::Data8(n) => RawValue::Unsigned { value: n, bits: 64 },
        _ => return None,
    })
}

/// The fixed address a variable's location names: exactly one `DW_OP_addr` or `DW_OP_addrx`.
fn fixed_address(dwarf: &gimli::Dwarf<R<'_>>, unit: &gimli::Unit<R<'_>>, e: &gimli::DebuggingInformationEntry<R<'_>>) -> Option<u64> {
    let gimli::AttributeValue::Exprloc(expr) = e.attr_value(gimli::DW_AT_location)? else { return None };
    let mut ops = expr.operations(unit.encoding());
    let first = ops.next().ok()??;
    let addr = match first {
        gimli::Operation::Address { address } => address,
        gimli::Operation::AddressIndex { index } => dwarf.address(unit, index).ok()?,
        _ => return None,
    };
    ops.next().ok()?.is_none().then_some(addr)
}

fn kind_of(tag: gimli::DwTag) -> Option<Kind> {
    Some(match tag {
        gimli::DW_TAG_structure_type => Kind::Struct,
        gimli::DW_TAG_class_type => Kind::Class,
        gimli::DW_TAG_union_type => Kind::Union,
        gimli::DW_TAG_enumeration_type => Kind::Enum,
        gimli::DW_TAG_base_type => Kind::Base,
        gimli::DW_TAG_typedef => Kind::Typedef,
        gimli::DW_TAG_pointer_type => Kind::Pointer,
        gimli::DW_TAG_reference_type => Kind::Reference,
        gimli::DW_TAG_rvalue_reference_type => Kind::RvalueReference,
        gimli::DW_TAG_const_type => Kind::Const,
        gimli::DW_TAG_volatile_type => Kind::Volatile,
        gimli::DW_TAG_restrict_type => Kind::Restrict,
        gimli::DW_TAG_atomic_type => Kind::Atomic,
        gimli::DW_TAG_array_type => Kind::Array,
        gimli::DW_TAG_subroutine_type => Kind::Subroutine,
        gimli::DW_TAG_ptr_to_member_type => Kind::MemberPointer,
        _ => return None,
    })
}

/// A declaration variable's identity, kept so a definition that names it by
/// `DW_AT_specification` can borrow its name and type.
struct VarDecl {
    name: Option<String>,
    linkage_name: Option<String>,
    ty: Option<u64>,
}

struct PendingGlobal {
    global: Global,
    spec: Option<u64>,
}

/// Files that complete the main one: split-DWARF files and the supplementary file.
#[derive(Debug, Clone, Copy, Default)]
pub struct Companions<'a> {
    /// `.dwo` files and `.dwp` packages; each skeleton unit is matched to its split unit by
    /// the DWO id.
    pub split: &'a [&'a [u8]],
    /// The supplementary object file (`DW_FORM_ref_sup`, `DW_FORM_strp_sup`, `.debug_sup`).
    pub sup: Option<&'a [u8]>,
}

/// Where the entries being read came from: the offset added to every entry offset, and a label.
#[derive(Clone, Copy)]
struct Src {
    base: u64,
}

/// Offsets of entries in the supplementary file start here.
pub const SUP_BASE: u64 = 1 << 41;
/// Offsets of entries in split files start here, one `1 << 32` slot per split unit.
pub const SPLIT_BASE: u64 = 1 << 42;
const MAX_SPLIT_UNITS: u64 = 1 << 22;

/// The sections of one split file, loaded from the `.dwo` names.
enum SplitSections<'d> {
    Dwo(gimli::DwarfSections<Cow<'d, [u8]>>),
    Package(gimli::DwarfPackageSections<Cow<'d, [u8]>>),
}

fn load_split<'d>(file: &object::File<'d>, issues: &mut Vec<String>) -> Result<SplitSections<'d>, gimli::Error> {
    let get = |name: Option<&str>, issues: &mut Vec<String>| name.map_or(Cow::Borrowed(&[][..]), |n| section(file, n, issues));
    if file.section_by_name(".debug_cu_index").is_some() || file.section_by_name(".debug_tu_index").is_some() {
        gimli::DwarfPackageSections::load(|id| Ok::<_, gimli::Error>(get(id.dwo_name().or(Some(id.name())), issues))).map(SplitSections::Package)
    } else {
        gimli::DwarfSections::load(|id| Ok::<_, gimli::Error>(get(id.dwo_name(), issues))).map(SplitSections::Dwo)
    }
}

/// Text of the name `.debug_sup` or `.gnu_debugaltlink` gives the supplementary file.
fn sup_file_name(file: &object::File<'_>) -> Option<String> {
    if let Some(s) = file.section_by_name(".debug_sup").and_then(|s| s.data().ok()) {
        // version u16, is_supplementary u8, then the NUL-terminated file name.
        let rest = s.get(3..)?;
        let n = rest.iter().position(|b| *b == 0)?;
        return Some(String::from_utf8_lossy(rest.get(..n)?).into_owned()).filter(|n| !n.is_empty());
    }
    let s = file.section_by_name(".gnu_debugaltlink").and_then(|s| s.data().ok())?;
    let n = s.iter().position(|b| *b == 0)?;
    Some(String::from_utf8_lossy(s.get(..n)?).into_owned())
}

/// Read type entries and fixed-address variables from an ELF, Mach-O (including a `.dSYM`
/// file) or PE file's DWARF sections.
pub fn read(data: &[u8], limits: Limits) -> Result<DwarfTypes, FormatError> {
    read_with(data, limits, &Companions::default())
}

/// Whether an object file has a `.debug_info` section (`__debug_info` in Mach-O). False for
/// anything that isn't an object file.
pub fn has_debug_sections(data: &[u8]) -> bool {
    object::File::parse(data).is_ok_and(|file| file.section_by_name(".debug_info").or_else(|| file.section_by_name("__debug_info")).is_some())
}

/// [`read`], also following skeleton units into the given split files and references into the
/// given supplementary file.
pub fn read_with(data: &[u8], limits: Limits, companions: &Companions<'_>) -> Result<DwarfTypes, FormatError> {
    let file = object::File::parse(data).map_err(|e| FormatError::Malformed(format!("not a readable object file: {e}")))?;
    let mut out = DwarfTypes {
        little_endian: file.is_little_endian(),
        relocatable_object: file.kind() == object::ObjectKind::Relocatable,
        isa: crate::dwarf_locations::Isa::from_object(file.architecture()),
        ..Default::default()
    };
    let endian = if out.little_endian { gimli::RunTimeEndian::Little } else { gimli::RunTimeEndian::Big };
    let mut issues = Vec::new();
    let loaded: Result<gimli::DwarfSections<Cow<'_, [u8]>>, gimli::Error> =
        gimli::DwarfSections::load(|id| Ok::<_, gimli::Error>(section(&file, id.name(), &mut issues)));
    let loaded = loaded.map_err(|e| FormatError::Malformed(format!("debug sections: {e}")))?;
    for n in [".debug_info", ".debug_types", ".debug_abbrev", ".debug_str", ".debug_line_str", ".debug_str_offsets", ".debug_addr"] {
        if file.section_by_name(n).or_else(|| file.section_by_name(&format!("__{}", n.trim_start_matches('.')))).is_some() {
            out.sections_found.push(n.to_string());
        }
    }
    out.sup_name = sup_file_name(&file);
    // The supplementary file.
    let sup_file = companions
        .sup
        .map(object::File::parse)
        .transpose()
        .map_err(|e| FormatError::Malformed(format!("the supplementary file is not a readable object file: {e}")))?;
    let sup_sections: Option<gimli::DwarfSections<Cow<'_, [u8]>>> = match &sup_file {
        Some(f) => gimli::DwarfSections::load(|id| Ok::<_, gimli::Error>(section(f, id.name(), &mut issues))).ok(),
        None => None,
    };
    // The split files, loaded before the main Dwarf is borrowed so they can borrow from it.
    let mut split_loaded: Vec<SplitSections<'_>> = Vec::new();
    let split_objects: Vec<Result<object::File<'_>, String>> = companions.split.iter().map(|d| object::File::parse(*d).map_err(|e| e.to_string())).collect();
    for (i, f) in split_objects.iter().enumerate() {
        match f {
            Ok(f) => match load_split(f, &mut issues) {
                Ok(s) => split_loaded.push(s),
                Err(e) => issues.push(format!("split file {} could not be loaded ({e})", i + 1)),
            },
            Err(e) => issues.push(format!("split file {} is not a readable object file ({e})", i + 1)),
        }
    }
    out.issues.append(&mut issues);
    let sup_given = sup_sections.is_some();
    let dwarf = match &sup_sections {
        Some(sup) => loaded.borrow_with_sup(Some(sup), |s| gimli::EndianSlice::new(s, endian)),
        None => loaded.borrow(|s| gimli::EndianSlice::new(s, endian)),
    };
    let mut dwo_dwarfs: Vec<gimli::Dwarf<R<'_>>> = Vec::new();
    let mut packages: Vec<gimli::DwarfPackage<R<'_>>> = Vec::new();
    for s in &split_loaded {
        match s {
            SplitSections::Dwo(sec) => {
                let mut d = sec.borrow(|x| gimli::EndianSlice::new(x, endian));
                d.make_dwo(&dwarf);
                dwo_dwarfs.push(d);
            }
            SplitSections::Package(sec) => match sec.borrow(|x| gimli::EndianSlice::new(x, endian), gimli::EndianSlice::new(&[], endian)) {
                Ok(p) => packages.push(p),
                Err(e) => out.issues.push(format!("a .dwp package index could not be read ({e})")),
            },
        }
    }
    // DWO id to (file, unit header) for every unit of the given `.dwo` files.
    let mut dwo_index: HashMap<u64, (usize, gimli::UnitHeader<R<'_>>)> = HashMap::new();
    for (fi, d) in dwo_dwarfs.iter().enumerate() {
        let mut hs = d.units();
        while let Ok(Some(h)) = hs.next() {
            if let Ok(u) = d.unit(h)
                && let Some(id) = u.dwo_id
            {
                dwo_index.entry(id.0).or_insert((fi, h));
            }
        }
    }
    let mut dwo_used: Vec<bool> = vec![false; dwo_dwarfs.len()];
    let mut decls: HashMap<u64, VarDecl> = HashMap::new();
    let mut pending: Vec<PendingGlobal> = Vec::new();
    let mut sigs = Sigs::default();
    let main_src = Src { base: 0 };
    let mut split_count = 0u64;
    let mut headers = dwarf.units();
    let mut type_headers = dwarf.type_units();
    for types_section in [false, true] {
        loop {
            let next = if types_section { type_headers.next() } else { headers.next() };
            let header = match next {
                Ok(Some(h)) => h,
                Ok(None) => break,
                Err(e) => {
                    out.issues.push(format!("a unit header could not be framed ({e}); later units were not read"));
                    break;
                }
            };
            out.total_units += 1;
            if out.die_cap_hit || out.retention_cap_hit {
                continue;
            }
            let unit = match dwarf.unit(header) {
                Ok(u) => u,
                Err(e) => {
                    out.issues.push(format!("a unit's root entry could not be read ({e}); the unit was skipped"));
                    continue;
                }
            };
            let unit_index = out.units.len();
            let type_unit = matches!(unit.header.type_(), gimli::UnitType::Type { .. } | gimli::UnitType::SplitType { .. });
            if type_unit {
                out.type_units += 1;
            }
            out.units.push(UnitInfo::new(0, None, unit.header.version(), unit.header.address_size(), type_unit));
            read_unit(&dwarf, &unit, unit_index, &limits, &mut out, &mut decls, &mut pending, &mut sigs, main_src);
            let skeleton = !type_unit && (matches!(unit.header.type_(), gimli::UnitType::Skeleton(_)) || unit.dwo_id.is_some());
            if !skeleton {
                continue;
            }
            out.skeleton_units += 1;
            let dwo_name = unit.dwo_name().ok().flatten().and_then(|v| dwarf.attr_string(&unit, v).ok()).map(|s| clip(s.to_string_lossy().into_owned()));
            let id = unit.dwo_id;
            if let Some(u) = out.units.get_mut(unit_index) {
                u.dwo_name = dwo_name;
                u.dwo_id = id.map(|i| format!("{:#018x}", i.0));
            }
            let Some(id) = id else { continue };
            // The split unit, from a `.dwo` file or from a package.
            let mut handled = false;
            if let Some((fi, h)) = dwo_index.get(&id.0).cloned()
                && let Some(d) = dwo_dwarfs.get(fi)
                && let Ok(mut su) = d.unit(h)
            {
                {
                    su.copy_relocated_attributes(&unit);
                    handled = true;
                    split_count += 1;
                    if split_count < MAX_SPLIT_UNITS {
                        let src = Src { base: SPLIT_BASE + (split_count << 32) };
                        let si = out.units.len();
                        out.units.push(UnitInfo::new(0, None, su.header.version(), su.header.address_size(), false));
                        if let Some(u) = out.units.get_mut(si) {
                            u.from = Some("dwo");
                        }
                        read_unit(d, &su, si, &limits, &mut out, &mut decls, &mut pending, &mut sigs, src);
                        out.total_units += 1;
                        if let Some(u) = out.units.get_mut(unit_index) {
                            u.split_loaded = true;
                        }
                        out.split_units_loaded += 1;
                        if let Some(x) = dwo_used.get_mut(fi)
                            && !*x
                        {
                            {
                                *x = true;
                                // Type units of the same file (`.debug_types.dwo`).
                                let mut ths = d.type_units();
                                while let Ok(Some(th)) = ths.next() {
                                    if out.die_cap_hit || out.retention_cap_hit {
                                        break;
                                    }
                                    split_count += 1;
                                    let Ok(mut tu) = d.unit(th) else { continue };
                                    tu.copy_relocated_attributes(&unit);
                                    let src = Src { base: SPLIT_BASE + (split_count.min(MAX_SPLIT_UNITS) << 32) };
                                    let ti = out.units.len();
                                    out.units.push(UnitInfo::new(0, None, tu.header.version(), tu.header.address_size(), true));
                                    if let Some(u) = out.units.get_mut(ti) {
                                        u.from = Some("dwo");
                                    }
                                    out.type_units += 1;
                                    out.total_units += 1;
                                    read_unit(d, &tu, ti, &limits, &mut out, &mut decls, &mut pending, &mut sigs, src);
                                }
                            }
                        }
                    }
                }
            }
            let from_package = if handled { None } else { packages.iter().find_map(|p| p.find_cu(id, &dwarf).ok().flatten()) };
            if let Some(d) = from_package {
                let mut hs = d.units();
                while let Ok(Some(h)) = hs.next() {
                    let Ok(mut su) = d.unit(h) else { continue };
                    su.copy_relocated_attributes(&unit);
                    split_count += 1;
                    if split_count >= MAX_SPLIT_UNITS {
                        break;
                    }
                    let src = Src { base: SPLIT_BASE + (split_count << 32) };
                    let si = out.units.len();
                    out.units.push(UnitInfo::new(0, None, su.header.version(), su.header.address_size(), false));
                    if let Some(u) = out.units.get_mut(si) {
                        u.from = Some("dwo");
                    }
                    read_unit(&d, &su, si, &limits, &mut out, &mut decls, &mut pending, &mut sigs, src);
                    out.total_units += 1;
                    handled = true;
                }
                if handled {
                    if let Some(u) = out.units.get_mut(unit_index) {
                        u.split_loaded = true;
                    }
                    out.split_units_loaded += 1;
                }
            }
        }
    }
    // Given `.dwo` files no skeleton unit asked for.
    out.split_files_unmatched = dwo_used.iter().filter(|u| !**u).count();
    // The supplementary file's own units (the types and strings the main file shares).
    if sup_given && let Some(sd) = dwarf.sup() {
        out.sup_loaded = true;
        let mut hs = sd.units();
        while let Ok(Some(h)) = hs.next() {
            if out.die_cap_hit || out.retention_cap_hit {
                break;
            }
            let Ok(su) = sd.unit(h) else { continue };
            let si = out.units.len();
            out.units.push(UnitInfo::new(0, None, su.header.version(), su.header.address_size(), false));
            if let Some(u) = out.units.get_mut(si) {
                u.from = Some("sup");
            }
            out.total_units += 1;
            read_unit(sd, &su, si, &limits, &mut out, &mut decls, &mut pending, &mut sigs, Src { base: SUP_BASE });
        }
    }
    resolve_signatures(&mut out, &sigs, &mut pending);
    out.sup_references = count_missing_sup(&out, &pending);
    if limits.locals {
        resolve_origins(&mut out);
    }
    for p in pending {
        let mut g = p.global;
        if let Some(d) = p.spec.and_then(|s| decls.get(&s)) {
            g.name = g.name.or_else(|| d.name.clone());
            g.linkage_name = g.linkage_name.or_else(|| d.linkage_name.clone());
            g.ty = g.ty.or(d.ty);
        }
        out.globals.push(g);
    }
    Ok(out)
}

/// References into the supplementary file that no entry answers.
fn count_missing_sup(out: &DwarfTypes, pending: &[PendingGlobal]) -> usize {
    let missing = |o: &Option<u64>| o.is_some_and(|v| (SUP_BASE..SPLIT_BASE).contains(&v) && out.die(v).is_none());
    let mut n = 0usize;
    for d in &out.dies {
        n += usize::from(missing(&d.target)) + d.params.iter().filter(|p| missing(p)).count() + d.members.iter().filter(|m| missing(&m.ty)).count();
    }
    n += out.globals.iter().filter(|g| missing(&g.ty)).count() + pending.iter().filter(|p| missing(&p.global.ty)).count();
    n + out.locals.iter().filter(|l| missing(&l.ty)).count()
}

#[allow(clippy::too_many_arguments)]
fn read_unit(
    dwarf: &gimli::Dwarf<R<'_>>,
    unit: &gimli::Unit<R<'_>>,
    unit_index: usize,
    limits: &Limits,
    out: &mut DwarfTypes,
    decls: &mut HashMap<u64, VarDecl>,
    pending: &mut Vec<PendingGlobal>,
    sigs: &mut Sigs,
    src: Src,
) {
    let section_base = src.base + if unit.header.section() == gimli::SectionId::DebugTypes { TYPES_BASE } else { 0 };
    let mut cursor = unit.entries();
    let mut stack: Vec<Frame> = Vec::new();
    let mut deep_noted = false;
    let mut base: Option<u64> = None;
    loop {
        let entry = match cursor.next_dfs() {
            Ok(Some(e)) => e,
            Ok(None) => break,
            Err(e) => {
                out.issues.push(format!(
                    "unit {:#x}: an entry is damaged ({e}); the rest of the unit was not read",
                    out.units.get(unit_index).map_or(0, |u| u.offset)
                ));
                break;
            }
        };
        out.dies_read += 1;
        if out.dies_read > limits.max_dies {
            out.die_cap_hit = true;
            break;
        }
        if out.dies.len() + out.globals.len() + pending.len() >= MAX_RETAINED {
            out.retention_cap_hit = true;
            break;
        }
        let global_offset = section_base.saturating_add(entry.offset().to_unit_section_offset(&unit.header).0 as u64);
        let base = *base.get_or_insert_with(|| global_offset.saturating_sub(entry.offset().0 as u64));
        let rf = Refs { unit: base, section: src.base };
        let depth = usize::try_from(entry.depth()).unwrap_or(usize::MAX);
        if depth > MAX_DEPTH {
            out.too_deep += 1;
            if !deep_noted {
                deep_noted = true;
                out.issues.push(format!("entries nested deeper than {MAX_DEPTH} levels were skipped"));
            }
            continue;
        }
        stack.truncate(depth);
        let parent = if stack.len() == depth { stack.last() } else { None };
        let tag = entry.tag();
        let in_function =
            parent.is_some_and(|p| p.in_function) || matches!(tag, gimli::DW_TAG_subprogram | gimli::DW_TAG_lexical_block | gimli::DW_TAG_inlined_subroutine);
        let parent_scope = parent.and_then(|p| p.scope.clone());
        let parent_func = parent.and_then(|p| p.func);
        let mut frame = Frame { die: None, in_function, func: parent_func, scope: if in_function { None } else { parent_scope.clone() }, method: None };
        let parent_die = parent.and_then(|p| p.die);
        if depth == 0 {
            if let Some(u) = out.units.get_mut(unit_index) {
                u.offset = global_offset.saturating_sub(entry.offset().0 as u64);
                u.name = text(dwarf, unit, entry, gimli::DW_AT_name);
            }
            if let gimli::UnitType::Type { type_signature, type_offset } | gimli::UnitType::SplitType { type_signature, type_offset } = unit.header.type_() {
                let key = sig_key(type_signature.0);
                let target = base.saturating_add(type_offset.0 as u64);
                // Two units sharing a key cannot be told apart by a reference: leave both out.
                let slot = sigs.types.entry(key).or_insert(Some(target));
                if *slot != Some(target) {
                    *slot = None;
                }
            }
        } else if tag == gimli::DW_TAG_namespace && !in_function {
            let name = text(dwarf, unit, entry, gimli::DW_AT_name).unwrap_or_else(|| "(anonymous namespace)".into());
            frame.scope = Some(scoped(parent_scope.as_deref(), &name));
        } else if tag == gimli::DW_TAG_subprogram && limits.locals && !flag(entry, gimli::DW_AT_declaration) {
            if out.functions.len() + out.locals.len() >= MAX_LOCALS {
                out.locals_cap_hit = true;
            } else {
                let name = text(dwarf, unit, entry, gimli::DW_AT_name).map(|n| scoped(if in_function { None } else { parent_scope.as_deref() }, &n));
                let low_pc = function_address(dwarf, unit, entry).filter(|a| *a != 0 || out.relocatable_object);
                let mut f = Function::new(global_offset, unit_index, name, low_pc, flag(entry, gimli::DW_AT_external));
                f.linkage_name = text(dwarf, unit, entry, gimli::DW_AT_linkage_name).or_else(|| text(dwarf, unit, entry, gimli::DW_AT_MIPS_linkage_name));
                f.origin = reference(rf, entry, gimli::DW_AT_specification).or_else(|| reference(rf, entry, gimli::DW_AT_abstract_origin));
                f.frame_base = frame_base_of(unit, entry);
                frame.func = Some(out.functions.len());
                out.functions.push(f);
            }
        } else if let Some(kind) = kind_of(tag) {
            let target = reference(rf, entry, gimli::DW_AT_type);
            let name = text(dwarf, unit, entry, gimli::DW_AT_name);
            let qualified_name = name.as_deref().filter(|_| !in_function).and_then(|n| parent_scope.as_deref().map(|s| scoped(Some(s), n)));
            if kind.is_record() && !in_function {
                frame.scope = name.as_deref().map(|n| scoped(parent_scope.as_deref(), n));
            }
            let stub_signature = match entry.attr_value(gimli::DW_AT_signature) {
                Some(gimli::AttributeValue::DebugTypesRef(sig)) => Some(sig_key(sig.0)),
                _ => None,
            };
            if let Some(k) = stub_signature {
                sigs.stubs.push((global_offset, k));
            }
            let mut die = Die::blank(global_offset, unit_index, kind);
            die.name = name;
            die.qualified_name = qualified_name;
            die.byte_size = number(entry, gimli::DW_AT_byte_size);
            die.alignment = number(entry, gimli::DW_AT_alignment);
            die.target = target;
            die.declaration = flag(entry, gimli::DW_AT_declaration) || stub_signature.is_some();
            die.encoding = if kind == Kind::Base { encoding_of(entry) } else { None };
            if kind == Kind::MemberPointer {
                die.container = reference(rf, entry, gimli::DW_AT_containing_type);
            }
            // A type declared inside a record is one of its nested types.
            if let Some(pi) = parent_die
                && matches!(kind, Kind::Struct | Kind::Class | Kind::Union | Kind::Enum | Kind::Typedef)
                && let Some(p) = out.dies.get_mut(pi)
                && p.kind.is_record()
                && die.name.is_some()
            {
                if p.extras.len() >= MAX_MEMBERS {
                    p.items_capped = true;
                } else {
                    let mut x = Extra::new(ExtraKind::NestedType, die.name.clone(), Some(global_offset));
                    x.access = access_of(entry);
                    p.extras.push(x);
                }
            }
            if let Some(spec) = reference(rf, entry, gimli::DW_AT_specification) {
                sigs.specs.push((out.dies.len(), spec));
            }
            out.by_offset.insert(global_offset, out.dies.len());
            frame.die = Some(out.dies.len());
            out.dies.push(die);
        } else if let (Some((di, ei)), true) = (parent.and_then(|p| p.method), tag == gimli::DW_TAG_formal_parameter) {
            if let Some(x) = out.dies.get_mut(di).and_then(|d| d.extras.get_mut(ei)) {
                if x.params.is_empty() && !flag(entry, gimli::DW_AT_artificial) {
                    x.is_static = true;
                } else if x.params.is_empty() {
                    x.is_static = false;
                }
                if x.params.len() < MAX_MEMBERS {
                    x.params.push(reference(rf, entry, gimli::DW_AT_type));
                }
            }
        } else if let Some(pi) = parent_die {
            // A static data member's declaration: DW_TAG_variable inside the record (DWARF 5) or
            // an external or declared DW_TAG_member (earlier versions). Its definition outside the
            // record names it by DW_AT_specification.
            if !in_function
                && (tag == gimli::DW_TAG_variable
                    || (tag == gimli::DW_TAG_member && (flag(entry, gimli::DW_AT_external) || flag(entry, gimli::DW_AT_declaration))))
                && decls.len() < MAX_RETAINED
            {
                let name = text(dwarf, unit, entry, gimli::DW_AT_name).map(|n| scoped(parent_scope.as_deref(), &n));
                let linkage_name = text(dwarf, unit, entry, gimli::DW_AT_linkage_name).or_else(|| text(dwarf, unit, entry, gimli::DW_AT_MIPS_linkage_name));
                decls.insert(global_offset, VarDecl { name, linkage_name, ty: reference(rf, entry, gimli::DW_AT_type) });
            }
            if let Some(parent_die) = out.dies.get_mut(pi)
                && let Some(ei) = add_child(dwarf, unit, rf, entry, tag, parent_die)
            {
                frame.method = Some((pi, ei));
            }
        } else if let (Some(fi), true) = (parent_func, limits.locals && matches!(tag, gimli::DW_TAG_variable | gimli::DW_TAG_formal_parameter)) {
            if out.functions.len() + out.locals.len() >= MAX_LOCALS {
                out.locals_cap_hit = true;
            } else {
                let mut l = Local::new(
                    global_offset,
                    unit_index,
                    fi,
                    text(dwarf, unit, entry, gimli::DW_AT_name),
                    reference(rf, entry, gimli::DW_AT_type),
                    Some(tag == gimli::DW_TAG_formal_parameter),
                    local_location(dwarf, unit, entry, out.isa),
                );
                l.origin = reference(rf, entry, gimli::DW_AT_abstract_origin);
                let fb = out.functions.get(fi).and_then(|f| f.frame_base.clone());
                let (text, ranges, total) = describe_location(dwarf, unit, entry, fb.as_ref(), out.isa);
                l.location_text = text;
                l.ranges = ranges;
                l.ranges_total = total;
                if let Some(f) = out.functions.get_mut(fi) {
                    f.locals += 1;
                }
                out.locals.push(l);
            }
        } else if tag == gimli::DW_TAG_variable && !in_function {
            variable(dwarf, unit, rf, entry, global_offset, unit_index, parent_scope.as_deref(), out, decls, pending);
        }
        stack.push(frame);
    }
}

/// `DW_AT_accessibility`.
fn access_of(e: &gimli::DebuggingInformationEntry<R<'_>>) -> Option<Access> {
    let n = match e.attr_value(gimli::DW_AT_accessibility)? {
        gimli::AttributeValue::Accessibility(a) => u64::from(a.0),
        v => v.udata_value()?,
    };
    match n {
        1 => Some(Access::Public),
        2 => Some(Access::Protected),
        3 => Some(Access::Private),
        _ => None,
    }
}

/// `DW_AT_virtuality`: 0 none, 1 virtual, 2 pure virtual.
fn virtuality_of(e: &gimli::DebuggingInformationEntry<R<'_>>) -> u64 {
    match e.attr_value(gimli::DW_AT_virtuality) {
        Some(gimli::AttributeValue::Virtuality(v)) => u64::from(v.0),
        Some(v) => v.udata_value().unwrap_or(0),
        None => 0,
    }
}

/// Adds the entry to its record; returns the index of a method it added, so its parameters can follow.
fn add_child(
    dwarf: &gimli::Dwarf<R<'_>>,
    unit: &gimli::Unit<R<'_>>,
    rf: Refs,
    e: &gimli::DebuggingInformationEntry<R<'_>>,
    tag: gimli::DwTag,
    parent: &mut Die,
) -> Option<usize> {
    let is_static_member =
        (tag == gimli::DW_TAG_member && (flag(e, gimli::DW_AT_external) || flag(e, gimli::DW_AT_declaration))) || tag == gimli::DW_TAG_variable;
    match (tag, parent.kind) {
        (gimli::DW_TAG_member | gimli::DW_TAG_variable | gimli::DW_TAG_inheritance, k) if k.is_record() => {
            let virtual_base = tag == gimli::DW_TAG_inheritance && virtuality_of(e) != 0;
            if is_static_member || virtual_base {
                // Neither takes storage at an offset the layout can show: a static data member
                // lives outside the object, a virtual base is found through the virtual base table.
                if parent.extras.len() >= MAX_MEMBERS {
                    parent.items_capped = true;
                    return None;
                }
                let kind = if virtual_base { ExtraKind::VirtualBase } else { ExtraKind::StaticMember };
                let mut x = Extra::new(kind, text(dwarf, unit, e, gimli::DW_AT_name), reference(rf, e, gimli::DW_AT_type));
                x.linkage_name = text(dwarf, unit, e, gimli::DW_AT_linkage_name);
                x.access = access_of(e);
                x.is_virtual = virtual_base;
                parent.extras.push(x);
                return None;
            }
            if parent.members.len() >= MAX_MEMBERS {
                parent.items_capped = true;
                return None;
            }
            parent.members.push(Member {
                name: text(dwarf, unit, e, gimli::DW_AT_name),
                ty: reference(rf, e, gimli::DW_AT_type),
                location: member_location(unit, e),
                byte_size: number(e, gimli::DW_AT_byte_size),
                bit_size: number(e, gimli::DW_AT_bit_size),
                data_bit_offset: number(e, gimli::DW_AT_data_bit_offset),
                legacy_bit_offset: number(e, gimli::DW_AT_bit_offset),
                artificial: flag(e, gimli::DW_AT_artificial),
                base_class: tag == gimli::DW_TAG_inheritance,
            });
        }
        (gimli::DW_TAG_subprogram, k) if k.is_record() => {
            if parent.extras.len() >= MAX_MEMBERS {
                parent.items_capped = true;
                return None;
            }
            let mut x = Extra::new(ExtraKind::Method, text(dwarf, unit, e, gimli::DW_AT_name), None);
            x.linkage_name = text(dwarf, unit, e, gimli::DW_AT_linkage_name).or_else(|| text(dwarf, unit, e, gimli::DW_AT_MIPS_linkage_name));
            x.ret = reference(rf, e, gimli::DW_AT_type);
            x.access = access_of(e);
            let v = virtuality_of(e);
            x.is_virtual = v != 0;
            x.pure = v == 2;
            x.artificial = flag(e, gimli::DW_AT_artificial);
            // No `this` parameter seen yet: a static method until one is.
            x.is_static = true;
            if let Some(gimli::AttributeValue::Exprloc(expr)) = e.attr_value(gimli::DW_AT_vtable_elem_location)
                && let Ok(Some(gimli::Operation::UnsignedConstant { value } | gimli::Operation::PlusConstant { value })) =
                    expr.operations(unit.encoding()).next()
            {
                x.vtable_offset = value.checked_mul(u64::from(unit.header.address_size()));
            }
            parent.extras.push(x);
            return Some(parent.extras.len() - 1);
        }
        (gimli::DW_TAG_enumerator, Kind::Enum) => {
            if parent.enumerators.len() >= MAX_MEMBERS {
                parent.items_capped = true;
                return None;
            }
            if let (Some(name), Some(raw)) = (text(dwarf, unit, e, gimli::DW_AT_name), enumerator_value(e)) {
                parent.enumerators.push(Enumerator { name, raw });
            }
        }
        (gimli::DW_TAG_subrange_type, Kind::Array) => {
            if parent.dims.len() >= MAX_MEMBERS {
                parent.items_capped = true;
                return None;
            }
            parent.dims.push(dim_of(e));
        }
        (gimli::DW_TAG_formal_parameter, Kind::Subroutine) => {
            if parent.params.len() >= MAX_MEMBERS {
                parent.items_capped = true;
                return None;
            }
            parent.params.push(reference(rf, e, gimli::DW_AT_type));
        }
        (gimli::DW_TAG_unspecified_parameters, Kind::Subroutine) => parent.variadic = true,
        _ => {}
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn variable(
    dwarf: &gimli::Dwarf<R<'_>>,
    unit: &gimli::Unit<R<'_>>,
    rf: Refs,
    e: &gimli::DebuggingInformationEntry<R<'_>>,
    offset: u64,
    unit_index: usize,
    scope: Option<&str>,
    out: &mut DwarfTypes,
    decls: &mut HashMap<u64, VarDecl>,
    pending: &mut Vec<PendingGlobal>,
) {
    let name = text(dwarf, unit, e, gimli::DW_AT_name).map(|n| scoped(scope, &n));
    let linkage_name = text(dwarf, unit, e, gimli::DW_AT_linkage_name).or_else(|| text(dwarf, unit, e, gimli::DW_AT_MIPS_linkage_name));
    let ty = reference(rf, e, gimli::DW_AT_type);
    if flag(e, gimli::DW_AT_declaration) {
        if decls.len() < MAX_RETAINED {
            decls.insert(offset, VarDecl { name, linkage_name, ty });
        }
        return;
    }
    if e.attr_value(gimli::DW_AT_location).is_none() {
        return;
    }
    let Some(address) = fixed_address(dwarf, unit, e) else {
        out.variables_without_fixed_address += 1;
        return;
    };
    if address == 0 && !out.relocatable_object {
        out.dropped_by_linker += 1;
        return;
    }
    let spec = reference(rf, e, gimli::DW_AT_specification).or_else(|| reference(rf, e, gimli::DW_AT_abstract_origin));
    pending
        .push(PendingGlobal { global: Global { offset, unit: unit_index, name, linkage_name, address, ty, external: flag(e, gimli::DW_AT_external) }, spec });
}

/// Type signatures: where each type unit's type is, and the stubs that name one.
#[derive(Default)]
struct Sigs {
    /// Placeholder key to the type's offset; none when two units share the key.
    types: HashMap<u64, Option<u64>>,
    /// Declaration entries that carry `DW_AT_signature`: (entry offset, key).
    stubs: Vec<(u64, u64)>,
    /// Type entries that complete an earlier declaration: (index into `dies`, declaration offset).
    /// A type unit holds the namespaced declaration and, beside it, the definition.
    specs: Vec<(usize, u64)>,
}

/// Replace signature placeholders and stub references with the real type offsets.
fn resolve_signatures(out: &mut DwarfTypes, sigs: &Sigs, pending: &mut [PendingGlobal]) {
    let alias: HashMap<u64, u64> = sigs.stubs.iter().filter_map(|(stub, key)| Some((*stub, (*sigs.types.get(key)?)?))).collect();
    let mut unresolved = 0usize;
    let mut fix = |o: &mut Option<u64>| {
        let Some(v) = *o else { return };
        if v >= SIG_BASE {
            match sigs.types.get(&v) {
                Some(Some(t)) => *o = Some(*t),
                _ => unresolved += 1,
            }
        } else if let Some(t) = alias.get(&v) {
            *o = Some(*t);
        }
    };
    for d in &mut out.dies {
        fix(&mut d.target);
        d.params.iter_mut().for_each(&mut fix);
        d.members.iter_mut().for_each(|m| fix(&mut m.ty));
    }
    out.globals.iter_mut().for_each(|g| fix(&mut g.ty));
    pending.iter_mut().for_each(|p| fix(&mut p.global.ty));
    out.locals.iter_mut().for_each(|l| fix(&mut l.ty));
    out.unresolved_signatures = unresolved;
    // A definition that completes a declaration takes the declaration's scope.
    for (i, spec) in &sigs.specs {
        let q = out.die(*spec).and_then(|d| d.qualified_name.clone());
        if let Some(d) = out.dies.get_mut(*i)
            && d.qualified_name.is_none()
        {
            d.qualified_name = q;
        }
    }
}

/// A function or local that names an abstract origin without a name or type of its own takes
/// them from the origin.
fn resolve_origins(out: &mut DwarfTypes) {
    let by_off: HashMap<u64, usize> = out.locals.iter().enumerate().map(|(i, l)| (l.offset, i)).collect();
    let picks: Vec<(usize, Option<String>, Option<u64>)> = out
        .locals
        .iter()
        .enumerate()
        .filter(|(_, l)| l.origin.is_some() && (l.name.is_none() || l.ty.is_none()))
        .filter_map(|(i, l)| {
            let o = out.locals.get(*by_off.get(&l.origin?)?)?;
            Some((i, o.name.clone(), o.ty))
        })
        .collect();
    for (i, name, ty) in picks {
        if let Some(l) = out.locals.get_mut(i) {
            l.name = l.name.take().or(name);
            l.ty = l.ty.or(ty);
        }
    }
    let f_by_off: HashMap<u64, usize> = out.functions.iter().enumerate().map(|(i, f)| (f.offset, i)).collect();
    let picks: Vec<(usize, Option<String>, Option<String>)> = out
        .functions
        .iter()
        .enumerate()
        .filter(|(_, f)| f.origin.is_some() && (f.name.is_none() || f.linkage_name.is_none()))
        .filter_map(|(i, f)| {
            let o = out.functions.get(*f_by_off.get(&f.origin?)?)?;
            Some((i, o.name.clone(), o.linkage_name.clone()))
        })
        .collect();
    for (i, name, linkage) in picks {
        if let Some(f) = out.functions.get_mut(i) {
            f.name = f.name.take().or(name);
            f.linkage_name = f.linkage_name.take().or(linkage);
        }
    }
}

fn function_address(dwarf: &gimli::Dwarf<R<'_>>, unit: &gimli::Unit<R<'_>>, e: &gimli::DebuggingInformationEntry<R<'_>>) -> Option<u64> {
    let v = e.attr_value(gimli::DW_AT_low_pc)?;
    dwarf.attr_address(unit, v).ok().flatten()
}

/// Where a local variable or parameter lives, from its `DW_AT_location`.
fn local_location(dwarf: &gimli::Dwarf<R<'_>>, unit: &gimli::Unit<R<'_>>, e: &gimli::DebuggingInformationEntry<R<'_>>, isa: Isa) -> LocalLocation {
    match e.attr_value(gimli::DW_AT_location) {
        None => LocalLocation::NoLocation,
        Some(gimli::AttributeValue::Exprloc(expr)) => {
            let mut ops = expr.operations(unit.encoding());
            let Ok(Some(first)) = ops.next() else { return LocalLocation::Expression };
            let single = matches!(ops.next(), Ok(None));
            if !single {
                return LocalLocation::Expression;
            }
            match first {
                gimli::Operation::FrameOffset { offset } => LocalLocation::FrameOffset { offset },
                gimli::Operation::Register { register } => {
                    LocalLocation::Register { register: register.0, register_name: dwarf_register_name(isa, register.0) }
                }
                gimli::Operation::RegisterOffset { register, offset, .. } => {
                    LocalLocation::RegisterOffset { register: register.0, offset, register_name: dwarf_register_name(isa, register.0) }
                }
                gimli::Operation::Address { address } => LocalLocation::FixedAddress { address },
                gimli::Operation::AddressIndex { index } => match dwarf.address(unit, index) {
                    Ok(address) => LocalLocation::FixedAddress { address },
                    Err(_) => LocalLocation::Expression,
                },
                _ => LocalLocation::Expression,
            }
        }
        Some(gimli::AttributeValue::LocationListsRef(_) | gimli::AttributeValue::DebugLocListsIndex(_) | gimli::AttributeValue::SecOffset(_)) => {
            LocalLocation::LocationList
        }
        Some(_) => LocalLocation::Expression,
    }
}

/// `DW_AT_frame_base`, when it is a register, a register plus a constant, or the CFA.
fn frame_base_of(unit: &gimli::Unit<R<'_>>, e: &gimli::DebuggingInformationEntry<R<'_>>) -> Option<FrameBase> {
    let gimli::AttributeValue::Exprloc(expr) = e.attr_value(gimli::DW_AT_frame_base)? else { return None };
    let mut ops = expr.operations(unit.encoding());
    let first = ops.next().ok()??;
    if ops.next().ok()?.is_some() {
        return None;
    }
    match first {
        gimli::Operation::Register { register } => Some(FrameBase::Register { register: register.0, offset: 0 }),
        gimli::Operation::RegisterOffset { register, offset, .. } => Some(FrameBase::Register { register: register.0, offset }),
        gimli::Operation::CallFrameCFA => Some(FrameBase::Cfa),
        _ => None,
    }
}

/// The location as text, and the ranges of a location list (capped, with the full count).
fn describe_location(
    dwarf: &gimli::Dwarf<R<'_>>,
    unit: &gimli::Unit<R<'_>>,
    e: &gimli::DebuggingInformationEntry<R<'_>>,
    frame_base: Option<&FrameBase>,
    isa: Isa,
) -> (Option<String>, Vec<LocRange>, usize) {
    let addr = |i: u64| -> Option<u64> { dwarf.address(unit, gimli::DebugAddrIndex(usize::try_from(i).ok()?)).ok() };
    let cx = Cx { isa, frame_base, addr: &addr };
    let enc = unit.encoding();
    match e.attr_value(gimli::DW_AT_location) {
        None => (None, Vec::new(), 0),
        Some(gimli::AttributeValue::Exprloc(expr)) => (Some(describe_expression(expr, enc, &cx)), Vec::new(), 0),
        Some(v @ (gimli::AttributeValue::LocationListsRef(_) | gimli::AttributeValue::DebugLocListsIndex(_) | gimli::AttributeValue::SecOffset(_))) => {
            let Ok(Some(mut it)) = dwarf.attr_locations(unit, v) else { return (Some("location list that could not be read".into()), Vec::new(), 0) };
            let mut ranges = Vec::new();
            let mut total = 0usize;
            while let Ok(Some(entry)) = it.next() {
                total += 1;
                if ranges.len() < MAX_RANGES {
                    ranges.push(LocRange { start: entry.range.begin, end: entry.range.end, text: describe_expression(entry.data, enc, &cx) });
                } else if total > 100_000 {
                    break;
                }
            }
            (Some(ranges_text(&ranges, total)), ranges, total)
        }
        Some(_) => (None, Vec::new(), 0),
    }
}
