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
//! ones. Supplementary files are not followed. Function-local variables and parameters are kept
//! only when [`Limits::locals`] asks, in [`DwarfTypes::locals`], apart from the globals.
//! The same model also holds what [`crate::pdb_types`] reads from a PDB file.

use crate::dwarf_units::section;
use crate::{FormatError, hex_addr};
use object::Object;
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
}

impl Kind {
    pub const ALL: [Kind; 15] = [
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
}

impl Function {
    pub fn new(offset: u64, unit: usize, name: Option<String>, low_pc: Option<u64>, external: bool) -> Function {
        Function { offset, unit, name, linkage_name: None, low_pc, external, locals: 0, origin: None }
    }
}

impl Local {
    pub fn new(offset: u64, unit: usize, function: usize, name: Option<String>, ty: Option<u64>, parameter: Option<bool>, location: LocalLocation) -> Local {
        Local { offset, unit, function, name, ty, parameter, location, origin: None }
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

/// A reference attribute as an offset (see [`TYPES_BASE`]); a type signature becomes a
/// placeholder resolved after every unit has been read.
fn reference(base: u64, e: &gimli::DebuggingInformationEntry<R<'_>>, at: gimli::DwAt) -> Option<u64> {
    match e.attr_value(at)? {
        gimli::AttributeValue::UnitRef(o) => base.checked_add(o.0 as u64),
        gimli::AttributeValue::DebugInfoRef(o) => Some(o.0 as u64),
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

/// Read type entries and fixed-address variables from an ELF, Mach-O (including a `.dSYM`
/// file) or PE file's DWARF sections.
pub fn read(data: &[u8], limits: Limits) -> Result<DwarfTypes, FormatError> {
    let file = object::File::parse(data).map_err(|e| FormatError::Malformed(format!("not a readable object file: {e}")))?;
    let mut out =
        DwarfTypes { little_endian: file.is_little_endian(), relocatable_object: file.kind() == object::ObjectKind::Relocatable, ..Default::default() };
    let endian = if out.little_endian { gimli::RunTimeEndian::Little } else { gimli::RunTimeEndian::Big };
    let mut issues = Vec::new();
    let loaded: Result<gimli::DwarfSections<Cow<'_, [u8]>>, gimli::Error> =
        gimli::DwarfSections::load(|id| Ok::<_, gimli::Error>(section(&file, id.name(), &mut issues)));
    let loaded = loaded.map_err(|e| FormatError::Malformed(format!("debug sections: {e}")))?;
    out.issues.append(&mut issues);
    for n in [".debug_info", ".debug_types", ".debug_abbrev", ".debug_str", ".debug_line_str", ".debug_str_offsets", ".debug_addr"] {
        if file.section_by_name(n).or_else(|| file.section_by_name(&format!("__{}", n.trim_start_matches('.')))).is_some() {
            out.sections_found.push(n.to_string());
        }
    }
    let dwarf = loaded.borrow(|s| gimli::EndianSlice::new(s, endian));
    let mut decls: HashMap<u64, VarDecl> = HashMap::new();
    let mut pending: Vec<PendingGlobal> = Vec::new();
    let mut sigs = Sigs::default();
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
            out.units.push(UnitInfo { offset: 0, name: None, version: unit.header.version(), address_size: unit.header.address_size(), type_unit });
            read_unit(&dwarf, &unit, unit_index, &limits, &mut out, &mut decls, &mut pending, &mut sigs);
        }
    }
    resolve_signatures(&mut out, &sigs, &mut pending);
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
) {
    let section_base = if unit.header.section() == gimli::SectionId::DebugTypes { TYPES_BASE } else { 0 };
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
        let mut frame = Frame { die: None, in_function, func: parent_func, scope: if in_function { None } else { parent_scope.clone() } };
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
                f.origin = reference(base, entry, gimli::DW_AT_specification).or_else(|| reference(base, entry, gimli::DW_AT_abstract_origin));
                frame.func = Some(out.functions.len());
                out.functions.push(f);
            }
        } else if let Some(kind) = kind_of(tag) {
            let target = reference(base, entry, gimli::DW_AT_type);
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
            let die = Die {
                offset: global_offset,
                unit: unit_index,
                kind,
                name,
                qualified_name,
                byte_size: number(entry, gimli::DW_AT_byte_size),
                alignment: number(entry, gimli::DW_AT_alignment),
                target,
                declaration: flag(entry, gimli::DW_AT_declaration) || stub_signature.is_some(),
                encoding: if kind == Kind::Base { encoding_of(entry) } else { None },
                members: Vec::new(),
                enumerators: Vec::new(),
                dims: Vec::new(),
                params: Vec::new(),
                variadic: false,
                items_capped: false,
            };
            if let Some(spec) = reference(base, entry, gimli::DW_AT_specification) {
                sigs.specs.push((out.dies.len(), spec));
            }
            out.by_offset.insert(global_offset, out.dies.len());
            frame.die = Some(out.dies.len());
            out.dies.push(die);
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
                decls.insert(global_offset, VarDecl { name, linkage_name, ty: reference(base, entry, gimli::DW_AT_type) });
            }
            if let Some(parent_die) = out.dies.get_mut(pi) {
                add_child(dwarf, unit, base, entry, tag, parent_die);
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
                    reference(base, entry, gimli::DW_AT_type),
                    Some(tag == gimli::DW_TAG_formal_parameter),
                    local_location(dwarf, unit, entry),
                );
                l.origin = reference(base, entry, gimli::DW_AT_abstract_origin);
                if let Some(f) = out.functions.get_mut(fi) {
                    f.locals += 1;
                }
                out.locals.push(l);
            }
        } else if tag == gimli::DW_TAG_variable && !in_function {
            variable(dwarf, unit, base, entry, global_offset, unit_index, parent_scope.as_deref(), out, decls, pending);
        }
        stack.push(frame);
    }
}

fn add_child(
    dwarf: &gimli::Dwarf<R<'_>>,
    unit: &gimli::Unit<R<'_>>,
    base: u64,
    e: &gimli::DebuggingInformationEntry<R<'_>>,
    tag: gimli::DwTag,
    parent: &mut Die,
) {
    match (tag, parent.kind) {
        (gimli::DW_TAG_member | gimli::DW_TAG_inheritance, k) if k.is_record() => {
            // A static data member is a declaration or external member, not part of the layout.
            if tag == gimli::DW_TAG_member && (flag(e, gimli::DW_AT_external) || flag(e, gimli::DW_AT_declaration)) {
                return;
            }
            if parent.members.len() >= MAX_MEMBERS {
                parent.items_capped = true;
                return;
            }
            parent.members.push(Member {
                name: text(dwarf, unit, e, gimli::DW_AT_name),
                ty: reference(base, e, gimli::DW_AT_type),
                location: member_location(unit, e),
                byte_size: number(e, gimli::DW_AT_byte_size),
                bit_size: number(e, gimli::DW_AT_bit_size),
                data_bit_offset: number(e, gimli::DW_AT_data_bit_offset),
                legacy_bit_offset: number(e, gimli::DW_AT_bit_offset),
                artificial: flag(e, gimli::DW_AT_artificial),
                base_class: tag == gimli::DW_TAG_inheritance,
            });
        }
        (gimli::DW_TAG_enumerator, Kind::Enum) => {
            if parent.enumerators.len() >= MAX_MEMBERS {
                parent.items_capped = true;
                return;
            }
            if let (Some(name), Some(raw)) = (text(dwarf, unit, e, gimli::DW_AT_name), enumerator_value(e)) {
                parent.enumerators.push(Enumerator { name, raw });
            }
        }
        (gimli::DW_TAG_subrange_type, Kind::Array) => {
            if parent.dims.len() >= MAX_MEMBERS {
                parent.items_capped = true;
                return;
            }
            parent.dims.push(dim_of(e));
        }
        (gimli::DW_TAG_formal_parameter, Kind::Subroutine) => {
            if parent.params.len() >= MAX_MEMBERS {
                parent.items_capped = true;
                return;
            }
            parent.params.push(reference(base, e, gimli::DW_AT_type));
        }
        (gimli::DW_TAG_unspecified_parameters, Kind::Subroutine) => parent.variadic = true,
        _ => {}
    }
}

#[allow(clippy::too_many_arguments)]
fn variable(
    dwarf: &gimli::Dwarf<R<'_>>,
    unit: &gimli::Unit<R<'_>>,
    base: u64,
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
    let ty = reference(base, e, gimli::DW_AT_type);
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
    let spec = reference(base, e, gimli::DW_AT_specification).or_else(|| reference(base, e, gimli::DW_AT_abstract_origin));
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
fn local_location(dwarf: &gimli::Dwarf<R<'_>>, unit: &gimli::Unit<R<'_>>, e: &gimli::DebuggingInformationEntry<R<'_>>) -> LocalLocation {
    match e.attr_value(gimli::DW_AT_location) {
        None => LocalLocation::NoLocation,
        Some(gimli::AttributeValue::Exprloc(expr)) => {
            let mut ops = expr.operations(unit.encoding());
            let Ok(Some(first)) = ops.next() else { return LocalLocation::Expression };
            let single = matches!(ops.next(), Ok(None));
            match first {
                gimli::Operation::FrameOffset { offset } => LocalLocation::FrameOffset { offset },
                gimli::Operation::Register { register } => LocalLocation::Register { register: register.0, register_name: None },
                gimli::Operation::RegisterOffset { register, offset, .. } => {
                    LocalLocation::RegisterOffset { register: register.0, offset, register_name: None }
                }
                gimli::Operation::Address { address } if single => LocalLocation::FixedAddress { address },
                gimli::Operation::AddressIndex { index } if single => match dwarf.address(unit, index) {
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
