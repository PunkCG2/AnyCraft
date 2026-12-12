//! Layouts, C-style spellings and C declaration text for the type entries
//! [`crate::dwarf_types`] reads. Every walk over references is depth-capped, so a type that
//! reaches itself (through a hostile file, or by value) ends instead of looping.
//!
//! DWARF records what the compiler laid out, not the source text: macros, `#pragma pack`,
//! attributes and whether a trailing array is a flexible array member are not recorded, so the
//! results mark those as unknown rather than guess.

use crate::c_decl;
use crate::dwarf_types::{Access, Die, DwarfTypes, Encoding, Extra, ExtraKind, Kind, Member, RawValue, SourceLoc};
use crate::hex_addr;
use serde::Serialize;
use serde_json::Number;
use std::collections::BTreeSet;
use std::fmt::Write as _;

const MAX_WALK: usize = 48;

#[derive(Debug, Clone, Serialize)]
pub struct ChainStep {
    #[serde(with = "hex_addr")]
    pub die_offset: u64,
    pub kind: Kind,
    pub name: Option<String>,
}

/// A reference to another type with its identity, spelling and wrapper chain.
#[derive(Debug, Clone, Serialize)]
pub struct TypeRef {
    /// The entry's offset in `.debug_info`; none means `void`.
    #[serde(with = "hex_addr::opt")]
    pub die_offset: Option<u64>,
    pub text: String,
    pub kind: Option<Kind>,
    pub size: Option<u64>,
    /// Typedef, pointer, reference and qualifier entries between this reference and the first
    /// type that is not one of them, outermost first.
    pub chain: Vec<ChainStep>,
    /// That first non-wrapper entry; none for `void` or an unresolved reference.
    #[serde(with = "hex_addr::opt")]
    pub terminal: Option<u64>,
    pub unresolved: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct Field {
    pub name: Option<String>,
    /// Byte offset of the field (of its first bit for a bit-field).
    pub offset: Option<u64>,
    pub size: Option<u64>,
    /// Bit offset from the start of the record, little-endian numbering, for a bit-field.
    pub bit_offset: Option<u64>,
    pub bit_size: Option<u64>,
    pub alignment: Option<u64>,
    #[serde(rename = "type")]
    pub ty: TypeRef,
    pub base_class: bool,
    pub artificial: bool,
}

/// A record entry that takes no storage by itself: a static data member, a member function, a
/// nested type or a virtual base class.
#[derive(Debug, Clone, Serialize)]
pub struct OtherMember {
    pub kind: ExtraKind,
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub linkage_name: Option<String>,
    /// A static member's type, a nested type, or a virtual base's class.
    #[serde(rename = "type")]
    pub ty: Option<TypeRef>,
    /// A method's signature as C-style text.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
    pub access: Option<Access>,
    pub is_virtual: bool,
    pub pure: bool,
    pub is_static: bool,
    pub artificial: bool,
    /// For a method that introduces a virtual function: the slot's byte offset in the table.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vtable_offset: Option<u64>,
    /// For a virtual base: where the object holds its table pointer, and the base's table index.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vbptr_offset: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vbtable_index: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct EnumeratorOut {
    pub name: String,
    pub value: Number,
}

#[derive(Debug, Clone, Serialize)]
pub struct UnitRef {
    #[serde(with = "hex_addr")]
    pub offset: u64,
    pub name: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct TypeLayout {
    #[serde(with = "hex_addr")]
    pub die_offset: u64,
    pub unit: Option<UnitRef>,
    pub kind: Kind,
    pub name: Option<String>,
    /// The name with its enclosing C++ namespaces and records, when it has any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub qualified_name: Option<String>,
    pub text: String,
    /// The entry is a declaration only: the type is defined elsewhere and has no layout here.
    pub incomplete: bool,
    pub size: Option<u64>,
    pub alignment: Option<u64>,
    /// `attribute` (DW_AT_alignment), `derived` (from member and base type sizes) or `unknown`.
    pub alignment_source: &'static str,
    /// `natural`, `likely_packed` or `unknown`; a hint from member offsets, not from source.
    pub packing: &'static str,
    /// Always `unknown`: DWARF does not say what the source text, macros or pragmas were.
    pub source_authority: &'static str,
    /// `unknown` when the last field is an array with no known bound.
    pub flexible_array_tail: Option<&'static str>,
    pub fields: Vec<Field>,
    /// Static members, methods, nested types and virtual bases: not part of the layout.
    pub other_members: Vec<OtherMember>,
    pub enumerators: Vec<EnumeratorOut>,
    pub signed: Option<bool>,
    pub dimensions: Vec<crate::dwarf_types::Dim>,
    pub encoding: Option<Encoding>,
    /// What a typedef, pointer, reference, qualifier or enum points to; the element of an array;
    /// the return type of a subroutine.
    pub target: Option<TypeRef>,
    pub parameters: Vec<TypeRef>,
    pub variadic: bool,
    pub chain: Vec<ChainStep>,
    #[serde(with = "hex_addr::opt")]
    pub terminal: Option<u64>,
    pub items_capped: bool,
    /// The class a member pointer or member function type belongs to.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub container: Option<TypeRef>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub representation: Option<&'static str>,
    /// Where the type was declared, when the debug data says.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<SourceLoc>,
}

/// C declaration text for a type and what it needs, with a check against the DWARF size.
#[derive(Debug, Clone, Serialize)]
pub struct CDeclaration {
    pub text: String,
    /// The types declared, dependencies first.
    pub declares: Vec<String>,
    pub warnings: Vec<String>,
    /// Our own C parser accepted the text.
    pub parses: bool,
    pub parse_error: Option<String>,
    pub dwarf_size: Option<u64>,
    pub c_size: Option<u64>,
    /// The size our C layout gives the root type equals the DWARF size.
    pub size_matches: Option<bool>,
}

fn sign_extend(value: u64, bits: u8) -> i64 {
    if bits >= 64 || bits == 0 {
        return value as i64;
    }
    let shift = 64 - u32::from(bits);
    ((value << shift) as i64) >> shift
}

impl DwarfTypes {
    fn walk_die(&self, off: Option<u64>) -> Option<&Die> {
        self.die(off?)
    }

    fn pointer_bytes(&self, die: &Die) -> u64 {
        self.unit_of(die).map_or(8, |u| u64::from(u.address_size))
    }

    /// Size in bytes, when the entries give or imply one.
    pub fn size_of(&self, off: Option<u64>) -> Option<u64> {
        let mut cur = off;
        for _ in 0..MAX_WALK {
            let die = self.walk_die(cur)?;
            return match die.kind {
                Kind::Struct | Kind::Class | Kind::Union | Kind::Base => die.byte_size,
                Kind::Enum => die.byte_size.or_else(|| self.size_of(die.target)),
                Kind::Pointer | Kind::Reference | Kind::RvalueReference => Some(die.byte_size.unwrap_or_else(|| self.pointer_bytes(die))),
                Kind::Subroutine => None,
                Kind::MemberPointer => {
                    // Without a recorded size: a data member pointer is one offset, a member
                    // function pointer an address and an adjustment.
                    let fun = self.walk_die(die.target).is_some_and(|t| t.kind == Kind::Subroutine);
                    Some(die.byte_size.unwrap_or_else(|| self.pointer_bytes(die) * if fun { 2 } else { 1 }))
                }
                Kind::Array => {
                    if let Some(s) = die.byte_size {
                        return Some(s);
                    }
                    let mut n = self.size_of(die.target)?;
                    if die.dims.is_empty() {
                        return None;
                    }
                    for d in &die.dims {
                        n = n.checked_mul(d.count?)?;
                    }
                    Some(n)
                }
                Kind::Typedef | Kind::Const | Kind::Volatile | Kind::Restrict | Kind::Atomic => {
                    cur = die.target;
                    continue;
                }
            };
        }
        None
    }

    /// Alignment in bytes and where it came from. Derived alignment assumes natural alignment
    /// for scalars, capped at 4 on a 32-bit target (the common ABIs differ for 8-byte scalars).
    pub fn align_of(&self, off: Option<u64>) -> Option<(u64, &'static str)> {
        self.align_walk(off, 0)
    }

    fn align_walk(&self, off: Option<u64>, depth: usize) -> Option<(u64, &'static str)> {
        if depth > MAX_WALK {
            return None;
        }
        let die = self.walk_die(off)?;
        if let Some(a) = die.alignment.filter(|a| *a > 0) {
            return Some((a, "attribute"));
        }
        let scalar = |size: u64, cap: u64| -> Option<(u64, &'static str)> { (size.is_power_of_two() && size <= 16).then(|| (size.min(cap), "derived")) };
        let cap = if self.pointer_bytes(die) <= 4 { 4 } else { 16 };
        match die.kind {
            Kind::Base => scalar(die.byte_size?, cap),
            Kind::Enum => scalar(self.size_of(off)?, cap),
            Kind::Pointer | Kind::Reference | Kind::RvalueReference => scalar(self.size_of(off)?, cap),
            Kind::MemberPointer => {
                let size = self.size_of(off)?;
                (size > 0).then(|| ((1u64 << size.trailing_zeros()).min(cap.min(self.pointer_bytes(die))), "derived"))
            }
            Kind::Typedef | Kind::Const | Kind::Volatile | Kind::Restrict | Kind::Atomic | Kind::Array => self.align_walk(die.target, depth + 1),
            Kind::Struct | Kind::Class | Kind::Union => {
                if die.declaration {
                    return None;
                }
                let mut best = 1;
                let mut packed_to = u64::MAX;
                for m in &die.members {
                    let a = self.align_walk(m.ty, depth + 1)?.0;
                    best = best.max(a);
                    // A member the compiler placed off its own alignment means the record was
                    // packed: its alignment is then at most what its offsets allow.
                    if m.bit_size.is_none()
                        && let Some(o) = m.location
                        && a > 0
                        && o % a != 0
                    {
                        packed_to = packed_to.min(1u64 << o.trailing_zeros());
                    }
                }
                if packed_to != u64::MAX
                    && let Some(size) = die.byte_size
                {
                    if size > 0 {
                        packed_to = packed_to.min(1u64 << size.trailing_zeros());
                    }
                    best = best.min(packed_to);
                }
                Some((best, "derived"))
            }
            Kind::Subroutine => None,
        }
    }

    /// A C-style spelling of the type at `off` (`const char *`, `int[4]`, `struct foo`).
    pub fn spell(&self, off: Option<u64>) -> String {
        self.spell_d(off, 0)
    }

    fn spell_d(&self, off: Option<u64>, d: usize) -> String {
        if d > 32 {
            return "...".into();
        }
        let Some(o) = off else { return "void".into() };
        let Some(die) = self.die(o) else { return format!("<unresolved {o:#x}>") };
        let name = || die.name.clone().unwrap_or_else(|| "<anonymous>".into());
        match die.kind {
            Kind::Struct | Kind::Class | Kind::Union | Kind::Enum => format!("{} {}", die.kind.word(), name()),
            Kind::Base | Kind::Typedef => die.name.clone().unwrap_or_else(|| "<unnamed>".into()),
            Kind::Pointer | Kind::Reference | Kind::RvalueReference => {
                let star = match die.kind {
                    Kind::Pointer => "*",
                    Kind::Reference => "&",
                    _ => "&&",
                };
                match self.walk_die(die.target).filter(|t| t.kind == Kind::Subroutine) {
                    Some(f) => self.spell_fn(f, &format!("({star})"), d + 1),
                    None => {
                        let t = self.spell_d(die.target, d + 1);
                        if t.ends_with(['*', '&']) { format!("{t}{star}") } else { format!("{t} {star}") }
                    }
                }
            }
            Kind::Const | Kind::Volatile | Kind::Restrict | Kind::Atomic => {
                let word = match die.kind {
                    Kind::Const => "const",
                    Kind::Volatile => "volatile",
                    Kind::Restrict => "restrict",
                    _ => "_Atomic",
                };
                let t = self.spell_d(die.target, d + 1);
                if t.ends_with(['*', '&']) { format!("{t} {word}") } else { format!("{word} {t}") }
            }
            Kind::Array => {
                let mut s = self.spell_d(die.target, d + 1);
                if die.dims.is_empty() {
                    s.push_str("[]");
                }
                for dim in &die.dims {
                    match dim.count {
                        Some(n) => {
                            let _ = write!(s, "[{n}]");
                        }
                        None => s.push_str("[]"),
                    }
                }
                s
            }
            Kind::Subroutine => self.spell_fn(die, "", d + 1),
            Kind::MemberPointer => {
                let class = self
                    .walk_die(die.container)
                    .map_or_else(|| "?".to_string(), |c| c.qualified_name.clone().or_else(|| c.name.clone()).unwrap_or_else(|| "<anonymous>".into()));
                match self.walk_die(die.target).filter(|t| t.kind == Kind::Subroutine) {
                    Some(f) => self.spell_fn(f, &format!("({class}::*)"), d + 1),
                    None => format!("{} {class}::*", self.spell_d(die.target, d + 1)),
                }
            }
        }
    }

    fn spell_fn(&self, f: &Die, mid: &str, d: usize) -> String {
        let mut params: Vec<String> = f.params.iter().take(64).map(|p| self.spell_d(*p, d + 1)).collect();
        if f.variadic {
            params.push("...".into());
        }
        format!("{} {mid}({})", self.spell_d(f.target, d), params.join(", "))
    }

    /// The wrapper chain starting at `off` and the first entry that is not a wrapper.
    pub fn chain_of(&self, off: Option<u64>) -> (Vec<ChainStep>, Option<u64>) {
        let mut chain = Vec::new();
        let mut cur = off;
        for _ in 0..MAX_WALK {
            let Some(die) = self.walk_die(cur) else { return (chain, None) };
            if !die.kind.is_chain() {
                return (chain, cur);
            }
            chain.push(ChainStep { die_offset: die.offset, kind: die.kind, name: die.name.clone() });
            cur = die.target;
        }
        (chain, None)
    }

    pub fn type_ref(&self, off: Option<u64>) -> TypeRef {
        let die = self.walk_die(off);
        let (chain, terminal) = self.chain_of(off);
        TypeRef {
            die_offset: off,
            text: self.spell(off),
            kind: die.map(|d| d.kind),
            size: self.size_of(off),
            chain,
            terminal,
            unresolved: off.is_some() && die.is_none(),
        }
    }

    fn enum_signed(&self, die: &Die) -> Option<bool> {
        let t = self.walk_die(die.target)?;
        let mut cur = t;
        for _ in 0..MAX_WALK {
            match cur.kind {
                Kind::Base => return cur.encoding.map(Encoding::is_signed),
                Kind::Typedef | Kind::Const | Kind::Volatile => cur = self.walk_die(cur.target)?,
                _ => return None,
            }
        }
        None
    }

    /// The full layout of the entry at `off`.
    pub fn layout(&self, off: u64) -> Option<TypeLayout> {
        let die = self.die(off)?;
        let (chain, terminal) = if die.kind.is_chain() { self.chain_of(Some(off)) } else { (Vec::new(), Some(off)) };
        let align = self.align_of(Some(off));
        let mut fields = Vec::new();
        let mut checked = 0usize;
        let mut misaligned = 0usize;
        for m in &die.members {
            let msize = m.byte_size.or_else(|| self.size_of(m.ty));
            let mut bit_offset = None;
            if let Some(bs) = m.bit_size {
                bit_offset = match (m.data_bit_offset, m.legacy_bit_offset) {
                    (Some(d), _) => Some(d),
                    (None, Some(lb)) => {
                        let loc = m.location.unwrap_or(0).checked_mul(8);
                        if self.little_endian {
                            let storage = msize.and_then(|s| s.checked_mul(8));
                            loc.zip(storage).and_then(|(l, st)| l.checked_add(st)?.checked_sub(lb)?.checked_sub(bs))
                        } else {
                            loc.and_then(|l| l.checked_add(lb))
                        }
                    }
                    (None, None) => m.location.and_then(|l| l.checked_mul(8)),
                };
            }
            let offset = match bit_offset {
                Some(b) if m.bit_size.is_some() => Some(b / 8),
                _ => m.location.or(if die.kind == Kind::Union { Some(0) } else { None }),
            };
            let falign = self.align_of(m.ty);
            if m.bit_size.is_none()
                && let (Some(o), Some((a, _))) = (offset, falign)
            {
                checked += 1;
                if a > 0 && o % a != 0 {
                    misaligned += 1;
                }
            }
            fields.push(Field {
                name: m.name.clone(),
                offset,
                size: msize,
                bit_offset,
                bit_size: m.bit_size,
                alignment: falign.map(|a| a.0),
                ty: self.type_ref(m.ty),
                base_class: m.base_class,
                artificial: m.artificial,
            });
        }
        let packing = if !die.kind.is_record() || die.declaration || checked == 0 {
            "unknown"
        } else if misaligned > 0 {
            "likely_packed"
        } else {
            "natural"
        };
        let flexible = if die.kind.is_record() {
            die.members
                .last()
                .and_then(|m| self.walk_die(m.ty))
                .filter(|t| t.kind == Kind::Array && t.dims.last().is_none_or(|d| d.count.is_none() || d.count == Some(0)))
                .map(|_| "unknown")
        } else {
            None
        };
        let signed = if die.kind == Kind::Enum { self.enum_signed(die) } else { None };
        let enumerators = die
            .enumerators
            .iter()
            .map(|e| EnumeratorOut {
                name: e.name.clone(),
                value: match e.raw {
                    RawValue::Signed(n) => Number::from(n),
                    RawValue::Unsigned { value, bits } => {
                        if signed == Some(true) {
                            Number::from(sign_extend(value, bits))
                        } else {
                            Number::from(value)
                        }
                    }
                },
            })
            .collect();
        let target =
            (die.kind.is_chain() || matches!(die.kind, Kind::Array | Kind::Subroutine | Kind::Enum | Kind::MemberPointer)).then(|| self.type_ref(die.target));
        let other_members = die.extras.iter().map(|x| self.other_member(x)).collect();
        Some(TypeLayout {
            die_offset: off,
            unit: self.unit_of(die).map(|u| UnitRef { offset: u.offset, name: u.name.clone() }),
            kind: die.kind,
            name: die.name.clone(),
            qualified_name: die.qualified_name.clone(),
            text: self.spell(Some(off)),
            incomplete: die.declaration,
            size: self.size_of(Some(off)),
            alignment: align.map(|a| a.0),
            alignment_source: align.map_or("unknown", |a| a.1),
            packing,
            source_authority: "unknown",
            flexible_array_tail: flexible,
            fields,
            other_members,
            enumerators,
            signed,
            dimensions: die.dims.clone(),
            encoding: die.encoding,
            target,
            parameters: die.params.iter().map(|p| self.type_ref(*p)).collect(),
            variadic: die.variadic,
            chain,
            terminal,
            items_capped: die.items_capped,
            container: die.container.map(|c| self.type_ref(Some(c))),
            representation: die.representation,
            source: die.source.clone(),
        })
    }

    fn other_member(&self, x: &Extra) -> OtherMember {
        let signature = (x.kind == ExtraKind::Method).then(|| match x.ty {
            Some(t) => self.spell(Some(t)),
            None => {
                let skip = usize::from(!x.is_static);
                let mut params: Vec<String> = x.params.iter().skip(skip).take(64).map(|p| self.spell(*p)).collect();
                if params.is_empty() {
                    params.push("void".into());
                }
                format!("{} ({})", self.spell(x.ret), params.join(", "))
            }
        });
        OtherMember {
            kind: x.kind,
            name: x.name.clone(),
            linkage_name: x.linkage_name.clone(),
            ty: (x.kind != ExtraKind::Method || x.ty.is_some()).then(|| self.type_ref(x.ty)),
            signature,
            access: x.access,
            is_virtual: x.is_virtual,
            pure: x.pure,
            is_static: x.is_static,
            artificial: x.artificial,
            vtable_offset: x.vtable_offset,
            vbptr_offset: x.vbptr_offset,
            vbtable_index: x.vbtable_index,
        }
    }
}

// ---------------------------------------------------------------------------------------------
// C declaration text

fn ident(s: &str) -> String {
    let mut out: String = s.chars().map(|c| if c.is_ascii_alphanumeric() || c == '_' { c } else { '_' }).collect();
    if out.is_empty() || out.starts_with(|c: char| c.is_ascii_digit()) {
        out.insert(0, '_');
    }
    out
}

struct Emitter<'a> {
    t: &'a DwarfTypes,
    /// Declarations in dependency order, with the key that names each.
    done: Vec<(String, String)>,
    keys: BTreeSet<String>,
    visiting: BTreeSet<u64>,
    warnings: Vec<String>,
}

impl Emitter<'_> {
    fn warn(&mut self, w: String) {
        if !self.warnings.contains(&w) && self.warnings.len() < 64 {
            self.warnings.push(w);
        }
    }

    /// The offset after skipping qualifiers; none is void (or a walk that never ended).
    fn strip(&self, mut off: Option<u64>) -> Option<u64> {
        for _ in 0..MAX_WALK {
            let d = self.t.walk_die(off)?;
            if matches!(d.kind, Kind::Const | Kind::Volatile | Kind::Restrict | Kind::Atomic) {
                off = d.target;
            } else {
                return off;
            }
        }
        None
    }

    fn peel(&self, off: Option<u64>) -> Option<&Die> {
        self.t.walk_die(self.strip(off))
    }

    fn base_name(&mut self, die: &Die) -> Result<String, String> {
        let size = die.byte_size.unwrap_or(0);
        let name = die.name.as_deref().unwrap_or("");
        let signed = die.encoding.is_some_and(Encoding::is_signed);
        Ok(match die.encoding {
            Some(Encoding::Boolean) => "bool".into(),
            Some(Encoding::Float) => match size {
                4 => "float".into(),
                8 => "double".into(),
                _ => {
                    self.warn("long double is laid out by this tool's C model, which may not match the target's size".into());
                    "long double".into()
                }
            },
            Some(Encoding::Complex) => return Err("complex numbers cannot be written in the supported C subset".into()),
            Some(Encoding::SignedChar | Encoding::UnsignedChar) if size == 1 && matches!(name, "char" | "signed char" | "unsigned char") => name.into(),
            _ => match (size, signed) {
                (1, true) => "int8_t".into(),
                (1, false) => "uint8_t".into(),
                (2, true) => "int16_t".into(),
                (2, false) => "uint16_t".into(),
                (4, true) => "int32_t".into(),
                (4, false) => "uint32_t".into(),
                (8, true) => "int64_t".into(),
                (8, false) => "uint64_t".into(),
                _ => return Err(format!("the base type {name:?} of {size} bytes cannot be written in the supported C subset")),
            },
        })
    }

    /// The declaration of something of type `off` named `inner` (which may carry `*`, `[n]`).
    fn declare(&mut self, off: Option<u64>, inner: String, by_value: bool, depth: usize) -> Result<String, String> {
        if depth > 32 {
            return Err("types are nested too deeply".into());
        }
        let Some(die) = self.peel(off).cloned() else {
            if self.strip(off).is_none() {
                return Ok(format!("void {inner}").trim_end().to_string());
            }
            return Err("a type reference could not be resolved".into());
        };
        let sp = |s: &str| if inner.is_empty() { s.to_string() } else { format!("{s} {inner}") };
        match die.kind {
            Kind::Base => {
                let n = self.base_name(&die)?;
                Ok(sp(&n))
            }
            Kind::Typedef => {
                let anon_target =
                    self.peel(die.target).is_some_and(|t| t.name.is_none() && matches!(t.kind, Kind::Struct | Kind::Class | Kind::Union | Kind::Enum));
                if anon_target && let Some(name) = die.name.clone() {
                    self.need(&die)?;
                    return Ok(sp(&ident(&name)));
                }
                self.declare(die.target, inner, by_value, depth + 1)
            }
            Kind::Struct | Kind::Class | Kind::Union | Kind::Enum => {
                let Some(name) = die.name.clone() else {
                    if die.kind == Kind::Enum {
                        self.warn("an anonymous enum is written as its integer type".into());
                        let ty = die.target.map(Some).unwrap_or(None);
                        if ty.is_some() {
                            return self.declare(ty, inner, by_value, depth + 1);
                        }
                        let signed = die.enumerators.iter().any(|e| matches!(e.raw, RawValue::Signed(n) if n < 0));
                        let n = match (die.byte_size.unwrap_or(4), signed) {
                            (1, s) => {
                                if s {
                                    "int8_t"
                                } else {
                                    "uint8_t"
                                }
                            }
                            (2, s) => {
                                if s {
                                    "int16_t"
                                } else {
                                    "uint16_t"
                                }
                            }
                            (8, s) => {
                                if s {
                                    "int64_t"
                                } else {
                                    "uint64_t"
                                }
                            }
                            (_, s) => {
                                if s {
                                    "int32_t"
                                } else {
                                    "uint32_t"
                                }
                            }
                        };
                        return Ok(sp(n));
                    }
                    let body = self.body(&die, depth + 1)?;
                    return Ok(sp(&body));
                };
                if die.kind == Kind::Enum && self.enum_int(&die).is_some() {
                    // An enum that is not the size of a C `int` becomes its integer type under the
                    // enum's name, with the enumerators as constants.
                    if die.declaration {
                        return Err(format!("enum {name} is only declared in the debug information, so it has no layout"));
                    }
                    self.need(&die)?;
                    return Ok(sp(&ident(&name)));
                }
                if by_value {
                    if die.declaration {
                        return Err(format!("{} {name} is only declared in the debug information, so it has no layout", die.kind.word()));
                    }
                    self.need(&die)?;
                }
                let word = if die.kind == Kind::Class { "struct" } else { die.kind.word() };
                if die.kind == Kind::Class {
                    self.warn(format!("class {name} is written as a struct; methods and access are not kept"));
                }
                Ok(sp(&format!("{word} {}", ident(&name))))
            }
            Kind::Pointer | Kind::Reference | Kind::RvalueReference => {
                if die.kind != Kind::Pointer {
                    self.warn("a reference is written as a pointer".into());
                }
                let target = self.peel(die.target);
                if target.is_some_and(|t| matches!(t.kind, Kind::Subroutine | Kind::Array)) {
                    self.warn("a pointer to a function or an array is written as void *".into());
                    return Ok(sp("void *").replace("* ", "*"));
                }
                let next = format!("*{inner}");
                self.declare(die.target, next, false, depth + 1)
            }
            Kind::Array => {
                let mut inner = inner;
                for d in &die.dims {
                    match d.count {
                        Some(n) => {
                            let _ = write!(inner, "[{n}]");
                        }
                        None => {
                            self.warn("an array with no known bound is written with 0 elements".into());
                            inner.push_str("[0]");
                        }
                    }
                }
                if die.dims.is_empty() {
                    self.warn("an array with no known bound is written with 0 elements".into());
                    inner.push_str("[0]");
                }
                self.declare(die.target, inner, by_value, depth + 1)
            }
            Kind::Subroutine => Err("a function type cannot be held by value".into()),
            Kind::MemberPointer => {
                self.warn("a pointer to a class member is written as an integer or byte array of its size".into());
                let size = self.t.size_of(Some(die.offset)).unwrap_or(8);
                if !by_value {
                    return Ok(sp("unsigned char"));
                }
                Ok(match size {
                    1 => sp("uint8_t"),
                    2 => sp("uint16_t"),
                    4 => sp("uint32_t"),
                    8 => sp("uint64_t"),
                    n => format!("unsigned char {inner}[{n}]"),
                })
            }
            Kind::Const | Kind::Volatile | Kind::Restrict | Kind::Atomic => Err("internal: qualifier not peeled".into()),
        }
    }

    /// The integer type an enum is written as when its size is not that of a C `int`.
    fn enum_int(&self, die: &Die) -> Option<&'static str> {
        let size = self.t.size_of(Some(die.offset))?;
        let signed =
            self.t.layout(die.offset).and_then(|l| l.signed) == Some(true) || die.enumerators.iter().any(|e| matches!(e.raw, RawValue::Signed(n) if n < 0));
        match (size, signed) {
            (1, true) => Some("int8_t"),
            (1, false) => Some("uint8_t"),
            (2, true) => Some("int16_t"),
            (2, false) => Some("uint16_t"),
            (8, true) => Some("int64_t"),
            (8, false) => Some("uint64_t"),
            _ => None,
        }
    }

    /// `A = 1, B = 2` for an enum's constants; `prefix` goes before each name.
    fn enum_constants(&self, die: &Die, prefix: &str) -> Result<String, String> {
        let signed = self.t.layout(die.offset).and_then(|l| l.signed) == Some(true);
        let mut s = String::new();
        for (i, e) in die.enumerators.iter().enumerate() {
            let v = match e.raw {
                RawValue::Signed(n) => i128::from(n),
                RawValue::Unsigned { value, bits } => {
                    if signed {
                        i128::from(sign_extend(value, bits))
                    } else {
                        i128::from(value)
                    }
                }
            };
            if v > i128::from(i64::MAX) {
                return Err(format!("enumerator {} does not fit the C subset's 64-bit signed constants", e.name));
            }
            let sep = if i == 0 { "" } else { ", " };
            let _ = write!(s, "{sep}{prefix}{} = {v}", ident(&e.name));
        }
        Ok(s)
    }

    /// `struct { members }` text for an anonymous record, at member level.
    fn body(&mut self, die: &Die, depth: usize) -> Result<String, String> {
        let word = if die.kind == Kind::Union { "union" } else { "struct" };
        let mut s = format!("{word} {{ ");
        self.members(die, &mut s, depth)?;
        s.push('}');
        if self.t.layout(die.offset).is_some_and(|l| l.packing == "likely_packed") {
            s.push_str(" __attribute__((packed))");
        }
        Ok(s)
    }

    fn members(&mut self, die: &Die, s: &mut String, depth: usize) -> Result<(), String> {
        // Where the debug data places each member, so gaps the C reader would not reproduce by
        // itself (a `: 0` bit-field, another ABI's bit-field rules, a raised alignment) become
        // explicit padding. Unions start every member at 0, so they need none.
        let placed = (die.kind != Kind::Union).then(|| self.t.layout(die.offset)).flatten().map(|l| l.fields).filter(|f| f.len() == die.members.len());
        let mut pos_bits = 0u64;
        let mut pads = 0usize;
        if die.members.is_empty() && die.kind != Kind::Union {
            // A record with no members (an empty class, or one whose entries take no storage):
            // C has no empty struct, so a placeholder gives it the recorded size.
            match die.byte_size {
                Some(0) => {
                    s.push_str("char _empty[0]; ");
                    self.warn("an empty record is written with a zero-length placeholder array _empty".into());
                }
                Some(1) => {
                    s.push_str("char _empty; ");
                    self.warn("an empty record is written with one placeholder char _empty".into());
                }
                Some(n) if n > 1 => {
                    let _ = write!(s, "unsigned char _empty[{n}]; ");
                    self.warn("a record with no layout members is written as a byte array _empty of its size".into());
                }
                _ => {}
            }
            return Ok(());
        }
        let mut group_end = 0usize;
        let mut unions = 0usize;
        for (i, m) in die.members.iter().enumerate() {
            if i < group_end {
                continue;
            }
            // Members that overlap the ones before them are the fields of an anonymous union (or
            // of structs inside one) that the debug data lists flat: written as one union so the
            // size is what the debug data says.
            if let Some(pl) = placed.as_ref()
                && !m.base_class
                && m.bit_size.is_none()
                && let (Some(start), Some(size)) = (pl.get(i).and_then(|f| f.offset), pl.get(i).and_then(|f| f.size))
            {
                let mut end = start.saturating_add(size);
                let mut j = i + 1;
                while let Some(f) = pl.get(j)
                    && die.members.get(j).is_some_and(|x| !x.base_class && x.bit_size.is_none())
                    && let Some(o) = f.offset
                    && o < end
                {
                    end = end.max(o.saturating_add(f.size.unwrap_or(0)));
                    j += 1;
                }
                if j > i + 1 {
                    if let Some(f) = pl.get(i) {
                        self.pad_before(m, f, &mut pos_bits, &mut pads, s, depth)?;
                    }
                    let _ = write!(s, "union {{ ");
                    for (k, x) in die.members.iter().enumerate().take(j).skip(i) {
                        let name = self.member_name(x, k);
                        let decl = self.declare(x.ty, name, true, depth + 1)?;
                        let _ = write!(s, "{decl}; ");
                    }
                    let _ = write!(s, "}} _union{unions}; ");
                    unions += 1;
                    self.warn("members that overlap are written as an anonymous union named _union0, _union1...".into());
                    pos_bits = end.saturating_mul(8);
                    group_end = j;
                    continue;
                }
            }
            // An empty base class shares its offset with the member after it (the empty base
            // optimisation): C would give it a byte of its own, so it is left out.
            if m.base_class
                && let Some(pl) = placed.as_ref()
                && let (Some(here), Some(next)) = (pl.get(i).and_then(|f| f.offset), pl.get(i + 1).and_then(|f| f.offset))
                && here == next
            {
                self.warn("an empty base class at the offset of the next member is left out".into());
                continue;
            }
            if let Some(f) = placed.as_ref().and_then(|p| p.get(i)) {
                self.pad_before(m, f, &mut pos_bits, &mut pads, s, depth)?;
            }
            let name = self.member_name(m, i);
            // A base class whose own type is larger than the room before the next member has
            // virtual bases placed elsewhere: only its non-virtual part lies here.
            if m.base_class
                && let Some(pl) = placed.as_ref()
                && let Some(start) = pl.get(i).and_then(|f| f.offset)
                && let Some(end) = pl.get(i + 1).and_then(|f| f.offset).or(die.byte_size)
                && end > start
                && self.t.size_of(m.ty).is_some_and(|sz| sz > end - start)
            {
                let _ = write!(s, "unsigned char {name}[{}]; ", end - start);
                self.warn("a base class with virtual bases is written as the bytes its non-virtual part covers".into());
                pos_bits = end.saturating_mul(8);
                continue;
            }
            let decl = self.declare(m.ty, name, true, depth + 1)?;
            match m.bit_size {
                Some(b) => {
                    let _ = write!(s, "{decl} : {b}; ");
                }
                None => {
                    let _ = write!(s, "{decl}; ");
                }
            }
        }
        // Storage the members do not account for (a virtual base table pointer, a base class
        // that is not listed, tail padding the C layout would not choose): a trailing array.
        if die.kind != Kind::Union
            && placed.is_some()
            && pos_bits < u64::MAX / 2
            && let Some(target) = die.byte_size
        {
            let end = pos_bits.div_ceil(8);
            let align = die.members.iter().filter_map(|m| self.t.align_of(m.ty).map(|a| a.0)).max().unwrap_or(1).max(1);
            if target > end.div_ceil(align) * align {
                let _ = write!(s, "unsigned char _tail[{}]; ", target - end);
                self.warn("a trailing byte array _tail was added for storage the listed members do not cover".into());
            }
        }
        Ok(())
    }

    fn member_name(&mut self, m: &Member, i: usize) -> String {
        match (&m.name, m.base_class) {
            (_, true) => {
                self.warn("a base class is written as a first member named _base".into());
                format!("_base{i}")
            }
            (Some(n), _) => {
                let id = ident(n);
                if &id != n {
                    self.warn(format!("member name {n:?} was changed to {id}"));
                }
                id
            }
            (None, _) if m.bit_size.is_some() => String::new(),
            (None, _) => format!("_unnamed{i}"),
        }
    }

    /// Write the padding that puts member `m` where the debug data placed it (`f`), given that
    /// the previous member ended at `pos_bits`; then move `pos_bits` past `m`.
    fn pad_before(&mut self, m: &Member, f: &Field, pos_bits: &mut u64, pads: &mut usize, s: &mut String, depth: usize) -> Result<(), String> {
        match (m.bit_size, f.bit_offset) {
            (Some(width), Some(at)) => {
                let unit_bits = self.t.size_of(m.ty).unwrap_or(0).saturating_mul(8);
                if at > *pos_bits && unit_bits > 0 {
                    let ty = self.declare(m.ty, String::new(), true, depth + 1)?;
                    let unit_start = at / unit_bits * unit_bits;
                    if *pos_bits < unit_start {
                        let _ = write!(s, "{ty} : 0; ");
                        *pos_bits = (*pos_bits).div_ceil(unit_bits) * unit_bits;
                    }
                    if at > *pos_bits {
                        let _ = write!(s, "{ty} : {}; ", at - *pos_bits);
                    }
                    self.warn("unnamed bit-fields were added to keep the bit-field positions".into());
                }
                *pos_bits = at.saturating_add(width);
            }
            _ => {
                let Some(off) = f.offset else {
                    *pos_bits = u64::MAX / 2;
                    return Ok(());
                };
                let start = (*pos_bits).div_ceil(8);
                let natural = match self.t.align_of(m.ty) {
                    Some((a, _)) if a > 0 => start.div_ceil(a) * a,
                    _ => start,
                };
                if off > natural && *pos_bits < u64::MAX / 2 {
                    let _ = write!(s, "unsigned char _pad{} [{}]; ", *pads, off - start);
                    *pads += 1;
                    self.warn("padding arrays named _pad were added to keep the member offsets".into());
                }
                *pos_bits = off.saturating_add(f.size.unwrap_or(0)).saturating_mul(8);
            }
        }
        Ok(())
    }

    /// Make sure the named type's declaration is emitted before the caller's.
    fn need(&mut self, die: &Die) -> Result<(), String> {
        let Some(name) = die.name.clone() else { return Ok(()) };
        let id = ident(&name);
        let sized_enum = if die.kind == Kind::Enum { self.enum_int(die) } else { None };
        let key = match die.kind {
            Kind::Enum if sized_enum.is_some() => format!("typedef {id}"),
            Kind::Typedef => format!("typedef {id}"),
            Kind::Class => format!("struct {id}"),
            k => format!("{} {id}", k.word()),
        };
        if self.keys.contains(&key) {
            return Ok(());
        }
        if !self.visiting.insert(die.offset) {
            return Err(format!("{key} contains itself by value"));
        }
        if id != name {
            self.warn(format!("type name {name:?} was changed to {id}"));
        }
        let text = match die.kind {
            Kind::Struct | Kind::Class | Kind::Union => {
                let word = if die.kind == Kind::Union { "union" } else { "struct" };
                let mut s = format!("{word} {id} {{ ");
                self.members(die, &mut s, 0)?;
                s.push('}');
                if self.t.layout(die.offset).is_some_and(|l| l.packing == "likely_packed") {
                    s.push_str(" __attribute__((packed))");
                }
                s.push(';');
                s
            }
            Kind::Enum => {
                if let Some(int) = sized_enum {
                    self.warn(format!("enum {name} is written as {int} with its enumerators as constants named {id}_..., so its size matches"));
                    let consts = self.enum_constants(die, &format!("{id}_"))?;
                    format!("typedef {int} {id}; enum {{ {consts} }};")
                } else {
                    format!("enum {id} {{ {} }};", self.enum_constants(die, "")?)
                }
            }
            Kind::Typedef => {
                let inner = self.peel(die.target).cloned();
                match inner {
                    Some(t) if t.name.is_none() && matches!(t.kind, Kind::Struct | Kind::Class | Kind::Union) => {
                        let body = self.body(&t, 0)?;
                        format!("typedef {body} {id};")
                    }
                    Some(t) if t.name.is_none() && t.kind == Kind::Enum => match self.enum_int(&t) {
                        Some(int) => {
                            self.warn(format!(
                                "the enum behind {name} is written as {int} with its enumerators as constants named {id}_..., so its size matches"
                            ));
                            format!("typedef {int} {id}; enum {{ {} }};", self.enum_constants(&t, &format!("{id}_"))?)
                        }
                        None => format!("typedef enum {{ {} }} {id};", self.enum_constants(&t, "")?),
                    },
                    _ => {
                        let d = self.declare(die.target, id.clone(), true, 0)?;
                        format!("typedef {d};")
                    }
                }
            }
            _ => return Err("only structs, unions, enums and typedefs can be declared".into()),
        };
        self.visiting.remove(&die.offset);
        self.keys.insert(key.clone());
        self.done.push((key, text));
        Ok(())
    }
}

impl DwarfTypes {
    /// C declaration text for the struct, class, union, enum or typedef at `off` and every type
    /// it holds by value, dependencies first, in the subset [`crate::c_decl`] reads. A function
    /// pointer, reference or base class is simplified and named in `warnings`. The text is parsed
    /// with that reader and its size compared with the DWARF size.
    pub fn c_declaration(&self, off: u64) -> Result<CDeclaration, String> {
        let die = self.die(off).ok_or("no type entry at that offset")?;
        if !matches!(die.kind, Kind::Struct | Kind::Class | Kind::Union | Kind::Enum | Kind::Typedef) {
            return Err(format!("a {} type cannot be turned into a C declaration; use a struct, class, union, enum or typedef", die.kind.word()));
        }
        if die.declaration {
            return Err("this entry is only a declaration; its layout is defined elsewhere".into());
        }
        let mut em = Emitter { t: self, done: Vec::new(), keys: BTreeSet::new(), visiting: BTreeSet::new(), warnings: Vec::new() };
        let mut root = die.clone();
        let mut synthetic = None;
        if root.name.is_none() {
            let n = format!("anon_{:x}", root.offset);
            em.warn(format!("the type has no name; it is declared as {n}"));
            root.name = Some(n.clone());
            synthetic = Some(n);
        }
        em.need(&root)?;
        let text = em.done.iter().map(|(_, t)| t.as_str()).collect::<Vec<_>>().join("\n");
        let declares: Vec<String> = em.done.iter().map(|(k, _)| k.clone()).collect();
        let root_key = declares.last().cloned().unwrap_or_default();
        let dwarf_size = self.size_of(Some(off));
        let ptr = self.pointer_bytes(die);
        let cfg = c_decl::Config { pointer_bytes: ptr, long_bytes: if ptr >= 8 { 8 } else { 4 } };
        let _ = synthetic;
        let (parses, parse_error, c_size) = match c_decl::parse_all(&[&text]) {
            Ok(set) => {
                let size = set.lookup(&root_key).and_then(|d| set.size_of(d, cfg).ok()).map(|s| s.0);
                (true, None, size)
            }
            Err(e) => (false, Some(e.to_string()), None),
        };
        Ok(CDeclaration {
            size_matches: dwarf_size.zip(c_size).map(|(a, b)| a == b),
            text,
            declares,
            warnings: em.warnings,
            parses,
            parse_error,
            dwarf_size,
            c_size,
        })
    }
}
