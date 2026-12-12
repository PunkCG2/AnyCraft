//! Tests for the DWARF type reader and layouts. The debug sections are assembled byte by byte
//! here (our own work, written from the DWARF specification) and wrapped in an ELF image by the
//! test kit, so no compiler output or third-party file is used.

use crate::dwarf_types::{Kind, Limits, read};
use craft_anything_testkit::elf_static::{self as tk, Sec, Spec};

enum V {
    S(&'static str),
    B(u8),
    I(i64),
    R(usize),
    X(Vec<u8>),
    F,
    /// DW_FORM_ref_sig8
    Sig(u64),
    /// DW_FORM_addr (8 bytes)
    A(u64),
    /// DW_FORM_data8
    D8(u64),
    /// DW_FORM_ref_sup4
    SupRef(u32),
    /// DW_FORM_strp_sup
    StrpSup(u32),
    /// DW_FORM_sec_offset
    Sec(u32),
}

/// What kind of unit `build_unit` writes.
enum Unit {
    Cu,
    /// A type unit with this signature whose type is the given node.
    Type(u64, usize),
    /// A DWARF 5 skeleton unit with this DWO id.
    Skeleton(u64),
    /// A DWARF 5 split compile unit with this DWO id.
    Split(u64),
}

struct N {
    tag: u8,
    depth: usize,
    at: Vec<(u16, V)>,
}

fn n(tag: u8, depth: usize, at: Vec<(u16, V)>) -> N {
    N { tag, depth, at }
}

fn uleb(mut v: u64, out: &mut Vec<u8>) {
    loop {
        let b = (v & 0x7f) as u8;
        v >>= 7;
        if v == 0 {
            out.push(b);
            return;
        }
        out.push(b | 0x80);
    }
}

fn sleb(mut v: i64, out: &mut Vec<u8>) {
    loop {
        let b = (v & 0x7f) as u8;
        v >>= 7;
        if (v == 0 && b & 0x40 == 0) || (v == -1 && b & 0x40 != 0) {
            out.push(b);
            return;
        }
        out.push(b | 0x80);
    }
}

const NAME: u16 = 0x03;
const SIZE: u16 = 0x0b;
const ENC: u16 = 0x3e;
const TYPE: u16 = 0x49;
const LOC: u16 = 0x38;
const BITS: u16 = 0x0d;
const DBIT: u16 = 0x6b;
const CONST: u16 = 0x1c;
const UPPER: u16 = 0x2f;
const LOCATION: u16 = 0x02;
const EXTERNAL: u16 = 0x3f;

/// Returns (.debug_abbrev, .debug_info) for one unit of the given DWARF version (4 or 5).
fn build(nodes: &[N], version: u16) -> (Vec<u8>, Vec<u8>) {
    build_unit(nodes, version, &Unit::Cu, 0)
}

fn build_unit(nodes: &[N], version: u16, unit: &Unit, abbrev_offset: u32) -> (Vec<u8>, Vec<u8>) {
    let mut abbrevs: Vec<Vec<u8>> = Vec::new();
    let mut codes = Vec::new();
    for (i, nd) in nodes.iter().enumerate() {
        let has_kids = nodes.get(i + 1).is_some_and(|x| x.depth > nd.depth);
        let mut a = Vec::new();
        uleb(u64::from(nd.tag), &mut a);
        a.push(u8::from(has_kids));
        for (at, v) in &nd.at {
            uleb(u64::from(*at), &mut a);
            a.push(match v {
                V::S(_) => 0x08,
                V::B(_) => 0x0b,
                V::I(_) => 0x0d,
                V::R(_) => 0x13,
                V::X(_) => 0x18,
                V::F => 0x19,
                V::Sig(_) => 0x20,
                V::A(_) => 0x01,
                V::D8(_) => 0x07,
                V::SupRef(_) => 0x1c,
                V::StrpSup(_) => 0x1d,
                V::Sec(_) => 0x17,
            });
        }
        a.extend_from_slice(&[0, 0]);
        let code = match abbrevs.iter().position(|x| *x == a) {
            Some(p) => p + 1,
            None => {
                abbrevs.push(a);
                abbrevs.len()
            }
        };
        codes.push(code as u8);
    }
    let mut abbrev = Vec::new();
    for (i, a) in abbrevs.iter().enumerate() {
        abbrev.push((i + 1) as u8);
        abbrev.extend_from_slice(a);
    }
    abbrev.push(0);
    let header = (if version >= 5 { 12 } else { 11 })
        + if matches!(unit, Unit::Type(..)) { 12 } else { 0 }
        + if matches!(unit, Unit::Skeleton(_) | Unit::Split(_)) && version >= 5 { 8 } else { 0 };
    let emit = |offs: &[usize]| -> (Vec<u8>, Vec<usize>) {
        let mut body = Vec::new();
        let mut at_offsets = Vec::new();
        let mut open = 0usize;
        for (i, nd) in nodes.iter().enumerate() {
            while open > nd.depth {
                body.push(0);
                open -= 1;
            }
            at_offsets.push(header + body.len());
            body.push(codes[i]);
            for (_, v) in &nd.at {
                match v {
                    V::S(s) => {
                        body.extend_from_slice(s.as_bytes());
                        body.push(0);
                    }
                    V::B(b) => body.push(*b),
                    V::I(x) => sleb(*x, &mut body),
                    V::R(t) => body.extend_from_slice(&(offs.get(*t).copied().unwrap_or(0) as u32).to_le_bytes()),
                    V::X(x) => {
                        uleb(x.len() as u64, &mut body);
                        body.extend_from_slice(x);
                    }
                    V::F => {}
                    V::Sig(x) | V::A(x) | V::D8(x) => body.extend_from_slice(&x.to_le_bytes()),
                    V::SupRef(x) | V::StrpSup(x) | V::Sec(x) => body.extend_from_slice(&x.to_le_bytes()),
                }
            }
            open = nd.depth + usize::from(nodes.get(i + 1).is_some_and(|x| x.depth > nd.depth));
        }
        while open > 0 {
            body.push(0);
            open -= 1;
        }
        (body, at_offsets)
    };
    let (_, offs) = emit(&[]);
    let (body, _) = emit(&offs);
    let mut info = Vec::new();
    let mut rest = Vec::new();
    rest.extend_from_slice(&version.to_le_bytes());
    let unit_type = match unit {
        Unit::Cu => 1,
        Unit::Type(..) => 2,
        Unit::Skeleton(_) => 4,
        Unit::Split(_) => 5,
    };
    if version >= 5 {
        rest.extend_from_slice(&[unit_type, 8]);
        rest.extend_from_slice(&abbrev_offset.to_le_bytes());
    } else {
        rest.extend_from_slice(&abbrev_offset.to_le_bytes());
        rest.push(8);
    }
    if let (Unit::Skeleton(id) | Unit::Split(id), true) = (unit, version >= 5) {
        rest.extend_from_slice(&id.to_le_bytes());
    }
    if let Unit::Type(sig, node) = unit {
        rest.extend_from_slice(&sig.to_le_bytes());
        rest.extend_from_slice(&(offs.get(*node).copied().unwrap_or(0) as u32).to_le_bytes());
    }
    rest.extend(body);
    info.extend_from_slice(&(rest.len() as u32).to_le_bytes());
    info.extend(rest);
    (abbrev, info)
}

fn image(abbrev: Vec<u8>, info: Vec<u8>) -> Vec<u8> {
    let mut spec = Spec::new(3, 62);
    spec.add(Sec::new(".debug_abbrev", tk::SHT_PROGBITS, abbrev).not_alloc());
    spec.add(Sec::new(".debug_info", tk::SHT_PROGBITS, info).not_alloc());
    tk::build(&spec)
}

const CU: u8 = 0x11;
const BASE: u8 = 0x24;
const PTR: u8 = 0x0f;
const STRUCT: u8 = 0x13;
const MEMBER: u8 = 0x0d;
const ENUM: u8 = 0x04;
const ENUMR: u8 = 0x28;
const ARRAY: u8 = 0x01;
const SUBRANGE: u8 = 0x21;
const TYPEDEF: u8 = 0x16;
const CONSTT: u8 = 0x26;
const SUBPROGRAM: u8 = 0x2e;
const VARIABLE: u8 = 0x34;

fn addr_expr(a: u64) -> Vec<u8> {
    let mut v = vec![0x03];
    v.extend_from_slice(&a.to_le_bytes());
    v
}

/// Node indices of the fixture, so references read by name.
const INT: usize = 1;
const UINT: usize = 2;
const CHAR: usize = 3;
const NODE_PTR: usize = 4;
const NODE: usize = 5;
const FLEX: usize = 23;
const CONST_CHAR: usize = 24;
const CONST_CHAR_PTR: usize = 25;

fn fixture() -> Vec<N> {
    vec![
        n(CU, 0, vec![(NAME, V::S("t.c"))]),
        n(BASE, 1, vec![(NAME, V::S("int")), (SIZE, V::B(4)), (ENC, V::B(5))]),
        n(BASE, 1, vec![(NAME, V::S("unsigned int")), (SIZE, V::B(4)), (ENC, V::B(7))]),
        n(BASE, 1, vec![(NAME, V::S("char")), (SIZE, V::B(1)), (ENC, V::B(6))]),
        n(PTR, 1, vec![(SIZE, V::B(8)), (TYPE, V::R(NODE))]),
        n(STRUCT, 1, vec![(NAME, V::S("node")), (SIZE, V::B(16))]),
        n(MEMBER, 2, vec![(NAME, V::S("next")), (TYPE, V::R(NODE_PTR)), (LOC, V::B(0))]),
        n(MEMBER, 2, vec![(NAME, V::S("v")), (TYPE, V::R(INT)), (LOC, V::B(8))]),
        n(STRUCT, 1, vec![(NAME, V::S("flags")), (SIZE, V::B(4))]),
        n(MEMBER, 2, vec![(NAME, V::S("a")), (TYPE, V::R(UINT)), (BITS, V::B(3)), (DBIT, V::B(0))]),
        n(MEMBER, 2, vec![(NAME, V::S("b")), (TYPE, V::R(UINT)), (BITS, V::B(5)), (DBIT, V::B(3))]),
        n(MEMBER, 2, vec![(NAME, V::S("c")), (TYPE, V::R(UINT)), (BITS, V::B(1)), (DBIT, V::B(9))]),
        n(ENUM, 1, vec![(NAME, V::S("color")), (SIZE, V::B(4)), (TYPE, V::R(UINT))]),
        n(ENUMR, 2, vec![(NAME, V::S("RED")), (CONST, V::B(0))]),
        n(ENUMR, 2, vec![(NAME, V::S("GREEN")), (CONST, V::B(1))]),
        n(ENUMR, 2, vec![(NAME, V::S("BIG")), (CONST, V::B(200))]),
        n(ENUMR, 2, vec![(NAME, V::S("HUGE")), (CONST, V::I(100000))]),
        n(ENUM, 1, vec![(NAME, V::S("sgn")), (SIZE, V::B(4)), (TYPE, V::R(INT))]),
        n(ENUMR, 2, vec![(NAME, V::S("NEG")), (CONST, V::B(0xff))]),
        n(ENUMR, 2, vec![(NAME, V::S("NEG5")), (CONST, V::I(-5))]),
        n(ENUMR, 2, vec![(NAME, V::S("POS")), (CONST, V::B(7))]),
        // The array's element type is char; 16 elements (upper bound 15).
        n(ARRAY, 1, vec![(TYPE, V::R(CHAR))]),
        n(SUBRANGE, 2, vec![(UPPER, V::B(15))]),
        n(ARRAY, 1, vec![(TYPE, V::R(CHAR))]),
        n(CONSTT, 1, vec![(TYPE, V::R(CHAR))]),
        n(PTR, 1, vec![(SIZE, V::B(8)), (TYPE, V::R(CONST_CHAR))]),
        n(TYPEDEF, 1, vec![(NAME, V::S("cstr")), (TYPE, V::R(CONST_CHAR_PTR))]),
        n(STRUCT, 1, vec![(NAME, V::S("pk")), (SIZE, V::B(5))]),
        n(MEMBER, 2, vec![(NAME, V::S("c")), (TYPE, V::R(CHAR)), (LOC, V::B(0))]),
        n(MEMBER, 2, vec![(NAME, V::S("x")), (TYPE, V::R(INT)), (LOC, V::B(1))]),
        n(STRUCT, 1, vec![(NAME, V::S("msg")), (SIZE, V::B(4))]),
        n(MEMBER, 2, vec![(NAME, V::S("len")), (TYPE, V::R(INT)), (LOC, V::B(0))]),
        n(MEMBER, 2, vec![(NAME, V::S("data")), (TYPE, V::R(FLEX)), (LOC, V::B(4))]),
        n(VARIABLE, 1, vec![(NAME, V::S("g_node")), (TYPE, V::R(NODE)), (LOCATION, V::X(addr_expr(0x40_2000))), (EXTERNAL, V::F)]),
        n(SUBPROGRAM, 1, vec![(NAME, V::S("f"))]),
        n(VARIABLE, 2, vec![(NAME, V::S("local_static")), (TYPE, V::R(INT)), (LOCATION, V::X(addr_expr(0x40_3000)))]),
        n(STRUCT, 1, vec![(NAME, V::S("dup")), (SIZE, V::B(4))]),
        n(STRUCT, 1, vec![(NAME, V::S("dup")), (SIZE, V::B(8))]),
    ]
}

fn types(version: u16) -> crate::dwarf_types::DwarfTypes {
    let (a, i) = build(&fixture(), version);
    read(&image(a, i), Limits::default()).unwrap()
}

/// The DIE offset of fixture node `i`, found by name or by order.
fn die_named(t: &crate::dwarf_types::DwarfTypes, name: &str) -> u64 {
    let hits = t.find_types(name, None);
    assert_eq!(hits.len(), 1, "{name}");
    t.dies[hits[0]].offset
}

#[test]
fn bit_fields_report_bit_offsets_and_enums_report_signed_values() {
    for version in [4, 5] {
        let t = types(version);
        assert!(t.issues.is_empty(), "{:?}", t.issues);
        let flags = t.layout(die_named(&t, "flags")).unwrap();
        assert_eq!(flags.size, Some(4));
        let bits: Vec<_> = flags.fields.iter().map(|f| (f.bit_offset, f.bit_size)).collect();
        assert_eq!(bits, [(Some(0), Some(3)), (Some(3), Some(5)), (Some(9), Some(1))]);
        assert_eq!(flags.fields[2].offset, Some(1));

        let color = t.layout(die_named(&t, "color")).unwrap();
        let vals: Vec<i64> = color.enumerators.iter().map(|e| e.value.as_i64().unwrap()).collect();
        assert_eq!(vals, [0, 1, 200, 100000]);
        let sgn = t.layout(die_named(&t, "sgn")).unwrap();
        assert_eq!(sgn.signed, Some(true));
        let vals: Vec<i64> = sgn.enumerators.iter().map(|e| e.value.as_i64().unwrap()).collect();
        assert_eq!(vals, [-1, -5, 7]);
    }
}

#[test]
fn wrapper_chains_arrays_and_packing_are_reported() {
    let t = types(4);
    let cstr = t.layout(die_named(&t, "cstr")).unwrap();
    assert_eq!(cstr.kind, Kind::Typedef);
    let kinds: Vec<Kind> = cstr.chain.iter().map(|c| c.kind).collect();
    assert_eq!(kinds, [Kind::Typedef, Kind::Pointer, Kind::Const]);
    let end = t.die(cstr.terminal.unwrap()).unwrap();
    assert_eq!(end.name.as_deref(), Some("char"));
    assert_eq!(t.spell(Some(cstr.die_offset)), "cstr");
    assert_eq!(t.spell(cstr.target.as_ref().and_then(|x| x.die_offset)), "const char *");

    let pk = t.layout(die_named(&t, "pk")).unwrap();
    assert_eq!(pk.packing, "likely_packed");
    let node = t.layout(die_named(&t, "node")).unwrap();
    assert_eq!(node.packing, "natural");
    assert_eq!(node.alignment, Some(8));
    assert_eq!(node.source_authority, "unknown");
    assert_eq!(node.fields[0].ty.text, "struct node *");
    assert_eq!(node.fields[0].ty.terminal, Some(node.die_offset));

    let msg = t.layout(die_named(&t, "msg")).unwrap();
    assert_eq!(msg.flexible_array_tail, Some("unknown"));
    assert_eq!(msg.fields[1].ty.text, "char[]");
    assert!(node.flexible_array_tail.is_none());

    let arrays: Vec<_> = t.dies.iter().filter(|d| d.kind == Kind::Array).collect();
    assert_eq!(arrays[0].dims[0].count, Some(16));
    assert_eq!(t.size_of(Some(arrays[0].offset)), Some(16));
}

#[test]
fn self_referential_and_cyclic_types_end() {
    let t = types(4);
    let node = die_named(&t, "node");
    let decl = t.c_declaration(node).unwrap();
    assert!(decl.parses, "{:?} {}", decl.parse_error, decl.text);
    assert_eq!(decl.size_matches, Some(true));

    // Hostile shapes: a typedef loop, a struct holding itself by value, a pointer to itself.
    let nodes = vec![
        n(CU, 0, vec![(NAME, V::S("c.c"))]),
        n(TYPEDEF, 1, vec![(NAME, V::S("a")), (TYPE, V::R(2))]),
        n(TYPEDEF, 1, vec![(NAME, V::S("b")), (TYPE, V::R(1))]),
        n(STRUCT, 1, vec![(NAME, V::S("s")), (SIZE, V::B(8))]),
        n(MEMBER, 2, vec![(NAME, V::S("me")), (TYPE, V::R(3)), (LOC, V::B(0))]),
        n(PTR, 1, vec![(TYPE, V::R(5))]),
    ];
    let (a, i) = build(&nodes, 4);
    let t = read(&image(a, i), Limits::default()).unwrap();
    let a = die_named(&t, "a");
    assert!(t.layout(a).is_some());
    assert_eq!(t.size_of(Some(a)), None);
    assert!(!t.spell(Some(a)).is_empty());
    let s = die_named(&t, "s");
    assert!(t.c_declaration(s).is_err());
    assert!(t.layout(s).is_some());
    let ptr = t.dies.iter().find(|d| d.kind == Kind::Pointer).unwrap().offset;
    assert!(t.layout(ptr).is_some());
}

#[test]
fn global_variables_are_found_by_address_and_locals_are_not_kept() {
    let t = types(4);
    assert_eq!(t.globals.len(), 1);
    let hit = t.globals_at(0x40_2000);
    assert_eq!(hit.len(), 1);
    assert_eq!(hit[0].0.name.as_deref(), Some("g_node"));
    assert_eq!(t.spell(hit[0].0.ty), "struct node");
    // Inside the object, not at its start.
    let inside = t.globals_at(0x40_2008);
    assert_eq!(inside.len(), 1);
    assert_eq!(inside[0].1, 8);
    assert!(t.globals_at(0x40_2010).is_empty());
    assert!(t.globals_at(0x40_3000).is_empty());
}

#[test]
fn repeated_names_give_every_candidate_and_the_die_cap_is_reported() {
    let t = types(4);
    let dups = t.find_types("dup", None);
    assert_eq!(dups.len(), 2);
    assert_ne!(t.dies[dups[0]].byte_size, t.dies[dups[1]].byte_size);
    assert_eq!(t.find_types("struct dup", None).len(), 2);
    assert!(t.find_types("enum dup", None).is_empty());

    let (a, i) = build(&fixture(), 4);
    let capped = read(&image(a, i), Limits { max_dies: 5, ..Limits::default() }).unwrap();
    assert!(capped.die_cap_hit);
    assert!(capped.dies.len() < t.dies.len());
}

#[test]
fn a_file_without_debug_data_reports_none() {
    let spec = Spec::new(3, 62);
    let t = read(&tk::build(&spec), Limits::default()).unwrap();
    assert!(!t.has_debug_info());
    assert!(t.dies.is_empty() && t.globals.is_empty());
    assert!(read(b"nothing", Limits::default()).is_err());
}

#[test]
fn hostile_debug_data_never_panics() {
    let (abbrev, info) = build(&fixture(), 4);
    for cut in 0..info.len() {
        let t = read(&image(abbrev.clone(), info[..cut].to_vec()), Limits::default());
        if let Ok(t) = t {
            for d in &t.dies {
                let _ = t.layout(d.offset);
                let _ = t.c_declaration(d.offset);
            }
        }
    }
    for pos in 0..info.len() {
        for flip in [0xffu8, 0x80, 0x01] {
            let mut bad = info.clone();
            bad[pos] ^= flip;
            if let Ok(t) = read(&image(abbrev.clone(), bad), Limits::default()) {
                for d in &t.dies {
                    let _ = t.layout(d.offset);
                    let _ = t.c_declaration(d.offset);
                }
                let _ = t.globals_at(0x40_2004);
            }
        }
    }
    for pos in 0..abbrev.len() {
        let mut bad = abbrev.clone();
        bad[pos] ^= 0xff;
        let _ = read(&image(bad, info.clone()), Limits::default());
    }
}

const NAMESPACE: u8 = 0x39;
const DECLARATION: u16 = 0x3c;
const SPECIFICATION: u16 = 0x47;

/// C++ scopes and a static data member, plus records whose layout the C reader would not
/// reproduce without padding: a `: 0` bit-field and a member placed past its natural offset.
fn scoped_fixture() -> Vec<N> {
    vec![
        n(CU, 0, vec![(NAME, V::S("t.cpp"))]),
        n(BASE, 1, vec![(NAME, V::S("unsigned int")), (SIZE, V::B(4)), (ENC, V::B(7))]),
        n(BASE, 1, vec![(NAME, V::S("char")), (SIZE, V::B(1)), (ENC, V::B(6))]),
        n(NAMESPACE, 1, vec![(NAME, V::S("game"))]),
        n(STRUCT, 2, vec![(NAME, V::S("Player")), (SIZE, V::B(4))]),
        n(MEMBER, 3, vec![(NAME, V::S("hp")), (TYPE, V::R(1)), (LOC, V::B(0))]),
        // Node 6: the static member's declaration inside the record.
        n(VARIABLE, 3, vec![(NAME, V::S("count")), (TYPE, V::R(1)), (DECLARATION, V::F), (EXTERNAL, V::F)]),
        n(VARIABLE, 1, vec![(SPECIFICATION, V::R(6)), (LOCATION, V::X(addr_expr(0x40_5000)))]),
        n(STRUCT, 1, vec![(NAME, V::S("zero_width")), (SIZE, V::B(8))]),
        n(MEMBER, 2, vec![(NAME, V::S("a")), (TYPE, V::R(1)), (BITS, V::B(1)), (DBIT, V::B(0))]),
        n(MEMBER, 2, vec![(NAME, V::S("b")), (TYPE, V::R(1)), (BITS, V::B(4)), (DBIT, V::B(32))]),
        n(STRUCT, 1, vec![(NAME, V::S("other_abi")), (SIZE, V::B(12))]),
        n(MEMBER, 2, vec![(NAME, V::S("a")), (TYPE, V::R(1)), (BITS, V::B(1)), (DBIT, V::B(0))]),
        n(MEMBER, 2, vec![(NAME, V::S("t")), (TYPE, V::R(2)), (LOC, V::B(8))]),
    ]
}

#[test]
fn cpp_scopes_qualify_names_and_static_members_keep_their_names() {
    for version in [4, 5] {
        let (a, i) = build(&scoped_fixture(), version);
        let t = read(&image(a, i), Limits::default()).unwrap();
        let by_qualified = t.find_types("game::Player", None);
        assert_eq!(by_qualified, t.find_types("Player", None), "the qualified and the plain name find the same entry");
        assert_eq!(by_qualified.len(), 1);
        let g = t.globals.iter().find(|g| g.address == 0x40_5000).expect("the static member's definition is kept");
        assert!(g.name.as_deref().is_some_and(|n| n.contains("count") && n.contains("Player")), "{:?}", g.name);
    }
}

#[test]
fn packed_records_align_to_their_offsets() {
    let t = types(5);
    let pk = t.layout(die_named(&t, "pk")).unwrap();
    let int_align = t.align_of(Some(t.dies[t.find_types("int", None)[0]].offset)).unwrap().0;
    assert!(pk.alignment.unwrap() < int_align, "a packed record is less aligned than the member it packs");
}

#[test]
fn c_declarations_keep_member_positions_the_c_reader_would_not_choose() {
    let (a, i) = build(&scoped_fixture(), 5);
    let t = read(&image(a, i), Limits::default()).unwrap();
    for name in ["zero_width", "other_abi"] {
        let d = t.c_declaration(die_named(&t, name)).unwrap();
        assert!(d.parses, "{name}: {:?}", d.parse_error);
        assert_eq!(d.size_matches, Some(true), "{name}: {}", d.text);
    }
}

// ---------------------------------------------------------------------------------------------
// Type units and function-local variables (fixtures are our own work, assembled byte by byte)

const SIGNATURE: u16 = 0x69;
const LOW_PC: u16 = 0x11;
const FORMAL: u8 = 0x05;
const LEXICAL_BLOCK: u8 = 0x0b;
const TYPE_UNIT_TAG: u8 = 0x41;

fn image_with(sections: &[(&str, Vec<u8>)]) -> Vec<u8> {
    let mut spec = Spec::new(3, 62);
    for (name, bytes) in sections {
        spec.add(Sec::new(name, tk::SHT_PROGBITS, bytes.clone()).not_alloc());
    }
    tk::build(&spec)
}

/// A type unit holding `struct vec { int x; int y; }` (signature 0x1122334455667788) and a unit
/// that refers to it only by signature: a variable, a pointer type and a stub declaration.
fn type_unit_image(version: u16) -> Vec<u8> {
    const SIG: u64 = 0x1122_3344_5566_7788;
    let tu = vec![
        n(TYPE_UNIT_TAG, 0, vec![]),
        n(STRUCT, 1, vec![(NAME, V::S("vec")), (SIZE, V::B(8))]),
        n(MEMBER, 2, vec![(NAME, V::S("x")), (TYPE, V::R(4)), (LOC, V::B(0))]),
        n(MEMBER, 2, vec![(NAME, V::S("y")), (TYPE, V::R(4)), (LOC, V::B(4))]),
        n(BASE, 1, vec![(NAME, V::S("int")), (SIZE, V::B(4)), (ENC, V::B(5))]),
    ];
    let cu = vec![
        n(CU, 0, vec![(NAME, V::S("main.cpp"))]),
        n(VARIABLE, 1, vec![(NAME, V::S("g_vec")), (TYPE, V::Sig(SIG)), (LOCATION, V::X(addr_expr(0x40_5000))), (EXTERNAL, V::F)]),
        n(PTR, 1, vec![(SIZE, V::B(8)), (TYPE, V::Sig(SIG))]),
        n(VARIABLE, 1, vec![(NAME, V::S("g_lost")), (TYPE, V::Sig(0xdead)), (LOCATION, V::X(addr_expr(0x40_5100)))]),
        // A declaration that names the type unit's type by signature, and a pointer to it.
        n(STRUCT, 1, vec![(NAME, V::S("vec")), (DECLARATION, V::F), (SIGNATURE, V::Sig(SIG))]),
        n(PTR, 1, vec![(SIZE, V::B(8)), (TYPE, V::R(4))]),
    ];
    let (a_cu, i_cu) = build_unit(&cu, version, &Unit::Cu, 0);
    let (a_tu, i_tu) = build_unit(&tu, version, &Unit::Type(SIG, 1), a_cu.len() as u32);
    let abbrev = [a_cu, a_tu].concat();
    if version >= 5 {
        image_with(&[(".debug_abbrev", abbrev), (".debug_info", [i_cu, i_tu].concat())])
    } else {
        image_with(&[(".debug_abbrev", abbrev), (".debug_info", i_cu), (".debug_types", i_tu)])
    }
}

#[test]
fn type_units_resolve_signature_references_in_both_dwarf_versions() {
    for version in [4, 5] {
        let t = read(&type_unit_image(version), Limits::default()).unwrap();
        assert_eq!(t.type_units, 1, "version {version}");
        let g = t.globals.iter().find(|g| g.name.as_deref() == Some("g_vec")).expect("g_vec");
        // The variable's type is the struct inside the type unit, so the layout is complete.
        assert_eq!(t.size_of(g.ty), Some(8), "version {version}");
        let l = t.layout(g.ty.unwrap()).unwrap();
        assert_eq!(l.fields.len(), 2);
        assert!(l.fields[1].offset > l.fields[0].offset);
        assert_eq!(t.find_types("vec", None).len(), 1);
        // A signature no unit provides stays unresolved and is counted, not guessed.
        let lost = t.globals.iter().find(|g| g.name.as_deref() == Some("g_lost")).expect("g_lost");
        assert_eq!(t.size_of(lost.ty), None);
        assert_eq!(t.unresolved_signatures, 1);
        // A pointer by signature and a pointer to the declaration stub both reach the definition.
        let ptrs: Vec<_> = t.dies.iter().filter(|d| d.kind == Kind::Pointer).collect();
        assert_eq!(ptrs.len(), 2);
        assert!(ptrs.iter().all(|p| t.size_of(p.target) == Some(8)));
        if version == 4 {
            assert!(t.die(g.ty.unwrap()).unwrap().offset >= crate::dwarf_types::TYPES_BASE);
            assert!(t.sections_found.iter().any(|s| s == ".debug_types"));
        }
    }
}

fn locals_image() -> Vec<u8> {
    let nodes = vec![
        n(CU, 0, vec![(NAME, V::S("t.c"))]),
        n(BASE, 1, vec![(NAME, V::S("int")), (SIZE, V::B(4)), (ENC, V::B(5))]),
        n(SUBPROGRAM, 1, vec![(NAME, V::S("compute")), (LOW_PC, V::A(0x40_1000)), (EXTERNAL, V::F)]),
        n(FORMAL, 2, vec![(NAME, V::S("n")), (TYPE, V::R(1)), (LOCATION, V::X(vec![0x91, 0x6c]))]),
        n(VARIABLE, 2, vec![(NAME, V::S("acc")), (TYPE, V::R(1)), (LOCATION, V::X(vec![0x50]))]),
        n(LEXICAL_BLOCK, 2, vec![]),
        n(VARIABLE, 3, vec![(NAME, V::S("inner")), (TYPE, V::R(1)), (LOCATION, V::X(addr_expr(0x40_3010)))]),
        n(VARIABLE, 3, vec![(NAME, V::S("gone")), (TYPE, V::R(1))]),
        n(SUBPROGRAM, 1, vec![(NAME, V::S("other")), (LOW_PC, V::A(0x40_2000))]),
        n(VARIABLE, 2, vec![(NAME, V::S("tmp")), (TYPE, V::R(1)), (LOCATION, V::X(vec![0x76, 0x08]))]),
        n(VARIABLE, 1, vec![(NAME, V::S("g_top")), (TYPE, V::R(1)), (LOCATION, V::X(addr_expr(0x40_3000)))]),
    ];
    let (a, i) = build(&nodes, 4);
    image(a, i)
}

#[test]
fn locals_are_kept_per_function_with_their_location_and_never_become_globals() {
    use crate::dwarf_types::LocalLocation as L;
    let t = read(&locals_image(), Limits { locals: true, ..Limits::default() }).unwrap();
    assert_eq!(t.functions.len(), 2);
    let by_name = |n: &str| t.locals.iter().find(|l| l.name.as_deref() == Some(n)).unwrap_or_else(|| panic!("{n}"));
    assert_eq!(by_name("n").location, L::FrameOffset { offset: -20 });
    assert_eq!(by_name("n").parameter, Some(true));
    assert_eq!(by_name("acc").location, L::Register { register: 0, register_name: Some("rax".into()) });
    assert_eq!(by_name("acc").parameter, Some(false));
    assert_eq!(by_name("inner").location, L::FixedAddress { address: 0x40_3010 });
    assert_eq!(by_name("gone").location, L::NoLocation);
    assert_eq!(by_name("tmp").location, L::RegisterOffset { register: 6, offset: 8, register_name: Some("rbp".into()) });
    // The readable form names the register of the file's architecture.
    assert_eq!(by_name("acc").location_text.as_deref(), Some("rax"));
    assert_eq!(by_name("tmp").location_text.as_deref(), Some("[rbp+0x8]"));
    // A local belongs to the function around it, including through a lexical block.
    let f_of = |n: &str| t.functions[by_name(n).function].name.clone();
    assert_eq!(f_of("inner").as_deref(), Some("compute"));
    assert_eq!(f_of("tmp").as_deref(), Some("other"));
    assert_eq!(t.functions[by_name("n").function].low_pc, Some(0x40_1000));
    // Only the file-scope variable is a global; locals, static ones included, never answer an
    // address lookup.
    assert_eq!(t.globals.len(), 1);
    assert!(t.globals_at(0x40_3010).is_empty());
    assert_eq!(t.globals_at(0x40_3000).len(), 1);
    // Without the option nothing about functions is kept.
    let plain = read(&locals_image(), Limits::default()).unwrap();
    assert!(plain.locals.is_empty() && plain.functions.is_empty());
}

#[test]
fn hostile_type_unit_and_locals_data_never_panics() {
    let img = type_unit_image(4);
    let limits = Limits { locals: true, ..Limits::default() };
    for cut in (0..img.len()).step_by(7) {
        let _ = read(&img[..cut], limits);
    }
    for img in [type_unit_image(4), type_unit_image(5), locals_image()] {
        for pos in (0..img.len()).step_by(3) {
            let mut bad = img.clone();
            bad[pos] ^= 0xff;
            if let Ok(t) = read(&bad, limits) {
                for d in &t.dies {
                    let _ = t.layout(d.offset);
                    let _ = t.c_declaration(d.offset);
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Record members that take no storage, member pointers, location text, split and supplementary
// files, and C text for enums and empty records (own fixtures)

const INHERITANCE: u8 = 0x1c;
const PTR_TO_MEMBER: u8 = 0x1f;
const VIRTUALITY: u16 = 0x4c;
const VTABLE_ELEM: u16 = 0x4d;
const CONTAINING: u16 = 0x1d;
const ARTIFICIAL: u16 = 0x34;
const FRAME_BASE: u16 = 0x40;

fn members_fixture() -> Vec<N> {
    vec![
        n(CU, 0, vec![(NAME, V::S("m.cpp"))]),
        n(BASE, 1, vec![(NAME, V::S("int")), (SIZE, V::B(4)), (ENC, V::B(5))]),
        n(STRUCT, 1, vec![(NAME, V::S("Base")), (SIZE, V::B(16))]),
        n(MEMBER, 2, vec![(NAME, V::S("_vptr")), (TYPE, V::R(1)), (LOC, V::B(0)), (ARTIFICIAL, V::F)]),
        n(MEMBER, 2, vec![(NAME, V::S("a")), (TYPE, V::R(1)), (LOC, V::B(8))]),
        n(VARIABLE, 2, vec![(NAME, V::S("count")), (TYPE, V::R(1)), (DECLARATION, V::F), (EXTERNAL, V::F)]),
        n(
            SUBPROGRAM,
            2,
            vec![(NAME, V::S("f")), (TYPE, V::R(1)), (VIRTUALITY, V::B(1)), (VTABLE_ELEM, V::X(vec![0x10, 2])), (DECLARATION, V::F), (EXTERNAL, V::F)],
        ),
        n(FORMAL, 3, vec![(TYPE, V::R(1)), (ARTIFICIAL, V::F)]),
        n(FORMAL, 3, vec![(TYPE, V::R(1))]),
        n(SUBPROGRAM, 2, vec![(NAME, V::S("make")), (TYPE, V::R(1)), (DECLARATION, V::F), (EXTERNAL, V::F)]),
        n(FORMAL, 3, vec![(TYPE, V::R(1))]),
        n(STRUCT, 2, vec![(NAME, V::S("Inner")), (SIZE, V::B(4))]),
        n(MEMBER, 3, vec![(NAME, V::S("q")), (TYPE, V::R(1)), (LOC, V::B(0))]),
        n(STRUCT, 1, vec![(NAME, V::S("Derived")), (SIZE, V::B(24))]),
        n(INHERITANCE, 2, vec![(TYPE, V::R(2)), (VIRTUALITY, V::B(1)), (LOC, V::X(vec![0x12, 0x06]))]),
        n(MEMBER, 2, vec![(NAME, V::S("d")), (TYPE, V::R(1)), (LOC, V::B(16))]),
        n(PTR_TO_MEMBER, 1, vec![(TYPE, V::R(1)), (CONTAINING, V::R(2))]),
    ]
}

#[test]
fn records_list_statics_methods_nested_types_and_virtual_bases_apart_from_the_layout() {
    use crate::dwarf_types::ExtraKind as X;
    let (a, i) = build(&members_fixture(), 4);
    let t = read(&image(a, i), Limits::default()).unwrap();
    let base = t.layout(die_named(&t, "Base")).unwrap();
    // The vtable pointer is a field; nothing that takes no storage is.
    let names: Vec<_> = base.fields.iter().filter_map(|f| f.name.as_deref()).collect();
    assert_eq!(names, ["_vptr", "a"]);
    let of = |k: X| base.other_members.iter().filter(|m| m.kind == k).collect::<Vec<_>>();
    assert_eq!(of(X::StaticMember).len(), 1);
    assert_eq!(of(X::NestedType).len(), 1);
    let methods = of(X::Method);
    let f = methods.iter().find(|m| m.name.as_deref() == Some("f")).unwrap();
    assert!(f.is_virtual && !f.is_static);
    assert!(f.vtable_offset > Some(0), "the slot's byte offset follows its index");
    assert!(f.signature.as_deref().is_some_and(|s| s.contains("int")));
    let make = methods.iter().find(|m| m.name.as_deref() == Some("make")).unwrap();
    assert!(make.is_static && !make.is_virtual, "a method with no `this` parameter is static");
    // A virtual base has no fixed offset: it is listed apart, and the record's own fields stay.
    let derived = t.layout(die_named(&t, "Derived")).unwrap();
    assert_eq!(derived.fields.len(), 1);
    assert!(derived.other_members.iter().any(|m| m.kind == X::VirtualBase && m.ty.as_ref().is_some_and(|t| t.text.contains("Base"))));
    // The C text still has the record's size: the storage the fields do not cover is padded.
    let c = t.c_declaration(die_named(&t, "Derived")).unwrap();
    assert_eq!(c.size_matches, Some(true), "{}", c.text);
    // A pointer to a data member names its class and has a size.
    let mp = t.dies.iter().find(|d| d.kind == Kind::MemberPointer).unwrap();
    let l = t.layout(mp.offset).unwrap();
    assert!(l.container.as_ref().is_some_and(|c| c.text.contains("Base")));
    assert!(l.text.contains("::*") && l.size > Some(0));
}

fn split_nodes(v5: bool, id: u64) -> (Vec<N>, Vec<N>) {
    let skeleton = if v5 {
        vec![n(CU, 0, vec![(NAME, V::S("t.cpp")), (0x76, V::S("t.dwo"))])]
    } else {
        vec![n(CU, 0, vec![(NAME, V::S("t.cpp")), (0x2130, V::S("t.dwo")), (0x2131, V::D8(id))])]
    };
    let mut split = vec![n(CU, 0, if v5 { vec![] } else { vec![(0x2131, V::D8(id))] })];
    split.extend([
        n(BASE, 1, vec![(NAME, V::S("int")), (SIZE, V::B(4)), (ENC, V::B(5))]),
        n(STRUCT, 1, vec![(NAME, V::S("pt")), (SIZE, V::B(8))]),
        n(MEMBER, 2, vec![(NAME, V::S("x")), (TYPE, V::R(1)), (LOC, V::B(0))]),
        n(MEMBER, 2, vec![(NAME, V::S("y")), (TYPE, V::R(1)), (LOC, V::B(4))]),
        n(VARIABLE, 1, vec![(NAME, V::S("g_pt")), (TYPE, V::R(2)), (LOCATION, V::X(addr_expr(0x40_2000))), (EXTERNAL, V::F)]),
    ]);
    (skeleton, split)
}

fn split_images(version: u16, id: u64) -> (Vec<u8>, Vec<u8>) {
    let (sk, sp) = split_nodes(version >= 5, id);
    let (ua, ui) = if version >= 5 { build_unit(&sk, 5, &Unit::Skeleton(id), 0) } else { build(&sk, 4) };
    let (da, di) = if version >= 5 { build_unit(&sp, 5, &Unit::Split(id), 0) } else { build(&sp, 4) };
    (image(ua, ui), image_with(&[(".debug_abbrev.dwo", da), (".debug_info.dwo", di)]))
}

#[test]
fn a_skeleton_unit_reports_its_dwo_and_a_given_dwo_file_completes_it_in_both_dwarf_versions() {
    use crate::dwarf_types::{Companions, read_with};
    for version in [4u16, 5] {
        let id = 0x1122_3344_5566_7788;
        let (main, dwo) = split_images(version, id);
        let alone = read(&main, Limits::default()).unwrap();
        assert_eq!(alone.skeleton_units, 1, "v{version}");
        let u = alone.units.iter().find(|u| u.dwo_name.is_some()).expect("the skeleton names its split file");
        assert_eq!(u.dwo_name.as_deref(), Some("t.dwo"));
        assert!(u.dwo_id.as_deref().is_some_and(|i| i.ends_with("1122334455667788")), "{:?}", u.dwo_id);
        assert!(alone.find_types("pt", None).is_empty() && alone.split_units_loaded == 0);

        let with = read_with(&main, Limits::default(), &Companions { split: &[&dwo], sup: None }).unwrap();
        assert_eq!(with.split_units_loaded, 1, "v{version}");
        assert!(with.units.iter().any(|u| u.split_loaded));
        let pt = with.layout(with.dies[with.find_types("pt", None)[0]].offset).unwrap();
        assert_eq!(pt.fields.len(), 2);
        assert_eq!(pt.size, Some(8));
        // The variable's type resolves inside the split unit, and its address is kept.
        assert_eq!(with.globals_at(0x40_2000).len(), 1);
        assert_eq!(with.size_of(with.globals[0].ty), Some(8));

        // A split file with another id matches no skeleton: nothing is taken from it.
        let (_, other) = split_images(version, 0x99);
        let none = read_with(&main, Limits::default(), &Companions { split: &[&other], sup: None }).unwrap();
        assert_eq!(none.split_units_loaded, 0);
        assert_eq!(none.split_files_unmatched, 1);
        assert!(none.find_types("pt", None).is_empty());
    }
}

/// A `.dwp` package (DWARF 4 GNU layout, one unit) built from the same split unit.
#[test]
fn a_dwp_package_is_searched_by_dwo_id() {
    use crate::dwarf_types::{Companions, read_with};
    let id = 0x1122_3344_5566_7788u64;
    let (main, _) = split_images(4, id);
    let (_, sp) = split_nodes(false, id);
    let (da, di) = build(&sp, 4);
    // .debug_cu_index version 2: one unit, two slots, sections INFO (1) and ABBREV (3).
    let mut idx = Vec::new();
    for v in [2u32, 2, 1, 2] {
        idx.extend_from_slice(&v.to_le_bytes());
    }
    idx.extend_from_slice(&id.to_le_bytes());
    idx.extend_from_slice(&0u64.to_le_bytes());
    for v in [1u32, 0, 1, 3, 0, 0, di.len() as u32, da.len() as u32] {
        idx.extend_from_slice(&v.to_le_bytes());
    }
    let dwp = image_with(&[(".debug_cu_index", idx), (".debug_abbrev.dwo", da), (".debug_info.dwo", di)]);
    let t = read_with(&main, Limits::default(), &Companions { split: &[&dwp], sup: None }).unwrap();
    assert_eq!(t.split_units_loaded, 1, "{:?}", t.issues);
    assert_eq!(t.find_types("pt", None).len(), 1);
}

#[test]
fn a_supplementary_file_answers_ref_sup_and_strp_sup_references() {
    use crate::dwarf_types::{Companions, read_with};
    let (sa, si) = build(&[n(CU, 0, vec![]), n(BASE, 1, vec![(NAME, V::S("int")), (SIZE, V::B(4)), (ENC, V::B(5))])], 4);
    // The base type is the second entry: after the 11-byte header and the unit entry's code.
    let sup = image_with(&[(".debug_abbrev", sa), (".debug_info", si), (".debug_str", b"suppname\0".to_vec())]);
    let nodes = vec![
        n(CU, 0, vec![(NAME, V::S("m.c"))]),
        n(STRUCT, 1, vec![(NAME, V::S("holder")), (SIZE, V::B(4))]),
        n(MEMBER, 2, vec![(NAME, V::StrpSup(0)), (TYPE, V::SupRef(12)), (LOC, V::B(0))]),
    ];
    let (a, i) = build(&nodes, 4);
    let mut link = vec![5u8, 0, 0];
    link.extend_from_slice(b"sup.debug\0\0");
    let main = image_with(&[(".debug_abbrev", a), (".debug_info", i), (".debug_sup", link)]);

    let alone = read(&main, Limits::default()).unwrap();
    assert_eq!(alone.sup_name.as_deref(), Some("sup.debug"));
    assert!(!alone.sup_loaded && alone.sup_references >= 1);
    let h = alone.layout(alone.dies[alone.find_types("holder", None)[0]].offset).unwrap();
    assert_eq!(h.fields[0].size, None, "an unresolved reference has no size");

    let with = read_with(&main, Limits::default(), &Companions { split: &[], sup: Some(&sup) }).unwrap();
    assert!(with.sup_loaded && with.sup_references == 0, "{:?}", with.issues);
    let h = with.layout(with.dies[with.find_types("holder", None)[0]].offset).unwrap();
    assert_eq!(h.fields[0].size, Some(4));
    assert_eq!(h.fields[0].name.as_deref(), Some("suppname"));
}

#[test]
fn locations_read_as_text_with_ranges_for_lists() {
    let nodes = vec![
        n(CU, 0, vec![(NAME, V::S("l.c"))]),
        n(BASE, 1, vec![(NAME, V::S("int")), (SIZE, V::B(4)), (ENC, V::B(5))]),
        n(SUBPROGRAM, 1, vec![(NAME, V::S("run")), (LOW_PC, V::A(0x1000)), (FRAME_BASE, V::X(vec![0x56]))]),
        n(FORMAL, 2, vec![(NAME, V::S("n")), (TYPE, V::R(1)), (LOCATION, V::X(vec![0x91, 0x6c]))]),
        n(VARIABLE, 2, vec![(NAME, V::S("acc")), (TYPE, V::R(1)), (LOCATION, V::Sec(0))]),
        n(VARIABLE, 2, vec![(NAME, V::S("pair")), (TYPE, V::R(1)), (LOCATION, V::X(vec![0x50, 0x93, 4, 0x77, 8, 0x93, 4]))]),
    ];
    let (a, i) = build(&nodes, 4);
    let mut loc = Vec::new();
    for (b, e, expr) in [(0x1000u64, 0x1010u64, vec![0x50u8]), (0x1010, 0x1020, vec![0x76, 0x78])] {
        loc.extend_from_slice(&b.to_le_bytes());
        loc.extend_from_slice(&e.to_le_bytes());
        loc.extend_from_slice(&(expr.len() as u16).to_le_bytes());
        loc.extend(expr);
    }
    loc.extend_from_slice(&[0u8; 16]);
    let img = image_with(&[(".debug_abbrev", a), (".debug_info", i), (".debug_loc", loc)]);
    let t = read(&img, Limits { locals: true, ..Limits::default() }).unwrap();
    let by = |n: &str| t.locals.iter().find(|l| l.name.as_deref() == Some(n)).unwrap();
    // The frame base is rbp, so a frame offset is an rbp offset.
    assert_eq!(by("n").location_text.as_deref(), Some("[rbp-0x14]"));
    let acc = by("acc");
    assert_eq!(acc.location, crate::dwarf_types::LocalLocation::LocationList);
    assert_eq!(acc.ranges.len(), 2);
    assert!(acc.ranges[0].start < acc.ranges[0].end && acc.ranges[0].end <= acc.ranges[1].start);
    assert_eq!(acc.ranges[0].text, "rax");
    assert_eq!(acc.ranges[1].text, "[rbp-0x8]");
    assert!(acc.location_text.as_deref().is_some_and(|s| s.contains("location list")));
    assert!(by("pair").location_text.as_deref().is_some_and(|s| s.starts_with("pieces:") && s.contains("rax")));
}

#[test]
fn enums_that_are_not_int_sized_and_empty_records_keep_their_size_in_c_text() {
    let nodes = vec![
        n(CU, 0, vec![(NAME, V::S("e.cpp"))]),
        n(BASE, 1, vec![(NAME, V::S("unsigned char")), (SIZE, V::B(1)), (ENC, V::B(8))]),
        n(BASE, 1, vec![(NAME, V::S("unsigned long long")), (SIZE, V::B(8)), (ENC, V::B(7))]),
        n(ENUM, 1, vec![(NAME, V::S("Small")), (SIZE, V::B(1)), (TYPE, V::R(1))]),
        n(ENUMR, 2, vec![(NAME, V::S("A")), (CONST, V::B(1))]),
        n(ENUMR, 2, vec![(NAME, V::S("C")), (CONST, V::B(200))]),
        n(ENUM, 1, vec![(NAME, V::S("Wide")), (SIZE, V::B(8)), (TYPE, V::R(2))]),
        n(ENUMR, 2, vec![(NAME, V::S("Lo")), (CONST, V::B(1))]),
        n(ENUMR, 2, vec![(NAME, V::S("Hi")), (CONST, V::I(0x1_0000_0000))]),
        n(STRUCT, 1, vec![(NAME, V::S("Empty")), (SIZE, V::B(1))]),
        n(STRUCT, 1, vec![(NAME, V::S("Zero")), (SIZE, V::B(0))]),
        n(STRUCT, 1, vec![(NAME, V::S("Holder")), (SIZE, V::B(16))]),
        n(MEMBER, 2, vec![(NAME, V::S("s")), (TYPE, V::R(3)), (LOC, V::B(0))]),
        n(MEMBER, 2, vec![(NAME, V::S("e")), (TYPE, V::R(9)), (LOC, V::B(1))]),
        n(MEMBER, 2, vec![(NAME, V::S("w")), (TYPE, V::R(6)), (LOC, V::B(8))]),
    ];
    let (a, i) = build(&nodes, 5);
    let t = read(&image(a, i), Limits::default()).unwrap();
    for name in ["Small", "Wide", "Empty", "Zero", "Holder"] {
        let d = t.c_declaration(die_named(&t, name)).unwrap();
        assert!(d.parses, "{name}: {:?} in {}", d.parse_error, d.text);
        assert_eq!(d.size_matches, Some(true), "{name}: {}", d.text);
    }
}

#[test]
fn hostile_member_split_and_location_data_never_panics() {
    use crate::dwarf_types::{Companions, read_with};
    let touch = |t: &crate::dwarf_types::DwarfTypes| {
        for d in &t.dies {
            let _ = t.layout(d.offset);
            let _ = t.c_declaration(d.offset);
        }
    };
    let (abbrev, info) = build(&members_fixture(), 4);
    for pos in 0..info.len() {
        for flip in [0xffu8, 0x80, 0x01] {
            let mut bad = info.clone();
            bad[pos] ^= flip;
            if let Ok(t) = read(&image(abbrev.clone(), bad), Limits { locals: true, ..Limits::default() }) {
                touch(&t);
            }
        }
    }
    // Split files and the skeleton that names them, damaged byte by byte.
    let (main, dwo) = split_images(4, 0x1122_3344_5566_7788);
    for pos in (0..dwo.len()).step_by(2) {
        let mut bad = dwo.clone();
        bad[pos] ^= 0xff;
        if let Ok(t) = read_with(&main, Limits::default(), &Companions { split: &[&bad], sup: None }) {
            touch(&t);
        }
    }
    for pos in (0..main.len()).step_by(2) {
        let mut bad = main.clone();
        bad[pos] ^= 0xff;
        if let Ok(t) = read_with(&bad, Limits::default(), &Companions { split: &[&dwo], sup: Some(&dwo) }) {
            touch(&t);
        }
    }
}
