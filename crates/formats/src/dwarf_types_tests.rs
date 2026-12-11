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
}

/// What kind of unit `build_unit` writes.
enum Unit {
    Cu,
    /// A type unit with this signature whose type is the given node.
    Type(u64, usize),
}

struct N {
    tag: u8,
    depth: usize,
    at: Vec<(u8, V)>,
}

fn n(tag: u8, depth: usize, at: Vec<(u8, V)>) -> N {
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

const NAME: u8 = 0x03;
const SIZE: u8 = 0x0b;
const ENC: u8 = 0x3e;
const TYPE: u8 = 0x49;
const LOC: u8 = 0x38;
const BITS: u8 = 0x0d;
const DBIT: u8 = 0x6b;
const CONST: u8 = 0x1c;
const UPPER: u8 = 0x2f;
const LOCATION: u8 = 0x02;
const EXTERNAL: u8 = 0x3f;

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
    let header = (if version >= 5 { 12 } else { 11 }) + if matches!(unit, Unit::Type(..)) { 12 } else { 0 };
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
                    V::Sig(x) | V::A(x) => body.extend_from_slice(&x.to_le_bytes()),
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
    let unit_type = if matches!(unit, Unit::Type(..)) { 2 } else { 1 };
    if version >= 5 {
        rest.extend_from_slice(&[unit_type, 8]);
        rest.extend_from_slice(&abbrev_offset.to_le_bytes());
    } else {
        rest.extend_from_slice(&abbrev_offset.to_le_bytes());
        rest.push(8);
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
const DECLARATION: u8 = 0x3c;
const SPECIFICATION: u8 = 0x47;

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

const SIGNATURE: u8 = 0x69;
const LOW_PC: u8 = 0x11;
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
    assert_eq!(by_name("acc").location, L::Register { register: 0, register_name: None });
    assert_eq!(by_name("acc").parameter, Some(false));
    assert_eq!(by_name("inner").location, L::FixedAddress { address: 0x40_3010 });
    assert_eq!(by_name("gone").location, L::NoLocation);
    assert_eq!(by_name("tmp").location, L::RegisterOffset { register: 6, offset: 8, register_name: None });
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
