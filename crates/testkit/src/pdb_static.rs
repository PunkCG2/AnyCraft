//! A hand-assembled Microsoft PDB for tests (our own work, written from the public description of
//! the MSF 7.00 container, the TPI stream and the CodeView symbol records; no compiler output or
//! third-party file is used). [`game_pdb`] holds a namespaced struct with a forward declaration
//! and unique name, bit-fields, an array, an enum with a negative value, a typedef from a
//! symbol, global and static variables, and one function with a parameter and locals.

const MSF_MAGIC: &[u8; 32] = b"Microsoft C/C++ MSF 7.00\r\n\x1a\x44\x53\0\0\0";

pub const BLOCK: usize = 512;

fn u16b(v: u16) -> [u8; 2] {
    v.to_le_bytes()
}
fn u32b(v: u32) -> [u8; 4] {
    v.to_le_bytes()
}

fn cstr(s: &str) -> Vec<u8> {
    let mut v = s.as_bytes().to_vec();
    v.push(0);
    v
}

/// One record: length, kind, body padded to 4 bytes with the `0xF3 0xF2 0xF1` padding leaves.
fn rec(kind: u16, body: &[u8]) -> Vec<u8> {
    let mut b = body.to_vec();
    let mut pad = (4 - b.len() % 4) % 4;
    while pad > 0 {
        b.push(0xf0 + pad as u8);
        pad -= 1;
    }
    let mut out = u16b((b.len() + 2) as u16).to_vec();
    out.extend(u16b(kind));
    out.extend(b);
    out
}

fn member(ty: u32, off: u16, name: &str) -> Vec<u8> {
    let mut v = u16b(0x150d).to_vec();
    v.extend(u16b(3));
    v.extend(u32b(ty));
    v.extend(u16b(off));
    v.extend(cstr(name));
    // Align the next leaf the way compilers do, with padding leaves.
    let mut pad = (4 - v.len() % 4) % 4;
    while pad > 0 {
        v.push(0xf0 + pad as u8);
        pad -= 1;
    }
    v
}

fn enumerate(value: &[u8], name: &str) -> Vec<u8> {
    let mut v = u16b(0x1502).to_vec();
    v.extend(u16b(3));
    v.extend(value);
    v.extend(cstr(name));
    let mut pad = (4 - v.len() % 4) % 4;
    while pad > 0 {
        v.push(0xf0 + pad as u8);
        pad -= 1;
    }
    v
}

fn structure(name: &str, prop: u16, field: u32, size: u16, unique: Option<&str>) -> Vec<u8> {
    let mut b = u16b(0).to_vec();
    b.extend(u16b(prop));
    b.extend(u32b(field));
    b.extend(u32b(0));
    b.extend(u32b(0));
    b.extend(u16b(size));
    b.extend(cstr(name));
    if let Some(u) = unique {
        b.extend(cstr(u));
    }
    rec(0x1505, &b)
}

fn type_stream() -> Vec<u8> {
    let mut mode = u16b(3).to_vec();
    mode.extend(u16b(0));
    mode.extend(u32b(0x74));
    mode.extend(u32b(0x1009));
    mode.extend(cstr("Mode"));
    let r: Vec<Vec<u8>> = vec![
        // 0x1000: fields of game::Vec2.
        rec(0x1203, &[member(0x74, 0, "x"), member(0x74, 4, "y")].concat()),
        // 0x1001: the definition, 0x1002: a forward declaration of the same type.
        structure("game::Vec2", 0x200, 0x1000, 8, Some(".?AUVec2@game@@")),
        structure("game::Vec2", 0x280, 0, 0, Some(".?AUVec2@game@@")),
        // 0x1003: a 64-bit pointer to the forward declaration.
        rec(0x1002, &[u32b(0x1002).to_vec(), u32b(0x0c | (8 << 13)).to_vec()].concat()),
        // 0x1004, 0x1005: bit-fields of 3 and 5 bits in an unsigned int.
        rec(0x1205, &[u32b(0x75).to_vec(), vec![3, 0]].concat()),
        rec(0x1205, &[u32b(0x75).to_vec(), vec![5, 3]].concat()),
        // 0x1006: char[10].
        rec(0x1503, &[u32b(0x70).to_vec(), u32b(0x23).to_vec(), u16b(10).to_vec(), cstr("")].concat()),
        // 0x1007, 0x1008: struct Rec { a:3; b:5; Vec2 *v; char name[10]; }.
        rec(0x1203, &[member(0x1004, 0, "a"), member(0x1005, 0, "b"), member(0x1003, 8, "v"), member(0x1006, 16, "name")].concat()),
        structure("Rec", 0, 0x1007, 32, None),
        // 0x1009, 0x100a: enum Mode : int { A = 0, B = 5, C = -2 }.
        rec(0x1203, &[enumerate(&u16b(0), "A"), enumerate(&u16b(5), "B"), enumerate(&[0x00, 0x80, 0xfe], "C")].concat()),
        rec(0x1507, &mode),
        // 0x100b: const Rec.
        rec(0x1001, &[u32b(0x1008).to_vec(), u16b(1).to_vec()].concat()),
        // 0x100c, 0x100d: int (int, Vec2 *).
        rec(0x1201, &[u32b(2).to_vec(), u32b(0x74).to_vec(), u32b(0x1003).to_vec()].concat()),
        rec(0x1008, &[u32b(0x74).to_vec(), vec![0, 0], u16b(2).to_vec(), u32b(0x100c).to_vec()].concat()),
    ];
    let records: Vec<u8> = r.concat();
    let mut s = u32b(20_040_203).to_vec();
    s.extend(u32b(56));
    s.extend(u32b(0x1000));
    s.extend(u32b(0x1000 + r.len() as u32));
    s.extend(u32b(records.len() as u32));
    s.resize(56, 0);
    s.extend(records);
    s
}

fn range() -> Vec<u8> {
    [u32b(0x100).to_vec(), u16b(1).to_vec(), u16b(0x20).to_vec()].concat()
}

fn data_symbol(kind: u16, ty: u32, off: u32, name: &str) -> Vec<u8> {
    rec(kind, &[u32b(ty).to_vec(), u32b(off).to_vec(), u16b(1).to_vec(), cstr(name)].concat())
}

fn global_symbols() -> Vec<u8> {
    let udt = |ty: u32, name: &str| rec(0x1108, &[u32b(ty).to_vec(), cstr(name)].concat());
    [
        data_symbol(0x110d, 0x1001, 0x20, "game::origin"),
        data_symbol(0x110d, 0x1001, 0x20, "game::origin"),
        data_symbol(0x110c, 0x1008, 0x40, "rec_static"),
        udt(0x1001, "Vec2T"),
        udt(0x1008, "Rec"),
    ]
    .concat()
}

fn local(ty: u32, flags: u16, name: &str) -> Vec<u8> {
    rec(0x113e, &[u32b(ty).to_vec(), u16b(flags).to_vec(), cstr(name)].concat())
}

fn module_symbols() -> Vec<u8> {
    let mut proc_body = vec![0u8; 24];
    proc_body.extend(u32b(0x100d));
    proc_body.extend(u32b(0x100));
    proc_body.extend(u16b(1));
    proc_body.push(0);
    proc_body.extend(cstr("game::add"));
    let mut frame = (-8i32).to_le_bytes().to_vec();
    frame.extend(range());
    let mut reg = u16b(330).to_vec();
    reg.extend(u16b(0));
    reg.extend(range());
    [
        rec(0x1110, &proc_body),
        local(0x74, 1, "a"),
        rec(0x1142, &frame),
        local(0x1001, 0, "tmp"),
        rec(0x1141, &reg),
        rec(0x1141, &reg),
        data_symbol(0x110c, 0x74, 0x80, "counter"),
        rec(0x0006, &[]),
        data_symbol(0x110d, 0x74, 0x50, "mod_global"),
    ]
    .concat()
}

fn dbi_stream(module_bytes: usize, section_stream: u16) -> Vec<u8> {
    let mut module = vec![0u8; 32];
    module.extend(u16b(0));
    module.extend(u16b(6));
    module.extend(u32b(module_bytes as u32));
    module.resize(64, 0);
    module.extend(cstr("a.obj"));
    module.extend(cstr("a.obj"));
    while module.len() % 4 != 0 {
        module.push(0);
    }
    let mut dbg = Vec::new();
    for i in 0..11u16 {
        dbg.extend(u16b(if i == 5 { section_stream } else { 0xffff }));
    }
    let mut s = u32b(0xffff_ffff).to_vec();
    s.extend(u32b(19_990_903));
    s.extend(u32b(1));
    s.extend(u16b(0xffff));
    s.extend(u16b(0));
    s.extend(u16b(0xffff));
    s.extend(u16b(0));
    s.extend(u16b(5));
    s.extend(u16b(0));
    s.extend(u32b(module.len() as u32));
    s.extend([0u8; 16]);
    s.extend(u32b(0));
    s.extend(u32b(dbg.len() as u32));
    s.extend(u32b(0));
    s.extend(u16b(0));
    s.extend(u16b(0x8664));
    s.extend(u32b(0));
    assert_eq!(s.len(), 64);
    s.extend(module);
    s.extend(dbg);
    s
}

pub fn streams() -> Vec<Vec<u8>> {
    let mut info = u32b(20_000_404).to_vec();
    info.extend(u32b(0));
    info.extend(u32b(7));
    info.extend([0xab; 16]);
    let modsyms = module_symbols();
    let mut module_stream = u32b(4).to_vec();
    module_stream.extend(&modsyms);
    let mut section = vec![0u8; 40];
    section[12..16].copy_from_slice(&u32b(0x1000));
    vec![Vec::new(), info, type_stream(), dbi_stream(module_stream.len(), 4), section, global_symbols(), module_stream]
}

// ---------------------------------------------------------------------------------------------
// A PDB with a class that has virtual functions, a virtual base, statics, nested types and member
// pointers, an id stream, and a function with frame-relative locals.

fn leaf(kind: u16, body: &[u8]) -> Vec<u8> {
    let mut v = u16b(kind).to_vec();
    v.extend(body);
    let mut pad = (4 - v.len() % 4) % 4;
    while pad > 0 {
        v.push(0xf0 + pad as u8);
        pad -= 1;
    }
    v
}

fn named(attr: u16, ty: u32, name: &str) -> Vec<u8> {
    [u16b(attr).to_vec(), u32b(ty).to_vec(), cstr(name)].concat()
}

/// The GUID and age the class PDB and [`pe_with_codeview`] agree on.
pub const CLASS_GUID: [u8; 16] = [0, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];
pub const CLASS_AGE: u32 = 3;
/// The image base [`pe_with_codeview`] asks for.
pub const IMAGE_BASE: u64 = 0x1_4000_0000;

fn class_type_stream() -> Vec<u8> {
    let ptr64 = 0x0c | (8 << 13);
    let r: Vec<Vec<u8>> = vec![
        // 0x1000: a table shape of two entries; 0x1001: a pointer to it.
        rec(0x000a, &[2, 0, 0x11]),
        rec(0x1002, &[u32b(0x1000).to_vec(), u32b(ptr64).to_vec()].concat()),
        // 0x1002: the argument list (int); 0x1003: void Cls::(int); 0x1004: its overloads.
        rec(0x1201, &[u32b(1).to_vec(), u32b(0x74).to_vec()].concat()),
        rec(
            0x1009,
            &[u32b(3).to_vec(), u32b(0x1008).to_vec(), u32b(0x1009).to_vec(), vec![0x0b, 0], u16b(1).to_vec(), u32b(0x1002).to_vec(), u32b(0).to_vec()]
                .concat(),
        ),
        rec(
            0x1206,
            &[u16b(0x13).to_vec(), u16b(0).to_vec(), u32b(0x1003).to_vec(), u32b(8).to_vec(), u16b(3).to_vec(), u16b(0).to_vec(), u32b(0x1003).to_vec()]
                .concat(),
        ),
        // 0x1005, 0x1006: struct Cls::Inner { int q; }.
        rec(0x1203, &member(0x74, 0, "q")),
        structure("game::Cls::Inner", 0, 0x1005, 4, None),
        // 0x1007: the fields of Cls: vfptr, a, a static, overloaded f, static g, a nested type.
        rec(
            0x1203,
            &[
                leaf(0x1409, &[u16b(0).to_vec(), u32b(0x1001).to_vec()].concat()),
                member(0x74, 8, "a"),
                leaf(0x150e, &named(3, 0x74, "count")),
                leaf(0x150f, &[u16b(2).to_vec(), u32b(0x1004).to_vec(), cstr("f")].concat()),
                leaf(0x1511, &named(0x0b, 0x1003, "g")),
                leaf(0x1510, &named(0, 0x1006, "Inner")),
            ]
            .concat(),
        ),
        // 0x1008: class game::Cls, 16 bytes; 0x1009: a pointer to it.
        rec(
            0x1504,
            &[
                u16b(6).to_vec(),
                u16b(0x200).to_vec(),
                u32b(0x1007).to_vec(),
                u32b(0).to_vec(),
                u32b(0).to_vec(),
                u16b(16).to_vec(),
                cstr("game::Cls"),
                cstr(".?AVCls@game@@"),
            ]
            .concat(),
        ),
        rec(0x1002, &[u32b(0x1008).to_vec(), u32b(ptr64).to_vec()].concat()),
        // 0x100a, 0x100b: struct game::Vd : virtual Cls { int v; }, 24 bytes.
        rec(
            0x1203,
            &[
                leaf(0x1402, &[u16b(3).to_vec(), u32b(0x1008).to_vec(), u32b(0x1001).to_vec(), u16b(0).to_vec(), u16b(1).to_vec()].concat()),
                member(0x74, 8, "v"),
            ]
            .concat(),
        ),
        structure("game::Vd", 0, 0x100a, 24, None),
        // 0x100c: int Cls::*; 0x100d: void (Cls::*)(int).
        rec(0x1002, &[u32b(0x74).to_vec(), u32b(0x0a | (2 << 5) | (4 << 13)).to_vec(), u32b(0x1008).to_vec(), u16b(2).to_vec()].concat()),
        rec(0x1002, &[u32b(0x1003).to_vec(), u32b(0x0a | (3 << 5) | (8 << 13)).to_vec(), u32b(0x1008).to_vec(), u16b(6).to_vec()].concat()),
        // 0x100e, 0x100f: struct game::Holder { int Cls::*dm; void (Cls::*fm)(int); }.
        rec(0x1203, &[member(0x100c, 0, "dm"), member(0x100d, 8, "fm")].concat()),
        structure("game::Holder", 0, 0x100e, 16, None),
        // 0x1010: int (int).
        rec(0x1008, &[u32b(0x74).to_vec(), vec![0, 0], u16b(1).to_vec(), u32b(0x1002).to_vec()].concat()),
    ];
    let records: Vec<u8> = r.concat();
    let mut s = u32b(20_040_203).to_vec();
    s.extend(u32b(56));
    s.extend(u32b(0x1000));
    s.extend(u32b(0x1000 + r.len() as u32));
    s.extend(u32b(records.len() as u32));
    s.resize(56, 0);
    s.extend(records);
    s
}

fn class_id_stream() -> Vec<u8> {
    let r: Vec<Vec<u8>> = vec![
        // 0x1000: a source file name; 0x1001: Cls is declared at line 12 of it.
        rec(0x1605, &[u32b(0).to_vec(), cstr("C:\\src\\cls.h")].concat()),
        rec(0x1606, &[u32b(0x1008).to_vec(), u32b(0x1000).to_vec(), u32b(12).to_vec()].concat()),
        // 0x1002: function game::compute with type 0x1010; 0x1003: member function Cls::f.
        rec(0x1601, &[u32b(0).to_vec(), u32b(0x1010).to_vec(), cstr("game::compute")].concat()),
        rec(0x1602, &[u32b(0x1008).to_vec(), u32b(0x1003).to_vec(), cstr("f")].concat()),
    ];
    let records: Vec<u8> = r.concat();
    let mut s = u32b(20_040_203).to_vec();
    s.extend(u32b(56));
    s.extend(u32b(0x1000));
    s.extend(u32b(0x1000 + r.len() as u32));
    s.extend(u32b(records.len() as u32));
    s.resize(56, 0);
    s.extend(records);
    s
}

fn class_module_symbols() -> Vec<u8> {
    // S_GPROC32_ID: its type field is the id record 0x1002 in the id stream.
    let mut proc_body = vec![0u8; 24];
    proc_body.extend(u32b(0x1002));
    proc_body.extend(u32b(0x100));
    proc_body.extend(u16b(1));
    proc_body.push(0);
    proc_body.extend(cstr("game::compute"));
    // S_FRAMEPROC: locals are relative to rbp (2), parameters to rsp (1).
    let mut frame = vec![0u8; 22];
    frame.extend(u32b((2 << 14) | (1 << 16)));
    let fp_rel = |off: i32, start: u32| [off.to_le_bytes().to_vec(), u32b(start).to_vec(), u16b(1).to_vec(), u16b(0x10).to_vec()].concat();
    let reg_rel = |reg: u16, off: i32, start: u32| {
        [u16b(reg).to_vec(), u16b(0).to_vec(), off.to_le_bytes().to_vec(), u32b(start).to_vec(), u16b(1).to_vec(), u16b(0x10).to_vec()].concat()
    };
    let reg = |reg: u16, start: u32| [u16b(reg).to_vec(), u16b(0).to_vec(), u32b(start).to_vec(), u16b(1).to_vec(), u16b(0x10).to_vec()].concat();
    [
        rec(0x1146, &proc_body),
        rec(0x1012, &frame),
        local(0x74, 1, "n"),
        rec(0x1142, &fp_rel(8, 0x100)),
        local(0x74, 0, "acc"),
        rec(0x1142, &fp_rel(-20, 0x100)),
        local(0x74, 0, "t"),
        rec(0x1145, &reg_rel(334, -8, 0x100)),
        local(0x74, 0, "moved"),
        rec(0x1141, &reg(330, 0x100)),
        rec(0x1145, &reg_rel(335, 32, 0x110)),
        rec(0x0006, &[]),
    ]
    .concat()
}

/// A PDB with a class with virtual functions, overloaded and static member functions, a static
/// data member, a nested type and a virtual base, member pointers, an id stream giving a type its
/// source line and a function its id, and a function whose locals sit at frame offsets and in
/// registers. Its GUID and age are [`CLASS_GUID`] and [`CLASS_AGE`].
pub fn class_pdb() -> Vec<u8> {
    let mut info = u32b(20_000_404).to_vec();
    info.extend(u32b(0));
    info.extend(u32b(CLASS_AGE));
    info.extend(CLASS_GUID);
    let modsyms = class_module_symbols();
    let mut module_stream = u32b(4).to_vec();
    module_stream.extend(&modsyms);
    let mut section = vec![0u8; 40];
    section[12..16].copy_from_slice(&u32b(0x1000));
    msf(&[Vec::new(), info, class_type_stream(), dbi_stream(module_stream.len(), 7), class_id_stream(), data_symbol_stream(), module_stream, section])
}

fn data_symbol_stream() -> Vec<u8> {
    data_symbol(0x110d, 0x74, 0x20, "game::counter")
}

/// A minimal PE32+ whose debug directory holds one CodeView record (own work, from the PE format
/// description) naming a PDB with this GUID and age, with [`IMAGE_BASE`] as its image base.
pub fn pe_with_codeview(guid: [u8; 16], age: u32) -> Vec<u8> {
    let mut f = vec![0u8; 0x400];
    let put = |f: &mut Vec<u8>, at: usize, bytes: &[u8]| f[at..at + bytes.len()].copy_from_slice(bytes);
    put(&mut f, 0, b"MZ");
    put(&mut f, 0x3c, &0x40u32.to_le_bytes());
    put(&mut f, 0x40, b"PE\0\0");
    put(&mut f, 0x44, &0x8664u16.to_le_bytes());
    put(&mut f, 0x46, &1u16.to_le_bytes());
    put(&mut f, 0x54, &0xf0u16.to_le_bytes());
    put(&mut f, 0x56, &0x22u16.to_le_bytes());
    let opt = 0x58;
    put(&mut f, opt, &0x20bu16.to_le_bytes());
    put(&mut f, opt + 24, &IMAGE_BASE.to_le_bytes());
    put(&mut f, opt + 32, &0x1000u32.to_le_bytes());
    put(&mut f, opt + 36, &0x200u32.to_le_bytes());
    put(&mut f, opt + 60, &0x2000u32.to_le_bytes());
    put(&mut f, opt + 64, &0x200u32.to_le_bytes());
    put(&mut f, opt + 108, &16u32.to_le_bytes());
    put(&mut f, opt + 112 + 6 * 8, &0x1000u32.to_le_bytes());
    put(&mut f, opt + 112 + 6 * 8 + 4, &28u32.to_le_bytes());
    let sec = opt + 0xf0;
    put(&mut f, sec, b".rdata\0\0");
    put(&mut f, sec + 8, &0x100u32.to_le_bytes());
    put(&mut f, sec + 12, &0x1000u32.to_le_bytes());
    put(&mut f, sec + 16, &0x200u32.to_le_bytes());
    put(&mut f, sec + 20, &0x200u32.to_le_bytes());
    put(&mut f, sec + 36, &0x4000_0040u32.to_le_bytes());
    let d = 0x200;
    put(&mut f, d + 12, &2u32.to_le_bytes());
    let rsds: Vec<u8> = [b"RSDS".to_vec(), guid.to_vec(), age.to_le_bytes().to_vec(), b"C:\\build\\game.pdb\0".to_vec()].concat();
    put(&mut f, d + 16, &(rsds.len() as u32).to_le_bytes());
    put(&mut f, d + 20, &0x101cu32.to_le_bytes());
    put(&mut f, d + 24, &0x21cu32.to_le_bytes());
    put(&mut f, 0x21c, &rsds);
    f
}

/// Lay streams out in 512-byte blocks behind the superblock, free-block maps and a directory.
pub fn msf(streams: &[Vec<u8>]) -> Vec<u8> {
    let mut blocks: Vec<Vec<u8>> = vec![vec![0; BLOCK]; 3];
    let put = |bytes: &[u8], blocks: &mut Vec<Vec<u8>>| -> Vec<u32> {
        let mut ids = Vec::new();
        for chunk in bytes.chunks(BLOCK) {
            let mut b = chunk.to_vec();
            b.resize(BLOCK, 0);
            ids.push(blocks.len() as u32);
            blocks.push(b);
        }
        ids
    };
    let ids: Vec<Vec<u32>> = streams.iter().map(|s| put(s, &mut blocks)).collect();
    let mut dir = u32b(streams.len() as u32).to_vec();
    for s in streams {
        dir.extend(u32b(s.len() as u32));
    }
    for i in &ids {
        for b in i {
            dir.extend(u32b(*b));
        }
    }
    let dir_ids = put(&dir, &mut blocks);
    let map: Vec<u8> = dir_ids.iter().flat_map(|b| u32b(*b)).collect();
    let map_id = put(&map, &mut blocks)[0];
    let mut sb = MSF_MAGIC.to_vec();
    sb.extend(u32b(BLOCK as u32));
    sb.extend(u32b(1));
    sb.extend(u32b(blocks.len() as u32));
    sb.extend(u32b(dir.len() as u32));
    sb.extend(u32b(0));
    sb.extend(u32b(map_id));
    sb.resize(BLOCK, 0);
    blocks[0] = sb;
    blocks.concat()
}

/// A small PDB: `game::Vec2`, `Rec`, `Mode`, a typedef, globals, and one function with locals.
pub fn game_pdb() -> Vec<u8> {
    msf(&streams())
}
