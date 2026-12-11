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

fn dbi_stream(module_bytes: usize) -> Vec<u8> {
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
        dbg.extend(u16b(if i == 5 { 4 } else { 0xffff }));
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
    vec![Vec::new(), info, type_stream(), dbi_stream(module_stream.len()), section, global_symbols(), module_stream]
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
