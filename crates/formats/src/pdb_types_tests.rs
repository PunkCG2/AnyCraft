//! Tests for the PDB reader. The PDB comes from `craft_anything_testkit::pdb_static`, assembled
//! byte by byte (our own work, written from the public description of the MSF container, the TPI
//! stream and the CodeView records), so no compiler output or third-party file is used.

use crate::dwarf_types::{DebugFormat, Kind, Limits, LocalLocation};
use crate::pdb_types::{is_pdb, read};
use craft_anything_testkit::pdb_static::{BLOCK, game_pdb as pdb};

fn die_named(t: &crate::dwarf_types::DwarfTypes, name: &str, kind: Option<Kind>) -> u64 {
    let hits = t.find_types(name, kind);
    assert_eq!(hits.len(), 1, "{name}");
    t.dies[hits[0]].offset
}

#[test]
fn types_globals_and_typedefs_map_into_the_shared_model() {
    let img = pdb();
    assert!(is_pdb(&img));
    let t = read(&img, Limits::default()).unwrap();
    assert_eq!(t.format, DebugFormat::Pdb);
    assert!(t.has_debug_info());
    assert!(t.issues.is_empty(), "{:?}", t.issues);

    // The definition wins over its forward declaration, and namespaces qualify the name.
    let vec2 = t.layout(die_named(&t, "game::Vec2", None)).unwrap();
    assert_eq!(vec2.size, Some(8));
    assert_eq!(vec2.fields.len(), 2);
    assert!(vec2.fields[1].offset > vec2.fields[0].offset);

    let rec = t.layout(die_named(&t, "Rec", None)).unwrap();
    let bits: Vec<_> = rec.fields.iter().filter_map(|f| f.bit_offset.zip(f.bit_size)).collect();
    assert_eq!(bits.len(), 2);
    assert!(bits[1].0 > bits[0].0);
    // The pointer refers to the forward declaration; it reaches the definition's size.
    let v = rec.fields.iter().find(|f| f.name.as_deref() == Some("v")).unwrap();
    assert_eq!(t.size_of(v.ty.terminal), Some(8));
    assert_eq!(v.size, Some(8));
    let name = rec.fields.iter().find(|f| f.name.as_deref() == Some("name")).unwrap();
    assert_eq!(name.size, Some(10));
    assert_eq!(rec.size, Some(32));

    let mode = t.layout(die_named(&t, "Mode", None)).unwrap();
    let values: Vec<i64> = mode.enumerators.iter().map(|e| e.value.as_i64().unwrap()).collect();
    assert_eq!(values, [0, 5, -2]);

    // A typedef comes from the symbol stream; a record that already has the name gets none.
    let tdef = die_named(&t, "Vec2T", Some(Kind::Typedef));
    assert_eq!(t.size_of(Some(tdef)), Some(8));
    assert_eq!(t.find_types("Rec", None).len(), 1);

    // Section:offset became a relative virtual address; the repeated record counted once.
    let hits = t.globals_at(0x1020);
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].0.name.as_deref(), Some("game::origin"));
    assert_eq!(t.size_of(hits[0].0.ty), Some(8));
    assert_eq!(t.globals_at(0x1024).first().map(|h| h.1), Some(4));
    assert!(t.globals.iter().any(|g| g.name.as_deref() == Some("mod_global")));

    // The layout code's own C text parses back to the recorded size.
    let c = t.c_declaration(rec.die_offset).unwrap();
    assert!(c.parses, "{:?}", c.parse_error);
    assert_eq!(c.size_matches, Some(true), "{}", c.text);
}

#[test]
fn locals_come_from_function_scopes_and_stay_out_of_the_globals() {
    let t = read(&pdb(), Limits { locals: true, ..Limits::default() }).unwrap();
    assert_eq!(t.functions.len(), 1);
    assert_eq!(t.functions[0].low_pc, Some(0x1100));
    let by_name = |n: &str| t.locals.iter().find(|l| l.name.as_deref() == Some(n)).unwrap_or_else(|| panic!("{n}"));
    assert_eq!(by_name("a").parameter, Some(true));
    assert_eq!(by_name("a").location, LocalLocation::FrameOffset { offset: -8 });
    // Two ranges for one local: a location list, not the first range's register.
    assert_eq!(by_name("tmp").location, LocalLocation::LocationList);
    assert_eq!(by_name("counter").location, LocalLocation::FixedAddress { address: 0x1080 });
    assert_eq!(t.functions[0].locals, 3);
    // Neither the function's static nor its locals answer an address lookup.
    assert!(t.globals.iter().all(|g| g.name.as_deref() != Some("counter")));
    assert!(t.globals_at(0x1080).is_empty());
    let plain = read(&pdb(), Limits::default()).unwrap();
    assert!(plain.locals.is_empty() && plain.functions.is_empty());
}

#[test]
fn hostile_pdb_data_never_panics() {
    let img = pdb();
    let limits = Limits { locals: true, ..Limits::default() };
    let touch = |t: &crate::dwarf_types::DwarfTypes| {
        for d in &t.dies {
            let _ = t.layout(d.offset);
            let _ = t.c_declaration(d.offset);
        }
        let _ = t.globals_at(0x1020);
    };
    for cut in (0..img.len()).step_by(13) {
        if let Ok(t) = read(&img[..cut], limits) {
            touch(&t);
        }
    }
    for pos in (0..img.len()).step_by(3) {
        for flip in [0xffu8, 0x80, 0x01] {
            let mut bad = img.clone();
            bad[pos] ^= flip;
            if let Ok(t) = read(&bad, limits) {
                touch(&t);
            }
        }
    }
    // Containers whose directory lies: huge streams, huge counts, blocks beyond the file.
    let mut state = 0x1234_5678u32;
    for _ in 0..200 {
        let mut bad = img.clone();
        for _ in 0..4 {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let pos = 32 + (state as usize >> 8) % 24;
            bad[pos] = (state >> 24) as u8;
        }
        let _ = read(&bad, limits);
    }
    // Garbage behind the magic.
    let mut junk = crate::pdb_types::MSF_MAGIC.to_vec();
    junk.extend((0..4096u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8));
    assert!(read(&junk, limits).is_err());
    assert!(read(b"not a pdb", limits).is_err());
}

#[test]
fn a_directory_claiming_more_blocks_than_the_file_holds_is_refused_not_allocated() {
    let mut bad = pdb();
    // Directory layout: stream count, then the sizes. Make stream 1 claim 1 GiB.
    let dir_len = u32::from_le_bytes(bad[44..48].try_into().unwrap()) as usize;
    assert!(dir_len > 8);
    let map_block = u32::from_le_bytes(bad[52..56].try_into().unwrap()) as usize;
    let first_dir_block = u32::from_le_bytes(bad[map_block * BLOCK..map_block * BLOCK + 4].try_into().unwrap()) as usize;
    let at = first_dir_block * BLOCK + 8;
    bad[at..at + 4].copy_from_slice(&(1u32 << 30).to_le_bytes());
    assert!(read(&bad, Limits::default()).is_err());
}

#[test]
fn a_pad_leaf_that_covers_no_bytes_does_not_loop() {
    // A field list whose first leaf kind becomes 0xF0: a pad leaf naming zero bytes. Reading it
    // used to stand still on that byte forever.
    let mut img = pdb();
    let at = img.windows(4).position(|w| w == [0x03, 0x12, 0x0d, 0x15]).expect("the first field list");
    img[at + 2] = 0xf0;
    let t = read(&img, Limits::default()).unwrap();
    assert!(!t.dies.is_empty());
}
