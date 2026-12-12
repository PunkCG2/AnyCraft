//! Tests for the PDB reader. The PDB comes from `craft_anything_testkit::pdb_static`, assembled
//! byte by byte (our own work, written from the public description of the MSF container, the TPI
//! stream and the CodeView records), so no compiler output or third-party file is used.

use crate::dwarf_types::{DebugFormat, Kind, Limits, LocalLocation};
use crate::pdb_types::{is_pdb, read};
use craft_anything_testkit::pdb_static::{BLOCK, IMAGE_BASE, class_pdb, game_pdb as pdb};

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
    for img in [pdb(), class_pdb()] {
        hostile_image(&img);
    }
}

fn hostile_image(img: &[u8]) {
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
            let mut bad = img.to_vec();
            bad[pos] ^= flip;
            if let Ok(t) = read(&bad, limits) {
                touch(&t);
            }
        }
    }
    // Containers whose directory lies: huge streams, huge counts, blocks beyond the file.
    let mut state = 0x1234_5678u32;
    for _ in 0..200 {
        let mut bad = img.to_vec();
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

fn class_types() -> crate::dwarf_types::DwarfTypes {
    read(&class_pdb(), Limits { locals: true, ..Limits::default() }).unwrap()
}

#[test]
fn members_that_take_no_storage_are_listed_apart_and_the_vtable_pointer_is_a_field() {
    use crate::dwarf_types::ExtraKind as X;
    let t = class_types();
    assert!(t.issues.is_empty(), "{:?}", t.issues);
    let cls = t.layout(die_named(&t, "game::Cls", None)).unwrap();
    let names: Vec<_> = cls.fields.iter().filter_map(|f| f.name.as_deref()).collect();
    assert_eq!(names, ["__vfptr", "a"], "only what takes storage is a field");
    assert!(cls.fields[0].artificial && cls.fields[0].offset < cls.fields[1].offset);
    let of = |k: X| cls.other_members.iter().filter(|m| m.kind == k).collect::<Vec<_>>();
    assert_eq!(of(X::StaticMember).len(), 1);
    let methods = of(X::Method);
    // An overloaded name gives one entry per overload; one of them introduces a virtual function.
    let fs: Vec<_> = methods.iter().filter(|m| m.name.as_deref() == Some("f")).collect();
    assert_eq!(fs.len(), 2);
    assert!(fs.iter().any(|m| m.is_virtual && m.vtable_offset == Some(8)) && fs.iter().any(|m| !m.is_virtual));
    assert!(methods.iter().any(|m| m.name.as_deref() == Some("g") && m.is_static));
    assert!(methods.iter().all(|m| m.signature.as_deref().is_some_and(|s| s.contains("int"))));
    let nested = of(X::NestedType);
    assert_eq!(nested.len(), 1);
    assert_eq!(nested[0].ty.as_ref().and_then(|t| t.size), Some(4));
    // The C text covers the whole record, including the table pointer.
    let c = t.c_declaration(cls.die_offset).unwrap();
    assert_eq!(c.size_matches, Some(true), "{}", c.text);
}

#[test]
fn a_virtual_base_is_listed_with_its_table_position_and_not_as_a_field() {
    use crate::dwarf_types::ExtraKind as X;
    let t = class_types();
    let vd = t.layout(die_named(&t, "game::Vd", None)).unwrap();
    assert_eq!(vd.fields.len(), 1);
    let vb = vd.other_members.iter().find(|m| m.kind == X::VirtualBase).expect("the virtual base");
    assert!(vb.ty.as_ref().is_some_and(|t| t.text.contains("Cls")));
    assert!(vb.vbtable_index.is_some() && vb.vbptr_offset.is_some());
    let c = t.c_declaration(vd.die_offset).unwrap();
    assert_eq!(c.size_matches, Some(true), "{}", c.text);
}

#[test]
fn member_pointers_name_their_class_and_have_the_recorded_size() {
    let t = class_types();
    let holder = t.layout(die_named(&t, "game::Holder", None)).unwrap();
    let (dm, fm) = (&holder.fields[0], &holder.fields[1]);
    assert_eq!(dm.ty.kind, Some(Kind::MemberPointer));
    assert!(dm.ty.text.contains("Cls::*"), "{}", dm.ty.text);
    assert!(fm.ty.text.contains("(game::Cls::*)") || fm.ty.text.contains("Cls::*"), "{}", fm.ty.text);
    assert!(fm.size > dm.size, "a member function pointer is larger than a data member pointer here");
    let l = t.layout(dm.ty.die_offset.unwrap()).unwrap();
    assert!(l.container.as_ref().is_some_and(|c| c.text.contains("Cls")));
    assert!(l.representation.is_some());
    let c = t.c_declaration(holder.die_offset).unwrap();
    assert_eq!(c.size_matches, Some(true), "{}", c.text);
}

#[test]
fn the_id_stream_gives_types_a_source_line_and_functions_their_ids() {
    let t = class_types();
    let cls = t.layout(die_named(&t, "game::Cls", None)).unwrap();
    let src = cls.source.expect("a declaration line");
    assert!(src.file.ends_with("cls.h") && src.line > 0);
    assert!(t.layout(die_named(&t, "game::Vd", None)).unwrap().source.is_none());
    let f = t.functions.iter().find(|f| f.name.as_deref() == Some("game::compute")).unwrap();
    assert!(f.id_index.is_some(), "an _ID procedure names its id record");
    assert_eq!(t.spell(f.ty), "int (int)");
    assert!(t.pdb.as_ref().is_some_and(|p| p.function_ids >= 2 && p.source_lines == 1));
}

#[test]
fn locals_read_as_text_with_the_frame_register_of_the_procedure() {
    let t = class_types();
    let by = |n: &str| t.locals.iter().find(|l| l.name.as_deref() == Some(n)).unwrap();
    // Parameters are relative to the parameter base register, locals to the local base register.
    assert_eq!(by("n").location_text.as_deref(), Some("[rsp+0x8]"));
    assert_eq!(by("acc").location_text.as_deref(), Some("[rbp-0x14]"));
    assert_eq!(by("t").location_text.as_deref(), Some("[rbp-0x8]"));
    let moved = by("moved");
    assert_eq!(moved.location, LocalLocation::LocationList);
    assert_eq!(moved.ranges.len(), 2);
    assert_eq!(moved.ranges[0].text, "rcx");
    assert!(moved.ranges[1].text.contains("rsp"));
    assert!(moved.ranges[0].end <= moved.ranges[1].start);
}

#[test]
fn an_image_base_turns_relative_addresses_into_virtual_ones() {
    let rel = class_types();
    let mut va = class_types();
    va.apply_image_base(IMAGE_BASE);
    let g = |t: &crate::dwarf_types::DwarfTypes| t.globals.iter().find(|g| g.name.as_deref() == Some("game::counter")).unwrap().address;
    assert_eq!(g(&va), g(&rel) + IMAGE_BASE);
    assert_eq!(va.globals_at(g(&rel) + IMAGE_BASE).len(), 1);
    assert!(va.globals_at(g(&rel)).is_empty());
    let f = |t: &crate::dwarf_types::DwarfTypes| t.functions[0].low_pc.unwrap();
    assert_eq!(f(&va), f(&rel) + IMAGE_BASE);
    let r = |t: &crate::dwarf_types::DwarfTypes| t.locals.iter().find(|l| l.name.as_deref() == Some("moved")).unwrap().ranges[0].start;
    assert_eq!(r(&va), r(&rel) + IMAGE_BASE);
    assert!(
        va.locals.iter().find(|l| l.name.as_deref() == Some("moved")).unwrap().location_text.as_deref().is_some_and(|s| s.contains(&format!("{:#x}", r(&va))))
    );
}
