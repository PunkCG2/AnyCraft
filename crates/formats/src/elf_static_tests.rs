//! Behaviour tests for the static ELF, DWARF and kernel inspectors, over images built in code.

use crate::dwarf_units::dwarf_units;
use crate::elf_static::*;
use crate::kernel_config::kernel_config;
use craft_anything_testkit::elf_static::{self as tk, Sec, Seg, Spec, StrTab, addr_of, dynamic, note, sym, u16le, u32le, u64le};

fn gz(data: &[u8]) -> Vec<u8> {
    let mut out = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 3];
    out.extend(miniz_oxide::deflate::compress_to_vec(data, 6));
    out.extend_from_slice(&[0; 8]);
    out
}

#[test]
fn dependencies_keep_order_and_read_version_tables() {
    let mut s = StrTab::default();
    let libm = s.add("libm.so.6");
    let libc = s.add("libc.so.6");
    let soname = s.add("libdemo.so.1");
    let runpath = s.add("$ORIGIN/lib");
    let v1 = s.add("GLIBC_2.2.5");
    let v2 = s.add("GLIBC_2.34");
    let defname = s.add("libdemo.so.1");
    let strsz = s.0.len() as u64;
    let mut need = Vec::new();
    need.extend_from_slice(&u16le(1));
    need.extend_from_slice(&u16le(2));
    need.extend_from_slice(&u32le(libc));
    need.extend_from_slice(&u32le(16));
    need.extend_from_slice(&u32le(0));
    for (name, other, next) in [(v1, 2u16, 16u32), (v2, 3, 0)] {
        need.extend_from_slice(&u32le(0x1234));
        need.extend_from_slice(&u16le(0));
        need.extend_from_slice(&u16le(other));
        need.extend_from_slice(&u32le(name));
        need.extend_from_slice(&u32le(next));
    }
    let mut def = Vec::new();
    def.extend_from_slice(&u16le(1));
    def.extend_from_slice(&u16le(1));
    def.extend_from_slice(&u16le(1));
    def.extend_from_slice(&u16le(1));
    def.extend_from_slice(&u32le(0));
    def.extend_from_slice(&u32le(20));
    def.extend_from_slice(&u32le(0));
    def.extend_from_slice(&u32le(defname));
    def.extend_from_slice(&u32le(0));
    let dynv = dynamic(&[
        (1, u64::from(libm)),
        (1, u64::from(libc)),
        (1, u64::from(libm)),
        (14, u64::from(soname)),
        (29, u64::from(runpath)),
        (30, 8),
        (0x6fff_fffb, 0x0800_0001),
        (5, addr_of(2)),
        (10, strsz),
        (0x6fff_fffe, addr_of(4)),
        (0x6fff_ffff, 1),
        (0x6fff_fffc, addr_of(5)),
        (0x6fff_fffd, 1),
    ]);
    let mut spec = Spec::new(3, 62);
    spec.add(Sec::new(".interp", tk::SHT_PROGBITS, b"/lib64/ld-linux-x86-64.so.2\0".to_vec()));
    spec.add(Sec::new(".dynstr", tk::SHT_STRTAB, s.0));
    spec.add(Sec::new(".dynamic", tk::SHT_DYNAMIC, dynv));
    spec.add(Sec::new(".gnu.version_r", tk::SHT_VERNEED, need).info(1));
    spec.add(Sec::new(".gnu.version_d", tk::SHT_VERDEF, def).info(1));
    spec.segments = vec![Seg { p_type: tk::PT_INTERP, first: 1, last: 1 }, Seg { p_type: tk::PT_DYNAMIC, first: 3, last: 3 }];
    let d = dependencies(&tk::build(&spec)).unwrap();
    assert_eq!(d.needed, ["libm.so.6", "libc.so.6", "libm.so.6"], "order and duplicates are kept");
    assert_eq!(d.soname.as_deref(), Some("libdemo.so.1"));
    assert_eq!(d.runpath.as_deref(), Some("$ORIGIN/lib"));
    assert_eq!(d.rpath, None);
    assert!(d.interpreter.as_deref().is_some_and(|i| i.contains("ld-linux")));
    assert!(d.flags_names.contains(&"BIND_NOW") && d.flags_1_names.contains(&"PIE") && d.flags_1_names.contains(&"NOW"));
    assert_eq!(d.version_definitions.len(), 1);
    assert_eq!(d.version_definitions[0].names, ["libdemo.so.1"]);
    let need = &d.version_requirements[0];
    assert_eq!(need.library, "libc.so.6");
    assert_eq!(need.versions.len(), 2);
    // 2.34 is the later of the two, however the names sort as text.
    assert_eq!(d.max_versions.len(), 1);
    assert_eq!(d.max_versions[0].max_version, "GLIBC_2.34");
}

#[test]
fn dependencies_refuse_a_cut_off_header() {
    let mut spec = Spec::new(3, 62);
    spec.add(Sec::new(".text", tk::SHT_PROGBITS, vec![0x90; 8]));
    let bytes = tk::build(&spec);
    assert!(dependencies(&bytes[..40]).is_err());
    assert!(dependencies(b"not an elf at all").is_err());
    // No dynamic section is reported as such, not as "no libraries needed".
    let d = dependencies(&bytes).unwrap();
    assert!(!d.has_dynamic_section && d.needed.is_empty());
}

#[test]
fn notes_decode_known_owners_and_keep_unknown_ones_raw() {
    let id = [0xde, 0xad, 0xbe, 0xef, 1, 2, 3, 4];
    let mut abi = Vec::new();
    for v in [0u32, 3, 2, 0] {
        abi.extend_from_slice(&u32le(v));
    }
    let mut android = u32le(33).to_vec();
    let mut ndk = b"r25c".to_vec();
    ndk.resize(64, 0);
    android.extend(ndk);
    android.extend(vec![0u8; 64]);
    let mut spec = Spec::new(3, 62);
    spec.add(Sec::new(".note.gnu.build-id", tk::SHT_NOTE, note("GNU", 3, &id)));
    spec.add(Sec::new(".note.ABI-tag", tk::SHT_NOTE, note("GNU", 1, &abi)));
    spec.add(Sec::new(".note.android.ident", tk::SHT_NOTE, note("Android", 1, &android)));
    spec.add(Sec::new(".note.vendor", tk::SHT_NOTE, note("Acme", 7, b"opaque")));
    spec.segments = vec![Seg { p_type: tk::PT_NOTE, first: 1, last: 1 }, Seg { p_type: tk::PT_NOTE, first: 2, last: 2 }];
    let bytes = tk::build(&spec);
    let n = notes(&bytes, 100).unwrap();
    assert_eq!(n.notes.len(), 4);
    assert_eq!(n.segments, 2);
    let by_kind = |k: &str| n.notes.iter().find(|x| x.kind == k);
    let b = by_kind("build_id").unwrap();
    assert_eq!(b.source, "segment");
    assert_eq!(b.decoded.as_ref().unwrap()["build_id"], "deadbeef01020304");
    assert_eq!(by_kind("abi_tag").unwrap().decoded.as_ref().unwrap()["os"], "Linux");
    let a = by_kind("android_ident").unwrap();
    assert_eq!(a.source, "section", "no segment covers it");
    assert_eq!(a.decoded.as_ref().unwrap()["api_level"], 33);
    let u = by_kind("unknown").unwrap();
    assert!(u.decoded.is_none() && !u.descriptor_preview_hex.is_empty() && u.descriptor_sha256.len() == 64);
    assert_eq!(build_id(&bytes).as_deref(), Some("deadbeef01020304"));
    // The cap is reported, not hidden.
    let capped = notes(&bytes, 2).unwrap();
    assert!(capped.truncated && capped.notes.len() == 2);
}

#[test]
fn a_note_that_runs_past_its_section_is_a_warning_not_a_panic() {
    let mut bad = note("GNU", 3, &[1, 2, 3, 4]);
    bad[4..8].copy_from_slice(&u32le(4000)); // descriptor size beyond the section
    let mut spec = Spec::new(3, 62);
    spec.add(Sec::new(".note.gnu.build-id", tk::SHT_NOTE, bad));
    let n = notes(&tk::build(&spec), 10).unwrap();
    assert!(n.notes.is_empty() && !n.warnings.is_empty());
}

fn debuglink_section(name: &str, crc: u32) -> Vec<u8> {
    let mut d = name.as_bytes().to_vec();
    d.push(0);
    while !d.len().is_multiple_of(4) {
        d.push(0);
    }
    d.extend_from_slice(&u32le(crc));
    d
}

#[test]
fn debug_link_verdicts_follow_the_crc_and_build_id() {
    let candidate = b"pretend this is the separate debug file".to_vec();
    let crc = crate::firmware::crc32(&candidate);
    let mut spec = Spec::new(3, 62);
    spec.add(Sec::new(".note.gnu.build-id", tk::SHT_NOTE, note("GNU", 3, &[0xab, 0xcd, 0xef, 0x01])));
    spec.add(Sec::new(".gnu_debuglink", tk::SHT_PROGBITS, debuglink_section("demo.debug", crc)));
    spec.add(Sec::new(".gnu_debugdata", tk::SHT_PROGBITS, vec![1, 2, 3]));
    let bytes = tk::build(&spec);
    let l = debug_links(&bytes, Some("/opt/demo/bin")).unwrap();
    let link = l.debuglink.as_ref().unwrap();
    assert_eq!(link.name, "demo.debug");
    assert_eq!(link.crc32, crc);
    assert_eq!(l.build_id.as_deref(), Some("abcdef01"));
    assert!(l.mini_debuginfo.is_some());
    assert!(l.conventional_paths.iter().any(|p| p.contains(".build-id/ab/cdef01")));
    assert!(l.conventional_paths.iter().any(|p| p.starts_with("/opt/demo/bin/")));
    assert!(l.conventional_paths.iter().any(|p| p == "/usr/lib/debug/opt/demo/bin/demo.debug"), "{:?}", l.conventional_paths);
    // A Windows host directory never leaks into the POSIX debug directory.
    let win = debug_links(&bytes, Some("E:\\work\\out\\")).unwrap();
    assert!(win.conventional_paths.iter().any(|p| p == "/usr/lib/debug/work/out/demo.debug"), "{:?}", win.conventional_paths);
    assert!(win.conventional_paths.iter().all(|p| !p.contains("debugE:")), "{:?}", win.conventional_paths);
    assert_eq!(debug_candidate_verdict(&l, &candidate).0, "matches");
    let mut other = candidate.clone();
    other.push(b'!');
    assert_eq!(debug_candidate_verdict(&l, &other).0, "does_not_match");
    // Without a link there is nothing to compare against.
    let mut bare = Spec::new(3, 62);
    bare.add(Sec::new(".text", tk::SHT_PROGBITS, vec![0x90]));
    let l = debug_links(&tk::build(&bare), None).unwrap();
    assert!(l.debuglink.is_none() && l.debugaltlink.is_none());
    assert_eq!(debug_candidate_verdict(&l, &candidate).0, "cannot_verify");
}

#[test]
fn alt_link_carries_a_build_id() {
    let mut alt = b"../.dwz/demo.dwz\0".to_vec();
    alt.extend_from_slice(&[0x11, 0x22, 0x33]);
    let mut spec = Spec::new(3, 62);
    spec.add(Sec::new(".gnu_debugaltlink", tk::SHT_PROGBITS, alt));
    let l = debug_links(&tk::build(&spec), None).unwrap();
    let a = l.debugaltlink.unwrap();
    assert_eq!(a.name, "../.dwz/demo.dwz");
    assert_eq!(a.build_id, "112233");
}

fn module_image(trailer: Vec<u8>) -> Vec<u8> {
    let mut versions = u64le(0x1122_3344).to_vec();
    let mut n = b"module_layout".to_vec();
    n.resize(56, 0);
    versions.extend(n);
    let mut st = StrTab::default();
    let init = st.add("init_module");
    let exit = st.add("cleanup_module");
    let crc = st.add("__crc_exported_fn");
    let mut symtab = sym(0, 0, 0, 0, 0);
    symtab.extend(sym(init, 0x12, 4, 0x10, 0x20));
    symtab.extend(sym(exit, 0x12, 4, 0x40, 0x8));
    symtab.extend(sym(crc, 0x10, 0xfff1, 0xdead_beef, 0));
    let mut spec = Spec::new(1, 62);
    spec.add(
        Sec::new(
            ".modinfo",
            tk::SHT_PROGBITS,
            b"license=GPL\0author=A\0author=B\0depends=\0vermagic=6.1.0 SMP mod_unload\0alias=pci:v0000dead\0parm=level:how loud\0".to_vec(),
        )
        .not_alloc(),
    );
    spec.add(Sec::new("__versions", tk::SHT_PROGBITS, versions).not_alloc());
    spec.add(Sec::new(".strtab", tk::SHT_STRTAB, st.0).not_alloc());
    spec.add(Sec::new(".text", tk::SHT_PROGBITS, vec![0x90; 0x50]).not_alloc());
    spec.add(Sec::new(".symtab", tk::SHT_SYMTAB, symtab).link(3).entsize(24).not_alloc());
    spec.trailer = trailer;
    tk::build(&spec)
}

#[test]
fn kernel_module_lists_modinfo_in_order_with_duplicates() {
    let m = kernel_module(&module_image(Vec::new())).unwrap();
    let keys: Vec<&str> = m.modinfo.iter().map(|e| e.key.as_str()).collect();
    assert_eq!(keys.iter().filter(|k| **k == "author").count(), 2, "duplicates are kept");
    assert!(keys.iter().position(|k| *k == "license") < keys.iter().position(|k| *k == "vermagic"));
    assert_eq!(m.modinfo.iter().find(|e| e.key == "depends").unwrap().value, "");
    assert_eq!(m.required_symbol_crcs[0].name, "module_layout");
    assert_eq!(m.required_symbol_crcs[0].crc, 0x1122_3344);
    assert_eq!(m.exported_symbol_crcs[0].name, "exported_fn");
    assert_eq!(m.exported_symbol_crcs[0].crc, 0xdead_beef);
    assert_eq!(m.init_symbols[0].name, "init_module");
    assert_eq!(m.exit_symbols[0].name, "cleanup_module");
    assert!(m.signature.is_none());
}

#[test]
fn kernel_module_signature_range_and_compressed_modules() {
    let payload = vec![0x5a; 20];
    let mut trailer = payload.clone();
    trailer.extend_from_slice(&[0, 4, 2, 0, 0, 0, 0, 0]);
    trailer.extend_from_slice(&20u32.to_be_bytes());
    trailer.extend_from_slice(b"~Module signature appended~\n");
    let m = kernel_module(&module_image(trailer)).unwrap();
    let sig = m.signature.unwrap();
    assert_eq!(sig.signature_len, 20);
    assert_eq!(sig.id_type_name, "PKCS#7");
    assert_eq!(sig.payload_offset + 20 + 12, sig.marker_offset);
    assert_eq!(sig.payload_sha256.len(), 64);
    assert!(matches!(kernel_module(&gz(b"x")), Err(crate::FormatError::Unsupported(_))));
}

#[test]
fn initializers_resolve_by_relocation_and_say_when_they_cannot() {
    let text = addr_of(1);
    let mut st = StrTab::default();
    let ctor = st.add("main_ctor");
    let mut symtab = sym(0, 0, 0, 0, 0);
    symtab.extend(sym(ctor, 0x12, 1, text + 0x10, 0x10));
    let mut array = Vec::new();
    array.extend_from_slice(&u64le(0)); // filled in by a relative relocation
    array.extend_from_slice(&u64le(text + 0x20)); // stored directly, no symbol there
    array.extend_from_slice(&u64le(0)); // nothing says what this is
    let mut rela = Vec::new();
    rela.extend_from_slice(&u64le(addr_of(2)));
    rela.extend_from_slice(&u64le(8));
    rela.extend_from_slice(&u64le(text + 0x10));
    let dynv = dynamic(&[(12, text + 0x30), (7, addr_of(3)), (8, 24), (25, addr_of(2)), (27, 24)]);
    let mut spec = Spec::new(3, 62);
    spec.add(Sec::new(".text", tk::SHT_PROGBITS, vec![0x90; 0x40]));
    spec.add(Sec::new(".init_array", tk::SHT_INIT_ARRAY, array));
    spec.add(Sec::new(".rela.dyn", tk::SHT_RELA, rela));
    spec.add(Sec::new(".symtab", tk::SHT_SYMTAB, symtab).link(5).entsize(24).not_alloc());
    spec.add(Sec::new(".strtab", tk::SHT_STRTAB, st.0).not_alloc());
    spec.add(Sec::new(".dynamic", tk::SHT_DYNAMIC, dynv));
    spec.segments = vec![Seg { p_type: tk::PT_DYNAMIC, first: 6, last: 6 }];
    let r = initializers(&tk::build(&spec), 100).unwrap();
    let arr: Vec<_> = r.slots.iter().filter(|s| s.kind == "init_array").collect();
    assert_eq!(arr.len(), 3);
    assert_eq!(arr[0].resolved_by, "relative_relocation");
    assert_eq!(arr[0].symbol.as_deref(), Some("main_ctor"));
    assert!(arr[0].symbol_exact && arr[0].target_file_offset.is_some());
    assert_eq!(arr[1].resolved_by, "stored_value");
    assert_eq!(arr[1].symbol, None);
    assert_eq!(arr[2].resolved_by, "unresolved");
    assert!(arr[2].target_address.is_none(), "an unresolved slot is not reported as address zero");
    let init = r.slots.iter().find(|s| s.kind == "dt_init").unwrap();
    assert_eq!(init.resolved_by, "dynamic_tag");
    assert_eq!(init.target_address.as_deref(), Some(format!("{:#x}", text + 0x30).as_str()));
    let capped = initializers(&tk::build(&spec), 1).unwrap();
    assert!(capped.truncated);
}

fn unwind_image(table_keep: usize) -> Vec<u8> {
    let text = addr_of(1);
    let eva = addr_of(2);
    let hva = addr_of(3);
    let funcs = [(text, 0x20u32), (text + 0x40, 0x10)];
    // CIE: "zR", code align 1, data align -8, return register 16, FDE encoding pcrel|sdata4.
    let mut cie_body = Vec::new();
    cie_body.extend_from_slice(&u32le(0));
    cie_body.extend_from_slice(&[1, b'z', b'R', 0, 1, 0x78, 16, 1, 0x1b]);
    while !(cie_body.len() + 4).is_multiple_of(8) {
        cie_body.push(0);
    }
    let mut eh = (cie_body.len() as u32).to_le_bytes().to_vec();
    eh.extend(&cie_body);
    let mut fde_addrs = Vec::new();
    for (start, size) in funcs {
        let at = eh.len();
        let mut b = Vec::new();
        b.extend_from_slice(&u32le((at + 4) as u32)); // distance back to the CIE at offset 0
        let field_va = eva + (at + 8) as u64;
        b.extend_from_slice(&((start as i64 - field_va as i64) as i32).to_le_bytes());
        b.extend_from_slice(&u32le(size));
        b.push(0); // augmentation length
        while !(b.len() + 4).is_multiple_of(8) {
            b.push(0);
        }
        eh.extend_from_slice(&(b.len() as u32).to_le_bytes());
        eh.extend(b);
        fde_addrs.push(eva + at as u64);
    }
    eh.extend_from_slice(&u32le(0));
    let mut hdr = vec![1u8, 0x1b, 0x03, 0x3b];
    hdr.extend_from_slice(&((eva as i64 - (hva + 4) as i64) as i32).to_le_bytes());
    hdr.extend_from_slice(&u32le(funcs.len() as u32));
    for (i, (start, _)) in funcs.iter().enumerate().take(table_keep) {
        hdr.extend_from_slice(&((*start as i64 - hva as i64) as i32).to_le_bytes());
        hdr.extend_from_slice(&((fde_addrs[i] as i64 - hva as i64) as i32).to_le_bytes());
    }
    let mut st = StrTab::default();
    let a = st.add("alpha");
    let b = st.add("beta");
    let mut symtab = sym(0, 0, 0, 0, 0);
    symtab.extend(sym(a, 0x12, 1, text, 0x20));
    symtab.extend(sym(b, 0x12, 1, text + 0x40, 0x10));
    let mut spec = Spec::new(3, 62);
    spec.add(Sec::new(".text", tk::SHT_PROGBITS, vec![0x90; 0x60]));
    spec.add(Sec::new(".eh_frame", tk::SHT_PROGBITS, eh));
    spec.add(Sec::new(".eh_frame_hdr", tk::SHT_PROGBITS, hdr));
    spec.add(Sec::new(".symtab", tk::SHT_SYMTAB, symtab).link(5).entsize(24).not_alloc());
    spec.add(Sec::new(".strtab", tk::SHT_STRTAB, st.0).not_alloc());
    tk::build(&spec)
}

#[test]
fn unwind_ranges_give_function_extents_and_check_the_search_table() {
    let r = unwind_ranges(&unwind_image(2), 100).unwrap();
    assert_eq!((r.cie_count, r.fde_count), (1, 2));
    assert_eq!(r.ranges.len(), 2);
    assert_eq!(r.ranges[0].start, addr_of(1));
    assert_eq!(r.ranges[0].size, 0x20);
    assert_eq!(r.ranges[1].end - r.ranges[1].start, 0x10);
    assert_eq!(r.ranges[0].symbol.as_deref(), Some("alpha"));
    assert!(r.ranges[0].symbol_exact && r.ranges[0].symbol_size_matches == Some(true));
    let h = r.header.as_ref().unwrap();
    assert_eq!(h.agrees_with_eh_frame, Some(true));
    assert!(r.ranges.iter().all(|x| x.in_search_table == Some(true)));
    // A table missing an entry no longer agrees, and the range says so.
    let short = unwind_ranges(&unwind_image(1), 100).unwrap();
    assert_eq!(short.header.as_ref().unwrap().agrees_with_eh_frame, Some(false));
    assert!(short.ranges.iter().any(|x| x.in_search_table == Some(false)));
    // The cap is reported.
    let capped = unwind_ranges(&unwind_image(2), 1).unwrap();
    assert!(capped.truncated && capped.ranges.len() == 1);
}

#[test]
fn unwind_ranges_report_an_image_without_frame_data() {
    let mut spec = Spec::new(3, 62);
    spec.add(Sec::new(".text", tk::SHT_PROGBITS, vec![0x90; 8]));
    let r = unwind_ranges(&tk::build(&spec), 10).unwrap();
    assert!(!r.eh_frame_present && r.ranges.is_empty() && !r.issues.is_empty());
}

fn cstr(s: &str) -> Vec<u8> {
    let mut v = s.as_bytes().to_vec();
    v.push(0);
    v
}

fn dwarf_unit_bytes(name: &str) -> (Vec<u8>, Vec<u8>) {
    let mut abbrev = vec![1u8, 0x11, 1];
    for (at, form) in [(0x03u8, 0x08u8), (0x1b, 0x08), (0x25, 0x08), (0x13, 0x0b), (0x11, 0x01), (0x12, 0x07), (0x10, 0x17)] {
        abbrev.extend_from_slice(&[at, form]);
    }
    abbrev.extend_from_slice(&[0, 0, 0]);
    let mut body = Vec::new();
    body.extend_from_slice(&u16le(4));
    body.extend_from_slice(&u32le(0));
    body.push(8);
    body.push(1);
    body.extend(cstr(name));
    body.extend(cstr("/src"));
    body.extend(cstr("TestCC 1.0"));
    body.push(0x0c);
    body.extend_from_slice(&u64le(0x40_1000));
    body.extend_from_slice(&u64le(0x80));
    body.extend_from_slice(&u32le(0));
    body.push(0);
    let mut info = (body.len() as u32).to_le_bytes().to_vec();
    info.extend(body);
    (abbrev, info)
}

fn line_section() -> Vec<u8> {
    let mut hdr = vec![1u8, 1, 1, (-5i8) as u8, 14, 13];
    hdr.extend_from_slice(&[0, 1, 1, 1, 1, 0, 0, 0, 1, 0, 0, 1]);
    hdr.extend(cstr("inc"));
    hdr.push(0);
    hdr.extend(cstr("a.h"));
    hdr.extend_from_slice(&[1, 0, 0]);
    hdr.push(0);
    let mut body = u16le(4).to_vec();
    body.extend_from_slice(&u32le(hdr.len() as u32));
    body.extend(hdr);
    let mut out = (body.len() as u32).to_le_bytes().to_vec();
    out.extend(body);
    out
}

fn dwarf_image(units: usize, cut: usize) -> Vec<u8> {
    let (abbrev, one) = dwarf_unit_bytes("main.c");
    let mut info = Vec::new();
    for _ in 0..units {
        info.extend(&one);
    }
    info.truncate(info.len().saturating_sub(cut));
    let mut spec = Spec::new(3, 62);
    spec.add(Sec::new(".debug_abbrev", tk::SHT_PROGBITS, abbrev).not_alloc());
    spec.add(Sec::new(".debug_info", tk::SHT_PROGBITS, info).not_alloc());
    spec.add(Sec::new(".debug_line", tk::SHT_PROGBITS, line_section()).not_alloc());
    tk::build(&spec)
}

#[test]
fn dwarf_units_report_names_ranges_and_line_files() {
    let r = dwarf_units(&dwarf_image(2, 0), 100).unwrap();
    assert_eq!(r.total_units, 2);
    assert_eq!(r.units.len(), 2);
    assert!(r.units[1].offset > r.units[0].offset);
    let u = &r.units[0];
    assert_eq!(u.name.as_deref(), Some("main.c"));
    assert_eq!(u.comp_dir.as_deref(), Some("/src"));
    assert_eq!(u.producer.as_deref(), Some("TestCC 1.0"));
    assert!(u.language.as_deref().is_some_and(|l| l.contains("C99")), "{:?}", u.language);
    assert_eq!(u.ranges, [("0x401000".to_string(), "0x401080".to_string())]);
    assert!(u.files.iter().any(|f| f == "inc/a.h"), "{:?}", u.files);
    // The cap keeps counting.
    let capped = dwarf_units(&dwarf_image(2, 0), 1).unwrap();
    assert!(capped.truncated && capped.units.len() == 1 && capped.total_units == 2);
}

#[test]
fn dwarf_units_survive_a_cut_off_section() {
    let r = dwarf_units(&dwarf_image(1, 20), 100).unwrap();
    assert!(r.units.is_empty() || r.units[0].issue.is_some() || !r.issues.is_empty());
    assert!(dwarf_units(b"nothing", 10).is_err());
}

#[test]
fn kernel_config_needs_both_markers_and_a_gzip_stream() {
    let cfg = b"# Linux/x86 6.1.0 Kernel Configuration\nCONFIG_FOO=y\nCONFIG_MODX=m\n# CONFIG_BAR is not set\nCONFIG_NAME=\"hello\"\n";
    let mut image = b"junk Linux version 6.1.0-test (builder@host) #1\0 more ".to_vec();
    image.extend_from_slice(b"IKCFG_ST");
    image.extend(gz(cfg));
    image.extend_from_slice(b"IKCFG_ED");
    let k = kernel_config(&image);
    assert!(k.config_complete);
    assert_eq!(k.source, Some("image"));
    assert!(k.banner.as_deref().is_some_and(|b| b.starts_with("Linux version 6.1.0")));
    assert_eq!(k.options.len(), 4);
    let state = |n: &str| k.options.iter().find(|o| o.name == n).map(|o| o.state);
    assert_eq!(state("CONFIG_FOO"), Some("enabled"));
    assert_eq!(state("CONFIG_MODX"), Some("module"));
    assert_eq!(state("CONFIG_BAR"), Some("not_set"));
    assert_eq!(k.options.iter().find(|o| o.name == "CONFIG_NAME").unwrap().value.as_deref(), Some("hello"));
    assert!(k.config_sha256.is_some());
    // Cut before the end marker: found but incomplete, never "absent".
    let cut = &image[..image.len() - 8];
    let k = kernel_config(cut);
    assert!(k.config_found && !k.config_complete && !k.issues.is_empty());
    // A bare marker string is not a configuration.
    let k = kernel_config(b"IKCFG_ST then nothing useful IKCFG_ED");
    assert!(!k.config_complete);
}

#[test]
fn kernel_config_is_found_inside_a_gzip_payload() {
    // Compressible padding keeps the markers from appearing verbatim in the outer stream.
    let mut inner = vec![b'A'; 8000];
    inner.extend_from_slice(b"Linux version 5.4.1 (b@h)\0");
    inner.extend_from_slice(b"IKCFG_ST");
    inner.extend(gz(b"CONFIG_X=y\n"));
    inner.extend_from_slice(b"IKCFG_ED");
    let mut image = vec![0u8; 64];
    image.extend(gz(&inner));
    let k = kernel_config(&image);
    assert!(k.config_complete);
    assert_eq!(k.source, Some("gzip_payload"));
    assert_eq!(k.options.len(), 1);
    let none = kernel_config(&vec![7u8; 256]);
    assert!(!none.config_found && !none.issues.is_empty());
}
