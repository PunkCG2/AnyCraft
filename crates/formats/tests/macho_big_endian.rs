//! Big-endian Mach-O images (PowerPC and other old big-endian CPUs) are read: header, load
//! commands, entry point, function starts and the CPU name. Images are built here from the
//! public Mach-O header layout.

use craft_anything_formats::{macho_deps, macho_starts, parse_binary};

fn be32(b: &mut Vec<u8>, v: u32) {
    b.extend_from_slice(&v.to_be_bytes());
}

fn be64(b: &mut Vec<u8>, v: u64) {
    b.extend_from_slice(&v.to_be_bytes());
}

/// A thin big-endian image: `__TEXT` at 0x1000 (file 0..0x400), `__LINKEDIT` (file 0x400..0x500)
/// holding a function-starts table of two functions, and a `LC_UNIXTHREAD` whose program counter
/// is 0x1100.
fn image(wide: bool) -> Vec<u8> {
    let (cpu, seg_cmd, seg_size) = if wide { (0x0100_0012u32, 0x19u32, 72u32) } else { (18, 0x1, 56) };
    let thread_state_words = if wide { 4u32 } else { 2 };
    let thread_size = 16 + thread_state_words * 4;
    let mut cmds: Vec<u8> = Vec::new();
    for (name, vm, vmsize, off, filesize) in [(&b"__TEXT"[..], 0x1000u64, 0x400u64, 0u64, 0x400u64), (b"__LINKEDIT", 0x2000, 0x100, 0x400, 0x100)] {
        be32(&mut cmds, seg_cmd);
        be32(&mut cmds, seg_size);
        let mut n = name.to_vec();
        n.resize(16, 0);
        cmds.extend_from_slice(&n);
        if wide {
            for v in [vm, vmsize, off, filesize] {
                be64(&mut cmds, v);
            }
        } else {
            for v in [vm, vmsize, off, filesize] {
                be32(&mut cmds, v as u32);
            }
        }
        for v in [7u32, 5, 0, 0] {
            be32(&mut cmds, v);
        }
    }
    be32(&mut cmds, 0x5);
    be32(&mut cmds, thread_size);
    be32(&mut cmds, if wide { 5 } else { 1 });
    be32(&mut cmds, thread_state_words);
    if wide {
        be64(&mut cmds, 0x1100);
        be64(&mut cmds, 0);
    } else {
        be32(&mut cmds, 0x1100);
        be32(&mut cmds, 0);
    }
    be32(&mut cmds, 0x26);
    be32(&mut cmds, 16);
    be32(&mut cmds, 0x400);
    be32(&mut cmds, 4);
    let mut b: Vec<u8> = Vec::new();
    be32(&mut b, if wide { 0xfeed_facf } else { 0xfeed_face });
    be32(&mut b, cpu);
    be32(&mut b, 0);
    be32(&mut b, 2);
    be32(&mut b, 4);
    be32(&mut b, cmds.len() as u32);
    be32(&mut b, 0);
    if wide {
        be32(&mut b, 0);
    }
    b.extend_from_slice(&cmds);
    b.resize(0x400, 0);
    // Function starts: +0x100, +0x40, end.
    b.extend_from_slice(&[0x80, 0x02, 0x40, 0x00]);
    b.resize(0x500, 0);
    b
}

#[test]
fn big_endian_headers_and_load_commands_are_read_for_both_widths() {
    for wide in [false, true] {
        let data = image(wide);
        let bin = parse_binary(&data).expect("a big-endian Mach-O parses");
        assert!(!bin.little_endian);
        assert_eq!(bin.arch_name, if wide { "ppc64" } else { "ppc" });
        assert_eq!(bin.entry, Some(0x1100), "entry comes from the thread state's first register");
        assert_eq!(bin.function_starts, vec![0x1100, 0x1140]);
        assert!(bin.warnings.iter().any(|w| w.contains("disassembler")), "the missing disassembler is said, not hidden");
        assert!(bin.image_base <= bin.entry.unwrap());

        let deps = macho_deps::parse_thin(&data).expect("load commands decode");
        assert!(deps.header.big_endian);
        assert_eq!(deps.header.arch, bin.arch_name);
        assert!(deps.commands.len() >= 4);

        let starts = macho_starts::macho_starts(&data, None, 100).expect("the function starts table is read");
        assert!(starts.big_endian);
        assert_eq!(starts.cpu.as_deref(), Some(bin.arch_name.as_str()));
        let found: Vec<u64> = starts.starts.iter().map(|s| s.address).collect();
        assert_eq!(found, bin.function_starts);
        assert!(starts.starts.iter().all(|s| s.in_text));
    }
}

#[test]
fn a_big_endian_file_with_a_cut_header_is_refused_not_misread() {
    let data = image(false);
    assert!(macho_starts::macho_starts(&data[..10], None, 10).is_err());
}
