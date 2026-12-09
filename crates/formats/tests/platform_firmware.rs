//! UEFI firmware volumes, AMD embedded firmware directories and Cortex-M vector tables, from
//! small synthetic images built here.

use craft_anything_formats::firmware::{ScanOptions, cortex_m_image, platform_firmware, scan};

/// A firmware volume header (UEFI PI layout) of `len` bytes with a correct checksum.
fn volume(len: usize) -> Vec<u8> {
    let mut v = vec![0u8; len];
    v[0x10..0x20].copy_from_slice(&[0x78, 0xe5, 0x8c, 0x8c, 0x3d, 0x8a, 0x1c, 0x4f, 0x99, 0x35, 0x89, 0x61, 0x85, 0xc3, 0x2d, 0xd3]);
    v[0x20..0x28].copy_from_slice(&(len as u64).to_le_bytes());
    v[0x28..0x2c].copy_from_slice(b"_FVH");
    v[0x30..0x32].copy_from_slice(&0x48u16.to_le_bytes());
    v[0x37] = 2;
    let sum = v[..0x48].as_chunks::<2>().0.iter().fold(0u16, |a, c| a.wrapping_add(u16::from_le_bytes(*c)));
    v[0x32..0x34].copy_from_slice(&0u16.wrapping_sub(sum).to_le_bytes());
    v
}

fn image_with_volume_at(at: usize) -> Vec<u8> {
    let mut img = vec![0xffu8; 0x20000];
    let vol = volume(0x4000);
    img[at..at + vol.len()].copy_from_slice(&vol);
    img
}

#[test]
fn uefi_volume_is_found_and_listed_as_a_region() {
    let img = image_with_volume_at(0x3000);
    let fw = platform_firmware(&img).expect("a BIOS image");
    assert_eq!(fw.volumes.len(), 1);
    assert_eq!((fw.volumes[0].offset, fw.volumes[0].file_system), (0x3000, "ffs2"));
    let regions = scan(&img, &ScanOptions::default(), &|| false).regions;
    assert!(regions.iter().any(|r| r.kind == "uefi_firmware_volume" && r.offset == 0x3000), "regions and triage must agree: {regions:?}");
}

#[test]
fn uefi_signature_alone_is_not_a_volume() {
    let mut img = image_with_volume_at(0x3000);
    img[0x3000 + 0x32] ^= 0x55; // a wrong header checksum
    assert!(platform_firmware(&img).is_none());
    let mut text = vec![b'x'; 0x1000];
    text[0x28..0x2c].copy_from_slice(b"_FVH");
    assert!(platform_firmware(&text).is_none());
}

#[test]
fn amd_directories_need_the_embedded_firmware_signature() {
    let mut img = vec![0xffu8; 0x40000];
    let psp = |img: &mut Vec<u8>| {
        img[0x30000..0x30004].copy_from_slice(b"$PSP");
        img[0x30008..0x3000c].copy_from_slice(&2u32.to_le_bytes());
        img[0x30010..0x30030].fill(0x01);
    };
    psp(&mut img);
    assert!(platform_firmware(&img).is_none(), "a lone directory cookie is not enough");
    img[0x20000..0x20004].copy_from_slice(&[0xaa, 0x55, 0xaa, 0x55]);
    let fw = platform_firmware(&img).expect("signature plus directory");
    assert_eq!(fw.amd_efs, Some(0x20000));
    assert_eq!(fw.amd_directories.len(), 1);
    let kinds: Vec<_> = scan(&img, &ScanOptions::default(), &|| false).regions.iter().map(|r| r.kind).collect();
    assert!(kinds.contains(&"amd_directory") && kinds.contains(&"amd_embedded_firmware"), "{kinds:?}");
}

fn vectors(sp: u32, handlers: &[u32]) -> Vec<u8> {
    let mut words = vec![sp];
    words.extend_from_slice(handlers);
    let mut v: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
    v.resize(0x400, 0xff);
    v
}

#[test]
fn cortex_m_vector_table_gives_the_flash_base() {
    let mut h =
        vec![0x0800_01b9, 0x0800_01bb, 0x0800_01bb, 0x0800_01bb, 0x0800_01bb, 0x0800_01bb, 0, 0, 0, 0, 0x0800_01bb, 0x0800_01bb, 0, 0x0800_01bb, 0x0800_01bb];
    let c = cortex_m_image(&vectors(0x2000_0400, &h)).expect("vector table");
    assert_eq!((c.load_address, c.reset_handler), (0x0800_0000, 0x0800_01b8));
    // The same table linked at address zero.
    for x in &mut h {
        *x &= 0x00ff_ffff;
    }
    assert_eq!(cortex_m_image(&vectors(0x2000_0400, &h)).map(|c| c.load_address), Some(0));
}

#[test]
fn cortex_m_needs_every_property() {
    let good =
        [0x0800_01b9, 0x0800_01bb, 0x0800_01bb, 0x0800_01bb, 0x0800_01bb, 0x0800_01bb, 0, 0, 0, 0, 0x0800_01bb, 0x0800_01bb, 0, 0x0800_01bb, 0x0800_01bb];
    assert!(cortex_m_image(&vectors(0x2000_0400, &good)).is_some());
    assert!(cortex_m_image(&vectors(0x4000_0400, &good)).is_none(), "the stack must be in SRAM");
    assert!(cortex_m_image(&vectors(0x2000_0402, &good)).is_none(), "the stack must be aligned");
    let mut even = good;
    even[0] = 0x0800_01b8;
    assert!(cortex_m_image(&vectors(0x2000_0400, &even)).is_none(), "a Thumb reset address is odd");
    let mut outside = good;
    outside[0] = 0x0900_01b9;
    assert!(cortex_m_image(&vectors(0x2000_0400, &outside)).is_none(), "the reset handler must be inside the image");
    let mut few = good;
    for h in &mut few[2..9] {
        *h = 0;
    }
    assert!(cortex_m_image(&vectors(0x2000_0400, &few)).is_none(), "most vectors must be handlers");
    let mut junk = good;
    junk[3] = 0x1234_5678;
    assert!(cortex_m_image(&vectors(0x2000_0400, &junk)).is_none(), "an unrelated word in a vector slot");
    assert!(cortex_m_image(&[0xffu8; 0x400]).is_none());
    assert!(cortex_m_image(b"just some text, long enough to have sixteen words in it for sure....").is_none());
    assert!(cortex_m_image(&[]).is_none());
}
