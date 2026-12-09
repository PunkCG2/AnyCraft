//! A synthetic Windows shortcut (`.lnk`) built from the public Shell Link layout.
//! Provenance: written for this repository; no real shortcut or third-party sample is embedded.

fn u16le(v: &mut Vec<u8>, x: u16) {
    v.extend_from_slice(&x.to_le_bytes());
}
fn u32le(v: &mut Vec<u8>, x: u32) {
    v.extend_from_slice(&x.to_le_bytes());
}
fn utf16_counted(v: &mut Vec<u8>, s: &str) {
    let units: Vec<u16> = s.encode_utf16().collect();
    u16le(v, units.len() as u16);
    for u in units {
        u16le(v, u);
    }
}

/// FILETIME of 2020-01-01T00:00:00Z.
pub const FILETIME_2020: u64 = 132_223_104_000_000_000;

/// A shortcut to `C:\Windows\System32\cmd.exe /c echo hi`, working directory `C:\Work`, with a
/// local volume, an id list and a link tracker whose machine id is `testhost`.
pub fn lnk() -> Vec<u8> {
    let mut v = Vec::new();
    u32le(&mut v, 0x4c);
    v.extend_from_slice(&[0x01, 0x14, 0x02, 0, 0, 0, 0, 0, 0xc0, 0, 0, 0, 0, 0, 0, 0x46]);
    // IDList | LinkInfo | RelativePath | WorkingDir | Arguments | Unicode
    u32le(&mut v, 1 | 2 | 8 | 0x10 | 0x20 | 0x80);
    u32le(&mut v, 0x20);
    for _ in 0..3 {
        v.extend_from_slice(&FILETIME_2020.to_le_bytes());
    }
    u32le(&mut v, 1234);
    u32le(&mut v, 0);
    u32le(&mut v, 1);
    u16le(&mut v, 0);
    v.extend_from_slice(&[0; 10]);
    assert_eq!(v.len(), 0x4c);

    // Id list: a root folder item and a drive item.
    let mut items = Vec::new();
    let mut root = vec![0x1f, 0x50];
    root.extend_from_slice(&[0xe0, 0x4f, 0xd0, 0x20, 0xea, 0x3a, 0x69, 0x10, 0xa2, 0xd8, 0x08, 0x00, 0x2b, 0x30, 0x30, 0x9d]);
    u16le(&mut items, (root.len() + 2) as u16);
    items.extend_from_slice(&root);
    let mut drive = vec![0x2f];
    drive.extend_from_slice(b"C:\\\0");
    drive.resize(23, 0);
    u16le(&mut items, (drive.len() + 2) as u16);
    items.extend_from_slice(&drive);
    u16le(&mut items, 0);
    u16le(&mut v, items.len() as u16);
    v.extend_from_slice(&items);

    // Link info: local volume and base path.
    let mut vol = Vec::new();
    u32le(&mut vol, 0x14);
    u32le(&mut vol, 3);
    u32le(&mut vol, 0x1234_abcd);
    u32le(&mut vol, 0x10);
    vol.extend_from_slice(b"OS\0\0");
    let base = b"C:\\Windows\\System32\\cmd.exe\0";
    let vol_len = vol.len() as u32;
    let mut li = Vec::new();
    let header = 0x1c_u32;
    u32le(&mut li, 0);
    u32le(&mut li, header);
    u32le(&mut li, 1);
    u32le(&mut li, header);
    u32le(&mut li, header + vol_len);
    u32le(&mut li, 0);
    u32le(&mut li, header + vol_len + base.len() as u32);
    li.append(&mut vol);
    li.extend_from_slice(base);
    li.push(0);
    let total = li.len() as u32;
    li[..4].copy_from_slice(&total.to_le_bytes());
    v.extend_from_slice(&li);

    utf16_counted(&mut v, ".\\cmd.exe");
    utf16_counted(&mut v, "C:\\Work");
    utf16_counted(&mut v, "/c echo hi");

    // Tracker block.
    u32le(&mut v, 0x60);
    u32le(&mut v, 0xa000_0003);
    u32le(&mut v, 0x58);
    u32le(&mut v, 0);
    let mut machine = b"testhost".to_vec();
    machine.resize(16, 0);
    v.extend_from_slice(&machine);
    for i in 0..4u8 {
        v.extend_from_slice(&[i + 1; 16]);
    }
    u32le(&mut v, 0);
    v
}
