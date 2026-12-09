//! Synthetic UEFI flash images: a firmware volume with files and sections, variable stores.
//! Provenance: written for this repository from the public PI specification layouts; no real
//! firmware is embedded. GUIDs below are made up except where a test needs a spec constant.

pub const DRIVER_GUID: &str = "11111111-2222-3333-4444-555555555555";
pub const PACKED_GUID: &str = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
pub const TIANO_GUID: &str = "12345678-9abc-def0-1234-56789abcdef0";
pub const RAW_GUID: &str = "01010101-0202-0303-0404-050505050505";
pub const DRIVER_NAME: &str = "TestDriver";
pub const VAR_GUID: &str = "8be4df61-93ca-11d2-aa0d-00e098032b8c";

const FFS2: &str = "8c8ce578-8a3d-4f1c-9935-896185c32dd3";
const LZMA: &str = "ee4e5898-3914-4259-9d6e-dc7bd79403cf";
const TIANO: &str = "a31280ad-481e-41b6-95e8-127f4c984779";

/// 16 stored (mixed-endian) bytes of a canonical GUID text.
pub fn guid_bytes(s: &str) -> [u8; 16] {
    let h: Vec<u8> = s.replace('-', "").as_bytes().chunks(2).map(|c| u8::from_str_radix(std::str::from_utf8(c).unwrap(), 16).unwrap()).collect();
    let mut b = [0u8; 16];
    b[0..4].copy_from_slice(&[h[3], h[2], h[1], h[0]]);
    b[4..6].copy_from_slice(&[h[5], h[4]]);
    b[6..8].copy_from_slice(&[h[7], h[6]]);
    b[8..16].copy_from_slice(&h[8..16]);
    b
}

pub fn section(kind: u8, body: &[u8]) -> Vec<u8> {
    let size = body.len() + 4;
    let mut v = vec![size as u8, (size >> 8) as u8, (size >> 16) as u8, kind];
    v.extend_from_slice(body);
    v
}

fn utf16z(s: &str) -> Vec<u8> {
    s.encode_utf16().chain(std::iter::once(0)).flat_map(u16::to_le_bytes).collect()
}

pub fn guid_defined(guid: &str, attrs: u16, payload: &[u8]) -> Vec<u8> {
    let mut body = guid_bytes(guid).to_vec();
    body.extend_from_slice(&24u16.to_le_bytes());
    body.extend_from_slice(&attrs.to_le_bytes());
    body.extend_from_slice(payload);
    section(0x02, &body)
}

fn pad(v: &mut Vec<u8>, a: usize, fill: u8) {
    while v.len() % a != 0 {
        v.push(fill);
    }
}

/// Concatenated sections, each padded to 4 bytes.
pub fn sections(list: &[Vec<u8>]) -> Vec<u8> {
    let mut v = Vec::new();
    for s in list {
        v.extend_from_slice(s);
        pad(&mut v, 4, 0);
    }
    v
}

/// A firmware file (erase polarity ones: the stored state byte is inverted).
pub fn ffs_file(guid: &str, ftype: u8, body: &[u8]) -> Vec<u8> {
    let size = body.len() + 24;
    let mut h = guid_bytes(guid).to_vec();
    h.extend_from_slice(&[0, 0xaa, ftype, 0, size as u8, (size >> 8) as u8, (size >> 16) as u8, !0x07]);
    let sum = h.iter().enumerate().filter(|(i, _)| *i != 17 && *i != 23).fold(0u8, |a, (_, b)| a.wrapping_add(*b));
    h[16] = sum.wrapping_neg();
    h.extend_from_slice(body);
    h
}

/// A volume (file system 2) holding `files`, padded with erased bytes to `total` bytes.
pub fn volume(files: &[Vec<u8>], total: usize) -> Vec<u8> {
    let mut v = vec![0u8; 16];
    v.extend_from_slice(&guid_bytes(FFS2));
    v.extend_from_slice(&(total as u64).to_le_bytes());
    v.extend_from_slice(b"_FVH");
    v.extend_from_slice(&0x0004_feffu32.to_le_bytes());
    v.extend_from_slice(&0x48u16.to_le_bytes());
    v.extend_from_slice(&0u16.to_le_bytes());
    v.extend_from_slice(&0u16.to_le_bytes());
    v.push(0);
    v.push(2);
    v.extend_from_slice(&((total / 0x1000) as u32).to_le_bytes());
    v.extend_from_slice(&0x1000u32.to_le_bytes());
    v.extend_from_slice(&[0; 8]);
    assert_eq!(v.len(), 0x48);
    let sum = v.as_chunks::<2>().0.iter().fold(0u16, |a, c| a.wrapping_add(u16::from_le_bytes(*c)));
    v[0x32..0x34].copy_from_slice(&sum.wrapping_neg().to_le_bytes());
    for f in files {
        v.extend_from_slice(f);
        pad(&mut v, 8, 0xff);
    }
    assert!(v.len() <= total, "files do not fit the volume");
    v.resize(total, 0xff);
    v
}

fn pe_stub() -> Vec<u8> {
    let mut b = vec![0u8; 0x200];
    b[0..2].copy_from_slice(b"MZ");
    b[0x3c] = 0x80;
    b[0x80..0x84].copy_from_slice(b"PE\0\0");
    b[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
    b[0x86..0x88].copy_from_slice(&1u16.to_le_bytes());
    b[0x94..0x96].copy_from_slice(&0xf0u16.to_le_bytes());
    b[0x98..0x9a].copy_from_slice(&0x20bu16.to_le_bytes());
    b[0xa8..0xac].copy_from_slice(&0x1000u32.to_le_bytes());
    b[0xb0..0xb8].copy_from_slice(&0x1_0000_0000u64.to_le_bytes());
    b[0xdc..0xde].copy_from_slice(&0xbu16.to_le_bytes());
    b[0xec..0xf0].copy_from_slice(&16u32.to_le_bytes());
    // one section
    let s = 0x98 + 0xf0;
    b[s..s + 5].copy_from_slice(b".text");
    b[s + 8..s + 12].copy_from_slice(&0x100u32.to_le_bytes());
    b[s + 12..s + 16].copy_from_slice(&0x1000u32.to_le_bytes());
    b[s + 16..s + 20].copy_from_slice(&0x100u32.to_le_bytes());
    b[s + 20..s + 24].copy_from_slice(&0x100u32.to_le_bytes());
    b
}

fn depex() -> Vec<u8> {
    let mut d = vec![0x02];
    d.extend_from_slice(&guid_bytes("d6a2cb7f-6a18-4e2f-b43b-9920a733700a"));
    d.push(0x06);
    d.push(0x08);
    d
}

/// A 64 KiB image: padding, then one volume with a raw file, a driver (PE32, name, version,
/// dependency expression), a file whose body is an LZMA section and a file with a Tiano section.
pub fn image() -> Vec<u8> {
    let driver_secs = sections(&[
        section(0x10, &pe_stub()),
        section(0x15, &utf16z(DRIVER_NAME)),
        section(0x14, &[&7u16.to_le_bytes()[..], &utf16z("1.2")].concat()),
        section(0x13, &depex()),
    ]);
    let inner = sections(&[section(0x10, &pe_stub()), section(0x15, &utf16z("Packed"))]);
    let mut lz = Vec::new();
    lzma_rs::lzma_compress(&mut std::io::Cursor::new(&inner), &mut lz).unwrap();
    let packed = guid_defined(LZMA, 1, &lz);
    let tiano = guid_defined(TIANO, 1, &[0x55; 64]);
    let vol = volume(
        &[
            ffs_file(RAW_GUID, 0x01, b"raw file data"),
            ffs_file(DRIVER_GUID, 0x07, &driver_secs),
            ffs_file(PACKED_GUID, 0x07, &sections(&[packed])),
            ffs_file(TIANO_GUID, 0x07, &sections(&[tiano])),
        ],
        0x4000,
    );
    let mut img = vec![0xffu8; 0x1000];
    img.extend_from_slice(&vol);
    img.resize(0x10000, 0xff);
    img
}

fn var_guid_store(auth: bool) -> [u8; 16] {
    guid_bytes(if auth { "ddcf3616-3275-4164-98b6-fe85707ffe7d" } else { "aaf32c78-947b-439a-a180-2e144ec37792" })
}

/// A variable store with three variables: `Boot0001` (non-volatile, boot and runtime),
/// `Timeout` and a deleted `OldVar`.
pub fn vss_store(auth: bool) -> Vec<u8> {
    let vars: [(&str, &[u8], u32, u8); 3] = [("Boot0001", b"\x01\x00\x00\x00hello", 7, 0x3f), ("Timeout", &[5, 0], 3, 0x3f), ("OldVar", &[9], 7, 0x3d)];
    let mut body = Vec::new();
    for (name, data, attrs, state) in vars {
        let n = utf16z(name);
        let mut h = vec![0xaa, 0x55, state, 0];
        h.extend_from_slice(&attrs.to_le_bytes());
        if auth {
            h.extend_from_slice(&0u64.to_le_bytes());
            h.extend_from_slice(&[0u8; 16]);
            h.extend_from_slice(&0u32.to_le_bytes());
        }
        h.extend_from_slice(&(n.len() as u32).to_le_bytes());
        h.extend_from_slice(&(data.len() as u32).to_le_bytes());
        h.extend_from_slice(&guid_bytes(VAR_GUID));
        body.extend_from_slice(&h);
        body.extend_from_slice(&n);
        body.extend_from_slice(data);
        pad(&mut body, 4, 0xff);
    }
    let total = 28 + body.len() + 64;
    let mut v = var_guid_store(auth).to_vec();
    v.extend_from_slice(&(total as u32).to_le_bytes());
    v.extend_from_slice(&[0x5a, 0xfe, 0, 0, 0, 0, 0, 0]);
    v.extend_from_slice(&body);
    v.resize(total, 0xff);
    v
}

/// Three records of the NVAR variable format: a full one (inline GUID, ASCII name), one with a
/// GUID-table index, and a data-only one.
pub fn nvar_store() -> Vec<u8> {
    fn rec(attrs: u8, body: &[u8]) -> Vec<u8> {
        let size = 10 + body.len();
        let mut v = b"NVAR".to_vec();
        v.extend_from_slice(&(size as u16).to_le_bytes());
        v.extend_from_slice(&[0xff, 0xff, 0xff]);
        v.push(attrs);
        v.extend_from_slice(body);
        v
    }
    let mut a = guid_bytes(VAR_GUID).to_vec();
    a.extend_from_slice(b"Setup\0");
    a.extend_from_slice(b"\x01\x02\x03\x04");
    let mut b = vec![3u8];
    b.extend_from_slice(b"Lang\0en-US");
    let mut v = vec![0xffu8; 16];
    v.extend(rec(0x80 | 0x04 | 0x02 | 0x01, &a));
    v.extend(rec(0x80 | 0x02, &b));
    v.extend(rec(0x80 | 0x08, b"payload"));
    v.extend_from_slice(&[0xff; 16]);
    v
}
