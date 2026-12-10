//! Synthetic NTFS metadata files built in code from the public structure descriptions: a small
//! `$MFT` (1024-byte records with update sequence arrays) and a `$LogFile` page set.

use crate::usn::BASE_FILETIME;

const REC: usize = 1024;

fn u16le(v: u16) -> [u8; 2] {
    v.to_le_bytes()
}

fn pad8(v: &mut Vec<u8>) {
    while v.len() % 8 != 0 {
        v.push(0);
    }
}

fn utf16(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

/// Store the update sequence array: `check` goes to the end of each sector, the displaced bytes
/// into the array.
fn apply_usa(buf: &mut [u8], usa_off: usize, check: u16) {
    let count = buf.len() / 512 + 1;
    buf[usa_off..usa_off + 2].copy_from_slice(&u16le(check));
    for i in 1..count {
        let end = i * 512;
        let (a, b) = (buf[end - 2], buf[end - 1]);
        buf[usa_off + i * 2] = a;
        buf[usa_off + i * 2 + 1] = b;
        buf[end - 2..end].copy_from_slice(&u16le(check));
    }
}

fn resident(ty: u32, name: &str, content: &[u8]) -> Vec<u8> {
    let n = utf16(name);
    let mut v = Vec::new();
    v.extend_from_slice(&ty.to_le_bytes());
    v.extend_from_slice(&[0; 4]);
    v.push(0);
    v.push(name.encode_utf16().count() as u8);
    v.extend_from_slice(&u16le(0x18));
    v.extend_from_slice(&u16le(0));
    v.extend_from_slice(&u16le(0));
    v.extend_from_slice(&(content.len() as u32).to_le_bytes());
    let mut body = n;
    pad8(&mut body);
    v.extend_from_slice(&u16le((0x18 + body.len()) as u16));
    v.extend_from_slice(&[0, 0]);
    v.extend_from_slice(&body);
    v.extend_from_slice(content);
    pad8(&mut v);
    let len = v.len() as u32;
    v[4..8].copy_from_slice(&len.to_le_bytes());
    v
}

fn nonresident(ty: u32, runs: &[u8], clusters: u64, real: u64) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(&ty.to_le_bytes());
    v.extend_from_slice(&[0; 4]);
    v.extend_from_slice(&[1, 0]);
    v.extend_from_slice(&u16le(0x40));
    v.extend_from_slice(&u16le(0));
    v.extend_from_slice(&u16le(0));
    v.extend_from_slice(&0u64.to_le_bytes());
    v.extend_from_slice(&(clusters - 1).to_le_bytes());
    v.extend_from_slice(&u16le(0x40));
    v.extend_from_slice(&u16le(0));
    v.extend_from_slice(&[0; 4]);
    v.extend_from_slice(&(clusters * 4096).to_le_bytes());
    v.extend_from_slice(&real.to_le_bytes());
    v.extend_from_slice(&real.to_le_bytes());
    v.extend_from_slice(runs);
    pad8(&mut v);
    let len = v.len() as u32;
    v[4..8].copy_from_slice(&len.to_le_bytes());
    v
}

fn std_info(t: u64) -> Vec<u8> {
    let mut c = Vec::new();
    for k in 0..4u64 {
        c.extend_from_slice(&(BASE_FILETIME + t + k * 10_000_000).to_le_bytes());
    }
    c.extend_from_slice(&0x20u32.to_le_bytes());
    c.resize(0x30, 0);
    resident(0x10, "", &c)
}

fn file_name(parent: u64, parent_seq: u16, name: &str, ns: u8, dir: bool) -> Vec<u8> {
    let mut c = Vec::new();
    c.extend_from_slice(&(parent | (u64::from(parent_seq) << 48)).to_le_bytes());
    for k in 0..4u64 {
        c.extend_from_slice(&(BASE_FILETIME + k * 10_000_000).to_le_bytes());
    }
    c.extend_from_slice(&0u64.to_le_bytes());
    c.extend_from_slice(&0u64.to_le_bytes());
    c.extend_from_slice(&(if dir { 0x1000_0000u32 } else { 0x20 }).to_le_bytes());
    c.extend_from_slice(&0u32.to_le_bytes());
    c.push(name.encode_utf16().count() as u8);
    c.push(ns);
    c.extend_from_slice(&utf16(name));
    resident(0x30, "", &c)
}

fn record(seq: u16, flags: u16, attrs: &[Vec<u8>]) -> Vec<u8> {
    let mut b = vec![0u8; REC];
    b[..4].copy_from_slice(b"FILE");
    b[4..6].copy_from_slice(&u16le(0x30));
    b[6..8].copy_from_slice(&u16le(3));
    b[0x10..0x12].copy_from_slice(&u16le(seq));
    b[0x12..0x14].copy_from_slice(&u16le(1));
    b[0x14..0x16].copy_from_slice(&u16le(0x38));
    b[0x16..0x18].copy_from_slice(&u16le(flags));
    b[0x1c..0x20].copy_from_slice(&(REC as u32).to_le_bytes());
    let mut p = 0x38;
    for a in attrs {
        b[p..p + a.len()].copy_from_slice(a);
        p += a.len();
    }
    b[p..p + 4].copy_from_slice(&0xffff_ffffu32.to_le_bytes());
    p += 8;
    b[0x18..0x1c].copy_from_slice(&(p as u32).to_le_bytes());
    apply_usa(&mut b, 0x30, 0xbeef);
    b
}

fn set_slot(mft: &mut Vec<u8>, slot: usize, rec: Vec<u8>) {
    if mft.len() < (slot + 1) * REC {
        mft.resize((slot + 1) * REC, 0);
    }
    mft[slot * REC..(slot + 1) * REC].copy_from_slice(&rec);
}

/// Slots: 0 `$MFT`, 5 root, 6 directory `Docs`, 7 `report.txt` (long and DOS names, resident data
/// and a `Zone.Identifier` stream), 8 `big.bin` (attribute list, two data runs), 9 deleted `old.log`.
pub fn mft() -> Vec<u8> {
    let mut m = Vec::new();
    set_slot(&mut m, 0, record(1, 1, &[std_info(0), file_name(5, 5, "$MFT", 3, false), nonresident(0x80, &[0x21, 0x10, 0x00, 0x04, 0], 16, 65536)]));
    set_slot(&mut m, 5, record(5, 3, &[std_info(0), file_name(5, 5, ".", 3, true)]));
    set_slot(&mut m, 6, record(3, 3, &[std_info(100_000_000), file_name(5, 5, "Docs", 3, true)]));
    set_slot(
        &mut m,
        7,
        record(
            2,
            1,
            &[
                std_info(200_000_000),
                file_name(6, 3, "report.txt", 1, false),
                file_name(6, 3, "REPORT~1.TXT", 2, false),
                resident(0x80, "", b"hello"),
                resident(0x80, "Zone.Identifier", b"[ZoneTransfer]\r\nZoneId=3\r\n"),
            ],
        ),
    );
    set_slot(
        &mut m,
        8,
        record(
            1,
            1,
            &[
                std_info(300_000_000),
                resident(0x20, "", &[0; 32]),
                file_name(6, 3, "big.bin", 3, false),
                // 16 clusters at 0x400, then 8 clusters at 0x400 + 0x100.
                nonresident(0x80, &[0x21, 0x10, 0x00, 0x04, 0x21, 0x08, 0x00, 0x01, 0], 24, 90_000),
            ],
        ),
    );
    set_slot(&mut m, 9, record(4, 0, &[std_info(400_000_000), file_name(6, 3, "old.log", 3, false), resident(0x80, "", b"x")]));
    m
}

/// A file whose parent reference carries an older sequence number than the directory now has.
pub fn mft_with_stale_parent() -> Vec<u8> {
    let mut m = Vec::new();
    set_slot(&mut m, 5, record(5, 3, &[std_info(0), file_name(5, 5, ".", 3, true)]));
    set_slot(&mut m, 6, record(9, 3, &[std_info(0), file_name(5, 5, "Gone", 3, true)]));
    set_slot(&mut m, 7, record(1, 1, &[std_info(0), file_name(6, 2, "orphan.txt", 3, false)]));
    m
}

fn log_page(magic: &[u8; 4], f: impl FnOnce(&mut [u8])) -> Vec<u8> {
    let mut p = vec![0u8; 4096];
    p[..4].copy_from_slice(magic);
    p[4..6].copy_from_slice(&u16le(0x30));
    p[6..8].copy_from_slice(&u16le(9));
    f(&mut p);
    apply_usa(&mut p, 0x30, 1);
    p
}

/// Six 4 KiB pages: two restart pages, three record pages and one blank page.
pub fn logfile() -> Vec<u8> {
    let mut v = Vec::new();
    for _ in 0..2 {
        v.extend(log_page(b"RSTR", |p| {
            p[8..16].copy_from_slice(&0u64.to_le_bytes());
            p[0x10..0x14].copy_from_slice(&4096u32.to_le_bytes());
            p[0x14..0x18].copy_from_slice(&4096u32.to_le_bytes());
            p[0x18..0x1a].copy_from_slice(&u16le(0x50));
            p[0x1a..0x1c].copy_from_slice(&u16le(1));
            p[0x1c..0x1e].copy_from_slice(&u16le(1));
            p[0x50..0x58].copy_from_slice(&0x1234u64.to_le_bytes());
            p[0x58..0x5a].copy_from_slice(&u16le(1));
            p[0x60..0x64].copy_from_slice(&40u32.to_le_bytes());
            p[0x68..0x70].copy_from_slice(&(6u64 * 4096).to_le_bytes());
        }));
    }
    for i in 0..3u64 {
        v.extend(log_page(b"RCRD", |p| p[8..16].copy_from_slice(&(0x2000 + i * 0x100).to_le_bytes())));
    }
    v.extend(vec![0u8; 4096]);
    v
}
