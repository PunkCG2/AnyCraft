//! A synthetic change-journal stream (`$UsnJrnl:$J`): sparse zeros, then version 2 records and
//! one version 3 record, laid out from the public USN_RECORD structures.

pub const BASE_FILETIME: u64 = 132_223_104_000_000_000;
pub const SPARSE: usize = 0x2000;

fn name_units(name: &str) -> Vec<u8> {
    name.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

fn record_v2(usn: u64, frn: u64, parent: u64, time: u64, reason: u32, name: &str) -> Vec<u8> {
    let n = name_units(name);
    let len = (60 + n.len()).div_ceil(8) * 8;
    let mut v = Vec::new();
    v.extend_from_slice(&(len as u32).to_le_bytes());
    v.extend_from_slice(&2u16.to_le_bytes());
    v.extend_from_slice(&0u16.to_le_bytes());
    v.extend_from_slice(&frn.to_le_bytes());
    v.extend_from_slice(&parent.to_le_bytes());
    v.extend_from_slice(&usn.to_le_bytes());
    v.extend_from_slice(&time.to_le_bytes());
    v.extend_from_slice(&reason.to_le_bytes());
    v.extend_from_slice(&0u32.to_le_bytes());
    v.extend_from_slice(&0u32.to_le_bytes());
    v.extend_from_slice(&0x20u32.to_le_bytes());
    v.extend_from_slice(&(n.len() as u16).to_le_bytes());
    v.extend_from_slice(&60u16.to_le_bytes());
    v.extend_from_slice(&n);
    v.resize(len, 0);
    v
}

fn record_v3(usn: u64, frn: u128, parent: u128, time: u64, reason: u32, name: &str) -> Vec<u8> {
    let n = name_units(name);
    let len = (76 + n.len()).div_ceil(8) * 8;
    let mut v = Vec::new();
    v.extend_from_slice(&(len as u32).to_le_bytes());
    v.extend_from_slice(&3u16.to_le_bytes());
    v.extend_from_slice(&0u16.to_le_bytes());
    v.extend_from_slice(&frn.to_le_bytes());
    v.extend_from_slice(&parent.to_le_bytes());
    v.extend_from_slice(&usn.to_le_bytes());
    v.extend_from_slice(&time.to_le_bytes());
    v.extend_from_slice(&reason.to_le_bytes());
    v.extend_from_slice(&[0; 8]);
    v.extend_from_slice(&0x20u32.to_le_bytes());
    v.extend_from_slice(&(n.len() as u16).to_le_bytes());
    v.extend_from_slice(&76u16.to_le_bytes());
    v.extend_from_slice(&n);
    v.resize(len, 0);
    v
}

/// File reference: entry `entry`, sequence number `seq`.
pub fn reference(entry: u64, seq: u16) -> u64 {
    entry | (u64::from(seq) << 48)
}

/// Sparse zeros, then: create, extend, rename old, rename new, close-and-delete of one file
/// (version 2), then a version 3 record.
pub fn journal() -> Vec<u8> {
    let mut v = vec![0u8; SPARSE];
    let frn = reference(0x1234, 7);
    let parent = reference(5, 5);
    let steps: [(u32, &str); 5] = [(0x100, "a.txt"), (0x2, "a.txt"), (0x1000, "a.txt"), (0x2000, "b.txt"), (0x8000_0200, "b.txt")];
    for (i, (reason, name)) in steps.into_iter().enumerate() {
        let usn = v.len() as u64;
        v.extend(record_v2(usn, frn, parent, BASE_FILETIME + (i as u64) * 10_000_000, reason, name));
    }
    let usn = v.len() as u64;
    v.extend(record_v3(usn, 0x0102_0304_0506_0708_090a_0b0c_0d0e_0f10, 0x11, BASE_FILETIME + 100_000_000, 0x100, "v3file.dat"));
    v
}

fn record_v4(usn: u64, frn: u128, parent: u128, reason: u32, remaining: u32, extents: &[(i64, i64)]) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(&((64 + 16 * extents.len()) as u32).to_le_bytes());
    v.extend_from_slice(&4u16.to_le_bytes());
    v.extend_from_slice(&0u16.to_le_bytes());
    v.extend_from_slice(&frn.to_le_bytes());
    v.extend_from_slice(&parent.to_le_bytes());
    v.extend_from_slice(&usn.to_le_bytes());
    v.extend_from_slice(&reason.to_le_bytes());
    v.extend_from_slice(&0u32.to_le_bytes());
    v.extend_from_slice(&remaining.to_le_bytes());
    v.extend_from_slice(&(extents.len() as u16).to_le_bytes());
    v.extend_from_slice(&16u16.to_le_bytes());
    for (o, l) in extents {
        v.extend_from_slice(&o.to_le_bytes());
        v.extend_from_slice(&l.to_le_bytes());
    }
    v
}

/// The sample journal followed by two version 4 range records (two extents, then one).
pub fn journal_with_v4() -> Vec<u8> {
    let mut v = journal();
    let usn = v.len() as u64;
    v.extend(record_v4(usn, 0x0102_0304_0506_0708_090a_0b0c_0d0e_0f10, 0x11, 0x1, 1, &[(0, 4096), (8192, 512)]));
    let usn = v.len() as u64;
    v.extend(record_v4(usn, 0x0102_0304_0506_0708_090a_0b0c_0d0e_0f10, 0x11, 0x1, 0, &[(65536, 1024)]));
    v
}
