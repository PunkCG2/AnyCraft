//! Synthetic ESP32 NVS partitions and flash dumps, written from the public format description.
//! Own work: the checksum here is a separate bitwise implementation, not the decoder's.

pub const PAGE: usize = 4096;
const SLOTS: usize = 126;

/// CRC-32 (IEEE) with the zlib seed value 0xFFFFFFFF: the register starts at zero.
pub fn crc(data: &[u8]) -> u32 {
    let mut c = 0u32;
    for &b in data {
        c ^= u32::from(b);
        for _ in 0..8 {
            c = (c >> 1) ^ (0xedb8_8320 & (c & 1).wrapping_neg());
        }
    }
    !c
}

/// Byte offset of slot `slot` of page `page` in the partition.
pub fn slot_offset(page: usize, slot: usize) -> usize {
    page * PAGE + 64 + slot * 32
}

/// Lays entries into pages the way the store does: in order, a new page when one does not fit.
pub struct Builder {
    img: Vec<u8>,
    page: usize,
    slot: usize,
    last: (usize, usize, usize),
    started: Vec<bool>,
}

impl Builder {
    pub fn new(pages: usize) -> Builder {
        Builder { img: vec![0xFF; pages * PAGE], page: 0, slot: 0, last: (0, 0, 0), started: vec![false; pages] }
    }

    fn open_page(&mut self) {
        if self.started[self.page] {
            return;
        }
        self.started[self.page] = true;
        let base = self.page * PAGE;
        self.img[base..base + 4].copy_from_slice(&0xFFFF_FFFEu32.to_le_bytes());
        self.img[base + 4..base + 8].copy_from_slice(&(self.page as u32).to_le_bytes());
        self.img[base + 8] = 0xFE;
        let c = crc(&self.img[base + 4..base + 28]);
        self.img[base + 28..base + 32].copy_from_slice(&c.to_le_bytes());
    }

    /// Reserve `span` consecutive slots, moving to the next page when needed; returns (page, slot).
    fn take(&mut self, span: usize) -> (usize, usize) {
        assert!(span <= SLOTS);
        if self.slot + span > SLOTS {
            if self.started[self.page] {
                let base = self.page * PAGE;
                self.img[base..base + 4].copy_from_slice(&0xFFFF_FFFCu32.to_le_bytes());
            }
            self.page += 1;
            self.slot = 0;
        }
        assert!(self.page < self.started.len(), "fixture partition is too small");
        self.open_page();
        let at = (self.page, self.slot);
        for s in at.1..at.1 + span {
            let bit = (s % 4) * 2;
            self.img[at.0 * PAGE + 32 + s / 4] &= !(1 << bit); // 11 -> 10: written
        }
        self.slot += span;
        self.last = (at.0, at.1, span);
        at
    }

    /// `head` is namespace index, type, span, chunk index.
    fn header(&mut self, at: (usize, usize), head: [u8; 4], key: &str, data: [u8; 8]) {
        let mut e = [0xFFu8; 32];
        e[..4].copy_from_slice(&head);
        e[8..24].fill(0);
        e[8..8 + key.len()].copy_from_slice(key.as_bytes());
        e[24..32].copy_from_slice(&data);
        let mut h = e[..4].to_vec();
        h.extend_from_slice(&e[8..]);
        e[4..8].copy_from_slice(&crc(&h).to_le_bytes());
        let o = slot_offset(at.0, at.1);
        self.img[o..o + 32].copy_from_slice(&e);
    }

    /// A namespace entry: name -> index.
    pub fn namespace(&mut self, name: &str, index: u8) {
        let at = self.take(1);
        let mut d = [0xFF; 8];
        d[0] = index;
        self.header(at, [0, 0x01, 1, 0xFF], name, d);
    }

    /// A number: `ty` is the type code (0x01 u8, 0x11 i8, 0x02, 0x12, 0x04, 0x14, 0x08, 0x18).
    pub fn int(&mut self, ns: u8, key: &str, ty: u8, value: u64) {
        let at = self.take(1);
        let width = match ty & 0x0f {
            1 => 1,
            2 => 2,
            4 => 4,
            _ => 8,
        };
        let mut d = [0xFF; 8];
        d[..width].copy_from_slice(&value.to_le_bytes()[..width]);
        self.header(at, [ns, ty, 1, 0xFF], key, d);
    }

    fn var(&mut self, ns: u8, ty: u8, chunk: u8, key: &str, payload: &[u8]) {
        let span = 1 + payload.len().div_ceil(32);
        let at = self.take(span);
        let mut d = [0xFF; 8];
        d[..2].copy_from_slice(&(payload.len() as u16).to_le_bytes());
        d[4..8].copy_from_slice(&crc(payload).to_le_bytes());
        self.header(at, [ns, ty, span as u8, chunk], key, d);
        let o = slot_offset(at.0, at.1) + 32;
        self.img[o..o + payload.len()].copy_from_slice(payload);
    }

    pub fn string(&mut self, ns: u8, key: &str, text: &str) {
        let mut p = text.as_bytes().to_vec();
        p.push(0);
        self.var(ns, 0x21, 0xFF, key, &p);
    }

    /// A version 1 blob: one entry.
    pub fn blob_v1(&mut self, ns: u8, key: &str, bytes: &[u8]) {
        self.var(ns, 0x41, 0xFF, key, bytes);
    }

    /// A version 2 blob: chunks of `chunk` bytes numbered from `first` (0 or 0x80), then the index.
    pub fn blob_v2(&mut self, ns: u8, key: &str, bytes: &[u8], first: u8, chunk: usize) {
        let mut n = 0u8;
        for part in bytes.chunks(chunk) {
            self.var(ns, 0x42, first + n, key, part);
            n += 1;
        }
        let at = self.take(1);
        let mut d = [0xFF; 8];
        d[..4].copy_from_slice(&(bytes.len() as u32).to_le_bytes());
        d[4] = n;
        d[5] = first;
        self.header(at, [ns, 0x48, 1, 0xFF], key, d);
    }

    /// Mark the most recently written entry erased (state 00 in the bitmap).
    pub fn erase_last(&mut self) {
        let (p, s, span) = self.last;
        for k in s..s + span {
            self.img[p * PAGE + 32 + k / 4] &= !(3 << ((k % 4) * 2));
        }
    }

    pub fn finish(self) -> Vec<u8> {
        self.img
    }
}

/// A 4 MiB-style flash dump (0x22000 bytes here): bootloader magic at 0x1000, a partition table at
/// 0x8000 listing nvs (0x9000, holding `nvs`), phy_init, nvs_keys, and a factory app, and `nvs`
/// copied to 0x9000. `nvs` must be a whole number of pages and at most six.
pub fn flash_dump(nvs: &[u8]) -> Vec<u8> {
    assert!(nvs.len() % PAGE == 0 && nvs.len() <= 6 * PAGE);
    let mut img = vec![0xFFu8; 0x22000];
    img[0x1000] = 0xE9;
    let rows: [(u8, u8, u32, u32, &str); 4] =
        [(1, 2, 0x9000, nvs.len() as u32, "nvs"), (1, 1, 0xF000, 0x1000, "phy_init"), (1, 4, 0x10000, 0x1000, "nvs_keys"), (0, 0, 0x20000, 0x2000, "factory")];
    for (i, (kind, sub, off, size, label)) in rows.iter().enumerate() {
        let mut r = [0u8; 32];
        r[0] = 0xAA;
        r[1] = 0x50;
        r[2] = *kind;
        r[3] = *sub;
        r[4..8].copy_from_slice(&off.to_le_bytes());
        r[8..12].copy_from_slice(&size.to_le_bytes());
        r[12..12 + label.len()].copy_from_slice(label.as_bytes());
        img[0x8000 + i * 32..0x8000 + (i + 1) * 32].copy_from_slice(&r);
    }
    img[0x9000..0x9000 + nvs.len()].copy_from_slice(nvs);
    img
}
