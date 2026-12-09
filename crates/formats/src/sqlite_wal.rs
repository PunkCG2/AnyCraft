//! Merge the committed frames of a SQLite write-ahead log (`-wal` file) into a copy of the main
//! database bytes, so the normal reader sees the newest committed state. Built from the public
//! file-format description: a 32-byte WAL header, then frames of a 24-byte header plus one page.
//! Frames count only while their salts match the header and their cumulative checksum holds; a
//! transaction is committed by a frame whose "database size after commit" field is non-zero.
//! Nothing is written to disk and uncommitted or damaged tail frames are ignored.

use crate::common::FormatError;

const WAL_HEADER: usize = 32;
const FRAME_HEADER: usize = 24;
const MAGIC_LE: u32 = 0x377f_0682;
const MAGIC_BE: u32 = 0x377f_0683;
/// Cap on the rebuilt database size.
pub const MAX_MERGED: usize = 1 << 30;

/// What merging the log did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalMerge {
    /// Database bytes with every committed frame applied.
    pub bytes: Vec<u8>,
    pub page_size: usize,
    /// Frames that passed salt and checksum checks, up to the first bad one.
    pub valid_frames: usize,
    /// Frames applied (those up to the last commit frame).
    pub applied_frames: usize,
    pub commits: usize,
    /// Valid frames after the last commit (an unfinished transaction), not applied.
    pub uncommitted_frames: usize,
    /// Bytes after the last whole valid frame (a torn or stale tail).
    pub ignored_tail_bytes: usize,
    pub db_pages_after: u32,
    pub checkpoint_sequence: u32,
}

fn be32(d: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_be_bytes(d.get(off..off.checked_add(4)?)?.try_into().ok()?))
}

/// Cumulative checksum over `data` (length a multiple of 8), words read in the log's byte order.
fn checksum(data: &[u8], big_endian: bool, mut s0: u32, mut s1: u32) -> (u32, u32) {
    let (pairs, _) = data.as_chunks::<8>();
    for [a0, a1, a2, a3, b0, b1, b2, b3] in pairs.iter().copied() {
        let (x0, x1) = if big_endian {
            (u32::from_be_bytes([a0, a1, a2, a3]), u32::from_be_bytes([b0, b1, b2, b3]))
        } else {
            (u32::from_le_bytes([a0, a1, a2, a3]), u32::from_le_bytes([b0, b1, b2, b3]))
        };
        s0 = s0.wrapping_add(x0).wrapping_add(s1);
        s1 = s1.wrapping_add(x1).wrapping_add(s0);
    }
    (s0, s1)
}

/// Apply the committed frames of `wal` to `db`.
pub fn merge_wal(db: &[u8], wal: &[u8]) -> Result<WalMerge, FormatError> {
    if wal.len() < WAL_HEADER {
        return Err(FormatError::Truncated("the 32-byte WAL header does not fit".into()));
    }
    let magic = be32(wal, 0).unwrap_or(0);
    let big_endian = match magic {
        MAGIC_LE => false,
        MAGIC_BE => true,
        _ => return Err(FormatError::Unsupported("not a SQLite write-ahead log (bad magic)".into())),
    };
    let page_size = be32(wal, 8).unwrap_or(0) as usize;
    if !(512..=65536).contains(&page_size) || !page_size.is_power_of_two() {
        return Err(FormatError::Malformed(format!("WAL page size {page_size} is not a power of two in 512..=65536")));
    }
    let (h0, h1) = checksum(wal.get(..24).unwrap_or_default(), big_endian, 0, 0);
    if (h0, h1) != (be32(wal, 24).unwrap_or(1), be32(wal, 28).unwrap_or(1)) {
        return Err(FormatError::Malformed("the WAL header checksum does not match".into()));
    }
    let db_page = if db.len() >= 18 { u16::from_be_bytes([db[16], db[17]]) as usize } else { page_size };
    let db_page = if db_page == 1 { 65536 } else { db_page };
    if !db.is_empty() && db_page != page_size {
        return Err(FormatError::Malformed(format!("the database page size {db_page} differs from the WAL's {page_size}")));
    }
    let salt = wal.get(16..24).unwrap_or_default();
    let frame_len = FRAME_HEADER + page_size;
    let mut valid: Vec<(u32, usize, u32)> = Vec::new(); // page number, frame offset, db size after commit
    let (mut s0, mut s1) = (h0, h1);
    let mut off = WAL_HEADER;
    while let Some(frame) = wal.get(off..off + frame_len) {
        if frame.get(8..16) != Some(salt) {
            break;
        }
        let (c0, c1) = checksum(&frame[..8], big_endian, s0, s1);
        let (c0, c1) = checksum(&frame[FRAME_HEADER..], big_endian, c0, c1);
        if (c0, c1) != (be32(frame, 16).unwrap_or(!c0), be32(frame, 20).unwrap_or(!c1)) {
            break;
        }
        (s0, s1) = (c0, c1);
        let pgno = be32(frame, 0).unwrap_or(0);
        if pgno == 0 {
            break;
        }
        valid.push((pgno, off, be32(frame, 4).unwrap_or(0)));
        off += frame_len;
    }
    let commits = valid.iter().filter(|f| f.2 != 0).count();
    let last_commit = valid.iter().rposition(|f| f.2 != 0);
    let applied = last_commit.map_or(0, |i| i + 1);
    let pages_after = last_commit.and_then(|i| valid.get(i)).map_or_else(|| (db.len() / page_size) as u32, |f| f.2);
    let total = (pages_after as usize)
        .checked_mul(page_size)
        .filter(|n| *n <= MAX_MERGED)
        .ok_or_else(|| FormatError::TooLarge("the merged database would exceed 1 GiB".into()))?;
    let mut out = db.to_vec();
    out.resize(total.max(if applied == 0 { db.len() } else { 0 }), 0);
    if applied > 0 {
        out.truncate(total);
    }
    for &(pgno, foff, _) in valid.iter().take(applied) {
        let start = (pgno as usize - 1).saturating_mul(page_size);
        let Some(src) = wal.get(foff + FRAME_HEADER..foff + frame_len) else { continue };
        if let Some(dst) = out.get_mut(start..start + page_size) {
            dst.copy_from_slice(src);
        }
    }
    Ok(WalMerge {
        bytes: out,
        page_size,
        valid_frames: valid.len(),
        applied_frames: applied,
        commits,
        uncommitted_frames: valid.len() - applied,
        ignored_tail_bytes: wal.len().saturating_sub(off),
        db_pages_after: pages_after,
        checkpoint_sequence: be32(wal, 12).unwrap_or(0),
    })
}

/// Test helper: write a WAL (little-endian words) holding `commits`, each a list of (page number,
/// page bytes); the last frame of a commit carries the database size.
#[cfg(test)]
type Commit = (u32, Vec<(u32, Vec<u8>)>);

#[cfg(test)]
fn build_wal(page_size: usize, commits: &[Commit]) -> Vec<u8> {
    let mut w = Vec::new();
    for v in [MAGIC_LE, 3_007_000, page_size as u32, 0, 0xAAAA_0001, 0xBBBB_0002] {
        w.extend_from_slice(&v.to_be_bytes());
    }
    let (mut s0, mut s1) = checksum(&w, false, 0, 0);
    w.extend_from_slice(&s0.to_be_bytes());
    w.extend_from_slice(&s1.to_be_bytes());
    for (size, pages) in commits {
        for (i, (pgno, data)) in pages.iter().enumerate() {
            let mut head = Vec::new();
            head.extend_from_slice(&pgno.to_be_bytes());
            head.extend_from_slice(&(if i + 1 == pages.len() { *size } else { 0 }).to_be_bytes());
            head.extend_from_slice(&0xAAAA_0001u32.to_be_bytes());
            head.extend_from_slice(&0xBBBB_0002u32.to_be_bytes());
            (s0, s1) = checksum(&head[..8], false, s0, s1);
            (s0, s1) = checksum(data, false, s0, s1);
            w.extend_from_slice(&head);
            w.extend_from_slice(&s0.to_be_bytes());
            w.extend_from_slice(&s1.to_be_bytes());
            w.extend_from_slice(data);
        }
    }
    w
}

#[cfg(test)]
mod tests {
    use super::*;

    fn page(fill: u8, size: usize) -> Vec<u8> {
        vec![fill; size]
    }

    fn base_db(size: usize) -> Vec<u8> {
        let mut d = vec![0u8; size * 2];
        d[16..18].copy_from_slice(&(size as u16).to_be_bytes());
        d
    }

    #[test]
    fn committed_frames_change_pages_and_uncommitted_do_not() {
        let size = 512;
        let db = base_db(size);
        // The third transaction never commits (zero size field), so it must not show.
        let mut wal = build_wal(size, &[(2, vec![(2, page(7, size))]), (3, vec![(3, page(9, size))]), (0, vec![(2, page(1, size))])]);
        let m = merge_wal(&db, &wal).unwrap();
        assert_eq!(m.commits, 2);
        assert_eq!(m.uncommitted_frames, 1);
        assert_eq!(m.db_pages_after, 3);
        assert!(m.bytes.len() > db.len(), "the log grew the database");
        assert_eq!(m.bytes[size..size + 4], [7; 4]);
        assert_eq!(m.bytes[2 * size..2 * size + 4], [9; 4]);
        // Flip a byte in the second frame: only the first commit survives.
        let second = WAL_HEADER + FRAME_HEADER + size + FRAME_HEADER + 10;
        wal[second] ^= 0xFF;
        let m = merge_wal(&db, &wal).unwrap();
        assert_eq!(m.commits, 1);
        assert!(m.ignored_tail_bytes > 0);
        assert_eq!(m.bytes.len(), 2 * size);
    }

    #[test]
    fn a_log_that_is_not_one_is_refused() {
        assert!(merge_wal(&base_db(512), &[0u8; 64]).is_err());
        assert!(merge_wal(&base_db(512), b"short").is_err());
    }

    #[test]
    fn a_mismatched_page_size_is_refused() {
        let wal = build_wal(1024, &[(2, vec![(2, page(7, 1024))])]);
        assert!(merge_wal(&base_db(512), &wal).is_err());
    }
}
