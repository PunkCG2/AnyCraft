//! V8 code-cache blobs (what `bytenode` writes as `.jsc`, and what Node's `vm.Script` cachedData
//! holds). Only the header words are read, and only when the blob's own length agrees with its
//! payload-length word. The payload is V8's internal serialised form: it is not decoded here, and
//! it isn't source.
//!
//! Word roles follow the two layouts V8's code serializer has used: magic, version hash, source
//! hash, flag hash, payload length, checksum; and the newer one (seen from Node 22 on) with a
//! read-only snapshot checksum word before the payload length. They are inferred from that
//! layout, not confirmed against the V8 build that wrote the file; the length relation is the only
//! check that can be made from the bytes themselves, and it also says which layout applies.

use crate::FormatError;
use crate::bytes::Reader;
use serde::Serialize;

/// The high half of the magic word, `0xC0DE` (the low half depends on V8's external reference table).
pub const MAGIC_HIGH: u16 = 0xc0de;
/// Header sizes the layout has had (words of 4 bytes: 5 to 8).
const HEADER_SIZES: [usize; 4] = [20, 24, 28, 32];

#[derive(Debug, Clone, Serialize)]
pub struct Word {
    pub name: &'static str,
    pub offset: usize,
    pub value: u32,
    /// `confirmed`: the file itself shows it (the payload length equals what is left after the
    /// header). `inferred`: the role comes from V8's usual layout.
    pub role: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub struct CodeCache {
    pub magic: u32,
    pub header_size: usize,
    pub words: Vec<Word>,
    /// Version hash word: identifies the V8 build, but only a table of V8 builds could name it.
    pub version_hash: u32,
    pub flag_hash: u32,
    /// The low 31 bits of the source-hash word, the length of the source the cache was made for.
    pub source_length: u32,
    /// The top bit of the source-hash word (set for a module).
    pub module_flag: bool,
    pub payload_offset: usize,
    pub payload_length: usize,
}

/// Read the header of a V8 code cache. Fails unless the magic and the payload-length relation both
/// hold for one of the known header sizes.
pub fn parse(data: &[u8]) -> Result<CodeCache, FormatError> {
    let r = Reader::new(data);
    let magic = r.u32_le(0).ok_or_else(|| FormatError::Truncated("V8 code cache header".into()))?;
    if (magic >> 16) as u16 != MAGIC_HIGH {
        return Err(FormatError::Unsupported("the first word isn't a V8 code-cache magic (high half 0xC0DE)".into()));
    }
    // Older layout: the payload length is word 4. Newer layout: word 4 is a read-only snapshot
    // checksum and the payload length is word 5. Each layout is admitted only when its length word
    // accounts for the rest of the file after one of the known header sizes.
    let fits = |at: usize| -> Option<(usize, usize)> {
        let len = r.u32_le(at)? as usize;
        HEADER_SIZES.iter().copied().filter(|h| *h > at + 4 || (*h == 20 && at == 16)).find(|h| h.checked_add(len) == Some(data.len())).map(|h| (h, len))
    };
    let (length_at, (header_size, payload_length)) = match (fits(16), fits(20)) {
        (Some(found), _) => (16, found),
        (None, Some(found)) => (20, found),
        (None, None) => {
            return Err(FormatError::Unsupported(
                "the payload-length word doesn't match the file size for any known header size, so this layout isn't admitted".into(),
            ));
        }
    };
    let word = |name: &'static str, offset: usize, role: &'static str| {
        r.u32_le(offset).map(|value| Word { name, offset, value, role }).ok_or_else(|| FormatError::Truncated("V8 code cache header".into()))
    };
    let mut words =
        vec![word("magic", 0, "inferred")?, word("version_hash", 4, "inferred")?, word("source_hash", 8, "inferred")?, word("flag_hash", 12, "inferred")?];
    if length_at == 20 {
        words.push(word("read_only_snapshot_checksum", 16, "inferred")?);
    }
    words.push(word("payload_length", length_at, "confirmed")?);
    let mut next = length_at + 4;
    if next < header_size {
        words.push(word("checksum", next, "inferred")?);
        next += 4;
    }
    while next < header_size {
        words.push(word("unnamed_header_word", next, "unknown")?);
        next += 4;
    }
    let source_hash = r.u32_le(8).unwrap_or(0);
    Ok(CodeCache {
        magic,
        header_size,
        version_hash: r.u32_le(4).unwrap_or(0),
        flag_hash: r.u32_le(12).unwrap_or(0),
        source_length: source_hash & 0x7fff_ffff,
        module_flag: source_hash >> 31 == 1,
        words,
        payload_offset: header_size,
        payload_length,
    })
}

#[cfg(test)]
pub(crate) fn sample(payload: &[u8], header_words: usize) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend(0xc0de_0123u32.to_le_bytes());
    v.extend(0x1111_2222u32.to_le_bytes());
    v.extend(5000u32.to_le_bytes());
    v.extend(0x3333_4444u32.to_le_bytes());
    v.extend((payload.len() as u32).to_le_bytes());
    for _ in 5..header_words {
        v.extend(0u32.to_le_bytes());
    }
    v.extend(payload);
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_size_follows_from_the_payload_length() {
        for words in [6usize, 7] {
            let c = parse(&sample(&[7u8; 100], words)).unwrap();
            assert_eq!(c.header_size, words * 4);
            assert_eq!(c.payload_length, 100);
            assert_eq!(c.source_length, 5000);
            assert!(c.words.iter().any(|w| w.name == "payload_length" && w.role == "confirmed"));
        }
    }

    #[test]
    fn the_newer_layout_puts_the_length_after_a_snapshot_checksum() {
        // magic, version, source, flags, read-only snapshot checksum, length, checksum, padding.
        let payload = [9u8; 64];
        let mut v = Vec::new();
        for w in [0xc0de_06a9u32, 0x1111_2222, 41, 0x3333_4444, 0x5555_6666, payload.len() as u32, 0x7777_8888, 0] {
            v.extend(w.to_le_bytes());
        }
        v.extend(payload);
        let c = parse(&v).unwrap();
        assert_eq!(c.payload_offset + c.payload_length, v.len());
        assert!(c.words.iter().any(|w| w.name == "read_only_snapshot_checksum"));
        assert!(c.words.iter().any(|w| w.name == "payload_length" && w.offset > 16 && w.role == "confirmed"));
    }

    #[test]
    fn unadmitted_layouts_fail() {
        let mut s = sample(&[1u8; 40], 6);
        s.push(0); // the payload length no longer matches
        assert!(parse(&s).is_err());
        let mut wrong_magic = sample(&[1u8; 40], 6);
        wrong_magic[2] = 0;
        assert!(parse(&wrong_magic).is_err());
        assert!(parse(&[0xde, 0xc0]).is_err());
    }
}
