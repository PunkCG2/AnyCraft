//! Unity WebGL build files: the `.unityweb` wrapper (gzip, brotli or nothing) and the
//! `UnityWebData1.0` container a build's `*.data` file holds.
//!
//! The container is a header and then the members' bytes: the 16 bytes `UnityWebData1.0` and a zero,
//! a little-endian u32 giving the header's size (the offset where the first member's bytes may
//! start), then entries of u32 offset, u32 size, u32 name length and the name's bytes, one after
//! another until the header's size is reached. Offsets are from the start of the container. This
//! was measured on real builds (Unity 2019 to 6), not taken from another reader.
//!
//! A `.unityweb` file is the plain file, gzip-compressed or brotli-compressed, by the server
//! configuration the build was made for. gzip starts with its magic; brotli has none, so a file that
//! is neither gzip, nor a WebAssembly module, nor a container is tried as brotli, and a failure to
//! decode says it is none of the three. Every decode has an output cap.

use crate::FormatError;
use crate::brotli_stream::brotli_decode;
use crate::firmware::{InflateError, gunzip};

/// The container's magic, with its terminating zero.
pub const MAGIC: &[u8; 16] = b"UnityWebData1.0\0";
/// Most members listed.
pub const MAX_MEMBERS: usize = 1 << 20;
/// Longest member name.
const MAX_NAME: usize = 4096;

/// How a `.unityweb` file was wrapped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Wrapping {
    None,
    Gzip,
    Brotli,
}

impl Wrapping {
    pub fn name(self) -> &'static str {
        match self {
            Wrapping::None => "none",
            Wrapping::Gzip => "gzip",
            Wrapping::Brotli => "brotli",
        }
    }
}

/// A file's contents with the wrapper taken off, and what the wrapper was.
#[derive(Debug)]
pub struct Unwrapped {
    pub wrapping: Wrapping,
    pub bytes: Vec<u8>,
}

/// True when `data` starts like a container or a WebAssembly module (no wrapper).
fn is_plain(data: &[u8]) -> bool {
    data.starts_with(MAGIC) || data.starts_with(b"\0asm")
}

/// Take the wrapper off a build file: gzip, brotli, or none. The output is at most `max_out` bytes.
pub fn unwrap(data: &[u8], max_out: usize) -> Result<Unwrapped, FormatError> {
    if is_plain(data) {
        if data.len() > max_out {
            return Err(FormatError::TooLarge(format!("the file is larger than {max_out} bytes")));
        }
        return Ok(Unwrapped { wrapping: Wrapping::None, bytes: data.to_vec() });
    }
    if data.starts_with(&[0x1f, 0x8b]) {
        return match gunzip(data, max_out as u64) {
            Ok((bytes, _)) => Ok(Unwrapped { wrapping: Wrapping::Gzip, bytes }),
            Err(InflateError::TooLarge) => Err(FormatError::TooLarge(format!("the gzip stream decodes to more than {max_out} bytes"))),
            Err(InflateError::Truncated) => Err(FormatError::Truncated("the gzip stream ends early".into())),
            Err(InflateError::Corrupt) => Err(FormatError::Malformed("the gzip stream is damaged".into())),
        };
    }
    match brotli_decode(data, max_out) {
        Ok(bytes) => Ok(Unwrapped { wrapping: Wrapping::Brotli, bytes }),
        Err(e @ FormatError::TooLarge(_)) => Err(e),
        Err(_) => Err(FormatError::Malformed("the file is not gzip, not brotli, and not a WebAssembly module or Unity web data container".into())),
    }
}

/// One member of a container.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Member {
    pub name: String,
    pub offset: u64,
    pub size: u64,
}

/// A container's member list.
#[derive(Debug)]
pub struct WebData {
    pub header_size: u32,
    pub members: Vec<Member>,
}

impl WebData {
    /// Read the header. Every member has to lie inside `data`.
    pub fn parse(data: &[u8]) -> Result<Self, FormatError> {
        if !data.starts_with(MAGIC) {
            return Err(FormatError::Malformed("it doesn't start with UnityWebData1.0".into()));
        }
        let r = crate::bytes::Reader::new(data);
        let truncated = || FormatError::Truncated("the container's header ends early".into());
        let header_size = r.u32_le(16).ok_or_else(truncated)?;
        let end = header_size as usize;
        if end < 20 || end > data.len() {
            return Err(FormatError::Malformed(format!("its header size {header_size} is outside the file")));
        }
        let (mut at, mut members) = (20usize, Vec::new());
        while at < end {
            let (Some(offset), Some(size), Some(name_len)) = (r.u32_le(at), r.u32_le(at + 4), r.u32_le(at + 8)) else {
                return Err(truncated());
            };
            let name_len = name_len as usize;
            let name_at = at + 12;
            let name_end = name_at
                .checked_add(name_len)
                .filter(|e| *e <= end && name_len <= MAX_NAME)
                .ok_or_else(|| FormatError::Malformed("a member's name runs past the header".into()))?;
            let name = String::from_utf8_lossy(data.get(name_at..name_end).ok_or_else(truncated)?).into_owned();
            if u64::from(offset) + u64::from(size) > data.len() as u64 {
                return Err(FormatError::Malformed(format!("member {name:?} lies outside the file")));
            }
            if members.len() >= MAX_MEMBERS {
                return Err(FormatError::TooLarge("the container lists more members than are read".into()));
            }
            members.push(Member { name, offset: u64::from(offset), size: u64::from(size) });
            at = name_end;
        }
        Ok(WebData { header_size, members })
    }

    /// A member's bytes.
    pub fn bytes<'a>(&self, data: &'a [u8], member: &Member) -> Option<&'a [u8]> {
        let start = usize::try_from(member.offset).ok()?;
        data.get(start..start.checked_add(usize::try_from(member.size).ok()?)?)
    }

    /// The first member whose path ends with `suffix` (any case).
    pub fn find(&self, suffix: &str) -> Option<&Member> {
        let suffix = suffix.to_ascii_lowercase();
        self.members.iter().find(|m| m.name.to_ascii_lowercase().ends_with(&suffix))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use craft_anything_testkit::games::{brotli_stored, gzip_stored, unity_web_data as container};

    #[test]
    fn members_are_listed_and_read_back() {
        let blob = container(&[("Il2CppData/Metadata/global-metadata.dat", b"META"), ("data.unity3d", b"abcdef")]);
        let web = WebData::parse(&blob).unwrap();
        assert_eq!(web.members.len(), 2);
        let m = web.find("global-metadata.DAT").unwrap();
        assert_eq!(web.bytes(&blob, m), Some(&b"META"[..]));
        assert!(web.members[1].offset >= web.members[0].offset + web.members[0].size);
        assert!(web.find("nothing").is_none());
    }

    #[test]
    fn every_wrapping_unwraps_to_the_same_bytes() {
        let blob = container(&[("a", &[7u8; 70000])]);
        for (wrapped, kind) in [(blob.clone(), Wrapping::None), (gzip_stored(&blob), Wrapping::Gzip), (brotli_stored(&blob), Wrapping::Brotli)] {
            let got = unwrap(&wrapped, 1 << 20).unwrap();
            assert_eq!((got.wrapping, got.bytes.as_slice()), (kind, blob.as_slice()));
            assert!(matches!(unwrap(&wrapped, 1000), Err(FormatError::TooLarge(_))), "{kind:?}");
        }
        assert!(matches!(unwrap(b"plain text that is nothing", 1 << 20), Err(FormatError::Malformed(_))));
    }

    #[test]
    fn a_damaged_header_is_refused_and_nothing_panics() {
        let blob = container(&[("a.txt", b"xyz"), ("b.txt", b"123456")]);
        for n in 0..blob.len() {
            let _ = WebData::parse(&blob[..n]);
        }
        for at in 16..blob.len().min(60) {
            for v in [0u8, 0xff, 0x80, 0x7f, 1] {
                let mut bad = blob.clone();
                bad[at] = v;
                let _ = WebData::parse(&bad);
            }
        }
        let mut outside = blob.clone();
        outside[20..24].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(WebData::parse(&outside).is_err(), "a member past the end of the file");
        let mut header = blob;
        header[16..20].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(WebData::parse(&header).is_err(), "a header size past the end of the file");
        assert!(WebData::parse(b"UnityWebData1.0\0").is_err());
    }
}
