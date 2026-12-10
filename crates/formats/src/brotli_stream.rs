//! Brotli (RFC 7932) decompression with a hard output cap, for `Content-Encoding: br` bodies.
//!
//! The format is decoded by the permissively licensed `brotli-decompressor` crate; this module
//! only bounds the output and maps failures to [`FormatError`]. Nothing is compressed.

use crate::FormatError;
use std::io::Read;

/// Decode one complete brotli stream. `max_out` caps the decoded size: a stream that would produce
/// more is refused with [`FormatError::TooLarge`] (never silently cut), and a stream that ends
/// early is [`FormatError::Truncated`].
pub fn brotli_decode(data: &[u8], max_out: usize) -> Result<Vec<u8>, FormatError> {
    let mut reader = brotli_decompressor::Decompressor::new(data, 8192).take((max_out as u64).saturating_add(1));
    let mut out = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                out.extend_from_slice(&chunk[..n]);
                if out.len() > max_out {
                    return Err(FormatError::TooLarge(format!("the brotli stream decodes to more than {max_out} bytes")));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                return Err(FormatError::Truncated("the brotli stream ends before its last meta-block".into()));
            }
            Err(e) => return Err(FormatError::Malformed(format!("brotli: {e}"))),
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// LSB-first bit writer, enough to build RFC 7932 stored (uncompressed) meta-blocks.
    fn stored_stream(parts: &[&[u8]]) -> Vec<u8> {
        let mut bits: Vec<bool> = Vec::new();
        let push = |bits: &mut Vec<bool>, v: u32, n: u32| (0..n).for_each(|i| bits.push(v >> i & 1 == 1));
        push(&mut bits, 0, 1); // WBITS = 16
        let mut out = Vec::new();
        let flush = |bits: &mut Vec<bool>, out: &mut Vec<u8>| {
            while !bits.len().is_multiple_of(8) {
                bits.push(false);
            }
            for c in bits.chunks(8) {
                out.push(c.iter().enumerate().fold(0u8, |a, (i, b)| a | (u8::from(*b) << i)));
            }
            bits.clear();
        };
        for p in parts {
            push(&mut bits, 0, 1); // ISLAST = 0
            push(&mut bits, 0, 2); // MNIBBLES = 4
            push(&mut bits, (p.len() - 1) as u32, 16); // MLEN - 1
            push(&mut bits, 1, 1); // ISUNCOMPRESSED
            flush(&mut bits, &mut out);
            out.extend_from_slice(p);
        }
        push(&mut bits, 1, 1); // ISLAST
        push(&mut bits, 1, 1); // ISLASTEMPTY
        flush(&mut bits, &mut out);
        out
    }

    // Produced once with a standard brotli encoder (Node's zlib) from the text below.
    const COMPRESSED: &str = "1b5700609c07760c99064b0b38cdeb5a2db215b6b7c4ca9a45a7ab6f8ac8d081434ec08f5f562018720ccbf38a7105918b42bc0ae81f3ee298b1440a07";
    const PLAIN: &str = r#"{"name":"widget","tags":["alpha","beta","alpha","beta","alpha","beta"],"name2":"widget"}"#;

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len() / 2).filter_map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()).collect()
    }

    #[test]
    fn compressed_and_stored_streams_decode_to_the_original() {
        assert_eq!(brotli_decode(&unhex(COMPRESSED), 1 << 20).unwrap_or_default(), PLAIN.as_bytes());
        let stored = stored_stream(&[b"hello ", b"world"]);
        assert_eq!(brotli_decode(&stored, 1 << 20).unwrap_or_default(), b"hello world");
    }

    #[test]
    fn output_cap_refuses_instead_of_cutting() {
        let stored = stored_stream(&[&[7u8; 5000]]);
        assert!(matches!(brotli_decode(&stored, 4999), Err(FormatError::TooLarge(_))));
        assert!(brotli_decode(&stored, 5000).is_ok_and(|v| v.len() == 5000));
    }

    #[test]
    fn damaged_and_cut_streams_fail_cleanly() {
        let good = unhex(COMPRESSED);
        assert!(brotli_decode(&good[..good.len() / 2], 1 << 20).is_err());
        assert!(brotli_decode(&[], 1 << 20).is_err());
        for i in 0..good.len() {
            let mut bad = good.clone();
            bad[i] ^= 0xff;
            let _ = brotli_decode(&bad, 1 << 16);
        }
    }
}
