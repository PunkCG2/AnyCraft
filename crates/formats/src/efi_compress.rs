//! Decoders for the compression the UEFI firmware file system uses, written from the public
//! UEFI specification's compression-algorithm chapter and the public LZMA filter description.
//!
//! * [`efi`] decodes the "standard" EFI compression (LZ77 with three Huffman tables per block),
//!   in the EFI 1.1 form (position table of 4-bit width) and the Tiano form (5-bit width).
//! * [`x86_filter_decode`] undoes the x86 branch-call-jump filter that the "LZMA with x86 filter"
//!   GUID-defined section applies before LZMA compression.
//!
//! Both are bounded: the output never exceeds the caller's limit and corrupt input returns an
//! error, never a panic.

use crate::decompress::DecompressError;

/// Which position-table width the stream uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EfiVariant {
    /// EFI 1.1: position symbols are described with 4-bit counts.
    Efi11,
    /// Tiano: position symbols are described with 5-bit counts (larger window).
    Tiano,
}

impl EfiVariant {
    pub fn name(self) -> &'static str {
        match self {
            EfiVariant::Efi11 => "EFI 1.1",
            EfiVariant::Tiano => "Tiano",
        }
    }
    fn position_bits(self) -> u32 {
        match self {
            EfiVariant::Efi11 => 4,
            EfiVariant::Tiano => 5,
        }
    }
}

const MIN_MATCH: usize = 3;
const CHAR_SYMBOLS: usize = 256 + 256 - MIN_MATCH + 1;
const LEN_SYMBOLS: usize = 19;
const MAX_POS_SYMBOLS: usize = 31;
const MAX_CODE_LEN: usize = 16;

/// The two sizes in the 8-byte header: (compressed data length, original length).
pub fn efi_header(input: &[u8]) -> Option<(u32, u32)> {
    let h = input.get(..8)?;
    Some((u32::from_le_bytes(h[0..4].try_into().ok()?), u32::from_le_bytes(h[4..8].try_into().ok()?)))
}

struct Bits<'a> {
    data: &'a [u8],
    /// Position in bits.
    pos: usize,
}

impl Bits<'_> {
    fn bit(&mut self) -> u32 {
        let byte = self.data.get(self.pos / 8).copied().unwrap_or(0);
        let b = (byte >> (7 - (self.pos % 8))) & 1;
        self.pos += 1;
        u32::from(b)
    }
    fn get(&mut self, n: u32) -> u32 {
        let mut v = 0;
        for _ in 0..n {
            v = (v << 1) | self.bit();
        }
        v
    }
    fn overrun(&self) -> bool {
        self.pos > self.data.len() * 8
    }
}

/// A canonical Huffman code (shorter codes first, then by symbol), or a zero-bit single symbol.
struct Huffman {
    count: [u16; MAX_CODE_LEN + 1],
    symbols: Vec<u16>,
    single: Option<u16>,
}

impl Huffman {
    fn single(sym: u16) -> Self {
        Huffman { count: [0; MAX_CODE_LEN + 1], symbols: Vec::new(), single: Some(sym) }
    }
    fn from_lengths(lens: &[u8]) -> Result<Self, DecompressError> {
        let mut count = [0u16; MAX_CODE_LEN + 1];
        for &l in lens {
            let slot = count.get_mut(usize::from(l)).ok_or(DecompressError::Corrupt)?;
            *slot += 1;
        }
        count[0] = 0;
        let mut left: i32 = 1;
        for c in count.iter().skip(1) {
            left = (left << 1) - i32::from(*c);
            if left < 0 {
                return Err(DecompressError::Corrupt);
            }
        }
        let mut symbols = Vec::new();
        for len in 1..=MAX_CODE_LEN {
            for (s, &l) in lens.iter().enumerate() {
                if usize::from(l) == len {
                    symbols.push(u16::try_from(s).map_err(|_| DecompressError::Corrupt)?);
                }
            }
        }
        Ok(Huffman { count, symbols, single: None })
    }
    fn decode(&self, bits: &mut Bits) -> Result<u16, DecompressError> {
        if let Some(s) = self.single {
            return Ok(s);
        }
        let (mut code, mut first, mut index) = (0i32, 0i32, 0i32);
        for len in 1..=MAX_CODE_LEN {
            code |= bits.bit() as i32;
            let n = i32::from(self.count[len]);
            if code - n < first {
                return self
                    .symbols
                    .get(usize::try_from(index + (code - first)).map_err(|_| DecompressError::Corrupt)?)
                    .copied()
                    .ok_or(DecompressError::Corrupt);
            }
            index += n;
            first = (first + n) << 1;
            code <<= 1;
        }
        Err(DecompressError::Corrupt)
    }
}

/// Read the code-length table (symbol count `max`, `nbits` wide counts). `special` is the index
/// after which two bits give a run of zero lengths, as the code-length table uses.
fn read_len_table(bits: &mut Bits, max: usize, nbits: u32, special: Option<usize>) -> Result<Huffman, DecompressError> {
    let n = bits.get(nbits) as usize;
    if n == 0 {
        return Ok(Huffman::single(u16::try_from(bits.get(nbits)).map_err(|_| DecompressError::Corrupt)?));
    }
    if n > max {
        return Err(DecompressError::Corrupt);
    }
    let mut lens = vec![0u8; max];
    let mut i = 0;
    while i < n {
        let mut c = bits.get(3);
        if c == 7 {
            while bits.bit() == 1 {
                c += 1;
                if c > 16 {
                    return Err(DecompressError::Corrupt);
                }
            }
        }
        let slot = lens.get_mut(i).ok_or(DecompressError::Corrupt)?;
        *slot = u8::try_from(c).map_err(|_| DecompressError::Corrupt)?;
        i += 1;
        if special == Some(i) {
            let skip = bits.get(2) as usize;
            if i + skip > max {
                return Err(DecompressError::Corrupt);
            }
            i += skip;
        }
        if bits.overrun() {
            return Err(DecompressError::Truncated);
        }
    }
    Huffman::from_lengths(&lens)
}

fn read_char_table(bits: &mut Bits, pt: &Huffman) -> Result<Huffman, DecompressError> {
    let n = bits.get(9) as usize;
    if n == 0 {
        return Ok(Huffman::single(u16::try_from(bits.get(9)).map_err(|_| DecompressError::Corrupt)?));
    }
    if n > CHAR_SYMBOLS {
        return Err(DecompressError::Corrupt);
    }
    let mut lens = vec![0u8; CHAR_SYMBOLS];
    let mut i = 0;
    while i < n {
        let c = pt.decode(bits)?;
        if c <= 2 {
            let run = match c {
                0 => 1,
                1 => bits.get(4) as usize + 3,
                _ => bits.get(9) as usize + 20,
            };
            if i + run > CHAR_SYMBOLS {
                return Err(DecompressError::Corrupt);
            }
            i += run;
        } else {
            *lens.get_mut(i).ok_or(DecompressError::Corrupt)? = u8::try_from(c - 2).map_err(|_| DecompressError::Corrupt)?;
            i += 1;
        }
        if bits.overrun() {
            return Err(DecompressError::Truncated);
        }
    }
    Huffman::from_lengths(&lens)
}

/// Decode `input` (the 8-byte header followed by the compressed data) as one variant.
pub fn efi(input: &[u8], max_out: u64, variant: EfiVariant) -> Result<Vec<u8>, DecompressError> {
    let (comp, orig) = efi_header(input).ok_or(DecompressError::Truncated)?;
    if u64::from(orig) > max_out {
        return Err(DecompressError::TooLarge);
    }
    let orig = orig as usize;
    let body = input.get(8..).unwrap_or(&[]);
    let body = body.get(..(comp as usize).min(body.len())).unwrap_or(body);
    let mut bits = Bits { data: body, pos: 0 };
    let mut out: Vec<u8> = Vec::with_capacity(orig.min(1 << 20));
    let pbits = variant.position_bits();
    while out.len() < orig {
        if bits.overrun() {
            return Err(DecompressError::Truncated);
        }
        let mut block = bits.get(16);
        let pt = read_len_table(&mut bits, LEN_SYMBOLS, 5, Some(3))?;
        let chars = read_char_table(&mut bits, &pt)?;
        let pos = read_len_table(&mut bits, MAX_POS_SYMBOLS, pbits, None)?;
        while block > 0 && out.len() < orig {
            block -= 1;
            let sym = usize::from(chars.decode(&mut bits)?);
            if sym < 256 {
                out.push(sym as u8);
            } else {
                let len = sym - (256 - MIN_MATCH);
                let mut p = u32::from(pos.decode(&mut bits)?);
                if p > 1 {
                    if p > 31 {
                        return Err(DecompressError::Corrupt);
                    }
                    p = (1u32 << (p - 1)) + bits.get(p - 1);
                }
                let dist = p as usize + 1;
                if dist > out.len() {
                    return Err(DecompressError::Corrupt);
                }
                for _ in 0..len {
                    if out.len() >= orig {
                        break;
                    }
                    let b = out[out.len() - dist];
                    out.push(b);
                }
            }
            if bits.overrun() {
                return Err(DecompressError::Truncated);
            }
        }
    }
    Ok(out)
}

/// Try both variants, `first` before the other; the first that decodes wins.
pub fn efi_auto(input: &[u8], max_out: u64, first: EfiVariant) -> Result<(Vec<u8>, EfiVariant), DecompressError> {
    let second = if first == EfiVariant::Tiano { EfiVariant::Efi11 } else { EfiVariant::Tiano };
    match efi(input, max_out, first) {
        Ok(v) => Ok((v, first)),
        Err(e1) => match efi(input, max_out, second) {
            Ok(v) => Ok((v, second)),
            Err(DecompressError::TooLarge) => Err(DecompressError::TooLarge),
            Err(_) => Err(e1),
        },
    }
}

const MASK_ALLOWED: [bool; 8] = [true, true, true, false, true, false, false, false];
const MASK_BIT: [usize; 8] = [0, 1, 2, 2, 3, 3, 3, 3];

fn ms_byte(b: u8) -> bool {
    b == 0 || b == 0xff
}

/// The x86 branch filter over a whole buffer (start address 0). `encode = false` undoes it.
pub fn x86_filter(data: &mut [u8], encode: bool) {
    if data.len() < 5 {
        return;
    }
    let limit = data.len() - 4;
    let mut pos = 0usize;
    let mut prev_pos: usize = usize::MAX;
    let mut prev_mask: u32 = 0;
    loop {
        while pos < limit && data[pos] & 0xfe != 0xe8 {
            pos += 1;
        }
        if pos >= limit {
            break;
        }
        let gap = pos.wrapping_sub(prev_pos);
        if gap > 3 {
            prev_mask = 0;
        } else {
            prev_mask = (prev_mask << (gap - 1)) & 7;
            if prev_mask != 0 {
                let b = data[pos + 4 - MASK_BIT[prev_mask as usize]];
                if !MASK_ALLOWED[prev_mask as usize] || ms_byte(b) {
                    prev_pos = pos;
                    prev_mask = ((prev_mask << 1) & 7) | 1;
                    pos += 1;
                    continue;
                }
            }
        }
        prev_pos = pos;
        if ms_byte(data[pos + 4]) {
            let mut src = u32::from_le_bytes([data[pos + 1], data[pos + 2], data[pos + 3], data[pos + 4]]);
            let ip = (pos as u32).wrapping_add(5);
            let mut dest;
            loop {
                dest = if encode { ip.wrapping_add(src) } else { src.wrapping_sub(ip) };
                if prev_mask == 0 {
                    break;
                }
                let index = MASK_BIT[prev_mask as usize] * 8;
                let b = (dest >> (24 - index)) as u8;
                if !ms_byte(b) {
                    break;
                }
                src = dest ^ ((1u32 << (32 - index)) - 1);
            }
            data[pos + 4] = if (dest >> 24) & 1 == 1 { 0xff } else { 0 };
            data[pos + 3] = (dest >> 16) as u8;
            data[pos + 2] = (dest >> 8) as u8;
            data[pos + 1] = dest as u8;
            pos += 5;
        } else {
            prev_mask = ((prev_mask << 1) & 7) | 1;
            pos += 1;
        }
    }
}

/// Undo the x86 filter on decoded LZMA output.
pub fn x86_filter_decode(data: &mut [u8]) {
    x86_filter(data, false);
}

#[cfg(test)]
pub(crate) mod encoder {
    use super::*;

    /// Writes bits MSB first.
    pub struct W {
        out: Vec<u8>,
        n: usize,
    }
    impl W {
        fn put(&mut self, v: u32, bits: u32) {
            for i in (0..bits).rev() {
                if self.n.is_multiple_of(8) {
                    self.out.push(0);
                }
                let b = ((v >> i) & 1) as u8;
                let last = self.out.len() - 1;
                self.out[last] |= b << (7 - self.n % 8);
                self.n += 1;
            }
        }
    }

    pub enum Sym {
        Lit(u8),
        /// (length, distance)
        Match(usize, usize),
    }

    /// Test encoder: every character symbol has a 9-bit code (its own value) and every position
    /// symbol a 4-bit code, so the three tables are trivially describable.
    pub fn encode(blocks: &[&[Sym]], variant: EfiVariant, original: usize) -> Vec<u8> {
        let pbits = variant.position_bits();
        let mut w = W { out: Vec::new(), n: 0 };
        for syms in blocks {
            w.put(syms.len() as u32, 16);
            // Code-length table: one symbol (11 = length 9) for every entry, zero-bit code.
            w.put(0, 5);
            w.put(11, 5);
            // Character table: 510 entries, all length 9.
            w.put(CHAR_SYMBOLS as u32, 9);
            // Position table: 14 entries, all length 4 (counts are written as 3-bit values).
            w.put(14, pbits);
            for _ in 0..14 {
                w.put(4, 3);
            }
            for s in *syms {
                match s {
                    Sym::Lit(b) => w.put(u32::from(*b), 9),
                    Sym::Match(len, dist) => {
                        w.put((256 - MIN_MATCH + len) as u32, 9);
                        let p = (dist - 1) as u32;
                        if p <= 1 {
                            w.put(p, 4);
                        } else {
                            let k = 32 - p.leading_zeros();
                            w.put(k, 4);
                            w.put(p - (1 << (k - 1)), k - 1);
                        }
                    }
                }
            }
        }
        let mut v = (w.out.len() as u32).to_le_bytes().to_vec();
        v.extend_from_slice(&(original as u32).to_le_bytes());
        v.extend_from_slice(&w.out);
        v
    }

    /// A stream made only of literals, in either variant.
    pub fn encode_literals(data: &[u8], variant: EfiVariant) -> Vec<u8> {
        let syms: Vec<Sym> = data.iter().map(|b| Sym::Lit(*b)).collect();
        encode(&[&syms], variant, data.len())
    }
}

#[cfg(test)]
mod tests {
    use super::encoder::*;
    use super::*;

    #[test]
    fn literals_and_matches_across_blocks_round_trip() {
        let a: Vec<Sym> = b"abcdefgh".iter().map(|b| Sym::Lit(*b)).collect();
        let b = [Sym::Match(5, 8), Sym::Match(20, 3), Sym::Lit(b'!'), Sym::Match(4, 1)];
        let mut expect = b"abcdefgh".to_vec();
        for (len, dist) in [(5usize, 8usize), (20, 3)] {
            for _ in 0..len {
                expect.push(expect[expect.len() - dist]);
            }
        }
        expect.push(b'!');
        for _ in 0..4 {
            expect.push(expect[expect.len() - 1]);
        }
        for variant in [EfiVariant::Efi11, EfiVariant::Tiano] {
            let packed = encode(&[&a, &b], variant, expect.len());
            let out = efi(&packed, 1 << 20, variant).expect("decodes");
            assert_eq!(out, expect);
        }
    }

    #[test]
    fn automatic_variant_choice_finds_the_matching_variant() {
        let a: Vec<Sym> = b"hello hello".iter().map(|b| Sym::Lit(*b)).collect();
        let packed = encode(&[&a], EfiVariant::Efi11, 11);
        let (out, v) = efi_auto(&packed, 1 << 20, EfiVariant::Tiano).expect("decodes");
        assert_eq!(out, b"hello hello");
        assert_eq!(v, EfiVariant::Efi11);
    }

    #[test]
    fn damage_and_limits_are_errors_not_panics() {
        let a: Vec<Sym> = b"abcdefgh".iter().map(|b| Sym::Lit(*b)).collect();
        let packed = encode(&[&a], EfiVariant::Tiano, 8);
        assert_eq!(efi(&packed, 4, EfiVariant::Tiano), Err(DecompressError::TooLarge));
        // Truncated body, a match that reaches before the start, and arbitrary bytes.
        assert!(efi(&packed[..packed.len() - 6], 1 << 20, EfiVariant::Tiano).is_err());
        let bad = encode(&[&[Sym::Match(3, 5)]], EfiVariant::Tiano, 3);
        assert_eq!(efi(&bad, 1 << 20, EfiVariant::Tiano), Err(DecompressError::Corrupt));
        for seed in 0..64u8 {
            let junk: Vec<u8> = (0..200u32).map(|i| (i as u8).wrapping_mul(seed | 1).wrapping_add(seed)).collect();
            let mut framed = 100u32.to_le_bytes().to_vec();
            framed.extend_from_slice(&50u32.to_le_bytes());
            framed.extend_from_slice(&junk);
            let _ = efi(&framed, 1 << 16, EfiVariant::Efi11);
            let _ = efi(&framed, 1 << 16, EfiVariant::Tiano);
        }
    }

    #[test]
    fn x86_filter_is_reversible_and_changes_call_operands() {
        let mut code = Vec::new();
        for i in 0..40u32 {
            code.extend_from_slice(&[0x90, 0xe8]);
            code.extend_from_slice(&(0x1000u32 + i * 7).to_le_bytes());
            code.extend_from_slice(&[0x55, 0xe9, 0x10, 0x00, 0x00, 0x00, 0xc3]);
        }
        let original = code.clone();
        x86_filter(&mut code, true);
        assert_ne!(code, original);
        x86_filter_decode(&mut code);
        assert_eq!(code, original);
    }
}
