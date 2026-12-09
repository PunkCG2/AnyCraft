//! Fixed-block Shannon entropy over a window of any file, and the runs of adjacent blocks that
//! are high (compressed or encrypted looking) or low (padding, sparse data).

use crate::entropy;
use serde::Serialize;

/// Blocks at or above this entropy (bits per byte) are "high".
pub const HIGH: f64 = 7.2;
/// Blocks at or below this entropy are "low".
pub const LOW: f64 = 1.0;
/// Largest number of blocks one call produces.
pub const MAX_BLOCKS: usize = 32_768;

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Block {
    pub offset: u64,
    pub length: u64,
    pub entropy: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Run {
    /// `high` or `low`.
    pub kind: &'static str,
    pub offset: u64,
    pub length: u64,
    pub blocks: usize,
    pub mean_entropy: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Analysis {
    pub window_offset: u64,
    pub window_length: u64,
    pub block_size: usize,
    pub blocks: Vec<Block>,
    pub runs: Vec<Run>,
    /// Entropy of the whole window.
    pub window_entropy: f64,
}

/// Why a window cannot be analysed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EntropyError {
    BlockSize,
    Window,
    TooManyBlocks { blocks: u64 },
}

impl std::fmt::Display for EntropyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            EntropyError::BlockSize => write!(f, "block_size must be a power of two from 256 to 65536"),
            EntropyError::Window => write!(f, "the window is empty or starts past the end of the file"),
            EntropyError::TooManyBlocks { blocks } => {
                write!(f, "the window needs {blocks} blocks, more than the {MAX_BLOCKS} allowed; use a smaller window or a larger block_size")
            }
        }
    }
}

/// Entropy rounded to three decimals, widened without the noise a plain `f32` to `f64` cast adds.
pub fn round3(e: f32) -> f64 {
    (f64::from(e) * 1000.0).round() / 1000.0
}

/// Analyse `data[offset..offset+length]` (the length is cut to the end of the data).
pub fn analyze(data: &[u8], offset: u64, length: Option<u64>, block_size: usize) -> Result<Analysis, EntropyError> {
    if !block_size.is_power_of_two() || !(256..=65_536).contains(&block_size) {
        return Err(EntropyError::BlockSize);
    }
    let start = usize::try_from(offset).ok().filter(|s| *s < data.len()).ok_or(EntropyError::Window)?;
    let avail = data.len() - start;
    let len = length.map_or(avail, |l| usize::try_from(l).unwrap_or(usize::MAX).min(avail));
    if len == 0 {
        return Err(EntropyError::Window);
    }
    let window = data.get(start..start + len).ok_or(EntropyError::Window)?;
    let count = window.len().div_ceil(block_size);
    if count > MAX_BLOCKS {
        return Err(EntropyError::TooManyBlocks { blocks: count as u64 });
    }
    let blocks: Vec<Block> = window
        .chunks(block_size)
        .enumerate()
        .map(|(i, c)| Block { offset: (start + i * block_size) as u64, length: c.len() as u64, entropy: round3(entropy(c)) })
        .collect();
    let mut runs: Vec<Run> = Vec::new();
    let mut open: Option<(&'static str, usize, usize, f64)> = None; // kind, first block, count, entropy sum
    let class = |e: f64| {
        if e >= HIGH {
            Some("high")
        } else if e <= LOW {
            Some("low")
        } else {
            None
        }
    };
    let flush = |open: &mut Option<(&'static str, usize, usize, f64)>, runs: &mut Vec<Run>| {
        if let Some((kind, first, n, sum)) = open.take()
            && let (Some(a), Some(b)) = (blocks.get(first), blocks.get(first + n - 1))
        {
            runs.push(Run {
                kind,
                offset: a.offset,
                length: b.offset + b.length - a.offset,
                blocks: n,
                mean_entropy: (sum / n as f64 * 1000.0).round() / 1000.0,
            });
        }
    };
    for (i, b) in blocks.iter().enumerate() {
        match (class(b.entropy), open.as_mut()) {
            (Some(k), Some((ok, _, n, sum))) if *ok == k => {
                *n += 1;
                *sum += b.entropy;
            }
            (Some(k), _) => {
                flush(&mut open, &mut runs);
                open = Some((k, i, 1, b.entropy));
            }
            (None, _) => flush(&mut open, &mut runs),
        }
    }
    flush(&mut open, &mut runs);
    Ok(Analysis { window_offset: start as u64, window_length: len as u64, block_size, blocks, runs, window_entropy: round3(entropy(window)) })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A pseudo-random byte stream (xorshift) that has high entropy at any block size used here.
    fn noise(n: usize) -> Vec<u8> {
        let mut x = 0x2545_f491_4f6c_dd1du64;
        (0..n)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                (x >> 24) as u8
            })
            .collect()
    }

    #[test]
    fn finds_high_and_low_runs_with_exact_offsets() {
        let mut data = vec![0u8; 1024];
        data.extend(noise(4096));
        data.extend(vec![0xffu8; 1024]);
        data.extend(b"hello world, plain readable text ".iter().cycle().take(1024));
        let a = analyze(&data, 0, None, 1024).unwrap();
        let high = a.runs.iter().find(|r| r.kind == "high").unwrap();
        assert_eq!((high.offset, high.length), (1024, 4096));
        let lows: Vec<_> = a.runs.iter().filter(|r| r.kind == "low").collect();
        assert_eq!(lows.len(), 2);
        assert!(lows[0].offset < high.offset && lows[1].offset > high.offset);
        assert_eq!(a.blocks.len(), data.len() / 1024);
    }

    #[test]
    fn window_keeps_file_offsets_and_bad_block_sizes_are_refused() {
        let mut data = vec![0u8; 4096];
        data.extend(noise(4096));
        let a = analyze(&data, 4096, Some(4096), 1024).unwrap();
        assert!(a.blocks.first().is_some_and(|b| b.offset == 4096));
        assert!(a.runs.iter().all(|r| r.kind == "high"));
        assert_eq!(analyze(&data, 0, None, 1000), Err(EntropyError::BlockSize));
        assert_eq!(analyze(&data, 9_000_000, None, 256), Err(EntropyError::Window));
    }
}
