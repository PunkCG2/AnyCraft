//! Synthetic package containers for tests: ar archives (the outer layer of a Debian package),
//! tar archives with chosen modes, and small compressed streams of the kinds those packages use.

/// A System V/GNU `ar` archive from (name, data) members. Names up to 15 bytes are written in the
/// short form; longer ones use the BSD `#1/<len>` form (the name leads the data).
pub fn ar(members: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = b"!<arch>\n".to_vec();
    for (name, data) in members {
        let (field, prefix): (String, &[u8]) = if name.len() <= 15 { (format!("{name}/"), &[]) } else { (format!("#1/{}", name.len()), name.as_bytes()) };
        let size = data.len() + prefix.len();
        out.extend_from_slice(format!("{field:<16}{:<12}{:<6}{:<6}{:<8}{size:<10}`\n", 0, 0, 0, "100644").as_bytes());
        out.extend_from_slice(prefix);
        out.extend_from_slice(data);
        if size % 2 == 1 {
            out.push(b'\n');
        }
    }
    out
}

/// One tar entry: name, mode, type flag (`b'0'` file, `b'5'` folder, `b'2'` symlink), data, link target.
pub type ModedEntry<'a> = (&'a str, u32, u8, &'a [u8], &'a str);

/// A ustar archive whose entries carry the given modes.
pub fn tar_modes(entries: &[ModedEntry<'_>]) -> Vec<u8> {
    let mut out = Vec::new();
    for (name, mode, flag, data, link) in entries {
        let mut h = vec![0u8; 512];
        let n = name.as_bytes();
        h[..n.len().min(100)].copy_from_slice(&n[..n.len().min(100)]);
        h[100..108].copy_from_slice(format!("{mode:07o}\0").as_bytes());
        h[108..116].copy_from_slice(b"0000000\0");
        h[116..124].copy_from_slice(b"0000000\0");
        h[124..136].copy_from_slice(format!("{:011o}\0", data.len()).as_bytes());
        h[136..148].copy_from_slice(b"00000000000\0");
        h[156] = *flag;
        let l = link.as_bytes();
        h[157..157 + l.len().min(100)].copy_from_slice(&l[..l.len().min(100)]);
        h[257..263].copy_from_slice(b"ustar\0");
        h[263..265].copy_from_slice(b"00");
        h[148..156].copy_from_slice(b"        ");
        let sum: u32 = h.iter().map(|&b| u32::from(b)).sum();
        h[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
        out.extend(h);
        out.extend_from_slice(data);
        while out.len() % 512 != 0 {
            out.push(0);
        }
    }
    out.extend(vec![0u8; 1024]);
    out
}

/// A Zstandard frame of raw (stored) blocks.
pub fn zstd_raw(data: &[u8]) -> Vec<u8> {
    let mut out = vec![0x28, 0xb5, 0x2f, 0xfd, 0xa0];
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    let chunks: Vec<&[u8]> = if data.is_empty() { vec![&[][..]] } else { data.chunks(100_000).collect() };
    let n = chunks.len();
    for (i, c) in chunks.into_iter().enumerate() {
        let header = ((c.len() as u32) << 3) | u32::from(i + 1 == n);
        out.extend_from_slice(&header.to_le_bytes()[..3]);
        out.extend_from_slice(c);
    }
    out
}

/// An xz stream of `data`.
pub fn xz(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut input = data;
    // The encoder only fails on an I/O error, and a Vec cannot raise one.
    let _ = lzma_rs::xz_compress(&mut input, &mut out);
    out
}
