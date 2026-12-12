//! Game archive fixtures.

fn fstring(s: &str) -> Vec<u8> {
    let mut v = ((s.len() + 1) as i32).to_le_bytes().to_vec();
    v.extend_from_slice(s.as_bytes());
    v.push(0);
    v
}

/// A zlib stream holding `data` in stored (uncompressed) deflate blocks: valid zlib without a
/// compressor.
pub fn zlib_stored(data: &[u8]) -> Vec<u8> {
    let mut out = vec![0x78, 0x01];
    let chunks: Vec<&[u8]> = if data.is_empty() { vec![&[]] } else { data.chunks(0xffff).collect() };
    for (i, chunk) in chunks.iter().enumerate() {
        out.push(u8::from(i + 1 == chunks.len()));
        let len = chunk.len() as u16;
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&(!len).to_le_bytes());
        out.extend_from_slice(chunk);
    }
    let (mut a, mut b) = (1u32, 0u32);
    for &x in data {
        a = (a + u32::from(x)) % 65521;
        b = (b + a) % 65521;
    }
    out.extend_from_slice(&((b << 16) | a).to_be_bytes());
    out
}

/// A small Unreal pak, version 11: `(directory, name, contents, zlib)`, mounted at `../../../`.
/// Each file's record comes before its data, as in a real pak; a zlib file is one compression
/// block. The index has packed entries and a full directory index.
pub fn unreal_pak(files: &[(&str, &str, &[u8], bool)]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut encoded = Vec::new();
    let mut dirs: Vec<(&str, Vec<(&str, i32)>)> = Vec::new();
    for (dir, name, data, zlib) in files {
        let offset = out.len() as u32;
        let stored = if *zlib { zlib_stored(data) } else { data.to_vec() };
        // The record: offset (relative, so 0), size, uncompressed size, method, hash, (one block,
        // from the record's start), flags, block size.
        out.extend_from_slice(&0u64.to_le_bytes());
        out.extend_from_slice(&(stored.len() as u64).to_le_bytes());
        out.extend_from_slice(&(data.len() as u64).to_le_bytes());
        out.extend_from_slice(&u32::from(*zlib).to_le_bytes());
        out.extend_from_slice(&[0u8; 20]);
        if *zlib {
            let record = 24 + 4 + 20 + 4 + 16 + 1 + 4;
            out.extend_from_slice(&1i32.to_le_bytes());
            out.extend_from_slice(&(record as u64).to_le_bytes());
            out.extend_from_slice(&((record + stored.len()) as u64).to_le_bytes());
        }
        out.push(0);
        out.extend_from_slice(&65536u32.to_le_bytes());
        out.extend_from_slice(&stored);
        let at = encoded.len() as i32;
        // Offset and sizes fit in 32 bits; a zlib file is method 1 with one 64 KiB block.
        let bits = if *zlib { (1u32 << 31) | (1 << 30) | (1 << 29) | (1 << 23) | (1 << 6) | (65536 >> 11) } else { (1u32 << 31) | (1 << 30) };
        encoded.extend_from_slice(&bits.to_le_bytes());
        encoded.extend_from_slice(&offset.to_le_bytes());
        encoded.extend_from_slice(&(data.len() as u32).to_le_bytes());
        if *zlib {
            encoded.extend_from_slice(&(stored.len() as u32).to_le_bytes());
        }
        match dirs.iter_mut().find(|(d, _)| d == dir) {
            Some((_, names)) => names.push((name, at)),
            None => dirs.push((dir, vec![(name, at)])),
        }
    }
    let directory_offset = out.len() as u64;
    let mut directory = (dirs.len() as i32).to_le_bytes().to_vec();
    for (dir, names) in &dirs {
        directory.extend(fstring(dir));
        directory.extend_from_slice(&(names.len() as i32).to_le_bytes());
        for (name, at) in names {
            directory.extend(fstring(name));
            directory.extend_from_slice(&at.to_le_bytes());
        }
    }
    out.extend_from_slice(&directory);
    let index_offset = out.len() as u64;
    let mut index = fstring("../../../");
    index.extend_from_slice(&(files.len() as i32).to_le_bytes());
    index.extend_from_slice(&0u64.to_le_bytes()); // path hash seed
    index.extend_from_slice(&0u32.to_le_bytes()); // no path hash index
    index.extend_from_slice(&1u32.to_le_bytes()); // a full directory index
    index.extend_from_slice(&directory_offset.to_le_bytes());
    index.extend_from_slice(&(directory.len() as u64).to_le_bytes());
    index.extend_from_slice(&[0u8; 20]);
    index.extend_from_slice(&(encoded.len() as i32).to_le_bytes());
    index.extend_from_slice(&encoded);
    index.extend_from_slice(&0i32.to_le_bytes()); // no plain entries
    out.extend_from_slice(&index);
    // The footer: key GUID, encrypted-index flag, magic, version, index place, hash, method names.
    out.extend_from_slice(&[0u8; 16]);
    out.push(0);
    out.extend_from_slice(&0x5A6F_12E1u32.to_le_bytes());
    out.extend_from_slice(&11i32.to_le_bytes());
    out.extend_from_slice(&index_offset.to_le_bytes());
    out.extend_from_slice(&(index.len() as u64).to_le_bytes());
    out.extend_from_slice(&[0u8; 20]);
    for name in ["Zlib", "", "", "", ""] {
        let mut n = name.as_bytes().to_vec();
        n.resize(32, 0);
        out.extend_from_slice(&n);
    }
    out
}

/// A version-8 Unreal IoStore table of contents (`.utoc`) with container `flags` (1 compressed,
/// 2 encrypted, 4 signed, 8 indexed): three chunks, four 64 KiB blocks (two Oodle, one stored, one
/// Oodle), and a directory index naming `Game/Maps/A.uasset`, `Game/Maps/A.ubulk` and
/// `Game/B.uasset` under `../../../`. `maps_sibling` is the Maps directory's next sibling
/// (`u32::MAX` for none; pointing back up makes a loop).
pub fn unreal_utoc(flags: u8, maps_sibling: u32) -> Vec<u8> {
    const NONE: u32 = u32::MAX;
    let mut dir = fstring("../../../");
    let u32s = |v: &mut Vec<u8>, xs: &[u32]| xs.iter().for_each(|x| v.extend_from_slice(&x.to_le_bytes()));
    // Directories: root, Game, Maps.
    dir.extend_from_slice(&3i32.to_le_bytes());
    u32s(&mut dir, &[NONE, 1, NONE, NONE]);
    u32s(&mut dir, &[0, 2, NONE, 2]);
    u32s(&mut dir, &[1, NONE, maps_sibling, 0]);
    // Files: A.uasset -> A.ubulk, B.uasset.
    dir.extend_from_slice(&3i32.to_le_bytes());
    u32s(&mut dir, &[2, 1, 0]);
    u32s(&mut dir, &[3, NONE, 1]);
    u32s(&mut dir, &[4, NONE, 2]);
    dir.extend_from_slice(&5i32.to_le_bytes());
    for s in ["Game", "Maps", "A.uasset", "A.ubulk", "B.uasset"] {
        dir.extend(fstring(s));
    }

    let mut t = b"-==--==--==--==-".to_vec();
    t.push(8);
    t.extend_from_slice(&[0; 3]);
    for v in [144u32, 3, 4, 12, 1, 32, 65536, dir.len() as u32, 1] {
        t.extend_from_slice(&v.to_le_bytes());
    }
    t.extend_from_slice(&7u64.to_le_bytes()); // container id
    t.extend_from_slice(&[0; 16]); // key guid
    t.push(flags);
    t.extend_from_slice(&[0; 3]);
    t.extend_from_slice(&1u32.to_le_bytes()); // one perfect hash seed
    t.extend_from_slice(&u64::MAX.to_le_bytes()); // partition size
    t.extend_from_slice(&0u32.to_le_bytes()); // none outside the perfect hash
    t.extend_from_slice(&[0; 4 + 40]);
    assert_eq!(t.len(), 144);
    t.extend_from_slice(&[0; 3 * 12]); // chunk ids
    // Chunks: 100 000 bytes at 0, 5 bytes at 131072 (block 2), 10 bytes at 196608 (block 3).
    for (o, l) in [(0u64, 100_000u64), (131_072, 5), (196_608, 10)] {
        t.extend_from_slice(&o.to_be_bytes()[3..]);
        t.extend_from_slice(&l.to_be_bytes()[3..]);
    }
    t.extend_from_slice(&0i32.to_le_bytes()); // the seed
    for (off, comp, unc) in [(0u64, 30_000u32, 65_536u32), (30_000, 20_000, 34_464), (50_000, 5, 5), (50_005, 8, 10)] {
        t.extend_from_slice(&off.to_le_bytes()[..5]);
        t.extend_from_slice(&comp.to_le_bytes()[..3]);
        t.extend_from_slice(&unc.to_le_bytes()[..3]);
        t.push(if comp == unc { 0 } else { 1 });
    }
    let mut oodle = b"Oodle".to_vec();
    oodle.resize(32, 0);
    t.extend_from_slice(&oodle);
    if flags & 4 != 0 {
        t.extend_from_slice(&20i32.to_le_bytes());
        t.extend_from_slice(&[0; 40]);
        t.extend_from_slice(&[0; 4 * 20]);
    }
    t.extend_from_slice(&dir);
    t.extend_from_slice(&[0; 3 * 33]); // chunk metas (not read)
    t
}

/// A Unity serialized file (format 22, little-endian, Windows 64-bit, no type trees) written by
/// `unity_version`, holding `objects` as (class id, bytes) with path ids 1, 2, …, and pointing at
/// one external file.
pub fn unity_serialized_file(unity_version: &str, objects: &[(i32, Vec<u8>)]) -> Vec<u8> {
    let le32 = |v: &mut Vec<u8>, x: u32| v.extend_from_slice(&x.to_le_bytes());
    let mut classes: Vec<i32> = Vec::new();
    for (class, _) in objects {
        if !classes.contains(class) {
            classes.push(*class);
        }
    }
    let mut meta = unity_version.as_bytes().to_vec();
    meta.push(0);
    le32(&mut meta, 19);
    meta.push(0); // no type trees
    le32(&mut meta, classes.len() as u32);
    for class in &classes {
        meta.extend_from_slice(&class.to_le_bytes());
        meta.push(0); // not stripped
        meta.extend_from_slice(&(if *class == 114 { 0i16 } else { -1 }).to_le_bytes());
        if *class == 114 {
            meta.extend_from_slice(&[9; 16]); // script id
        }
        meta.extend_from_slice(&[0; 16]); // type hash
    }
    le32(&mut meta, objects.len() as u32);
    let mut start = 0u64;
    for (i, (class, data)) in objects.iter().enumerate() {
        while (48 + meta.len()) % 4 != 0 {
            meta.push(0);
        }
        meta.extend_from_slice(&(i as u64 + 1).to_le_bytes());
        meta.extend_from_slice(&start.to_le_bytes());
        le32(&mut meta, data.len() as u32);
        le32(&mut meta, classes.iter().position(|c| c == class).unwrap_or(0) as u32);
        start += (data.len() as u64).div_ceil(8) * 8;
    }
    le32(&mut meta, 0); // script references
    le32(&mut meta, 1); // one external
    meta.push(0);
    meta.extend_from_slice(&[0; 16 + 4]);
    meta.extend_from_slice(b"library/unity default resources\0");
    le32(&mut meta, 0); // reference types
    meta.push(0); // user information

    let data_offset = (48 + meta.len() as u64).div_ceil(16) * 16;
    let file_size = data_offset + start;
    let mut out = Vec::new();
    out.extend_from_slice(&[0; 8]);
    out.extend_from_slice(&22u32.to_be_bytes());
    out.extend_from_slice(&[0; 4]);
    out.extend_from_slice(&[0, 0, 0, 0]); // little-endian, reserved
    out.extend_from_slice(&(meta.len() as u32).to_be_bytes());
    out.extend_from_slice(&file_size.to_be_bytes());
    out.extend_from_slice(&data_offset.to_be_bytes());
    out.extend_from_slice(&[0; 8]);
    out.extend_from_slice(&meta);
    out.resize(data_offset as usize, 0);
    for (_, data) in objects {
        out.extend_from_slice(data);
        out.resize(out.len().div_ceil(8) * 8, 0);
    }
    assert_eq!(out.len() as u64, file_size);
    out
}

/// A Unity 2022.3 serialized file ([`unity_serialized_file`]): a GameObject "Player", a Texture2D
/// "Grass", a MonoBehaviour "PlayerController" and a Transform, path ids 1-4.
pub fn unity_assets() -> Vec<u8> {
    let le32 = |v: &mut Vec<u8>, x: u32| v.extend_from_slice(&x.to_le_bytes());
    let named = |v: &mut Vec<u8>, s: &str| {
        v.extend_from_slice(&(s.len() as u32).to_le_bytes());
        v.extend_from_slice(s.as_bytes());
        while v.len() % 4 != 0 {
            v.push(0);
        }
    };
    let mut player = Vec::new();
    le32(&mut player, 1); // one component
    player.extend_from_slice(&[0; 4]);
    player.extend_from_slice(&4u64.to_le_bytes());
    le32(&mut player, 0); // layer
    named(&mut player, "Player");
    let mut grass = Vec::new();
    named(&mut grass, "Grass");
    grass.extend_from_slice(&[7; 12]);
    let mut behaviour = vec![0; 12];
    behaviour.extend_from_slice(&[1, 0, 0, 0]);
    behaviour.extend_from_slice(&[0; 12]);
    named(&mut behaviour, "PlayerController");
    unity_serialized_file("2022.3.62f1", &[(1, player), (28, grass), (114, behaviour), (4, vec![0u8; 40])])
}

/// `data` as one LZ4 block of literals only (valid LZ4, no compressor needed).
pub fn lz4_literals(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    if data.len() < 15 {
        out.push((data.len() as u8) << 4);
    } else {
        out.push(0xf0);
        let mut left = data.len() - 15;
        while left >= 255 {
            out.push(255);
            left -= 255;
        }
        out.push(left as u8);
    }
    out.extend_from_slice(data);
    out
}

/// A UnityFS bundle (format 8, Unity 2022.3, LZ4 block table, 16-byte padding): one stored data
/// block holding the serialized file `CAB-0123456789abcdef` ([`unity_assets`]) and a 5-byte `.resS`.
pub fn unity_bundle() -> Vec<u8> {
    unity_bundle_with(&unity_assets(), b"resS!")
}

/// A UnityFS bundle like [`unity_bundle`] holding `assets` as `CAB-0123456789abcdef` and `ress` as
/// `CAB-0123456789abcdef.resS`.
pub fn unity_bundle_with(assets: &[u8], ress: &[u8]) -> Vec<u8> {
    unity_bundle_files(&[("CAB-0123456789abcdef", assets, true), ("CAB-0123456789abcdef.resS", ress, false)])
}

/// A UnityFS bundle like [`unity_bundle`] holding `files`: `(path, bytes, serialized)`.
pub fn unity_bundle_files(files: &[(&str, &[u8], bool)]) -> Vec<u8> {
    let data: Vec<u8> = files.iter().flat_map(|(_, bytes, _)| bytes.iter().copied()).collect();
    let mut table = vec![0u8; 16]; // the data's hash
    table.extend_from_slice(&1i32.to_be_bytes());
    table.extend_from_slice(&(data.len() as u32).to_be_bytes());
    table.extend_from_slice(&(data.len() as u32).to_be_bytes());
    table.extend_from_slice(&0u16.to_be_bytes()); // stored
    table.extend_from_slice(&(files.len() as i32).to_be_bytes());
    let mut offset = 0u64;
    for (path, bytes, serialized) in files {
        table.extend_from_slice(&offset.to_be_bytes());
        table.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
        table.extend_from_slice(&if *serialized { 4u32 } else { 0 }.to_be_bytes());
        table.extend_from_slice(path.as_bytes());
        table.push(0);
        offset += bytes.len() as u64;
    }
    let packed = lz4_literals(&table);
    let mut out = b"UnityFS\0".to_vec();
    out.extend_from_slice(&8u32.to_be_bytes());
    out.extend_from_slice(b"5.x.x\0");
    out.extend_from_slice(b"2022.3.62f1\0");
    let size_at = out.len();
    out.extend_from_slice(&0u64.to_be_bytes());
    out.extend_from_slice(&(packed.len() as u32).to_be_bytes());
    out.extend_from_slice(&(table.len() as u32).to_be_bytes());
    out.extend_from_slice(&(2u32 | 0x40 | 0x200).to_be_bytes()); // LZ4 table, combined, padded data
    out.resize(out.len().div_ceil(16) * 16, 0);
    out.extend_from_slice(&packed);
    out.resize(out.len().div_ceil(16) * 16, 0);
    out.extend_from_slice(&data);
    let total = out.len() as u64;
    out[size_at..size_at + 8].copy_from_slice(&total.to_be_bytes());
    out
}

/// A Unity Texture2D object's bytes (little-endian) as `unity_version` writes it, `width`×`height`
/// in pixel `format`, with its pixels `inline` or streamed from `(path, offset, size)`.
pub fn unity_texture2d(
    unity_version: &str,
    name: &str,
    width: i32,
    height: i32,
    format: i32,
    inline: Option<&[u8]>,
    stream: Option<(&str, u64, u32)>,
) -> Vec<u8> {
    let mut parts = unity_version.split('.').map(|p| p.parse::<u32>().unwrap_or(0));
    let v = (parts.next().unwrap_or(0), parts.next().unwrap_or(0));
    let at = |major: u32, minor: u32| v >= (major, minor);
    let mut out = Vec::new();
    let align = |out: &mut Vec<u8>| out.resize(out.len().div_ceil(4) * 4, 0);
    let int = |out: &mut Vec<u8>, x: i32| out.extend_from_slice(&x.to_le_bytes());
    let string = |out: &mut Vec<u8>, s: &str| {
        out.extend_from_slice(&(s.len() as i32).to_le_bytes());
        out.extend_from_slice(s.as_bytes());
        out.resize(out.len().div_ceil(4) * 4, 0);
    };
    string(&mut out, name);
    if !at(6000, 0) {
        int(&mut out, 4); // fallback format
    }
    out.push(0); // downscale fallback
    if at(2020, 2) {
        out.push(1); // alpha optional
    }
    align(&mut out);
    let pixels = inline.map_or_else(|| stream.map_or(0, |s| s.2 as i32), |d| d.len() as i32);
    for x in [width, height, pixels] {
        int(&mut out, x);
    }
    if at(2020, 1) {
        int(&mut out, 0); // mips stripped
    }
    int(&mut out, format);
    int(&mut out, 1); // mip count
    out.push(1); // readable
    for flag in [at(2020, 1), at(2019, 3), at(2018, 2)] {
        if flag {
            out.push(0);
        }
    }
    align(&mut out);
    if at(2022, 2) {
        string(&mut out, ""); // mipmap limit group
        int(&mut out, 0);
    }
    if at(2018, 2) {
        int(&mut out, -92); // streaming priority (it can be negative)
    }
    for x in [1, 2, 1, 1, 0, 1, 1, 1, 6, 1] {
        int(&mut out, x); // images, dimension, sampling settings, lightmap format, colour space
    }
    if at(2020, 2) {
        int(&mut out, 0); // platform blob
    }
    let data = inline.unwrap_or_default();
    int(&mut out, data.len() as i32);
    out.extend_from_slice(data);
    align(&mut out);
    let (path, offset, size) = stream.unwrap_or(("", 0, 0));
    if at(2020, 1) {
        out.extend_from_slice(&offset.to_le_bytes());
    } else {
        out.extend_from_slice(&(offset as u32).to_le_bytes());
    }
    out.extend_from_slice(&size.to_le_bytes());
    string(&mut out, path);
    out
}

/// A Unity AudioClip object's bytes (little-endian) as `unity_version` (5.0 or later) writes it:
/// `channels` at `frequency` Hz, `seconds` long, in compression format `compression`, stored at
/// `(path, offset, size)`.
pub fn unity_audioclip(unity_version: &str, name: &str, channels: i32, frequency: i32, seconds: f32, compression: i32, stream: (&str, u64, u64)) -> Vec<u8> {
    let major = unity_version.split('.').next().and_then(|p| p.parse::<u32>().ok()).unwrap_or(0);
    let mut out = Vec::new();
    let string = |out: &mut Vec<u8>, s: &str| {
        out.extend_from_slice(&(s.len() as i32).to_le_bytes());
        out.extend_from_slice(s.as_bytes());
        out.resize(out.len().div_ceil(4) * 4, 0);
    };
    string(&mut out, name);
    for x in [1, channels, frequency, 16] {
        out.extend_from_slice(&x.to_le_bytes()); // load type, channels, frequency, bits per sample
    }
    out.extend_from_slice(&seconds.to_le_bytes());
    out.push(0); // tracker format
    if major >= 2017 {
        out.push(0); // ambisonic
    }
    out.resize(out.len().div_ceil(4) * 4, 0);
    out.extend_from_slice(&0i32.to_le_bytes()); // subsound index
    out.extend_from_slice(&[1, 0, 0]); // preload, load in background, legacy 3D
    out.resize(out.len().div_ceil(4) * 4, 0);
    string(&mut out, stream.0);
    out.extend_from_slice(&stream.1.to_le_bytes());
    out.extend_from_slice(&stream.2.to_le_bytes());
    out.extend_from_slice(&compression.to_le_bytes());
    out
}

/// An FSB5 bank (version 1) in `codec` holding one sample per `(rate index, channels, frames,
/// data)`: mono or stereo in the header, other counts in a channels chunk. Each sample's data is
/// padded to 32 bytes, as FMOD writes it.
pub fn fsb5_bank(codec: u32, samples: &[(u64, u8, u64, &[u8])]) -> Vec<u8> {
    let mut headers = Vec::new();
    let mut data = Vec::new();
    for (rate, channels, frames, bytes) in samples {
        let chunk = *channels > 2;
        let raw = u64::from(chunk) | rate << 1 | u64::from(*channels == 2) << 5 | (data.len() as u64 / 16) << 6 | frames << 34;
        headers.extend_from_slice(&raw.to_le_bytes());
        if chunk {
            headers.extend_from_slice(&(1u32 << 1 | 1 << 25).to_le_bytes()); // one byte: the channel count
            headers.push(*channels);
        }
        data.extend_from_slice(bytes);
        data.resize(data.len().div_ceil(32) * 32, 0);
    }
    let mut out = b"FSB5".to_vec();
    for x in [1, samples.len() as u32, headers.len() as u32, 0, data.len() as u32, codec] {
        out.extend_from_slice(&x.to_le_bytes());
    }
    out.extend_from_slice(&[0; 32]);
    out.extend_from_slice(&headers);
    out.extend_from_slice(&data);
    out
}

/// A cooked Unreal 4.27 texture package (`.uasset`, `.uexp`) named `name` in `pixel_format`: one
/// Texture2D export with tagged properties, its first mip optionally in the `.ubulk`
/// (`(width, height, length)` at offset 0), then a `width`×`height` mip with `pixels` inline.
pub fn unreal_texture_package(name: &str, pixel_format: &str, width: i32, height: i32, pixels: &[u8], ubulk: Option<(i32, i32, i32)>) -> (Vec<u8>, Vec<u8>) {
    let names = [
        "None",
        "Texture2D",
        "/Script/Engine",
        "Class",
        "ImportedSize",
        "StructProperty",
        "IntPoint",
        "LODBias",
        "IntProperty",
        "LODGroup",
        "ByteProperty",
        "TextureGroup",
        "TEXTUREGROUP_UI",
        pixel_format,
        name,
    ];
    let idx = |n: &str| names.iter().position(|x| *x == n).unwrap_or(0) as i32;
    let i32s = |v: &mut Vec<u8>, xs: &[i32]| xs.iter().for_each(|x| v.extend_from_slice(&x.to_le_bytes()));
    let fname = |v: &mut Vec<u8>, n: &str| i32s(v, &[idx(n), 0]);
    let fstring = |v: &mut Vec<u8>, s: &str| {
        v.extend_from_slice(&((s.len() + 1) as i32).to_le_bytes());
        v.extend_from_slice(s.as_bytes());
        v.push(0);
    };

    // The export's data: properties, then the cooked platform data.
    let mut d = Vec::new();
    fname(&mut d, "ImportedSize");
    fname(&mut d, "StructProperty");
    i32s(&mut d, &[8, 0]);
    fname(&mut d, "IntPoint");
    d.extend_from_slice(&[0; 16]);
    d.push(0);
    i32s(&mut d, &[width, height]);
    fname(&mut d, "LODBias");
    fname(&mut d, "IntProperty");
    i32s(&mut d, &[4, 0]);
    d.push(0);
    i32s(&mut d, &[0]);
    fname(&mut d, "LODGroup");
    fname(&mut d, "ByteProperty");
    i32s(&mut d, &[8, 0]);
    fname(&mut d, "TextureGroup");
    d.push(0);
    fname(&mut d, "TEXTUREGROUP_UI");
    fname(&mut d, "None");
    i32s(&mut d, &[0]); // no guid
    d.extend_from_slice(&[1, 0, 1, 0]); // strip flags
    i32s(&mut d, &[1]); // cooked
    fname(&mut d, pixel_format);
    d.extend_from_slice(&0i64.to_le_bytes()); // skip offset
    let (full_w, full_h) = ubulk.map_or((width, height), |b| (b.0, b.1));
    i32s(&mut d, &[full_w, full_h, 1]);
    fstring(&mut d, pixel_format);
    i32s(&mut d, &[0, 1 + i32::from(ubulk.is_some())]);
    if let Some((w, h, len)) = ubulk {
        i32s(&mut d, &[1, 0x10501, len, len]);
        d.extend_from_slice(&0i64.to_le_bytes());
        i32s(&mut d, &[w, h, 1]);
    }
    i32s(&mut d, &[1, 0x48, pixels.len() as i32, pixels.len() as i32]);
    d.extend_from_slice(&0i64.to_le_bytes());
    d.extend_from_slice(pixels);
    i32s(&mut d, &[width, height, 1]);
    i32s(&mut d, &[0]); // not virtual
    fname(&mut d, "None");

    unreal_package(&names, "Texture2D", name, d)
}

/// A cooked Unreal 4.27 package's `.uasset` and `.uexp`: the name table `names` (holding "None",
/// `class`, "/Script/Engine", "Class" and `name`), one import (the class) and one export `name` whose
/// data `d` is the `.uexp` (ending with the package tag).
fn unreal_package(names: &[&str], class: &str, name: &str, mut d: Vec<u8>) -> (Vec<u8>, Vec<u8>) {
    let idx = |n: &str| names.iter().position(|x| *x == n).unwrap_or(0) as i32;
    let i32s = |v: &mut Vec<u8>, xs: &[i32]| xs.iter().for_each(|x| v.extend_from_slice(&x.to_le_bytes()));
    let fname = |v: &mut Vec<u8>, n: &str| i32s(v, &[idx(n), 0]);
    let summary_len = 4 * 6 + 4 + (4 + 5) + 4 + 4 * 2 + 8 + 4 * 2 + 4 * 2 + 4 * 2;
    let mut name_table = Vec::new();
    for n in names {
        name_table.extend_from_slice(&fstring(n));
        name_table.extend_from_slice(&[0; 4]);
    }
    let name_offset = summary_len as i32;
    let import_offset = name_offset + name_table.len() as i32;
    let export_offset = import_offset + 28;
    let header_size = export_offset + 104;
    let mut u = Vec::new();
    u.extend_from_slice(&0x9E2A_83C1u32.to_le_bytes());
    i32s(&mut u, &[-7, 0, 0, 0, 0, header_size]);
    u.extend_from_slice(&fstring("None"));
    u.extend_from_slice(&0x8000_0000u32.to_le_bytes());
    i32s(&mut u, &[names.len() as i32, name_offset, 0, 0, 1, export_offset, 1, import_offset, 0, 0]);
    assert_eq!(u.len(), summary_len);
    u.extend_from_slice(&name_table);
    fname(&mut u, "/Script/Engine");
    fname(&mut u, "Class");
    i32s(&mut u, &[0]);
    fname(&mut u, class);
    i32s(&mut u, &[-1, 0, 0, 0]);
    fname(&mut u, name);
    i32s(&mut u, &[0]);
    u.extend_from_slice(&(d.len() as i64).to_le_bytes());
    u.extend_from_slice(&i64::from(header_size).to_le_bytes());
    u.extend_from_slice(&[0; 60]);
    assert_eq!(u.len(), header_size as usize);
    d.extend_from_slice(&0x9E2A_83C1u32.to_le_bytes());
    (u, d)
}

/// A cooked Unreal 4.27 sound package (`.uasset`, `.uexp`) named `name`: one SoundWave export with
/// tagged properties, then fields the sound reader steps over (a cooked flag, a count and the name
/// `format`), a bulk-data record holding `sound` inline or, with `in_ubulk`, pointing at offset 0
/// of the `.ubulk` (the caller writes `sound` there), and a guid.
pub fn unreal_sound_package(name: &str, format: &str, sound: &[u8], in_ubulk: bool) -> (Vec<u8>, Vec<u8>) {
    let names = ["None", "SoundWave", "/Script/Engine", "Class", "Duration", "FloatProperty", "bLooping", "BoolProperty", format, name];
    let idx = |n: &str| names.iter().position(|x| *x == n).unwrap_or(0) as i32;
    let i32s = |v: &mut Vec<u8>, xs: &[i32]| xs.iter().for_each(|x| v.extend_from_slice(&x.to_le_bytes()));
    let fname = |v: &mut Vec<u8>, n: &str| i32s(v, &[idx(n), 0]);
    let mut d = Vec::new();
    fname(&mut d, "Duration");
    fname(&mut d, "FloatProperty");
    i32s(&mut d, &[4, 0]);
    d.push(0);
    d.extend_from_slice(&0.5f32.to_le_bytes());
    fname(&mut d, "bLooping");
    fname(&mut d, "BoolProperty");
    i32s(&mut d, &[0, 0]);
    d.extend_from_slice(&[1, 0]);
    fname(&mut d, "None");
    i32s(&mut d, &[0]); // no guid
    i32s(&mut d, &[1, 1]);
    fname(&mut d, format);
    let len = sound.len() as i32;
    if in_ubulk {
        i32s(&mut d, &[0x10501, len, len]);
        d.extend_from_slice(&0i64.to_le_bytes());
    } else {
        i32s(&mut d, &[0x48, len, len]);
        d.extend_from_slice(&0i64.to_le_bytes());
        d.extend_from_slice(sound);
    }
    d.extend_from_slice(&[7; 16]);
    unreal_package(&names, "SoundWave", name, d)
}

/// A WAV file: one `fmt ` chunk (`format_tag`, `channels` at `rate` Hz, 16 bits) and `data`.
pub fn wav_file(format_tag: u16, channels: u16, rate: u32, data: &[u8]) -> Vec<u8> {
    let mut v = b"RIFF".to_vec();
    v.extend_from_slice(&(4 + 8 + 16 + 8 + data.len() as u32).to_le_bytes());
    v.extend_from_slice(b"WAVEfmt ");
    v.extend_from_slice(&16u32.to_le_bytes());
    v.extend_from_slice(&format_tag.to_le_bytes());
    v.extend_from_slice(&channels.to_le_bytes());
    v.extend_from_slice(&rate.to_le_bytes());
    v.extend_from_slice(&(rate * u32::from(channels) * 2).to_le_bytes());
    v.extend_from_slice(&(channels * 2).to_le_bytes());
    v.extend_from_slice(&16u16.to_le_bytes());
    v.extend_from_slice(b"data");
    v.extend_from_slice(&(data.len() as u32).to_le_bytes());
    v.extend_from_slice(data);
    v
}

/// An Ogg stream of `pages` pages (CRCs left zero): the first holds an identification packet
/// starting with `magic` (`\x01vorbis` or `OpusHead`) for `channels` at `rate` Hz, the others 10
/// bytes each, the last marked end of stream.
pub fn ogg_file(magic: &[u8], channels: u8, rate: u32, pages: u32) -> Vec<u8> {
    let mut id = magic.to_vec();
    if magic == b"OpusHead" {
        id.extend_from_slice(&[1, channels, 0, 0]);
    } else {
        id.extend_from_slice(&[0, 0, 0, 0, channels]);
    }
    id.extend_from_slice(&rate.to_le_bytes());
    id.extend_from_slice(&[0; 4]);
    let mut v = Vec::new();
    for page in 0..pages {
        let body = if page == 0 { id.clone() } else { vec![page as u8; 10] };
        let flags = if page == 0 {
            2
        } else if page + 1 == pages {
            4
        } else {
            0
        };
        v.extend_from_slice(b"OggS\0");
        v.push(flags);
        v.extend_from_slice(&u64::from(page).to_le_bytes());
        v.extend_from_slice(&1u32.to_le_bytes());
        v.extend_from_slice(&page.to_le_bytes());
        v.extend_from_slice(&[0; 4]);
        v.push(1);
        v.push(body.len() as u8);
        v.extend_from_slice(&body);
    }
    v
}

/// One file of a test Godot pack.
pub struct GodotFile<'a> {
    pub path: &'a str,
    pub data: &'a [u8],
    /// Raw file flags (format 2 and later).
    pub flags: u32,
    pub md5: [u8; 16],
}

/// A Godot pack on its own, as written by Godot 3.5.3 (format 1), 4.4.1 (2) or 4.6.1 (3).
pub fn godot_pck(format: u32, pack_flags: u32, files: &[GodotFile<'_>]) -> Vec<u8> {
    godot_pck_at(format, pack_flags, 0, files)
}

/// [`godot_pck`] for a pack that will sit `start` bytes into its file: format 1's offsets count
/// from the file's start.
pub fn godot_pck_at(format: u32, pack_flags: u32, start: u64, files: &[GodotFile<'_>]) -> Vec<u8> {
    let word = |v: &mut Vec<u8>, n: u32| v.extend_from_slice(&n.to_le_bytes());
    let header_size: u64 = match format {
        1 => 84,
        2 => 96,
        _ => 104,
    };
    let table_size: u64 = files.iter().map(|f| 4 + (f.path.len().div_ceil(4) * 4) as u64 + 32 + u64::from(format >= 2) * 4).sum::<u64>() + 4;
    // Format 3 keeps its table after the files; the others before them.
    let data_start = if format >= 3 { header_size } else { header_size + table_size };
    let mut table = Vec::new();
    word(&mut table, files.len() as u32);
    let mut rel = 0u64;
    for f in files {
        let pad = f.path.len().div_ceil(4) * 4;
        word(&mut table, pad as u32);
        table.extend_from_slice(f.path.as_bytes());
        table.resize(table.len() + pad - f.path.len(), 0);
        let offset = if format == 1 { start + data_start + rel } else { rel };
        table.extend_from_slice(&offset.to_le_bytes());
        table.extend_from_slice(&(f.data.len() as u64).to_le_bytes());
        table.extend_from_slice(&f.md5);
        if format >= 2 {
            word(&mut table, f.flags);
        }
        rel += f.data.len() as u64;
    }
    let mut out = b"GDPC".to_vec();
    word(&mut out, format);
    let version: [u32; 3] = match format {
        1 => [3, 5, 3],
        2 => [4, 4, 1],
        _ => [4, 6, 1],
    };
    version.iter().for_each(|n| word(&mut out, *n));
    if format >= 2 {
        word(&mut out, pack_flags);
        out.extend_from_slice(&data_start.to_le_bytes());
    }
    if format >= 3 {
        out.extend_from_slice(&(data_start + rel).to_le_bytes());
    }
    out.resize(header_size as usize, 0);
    if format < 3 {
        out.extend_from_slice(&table);
    }
    files.iter().for_each(|f| out.extend_from_slice(f.data));
    if format >= 3 {
        out.extend_from_slice(&table);
    }
    out
}

/// A program carrying a pack: its bytes, the pack, the pack's size and `GDPC`.
pub fn godot_embedded(program: &[u8], pack: &[u8]) -> Vec<u8> {
    let mut out = program.to_vec();
    out.extend_from_slice(pack);
    out.extend_from_slice(&(pack.len() as u64).to_le_bytes());
    out.extend_from_slice(b"GDPC");
    out
}

/// The shape of a test IL2CPP metadata file.
pub struct Il2cppSample {
    pub version: i32,
    /// 256 or 264; 380 for version 39, which also takes its other shapes from the version.
    pub header_size: u32,
    /// 88 from version 27 on; 92 for later 24.x files; 82 for version 39.
    pub type_size: usize,
    /// 32, or 36 with a return-parameter token.
    pub method_size: usize,
}

/// A `global-metadata.dat` with two images (mscorlib.dll: `<Module>`; Assembly-CSharp.dll:
/// Game.Enemy, Game.Player), four methods (Enemy.Update; Player..ctor, Player.Update,
/// Player.TakeDamage), seven fields and three string literals ("Hello, player", "Game over", "").
pub fn il2cpp_metadata(s: &Il2cppSample) -> Vec<u8> {
    if s.version == 39 {
        return il2cpp_metadata_39(s);
    }
    let mut strings = Vec::new();
    let mut name = |text: &str| {
        let at = strings.len() as u32;
        strings.extend_from_slice(text.as_bytes());
        strings.push(0);
        at
    };
    let empty = name("");
    let images_named = [name("mscorlib.dll"), name("Assembly-CSharp.dll")];
    let game = name("Game");
    let types_named = [(name("<Module>"), empty), (name("Enemy"), game), (name("Player"), game)];
    let methods_named = [name("Update"), name(".ctor"), name("Update"), name("TakeDamage")];
    let param_name = name("T");

    let put = |rec: &mut [u8], at: usize, v: u32| rec[at..at + 4].copy_from_slice(&v.to_le_bytes());
    let put16 = |rec: &mut [u8], at: usize, v: u16| rec[at..at + 2].copy_from_slice(&v.to_le_bytes());

    let (mut literals, mut literal_data) = (Vec::new(), Vec::new());
    for text in ["Hello, player", "Game over", ""] {
        literals.extend_from_slice(&(text.len() as u32).to_le_bytes());
        literals.extend_from_slice(&(literal_data.len() as u32).to_le_bytes());
        literal_data.extend_from_slice(text.as_bytes());
    }

    // Offsets in a method record: the token and what follows move on by a return-parameter token.
    let shift = s.method_size - 32;
    let mut methods = Vec::new();
    for (i, (named, owner, params, flags)) in [(0usize, 1u32, 0u16, 0x81u16), (1, 2, 0, 0x1886), (2, 2, 0, 0x81), (3, 2, 2, 0x86)].iter().enumerate() {
        let mut rec = vec![0u8; s.method_size];
        put(&mut rec, 0, methods_named[*named]);
        put(&mut rec, 4, *owner);
        // Return type: table entry 4 (a structure) for Player..ctor, entry 0 (int) for the rest;
        // parameters start at record 0 (Player.TakeDamage takes two).
        put(&mut rec, 8, if i == 1 { 4 } else { 0 });
        put(&mut rec, 20 + shift, 0x0600_0001 + i as u32);
        put16(&mut rec, 24 + shift, *flags);
        put16(&mut rec, 30 + shift, *params);
        methods.extend_from_slice(&rec);
    }
    // Parameters (name, token, type table entry): an int and a string.
    let mut parameters = Vec::new();
    for ty in [0u32, 1] {
        parameters.extend_from_slice(&[0u8; 8]);
        parameters.extend_from_slice(&ty.to_le_bytes());
    }

    // Offsets in a type record: a later 24.x type also has its by-reference type index.
    let older = usize::from(s.type_size == 92) * 4;
    let mut types = Vec::new();
    for (i, (start, count, fields, flags)) in [(-1i32, 0u16, 0u16, 0u32), (0, 1, 2, 1), (1, 3, 5, 0x0010_0001)].iter().enumerate() {
        let mut rec = vec![0u8; s.type_size];
        put(&mut rec, 0, types_named[i].0);
        put(&mut rec, 4, types_named[i].1);
        put(&mut rec, 28 + older, *flags);
        put(&mut rec, 36 + older, *start as u32);
        put16(&mut rec, 64 + older, *count);
        put16(&mut rec, 68 + older, *fields);
        put(&mut rec, 84 + older, 0x0200_0001 + i as u32);
        // Its by-value type table entry and element type: Enemy is a structure, entry 4.
        if i == 1 {
            put(&mut rec, 8, 4);
            put(&mut rec, 24, 4);
        }
        types.extend_from_slice(&rec);
    }

    let mut images = Vec::new();
    for (i, (start, count)) in [(0u32, 1u32), (1, 2)].iter().enumerate() {
        let mut rec = vec![0u8; 40];
        put(&mut rec, 0, images_named[i]);
        put(&mut rec, 4, i as u32);
        put(&mut rec, 8, *start);
        put(&mut rec, 12, *count);
        put(&mut rec, 24, u32::MAX);
        put(&mut rec, 28, 0x2000_0000 + i as u32);
        images.extend_from_slice(&rec);
    }
    let assemblies = vec![0u8; 136];
    // One generic container (owned by type 2, Player, with one parameter) and its parameter "T".
    let mut containers = Vec::new();
    for v in [2i32, 1, 0, 0] {
        containers.extend_from_slice(&v.to_le_bytes());
    }
    let mut generic_params = vec![0u8; 16];
    put(&mut generic_params, 4, param_name);

    // The header's sections, in its order; those not read here stay empty.
    let parts: [(usize, &[u8]); 10] = [
        (0, &literals),
        (1, &literal_data),
        (2, &strings),
        (5, &methods),
        (10, &parameters),
        (12, &generic_params),
        (14, &containers),
        (19, &types),
        (20, &images),
        (21, &assemblies),
    ];
    let mut out = vec![0u8; s.header_size as usize];
    out[0..4].copy_from_slice(&0xFAB1_1BAFu32.to_le_bytes());
    out[4..8].copy_from_slice(&s.version.to_le_bytes());
    for i in 0..22 {
        let at = 8 + i * 8;
        match parts.iter().find(|(which, _)| *which == i) {
            Some((_, bytes)) => {
                let offset = out.len() as u32;
                out[at..at + 4].copy_from_slice(&offset.to_le_bytes());
                out[at + 4..at + 8].copy_from_slice(&(bytes.len() as u32).to_le_bytes());
                out.extend_from_slice(bytes);
            }
            None => {
                let offset = out.len() as u32;
                out[at..at + 4].copy_from_slice(&offset.to_le_bytes());
            }
        }
    }
    out
}

/// [`il2cpp_metadata`] in version 39's shape: a 31-section header that also counts each section's
/// records, literals found by their start offsets, and two-byte type indexes.
fn il2cpp_metadata_39(s: &Il2cppSample) -> Vec<u8> {
    let mut strings = Vec::new();
    let mut name = |text: &str| {
        let at = strings.len() as u32;
        strings.extend_from_slice(text.as_bytes());
        strings.push(0);
        at
    };
    let empty = name("");
    let images_named = [name("mscorlib.dll"), name("Assembly-CSharp.dll")];
    let game = name("Game");
    let types_named = [(name("<Module>"), empty), (name("Enemy"), game), (name("Player"), game)];
    let methods_named = [name("Update"), name(".ctor"), name("Update"), name("TakeDamage")];
    let param_name = name("T");

    let put = |rec: &mut [u8], at: usize, v: u32| rec[at..at + 4].copy_from_slice(&v.to_le_bytes());
    let put16 = |rec: &mut [u8], at: usize, v: u16| rec[at..at + 2].copy_from_slice(&v.to_le_bytes());

    // Each literal runs from its start to the next; the last start is where the data ends.
    let (mut literals, mut literal_data) = (Vec::new(), Vec::new());
    for text in ["Hello, player", "Game over", ""] {
        literals.extend_from_slice(&(literal_data.len() as u32).to_le_bytes());
        literal_data.extend_from_slice(text.as_bytes());
    }
    literals.extend_from_slice(&(literal_data.len() as u32).to_le_bytes());

    // The declaring type is a two-byte index. A 30-byte method (the shorter version 39 row) also has
    // a two-byte return type, which moves the later fields back by two; a 76-byte type has its
    // first three type indexes in two bytes, which moves its later fields back by six.
    let back = 32 - s.method_size;
    let tback = 82 - s.type_size;
    let mut methods = Vec::new();
    for (i, (named, owner, params, flags)) in [(0usize, 1u16, 0u16, 0x81u16), (1, 2, 0, 0x1886), (2, 2, 0, 0x81), (3, 2, 2, 0x86)].iter().enumerate() {
        let mut rec = vec![0u8; s.method_size];
        put(&mut rec, 0, methods_named[*named]);
        put16(&mut rec, 4, *owner);
        put(&mut rec, 20 - back, 0x0600_0001 + i as u32);
        put16(&mut rec, 24 - back, *flags);
        put16(&mut rec, 30 - back, *params);
        methods.extend_from_slice(&rec);
    }

    let mut types = Vec::new();
    for (i, (start, count, fields, flags)) in [(-1i32, 0u16, 0u16, 0u32), (0, 1, 2, 1), (1, 3, 5, 0x0010_0001)].iter().enumerate() {
        let mut rec = vec![0u8; s.type_size];
        put(&mut rec, 0, types_named[i].0);
        put(&mut rec, 4, types_named[i].1);
        put(&mut rec, 22 - tback, *flags);
        put(&mut rec, 30 - tback, *start as u32);
        put16(&mut rec, 58 - tback, *count);
        put16(&mut rec, 62 - tback, *fields);
        put(&mut rec, 78 - tback, 0x0200_0001 + i as u32);
        types.extend_from_slice(&rec);
    }

    let mut images = Vec::new();
    for (i, (start, count)) in [(0u16, 1u16), (1, 2)].iter().enumerate() {
        let mut rec = vec![0u8; 36];
        put(&mut rec, 0, images_named[i]);
        put(&mut rec, 4, i as u32);
        put16(&mut rec, 8, *start);
        put16(&mut rec, 10, *count);
        images.extend_from_slice(&rec);
    }
    let assemblies = vec![0u8; 2 * 68];
    // One generic container (owned by type 2, Player, with one parameter) and its parameter "T", in
    // the measured 14-byte record: owner (2 bytes), name (4), constraints start and count, position,
    // flags (2 each).
    let mut containers = Vec::new();
    for v in [2i32, 1, 0, 0] {
        containers.extend_from_slice(&v.to_le_bytes());
    }
    let mut generic_params = vec![0u8; 14];
    generic_params[2..6].copy_from_slice(&param_name.to_le_bytes());

    // (section, bytes, record size); those not read here stay empty.
    let parts: [(usize, &[u8], usize); 9] = [
        (0, &literals, 4),
        (1, &literal_data, 1),
        (2, &strings, 1),
        (5, &methods, s.method_size),
        (12, &generic_params, 14),
        (14, &containers, 16),
        (19, &types, s.type_size),
        (20, &images, 36),
        (21, &assemblies, 68),
    ];
    let mut out = vec![0u8; s.header_size as usize];
    out[0..4].copy_from_slice(&0xFAB1_1BAFu32.to_le_bytes());
    out[4..8].copy_from_slice(&s.version.to_le_bytes());
    for i in 0..31 {
        let at = 8 + i * 12;
        let offset = out.len() as u32;
        out[at..at + 4].copy_from_slice(&offset.to_le_bytes());
        if let Some((_, bytes, record)) = parts.iter().find(|(which, _, _)| *which == i) {
            out[at + 4..at + 8].copy_from_slice(&(bytes.len() as u32).to_le_bytes());
            out[at + 8..at + 12].copy_from_slice(&((bytes.len() / record) as u32).to_le_bytes());
            out.extend_from_slice(bytes);
        }
    }
    out
}

/// A 512×512 texture as Unity's crunch fork writes it, with ten mips: DXT1 blocks (`dxt5` false)
/// or DXT5 blocks. These are `resources/tests/textures/UNITYCRUNCH_DXT1.crn` and
/// `UNITYCRUNCH_DXT5.crn` from https://github.com/UniversalGameExtraction/texture2ddecoder at
/// commit 551fcbfbe86c05424ccc2ff942525c0ec7171d65 (added in its PR #1), MIT OR Apache-2.0,
/// downloaded unchanged; recorded in ATTRIBUTION.md. The picture is Ferris the Rustacean
/// (https://rustacean.net, CC0 by Karen Rustad Tölva) on a transparent background.
pub fn unity_crunched_512(dxt5: bool) -> &'static [u8] {
    if dxt5 { include_bytes!("../fixtures/unity_crunch/dxt5.crn") } else { include_bytes!("../fixtures/unity_crunch/dxt1.crn") }
}

/// A GameCube/Wii `.dol` of 0x240 bytes: one text section (0x100 bytes at 0x80003100, the entry at its
/// start) and one data section (0x40 bytes at 0x80100000), plus 0x2000 bytes of bss.
pub fn dol_image() -> Vec<u8> {
    let mut v = vec![0u8; 0x100];
    let mut put = |at: usize, x: u32| v[at..at + 4].copy_from_slice(&x.to_be_bytes());
    put(0, 0x100);
    put(7 * 4, 0x200);
    put(0x48, 0x8000_3100);
    put(0x48 + 7 * 4, 0x8010_0000);
    put(0x90, 0x100);
    put(0x90 + 7 * 4, 0x40);
    put(0xd8, 0x8010_1000);
    put(0xdc, 0x2000);
    put(0xe0, 0x8000_3100);
    v.extend([0x60u8; 0x100]);
    v.extend([0x11u8; 0x40]);
    v
}

/// What the third generic instance of a test program takes as its type argument.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum GenericArgument {
    /// An array of strings.
    #[default]
    Array,
    /// A generic class that is itself an instance: `Game.Player` with one `int` argument.
    Nested,
    /// A generic class whose own argument is that same class: an argument list that never ends.
    Cyclic,
}

/// The shape of a test IL2CPP program ([`il2cpp_elf`]).
#[derive(Debug, Clone)]
pub struct Il2cppProgramSample {
    /// What the third generic instance's type argument is.
    pub generic_argument: GenericArgument,
    /// Also write a metadata registration with generic instances.
    pub generic: bool,
    /// Code registration with the extra generic-adjustor pointer (the later layout).
    pub adjustor: bool,
    /// Store the module table's pointer as an ELF relative relocation (zero in the file).
    pub relocated: bool,
    /// The two modules' names, in the order of the metadata's images.
    pub module_names: [&'static str; 2],
    /// The code registration of version 39: two more words between the generic method pointers and
    /// the module table, so the generic method pointers sit 0x68 before the module count. Always
    /// with the adjustor word.
    pub later_registration: bool,
    /// ELF only: list every pointer word in a packed relative relocation (`SHT_RELR`) table; the
    /// words keep their values in place, as such linkers store them.
    pub packed: bool,
    /// Mach-O only: the module table's pointer is a bind (an import), not a rebase.
    pub bind_module_table: bool,
}

impl Default for Il2cppProgramSample {
    fn default() -> Self {
        Il2cppProgramSample {
            generic_argument: GenericArgument::Array,
            generic: true,
            adjustor: true,
            relocated: false,
            module_names: ["mscorlib.dll", "Assembly-CSharp.dll"],
            later_registration: false,
            packed: false,
            bind_module_table: false,
        }
    }
}

/// A test program and the addresses it holds.
#[derive(Debug, Clone)]
pub struct Il2cppProgram {
    pub bytes: Vec<u8>,
    /// Native address of Enemy.Update (metadata method 0), and of Player..ctor and
    /// Player.TakeDamage (1 and 3), which share one. Player.Update (2) has no body.
    pub first: u64,
    pub shared: u64,
    /// Generic instance addresses: 0 and 2 are at these; 1 has no body.
    pub generic_first: u64,
    pub generic_second: u64,
}

/// Little builder for a block of 8-byte-aligned words at a known address.
struct Words {
    base: u64,
    bytes: Vec<u8>,
}

impl Words {
    fn here(&self) -> u64 {
        self.base + self.bytes.len() as u64
    }

    fn q(&mut self, v: u64) -> u64 {
        let at = self.here();
        self.bytes.extend_from_slice(&v.to_le_bytes());
        at
    }

    fn d(&mut self, v: u32) {
        self.bytes.extend_from_slice(&v.to_le_bytes());
    }

    fn pad(&mut self) {
        while !self.bytes.len().is_multiple_of(8) {
            self.bytes.push(0);
        }
    }

    fn text(&mut self, s: &str) -> u64 {
        let at = self.here();
        self.bytes.extend_from_slice(s.as_bytes());
        self.bytes.push(0);
        self.pad();
        at
    }
}

/// What [`il2cpp_data`] builds: the data section's bytes and where things are in it.
struct Il2cppData {
    bytes: Vec<u8>,
    /// Address of the module pointer array, and of the word that points at it.
    array: u64,
    table_word: u64,
    first: u64,
    shared: u64,
    generic_first: u64,
    generic_second: u64,
}

/// The data section of a test IL2CPP program placed at `base + data` (code at `base + text`): two
/// modules (mscorlib.dll with no methods, Assembly-CSharp.dll with four method addresses, one of
/// them zero), and for `generic` a metadata registration with three generic method instances. Own
/// work: laid out by hand from the public structure shapes.
fn il2cpp_data(s: &Il2cppProgramSample, base: u64, text: u64, data_at: u64) -> Il2cppData {
    let mut w = Words { base: base + data_at, bytes: Vec::new() };
    let (first, shared) = (base + text + 0x10, base + text + 0x20);
    let (generic_first, generic_second) = (base + text + 0x30, base + text + 0x40);

    let names = [w.text(s.module_names[0]), w.text(s.module_names[1])];
    let methods = w.q(first);
    w.q(shared);
    w.q(0);
    w.q(shared);
    let mut module_ptrs = Vec::new();
    for (i, name) in names.iter().enumerate() {
        module_ptrs.push(w.q(*name));
        w.d(if i == 1 { 4 } else { 0 });
        w.d(0);
        w.q(if i == 1 { methods } else { 0 });
        for _ in 0..4 {
            w.q(0);
        }
    }
    let array = w.here();
    w.q(module_ptrs[0]);
    w.q(module_ptrs[1]);

    // Generic part: types, instances, specs, table, method addresses.
    let mut generic_pointers = 0u64;
    if s.generic {
        let type_record = |w: &mut Words, kind: u32, data: u64| {
            let at = w.q(data);
            w.d(kind << 16);
            w.d(0);
            at
        };
        let t_int = type_record(&mut w, 8, 0);
        let t_string = type_record(&mut w, 14, 0);
        let t_player = type_record(&mut w, 18, 2);
        let t_array = type_record(&mut w, 29, t_string);
        let types = w.q(t_int);
        w.q(t_string);
        w.q(t_player);
        w.q(t_array);
        let inst = |w: &mut Words, arg: u64| {
            let argv = w.q(arg);
            let at = w.here();
            w.d(1);
            w.d(0);
            w.q(argv);
            at
        };
        // The third instance's argument. A generic class record is the type definition (here a
        // pointer to a class record naming it), the class instance and the method instance.
        let third = match s.generic_argument {
            GenericArgument::Array => t_array,
            GenericArgument::Nested => {
                let inner = inst(&mut w, t_int);
                let class = w.q(t_player);
                w.q(inner);
                w.q(0);
                w.q(0);
                type_record(&mut w, 21, class)
            }
            GenericArgument::Cyclic => {
                // argv (8) + instance (16) + class record (32) put the type record 56 bytes on.
                let record_at = w.here() + 56;
                let argv = w.q(record_at);
                let at = w.here();
                w.d(1);
                w.d(0);
                w.q(argv);
                let class = w.q(t_player);
                w.q(at);
                w.q(0);
                w.q(0);
                type_record(&mut w, 21, class)
            }
        };
        let insts_at = [inst(&mut w, t_int), inst(&mut w, t_player), inst(&mut w, third)];
        let insts = w.q(insts_at[0]);
        w.q(insts_at[1]);
        w.q(insts_at[2]);
        let specs = w.here();
        for (method, class, method_inst) in [(2i32, -1i32, 0i32), (3, -1, 1), (0, 2, -1)] {
            w.d(method as u32);
            w.d(class as u32);
            w.d(method_inst as u32);
        }
        w.pad();
        let table = w.here();
        for k in 0..3u32 {
            for v in [k, k, 0, 0] {
                w.d(v);
            }
        }
        generic_pointers = w.q(generic_first);
        w.q(0);
        w.q(generic_second);
        let filler = w.q(0);
        for (count, ptr) in [(0, 0), (3, insts), (3, table), (4, types), (3, specs), (3, filler), (3, filler), (0, 0)] {
            w.q(count);
            w.q(ptr);
        }
    }

    // The code registration: the module table is its last pair.
    let mut code = vec![(0u64, 0u64)]; // reverse P/Invoke wrappers
    code.push((if s.generic { 3 } else { 0 }, generic_pointers));
    let mut words: Vec<u64> = code.iter().flat_map(|(c, p)| [*c, *p]).collect();
    if s.adjustor || s.later_registration {
        words.push(0);
    }
    // Invoker pointers, unresolved calls, interop data and WinRT factories: empty. Version 39 has
    // two more words here.
    words.extend([0; 8]);
    if s.later_registration {
        words.extend([0; 2]);
    }
    for v in words {
        w.q(v);
    }
    w.q(2);
    let table_word = w.q(if s.relocated { 0 } else { array });

    Il2cppData { bytes: w.bytes, array, table_word, first, shared, generic_first, generic_second }
}

/// Words of `data` (placed at `at`) that hold an address inside `[from, to)`: the pointers.
fn pointer_words(data: &[u8], at: u64, from: u64, to: u64) -> Vec<u64> {
    data.as_chunks::<8>().0.iter().enumerate().filter(|(_, w)| (from..to).contains(&u64::from_le_bytes(**w))).map(|(i, _)| at + 8 * i as u64).collect()
}

/// The words of an ELF packed relative relocation table (`SHT_RELR`) listing the sorted, 8-aligned
/// `addresses`: an address word, then bitmap words (bit 0 set, bit `k` for the word `k` places on)
/// for the next 63 words each.
fn packed_relocation_words(addresses: &[u64]) -> Vec<u64> {
    let (mut out, mut i) = (Vec::new(), 0);
    while i < addresses.len() {
        out.push(addresses[i]);
        let mut base = addresses[i] + 8;
        i += 1;
        loop {
            let mut bitmap = 0u64;
            while i < addresses.len() && addresses[i] - base < 63 * 8 {
                bitmap |= 1 << ((addresses[i] - base) / 8 + 1);
                i += 1;
            }
            if bitmap == 0 {
                break;
            }
            out.push(bitmap | 1);
            base += 63 * 8;
        }
    }
    out
}

/// A 64-bit little-endian x86-64 ELF holding the structures IL2CPP's generated code keeps (see
/// [`il2cpp_data`]), for the metadata [`il2cpp_metadata`] makes.
pub fn il2cpp_elf(s: &Il2cppProgramSample) -> Il2cppProgram {
    const BASE: u64 = 0x40_0000;
    const TEXT: u64 = 0x100;
    const DATA: u64 = 0x200;
    let Il2cppData { bytes: data, array, table_word, first, shared, generic_first, generic_second } = il2cpp_data(s, BASE, TEXT, DATA);
    let data_len = data.len();
    let rela = (table_word, array);

    // File: header, .text, .data, [.rela.dyn], .shstrtab, section headers.
    let mut out = vec![0u8; DATA as usize];
    out[TEXT as usize..DATA as usize].fill(0xcc);
    out.extend_from_slice(&data);
    while !out.len().is_multiple_of(8) {
        out.push(0);
    }
    let rela_off = out.len();
    if s.relocated {
        out.extend_from_slice(&rela.0.to_le_bytes());
        out.extend_from_slice(&8u64.to_le_bytes());
        out.extend_from_slice(&rela.1.to_le_bytes());
    }
    let rela_len = out.len() - rela_off;
    let relr_off = out.len();
    if s.packed {
        for w in packed_relocation_words(&pointer_words(&data, BASE + DATA, BASE + TEXT, BASE + DATA + data_len as u64)) {
            out.extend_from_slice(&w.to_le_bytes());
        }
    }
    let relr_len = out.len() - relr_off;
    let mut shstr = vec![0u8];
    let mut name = |t: &str| {
        let at = shstr.len() as u32;
        shstr.extend_from_slice(t.as_bytes());
        shstr.push(0);
        at
    };
    let (n_text, n_data, n_rela, n_relr, n_shstr) = (name(".text"), name(".data"), name(".rela.dyn"), name(".relr.dyn"), name(".shstrtab"));
    let shstr_off = out.len();
    out.extend_from_slice(&shstr);
    while !out.len().is_multiple_of(8) {
        out.push(0);
    }
    let shoff = out.len();
    let mut headers: Vec<[u64; 8]> = vec![[0; 8]];
    // name | type<<32, flags, addr, offset, size, link | info<<32, align, entsize
    headers.push([u64::from(n_text) | (1 << 32), 6, BASE + TEXT, TEXT, DATA - TEXT, 0, 16, 0]);
    headers.push([u64::from(n_data) | (1 << 32), 3, BASE + DATA, DATA, data_len as u64, 0, 8, 0]);
    if s.relocated {
        headers.push([u64::from(n_rela) | (4 << 32), 2, 0, rela_off as u64, rela_len as u64, 0, 8, 24]);
    }
    if s.packed {
        headers.push([u64::from(n_relr) | (19 << 32), 2, 0, relr_off as u64, relr_len as u64, 0, 8, 8]);
    }
    headers.push([u64::from(n_shstr) | (3 << 32), 0, 0, shstr_off as u64, shstr.len() as u64, 0, 1, 0]);
    let count = headers.len() as u16;
    for h in &headers {
        out.extend_from_slice(&((h[0] & 0xffff_ffff) as u32).to_le_bytes());
        out.extend_from_slice(&((h[0] >> 32) as u32).to_le_bytes());
        for v in &h[1..5] {
            out.extend_from_slice(&v.to_le_bytes());
        }
        out.extend_from_slice(&((h[5] & 0xffff_ffff) as u32).to_le_bytes());
        out.extend_from_slice(&((h[5] >> 32) as u32).to_le_bytes());
        out.extend_from_slice(&h[6].to_le_bytes());
        out.extend_from_slice(&h[7].to_le_bytes());
    }
    // ELF header.
    let mut head = Vec::new();
    head.extend_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1, 0]);
    head.extend_from_slice(&[0; 8]);
    head.extend_from_slice(&3u16.to_le_bytes()); // ET_DYN
    head.extend_from_slice(&62u16.to_le_bytes()); // x86-64
    head.extend_from_slice(&1u32.to_le_bytes());
    head.extend_from_slice(&[0; 8]); // entry
    head.extend_from_slice(&[0; 8]); // program headers
    head.extend_from_slice(&(shoff as u64).to_le_bytes());
    head.extend_from_slice(&0u32.to_le_bytes());
    head.extend_from_slice(&64u16.to_le_bytes());
    head.extend_from_slice(&0u16.to_le_bytes());
    head.extend_from_slice(&0u16.to_le_bytes());
    head.extend_from_slice(&64u16.to_le_bytes());
    head.extend_from_slice(&count.to_le_bytes());
    head.extend_from_slice(&(count - 1).to_le_bytes());
    out[..head.len()].copy_from_slice(&head);
    Il2cppProgram { bytes: out, first, shared, generic_first, generic_second }
}

/// A 64-bit arm64 Mach-O (a dylib) holding the same structures as [`il2cpp_elf`], with every
/// pointer stored as a chained fixup of `format` (DYLD_CHAINED_PTR_64 is 2, _64_OFFSET 6, _ARM64E 1,
/// _ARM64E_USERLAND 9; any other number is written into the table as that format, to be refused).
/// For the two arm64e formats every second pointer is an authenticated rebase, the others plain.
/// With `bind_module_table` the module table's pointer is a bind. Own work, laid out from Apple's
/// published description of the chained fixups format.
pub fn il2cpp_macho(s: &Il2cppProgramSample, format: u16) -> Il2cppProgram {
    const BASE: u64 = 0x1_0000_0000;
    const TEXT: u64 = 0x200;
    const DATA: u64 = 0x300;
    const PAGE: u64 = 0x1000;
    let Il2cppData { bytes: mut data, array: _, table_word, first, shared, generic_first, generic_second } = il2cpp_data(s, BASE, TEXT, DATA);
    let data_len = data.len() as u64;
    let arm64e = matches!(format, 1 | 9);
    let stride = if arm64e { 8 } else { 4 };
    let offsets = matches!(format, 6 | 9);
    let pointers = pointer_words(&data, BASE + DATA, BASE + TEXT, BASE + DATA + data_len);
    // Rewrite each pointer word as the chain entry that links to the next pointer of its page.
    for (k, at) in pointers.iter().enumerate() {
        let i = (*at - BASE - DATA) as usize;
        let target = u64::from_le_bytes(data[i..i + 8].try_into().unwrap_or_default());
        let next = pointers.get(k + 1).filter(|n| **n / PAGE == *at / PAGE).map_or(0, |n| (n - at) / stride);
        let raw = if *at == table_word && s.bind_module_table {
            1 << 63 | next << 51
        } else if arm64e && k % 2 == 1 {
            // Authenticated rebase: a 32-bit offset from the image base.
            1 << 63 | next << 51 | (target - BASE)
        } else {
            next << 51 | if offsets { target - BASE } else { target }
        };
        data[i..i + 8].copy_from_slice(&raw.to_le_bytes());
    }
    // The fixups table: header, one starts-in-segment record for the data segment (the text
    // segment has none), the page starts.
    let pages = data_len.div_ceil(PAGE) as usize;
    let mut blob = vec![0u8; 32];
    let starts_in_image = 32u32;
    // seg_count 2, then the text segment's offset (none) and the data segment's.
    blob.extend_from_slice(&2u32.to_le_bytes());
    blob.extend_from_slice(&0u32.to_le_bytes());
    blob.extend_from_slice(&12u32.to_le_bytes());
    blob.extend_from_slice(&((22 + 2 * pages) as u32).to_le_bytes());
    blob.extend_from_slice(&(PAGE as u16).to_le_bytes());
    blob.extend_from_slice(&format.to_le_bytes());
    blob.extend_from_slice(&DATA.to_le_bytes());
    blob.extend_from_slice(&0u32.to_le_bytes());
    blob.extend_from_slice(&(pages as u16).to_le_bytes());
    for page in 0..pages as u64 {
        let first_in_page = pointers.iter().find(|a| (**a - BASE - DATA) / PAGE == page);
        let start = first_in_page.map_or(0xffff, |a| ((*a - BASE - DATA) % PAGE) as u16);
        blob.extend_from_slice(&start.to_le_bytes());
    }
    blob[0..4].copy_from_slice(&0u32.to_le_bytes());
    blob[4..8].copy_from_slice(&starts_in_image.to_le_bytes());
    let end = blob.len() as u32;
    blob[8..12].copy_from_slice(&end.to_le_bytes()); // imports (none)
    blob[12..16].copy_from_slice(&end.to_le_bytes()); // symbols (none)
    blob[20..24].copy_from_slice(&1u32.to_le_bytes()); // imports format

    // Load commands: __TEXT (with __text), __DATA (with __data), the chained fixups.
    let segment = |name: &str, vmaddr: u64, vmsize: u64, fileoff: u64, filesize: u64, section: &str, sect_addr: u64, sect_off: u64, sect_size: u64| {
        let mut c = Vec::new();
        c.extend_from_slice(&0x19u32.to_le_bytes());
        c.extend_from_slice(&152u32.to_le_bytes());
        let mut n = [0u8; 16];
        n[..name.len()].copy_from_slice(name.as_bytes());
        c.extend_from_slice(&n);
        for v in [vmaddr, vmsize, fileoff, filesize] {
            c.extend_from_slice(&v.to_le_bytes());
        }
        c.extend_from_slice(&7u32.to_le_bytes());
        c.extend_from_slice(&7u32.to_le_bytes());
        c.extend_from_slice(&1u32.to_le_bytes());
        c.extend_from_slice(&0u32.to_le_bytes());
        let mut sn = [0u8; 16];
        sn[..section.len()].copy_from_slice(section.as_bytes());
        c.extend_from_slice(&sn);
        c.extend_from_slice(&n);
        c.extend_from_slice(&sect_addr.to_le_bytes());
        c.extend_from_slice(&sect_size.to_le_bytes());
        c.extend_from_slice(&(sect_off as u32).to_le_bytes());
        c.extend_from_slice(&[0; 28]);
        c
    };
    let blob_off = DATA + data_len.next_multiple_of(8);
    let mut cmds = segment("__TEXT", BASE, DATA, 0, DATA, "__text", BASE + TEXT, TEXT, DATA - TEXT);
    cmds.extend(segment("__DATA", BASE + DATA, data_len, DATA, data_len, "__data", BASE + DATA, DATA, data_len));
    cmds.extend_from_slice(&0x8000_0034u32.to_le_bytes());
    cmds.extend_from_slice(&16u32.to_le_bytes());
    cmds.extend_from_slice(&(blob_off as u32).to_le_bytes());
    cmds.extend_from_slice(&(blob.len() as u32).to_le_bytes());

    let mut out = Vec::new();
    out.extend_from_slice(&0xfeed_facfu32.to_le_bytes());
    out.extend_from_slice(&0x0100_000cu32.to_le_bytes()); // arm64
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&6u32.to_le_bytes()); // dylib
    out.extend_from_slice(&3u32.to_le_bytes());
    out.extend_from_slice(&(cmds.len() as u32).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&cmds);
    out.resize(TEXT as usize, 0);
    out.resize(DATA as usize, 0xcc);
    out.extend_from_slice(&data);
    out.resize(blob_off as usize, 0);
    out.extend_from_slice(&blob);
    Il2cppProgram { bytes: out, first, shared, generic_first, generic_second }
}

/// The shape of a test WebAssembly IL2CPP program ([`il2cpp_wasm`]).
#[derive(Debug, Clone)]
pub struct Il2cppWasmSample {
    /// What the third generic instance's type argument is.
    pub generic_argument: GenericArgument,
    /// Write the code and metadata registrations into the module's data. Without them only the
    /// module records and the table of pointers to them are there (some real builds fill the
    /// registrations in when they start).
    pub registrations: bool,
    /// The older toolchain's table layout: the element segment starts at the imported global
    /// `tableBase`, and a function pointer is an index inside one signature's table.
    pub per_signature_tables: bool,
    /// With `per_signature_tables`: three `dynCall_` exports (signatures `iii`, `viii` and `iiiii`)
    /// that give each signature its part of the function table, and functions of those types there,
    /// so the methods' slots can be placed by their signatures (metadata version 24).
    pub signature_regions: bool,
    /// A `name` custom section naming the defined functions.
    pub names: bool,
    /// The module names, in the order of the metadata's images.
    pub module_names: [&'static str; 2],
    /// The generic method pointers sit this many bytes before the module count: 0x34 for versions
    /// 29 and 39, 0x30 for version 24 builds without the adjustor word.
    pub adjustor_word: bool,
}

impl Default for Il2cppWasmSample {
    fn default() -> Self {
        Il2cppWasmSample {
            generic_argument: GenericArgument::Array,
            registrations: true,
            per_signature_tables: false,
            signature_regions: false,
            names: true,
            module_names: ["mscorlib.dll", "Assembly-CSharp.dll"],
            adjustor_word: true,
        }
    }
}

/// A test WebAssembly program and the table indices it uses.
#[derive(Debug, Clone)]
pub struct Il2cppWasm {
    pub bytes: Vec<u8>,
    /// Table indices of Enemy.Update (metadata method 0) and of Player..ctor and
    /// Player.TakeDamage (1 and 3, which share one). Player.Update (2) has no body.
    pub first: u32,
    pub shared: u32,
    /// Table indices of generic instances 0 and 2 (1 has no body).
    pub generic_first: u32,
    pub generic_second: u32,
    /// The function index each of those table indices resolves to (same order), and the name the
    /// module gives it.
    pub function_of: [u32; 4],
    pub names: [&'static str; 4],
    /// A table index that holds an imported function.
    pub imported: u32,
    /// With `signature_regions`: for methods 0, 1 and 3, the slot value, the table index its
    /// signature's part of the table puts it at, and the function there.
    pub signature_functions: [(u32, u32, u32); 3],
}

/// Little builder for a block of 4-byte-aligned words at a known memory address.
struct Words4 {
    base: u32,
    bytes: Vec<u8>,
}

impl Words4 {
    fn here(&self) -> u32 {
        self.base + self.bytes.len() as u32
    }

    fn d(&mut self, v: u32) -> u32 {
        let at = self.here();
        self.bytes.extend_from_slice(&v.to_le_bytes());
        at
    }

    fn text(&mut self, s: &str) -> u32 {
        let at = self.here();
        self.bytes.extend_from_slice(s.as_bytes());
        self.bytes.push(0);
        while !self.bytes.len().is_multiple_of(4) {
            self.bytes.push(0);
        }
        at
    }
}

fn wasm_leb(out: &mut Vec<u8>, mut v: u32) {
    loop {
        let b = (v & 0x7f) as u8;
        v >>= 7;
        out.push(b | if v == 0 { 0 } else { 0x80 });
        if v == 0 {
            break;
        }
    }
}

fn wasm_section(m: &mut Vec<u8>, id: u8, body: &[u8]) {
    m.push(id);
    wasm_leb(m, body.len() as u32);
    m.extend_from_slice(body);
}

fn wasm_name(out: &mut Vec<u8>, s: &str) {
    wasm_leb(out, s.len() as u32);
    out.extend_from_slice(s.as_bytes());
}

/// A WebAssembly module holding what IL2CPP's generated code keeps in its data, for the metadata
/// [`il2cpp_metadata`] makes: the two modules, and for `registrations` the code and metadata
/// registrations with three generic instances. 32-bit pointers; a method's address is a function
/// table index. Own work: laid out by hand from the measured shapes of public builds' structures.
pub fn il2cpp_wasm(s: &Il2cppWasmSample) -> Il2cppWasm {
    const MEMORY_AT: u32 = 1024;
    // Table indices, as the element segment (starting at 1, or 0 for the older layout) numbers
    // them: functions 1 to 4 are defined here, function 0 is imported.
    let (first, shared, generic_first, generic_second, imported) = (1u32, 2u32, 3u32, 4u32, 5u32);
    let mut w = Words4 { base: MEMORY_AT, bytes: Vec::new() };

    let names = [w.text(s.module_names[0]), w.text(s.module_names[1])];
    let methods = w.d(first);
    w.d(shared);
    w.d(0);
    w.d(shared);
    let mut module_ptrs = Vec::new();
    for (i, name) in names.iter().enumerate() {
        module_ptrs.push(w.d(*name));
        w.d(if i == 1 { 4 } else { 0 });
        w.d(if i == 1 { methods } else { 0 });
        for _ in 0..4 {
            w.d(0);
        }
    }
    let array = w.here();
    w.d(module_ptrs[0]);
    w.d(module_ptrs[1]);

    if s.registrations {
        let type_record = |w: &mut Words4, kind: u32, data: u32| {
            let at = w.d(data);
            w.d(kind << 16);
            at
        };
        let t_int = type_record(&mut w, 8, 0);
        let t_string = type_record(&mut w, 14, 0);
        let t_player = type_record(&mut w, 18, 2);
        let t_array = type_record(&mut w, 29, t_string);
        // A structure (value type 0x11) naming type definition 1.
        let t_struct = type_record(&mut w, 17, 1);
        let types = w.d(t_int);
        w.d(t_string);
        w.d(t_player);
        w.d(t_array);
        w.d(t_struct);
        let inst = |w: &mut Words4, arg: u32| {
            let argv = w.d(arg);
            let at = w.d(1);
            w.d(argv);
            at
        };
        // The generic class record names its type definition by index here.
        let third = match s.generic_argument {
            GenericArgument::Array => t_array,
            GenericArgument::Nested => {
                let inner = inst(&mut w, t_int);
                let class = w.d(2);
                w.d(inner);
                w.d(0);
                w.d(0);
                type_record(&mut w, 21, class)
            }
            GenericArgument::Cyclic => {
                // argv (4) + instance (8) + class record (16) put the type record 28 bytes on.
                let record_at = w.here() + 28;
                let argv = w.d(record_at);
                let at = w.d(1);
                w.d(argv);
                let class = w.d(2);
                w.d(at);
                w.d(0);
                w.d(0);
                type_record(&mut w, 21, class)
            }
        };
        let insts_at = [inst(&mut w, t_int), inst(&mut w, t_player), inst(&mut w, third)];
        let insts = w.d(insts_at[0]);
        w.d(insts_at[1]);
        w.d(insts_at[2]);
        let specs = w.here();
        for (method, class, method_inst) in [(2i32, -1i32, 0i32), (3, -1, 1), (0, 2, -1)] {
            w.d(method as u32);
            w.d(class as u32);
            w.d(method_inst as u32);
        }
        let table = w.here();
        for k in 0..3u32 {
            for v in [k, k, 0, u32::MAX] {
                w.d(v);
            }
        }
        let generic_pointers = w.d(generic_first);
        w.d(0);
        w.d(generic_second);
        let filler = w.d(0);
        for (count, ptr) in [(0, 0), (3, insts), (3, table), (5, types), (3, specs), (3, filler), (3, filler), (0, 0)] {
            w.d(count);
            w.d(ptr);
        }
        // The code registration: the module table is its last pair. Reverse P/Invoke wrappers, the
        // generic method pointers, (the adjustor thunk word,) invokers, the unresolved-call count
        // and its three pointers, interop data and WinRT factories.
        for v in [0, 0, 3, generic_pointers] {
            w.d(v);
        }
        if s.adjustor_word {
            w.d(0);
        }
        for _ in 0..(2 + 4 + 2 + 2) {
            w.d(0);
        }
        w.d(2);
        w.d(array);
    }

    // Function table: the element segment's functions, in table order.
    let function_of = [1u32, 2, 3, 4];
    let names_of = ["Enemy_Update_m1", "Player_ctor_m2", "Player_Update_gen3", "Enemy_Update_gen4"];
    let mut m = b"\0asm\x01\0\0\0".to_vec();
    let regions = s.per_signature_tables && s.signature_regions;
    // Types: () -> (); (i32, i32, i32) -> (); and for signature regions (i32, i32) -> i32,
    // (i32 x4) -> i32, then the three dynCall_ functions' (index and arguments) types.
    if regions {
        let i32s = |n: u8| std::iter::repeat_n(0x7fu8, usize::from(n));
        let mut types = vec![7u8, 0x60, 0, 0];
        for (params, result) in [(3u8, false), (2, true), (4, true), (3, true), (4, false), (5, true)] {
            types.push(0x60);
            types.push(params);
            types.extend(i32s(params));
            if result {
                types.extend_from_slice(&[1, 0x7f]);
            } else {
                types.push(0);
            }
        }
        wasm_section(&mut m, 1, &types);
    } else {
        wasm_section(&mut m, 1, &[2, 0x60, 0, 0, 0x60, 3, 0x7f, 0x7f, 0x7f, 0]);
    }
    let mut imports = vec![if s.per_signature_tables { 2 } else { 1 }];
    imports.extend_from_slice(&[3, b'e', b'n', b'v', 4, b'h', b'o', b's', b't', 0, 0]);
    if s.per_signature_tables {
        imports.extend_from_slice(&[3, b'e', b'n', b'v', 9]);
        imports.extend_from_slice(b"tableBase");
        imports.extend_from_slice(&[3, 0x7f, 0]);
    }
    wasm_section(&mut m, 2, &imports);
    if regions {
        // Functions 1 to 3: the methods' bodies (types 2, 1, 3); 4 to 6: dynCall_iii, dynCall_viii,
        // dynCall_iiiii (types 4, 5, 6 here, which call through types 2, 1 and 3).
        wasm_section(&mut m, 3, &[6, 2, 1, 3, 4, 5, 6]);
    } else {
        wasm_section(&mut m, 3, &[4, 1, 1, 1, 1]);
    }
    wasm_section(&mut m, 4, &[1, 0x70, 0, 16]);
    wasm_section(&mut m, 5, &[1, 0, 1]);
    if regions {
        let mut exports = vec![3u8];
        for (name, function) in [("dynCall_iii", 4u8), ("dynCall_viii", 5), ("dynCall_iiiii", 6)] {
            wasm_name(&mut exports, name);
            exports.extend_from_slice(&[0, function]);
        }
        wasm_section(&mut m, 7, &exports);
    }
    // Elements: functions 1 to 4 and then the imported function 0, from table index 1 (or from
    // tableBase for the older layout, which makes the index the same: tableBase is 0 and the list
    // starts with a function for index 0).
    let mut elem = vec![1u8, 0];
    if regions {
        // Sixteen entries: the iii part is 4..8, the viii part 8..12 and the iiiii part 12..16; the
        // others are the imported function 0.
        let mut table = [0u8; 16];
        table[5] = 1;
        table[10] = 2;
        table[14] = 3;
        elem.extend_from_slice(&[0x23, 0, 0x0b, 16]);
        elem.extend_from_slice(&table);
    } else if s.per_signature_tables {
        elem.extend_from_slice(&[0x23, 0, 0x0b, 6, 1, 1, 2, 3, 4, 0]);
    } else {
        elem.extend_from_slice(&[0x41, 1, 0x0b, 5, 1, 2, 3, 4, 0]);
    }
    wasm_section(&mut m, 9, &elem);
    if regions {
        let mut code = vec![6u8];
        for _ in 0..3 {
            code.extend_from_slice(&[2, 0, 0x0b]);
        }
        // (index & mask) + base through the call type: no locals, the arguments in order, the
        // index, i32.const mask, i32.and, i32.const base, i32.add, call_indirect type table, end.
        for (arguments, base, call_type) in [(2u8, 4u8, 2u8), (3, 8, 1), (4, 12, 3)] {
            let mut body = vec![0u8];
            for k in 1..=arguments {
                body.extend_from_slice(&[0x20, k]);
            }
            body.extend_from_slice(&[0x20, 0, 0x41, 3, 0x71, 0x41, base, 0x6a, 0x11, call_type, 0, 0x0b]);
            code.push(body.len() as u8);
            code.extend_from_slice(&body);
        }
        wasm_section(&mut m, 10, &code);
    } else {
        wasm_section(&mut m, 10, &[4, 2, 0, 0x0b, 2, 0, 0x0b, 2, 0, 0x0b, 2, 0, 0x0b]);
    }
    let mut data = vec![1u8, 0, 0x41];
    // i32.const MEMORY_AT as a signed LEB128 (1024 needs two bytes).
    data.extend_from_slice(&[0x80, 0x08, 0x0b]);
    wasm_leb(&mut data, w.bytes.len() as u32);
    data.extend_from_slice(&w.bytes);
    wasm_section(&mut m, 11, &data);
    if s.names {
        let mut list = vec![function_of.len() as u8];
        for (f, n) in function_of.iter().zip(names_of) {
            list.push(*f as u8);
            wasm_name(&mut list, n);
        }
        let mut name = Vec::new();
        wasm_name(&mut name, "name");
        name.push(1);
        wasm_leb(&mut name, list.len() as u32);
        name.extend_from_slice(&list);
        wasm_section(&mut m, 0, &name);
    }
    // Methods 0, 1 and 3 hold the slot values 1, 2 and 2; each is an index inside its own part.
    let signature_functions = [(first, 4 + first, 1), (shared, 8 + shared, 2), (shared, 12 + shared, 3)];
    Il2cppWasm { bytes: m, first, shared, generic_first, generic_second, function_of, names: names_of, imported, signature_functions }
}

/// A `UnityWebData1.0` container holding these members (name, bytes), built the way the format
/// describes: the magic, the header's size, then an entry (offset, size, name length, name) per
/// member, then the members' bytes in order.
pub fn unity_web_data(members: &[(&str, &[u8])]) -> Vec<u8> {
    let header: usize = 20 + members.iter().map(|(n, _)| 12 + n.len()).sum::<usize>();
    let mut out = b"UnityWebData1.0\0".to_vec();
    out.extend_from_slice(&(header as u32).to_le_bytes());
    let mut offset = header;
    for (name, body) in members {
        out.extend_from_slice(&(offset as u32).to_le_bytes());
        out.extend_from_slice(&(body.len() as u32).to_le_bytes());
        out.extend_from_slice(&(name.len() as u32).to_le_bytes());
        out.extend_from_slice(name.as_bytes());
        offset += body.len();
    }
    for (_, body) in members {
        out.extend_from_slice(body);
    }
    out
}

/// A gzip file (RFC 1952) holding `data` in stored (uncompressed) deflate blocks.
pub fn gzip_stored(data: &[u8]) -> Vec<u8> {
    let mut out = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 255];
    let mut chunks: Vec<&[u8]> = data.chunks(60000).collect();
    if chunks.is_empty() {
        chunks.push(&[]);
    }
    let last = chunks.len() - 1;
    for (i, c) in chunks.iter().enumerate() {
        out.push(u8::from(i == last));
        out.extend_from_slice(&(c.len() as u16).to_le_bytes());
        out.extend_from_slice(&(!(c.len() as u16)).to_le_bytes());
        out.extend_from_slice(c);
    }
    let mut crc = !0u32;
    for b in data {
        crc ^= u32::from(*b);
        for _ in 0..8 {
            crc = if crc & 1 == 1 { (crc >> 1) ^ 0xedb8_8320 } else { crc >> 1 };
        }
    }
    out.extend_from_slice(&(!crc).to_le_bytes());
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out
}

/// A brotli stream (RFC 7932) holding `data` in uncompressed meta-blocks (section 9.2).
pub fn brotli_stored(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut bits: Vec<bool> = vec![false]; // the window size, 16
    let push = |bits: &mut Vec<bool>, v: u32, n: u32| (0..n).for_each(|i| bits.push(v >> i & 1 == 1));
    let flush = |bits: &mut Vec<bool>, out: &mut Vec<u8>| {
        while !bits.len().is_multiple_of(8) {
            bits.push(false);
        }
        for c in bits.chunks(8) {
            out.push(c.iter().enumerate().fold(0u8, |a, (i, b)| a | (u8::from(*b) << i)));
        }
        bits.clear();
    };
    for part in data.chunks(60000) {
        push(&mut bits, 0, 1); // not the last meta-block
        push(&mut bits, 0, 2); // four nibbles of length
        push(&mut bits, part.len() as u32 - 1, 16);
        push(&mut bits, 1, 1); // uncompressed
        flush(&mut bits, &mut out);
        out.extend_from_slice(part);
    }
    push(&mut bits, 1, 1); // last
    push(&mut bits, 1, 1); // empty
    flush(&mut bits, &mut out);
    out
}
