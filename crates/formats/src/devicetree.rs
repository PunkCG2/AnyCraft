//! Flattened devicetree blobs (`.dtb`), versions 16 and 17, read from the public Devicetree
//! Specification (the "flattened devicetree" chapter): a big-endian header, a memory reservation
//! block, a structure block of begin-node, end-node, property and nop tokens, and a strings block.
//! Only structure is read; binding-specific meaning of property values and overlays is not.

use crate::FormatError;
use crate::bytes::Reader;
use serde::Serialize;
use serde_json::{Value, json};

pub const MAGIC: u32 = 0xd00d_feed;
const BEGIN_NODE: u32 = 1;
const END_NODE: u32 = 2;
const PROP: u32 = 3;
const NOP: u32 = 4;
const END: u32 = 9;
const MAX_NODES: usize = 100_000;
const MAX_PROPS: usize = 1_000_000;
const MAX_DEPTH: usize = 64;
const MAX_RESERVATIONS: usize = 65_536;

#[derive(Debug, Clone, Serialize)]
pub struct Header {
    pub total_size: u32,
    pub off_dt_struct: u32,
    pub off_dt_strings: u32,
    pub off_mem_rsvmap: u32,
    pub version: u32,
    pub last_comp_version: u32,
    pub boot_cpuid_phys: u32,
    pub size_dt_strings: u32,
    pub size_dt_struct: Option<u32>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Reservation {
    pub address: u64,
    pub size: u64,
}

#[derive(Debug, Clone)]
pub struct Property {
    pub name: String,
    pub raw: Vec<u8>,
    /// The value as the property name and bytes suggest. Derived, not authoritative.
    pub decoded: Value,
}

#[derive(Debug, Clone)]
pub struct DtNode {
    /// Full path; the root is `/`.
    pub path: String,
    pub name: String,
    pub parent: Option<usize>,
    pub properties: Vec<Property>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Reference {
    pub node: String,
    pub property: String,
    pub phandle: u32,
    /// The path of the node that declares this phandle; `None` when no node does.
    pub target: Option<String>,
}

#[derive(Debug, Clone)]
pub struct Tree {
    pub header: Header,
    pub reservations: Vec<Reservation>,
    pub nodes: Vec<DtNode>,
    pub references: Vec<Reference>,
    /// `/aliases` entries: alias to the path it names.
    pub aliases: Vec<(String, String)>,
    /// Bytes inside `total_size` that no block covers are not examined; set when the blob is
    /// shorter than its header says nothing here is partial.
    pub issues: Vec<String>,
}

/// Where a plausible blob starts: offset and its declared size.
#[derive(Debug, Clone, Serialize)]
pub struct Candidate {
    pub offset: usize,
    pub total_size: u32,
    pub version: u32,
}

fn plausible(r: &Reader<'_>, off: usize) -> Option<Candidate> {
    if r.u32_be(off)? != MAGIC {
        return None;
    }
    let total = r.u32_be(off + 4)?;
    let version = r.u32_be(off + 20)?;
    let last = r.u32_be(off + 24)?;
    let rest = r.len().checked_sub(off)?;
    let (st, ss, rs) = (r.u32_be(off + 8)?, r.u32_be(off + 12)?, r.u32_be(off + 16)?);
    let ok = (total as usize) <= rest
        && total >= 40
        && (16..=17).contains(&version)
        && last <= version
        && st < total
        && ss < total
        && rs < total
        && st.is_multiple_of(4)
        && rs.is_multiple_of(8);
    ok.then_some(Candidate { offset: off, total_size: total, version })
}

/// Every plausible blob in `data` (4-byte aligned magic with a sane header), for images that hold
/// one or more.
pub fn scan(data: &[u8], max: usize) -> Vec<Candidate> {
    let r = Reader::new(data);
    let mut out = Vec::new();
    let mut off = 0usize;
    while off + 40 <= data.len() && out.len() < max {
        if let Some(c) = plausible(&r, off) {
            let next = off + (c.total_size as usize).max(4);
            out.push(c);
            off = next.next_multiple_of(4);
        } else {
            off += 4;
        }
    }
    out
}

fn is_text(b: &[u8]) -> Option<Vec<String>> {
    if b.is_empty() || b.last() != Some(&0) {
        return None;
    }
    let body = b.get(..b.len() - 1)?;
    let mut out = Vec::new();
    for part in body.split(|&c| c == 0) {
        if part.is_empty() || !part.iter().all(|c| (0x20..0x7f).contains(c)) {
            return None;
        }
        out.push(String::from_utf8_lossy(part).into_owned());
    }
    Some(out)
}

fn cells_of(b: &[u8]) -> Vec<u32> {
    b.as_chunks::<4>().0.iter().map(|c| u32::from_be_bytes(*c)).collect()
}

fn forced_cells(name: &str) -> bool {
    name.starts_with('#')
        || name.ends_with("-cells")
        || matches!(name, "phandle" | "linux,phandle" | "reg" | "ranges" | "interrupts" | "clock-frequency" | "interrupt-parent" | "bus-range")
}

fn join(hi_lo: &[u32]) -> u64 {
    hi_lo.iter().fold(0u64, |acc, c| (acc << 32) | u64::from(*c))
}

fn decode(name: &str, raw: &[u8], address_cells: u32, size_cells: u32) -> Value {
    if raw.is_empty() {
        return json!({"kind": "empty"});
    }
    if !forced_cells(name)
        && let Some(s) = is_text(raw)
    {
        return json!({"kind": "strings", "strings": s});
    }
    if raw.len().is_multiple_of(4) {
        let cells = cells_of(raw);
        if name == "reg" && address_cells <= 2 && size_cells <= 2 {
            let stride = (address_cells + size_cells) as usize;
            if stride > 0 && cells.len().is_multiple_of(stride) {
                let tuples: Vec<Value> = cells
                    .chunks(stride)
                    .map(|c| {
                        let (a, s) = c.split_at(address_cells as usize);
                        json!({"address": format!("{:#x}", join(a)), "size": format!("{:#x}", join(s))})
                    })
                    .collect();
                return json!({"kind": "reg", "address_cells": address_cells, "size_cells": size_cells, "tuples": tuples});
            }
        }
        let shown: Vec<u32> = cells.iter().take(256).copied().collect();
        return json!({"kind": "cells", "cells": shown, "truncated": cells.len() > shown.len()});
    }
    json!({"kind": "bytes"})
}

/// Read the blob that starts at `data[0]`.
pub fn parse(data: &[u8]) -> Result<Tree, FormatError> {
    let r = Reader::new(data);
    let tr = |what: &str| FormatError::Truncated(format!("devicetree {what}"));
    let mal = |what: &str| FormatError::Malformed(format!("devicetree: {what}"));
    if r.u32_be(0).ok_or_else(|| tr("header"))? != MAGIC {
        return Err(FormatError::Unsupported("no devicetree magic 0xd00dfeed at the start".into()));
    }
    let g = |off: usize| r.u32_be(off).ok_or_else(|| tr("header"));
    let version = g(20)?;
    let mut header = Header {
        total_size: g(4)?,
        off_dt_struct: g(8)?,
        off_dt_strings: g(12)?,
        off_mem_rsvmap: g(16)?,
        version,
        last_comp_version: g(24)?,
        boot_cpuid_phys: g(28)?,
        size_dt_strings: 0,
        size_dt_struct: None,
    };
    if !(16..=17).contains(&version) || header.last_comp_version > version {
        return Err(FormatError::Unsupported(format!(
            "devicetree version {version} (last compatible {}); versions 16 and 17 are read",
            header.last_comp_version
        )));
    }
    header.size_dt_strings = g(32)?;
    if version >= 17 {
        header.size_dt_struct = Some(g(36)?);
    }
    let total = header.total_size as usize;
    if total > data.len() {
        return Err(tr("blob (the header says it is longer than the file)"));
    }
    let blob = Reader::new(data.get(..total).ok_or_else(|| tr("blob"))?);
    let (st, ss, rs) = (header.off_dt_struct as usize, header.off_dt_strings as usize, header.off_mem_rsvmap as usize);
    let st_len = header.size_dt_struct.map_or(total.saturating_sub(st), |n| n as usize);
    let ss_len = header.size_dt_strings as usize;
    if st.checked_add(st_len).is_none_or(|e| e > total) || ss.checked_add(ss_len).is_none_or(|e| e > total) || rs >= total {
        return Err(mal("a block lies outside the blob"));
    }
    if !st.is_multiple_of(4) || !rs.is_multiple_of(8) {
        return Err(mal("a block is misaligned"));
    }
    let strings = blob.slice(ss, ss_len).ok_or_else(|| tr("strings block"))?;

    let mut reservations = Vec::new();
    let mut p = rs;
    loop {
        let (a, s) = (blob.u64_be(p).ok_or_else(|| tr("memory reservation block"))?, blob.u64_be(p + 8).ok_or_else(|| tr("memory reservation block"))?);
        p += 16;
        if a == 0 && s == 0 {
            break;
        }
        if reservations.len() >= MAX_RESERVATIONS {
            return Err(FormatError::TooLarge("more memory reservations than the reader's limit".into()));
        }
        reservations.push(Reservation { address: a, size: s });
    }

    let structure = Reader::new(blob.slice(st, st_len).ok_or_else(|| tr("structure block"))?);
    let mut nodes: Vec<DtNode> = Vec::new();
    let mut stack: Vec<usize> = Vec::new();
    let mut props = 0usize;
    let mut o = 0usize;
    let mut finished = false;
    while !finished {
        let tok = structure.u32_be(o).ok_or_else(|| tr("structure block (no end token)"))?;
        o += 4;
        match tok {
            BEGIN_NODE => {
                let name = structure.cstr(o, st_len.saturating_sub(o)).ok_or_else(|| tr("node name"))?;
                let adv = (name.len() + 1).next_multiple_of(4);
                if o + name.len() >= st_len {
                    return Err(tr("node name"));
                }
                o += adv;
                if nodes.len() >= MAX_NODES || stack.len() >= MAX_DEPTH {
                    return Err(FormatError::TooLarge("the tree has more nodes or levels than the reader's limit".into()));
                }
                let parent = stack.last().copied();
                let path = match parent.and_then(|i| nodes.get(i)) {
                    None => "/".to_string(),
                    Some(pn) if pn.path == "/" => format!("/{name}"),
                    Some(pn) => format!("{}/{name}", pn.path),
                };
                if parent.is_none() && !nodes.is_empty() {
                    return Err(mal("more than one root node"));
                }
                nodes.push(DtNode { path, name, parent, properties: Vec::new() });
                stack.push(nodes.len() - 1);
            }
            END_NODE => {
                stack.pop().ok_or_else(|| mal("an end-node token with no open node"))?;
            }
            PROP => {
                let len = structure.u32_be(o).ok_or_else(|| tr("property"))? as usize;
                let name_off = structure.u32_be(o + 4).ok_or_else(|| tr("property"))? as usize;
                o += 8;
                let raw = structure.slice(o, len).ok_or_else(|| tr("property value"))?.to_vec();
                o += len.next_multiple_of(4);
                props += 1;
                if props > MAX_PROPS {
                    return Err(FormatError::TooLarge("more properties than the reader's limit".into()));
                }
                let name = strings
                    .get(name_off..)
                    .and_then(|s| Reader::new(s).cstr(0, s.len()))
                    .ok_or_else(|| mal("a property name lies outside the strings block"))?;
                let &cur = stack.last().ok_or_else(|| mal("a property outside any node"))?;
                nodes.get_mut(cur).ok_or_else(|| mal("bad node index"))?.properties.push(Property { name, raw, decoded: Value::Null });
            }
            NOP => {}
            END => finished = true,
            other => return Err(mal(&format!("unknown structure token {other:#x} at structure offset {:#x}", o - 4))),
        }
    }
    if !stack.is_empty() {
        return Err(mal("the structure block ends with nodes still open"));
    }
    if nodes.is_empty() {
        return Err(mal("no root node"));
    }

    // Decode values now that every parent's cell sizes are known (defaults from the spec: 2 and 1).
    let cells_in = |nodes: &[DtNode], idx: usize, name: &str, default: u32| -> u32 {
        nodes
            .get(idx)
            .and_then(|n| n.properties.iter().find(|p| p.name == name))
            .and_then(|p| (p.raw.len() == 4).then(|| cells_of(&p.raw)[0]))
            .unwrap_or(default)
    };
    for i in 0..nodes.len() {
        let parent = nodes.get(i).and_then(|n| n.parent);
        let (ac, sc) = match parent {
            Some(pi) => (cells_in(&nodes, pi, "#address-cells", 2), cells_in(&nodes, pi, "#size-cells", 1)),
            None => (2, 1),
        };
        if let Some(n) = nodes.get_mut(i) {
            for p in &mut n.properties {
                p.decoded = decode(&p.name, &p.raw, ac, sc);
            }
        }
    }

    let phandles: Vec<(u32, String)> = nodes
        .iter()
        .filter_map(|n| {
            n.properties
                .iter()
                .find(|p| p.name == "phandle" || p.name == "linux,phandle")
                .filter(|p| p.raw.len() == 4)
                .map(|p| (cells_of(&p.raw)[0], n.path.clone()))
        })
        .collect();
    let mut references = Vec::new();
    for n in &nodes {
        for p in n.properties.iter().filter(|p| p.name == "interrupt-parent" && p.raw.len() == 4) {
            let h = cells_of(&p.raw)[0];
            references.push(Reference {
                node: n.path.clone(),
                property: p.name.clone(),
                phandle: h,
                target: phandles.iter().find(|(x, _)| *x == h).map(|(_, t)| t.clone()),
            });
        }
    }
    let aliases = nodes
        .iter()
        .find(|n| n.path == "/aliases")
        .map(|n| n.properties.iter().filter_map(|p| is_text(&p.raw).and_then(|s| s.into_iter().next()).map(|t| (p.name.clone(), t))).collect())
        .unwrap_or_default();
    Ok(Tree { header, reservations, nodes, references, aliases, issues: Vec::new() })
}

/// Test helper: build a blob from a nested description. Public so the tool crate's tests can
/// build synthetic input in their own code.
#[cfg(test)]
pub(crate) mod build {
    pub enum Item<'a> {
        Prop(&'a str, Vec<u8>),
        Node(&'a str, Vec<Item<'a>>),
    }

    fn align(v: &mut Vec<u8>) {
        while !v.len().is_multiple_of(4) {
            v.push(0);
        }
    }

    fn emit(items: &[Item<'_>], st: &mut Vec<u8>, strs: &mut Vec<u8>) {
        for it in items {
            match it {
                Item::Prop(name, val) => {
                    st.extend(3u32.to_be_bytes());
                    st.extend((val.len() as u32).to_be_bytes());
                    st.extend((strs.len() as u32).to_be_bytes());
                    strs.extend(name.as_bytes());
                    strs.push(0);
                    st.extend(val);
                    align(st);
                }
                Item::Node(name, kids) => {
                    st.extend(1u32.to_be_bytes());
                    st.extend(name.as_bytes());
                    st.push(0);
                    align(st);
                    emit(kids, st, strs);
                    st.extend(2u32.to_be_bytes());
                }
            }
        }
    }

    pub fn blob(root: Vec<Item<'_>>, reservations: &[(u64, u64)]) -> Vec<u8> {
        let (mut st, mut strs) = (Vec::new(), Vec::new());
        emit(&[Item::Node("", root)], &mut st, &mut strs);
        st.extend(9u32.to_be_bytes());
        let mut rsv = Vec::new();
        for (a, s) in reservations {
            rsv.extend(a.to_be_bytes());
            rsv.extend(s.to_be_bytes());
        }
        rsv.extend([0u8; 16]);
        let off_rsv = 40u32;
        let off_st = off_rsv + rsv.len() as u32;
        let off_strs = off_st + st.len() as u32;
        let total = off_strs + strs.len() as u32;
        let mut out = Vec::new();
        for v in [0xd00d_feedu32, total, off_st, off_strs, off_rsv, 17, 16, 0, strs.len() as u32, st.len() as u32] {
            out.extend(v.to_be_bytes());
        }
        out.extend(rsv);
        out.extend(st);
        out.extend(strs);
        out
    }

    pub fn cells(v: &[u32]) -> Vec<u8> {
        v.iter().flat_map(|c| c.to_be_bytes()).collect()
    }

    pub fn text(s: &str) -> Vec<u8> {
        let mut v = s.as_bytes().to_vec();
        v.push(0);
        v
    }
}

#[cfg(test)]
mod tests {
    use super::build::{Item::*, blob, cells, text};
    use super::*;

    fn sample() -> Vec<u8> {
        blob(
            vec![
                Prop("#address-cells", cells(&[1])),
                Prop("#size-cells", cells(&[1])),
                Prop("compatible", [text("acme,board"), text("acme,soc")].concat()),
                Node("aliases", vec![Prop("serial0", text("/soc/uart@1000"))]),
                Node(
                    "soc",
                    vec![
                        Prop("#address-cells", cells(&[1])),
                        Prop("#size-cells", cells(&[1])),
                        Node("intc", vec![Prop("phandle", cells(&[7]))]),
                        Node("uart@1000", vec![Prop("reg", cells(&[0x1000, 0x100])), Prop("interrupt-parent", cells(&[7])), Prop("status", text("okay"))]),
                    ],
                ),
            ],
            &[(0x8000_0000, 0x1000)],
        )
    }

    #[test]
    fn tree_values_reservations_and_references_decode() {
        let t = parse(&sample()).unwrap();
        assert_eq!(t.nodes[0].path, "/");
        assert_eq!(t.reservations.len(), 1);
        assert_eq!(t.reservations[0].size, 0x1000);
        let uart = t.nodes.iter().find(|n| n.name == "uart@1000").unwrap();
        assert_eq!(uart.path, "/soc/uart@1000");
        let reg = &uart.properties[0].decoded;
        assert_eq!(reg["tuples"][0]["address"], "0x1000");
        assert_eq!(t.nodes[0].properties[2].decoded["strings"].as_array().unwrap().len(), 2);
        // The reference resolves to the node that declares the phandle.
        assert_eq!(t.references[0].target.as_deref(), Some("/soc/intc"));
        assert_eq!(t.aliases[0].1, "/soc/uart@1000");
    }

    #[test]
    fn an_unresolved_phandle_stays_unresolved() {
        let b = blob(vec![Node("a", vec![Prop("interrupt-parent", cells(&[99]))])], &[]);
        let t = parse(&b).unwrap();
        assert!(t.references[0].target.is_none());
    }

    #[test]
    fn damaged_blobs_fail_and_images_are_scanned() {
        let good = sample();
        for cut in [0, 10, 39, good.len() / 2, good.len() - 1] {
            assert!(parse(&good[..cut]).is_err(), "{cut}");
        }
        let mut image = vec![0xffu8; 64];
        image.extend(&good);
        image.extend([0u8; 12]);
        let found = scan(&image, 8);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].offset, 64);
        assert!(parse(&image[found[0].offset..]).is_ok());
        let mut bad = good.clone();
        let st = u32::from_be_bytes(good[8..12].try_into().unwrap()) as usize;
        bad[st] = 0x7f;
        assert!(parse(&bad).is_err());
    }
}
