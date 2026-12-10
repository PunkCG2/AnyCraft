//! PE load-configuration directory, thread-local-storage directory and the import hash.
//!
//! Layouts follow the public PE/COFF specification. Fields beyond the size the file declares for
//! the load-configuration block are reported as absent (`null`), never as zero.

use crate::bytes::Reader;
use crate::md5::md5_hex;
use crate::pe::{ImportKind, ImportTable};
use craft_pe::PeHeaders;
use serde::Serialize;
use serde_json::{Map, Value, json};

/// Most table entries listed per table.
pub const DEFAULT_MAX_ENTRIES: usize = 256;

fn hex(v: u64) -> String {
    format!("{v:#x}")
}

fn section_of(h: &PeHeaders, rva: u32) -> Option<String> {
    h.sections.iter().find(|s| rva >= s.rva && rva - s.rva < s.virtual_size.max(s.raw_size)).map(|s| s.name.clone())
}

/// A pointer field (a virtual address) described by its RVA, file offset and section.
fn pointer(h: &PeHeaders, va: u64) -> Value {
    if va == 0 {
        return json!({"va": hex(0), "mapped": false});
    }
    let rva = va.checked_sub(h.image_base).and_then(|r| u32::try_from(r).ok());
    let Some(rva) = rva else {
        return json!({"va": hex(va), "mapped": false, "note": "outside the image"});
    };
    json!({
        "va": hex(va),
        "rva": hex(u64::from(rva)),
        "file_offset": h.rva_to_offset(rva).map(|o| hex(o as u64)),
        "section": section_of(h, rva),
        "mapped": h.rva_to_offset(rva).is_some(),
    })
}

/// Sequential reader over the directory that stops at the declared size.
struct Cursor<'a> {
    r: Reader<'a>,
    at: usize,
    end: usize,
    ptr: usize,
}

impl Cursor<'_> {
    fn have(&self, n: usize) -> bool {
        self.at.checked_add(n).is_some_and(|e| e <= self.end)
    }
    fn skip(&mut self, n: usize) {
        self.at = self.at.saturating_add(n);
    }
    fn u16(&mut self) -> Option<u16> {
        let v = self.have(2).then(|| self.r.u16_le(self.at)).flatten();
        self.skip(2);
        v
    }
    fn u32(&mut self) -> Option<u32> {
        let v = self.have(4).then(|| self.r.u32_le(self.at)).flatten();
        self.skip(4);
        v
    }
    fn ptr(&mut self) -> Option<u64> {
        let v = if !self.have(self.ptr) {
            None
        } else if self.ptr == 8 {
            self.r.u64_le(self.at)
        } else {
            self.r.u32_le(self.at).map(u64::from)
        };
        self.skip(self.ptr);
        v
    }
}

/// Control-flow-guard flag names (the `GuardFlags` field, without the stride nibble).
const GUARD_FLAGS: [(u32, &str); 16] = [
    (0x0000_0100, "CF_INSTRUMENTED"),
    (0x0000_0200, "CFW_INSTRUMENTED"),
    (0x0000_0400, "CF_FUNCTION_TABLE_PRESENT"),
    (0x0000_0800, "SECURITY_COOKIE_UNUSED"),
    (0x0000_1000, "PROTECT_DELAYLOAD_IAT"),
    (0x0000_2000, "DELAYLOAD_IAT_IN_ITS_OWN_SECTION"),
    (0x0000_4000, "CF_EXPORT_SUPPRESSION_INFO_PRESENT"),
    (0x0000_8000, "CF_ENABLE_EXPORT_SUPPRESSION"),
    (0x0001_0000, "CF_LONGJUMP_TABLE_PRESENT"),
    (0x0002_0000, "RF_INSTRUMENTED"),
    (0x0004_0000, "RF_ENABLE"),
    (0x0008_0000, "RF_STRICT"),
    (0x0010_0000, "RETPOLINE_PRESENT"),
    (0x0040_0000, "EH_CONTINUATION_TABLE_PRESENT"),
    (0x0080_0000, "XFG_ENABLED"),
    (0x0100_0000, "CASTGUARD_PRESENT"),
];

/// Names of the set flags, plus the `MEMCPY_PRESENT` bit.
pub fn guard_flag_names(flags: u32) -> Vec<&'static str> {
    let mut out: Vec<&'static str> = GUARD_FLAGS.iter().filter(|(bit, _)| flags & bit != 0).map(|(_, n)| *n).collect();
    if flags & 0x0200_0000 != 0 {
        out.push("MEMCPY_PRESENT");
    }
    out
}

/// Whether the image uses the `/GS` stack protector, from its load configuration (the value
/// `load_config` returned). `None` when the configuration is missing or ends before the
/// security-cookie field, so nothing can be said; `Some(true)` for a non-zero SecurityCookie
/// pointer that the guard flags do not mark as unused.
pub fn security_cookie_protects(load_config: Option<&Value>) -> Option<bool> {
    let cookie = load_config?.get("security_cookie").filter(|c| !c.is_null())?;
    let unused = load_config?
        .get("control_flow_guard")
        .and_then(|c| c.get("guard_flag_names"))
        .and_then(Value::as_array)
        .is_some_and(|f| f.iter().any(|x| x == "SECURITY_COOKIE_UNUSED"));
    Some(cookie["va"] != "0x0" && !unused)
}

/// Read up to `max` 4-byte RVAs of a table of `count` entries, each `4 + stride` bytes.
fn rva_table(data: &[u8], h: &PeHeaders, table_va: u64, count: u64, stride: usize, max: usize) -> Value {
    let r = Reader::new(data);
    let entry = 4 + stride;
    let start = table_va.checked_sub(h.image_base).and_then(|v| u32::try_from(v).ok()).and_then(|rva| h.rva_to_offset(rva));
    let Some(start) = start else {
        return json!({"declared_count": count, "entries": [], "readable": false});
    };
    let shown = usize::try_from(count).unwrap_or(usize::MAX).min(max);
    let mut entries = Vec::new();
    for i in 0..shown {
        let Some(rva) = start.checked_add(i * entry).and_then(|o| r.u32_le(o)) else { break };
        let mut e = json!({"rva": hex(u64::from(rva)), "section": section_of(h, rva)});
        if stride > 0
            && let Some(extra) = start.checked_add(i * entry + 4).and_then(|o| r.slice(o, stride))
            && let Some(m) = e.as_object_mut()
        {
            m.insert("metadata".into(), json!(extra.iter().map(|b| format!("{b:02x}")).collect::<String>()));
        }
        entries.push(e);
    }
    json!({
        "declared_count": count,
        "stride_extra_bytes": stride,
        "entries": entries,
        "listed": entries.len(),
        "truncated": (entries.len() as u64) < count,
        "readable": true,
    })
}

/// The load-configuration directory. `None` when the file has none (or it is unreadable);
/// absent fields are `null` because the declared structure size ends before them.
pub fn load_config(data: &[u8], h: &PeHeaders, max_entries: usize) -> Option<Value> {
    let (rva, dir_size) = h.dir(10).filter(|(rva, size)| *rva != 0 && *size != 0)?;
    let off = h.rva_to_offset(rva)?;
    let r = Reader::new(data);
    let ps = if h.pe32_plus { 8 } else { 4 };
    let declared = r.u32_le(off)? as usize;
    // The size field is authoritative; a directory entry that disagrees is noted, not trusted.
    let size = declared.min(r.len().saturating_sub(off)).min(0x400);
    let mut c = Cursor { r: Reader::new(data), at: off, end: off.checked_add(size)?, ptr: ps };
    let _ = c.u32();
    let timestamp = c.u32();
    let major = c.u16();
    let minor = c.u16();
    let gf_clear = c.u32();
    let gf_set = c.u32();
    let cs_timeout = c.u32();
    for _ in 0..6 {
        let _ = c.ptr();
    }
    let heap_flags = c.u32();
    let csd = c.u16();
    let dependent = c.u16();
    let edit_list = c.ptr();
    let cookie = c.ptr();
    let seh_table = c.ptr();
    let seh_count = c.ptr();
    let cf_check = c.ptr();
    let cf_dispatch = c.ptr();
    let cf_table = c.ptr();
    let cf_count = c.ptr();
    let guard_flags = c.u32();
    let ci_flags = c.u16();
    let ci_catalog = c.u16();
    let ci_catalog_off = c.u32();
    let _ = c.u32();
    let iat_table = c.ptr();
    let iat_count = c.ptr();
    let lj_table = c.ptr();
    let lj_count = c.ptr();
    let dyn_reloc = c.ptr();
    let chpe = c.ptr();
    let rf_failure = c.ptr();
    let rf_failure_ptr = c.ptr();
    let dyn_reloc_off = c.u32();
    let dyn_reloc_sec = c.u16();
    let _ = c.u16();
    let rf_verify = c.ptr();
    let hotpatch_off = c.u32();
    let _ = c.u32();
    let enclave = c.ptr();
    let volatile = c.ptr();
    let eh_table = c.ptr();
    let eh_count = c.ptr();
    let xfg_check = c.ptr();
    let xfg_dispatch = c.ptr();
    let xfg_table_dispatch = c.ptr();
    let castguard = c.ptr();
    let memcpy = c.ptr();

    let ptr_json = |v: Option<u64>| v.map(|v| pointer(h, v)).unwrap_or(Value::Null);
    let mut m = Map::new();
    m.insert("declared_size".into(), json!(declared));
    m.insert("directory_entry_size".into(), json!(dir_size));
    m.insert("time_date_stamp".into(), json!(timestamp));
    m.insert("version".into(), json!(major.zip(minor).map(|(a, b)| format!("{a}.{b}"))));
    m.insert("global_flags_clear".into(), json!(gf_clear.map(u64::from).map(hex)));
    m.insert("global_flags_set".into(), json!(gf_set.map(u64::from).map(hex)));
    m.insert("critical_section_default_timeout".into(), json!(cs_timeout));
    m.insert("process_heap_flags".into(), json!(heap_flags.map(u64::from).map(hex)));
    m.insert("csd_version".into(), json!(csd));
    m.insert("dependent_load_flags".into(), json!(dependent.map(u64::from).map(hex)));
    m.insert("edit_list".into(), ptr_json(edit_list));

    // Security cookie: the pointer, and the value the file stores there.
    let cookie_json = cookie.map(|va| {
        let mut p = pointer(h, va);
        let value = va
            .checked_sub(h.image_base)
            .and_then(|v| u32::try_from(v).ok())
            .and_then(|rva| h.rva_to_offset(rva))
            .and_then(|o| if ps == 8 { r.u64_le(o) } else { r.u32_le(o).map(u64::from) });
        if let Some(o) = p.as_object_mut() {
            o.insert("stored_value".into(), json!(value.map(hex)));
        }
        p
    });
    m.insert("security_cookie".into(), cookie_json.unwrap_or(Value::Null));

    // SafeSEH handler table (32-bit images).
    if let (Some(table), Some(count)) = (seh_table, seh_count) {
        let mut t = rva_table(data, h, table, count, 0, max_entries);
        if let Some(o) = t.as_object_mut() {
            o.insert("table".into(), pointer(h, table));
        }
        m.insert("seh_handler_table".into(), if table == 0 && count == 0 { Value::Null } else { t });
    } else {
        m.insert("seh_handler_table".into(), Value::Null);
    }

    // Control-flow guard.
    let stride = guard_flags.map(|f| ((f >> 28) & 0xf) as usize).unwrap_or(0);
    let mut cfg = Map::new();
    cfg.insert("guard_flags".into(), json!(guard_flags.map(u64::from).map(hex)));
    cfg.insert("guard_flag_names".into(), json!(guard_flags.map(guard_flag_names)));
    cfg.insert("check_function_pointer".into(), ptr_json(cf_check));
    cfg.insert("dispatch_function_pointer".into(), ptr_json(cf_dispatch));
    cfg.insert(
        "function_table".into(),
        match (cf_table, cf_count) {
            (Some(t), Some(n)) if t != 0 || n != 0 => {
                let mut v = rva_table(data, h, t, n, stride, max_entries);
                if let Some(o) = v.as_object_mut() {
                    o.insert("table".into(), pointer(h, t));
                }
                v
            }
            _ => Value::Null,
        },
    );
    let simple_table = |t: Option<u64>, n: Option<u64>, stride: usize| match (t, n) {
        (Some(t), Some(n)) if t != 0 || n != 0 => {
            let mut v = rva_table(data, h, t, n, stride, max_entries);
            if let Some(o) = v.as_object_mut() {
                o.insert("table".into(), pointer(h, t));
            }
            v
        }
        _ => Value::Null,
    };
    cfg.insert("address_taken_iat_table".into(), simple_table(iat_table, iat_count, stride));
    cfg.insert("long_jump_target_table".into(), simple_table(lj_table, lj_count, stride));
    cfg.insert("eh_continuation_table".into(), simple_table(eh_table, eh_count, stride));
    cfg.insert("xfg_check_function_pointer".into(), ptr_json(xfg_check));
    cfg.insert("xfg_dispatch_function_pointer".into(), ptr_json(xfg_dispatch));
    cfg.insert("xfg_table_dispatch_function_pointer".into(), ptr_json(xfg_table_dispatch));
    cfg.insert("castguard_failure_mode".into(), ptr_json(castguard));
    cfg.insert("memcpy_function_pointer".into(), ptr_json(memcpy));
    cfg.insert("return_flow_failure_routine".into(), ptr_json(rf_failure));
    cfg.insert("return_flow_failure_routine_pointer".into(), ptr_json(rf_failure_ptr));
    cfg.insert("return_flow_verify_stack_pointer".into(), ptr_json(rf_verify));
    m.insert("control_flow_guard".into(), Value::Object(cfg));

    m.insert(
        "code_integrity".into(),
        match ci_flags {
            Some(f) => json!({"flags": f, "catalog": ci_catalog, "catalog_offset": ci_catalog_off}),
            None => Value::Null,
        },
    );
    m.insert("dynamic_value_reloc_table".into(), ptr_json(dyn_reloc));
    m.insert("dynamic_value_reloc_table_offset".into(), json!(dyn_reloc_off));
    m.insert("dynamic_value_reloc_table_section".into(), json!(dyn_reloc_sec));
    m.insert("hot_patch_table_offset".into(), json!(hotpatch_off));
    m.insert("enclave_configuration".into(), ptr_json(enclave));
    m.insert("volatile_metadata".into(), ptr_json(volatile));

    // Hybrid-architecture metadata (ARM64X and CHPE images): the pointer and its leading version word.
    m.insert(
        "chpe_metadata".into(),
        match chpe {
            Some(va) if va != 0 => {
                let mut p = pointer(h, va);
                let version = va.checked_sub(h.image_base).and_then(|v| u32::try_from(v).ok()).and_then(|rva| h.rva_to_offset(rva)).and_then(|o| r.u32_le(o));
                if let Some(o) = p.as_object_mut() {
                    o.insert("version".into(), json!(version));
                }
                p
            }
            Some(_) => Value::Null,
            None => Value::Null,
        },
    );
    Some(Value::Object(m))
}

/// The thread-local-storage directory with its callbacks. `None` when the file has none.
pub fn tls_directory(data: &[u8], h: &PeHeaders, max_callbacks: usize) -> Option<Value> {
    let (rva, _) = h.dir(9).filter(|(rva, size)| *rva != 0 && *size != 0)?;
    let off = h.rva_to_offset(rva)?;
    let r = Reader::new(data);
    let ps = if h.pe32_plus { 8 } else { 4 };
    let rd = |o: usize| if ps == 8 { r.u64_le(o) } else { r.u32_le(o).map(u64::from) };
    let start = rd(off)?;
    let end = rd(off + ps)?;
    let index = rd(off + 2 * ps)?;
    let callbacks_va = rd(off + 3 * ps)?;
    let zero_fill = r.u32_le(off + 4 * ps)?;
    let characteristics = r.u32_le(off + 4 * ps + 4)?;
    let alignment = (characteristics >> 20) & 0xf;
    let mut callbacks = Vec::new();
    let mut truncated = false;
    let mut terminated = false;
    if let Some(base) =
        callbacks_va.checked_sub(h.image_base).filter(|_| callbacks_va != 0).and_then(|v| u32::try_from(v).ok()).and_then(|rva| h.rva_to_offset(rva))
    {
        for i in 0..=max_callbacks {
            let Some(v) = rd(base + i * ps) else { break };
            if v == 0 {
                terminated = true;
                break;
            }
            if i == max_callbacks {
                truncated = true;
                break;
            }
            let p = pointer(h, v);
            callbacks.push(p);
        }
    }
    Some(json!({
        "start_address_of_raw_data": pointer(h, start),
        "end_address_of_raw_data": pointer(h, end),
        "raw_data_size": end.saturating_sub(start),
        "address_of_index": pointer(h, index),
        "address_of_callbacks": pointer(h, callbacks_va),
        "size_of_zero_fill": zero_fill,
        "characteristics": hex(u64::from(characteristics)),
        "alignment": if alignment == 0 { Value::Null } else { json!(1u64 << (alignment - 1)) },
        "callbacks": callbacks,
        "callbacks_truncated": truncated,
        "callbacks_terminated": terminated,
    }))
}

/// The import hash: MD5 of the comma-joined `library.function` list of the normal import
/// directory in table order (library names lower-cased without `.dll`/`.ocx`/`.sys`, ordinal
/// imports as `ordN`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ImportHash {
    /// `None` when the sequence is not complete or not comparable (see `reason`).
    pub hash: Option<String>,
    /// Rows hashed.
    pub rows: usize,
    pub reason: Option<String>,
}

/// Libraries whose ordinals other tools translate to names through a table; hashing their
/// ordinal imports as `ordN` would not match, so such files get no hash.
const ORDINAL_NAME_TABLES: [&str; 3] = ["ws2_32", "wsock32", "oleaut32"];

pub fn import_hash(table: &ImportTable) -> ImportHash {
    let rows: Vec<_> = table.rows.iter().filter(|r| r.kind == ImportKind::Normal).collect();
    if rows.is_empty() {
        return ImportHash { hash: None, rows: 0, reason: Some("the file has no import directory rows".into()) };
    }
    if table.truncated {
        return ImportHash { hash: None, rows: rows.len(), reason: Some("the import list was cut short, so the sequence is incomplete".into()) };
    }
    let mut parts = Vec::with_capacity(rows.len());
    for r in &rows {
        let lower = r.library.to_lowercase();
        let lib = match lower.rsplit_once('.') {
            Some((stem, "dll" | "ocx" | "sys")) => stem.to_string(),
            _ => lower.clone(),
        };
        let func = match (&r.name, r.ordinal) {
            (Some(n), _) => n.to_lowercase(),
            (None, Some(o)) => {
                if ORDINAL_NAME_TABLES.contains(&lib.as_str()) {
                    return ImportHash {
                        hash: None,
                        rows: rows.len(),
                        reason: Some(format!("{lib} is imported by ordinal; its ordinal-to-name table is not built in, so the hash would not be comparable")),
                    };
                }
                format!("ord{o}")
            }
            (None, None) => {
                return ImportHash { hash: None, rows: rows.len(), reason: Some("an import row has neither a name nor an ordinal".into()) };
            }
        };
        parts.push(format!("{lib}.{func}"));
    }
    ImportHash { hash: Some(md5_hex(parts.join(",").as_bytes())), rows: rows.len(), reason: None }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pe::{ImportRow, ImportTable};

    fn row(lib: &str, name: &str) -> ImportRow {
        ImportRow { library: lib.into(), kind: ImportKind::Normal, name: Some(name.into()), ordinal: None, hint: None, slot_va: None, bound: false }
    }

    #[test]
    fn import_hash_ignores_case_and_extension_but_not_order() {
        let a = ImportTable { rows: vec![row("KERNEL32.dll", "CreateFileW"), row("user32.DLL", "MessageBoxA")], ..ImportTable::default() };
        let b = ImportTable { rows: vec![row("kernel32.dll", "createfilew"), row("USER32.dll", "messageboxa")], ..ImportTable::default() };
        let swapped = ImportTable { rows: vec![row("user32.dll", "MessageBoxA"), row("kernel32.dll", "CreateFileW")], ..ImportTable::default() };
        assert_eq!(import_hash(&a), import_hash(&b));
        assert!(import_hash(&a).hash.is_some());
        assert_ne!(import_hash(&a).hash, import_hash(&swapped).hash);
    }

    #[test]
    fn import_hash_refuses_an_incomplete_sequence() {
        let t = ImportTable { rows: vec![row("a.dll", "f")], truncated: true, ..ImportTable::default() };
        let h = import_hash(&t);
        assert!(h.hash.is_none() && h.reason.is_some());
    }

    const BASE: u64 = 0x1_4000_0000;

    /// A PE32+ file with one section at RVA 0x1000 (file offset 0x200) holding a load-config
    /// block, a TLS directory and the tables they point at.
    fn pe_with_directories(declared_size: u32) -> Vec<u8> {
        let mut b = vec![0u8; 0x800];
        let w16 = |b: &mut Vec<u8>, o: usize, v: u16| b[o..o + 2].copy_from_slice(&v.to_le_bytes());
        let w32 = |b: &mut Vec<u8>, o: usize, v: u32| b[o..o + 4].copy_from_slice(&v.to_le_bytes());
        let w64 = |b: &mut Vec<u8>, o: usize, v: u64| b[o..o + 8].copy_from_slice(&v.to_le_bytes());
        b[0..2].copy_from_slice(b"MZ");
        w32(&mut b, 0x3c, 0x80);
        b[0x80..0x84].copy_from_slice(b"PE  ");
        w16(&mut b, 0x84, 0x8664);
        w16(&mut b, 0x86, 1);
        w16(&mut b, 0x94, 0xf0);
        w16(&mut b, 0x98, 0x20b);
        w64(&mut b, 0xb0, BASE);
        w32(&mut b, 0xd4, 0x200);
        w32(&mut b, 0x104, 16);
        w32(&mut b, 0x150, 0x1300);
        w32(&mut b, 0x154, 0x28);
        w32(&mut b, 0x158, 0x1000);
        w32(&mut b, 0x15c, declared_size);
        let s = 0x188;
        b[s..s + 5].copy_from_slice(b".data");
        w32(&mut b, s + 8, 0x600);
        w32(&mut b, s + 12, 0x1000);
        w32(&mut b, s + 16, 0x600);
        w32(&mut b, s + 20, 0x200);
        let at = |rva: usize| 0x200 + (rva - 0x1000);
        // Load config.
        let lc = at(0x1000);
        w32(&mut b, lc, 0x140);
        w64(&mut b, lc + 88, BASE + 0x1100);
        w64(&mut b, lc + 128, BASE + 0x1140);
        w64(&mut b, lc + 136, 3);
        w32(&mut b, lc + 144, 0x100 | 0x400 | 0x0040_0000 | (4 << 28));
        w64(&mut b, lc + 264, BASE + 0x1200);
        w64(&mut b, lc + 272, 2);
        w64(&mut b, at(0x1100), 0x2b99_2ddf_a232);
        for (i, rva) in [0x2000u32, 0x2040, 0x2080].into_iter().enumerate() {
            w32(&mut b, at(0x1140) + i * 8, rva);
        }
        w32(&mut b, at(0x1200), 0x2100);
        w32(&mut b, at(0x1204), 0x2200);
        // TLS directory and two callbacks.
        let t = at(0x1300);
        w64(&mut b, t, BASE + 0x1400);
        w64(&mut b, t + 8, BASE + 0x1410);
        w64(&mut b, t + 16, BASE + 0x1420);
        w64(&mut b, t + 24, BASE + 0x1440);
        w32(&mut b, t + 36, 0x30_0000);
        w64(&mut b, at(0x1440), BASE + 0x1500);
        w64(&mut b, at(0x1448), BASE + 0x1510);
        b
    }

    #[test]
    fn load_config_reports_cookie_guard_tables_and_absent_fields() {
        let data = pe_with_directories(0x140);
        let h = crate::pe::headers(&data).unwrap();
        let lc = load_config(&data, &h, 16).unwrap();
        assert_eq!(lc["security_cookie"]["va"], format!("{:#x}", BASE + 0x1100));
        assert_eq!(lc["security_cookie"]["stored_value"], "0x2b992ddfa232");
        let cfg = &lc["control_flow_guard"];
        let names = cfg["guard_flag_names"].as_array().unwrap();
        assert!(names.iter().any(|n| n == "CF_FUNCTION_TABLE_PRESENT"));
        let table = &cfg["function_table"];
        assert_eq!(table["declared_count"], 3);
        assert_eq!(table["stride_extra_bytes"], 4);
        assert_eq!(table["entries"].as_array().unwrap().len(), 3);
        assert_eq!(table["entries"][1]["rva"], "0x2040");
        assert_eq!(cfg["eh_continuation_table"]["entries"].as_array().unwrap().len(), 2);
        // The table limit is honoured and says so.
        let cut = load_config(&data, &h, 1).unwrap();
        assert_eq!(cut["control_flow_guard"]["function_table"]["listed"], 1);
        assert_eq!(cut["control_flow_guard"]["function_table"]["truncated"], true);
    }

    #[test]
    fn security_cookie_protection_follows_the_pointer_and_the_unused_flag() {
        let protects = |data: &[u8]| {
            let h = crate::pe::headers(data).unwrap();
            security_cookie_protects(load_config(data, &h, 1).as_ref())
        };
        let data = pe_with_directories(0x140);
        assert_eq!(protects(&data), Some(true));
        // The load-config block sits at file offset 0x200: cookie pointer at +88, guard flags at +144.
        let mut zero = data.clone();
        zero[0x200 + 88..0x200 + 96].fill(0);
        assert_eq!(protects(&zero), Some(false));
        let mut unused = data.clone();
        let flags = u32::from_le_bytes(unused[0x200 + 144..0x200 + 148].try_into().unwrap()) | 0x800;
        unused[0x200 + 144..0x200 + 148].copy_from_slice(&flags.to_le_bytes());
        assert_eq!(protects(&unused), Some(false));
        // A configuration that ends before the cookie field says nothing.
        let mut short = data;
        short[0x200..0x204].copy_from_slice(&0x40u32.to_le_bytes());
        assert_eq!(protects(&short), None);
    }

    #[test]
    fn binary_canary_agrees_with_the_load_config_cookie() {
        let data = pe_with_directories(0x140);
        let b = crate::binary::parse_binary(&data).unwrap();
        assert_eq!(b.mitigations.canary, Some(true));
    }

    #[test]
    fn fields_past_the_declared_size_are_null_not_zero() {
        let data = pe_with_directories(0x60);
        let mut short = data.clone();
        short[0x200..0x204].copy_from_slice(&0x60u32.to_le_bytes());
        let h = crate::pe::headers(&short).unwrap();
        let lc = load_config(&short, &h, 16).unwrap();
        assert!(lc["security_cookie"].is_object());
        assert!(lc["control_flow_guard"]["guard_flags"].is_null());
        assert!(lc["control_flow_guard"]["function_table"].is_null());
        assert!(lc["hot_patch_table_offset"].is_null());
    }

    #[test]
    fn tls_callbacks_are_listed_with_their_places() {
        let data = pe_with_directories(0x140);
        let h = crate::pe::headers(&data).unwrap();
        let t = tls_directory(&data, &h, 16).unwrap();
        let cbs = t["callbacks"].as_array().unwrap();
        assert_eq!(cbs.len(), 2);
        assert_eq!(cbs[0]["rva"], "0x1500");
        assert_eq!(cbs[0]["section"], ".data");
        assert_eq!(t["callbacks_terminated"], true);
        assert_eq!(t["alignment"], 4);
        assert_eq!(tls_directory(&data, &h, 1).unwrap()["callbacks_truncated"], true);
    }

    #[test]
    fn guard_flags_decode() {
        let names = guard_flag_names(0x100 | 0x400 | 0x0040_0000);
        assert!(names.contains(&"CF_INSTRUMENTED") && names.contains(&"EH_CONTINUATION_TABLE_PRESENT"));
        assert!(!names.contains(&"XFG_ENABLED"));
    }
}
