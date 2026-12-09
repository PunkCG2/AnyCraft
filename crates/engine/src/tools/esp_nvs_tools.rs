//! ESP32 non-volatile storage (NVS) partitions, decoded with the built-in engine: the key-value
//! pairs an ESP-IDF device keeps in flash (settings, Wi-Fi credentials, calibration), read from a
//! partition file or from a 4096-byte aligned slice of a raw flash dump. Nothing is decrypted.

use super::native_common::spec;
use super::static_input::{Input, builder, default_max, format_err, load};
use crate::tool::{Ctx, Effects, Requires, ToolOutput, ToolSpec, Toolset, parse_params, schema_of};
use craft_anything_evidence::{Confidence, Coverage, Limitation, Location, ToolError, sha256_hex};
use craft_anything_formats::esp_nvs::{self as nvs, PAGE_SIZE, Value as V};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;

pub fn specs() -> Vec<ToolSpec> {
    vec![spec(
        "firmware_esp_nvs_show",
        "ESP32 stored settings (NVS)",
        "Decode the non-volatile storage (NVS) partition of an ESP32 device (ESP-IDF format versions 1 and 2): an NVS partition file, or a 4096-byte aligned slice of a raw flash dump (partition_offset, partition_bytes). Without partition_offset, a full flash dump with a partition table (at 0x8000, or moved to another 4096-byte boundary before 1 MiB) gets that table's NVS partitions listed to choose from. Page-header, entry-header and variable-data checksums (CRC-32) are verified; the namespace table is rebuilt; u8 to u64, i8 to i64, strings, single-entry blobs and multi-chunk blobs are decoded; damaged entries are reported and skipped, the slots after them are still read; corrupt pages and pages that look XTS-AES encrypted are flagged (nothing is decrypted). Entries are paged (offset/limit) and can be narrowed to one namespace. Strings and numbers whose key looks like a secret (password, key, token, PIN), and all blob contents, show only type and size (blobs also a SHA-256 prefix; secrets get no digest) unless include_values is true.",
        "Read the settings stored in an ESP32's flash (Wi-Fi name, saved values, calibration), with secrets hidden unless you ask.",
        Toolset::Formats,
        Effects::EVIDENCE,
        Requires::Nothing,
        schema_of::<Params>,
        firmware_esp_nvs_show,
    )]
}

fn d_limit() -> usize {
    200
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Params {
    /// Absolute path of the NVS partition or flash dump; the active target when omitted.
    #[serde(default)]
    pub path: Option<String>,
    /// Byte offset of the NVS partition inside the file (a multiple of 4096). Omit for a file that is
    /// the partition itself, or to list the NVS partitions of a full flash dump.
    #[serde(default)]
    pub partition_offset: Option<u64>,
    /// Size of the partition in bytes (a multiple of 4096); default: to the end of the file.
    #[serde(default)]
    pub partition_bytes: Option<u64>,
    /// Show values that look like secrets and blob contents (default false: type, size and a hash only).
    #[serde(default)]
    pub include_values: bool,
    /// Only entries of this namespace.
    #[serde(default)]
    pub namespace: Option<String>,
    /// First entry of the page.
    #[serde(default)]
    pub offset: usize,
    /// Entries per page (1..=5000, default 200).
    #[serde(default = "d_limit")]
    pub limit: usize,
}

/// Longest string or blob preview copied out with `include_values` (bytes).
const MAX_SHOWN: usize = 1024;

/// A key or namespace that suggests a credential. Over-hiding is the safe side.
fn looks_secret(namespace: Option<&str>, key: &str) -> bool {
    const PARTS: &[&str] =
        &["pass", "pwd", "pswd", "psk", "secret", "token", "auth", "cred", "private", "cert", "salt", "apikey", "api_key", "seed", "wpa", "otp"];
    const WORDS: &[&str] = &["key", "keys", "pin", "pw", "sk", "pmk", "mac_key"];
    let hay = |s: &str| {
        let l = s.to_ascii_lowercase();
        PARTS.iter().any(|p| l.contains(p)) || l.split(|c: char| !c.is_ascii_alphanumeric()).any(|w| WORDS.contains(&w))
    };
    hay(key) || namespace.is_some_and(hay)
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn value_bytes(v: &V) -> Vec<u8> {
    match v {
        V::Uint(n) => n.to_le_bytes().to_vec(),
        V::Int(n) => n.to_le_bytes().to_vec(),
        V::Text(s) => s.as_bytes().to_vec(),
        V::Bytes(b) => b.clone(),
    }
}

fn item_json(it: &nvs::Item, include_values: bool) -> Value {
    let is_blob = it.item_type == "blob";
    let secret = looks_secret(it.namespace.as_deref(), &it.key);
    let hidden = !include_values && (is_blob || secret);
    let mut v = json!({
        "namespace": it.namespace,
        "namespace_index": it.namespace_index,
        "key": it.key,
        "type": it.item_type,
        "size": it.size,
        "page": it.page,
        "slot": it.slot,
        "superseded": it.superseded,
        "looks_secret": secret,
    });
    let Value::Object(m) = &mut v else { return v };
    if is_blob {
        m.insert("chunks".into(), json!(it.chunks));
        m.insert("complete".into(), json!(it.complete));
    }
    if hidden {
        m.insert("value_hidden".into(), json!(true));
        // A blob's digest helps match it across dumps. A secret's would let a short password or
        // PIN be found by trying candidates, so a secret gets none.
        if !secret {
            let digest = sha256_hex(&value_bytes(&it.value));
            m.insert("sha256_prefix".into(), json!(digest.get(..16)));
        }
        return v;
    }
    match &it.value {
        V::Uint(n) => {
            m.insert("value".into(), json!(n));
        }
        V::Int(n) => {
            m.insert("value".into(), json!(n));
        }
        V::Text(s) => {
            let cut = s.floor_char_boundary(s.len().min(MAX_SHOWN));
            m.insert("value".into(), json!(s.get(..cut)));
            m.insert("value_truncated".into(), json!(cut < s.len()));
            m.insert("valid_utf8".into(), json!(it.valid_utf8));
        }
        V::Bytes(b) => {
            let cut = b.len().min(MAX_SHOWN);
            m.insert("value_hex".into(), json!(hex(b.get(..cut).unwrap_or(&[]))));
            m.insert("value_truncated".into(), json!(cut < b.len()));
        }
    }
    v
}

fn page_json(p: &nvs::PageInfo) -> Value {
    json!({
        "page": p.index,
        "offset": p.offset,
        "state": p.state,
        "blank": p.blank,
        "sequence": p.seq,
        "format_version": p.version,
        "header_crc_ok": p.header_crc_ok,
        "entries_written": p.written,
        "entries_erased": p.erased,
        "entries_damaged": p.damaged,
        "looks_encrypted": p.looks_encrypted,
    })
}

fn partition_json(e: &nvs::PartitionEntry, file_len: usize) -> Value {
    let end = u64::from(e.offset) + u64::from(e.size);
    json!({
        "label": e.label,
        "type": e.kind_name(),
        "subtype": e.subtype_name(),
        "offset": e.offset,
        "offset_hex": format!("{:#x}", e.offset),
        "bytes": e.size,
        "is_nvs": e.is_nvs(),
        "holds_nvs_keys": e.is_nvs_keys(),
        "inside_file": end <= file_len as u64,
        "encrypted_flag": e.flags & 1 != 0,
    })
}

fn common_limitations() -> Vec<Limitation> {
    vec![
        Limitation::new(
            "no_decryption",
            "Nothing is decrypted. A partition encrypted with the flash-encryption feature (XTS-AES) shows only as pages of noise; its keys live in a separate keys partition and are never read.",
        ),
        Limitation::new(
            "checksum_convention",
            "Checksums are CRC-32 with the register started at zero and inverted at the end (the zlib call with seed 0xFFFFFFFF), as the format description gives it; this was checked against synthetic partitions written from that description, not against a device's own dump.",
        ),
        Limitation::new(
            "stale_entries",
            "A key can appear several times (the store appends and erases later); the newest by page sequence number and slot is the live one, older copies are marked superseded.",
        ),
    ]
}

fn firmware_esp_nvs_show(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: Params = parse_params(params)?;
    if !(1..=5000).contains(&p.limit) {
        return Err(ToolError::invalid("limit must be 1..=5000"));
    }
    let input = load(ctx, p.path.as_deref(), default_max(ctx))?;
    let len = input.bytes.len();
    let table = nvs::partition_table(&input.bytes);

    // Which bytes are the partition.
    let (start, end, sliced) = match (p.partition_offset, p.partition_bytes) {
        (None, None) if !nvs::looks_like_partition(&input.bytes) && !table.is_empty() => {
            return offer_partitions(ctx, &p, &input, &table);
        }
        (None, None) => (0usize, len - len % PAGE_SIZE, false),
        (off, bytes) => {
            let off = off.unwrap_or(0);
            let start = usize::try_from(off).ok().filter(|s| s % PAGE_SIZE == 0 && *s < len);
            let Some(start) = start else {
                return Err(ToolError::invalid(format!("partition_offset {off:#x} must be a multiple of 4096 and inside the file ({len} bytes)")));
            };
            let size = match bytes {
                Some(b) => usize::try_from(b).ok().filter(|b| b % PAGE_SIZE == 0 && *b >= PAGE_SIZE),
                None => Some((len - start) / PAGE_SIZE * PAGE_SIZE).filter(|b| *b >= PAGE_SIZE),
            };
            let Some(size) = size.filter(|s| start.checked_add(*s).is_some_and(|e| e <= len)) else {
                return Err(ToolError::invalid(format!(
                    "partition_bytes must be a multiple of 4096, at least 4096 and end inside the file ({} bytes after the offset)",
                    len - start
                )));
            };
            (start, start + size, true)
        }
    };
    let data = input.bytes.get(start..end).unwrap_or(&[]);
    ctx.report(None, format!("Decoding {} page(s) of NVS from {}", data.len() / PAGE_SIZE, input.name));
    let n = nvs::decode(data).map_err(|e| format_err(e, "an ESP32 NVS partition (at least one 4096-byte page)"))?;

    let readable_pages = n.pages.iter().filter(|p| p.version.is_some()).count();
    let mut namespaces: BTreeMap<u8, (String, usize)> = n.namespaces.iter().map(|x| (x.index, (x.name.clone(), 0))).collect();
    for it in n.items.iter().filter(|i| !i.superseded) {
        if let Some(e) = namespaces.get_mut(&it.namespace_index) {
            e.1 += 1;
        }
    }
    let wanted: Vec<&nvs::Item> = n.items.iter().filter(|i| p.namespace.as_deref().is_none_or(|ns| i.namespace.as_deref() == Some(ns))).collect();
    if let Some(ns) = &p.namespace
        && wanted.is_empty()
        && !n.namespaces.iter().any(|x| &x.name == ns)
    {
        return Err(ToolError::invalid(format!(
            "no namespace {ns:?}; this partition has {}",
            if n.namespaces.is_empty() { "none".to_string() } else { n.namespaces.iter().map(|x| format!("{:?}", x.name)).collect::<Vec<_>>().join(", ") }
        )));
    }
    let rendered: Vec<Value> = wanted.iter().skip(p.offset).take(p.limit).map(|it| item_json(it, p.include_values)).collect();
    let cov = Coverage::page(rendered.len() as u64, wanted.len() as u64, p.offset as u64);
    let hidden = rendered.iter().filter(|v| v["value_hidden"] == true).count();
    let live = n.items.iter().filter(|i| !i.superseded).count();
    // A page with an NVS state word whose header fails its checksum is corrupt. A page with no
    // state word at all, not blank and not near-random, holds other data: the partition runs past
    // the stored settings, or the space was reused.
    let corrupt = n.pages.iter().filter(|p| p.state == "corrupt" || !p.header_crc_ok && !p.blank && p.state != "unknown").count();
    let foreign = n.pages.iter().filter(|p| p.state == "unknown" && !p.header_crc_ok && !p.blank && !p.looks_encrypted).count();
    let encrypted = n.pages.iter().filter(|p| p.looks_encrypted).count();
    let damaged: usize = n.pages.iter().map(|p| p.damaged).sum();

    let mut summary = format!(
        "{}: {} NVS page(s), {} readable{}; {} namespace(s), {live} live entr{} ({} stale).",
        input.name,
        n.pages.len(),
        readable_pages,
        n.format_version.map(|v| format!(" ({v})")).unwrap_or_default(),
        n.namespaces.len(),
        if live == 1 { "y" } else { "ies" },
        n.items.len() - live,
    );
    if damaged > 0 {
        summary.push_str(&format!(" {damaged} damaged entr{} skipped.", if damaged == 1 { "y" } else { "ies" }));
    }
    if n.likely_encrypted {
        summary.push_str(" The pages look encrypted (flash encryption): nothing could be read.");
    } else if encrypted > 0 {
        summary.push_str(&format!(" {encrypted} page(s) look encrypted."));
    }
    if corrupt > 0 {
        summary.push_str(&format!(" {corrupt} page(s) corrupt."));
    }
    if foreign > 0 {
        summary.push_str(&format!(" {foreign} page(s) hold other data, not NVS pages."));
    }
    if hidden > 0 {
        summary.push_str(&format!(" {hidden} value(s) hidden (include_values shows them)."));
    }

    let mut lims = common_limitations();
    if n.likely_encrypted {
        lims.push(Limitation::new(
            "looks_encrypted",
            format!("{encrypted} of {} non-blank page(s) are near-random with no valid header; this is what an XTS-AES encrypted NVS partition looks like. Decrypt it with its key first.", n.pages.iter().filter(|p| !p.blank).count()),
        ));
    }
    if corrupt > 0 || damaged > 0 {
        lims.push(Limitation::new(
            "damage_skipped",
            "Corrupt pages are not read and damaged entries are skipped; values in them are missing from the list, not absent from the device.",
        ));
    }
    if n.issues_total > n.issues.len() {
        lims.push(Limitation::new("issues_capped", format!("{} problems found; the first {} are listed.", n.issues_total, n.issues.len())));
    }
    if n.items.iter().any(|i| i.namespace.is_none()) {
        lims.push(Limitation::new(
            "namespace_lost",
            "Some entries use a namespace index no entry defines (the namespace entry is damaged or erased); they are listed without a namespace name.",
        ));
    }
    if n.orphan_chunks > 0 {
        lims.push(Limitation::new("blob_chunks_unclaimed", format!("{} blob chunk(s) belong to no blob index and are not shown.", n.orphan_chunks)));
    }
    if !sliced && len % PAGE_SIZE != 0 {
        lims.push(Limitation::new("trailing_bytes", format!("The file is not a whole number of pages; the last {} byte(s) were ignored.", len % PAGE_SIZE)));
    }
    if !sliced && !table.is_empty() {
        lims.push(Limitation::new(
            "also_a_flash_dump",
            format!(
                "The file also holds a partition table at {:#x}; the whole file was read as one NVS partition because it starts with NVS pages.",
                nvs::partition_table_offset(&input.bytes).unwrap_or(nvs::PARTITION_TABLE_AT)
            ),
        ));
    }

    let locations: Vec<Location> = wanted
        .iter()
        .skip(p.offset)
        .take(rendered.len().min(50))
        .map(|it| Location::new("file_offset", format!("{:#x}", start + nvs_slot_offset(it.page, it.slot))).with_label(it.key.clone()))
        .collect();
    let ev = builder(
        ctx,
        "firmware_esp_nvs_show",
        input.subject.clone(),
        json!({"path": p.path, "partition_offset": p.partition_offset, "partition_bytes": p.partition_bytes, "include_values": p.include_values, "namespace": p.namespace, "offset": p.offset, "limit": p.limit}),
    )
    .result(json!({
        "path": input.path,
        "size": len,
        "partition": {"offset": start, "offset_hex": format!("{start:#x}"), "bytes": end - start, "pages": (end - start) / PAGE_SIZE, "slice_of_larger_file": sliced},
        "format_version": n.format_version,
        "namespaces": namespaces.iter().map(|(i, (name, c))| json!({"index": i, "name": name, "live_entries": c})).collect::<Vec<_>>(),
        "entries_total": wanted.len(),
        "live_entries": live,
        "entries": rendered,
        "values_shown": p.include_values,
        "values_hidden_on_this_page": hidden,
        "pages": n.pages.iter().take(512).map(page_json).collect::<Vec<_>>(),
        "pages_listed": n.pages.len().min(512),
        "pages_total": n.pages.len(),
        "encryption": {"looks_encrypted": n.likely_encrypted, "pages_like_noise": encrypted},
        "corrupt_pages": corrupt,
        "non_nvs_pages": foreign,
        "damaged_entries": damaged,
        "issues": n.issues.iter().map(|i| json!({"code": i.code, "page": i.page, "slot": i.slot, "detail": i.detail})).collect::<Vec<_>>(),
        "issues_total": n.issues_total,
    }))
    .summary(summary)
    .confidence(Confidence::Derived)
    .limitations(lims)
    .coverage(cov)
    .locations(locations)
    .build()?;
    Ok(ToolOutput::evidence(ev))
}

fn nvs_slot_offset(page: usize, slot: usize) -> usize {
    page * PAGE_SIZE + 64 + slot * 32
}

/// A flash dump with a partition table and no partition chosen: list what could be decoded.
fn offer_partitions(ctx: &mut Ctx<'_>, p: &Params, input: &Input, table: &[nvs::PartitionEntry]) -> Result<ToolOutput, ToolError> {
    let len = input.bytes.len();
    let nvs_parts: Vec<&nvs::PartitionEntry> = table.iter().filter(|e| e.is_nvs()).collect();
    let rows: Vec<Value> = table.iter().map(|e| partition_json(e, len)).collect();
    let summary = if nvs_parts.is_empty() {
        format!("{} has an ESP32 partition table ({} partition(s)) but none of subtype nvs.", input.name, table.len())
    } else {
        format!(
            "{} is a flash dump with {} NVS partition(s): {}. Call again with partition_offset (and partition_bytes) to decode one.",
            input.name,
            nvs_parts.len(),
            nvs_parts.iter().map(|e| format!("{:?} at {:#x} ({} bytes)", e.label, e.offset, e.size)).collect::<Vec<_>>().join(", ")
        )
    };
    let mut lims = vec![Limitation::new(
        "partitions_not_decoded",
        "Only the partition table was read; no partition was decoded. Pass partition_offset and partition_bytes of one of the nvs partitions.",
    )];
    if table.iter().any(|e| e.is_nvs_keys()) {
        lims.push(Limitation::new(
            "keys_partition_present",
            "An nvs_keys partition exists: this device may use encrypted NVS. Its keys are not read here and nothing is decrypted.",
        ));
    }
    if table.iter().any(|e| u64::from(e.offset) + u64::from(e.size) > len as u64) {
        lims.push(Limitation::new(
            "partition_outside_file",
            "Some partitions extend past the end of the file (a partial dump); those cannot be decoded in full.",
        ));
    }
    let ev = builder(
        ctx,
        "firmware_esp_nvs_show",
        input.subject.clone(),
        json!({"path": p.path, "partition_offset": p.partition_offset, "partition_bytes": p.partition_bytes}),
    )
    .result(json!({
        "path": input.path,
        "size": len,
        "decoded": false,
        "partition_table_offset": nvs::partition_table_offset(&input.bytes),
        "partitions": rows,
        "nvs_partitions": nvs_parts.iter().map(|e| partition_json(e, len)).collect::<Vec<_>>(),
        "next": nvs_parts.first().map(|e| json!({"tool": "firmware_esp_nvs_show", "args": {"path": input.path, "partition_offset": e.offset, "partition_bytes": e.size}})),
    }))
    .summary(summary)
    .confidence(Confidence::Observed)
    .limitations(lims)
    .coverage(Coverage::complete(table.len() as u64))
    .build()?;
    Ok(ToolOutput::evidence(ev))
}

#[cfg(test)]
mod tests {
    use super::super::native_common::test_support::{call, call_err};
    use crate::Engine;
    use craft_anything_testkit::esp_nvs as fx;
    use serde_json::json;

    fn sample() -> Vec<u8> {
        let mut b = fx::Builder::new(3);
        b.namespace("nvs.net80211", 1);
        b.namespace("app", 2);
        b.string(1, "sta.ssid", "HomeNet");
        b.string(1, "sta.pswd", "correct horse battery");
        b.int(2, "boots", 0x04, 41);
        b.int(2, "pin_code", 0x02, 1234);
        b.blob_v2(2, "calib", &(0..3000u32).map(|i| i as u8).collect::<Vec<_>>(), 0, 1000);
        b.finish()
    }

    fn entry<'a>(v: &'a serde_json::Value, key: &str) -> &'a serde_json::Value {
        v["result"]["entries"].as_array().unwrap().iter().find(|e| e["key"] == key).unwrap_or_else(|| panic!("no {key} in {}", v["result"]["entries"]))
    }

    #[test]
    fn a_page_of_other_data_is_not_called_corrupt() {
        let mut img = sample();
        // A page of program text after the stored settings, as when a partition is reused.
        let text = b"netconn_gethostbyname: invalid name\0scan done\0";
        img.extend(text.iter().cycle().take(4096));
        let p = craft_anything_testkit::temp_file("nvs.bin", &img);
        let e = Engine::new(crate::testing::session());
        let v = call(&e, "firmware_esp_nvs_show", json!({"path": p}));
        assert_eq!(v["result"]["non_nvs_pages"], 1, "{}", v["summary"]);
        assert_eq!(v["result"]["corrupt_pages"], 0, "{}", v["summary"]);
    }

    #[test]
    fn secrets_and_blobs_are_hidden_until_asked_for() {
        let p = craft_anything_testkit::temp_file("nvs.bin", &sample());
        let e = Engine::new(crate::testing::session());
        let v = call(&e, "firmware_esp_nvs_show", json!({"path": p}));
        assert_eq!(entry(&v, "sta.ssid")["value"], "HomeNet");
        assert_eq!(entry(&v, "boots")["value"], 41);
        for k in ["sta.pswd", "pin_code", "calib"] {
            let x = entry(&v, k);
            assert_eq!(x["value_hidden"], true, "{k}");
            assert!(x.get("value").is_none() && x.get("value_hex").is_none(), "{k}: {x}");
            assert!(x["size"].as_u64().unwrap() > 0, "{k}");
            // A secret's digest would let a short value be guessed; only non-secret blobs get one.
            assert_eq!(x.get("sha256_prefix").is_some(), !x["looks_secret"].as_bool().unwrap(), "{k}: {x}");
        }
        assert!(!v.to_string().contains("correct horse"), "the hidden password must not appear anywhere in the evidence");
        let shown = call(&e, "firmware_esp_nvs_show", json!({"path": p, "include_values": true}));
        assert_eq!(entry(&shown, "sta.pswd")["value"], "correct horse battery");
        assert_eq!(entry(&shown, "calib")["size"], 3000);
        assert!(entry(&shown, "calib")["value_hex"].as_str().unwrap().starts_with("000102"));
        // The hash stays the same either way, so two dumps can be compared without showing values.
        assert!(v["limitations"].as_array().unwrap().iter().any(|l| l["code"] == "no_decryption"));
    }

    #[test]
    fn namespace_filter_and_paging() {
        let p = craft_anything_testkit::temp_file("nvs.bin", &sample());
        let e = Engine::new(crate::testing::session());
        let v = call(&e, "firmware_esp_nvs_show", json!({"path": p, "namespace": "app"}));
        let keys: Vec<_> = v["result"]["entries"].as_array().unwrap().iter().map(|x| x["key"].as_str().unwrap().to_string()).collect();
        assert!(keys.contains(&"boots".to_string()) && !keys.contains(&"sta.ssid".to_string()), "{keys:?}");
        let one = call(&e, "firmware_esp_nvs_show", json!({"path": p, "limit": 1}));
        assert_eq!(one["result"]["entries"].as_array().unwrap().len(), 1);
        assert!(one["coverage"]["next_offset"].as_u64().is_some());
        assert!(call_err(&e, "firmware_esp_nvs_show", json!({"path": p, "namespace": "nope"})).message.contains("nope"));
    }

    #[test]
    fn a_full_dump_offers_its_nvs_partitions_and_a_slice_decodes() {
        let dump = fx::flash_dump(&sample());
        let p = craft_anything_testkit::temp_file("flash.bin", &dump);
        let e = Engine::new(crate::testing::session());
        let v = call(&e, "firmware_esp_nvs_show", json!({"path": p}));
        assert_eq!(v["result"]["decoded"], false);
        let nvs = &v["result"]["nvs_partitions"][0];
        assert_eq!(nvs["label"], "nvs");
        let shown = call(&e, "firmware_esp_nvs_show", json!({"path": p, "partition_offset": nvs["offset"], "partition_bytes": nvs["bytes"]}));
        assert_eq!(entry(&shown, "boots")["value"], 41);
        assert_eq!(shown["result"]["partition"]["slice_of_larger_file"], true);
        // The same slice read with no size runs to the end of the file: blank pages, same entries.
        let tail = call(&e, "firmware_esp_nvs_show", json!({"path": p, "partition_offset": nvs["offset"]}));
        assert!(tail["result"]["pages_total"].as_u64() > shown["result"]["pages_total"].as_u64());
        assert_eq!(entry(&tail, "boots")["value"], 41);
        assert!(call_err(&e, "firmware_esp_nvs_show", json!({"path": p, "partition_offset": 0x9001})).message.contains("multiple of 4096"));
        assert!(
            call_err(&e, "firmware_esp_nvs_show", json!({"path": p, "partition_offset": 0x9000, "partition_bytes": 100})).message.contains("partition_bytes")
        );
    }

    #[test]
    fn damage_and_encryption_are_reported_honestly() {
        let mut img = sample();
        img[fx::slot_offset(0, 3) + 2] ^= 0xFF;
        let p = craft_anything_testkit::temp_file("nvs-damaged.bin", &img);
        let e = Engine::new(crate::testing::session());
        let v = call(&e, "firmware_esp_nvs_show", json!({"path": p}));
        assert_eq!(v["result"]["damaged_entries"], 1);
        assert_eq!(entry(&v, "boots")["value"], 41, "entries after the damaged slot are still read");
        assert!(v["limitations"].as_array().unwrap().iter().any(|l| l["code"] == "damage_skipped"));

        let mut noise = vec![0u8; 3 * 4096];
        let mut x = 7u32;
        for b in noise.iter_mut() {
            x = x.wrapping_mul(1_103_515_245).wrapping_add(12345);
            *b = (x >> 16) as u8;
        }
        let q = craft_anything_testkit::temp_file("nvs-enc.bin", &noise);
        let v = call(&e, "firmware_esp_nvs_show", json!({"path": q}));
        assert_eq!(v["result"]["encryption"]["looks_encrypted"], true);
        assert!(v["result"]["entries"].as_array().unwrap().is_empty());
        assert!(v["limitations"].as_array().unwrap().iter().any(|l| l["code"] == "looks_encrypted"));
    }
}
