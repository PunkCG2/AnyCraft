//! What `core_target_triage` says about files that are neither programs nor archives: pictures,
//! ICC colour profiles, Windows security catalogs and firmware images; and about files whose
//! general kind (ZIP, text, unknown) hides what they are: NuGet packages, Fiddler and Playwright
//! archives, mitmproxy flows, OpenAPI documents, Apple crash reports, shortcuts, V8 code caches,
//! devicetree blobs, Erlang modules, Debian packages, VS Code extensions, OCI image-layout folders,
//! LabVIEW files, NTFS change journals and packed files such as disk images.
//! Each kind gets a plain sentence, the facts behind it and next steps (with arguments where we
//! know them).

use crate::target::{Target, TargetKind};
use craft_anything_formats::{beam, catalog, devicetree, esp_nvs, firmware, ips, labview, lnk, media, ntfs_mft, packed, usn, v8cache, zip};
use serde_json::{Value, json};

/// A finished description of one file.
pub struct Described {
    pub plain: String,
    pub toolsets: Vec<&'static str>,
    pub steps: Vec<Value>,
    pub facts: Value,
}

fn step(tool: &str, why: &str) -> Value {
    json!({"tool": tool, "why": why})
}

/// Describe `t` when it is one of the kinds above. `None` for every other kind.
pub fn described(t: &Target) -> Option<Described> {
    if matches!(t.kind, TargetKind::Zip | TargetKind::Text | TargetKind::Unknown)
        && let Some(d) = by_content(t)
    {
        return Some(d);
    }
    match t.kind {
        TargetKind::Image => Some(image(t)),
        TargetKind::ColorProfile => color_profile(t),
        TargetKind::Catalog => catalog_file(t),
        TargetKind::Firmware => firmware_image(t).or_else(|| esp32_flash(t)),
        TargetKind::Directory => oci_layout_dir(t),
        _ => None,
    }
}

/// An OCI image-layout folder: `oci-layout` and `index.json` side by side.
fn oci_layout_dir(t: &Target) -> Option<Described> {
    if !t.path.join("oci-layout").is_file() || !t.path.join("index.json").is_file() {
        return None;
    }
    let path = t.path.display().to_string();
    Some(one(
        format!("{} is an OCI image layout: a container image stored as a folder of manifests and content-addressed blobs.", t.name),
        vec!["core", "formats"],
        "formats_oci_layout_show",
        &path,
        "read the image's config and layers and check every blob's digest",
        json!({"format": "oci-image-layout"}),
    ))
}

fn image(t: &Target) -> Described {
    let n = &t.name;
    let kind = craft_sniff::identify(&t.bytes);
    let info = media::image_info(&t.bytes);
    let name =
        info.as_ref().map(|i| i.format.to_ascii_uppercase()).or_else(|| kind.map(|k| k.extension().to_ascii_uppercase())).unwrap_or_else(|| "image".into());
    let mut plain = format!("{n} is a {name} picture");
    if let Some((w, h)) = info.as_ref().and_then(|i| i.width.zip(i.height)) {
        plain.push_str(&format!(", {w} × {h} pixels"));
    }
    let notes: Vec<&String> = info.iter().flat_map(|i| i.notes.iter()).filter(|s| !s.starts_with("bit_depth")).collect();
    if !notes.is_empty() {
        plain.push_str(&format!(" ({})", notes.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(", ")));
    }
    plain.push('.');
    Described {
        plain,
        toolsets: vec!["core", "formats"],
        steps: vec![
            step("native_bytes_show", "look at the raw bytes, such as metadata segments"),
            step("firmware_regions_list", "find anything packed after the picture (archives, other files)"),
        ],
        facts: json!({"format": info.as_ref().map(|i| i.format), "mime_type": kind.map(|k| k.mime_type()), "image": info}),
    }
}

fn color_profile(t: &Target) -> Option<Described> {
    let p = media::icc_profile(&t.bytes)?;
    let mut plain =
        format!("{} is an ICC colour profile (version {}): a {} profile for {} colour", t.name, p.version, p.device_class_name, p.colour_space.trim());
    if let Some(d) = &p.description {
        plain.push_str(&format!(", described as \"{d}\""));
    }
    plain.push('.');
    Some(Described {
        plain,
        toolsets: vec!["core", "formats"],
        steps: vec![step("native_bytes_show", "read the profile's tag table and curves as raw bytes")],
        facts: json!({"icc_profile": p}),
    })
}

fn catalog_file(t: &Target) -> Option<Described> {
    let c = catalog::catalog_info(&t.bytes)?;
    let mut plain = format!("{} is a Windows security catalog: a signed list of file hashes that vouches for drivers or packages", t.name);
    if let Some(n) = c.entries {
        plain.push_str(&format!(" ({n} entries)"));
    }
    if let Some(s) = &c.first_certificate_subject {
        plain.push_str(&format!(", signed with a certificate for {s}"));
    }
    plain.push('.');
    Some(Described {
        plain,
        toolsets: vec!["core", "formats"],
        steps: vec![
            step("native_bytes_show", "read the signed structure as raw bytes"),
            step("core_target_triage", "triage the driver or package this catalog belongs to, found beside it"),
        ],
        facts: json!({"catalog": c}),
    })
}

fn firmware_image(t: &Target) -> Option<Described> {
    let path = t.path.display().to_string();
    if let Some(c) = firmware::cortex_m_image(&t.bytes) {
        let base = format!("{:#010x}", c.load_address);
        let plain = format!(
            "{} is a raw ARM Cortex-M firmware image (microcontroller flash, not a program file): its vector table starts the stack at {:#010x} and the reset handler at {:#010x} (Thumb code), so it is most likely loaded at {base}.",
            t.name, c.initial_sp, c.reset_handler
        );
        let reset = format!("{:#010x}", c.reset_handler);
        return Some(Described {
            plain,
            toolsets: vec!["core", "native", "formats"],
            steps: vec![
                json!({"tool": "core_target_open", "args": {"path": path, "format": "raw-binary", "architecture": "arm", "entry_point": base}, "why": format!("open it as raw ARM code loaded at {base}")}),
                json!({"tool": "native_function_pseudocode", "args": {"function": reset}, "why": format!("read the reset handler; on the CLI add --architecture arm --entry-point {base} (the entry point is the load address)")}),
                json!({"tool": "native_firmware_vectors_show", "args": {"path": path, "architecture": "armv7-m", "base_address": base}, "why": "list the interrupt handlers in the vector table (use armv6-m for a Cortex-M0, armv8-m.main for a Cortex-M33; add svd_xml to name interrupts)"}),
                step("native_functions_list", "the functions found once it is opened as raw ARM code"),
                step("native_strings_find", "text the firmware carries"),
            ],
            facts: json!({"format": "cortex-m-flash", "cortex_m": c}),
        });
    }
    let f = firmware::platform_firmware(&t.bytes)?;
    let n = f.volumes.len();
    let mut parts = Vec::new();
    if n > 0 {
        parts.push(format!("{n}{} UEFI firmware volume{}", if f.volumes_truncated { "+" } else { "" }, if n == 1 { "" } else { "s" }));
    }
    let has = |k: &str| f.amd_directories.iter().any(|d| d.kind == k);
    if has("$PSP") || has("$PL2") {
        parts.push("a PSP directory".into());
    }
    if has("$BHD") || has("$BL2") {
        parts.push("a BIOS directory".into());
    }
    let amd = f.amd_efs.is_some();
    let what = if amd { "a BIOS/UEFI firmware image for an AMD platform" } else { "a BIOS/UEFI firmware image" };
    let plain = format!("{} is {what} ({} bytes); it has {}.", t.name, t.bytes.len(), parts.join(", "));
    Some(Described {
        plain,
        toolsets: vec!["core", "formats"],
        steps: vec![
            step("firmware_regions_list", "list the firmware volumes, AMD directories and other regions"),
            step("firmware_image_extract", "carve the regions out to files"),
            step("native_bytes_show", "look at the raw bytes of one region"),
        ],
        facts: json!({"format": if amd { "amd-uefi-bios" } else { "uefi-bios" }, "platform_firmware": f}),
    })
}

/// An ESP32 NVS partition, or a flash dump whose partition table (usually at 0x8000) lists one.
fn esp32_flash(t: &Target) -> Option<Described> {
    let (n, b) = (&t.name, &t.bytes[..]);
    let path = t.path.display().to_string();
    if esp_nvs::looks_like_partition(b) {
        let pages = b.len() / esp_nvs::PAGE_SIZE;
        return Some(one(
            format!(
                "{n} is an ESP32 NVS partition (non-volatile storage): the key-value settings an ESP-IDF device keeps in flash, {pages} pages of 4096 bytes."
            ),
            vec!["core", "formats"],
            "firmware_esp_nvs_show",
            &path,
            "list its namespaces and values (secrets hidden unless asked)",
            json!({"format": "esp32-nvs", "pages": pages}),
        ));
    }
    let table = esp_nvs::partition_table(b);
    let nvs: Vec<&esp_nvs::PartitionEntry> = table.iter().filter(|e| e.is_nvs()).collect();
    if table.is_empty() || !table.iter().any(|e| e.kind <= 1) {
        return None;
    }
    let at = esp_nvs::partition_table_offset(b).unwrap_or(esp_nvs::PARTITION_TABLE_AT);
    let mut plain = format!("{n} looks like an ESP32 flash dump: it has a partition table at {at:#x} listing {} partition(s)", table.len());
    if nvs.is_empty() {
        plain.push_str(", none of them NVS storage.");
    } else {
        let at = nvs.iter().map(|e| format!("{:#x}", e.offset)).collect::<Vec<_>>().join(", ");
        plain.push_str(&format!(", including {} NVS partition(s) (the device's stored settings) at {at}.", nvs.len()));
    }
    let mut steps =
        vec![json!({"tool": "firmware_esp_nvs_show", "args": {"path": path}, "why": "list the NVS partitions, then decode one with partition_offset"})];
    steps.push(step("firmware_regions_list", "find the bootloader, app image and filesystems in the dump"));
    Some(Described {
        plain,
        toolsets: vec!["core", "formats"],
        steps,
        facts: json!({"format": "esp32-flash", "partitions": table.iter().map(|e| json!({"label": e.label, "type": e.kind_name(), "subtype": e.subtype_name(), "offset": e.offset, "bytes": e.size})).collect::<Vec<_>>()}),
    })
}

/// "a Deno compiled program", "an Apple disk image": a title with its article.
pub(crate) fn with_article(title: &str) -> String {
    let vowel = title.chars().next().is_some_and(|c| "AEIOUaeiou".contains(c));
    format!("{} {title}", if vowel { "an" } else { "a" })
}

fn one(plain: String, toolsets: Vec<&'static str>, tool: &str, path: &str, why: &str, facts: Value) -> Described {
    Described { plain, toolsets, steps: vec![json!({"tool": tool, "args": {"path": path}, "why": why})], facts }
}

/// Files a general kind (ZIP, text, unknown) hides, recognised by their content.
fn by_content(t: &Target) -> Option<Described> {
    let (n, b) = (&t.name, &t.bytes[..]);
    let path = t.path.display().to_string();
    if zip::looks_like_zip(b) {
        let z = zip::parse(b, 4096).ok()?;
        let names: Vec<&str> = z.entries.iter().map(|e| e.name.as_str()).collect();
        let has = |f: &dyn Fn(&str) -> bool| names.iter().any(|m| f(m));
        if has(&|m| !m.contains('/') && m.to_ascii_lowercase().ends_with(".nuspec")) {
            return Some(one(
                format!("{n} is a NuGet package: a .NET library with its manifest (.nuspec)."),
                vec!["core", "formats", "managed"],
                "formats_nuget_package_show",
                &path,
                "read its manifest, dependencies and assemblies",
                json!({"format": "nupkg"}),
            ));
        }
        if has(&|m| m == "extension.vsixmanifest") && has(&|m| m == "extension/package.json") {
            return Some(one(
                format!("{n} is a VS Code extension package (.vsix)."),
                vec!["core", "formats"],
                "formats_vsix_extension_show",
                &path,
                "read its identity, entry points, activation events and native code",
                json!({"format": "vsix"}),
            ));
        }
        if has(&|m| m.starts_with("raw/") && m.ends_with("_c.txt")) {
            return Some(one(
                format!("{n} is a Fiddler session archive (.saz): recorded web requests and responses."),
                vec!["core", "browser"],
                "web_recording_show",
                &path,
                "list the recorded requests, with secrets hidden",
                json!({"format": "saz"}),
            ));
        }
        if has(&|m| m.ends_with(".trace")) && has(&|m| m.ends_with(".network")) {
            return Some(one(
                format!("{n} is a Playwright trace: the steps, page loads, network and console of a recorded browser test."),
                vec!["core", "browser"],
                "web_playwright_trace_show",
                &path,
                "list the recorded actions, requests and errors",
                json!({"format": "playwright-trace"}),
            ));
        }
        return None;
    }
    if b.starts_with(b"!<arch>\n") && b.get(8..72).is_some_and(|h| h.starts_with(b"debian-binary")) {
        return Some(one(
            format!("{n} is a Debian package (.deb): an ar archive of package metadata and the files it installs."),
            vec!["core", "formats"],
            "formats_deb_package_show",
            &path,
            "read its control fields, dependencies, maintainer scripts and file inventory",
            json!({"format": "deb"}),
        ));
    }
    if labview::looks_like_rsrc(b) {
        return Some(one(
            format!("{n} is a LabVIEW resource container (.vi, .ctl or .llb): a graphical program or library saved by LabVIEW."),
            vec!["core", "formats"],
            "formats_labview_rsrc_show",
            &path,
            "read its LabVIEW version and block inventory",
            json!({"format": "labview-rsrc"}),
        ));
    }
    if lnk::is_shortcut(b) {
        return Some(one(
            format!("{n} is a Windows shortcut (.lnk)."),
            vec!["core", "formats"],
            "formats_shortcut_show",
            &path,
            "see where it points, its times and the machine it was made on",
            json!({"format": "lnk"}),
        ));
    }
    if let Ok(c) = v8cache::parse(b) {
        return Some(one(
            format!(
                "{n} is a V8 code cache (compiled JavaScript, as bytenode or Node's vm module write it) for a source of {} characters; it holds no readable source.",
                c.source_length
            ),
            vec!["core", "formats", "javascript"],
            "formats_v8_cache_show",
            &path,
            "read its header and the strings it carries",
            json!({"format": "v8-code-cache"}),
        ));
    }
    if b.starts_with(&[0xd0, 0x0d, 0xfe, 0xed])
        && let Ok(tree) = devicetree::parse(b)
    {
        let compatible = tree
            .nodes
            .first()
            .and_then(|r| r.properties.iter().find(|p| p.name == "compatible"))
            .and_then(|p| p.raw.split(|c| *c == 0).next().map(|c| String::from_utf8_lossy(c).into_owned()))
            .filter(|c| !c.is_empty());
        let mut plain = format!("{n} is a devicetree blob (.dtb): the hardware description a boot loader hands to Linux, with {} nodes", tree.nodes.len());
        if let Some(c) = compatible {
            plain.push_str(&format!(", for \"{c}\""));
        }
        plain.push('.');
        return Some(one(plain, vec!["core", "formats"], "firmware_devicetree_show", &path, "read its nodes and properties", json!({"format": "dtb"})));
    }
    if b.starts_with(b"FOR1")
        && let Ok(m) = beam::parse(b)
    {
        let module = m.module.clone().unwrap_or_else(|| "?".into());
        return Some(one(
            format!("{n} is a compiled Erlang/Elixir module (BEAM) named {module}."),
            vec!["core", "formats"],
            "formats_erlang_beam_show",
            &path,
            "read its exports, imports and atoms",
            json!({"format": "beam", "module": module}),
        ));
    }
    if matches!(t.kind, TargetKind::Text | TargetKind::Unknown)
        && let Some(d) = esp32_flash(t)
    {
        return Some(d);
    }
    if let Some(reader) = packed::detect(b) {
        return Some(one(
            format!("{n} is {} with files packed inside.", with_article(reader.title())),
            vec!["core", "formats"],
            "core_packed_files_list",
            &path,
            "list the files inside",
            json!({"format": reader.id()}),
        ));
    }
    let lower = n.to_ascii_lowercase();
    if t.kind == TargetKind::Text || lower.ends_with(".ips") {
        let head = String::from_utf8_lossy(&b[..b.len().min(1 << 16)]).into_owned();
        if head.contains("\"bug_type\"") && ips::parse(b, ips::Limits::default()).is_ok() {
            return Some(one(
                format!("{n} is an Apple crash report (.ips)."),
                vec!["core", "apple"],
                "apple_crash_report_show",
                &path,
                "see the exception, the crashed thread and the loaded images",
                json!({"format": "ips"}),
            ));
        }
        let first = head.trim_start();
        if first.starts_with('{') && (first.contains("\"openapi\"") || first.contains("\"swagger\"")) && first.contains("\"paths\"") {
            return Some(one(
                format!("{n} is an API description (OpenAPI/Swagger)."),
                vec!["core", "browser"],
                "web_api_contract_show",
                &path,
                "list its operations and schemas",
                json!({"format": "openapi"}),
            ));
        }
        if craft_anything_analysis::web_flows::detect(b, n) == Some("qlog") {
            return Some(one(
                format!("{n} is a qlog file: a log of QUIC and HTTP/3 connection events."),
                vec!["core", "browser"],
                "web_recording_show",
                &path,
                "list the connections and HTTP/3 requests it records",
                json!({"format": "qlog"}),
            ));
        }
        if craft_anything_analysis::web_flows::detect(b, n) == Some("mitmproxy") {
            return Some(one(
                format!("{n} is a mitmproxy flow recording: captured web requests and responses."),
                vec!["core", "browser"],
                "web_recording_show",
                &path,
                "list the recorded requests, with secrets hidden",
                json!({"format": "mitmproxy"}),
            ));
        }
    }
    if t.kind == TargetKind::Unknown {
        let parsed = usn::parse(b, 0, 64);
        if parsed.records.len() >= 2 && parsed.records.first().is_some_and(|r| r.offset == 0) && parsed.unparsed_bytes == 0 {
            return Some(one(
                format!("{n} is an NTFS change journal ($UsnJrnl:$J): a log of file creations, renames and deletions."),
                vec!["core", "formats"],
                "formats_ntfs_journal_list",
                &path,
                "list the journal's records, by file name or reason",
                json!({"format": "usn-journal"}),
            ));
        }
        if let Some(size) = ntfs_mft::detect_record_size(b)
            && matches!(size, 1024 | 4096)
            && ntfs_mft::parse_record(b.get(..size).unwrap_or(&[]), 0, 0).is_some_and(|r| r.fixups_ok && r.sequence != 0)
        {
            return Some(one(
                format!("{n} is an NTFS master file table ($MFT): one {size}-byte record per file and directory, deleted ones included."),
                vec!["core", "formats"],
                "formats_ntfs_mft_list",
                &path,
                "list the files with paths, times and data locations",
                json!({"format": "ntfs-mft"}),
            ));
        }
        if ntfs_mft::looks_like_logfile(b) {
            return Some(one(
                format!("{n} is an NTFS transaction log ($LogFile): restart and record pages. Only the pages are identified; log records are not replayed."),
                vec!["core", "formats"],
                "formats_ntfs_journal_list",
                &path,
                "count its restart and record pages",
                json!({"format": "ntfs-logfile"}),
            ));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use craft_anything_testkit as tk;
    use std::path::PathBuf;

    fn kind_of(name: &str, bytes: Vec<u8>) -> Option<String> {
        let t = Target::from_bytes(PathBuf::from(format!("/x/{name}")), name.into(), bytes);
        described(&t).map(|d| d.facts["format"].as_str().unwrap_or_default().to_string())
    }

    #[test]
    fn general_kinds_that_hide_a_known_format_are_named() {
        assert_eq!(kind_of("a.lnk", tk::shortcut::lnk()).as_deref(), Some("lnk"));
        assert_eq!(kind_of("$MFT", tk::ntfs::mft()).as_deref(), Some("ntfs-mft"));
        assert_eq!(kind_of("$LogFile", tk::ntfs::logfile()).as_deref(), Some("ntfs-logfile"));
        let nupkg = tk::electron::zip_stored(&[("Pkg.nuspec", b"<package/>"), ("lib/net8.0/Pkg.dll", b"MZ")]);
        assert_eq!(kind_of("p.nupkg", nupkg).as_deref(), Some("nupkg"));
        let saz = tk::electron::zip_stored(&[("raw/01_c.txt", b"GET / HTTP/1.1\r\n\r\n"), ("raw/01_s.txt", b"HTTP/1.1 200 OK\r\n\r\n")]);
        assert_eq!(kind_of("s.saz", saz).as_deref(), Some("saz"));
        let vsix = tk::electron::zip_stored(&[("extension.vsixmanifest", b"<PackageManifest/>"), ("extension/package.json", b"{}")]);
        assert_eq!(kind_of("e.vsix", vsix).as_deref(), Some("vsix"));
        let deb = tk::packages::ar(&[("debian-binary", b"2.0\n"), ("control.tar", b""), ("data.tar", b"")]);
        assert_eq!(kind_of("p.deb", deb).as_deref(), Some("deb"));
        let mut vi = b"RSRC\r\n\0\x03LVINLBVW".to_vec();
        vi.extend_from_slice(&[0u8; 40]);
        assert_eq!(kind_of("a.vi", vi).as_deref(), Some("labview-rsrc"));
        let api = br#"{"openapi":"3.0.0","info":{"title":"t","version":"1"},"paths":{}}"#.to_vec();
        assert_eq!(kind_of("api.json", api).as_deref(), Some("openapi"));
        let qlog = br#"{"qlog_version":"draft-02","qlog_format":"JSON","traces":[]}"#.to_vec();
        assert_eq!(kind_of("x.qlog", qlog).as_deref(), Some("qlog"));
    }

    #[test]
    fn an_oci_layout_folder_is_named_and_an_ordinary_folder_is_not() {
        let dir = tempfile::tempdir().unwrap();
        let t = Target::load(dir.path()).unwrap();
        assert!(described(&t).is_none());
        std::fs::write(dir.path().join("oci-layout"), b"{}").unwrap();
        std::fs::write(dir.path().join("index.json"), b"{}").unwrap();
        let t = Target::load(dir.path()).unwrap();
        assert_eq!(described(&t).map(|d| d.facts["format"].as_str().unwrap_or_default().to_string()).as_deref(), Some("oci-image-layout"));
    }

    #[test]
    fn esp32_nvs_partitions_and_flash_dumps_are_named() {
        let mut b = tk::esp_nvs::Builder::new(2);
        b.namespace("app", 1);
        b.int(1, "boots", 0x04, 3);
        let nvs = b.finish();
        assert_eq!(kind_of("nvs.bin", nvs.clone()).as_deref(), Some("esp32-nvs"));
        let dump = tk::esp_nvs::flash_dump(&nvs);
        assert_eq!(kind_of("flash.bin", dump).as_deref(), Some("esp32-flash"));
        assert!(kind_of("blank.bin", vec![0xFF; 3 * 4096]).is_none());
    }

    #[test]
    fn an_ordinary_zip_or_text_stays_unnamed() {
        assert!(kind_of("a.zip", tk::electron::zip_stored(&[("readme.txt", b"hi")])).is_none());
        assert!(kind_of("notes.txt", b"just some notes\n".to_vec()).is_none());
    }
}
