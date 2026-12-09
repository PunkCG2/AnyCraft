//! What `core_target_triage` says about files that are neither programs nor archives: pictures,
//! ICC colour profiles, Windows security catalogs and firmware images. Each kind gets a plain
//! sentence, the facts behind it and next steps (with arguments where we know them).

use crate::target::{Target, TargetKind};
use craft_anything_formats::{catalog, firmware, media};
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
    match t.kind {
        TargetKind::Image => Some(image(t)),
        TargetKind::ColorProfile => color_profile(t),
        TargetKind::Catalog => catalog_file(t),
        TargetKind::Firmware => firmware_image(t),
        _ => None,
    }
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
