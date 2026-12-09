//! VS Code extension packages (`.vsix`, a ZIP): the identity the packaging manifest
//! (`extension.vsixmanifest`) and the extension's own `extension/package.json` each declare, the
//! entry points and whether they exist in the archive, activation events, a count of what the
//! extension contributes, dependencies, workspace-trust and virtual-workspace capabilities, and an
//! inventory by kind with hashes of native code. Nothing is installed or run and no signature is
//! verified.

use crate::{FormatError, xml_lite, zip};
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

/// Most members listed.
pub const MAX_MEMBERS: usize = 100_000;
/// Largest manifest read.
const MAX_MANIFEST: u64 = 8 << 20;
/// Largest member hashed.
const MAX_HASHED_MEMBER: u64 = 128 << 20;
/// Total bytes hashed across members.
const MAX_HASHED_TOTAL: u64 = 512 << 20;
/// Most items kept from any list in the extension's own JSON.
const LIST_CAP: usize = 500;

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Finding {
    pub code: &'static str,
    pub message: String,
}

fn finding(code: &'static str, message: impl Into<String>) -> Finding {
    Finding { code, message: message.into() }
}

#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
pub struct Identity {
    pub id: Option<String>,
    pub publisher: Option<String>,
    pub version: Option<String>,
    pub display_name: Option<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Disagreement {
    pub field: &'static str,
    pub manifest: String,
    pub package_json: String,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct EntryPoint {
    /// `main` or `browser`.
    pub field: &'static str,
    pub value: String,
    /// The archive member the value resolves to, `None` when nothing matches.
    pub resolved_member: Option<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Contribution {
    pub kind: String,
    pub count: usize,
}

#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
pub struct Capability {
    /// `true`, `false` or `limited`, as written.
    pub supported: Option<String>,
    pub description: Option<String>,
    pub restricted_configurations: Vec<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Member {
    pub name: String,
    pub size: u64,
    pub kind: &'static str,
    pub sha256: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
pub struct KindTotal {
    pub count: usize,
    pub bytes: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub manifest_identity: Option<Identity>,
    pub package_identity: Option<Identity>,
    pub disagreements: Vec<Disagreement>,
    pub engine_vscode_manifest: Option<String>,
    pub engine_vscode_package: Option<String>,
    pub target_platform: Option<String>,
    pub entry_points: Vec<EntryPoint>,
    pub activation_events: Vec<String>,
    /// Events that start the extension at startup: `*` and `onStartupFinished`.
    pub eager_activation: Vec<String>,
    pub contributes: Vec<Contribution>,
    pub extension_dependencies: Vec<String>,
    pub extension_pack: Vec<String>,
    pub untrusted_workspaces: Option<Capability>,
    pub virtual_workspaces: Option<Capability>,
    pub enabled_api_proposals: Vec<String>,
    pub by_kind: BTreeMap<&'static str, KindTotal>,
    pub members: Vec<Member>,
    pub members_truncated: bool,
    /// Signature carriers found by name; never verified.
    pub signature_files: Vec<String>,
    pub findings: Vec<Finding>,
}

/// What a member is, from its name and its mode bits.
pub fn classify(name: &str, unix_mode: Option<u32>) -> &'static str {
    let lower = name.to_ascii_lowercase();
    let ext = lower.rsplit_once('.').map_or("", |(_, e)| e);
    if lower.ends_with(".d.ts") {
        return "type-declarations";
    }
    match ext {
        "node" => "native-addon",
        "wasm" => "wasm",
        "exe" | "dll" | "so" | "dylib" | "com" | "msi" | "app" | "scr" => "executable",
        "sh" | "bash" | "zsh" | "ksh" | "fish" | "bat" | "cmd" | "ps1" | "psm1" | "vbs" => "shell-script",
        "zip" | "vsix" | "tgz" | "gz" | "tar" | "xz" | "bz2" | "7z" | "rar" | "jar" | "nupkg" | "asar" | "whl" | "zst" | "deb" | "rpm" => "nested-archive",
        "js" | "mjs" | "cjs" => "javascript",
        "ts" | "tsx" | "jsx" => "script-source",
        "map" => "source-map",
        "json" | "jsonc" => "json",
        "md" | "txt" | "rst" | "html" | "htm" | "xml" | "yml" | "yaml" | "toml" => "document",
        "png" | "jpg" | "jpeg" | "gif" | "svg" | "ico" | "webp" | "icns" => "image",
        "ttf" | "otf" | "woff" | "woff2" => "font",
        "py" | "rb" | "pl" | "php" | "lua" => "other-script",
        _ if unix_mode.is_some_and(|m| m & 0o111 != 0 && m & 0o170_000 != 0o040_000) => "executable",
        _ => "other",
    }
}

fn text(v: &Value, key: &str) -> Option<String> {
    v.get(key).and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()).map(str::to_string)
}

fn strings(v: Option<&Value>) -> Vec<String> {
    v.and_then(Value::as_array).map(|a| a.iter().filter_map(Value::as_str).take(LIST_CAP).map(str::to_string).collect()).unwrap_or_default()
}

fn capability(v: &Value) -> Capability {
    let as_text = |x: &Value| match x {
        Value::Bool(b) => Some(b.to_string()),
        Value::String(s) => Some(s.clone()),
        _ => None,
    };
    match v {
        Value::Object(o) => Capability {
            supported: o.get("supported").and_then(as_text),
            description: o.get("description").and_then(Value::as_str).map(str::to_string),
            restricted_configurations: strings(o.get("restrictedConfigurations")),
        },
        other => Capability { supported: as_text(other), ..Capability::default() },
    }
}

fn read_text(data: &[u8], e: &zip::ZipEntry, findings: &mut Vec<Finding>) -> Option<String> {
    if e.encrypted {
        findings.push(finding("member_encrypted", format!("{} is encrypted and was not read", e.name)));
        return None;
    }
    match zip::read_entry(data, e, MAX_MANIFEST) {
        Ok(b) => Some(String::from_utf8_lossy(&b).into_owned()),
        Err(err) => {
            findings.push(finding("member_unreadable", format!("{} could not be read: {err}", e.name)));
            None
        }
    }
}

fn manifest_identity(root: &xml_lite::Node) -> (Identity, Option<String>, Option<String>, BTreeMap<String, String>) {
    let mut identity = Identity::default();
    let mut platform = None;
    let mut props = BTreeMap::new();
    let Some(meta) = root.child("Metadata") else { return (identity, None, None, props) };
    if let Some(i) = meta.child("Identity") {
        identity.id = i.attr("Id").map(str::to_string);
        identity.publisher = i.attr("Publisher").map(str::to_string);
        identity.version = i.attr("Version").map(str::to_string);
        platform = i.attr("TargetPlatform").map(str::to_string);
    }
    identity.display_name = meta.child_text("DisplayName");
    if let Some(p) = meta.child("Properties") {
        for prop in p.children_named("Property") {
            if let (Some(id), Some(v)) = (prop.attr("Id"), prop.attr("Value")) {
                props.insert(id.to_string(), v.to_string());
            }
        }
    }
    let engine = props.get("Microsoft.VisualStudio.Code.Engine").cloned();
    (identity, platform, engine, props)
}

fn resolve_entry(value: &str, names: &[&str]) -> Option<String> {
    let rel = value.trim_start_matches("./").trim_start_matches('/');
    let base = format!("extension/{rel}");
    [base.clone(), format!("{base}.js"), format!("{}/index.js", base.trim_end_matches('/'))]
        .into_iter()
        .find(|c| names.iter().any(|n| n.eq_ignore_ascii_case(c)))
        .and_then(|c| names.iter().find(|n| n.eq_ignore_ascii_case(&c)).map(|n| (*n).to_string()))
}

/// Read a `.vsix`.
pub fn inspect(data: &[u8]) -> Result<Report, FormatError> {
    if !zip::looks_like_zip(data) {
        return Err(FormatError::Malformed("not a ZIP archive".into()));
    }
    let z = zip::parse(data, MAX_MEMBERS + 1).map_err(|e| FormatError::Malformed(e.to_string()))?;
    let mut findings = Vec::new();
    let files: Vec<&zip::ZipEntry> = z.entries.iter().filter(|e| !e.is_dir).collect();
    let members_truncated = files.len() > MAX_MEMBERS;
    let names: Vec<&str> = files.iter().map(|e| e.name.as_str()).collect();
    for e in &files {
        if e.name.split(['/', '\\']).any(|p| p == "..") || e.name.starts_with('/') || e.name.contains(':') {
            findings.push(finding("unsafe_member_path", format!("{} would land outside the extension folder if unpacked carelessly", e.name)));
        }
    }

    let manifest_entry = files.iter().find(|e| e.name == "extension.vsixmanifest");
    let package_entry = files.iter().find(|e| e.name == "extension/package.json");
    if manifest_entry.is_none() {
        findings.push(finding("no_vsix_manifest", "the archive has no extension.vsixmanifest, so it is not a complete VS Code package"));
    }
    if package_entry.is_none() {
        findings.push(finding("no_package_json", "the archive has no extension/package.json"));
    }
    if !names.contains(&"[Content_Types].xml") {
        findings.push(finding("no_content_types", "the archive has no [Content_Types].xml"));
    }

    let mut manifest_identity_v = None;
    let mut target_platform = None;
    let mut engine_manifest = None;
    let mut props = BTreeMap::new();
    if let Some(e) = manifest_entry
        && let Some(t) = read_text(data, e, &mut findings)
    {
        match xml_lite::parse(&t) {
            Ok(root) if root.name == "PackageManifest" => {
                let (i, p, en, pr) = manifest_identity(&root);
                manifest_identity_v = Some(i);
                target_platform = p;
                engine_manifest = en;
                props = pr;
            }
            Ok(root) => findings.push(finding("odd_vsix_manifest", format!("extension.vsixmanifest has root <{}>, not <PackageManifest>", root.name))),
            Err(err) => findings.push(finding("vsix_manifest_unreadable", format!("extension.vsixmanifest is not well-formed XML: {err}"))),
        }
    }

    let mut report = Report {
        manifest_identity: manifest_identity_v.clone(),
        package_identity: None,
        disagreements: Vec::new(),
        engine_vscode_manifest: engine_manifest.clone(),
        engine_vscode_package: None,
        target_platform,
        entry_points: Vec::new(),
        activation_events: Vec::new(),
        eager_activation: Vec::new(),
        contributes: Vec::new(),
        extension_dependencies: props.get("Microsoft.VisualStudio.Code.ExtensionDependencies").map(|s| split_list(s)).unwrap_or_default(),
        extension_pack: props.get("Microsoft.VisualStudio.Code.ExtensionPack").map(|s| split_list(s)).unwrap_or_default(),
        untrusted_workspaces: None,
        virtual_workspaces: None,
        enabled_api_proposals: Vec::new(),
        by_kind: BTreeMap::new(),
        members: Vec::new(),
        members_truncated,
        signature_files: Vec::new(),
        findings: Vec::new(),
    };

    if let Some(e) = package_entry
        && let Some(t) = read_text(data, e, &mut findings)
    {
        match serde_json::from_str::<Value>(t.trim_start_matches('\u{feff}')) {
            Ok(pj) => apply_package_json(&pj, &names, &mut report, &mut findings),
            Err(err) => findings.push(finding("package_json_unreadable", format!("extension/package.json is not valid JSON: {err}"))),
        }
    }

    if let (Some(m), Some(p)) = (&manifest_identity_v, &report.package_identity) {
        let mut cmp = |field: &'static str, a: &Option<String>, b: &Option<String>, ci: bool| {
            if let (Some(a), Some(b)) = (a, b)
                && !(if ci { a.eq_ignore_ascii_case(b) } else { a == b })
            {
                report.disagreements.push(Disagreement { field, manifest: a.clone(), package_json: b.clone() });
            }
        };
        cmp("id", &m.id, &p.id, true);
        cmp("publisher", &m.publisher, &p.publisher, true);
        cmp("version", &m.version, &p.version, false);
    }
    if let (Some(a), Some(b)) = (&report.engine_vscode_manifest, &report.engine_vscode_package)
        && a != b
    {
        report.disagreements.push(Disagreement { field: "engines.vscode", manifest: a.clone(), package_json: b.clone() });
    }
    for d in &report.disagreements {
        findings.push(finding(
            "identity_disagreement",
            format!("{} differs: the packaging manifest says {:?}, package.json says {:?}", d.field, d.manifest, d.package_json),
        ));
    }
    for ep in &report.entry_points {
        if ep.resolved_member.is_none() {
            findings.push(finding("entry_point_missing", format!("{} {:?} matches no member of the archive", ep.field, ep.value)));
        }
    }
    if report.eager_activation.is_empty() && report.activation_events.is_empty() && report.package_identity.is_some() {
        findings.push(finding(
            "no_activation_events",
            "no activationEvents are declared; hosts that derive activation from contributions may still start it, which this tool does not model",
        ));
    }

    // Inventory by kind, with hashes of native code.
    let mut hashed_total = 0u64;
    for e in files.iter().take(MAX_MEMBERS) {
        let kind = classify(&e.name, e.unix_mode);
        let mut sha256 = None;
        if matches!(kind, "native-addon" | "wasm" | "executable") {
            if e.encrypted {
                findings.push(finding("member_encrypted", format!("{} is encrypted; it was not hashed", e.name)));
            } else if e.uncompressed_size > MAX_HASHED_MEMBER || hashed_total.saturating_add(e.uncompressed_size) > MAX_HASHED_TOTAL {
                findings.push(finding("member_not_hashed", format!("{} ({} bytes) is past the hashing limits", e.name, e.uncompressed_size)));
            } else {
                match zip::read_entry(data, e, MAX_HASHED_MEMBER) {
                    Ok(b) => {
                        hashed_total = hashed_total.saturating_add(b.len() as u64);
                        sha256 = Some(hex(&Sha256::digest(&b)));
                    }
                    Err(err) => findings.push(finding("member_unreadable", format!("{} could not be read for hashing: {err}", e.name))),
                }
            }
        }
        let t = report.by_kind.entry(kind).or_default();
        t.count += 1;
        t.bytes = t.bytes.saturating_add(e.uncompressed_size);
        let lower = e.name.to_ascii_lowercase();
        if lower.contains("signature") || lower.ends_with(".p7s") || lower.ends_with(".sigzip") {
            report.signature_files.push(e.name.clone());
        }
        report.members.push(Member { name: e.name.clone(), size: e.uncompressed_size, kind, sha256 });
    }
    for (kind, code, what) in [
        ("native-addon", "native_addons", "native addon(s) (.node)"),
        ("executable", "executables", "executable(s)"),
        ("shell-script", "shell_scripts", "shell script(s)"),
        ("nested-archive", "nested_archives", "nested archive(s)"),
        ("wasm", "wasm_modules", "WebAssembly module(s)"),
    ] {
        if let Some(t) = report.by_kind.get(kind) {
            findings.push(finding(code, format!("{} {what}", t.count)));
        }
    }
    report.findings = findings;
    Ok(report)
}

fn split_list(s: &str) -> Vec<String> {
    s.split(',').map(str::trim).filter(|x| !x.is_empty()).take(LIST_CAP).map(str::to_string).collect()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn apply_package_json(pj: &Value, names: &[&str], report: &mut Report, findings: &mut Vec<Finding>) {
    report.package_identity =
        Some(Identity { id: text(pj, "name"), publisher: text(pj, "publisher"), version: text(pj, "version"), display_name: text(pj, "displayName") });
    report.engine_vscode_package = pj.get("engines").and_then(|e| text(e, "vscode"));
    for field in ["main", "browser"] {
        if let Some(v) = text(pj, field) {
            let resolved_member = resolve_entry(&v, names);
            report.entry_points.push(EntryPoint { field: if field == "main" { "main" } else { "browser" }, value: v, resolved_member });
        }
    }
    report.activation_events = strings(pj.get("activationEvents"));
    report.eager_activation = report.activation_events.iter().filter(|e| *e == "*" || *e == "onStartupFinished").cloned().collect();
    if report.eager_activation.iter().any(|e| e == "*") {
        findings.push(finding("eager_activation_star", "activation event * starts the extension whenever the editor starts"));
    }
    if report.eager_activation.iter().any(|e| e == "onStartupFinished") {
        findings.push(finding("eager_activation_startup", "activation event onStartupFinished starts the extension shortly after the editor starts"));
    }
    if let Some(c) = pj.get("contributes").and_then(Value::as_object) {
        for (kind, v) in c.iter().take(LIST_CAP) {
            let count = match v {
                Value::Array(a) => a.len(),
                Value::Object(o) => o.len(),
                _ => 1,
            };
            report.contributes.push(Contribution { kind: kind.clone(), count });
        }
    }
    if report.extension_dependencies.is_empty() {
        report.extension_dependencies = strings(pj.get("extensionDependencies"));
    }
    if report.extension_pack.is_empty() {
        report.extension_pack = strings(pj.get("extensionPack"));
    }
    if let Some(cap) = pj.get("capabilities") {
        report.untrusted_workspaces = cap.get("untrustedWorkspaces").map(capability);
        report.virtual_workspaces = cap.get("virtualWorkspaces").map(capability);
    }
    report.enabled_api_proposals = strings(pj.get("enabledApiProposals"));
    if !report.enabled_api_proposals.is_empty() {
        findings.push(finding(
            "api_proposals",
            format!(
                "{} proposed API(s) enabled; such extensions can only be published to the marketplace in limited cases",
                report.enabled_api_proposals.len()
            ),
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use craft_anything_testkit::electron::zip_stored;

    const MANIFEST: &str = r#"<?xml version="1.0" encoding="utf-8"?><PackageManifest Version="2.0.0" xmlns="http://schemas.microsoft.com/developer/vsx-schema/2011">
<Metadata><Identity Language="en-US" Id="widgets" Version="1.2.0" Publisher="Acme" TargetPlatform="win32-x64"/><DisplayName>Widgets</DisplayName>
<Properties><Property Id="Microsoft.VisualStudio.Code.Engine" Value="^1.80.0"/><Property Id="Microsoft.VisualStudio.Code.ExtensionDependencies" Value="a.b,c.d"/></Properties></Metadata></PackageManifest>"#;
    const PACKAGE: &str = r#"{"name":"widgets","publisher":"acme","version":"1.3.0","displayName":"Widgets","engines":{"vscode":"^1.82.0"},
"main":"./out/extension.js","browser":"./web/missing.js","activationEvents":["onCommand:w.run","onStartupFinished","*"],
"contributes":{"commands":[{"command":"w.run"},{"command":"w.stop"}],"configuration":{"title":"W"},"themes":[{}]},
"extensionPack":["x.y"],"capabilities":{"untrustedWorkspaces":{"supported":"limited","description":"d","restrictedConfigurations":["w.path"]},"virtualWorkspaces":false},
"enabledApiProposals":["terminalDataWriteEvent"]}"#;

    fn sample() -> Vec<u8> {
        zip_stored(&[
            ("extension.vsixmanifest", MANIFEST.as_bytes()),
            ("[Content_Types].xml", b"<Types/>"),
            ("extension/package.json", PACKAGE.as_bytes()),
            ("extension/out/extension.js", b"exports.activate=()=>{}"),
            ("extension/bin/helper.node", b"\x7fELFxx"),
            ("extension/bin/run.sh", b"#!/bin/sh\n"),
            ("extension/lib/x.wasm", b"\0asm"),
            ("extension/vendor/inner.zip", b"PK"),
            ("extension.sigzip", b"sig"),
        ])
    }

    #[test]
    fn identity_disagreement_entry_points_and_activation_are_reported() {
        let r = inspect(&sample()).unwrap();
        let fields: Vec<&str> = r.disagreements.iter().map(|d| d.field).collect();
        assert!(fields.contains(&"version") && fields.contains(&"engines.vscode"));
        assert!(!fields.contains(&"id") && !fields.contains(&"publisher"), "case-only differences are not disagreements");
        let main = r.entry_points.iter().find(|e| e.field == "main").unwrap();
        assert_eq!(main.resolved_member.as_deref(), Some("extension/out/extension.js"));
        assert!(r.entry_points.iter().find(|e| e.field == "browser").unwrap().resolved_member.is_none());
        assert_eq!(r.eager_activation, vec!["onStartupFinished".to_string(), "*".to_string()]);
        assert_eq!(r.target_platform.as_deref(), Some("win32-x64"));
        assert_eq!(r.extension_dependencies, vec!["a.b".to_string(), "c.d".to_string()]);
        assert_eq!(r.extension_pack, vec!["x.y".to_string()]);
        assert_eq!(r.untrusted_workspaces.as_ref().unwrap().supported.as_deref(), Some("limited"));
        assert_eq!(r.virtual_workspaces.as_ref().unwrap().supported.as_deref(), Some("false"));
        assert_eq!(r.contributes.iter().find(|c| c.kind == "commands").unwrap().count, 2);
        assert!(r.findings.iter().any(|f| f.code == "entry_point_missing"));
    }

    #[test]
    fn native_code_is_hashed_and_nested_archives_and_signatures_are_listed() {
        let r = inspect(&sample()).unwrap();
        let addon = r.members.iter().find(|m| m.kind == "native-addon").unwrap();
        assert_eq!(addon.sha256.as_deref().map(str::len), Some(64));
        assert!(r.members.iter().find(|m| m.kind == "wasm").unwrap().sha256.is_some());
        assert!(r.members.iter().find(|m| m.kind == "javascript").unwrap().sha256.is_none());
        assert_eq!(r.by_kind["shell-script"].count, 1);
        assert_eq!(r.by_kind["nested-archive"].count, 1);
        assert_eq!(r.signature_files, vec!["extension.sigzip".to_string()]);
    }

    #[test]
    fn a_missing_manifest_or_package_json_is_flagged_and_non_zips_refused() {
        let r = inspect(&zip_stored(&[("extension/package.json", b"{ not json")])).unwrap();
        assert!(r.findings.iter().any(|f| f.code == "no_vsix_manifest"));
        assert!(r.findings.iter().any(|f| f.code == "package_json_unreadable"));
        assert!(inspect(b"nope").is_err());
        let evil = inspect(&zip_stored(&[("../x.js", b"1")])).unwrap();
        assert!(evil.findings.iter().any(|f| f.code == "unsafe_member_path"));
    }
}
