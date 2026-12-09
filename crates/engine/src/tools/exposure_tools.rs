//! What a shipped app gives away: source maps, debug symbols, build paths with a user name in them,
//! secret-looking strings, internal hosts, debug endpoints, verbose-logging switches and files that
//! should not have been packed. Static reading of the files only; nothing is run.
//!
//! Nothing secret is copied into the result: a finding names its kind and where it is, and shows a
//! redacted preview (a known public prefix, a length, a path with the user name replaced).

use super::artifact_tools::{WalkOptions, abs_path, env, read_capped, safe_components, unlisted_limitation, walk_dir};
use crate::tool::{Ctx, Effects, Requires, ToolOutput, ToolSpec, Toolset, parse_params, schema_of};
use craft_anything_analysis::standin::looks_secret;
use craft_anything_evidence::{Confidence, Coverage, CoverageStatus, ErrorCode, EvidenceBuilder, Limitation, Location, Subject, ToolError, sha256_hex};
use craft_anything_formats::{asar, axml, zip};
use regex::Regex;
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

pub fn specs() -> Vec<ToolSpec> {
    vec![ToolSpec {
        id: "app_release_exposure_audit",
        title: "Audit what a release gives away",
        summary: "Read a shipped artifact (an app folder, ZIP/APK/JAR, ASAR, Electron app, web bundle or one executable) and list what it leaks, as checks with a status (present, absent, unknown, not_assessed), the findings behind it and fixed remediation text: source maps (and whether they embed the original source), debug symbols and PDB paths, build paths and user names (redacted), secret-looking strings (kind and place only, never the value), internal and staging hosts, debug and admin endpoints, verbose-logging switches, key and environment files, shipped test code, and an Android app's debuggable flag. Static reading only; it does not say an app is secure.",
        beginner: "Check a finished app or website for things that should not have shipped: source maps, secrets, test servers, developer paths.",
        toolset: Toolset::Application,
        effects: Effects::EVIDENCE,
        requires: Requires::Nothing,
        input_schema: schema_of::<AuditParams>,
        run: app_release_exposure_audit,
    }]
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AuditParams {
    /// Absolute path of an app folder, a ZIP/APK/JAR, an app.asar or one file.
    pub input_path: String,
    /// Most files listed (the walk stops there and says so).
    #[serde(default = "default_files")]
    pub max_files: usize,
    /// Largest file read in full. A larger executable is read up to this many bytes.
    #[serde(default = "default_file_bytes")]
    pub max_file_bytes: u64,
    /// Most bytes read in total.
    #[serde(default = "default_total_bytes")]
    pub max_total_bytes: u64,
    /// Findings shown per check (1-200); the totals are always complete.
    #[serde(default = "default_findings")]
    pub max_findings: usize,
    /// Host name endings you consider internal, for example `corp.example.com`.
    #[serde(default)]
    pub internal_domains: Vec<String>,
    /// Also read code under node_modules and vendor folders (off: their files are counted, not read).
    #[serde(default)]
    pub include_vendor: bool,
}

fn default_files() -> usize {
    50_000
}
fn default_file_bytes() -> u64 {
    64 * 1024 * 1024
}
fn default_total_bytes() -> u64 {
    1024 * 1024 * 1024
}
fn default_findings() -> usize {
    25
}

// ---------------------------------------------------------------------------------------------
// The checks

struct CheckDef {
    id: &'static str,
    title: &'static str,
    remediation: &'static str,
}

const CHECKS: &[CheckDef] = &[
    CheckDef {
        id: "source_maps",
        title: "Source maps",
        remediation: "Do not ship .map files or inline source maps with a release build. Keep them on the server that collects crash reports, or upload them there and delete them from the package.",
    },
    CheckDef {
        id: "debug_symbols",
        title: "Debug symbols",
        remediation: "Build releases with symbols stripped or split out (separate .pdb, .dSYM or .debug files kept on your own symbol server) and do not package those files.",
    },
    CheckDef {
        id: "build_paths",
        title: "Build paths and user names",
        remediation: "Build in a neutral folder and map or strip source paths (compiler path-prefix options, strip the PDB path) so no developer user name or machine layout is embedded.",
    },
    CheckDef {
        id: "embedded_secrets",
        title: "Secret-looking strings",
        remediation: "Treat each finding as exposed: rotate it, then move it out of the package (a server-side call, a per-user sign-in, or a build-time secret that never reaches the client). Check whether the match is a real credential first.",
    },
    CheckDef {
        id: "internal_hosts",
        title: "Internal and non-production hosts",
        remediation: "Take staging, development and private-network addresses out of release builds, or load them from configuration that only exists in those environments.",
    },
    CheckDef {
        id: "debug_endpoints",
        title: "Debug and admin endpoints",
        remediation: "Make sure each listed route is disabled or authenticated in production, and drop client code that calls it from release builds.",
    },
    CheckDef {
        id: "verbose_logging",
        title: "Debug and verbose-logging switches",
        remediation: "Build releases with debug flags off, a quiet default log level, development tools and remote debugging disabled.",
    },
    CheckDef {
        id: "sensitive_files",
        title: "Key, environment and repository files",
        remediation: "Exclude these files from the package (build ignore list), and rotate any key or token that was inside one.",
    },
    CheckDef { id: "test_files", title: "Test code and fixtures", remediation: "Exclude test folders, mocks and fixtures from the package." },
    CheckDef {
        id: "android_debug_flags",
        title: "Android debug flags",
        remediation: "Release builds should not set android:debuggable or android:testOnly, and should not allow cleartext traffic unless a network security configuration limits it to named hosts.",
    },
];

// ---------------------------------------------------------------------------------------------
// Patterns

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Rule {
    Pdb,
    Home,
    Assign,
    Pem,
    UrlCreds,
    Url,
    DebugPath,
    DebugFlag,
    LogLevel,
    DevEnv,
    DevTools,
    AndroidFlag,
}

const RULE_SPECS: &[(Rule, &str)] = &[
    (Rule::Pdb, r#"(?i)(?:[a-z]:[\\/]|/)[^\x00-\x1f"'<>|*?]{0,240}?\.pdb\b"#),
    (Rule::Home, r#"(?i)((?:[a-z]:[\\/]+users[\\/]+|/users/|/home/))([^\\/\s"':<>|*?]{1,64})([\\/][^\s"'<>|*?]{0,200})?"#),
    (
        Rule::Assign,
        r#"(?i)([a-z0-9_.\-]{0,40}(?:api[_\-]?key|secret|passwd|password|passphrase|token|private[_\-]?key|access[_\-]?key|auth[_\-]?key|credential)[a-z0-9_.\-]{0,20})["']?\s*[:=]\s*["']([^"'\s]{8,200})["']"#,
    ),
    (Rule::Pem, r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----"),
    (Rule::UrlCreds, r#"(?i)\b([a-z][a-z0-9+.\-]{1,12})://([^/\s:@"'<>]{1,64}):([^/\s@"'<>]{3,128})@([a-z0-9.\-\[\]:]{1,100})"#),
    (Rule::Url, r#"(?i)\b(?:https?|wss?)://(?:[^/\s@"'<>]*@)?(\[[0-9a-f:]+\]|[a-z0-9][a-z0-9.\-]{0,200})"#),
    (
        Rule::DebugPath,
        r#"["'`](/(?:[\w.\-]+/){0,3}(?:__debug__|_debug|debug|actuator|swagger-ui|swagger|api-docs|graphiql|graphql-playground|playground|phpinfo|_profiler|internal)(?:/[\w.\-/]*)?)["'`?]"#,
    ),
    (Rule::DebugFlag, r#"(?i)["']?\b(debug|verbose|devtools|enable_?logging|debug_?mode)["']?\s*[:=]\s*(?:true\b|!0|1\b|["']true["'])"#),
    (Rule::LogLevel, r#"(?i)log_?level["']?\s*[:=]\s*["']?(debug|trace|verbose|silly)"#),
    (Rule::DevEnv, r#"NODE_ENV["']?\s*[:=]\s*["']development"#),
    (Rule::DevTools, r"openDevTools\s*\(|--remote-debugging-port|--inspect(?:-brk)?\b|--enable-logging|--v=[1-9]"),
    (Rule::AndroidFlag, r#"android:(debuggable|testOnly|usesCleartextTraffic)\s*=\s*"true""#),
];

fn rules() -> &'static [(Rule, Regex)] {
    static RULES: OnceLock<Vec<(Rule, Regex)>> = OnceLock::new();
    RULES.get_or_init(|| RULE_SPECS.iter().filter_map(|(r, p)| Regex::new(p).ok().map(|re| (*r, re))).collect())
}

// ---------------------------------------------------------------------------------------------
// Collecting findings

#[derive(Default)]
struct Bucket {
    occurrences: usize,
    unique: usize,
    shown: Vec<Value>,
    seen: HashMap<String, Option<usize>>,
}

struct Collector {
    cap: usize,
    buckets: BTreeMap<&'static str, Bucket>,
}

impl Collector {
    /// Record one occurrence. Occurrences with the same `key` are one finding with a count.
    fn add(&mut self, check: &'static str, key: String, make: impl FnOnce() -> Value) {
        let cap = self.cap;
        let b = self.buckets.entry(check).or_default();
        b.occurrences += 1;
        match b.seen.get(&key) {
            Some(Some(i)) => {
                if let Some(c) = b.shown.get_mut(*i).and_then(|f| f.get_mut("count")) {
                    *c = json!(c.as_u64().unwrap_or(1) + 1);
                }
            }
            Some(None) => {}
            None => {
                b.unique += 1;
                let slot = if b.shown.len() < cap {
                    let mut f = make();
                    f["count"] = json!(1);
                    b.shown.push(f);
                    Some(b.shown.len() - 1)
                } else {
                    None
                };
                // Past this many distinct keys a repeat is counted as new rather than remembered.
                if b.seen.len() < 200_000 {
                    b.seen.insert(key, slot);
                }
            }
        }
    }
}

fn at(path: &str, pos_label: &str, pos: u64) -> Value {
    json!({"path": path, pos_label: pos})
}

// ---------------------------------------------------------------------------------------------
// Redaction

fn public_user(name: &str) -> bool {
    let l = name.to_ascii_lowercase();
    matches!(l.as_str(), "public" | "default" | "shared" | "all users" | "user" | "username" | "you" | "me" | "name" | "example" | "x" | "localhost")
        || l.starts_with(['<', '%', '$', '{', '~', '['])
        || l.contains(['<', '>'])
}

/// A path with any user name replaced and only its last components kept.
fn redact_path(p: &str, home: &Regex) -> String {
    let replaced = home.replace_all(p, |c: &regex::Captures<'_>| {
        let user = c.get(2).map_or("", |m| m.as_str());
        let tail = c.get(3).map_or("", |m| m.as_str());
        format!("{}{}{}", c.get(1).map_or("", |m| m.as_str()), if public_user(user) { user } else { "<user>" }, tail)
    });
    let comps: Vec<&str> = replaced.split(['\\', '/']).filter(|s| !s.is_empty()).collect();
    if comps.len() > 4 { format!("…/{}", comps[comps.len() - 3..].join("/")) } else { replaced.into_owned() }
}

/// The public prefix of a token format, and its length; never more than the prefix.
fn token_preview(t: &str) -> String {
    let prefix = ["eyJ", "AKIA", "ASIA", "AIza"].iter().find(|p| t.starts_with(**p)).map(|p| (*p).to_string()).or_else(|| {
        let i = t.find(['_', '-'])?;
        (i <= 11).then(|| t[..=i].to_string())
    });
    format!("{}<redacted, {} chars>", prefix.unwrap_or_default(), t.chars().count())
}

fn classify_host(host: &str, internal_domains: &[String]) -> Option<&'static str> {
    let h = host.trim_matches(['[', ']']).to_ascii_lowercase();
    let h = h.trim_end_matches('.');
    if h == "localhost" || h.ends_with(".localhost") || h == "::1" {
        return Some("loopback");
    }
    if let Ok(ip) = h.parse::<std::net::Ipv4Addr>() {
        return if ip.is_loopback() {
            Some("loopback")
        } else if ip.is_private() || ip.is_link_local() {
            Some("private_address")
        } else {
            None
        };
    }
    if let Ok(ip) = h.parse::<std::net::Ipv6Addr>() {
        return if ip.is_loopback() {
            Some("loopback")
        } else if (ip.segments()[0] & 0xfe00) == 0xfc00 {
            Some("private_address")
        } else {
            None
        };
    }
    if internal_domains.iter().any(|d| {
        let d = d.trim().trim_start_matches('.').to_ascii_lowercase();
        !d.is_empty() && (h == d || h.ends_with(&format!(".{d}")))
    }) {
        return Some("declared_internal");
    }
    if ["internal", "local", "corp", "lan", "intranet", "home", "localdomain"].iter().any(|t| h.ends_with(&format!(".{t}"))) {
        return Some("internal_name");
    }
    const NONPROD: [&str; 9] = ["staging", "stage", "dev", "uat", "qa", "preprod", "sandbox", "stg", "internal"];
    h.split('.').any(|label| label.split('-').any(|w| NONPROD.contains(&w))).then_some("non_production_name")
}

// ---------------------------------------------------------------------------------------------
// Scanning

#[derive(Default)]
struct Stats {
    listed: u64,
    scanned: u64,
    bytes: u64,
    vendor_skipped: u64,
    not_text: u64,
    too_large: u64,
    over_budget: u64,
    unreadable: u64,
    cut_binaries: u64,
    macho: u64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Class {
    Skip,
    Map,
    Text,
    Binary,
    Sniff,
}

fn classify(path: &str) -> Class {
    let name = path.rsplit('/').next().unwrap_or(path).to_ascii_lowercase();
    let ext = name.rsplit_once('.').map(|(_, e)| e).unwrap_or("");
    match ext {
        "map" => Class::Map,
        "js" | "mjs" | "cjs" | "jsx" | "ts" | "tsx" | "json" | "jsonc" | "html" | "htm" | "css" | "scss" | "xml" | "yml" | "yaml" | "toml" | "ini" | "cfg"
        | "conf" | "config" | "env" | "properties" | "txt" | "md" | "plist" | "gradle" | "sh" | "bat" | "cmd" | "ps1" | "py" | "rb" | "php" | "pl" | "lua"
        | "java" | "kt" | "swift" | "go" | "rs" | "c" | "h" | "cpp" | "cs" | "vue" | "svelte" | "bundle" | "wxs" | "csv" | "sql" | "graphql" | "gql"
        | "proto" | "tf" | "tfvars" | "pem" | "key" | "crt" | "cer" | "npmrc" | "service" | "manifest" => Class::Text,
        "exe" | "dll" | "so" | "dylib" | "dex" | "node" | "sys" | "ocx" | "bin" | "a" | "o" | "wasm" | "aar" | "jnilib" => Class::Binary,
        "png" | "jpg" | "jpeg" | "gif" | "webp" | "ico" | "icns" | "bmp" | "svg" | "ttf" | "otf" | "woff" | "woff2" | "eot" | "mp3" | "mp4" | "ogg" | "wav"
        | "webm" | "mov" | "avi" | "flac" | "m4a" | "pak" | "dat" | "arsc" | "nib" | "car" | "mo" | "lproj" | "zip" | "gz" | "xz" | "7z" | "rar" | "jar"
        | "apk" | "ipa" | "obb" | "asar" | "pdb" | "dwp" | "sqlite" | "db" | "br" | "bz2" | "zst" => Class::Skip,
        _ => Class::Sniff,
    }
}

fn is_vendor(path: &str) -> bool {
    path.split('/').any(|c| matches!(c, "node_modules" | "bower_components" | "vendor" | "site-packages"))
}

/// Printable ASCII runs (at least 6 long) of a binary, as (offset, text).
fn ascii_strings(data: &[u8]) -> Vec<(u64, String)> {
    let mut out = Vec::new();
    let mut start = None;
    for (i, b) in data.iter().enumerate() {
        let printable = (0x20..0x7f).contains(b) || *b == b'\t';
        match (printable, start) {
            (true, None) => start = Some(i),
            (false, Some(s)) => {
                if i - s >= 6 {
                    out.push((s as u64, String::from_utf8_lossy(&data[s..i.min(s + 4096)]).into_owned()));
                }
                start = None;
            }
            _ => {}
        }
    }
    if let Some(s) = start
        && data.len() - s >= 6
    {
        out.push((s as u64, String::from_utf8_lossy(&data[s..data.len().min(s + 4096)]).into_owned()));
    }
    out
}

fn find_bytes(hay: &[u8], needle: &[u8]) -> bool {
    let Some(first) = needle.first() else { return true };
    let mut from = 0;
    while let Some(i) = hay.get(from..).and_then(|h| h.iter().position(|b| b == first)) {
        let at = from + i;
        if hay.get(at..at + needle.len()) == Some(needle) {
            return true;
        }
        from = at + 1;
    }
    false
}

struct Scanner<'a> {
    p: &'a AuditParams,
    col: Collector,
    stats: Stats,
    listing: HashSet<String>,
    map_refs: Vec<(String, String)>,
    maps_with_source: usize,
    map_files: usize,
    manifest: Option<Result<axml::Manifest, ()>>,
    home: Regex,
}

impl<'a> Scanner<'a> {
    fn new(p: &'a AuditParams) -> Result<Self, ToolError> {
        let home = Regex::new(RULE_SPECS.iter().find(|(r, _)| *r == Rule::Home).map(|(_, s)| *s).unwrap_or("^$"))
            .map_err(|e| ToolError::internal(format!("pattern: {e}")))?;
        Ok(Scanner {
            p,
            col: Collector { cap: p.max_findings.clamp(1, 200), buckets: BTreeMap::new() },
            stats: Stats::default(),
            listing: HashSet::new(),
            map_refs: Vec::new(),
            maps_with_source: 0,
            map_files: 0,
            manifest: None,
            home,
        })
    }

    /// One file of the input: judge its name, then read and scan it when its kind is readable.
    /// `read(cap)` returns the first `cap` bytes and whether the file was longer.
    fn visit(&mut self, path: &str, size: u64, read: impl FnOnce(u64) -> Result<(Vec<u8>, bool), String>) {
        self.stats.listed += 1;
        if is_vendor(path) && !self.p.include_vendor {
            self.stats.vendor_skipped += 1;
            return;
        }
        self.check_name(path);
        let class = classify(path);
        if class == Class::Skip {
            self.stats.not_text += 1;
            return;
        }
        let cap = self.p.max_file_bytes;
        if size > cap && class != Class::Binary && class != Class::Sniff {
            self.stats.too_large += 1;
            return;
        }
        if self.stats.bytes.saturating_add(size.min(cap)) > self.p.max_total_bytes {
            self.stats.over_budget += 1;
            return;
        }
        let (bytes, cut) = match read(cap) {
            Ok(x) => x,
            Err(_) => {
                self.stats.unreadable += 1;
                return;
            }
        };
        self.stats.bytes += bytes.len() as u64;
        self.scan_file(path, &bytes, cut, class);
    }

    fn check_name(&mut self, path: &str) {
        let lower = path.to_ascii_lowercase();
        let name = lower.rsplit('/').next().unwrap_or(&lower).to_string();
        let comps: Vec<&str> = lower.split('/').collect();
        let ext = name.rsplit_once('.').map(|(_, e)| e).unwrap_or("");
        self.listing.insert(lower.clone());
        // Debug symbols shipped beside the program.
        if matches!(ext, "pdb" | "debug" | "dbg" | "dwp") {
            let p = path.to_string();
            self.col.add("debug_symbols", p.clone(), || json!({"kind": "symbol_file", "location": {"path": p}, "preview": name}));
        }
        if let Some(i) = comps.iter().position(|c| c.ends_with(".dsym")) {
            let prefix = path.split('/').take(i + 1).collect::<Vec<_>>().join("/");
            self.col.add("debug_symbols", prefix.clone(), || json!({"kind": "dsym_bundle", "location": {"path": prefix}}));
        }
        // Key, environment and repository files.
        let env_file = name == ".env" || (name.starts_with(".env.") && !matches!(ext, "example" | "sample" | "template" | "dist"));
        let key_file = matches!(ext, "pem" | "key" | "p12" | "pfx" | "jks" | "keystore" | "ppk")
            || matches!(
                name.as_str(),
                "id_rsa"
                    | "id_ed25519"
                    | "id_ecdsa"
                    | "id_dsa"
                    | ".npmrc"
                    | ".pypirc"
                    | ".netrc"
                    | ".htpasswd"
                    | "secrets.json"
                    | "secrets.yml"
                    | "secrets.yaml"
                    | "credentials.json"
                    | "service-account.json"
            );
        let repo = comps.iter().position(|c| matches!(*c, ".git" | ".svn" | ".hg"));
        if env_file || key_file {
            let p = path.to_string();
            let kind = if env_file { "environment_file" } else { "key_or_credential_file" };
            let note = (ext == "pem").then_some("may be a public certificate: check");
            self.col.add("sensitive_files", p.clone(), || json!({"kind": kind, "location": {"path": p}, "preview": name, "note": note}));
        }
        if let Some(i) = repo {
            let prefix = path.split('/').take(i + 1).collect::<Vec<_>>().join("/");
            self.col.add("sensitive_files", prefix.clone(), || json!({"kind": "repository_metadata", "location": {"path": prefix}}));
        }
        // Test code.
        let test_dir =
            comps.iter().position(|c| matches!(*c, "__tests__" | "__mocks__" | "test" | "tests" | "spec" | "specs" | "fixtures" | "e2e" | "testdata"));
        if let Some(i) = test_dir {
            let prefix = path.split('/').take(i + 1).collect::<Vec<_>>().join("/");
            self.col.add("test_files", prefix.clone(), || json!({"kind": "test_folder", "location": {"path": prefix}}));
        } else if name.contains(".test.") || name.contains(".spec.") {
            let p = path.to_string();
            self.col.add("test_files", p.clone(), || json!({"kind": "test_file", "location": {"path": p}}));
        }
    }

    fn scan_file(&mut self, path: &str, bytes: &[u8], cut: bool, class: Class) {
        let mut class = class;
        if class == Class::Sniff {
            let head = &bytes[..bytes.len().min(4096)];
            class = if head.contains(&0) || bytes.is_empty() { Class::Binary } else { Class::Text };
        }
        if class == Class::Map {
            self.stats.scanned += 1;
            self.map_files += 1;
            let embeds = find_bytes(bytes, b"\"sourcesContent\"");
            self.maps_with_source += usize::from(embeds);
            let p = path.to_string();
            self.col.add("source_maps", p.clone(), || {
                json!({"kind": if embeds { "map_file_with_original_source" } else { "map_file" }, "location": {"path": p}, "size": bytes.len(), "embeds_original_source": embeds, "complete": !cut})
            });
            return;
        }
        // Binary XML manifest of an Android app.
        if (path == "AndroidManifest.xml") && bytes.starts_with(&[0x03, 0x00]) {
            self.stats.scanned += 1;
            self.manifest = Some(axml::parse(bytes).map(|d| axml::manifest(&d)).map_err(|_| ()));
            return;
        }
        let is_script = matches!(path.rsplit('.').next().map(str::to_ascii_lowercase).as_deref(), Some("js" | "mjs" | "cjs" | "css"));
        if class == Class::Text {
            self.stats.scanned += 1;
            let text = String::from_utf8_lossy(bytes);
            if is_script {
                self.check_map_reference(path, &text);
            }
            self.scan_lines(path, text.split('\n').enumerate().map(|(i, l)| (i as u64 + 1, l)), "line");
            return;
        }
        // Binary: a few format facts, then the printable strings.
        self.stats.scanned += 1;
        if cut {
            self.stats.cut_binaries += 1;
        }
        if bytes.starts_with(b"\x7fELF") {
            for (needle, kind, why) in [
                (&b".debug_info"[..], "elf_debug_sections", "debug information sections are present"),
                (&b".symtab"[..], "elf_symbol_table", "a full symbol table is present (not stripped)"),
            ] {
                if find_bytes(bytes, needle) {
                    let p = path.to_string();
                    self.col.add("debug_symbols", format!("{p}|{kind}"), || json!({"kind": kind, "location": {"path": p}, "preview": why, "heuristic": true}));
                }
            }
        } else if [&[0xcf, 0xfa, 0xed, 0xfe][..], &[0xce, 0xfa, 0xed, 0xfe], &[0xca, 0xfe, 0xba, 0xbe]].iter().any(|m| bytes.starts_with(m))
            && !path.ends_with(".class")
        {
            self.stats.macho += 1;
        }
        let strings = ascii_strings(bytes);
        self.scan_lines(path, strings.iter().map(|(o, s)| (*o, s.as_str())), "offset");
    }

    fn check_map_reference(&mut self, path: &str, text: &str) {
        let Some(i) = text.rfind("sourceMappingURL=") else { return };
        let url: String = text[i + "sourceMappingURL=".len()..].chars().take_while(|c| !c.is_whitespace() && *c != '*').take(300).collect();
        if url.starts_with("data:") {
            let p = path.to_string();
            self.col.add(
                "source_maps",
                format!("{p}|inline"),
                || json!({"kind": "inline_map", "location": {"path": p}, "embeds_original_source": url.contains("base64")}),
            );
            self.map_files += 1;
        } else if !url.is_empty() && !url.contains("://") {
            self.map_refs.push((path.to_string(), url));
        }
    }

    fn scan_lines<'t>(&mut self, path: &str, items: impl Iterator<Item = (u64, &'t str)>, pos_label: &'static str) {
        let host_kinds: &[(&str, &str)] = &[
            ("loopback", "a loopback address (a development server?)"),
            ("private_address", "a private-network address"),
            ("internal_name", "an internal-looking name"),
            ("declared_internal", "a host under a domain you declared internal"),
            ("non_production_name", "a staging, development or test environment name"),
        ];
        for (pos, line) in items {
            if line.len() < 4 {
                continue;
            }
            for (rule, re) in rules() {
                // The URL rule is the busiest: skip it unless a scheme is there.
                if *rule == Rule::Url && !line.contains("://") {
                    continue;
                }
                for c in re.captures_iter(line).take(40) {
                    // `/users/` or `/home/` inside a longer path or a URL (`/api/users/me`) is a route, not a profile folder.
                    if *rule == Rule::Home
                        && c.get(1).is_some_and(|p| p.as_str().starts_with('/'))
                        && c.get(0).is_some_and(|m| {
                            line[..m.start()].chars().next_back().is_some_and(|b| b.is_alphanumeric() || matches!(b, '.' | '_' | '-' | '}' | ')'))
                        })
                    {
                        continue;
                    }
                    self.apply(*rule, &c, path, pos, pos_label, host_kinds);
                }
            }
            for tok in line.split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))).filter(|t| (12..=400).contains(&t.len())) {
                if looks_secret(tok) {
                    let (p, pv) = (path.to_string(), token_preview(tok));
                    self.col.add(
                        "embedded_secrets",
                        format!("{p}|{pos}|tok"),
                        || json!({"kind": "known_token_format", "location": at(&p, pos_label, pos), "preview": pv}),
                    );
                }
            }
        }
    }

    fn apply(&mut self, rule: Rule, c: &regex::Captures<'_>, path: &str, pos: u64, pos_label: &'static str, host_kinds: &[(&str, &str)]) {
        let whole = c.get(0).map_or("", |m| m.as_str());
        let loc = || at(path, pos_label, pos);
        match rule {
            Rule::Pdb => {
                let pv = redact_path(whole, &self.home);
                self.col.add("build_paths", format!("pdb|{pv}"), || json!({"kind": "debug_database_path", "location": loc(), "preview": pv}));
                // A PDB path in a binary also says debug information exists elsewhere.
                self.col.add(
                    "debug_symbols",
                    format!("pdbref|{path}"),
                    || json!({"kind": "pdb_path_embedded", "location": loc(), "preview": "the program names its debug database"}),
                );
            }
            Rule::Home => {
                let user = c.get(2).map_or("", |m| m.as_str());
                if public_user(user) || user.len() < 2 {
                    return;
                }
                let pv = redact_path(whole, &self.home);
                self.col.add(
                    "build_paths",
                    format!("home|{pv}"),
                    || json!({"kind": "user_home_path", "location": loc(), "preview": pv, "user_name_present": true}),
                );
            }
            Rule::Assign => {
                let (name, value) = (c.get(1).map_or("", |m| m.as_str()), c.get(2).map_or("", |m| m.as_str()));
                if !plausible_secret_value(value) {
                    return;
                }
                let pv = format!("{name} = <redacted, {} chars>", value.chars().count());
                self.col.add("embedded_secrets", format!("{path}|{pos}|{name}"), || json!({"kind": "credential_assignment", "location": loc(), "preview": pv}));
            }
            Rule::Pem => {
                self.col.add(
                    "embedded_secrets",
                    format!("{path}|{pos}|pem"),
                    || json!({"kind": "private_key_block", "location": loc(), "preview": "PEM private key header"}),
                );
            }
            Rule::UrlCreds => {
                let (scheme, host) = (c.get(1).map_or("", |m| m.as_str()), c.get(4).map_or("", |m| m.as_str()));
                let pv = format!("{scheme}://<redacted>@{host}");
                self.col.add(
                    "embedded_secrets",
                    format!("{path}|{pos}|{host}|urlcred"),
                    || json!({"kind": "url_credentials", "location": loc(), "preview": pv}),
                );
            }
            Rule::Url => {
                let host = c.get(1).map_or("", |m| m.as_str());
                if let Some(kind) = classify_host(host, &self.p.internal_domains) {
                    let why = host_kinds.iter().find(|(k, _)| *k == kind).map_or("", |(_, w)| *w);
                    let host = host.to_ascii_lowercase();
                    self.col.add("internal_hosts", format!("{kind}|{host}"), || json!({"kind": kind, "location": loc(), "host": host, "preview": why}));
                }
            }
            Rule::DebugPath => {
                let route = c.get(1).map_or("", |m| m.as_str());
                let shown: String = route.chars().take(120).collect();
                self.col.add("debug_endpoints", shown.clone(), || json!({"kind": "debug_route", "location": loc(), "preview": shown}));
            }
            Rule::DebugFlag => {
                let name = c.get(1).map_or("", |m| m.as_str()).to_ascii_lowercase();
                self.col.add(
                    "verbose_logging",
                    format!("flag|{path}|{name}"),
                    || json!({"kind": "debug_flag_on", "location": loc(), "preview": format!("{name} switched on")}),
                );
            }
            Rule::LogLevel => {
                let level = c.get(1).map_or("", |m| m.as_str()).to_ascii_lowercase();
                self.col.add(
                    "verbose_logging",
                    format!("level|{path}|{level}"),
                    || json!({"kind": "verbose_log_level", "location": loc(), "preview": format!("log level {level}")}),
                );
            }
            Rule::DevEnv => {
                self.col.add(
                    "verbose_logging",
                    format!("env|{path}"),
                    || json!({"kind": "development_mode", "location": loc(), "preview": "NODE_ENV set to development"}),
                );
            }
            Rule::DevTools => {
                let what = whole.trim().to_string();
                self.col.add("verbose_logging", format!("tools|{path}|{what}"), || json!({"kind": "debug_tooling_switch", "location": loc(), "preview": what}));
            }
            Rule::AndroidFlag => {
                let flag = c.get(1).map_or("", |m| m.as_str()).to_string();
                self.col.add(
                    "android_debug_flags",
                    format!("{path}|{flag}"),
                    || json!({"kind": "manifest_flag", "location": loc(), "preview": format!("{flag} is true")}),
                );
            }
        }
    }
}

/// A value worth reporting: not a placeholder, a word or a path.
fn plausible_secret_value(v: &str) -> bool {
    let l = v.to_ascii_lowercase();
    if [
        "example",
        "changeme",
        "change_me",
        "your",
        "xxxx",
        "placeholder",
        "password",
        "secret",
        "token",
        "dummy",
        "sample",
        "null",
        "undefined",
        "true",
        "false",
        "process.env",
        "${",
        "{{",
        "<",
        "%s",
        "env.",
    ]
    .iter()
    .any(|w| l.contains(w))
    {
        return false;
    }
    if l.starts_with("http") || l.starts_with('/') || l.starts_with("./") || l.starts_with("../") || l.contains(' ') {
        return false;
    }
    let first = v.chars().next().unwrap_or(' ');
    if v.chars().all(|c| c == first) {
        return false;
    }
    let has_digit = v.chars().any(|c| c.is_ascii_digit());
    let mixed = v.chars().any(|c| c.is_ascii_lowercase()) && v.chars().any(|c| c.is_ascii_uppercase());
    let symbol = v.chars().any(|c| !c.is_ascii_alphanumeric());
    has_digit || mixed || symbol || v.len() >= 24
}

// ---------------------------------------------------------------------------------------------
// The tool

fn read_disk(path: &Path, size: u64, cap: u64) -> Result<(Vec<u8>, bool), String> {
    use std::io::Read as _;
    let f = std::fs::File::open(path).map_err(|e| e.to_string())?;
    let mut buf = Vec::new();
    f.take(cap).read_to_end(&mut buf).map_err(|e| e.to_string())?;
    Ok((buf, size > cap))
}

fn read_head(path: &Path) -> Result<Vec<u8>, ToolError> {
    use std::io::Read as _;
    let mut f = std::fs::File::open(path).map_err(|e| ToolError::io(path.display(), e))?;
    let mut buf = vec![0u8; 64];
    let n = f.read(&mut buf).map_err(|e| ToolError::io(path.display(), e))?;
    buf.truncate(n);
    Ok(buf)
}

fn app_release_exposure_audit(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: AuditParams = parse_params(params)?;
    let path = abs_path(&p.input_path, "input_path")?;
    let meta = std::fs::metadata(&path).map_err(|e| ToolError::io(path.display(), e))?;
    let label = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| "input".into());
    ctx.report(None, format!("Reading {label}"));
    let mut sc = Scanner::new(&p)?;
    let mut containers: Vec<Value> = Vec::new();
    let mut notes: Vec<Limitation> = Vec::new();
    let mut walk_cut = false;
    let max_files = p.max_files.clamp(1, 1_000_000);
    let digest: String;
    let kind: &str;

    if meta.is_dir() {
        kind = "folder";
        let skip = |_: &str| false;
        let walked = walk_dir(&path, &WalkOptions { max_files, max_depth: 48, skip_dir: &skip, gitignore: false, include_hidden: true }, &ctx.cancel)?;
        walk_cut = walked.truncated;
        if let Some(l) = unlisted_limitation(&walked.unlisted) {
            walk_cut = true;
            notes.push(l);
        }
        digest = sha256_hex(craft_anything_evidence::canonical_json(&json!(walked.files.iter().map(|f| (&f.rel, f.size)).collect::<Vec<_>>())).as_bytes());
        for f in &walked.files {
            ctx.cancel.check()?;
            let (abs, size) = (f.abs.clone(), f.size);
            // An ASAR inside the folder is opened like the folder it stands for.
            if f.rel.to_ascii_lowercase().ends_with(".asar") && size <= p.max_total_bytes {
                if let Ok(bytes) = read_capped(&f.abs, crate::target::MAX_TARGET_BYTES) {
                    containers.push(json!({"path": f.rel, "kind": "asar"}));
                    scan_asar(&mut sc, &bytes, &format!("{}!/", f.rel), &f.abs, max_files);
                }
                continue;
            }
            sc.visit(&f.rel, size, |cap| read_disk(&abs, size, cap));
        }
        // Sibling check for a lone executable's debug companions is not needed for a folder: the walk lists them.
    } else {
        let head = read_head(&path)?;
        if asar::looks_like_asar(&head) {
            kind = "asar";
            let bytes = read_capped(&path, crate::target::MAX_TARGET_BYTES)?;
            digest = sha256_hex(&bytes);
            scan_asar(&mut sc, &bytes, "", &path, max_files);
        } else if zip::looks_like_zip(&head) {
            kind = "archive";
            let bytes = read_capped(&path, crate::target::MAX_TARGET_BYTES)?;
            digest = sha256_hex(&bytes);
            let z = zip::parse(&bytes, max_files).map_err(|e| ToolError::new(ErrorCode::GarbledOutput, format!("{label}: {e}")))?;
            walk_cut = z.truncated;
            for e in z.entries.iter().filter(|e| !e.is_dir) {
                ctx.cancel.check()?;
                if safe_components(&e.name).is_err() {
                    sc.stats.listed += 1;
                    sc.stats.unreadable += 1;
                    continue;
                }
                let name = e.name.trim_start_matches("./").to_string();
                if e.encrypted {
                    sc.stats.listed += 1;
                    sc.stats.unreadable += 1;
                    continue;
                }
                let size = e.uncompressed_size;
                sc.visit(&name, size, |cap| {
                    if size > cap { Err("over limit".into()) } else { zip::read_entry(&bytes, e, cap).map(|d| (d, false)).map_err(|e| e.to_string()) }
                });
            }
        } else {
            kind = "file";
            let size = meta.len();
            let bytes = read_disk(&path, size, p.max_file_bytes).map_err(|e| ToolError::new(ErrorCode::FileError, format!("{label}: {e}")))?.0;
            digest = sha256_hex(&bytes);
            let cut = size > p.max_file_bytes;
            sc.visit(&label, size, |_| Ok((bytes, cut)));
            // Debug files that sit beside the program: same name, a symbol or map extension.
            if let Some(dir) = path.parent() {
                let stem = path.file_stem().map(|s| s.to_string_lossy().to_ascii_lowercase()).unwrap_or_default();
                let mut seen = 0;
                for entry in std::fs::read_dir(dir).into_iter().flatten().flatten().take(5000) {
                    let n = entry.file_name().to_string_lossy().into_owned();
                    let l = n.to_ascii_lowercase();
                    let companion = l.starts_with(&stem)
                        && (l.ends_with(".pdb") || l.ends_with(".dsym") || l.ends_with(".debug") || l.ends_with(".dbg") || l.ends_with(".map"));
                    if companion && n != label {
                        seen += 1;
                        let (key, check) = if l.ends_with(".map") { ("source_maps", "sibling_map_file") } else { ("debug_symbols", "sibling_symbol_file") };
                        sc.col.add(
                            key,
                            format!("sib|{n}"),
                            || json!({"kind": check, "location": {"path": n}, "note": "next to the selected file, not inside it"}),
                        );
                    }
                }
                containers.push(json!({"path": label, "kind": "single file", "sibling_debug_files": seen}));
            }
        }
    }

    // Maps a script points to that are not in the package.
    let mut dangling = 0usize;
    for (script, url) in std::mem::take(&mut sc.map_refs) {
        let url = url.split(['?', '#']).next().unwrap_or("").to_string();
        let dir = script.rsplit_once('/').map_or("", |(d, _)| d);
        let mut comps: Vec<&str> = if dir.is_empty() { Vec::new() } else { dir.split('/').collect() };
        for part in url.split('/') {
            match part {
                "." | "" => {}
                ".." => {
                    comps.pop();
                }
                other => comps.push(other),
            }
        }
        // A map that is in the package is already a finding of its own.
        if !sc.listing.contains(&comps.join("/").to_ascii_lowercase()) {
            dangling += 1;
        }
    }

    // ---- the report
    let s = &sc.stats;
    let not_read = s.too_large + s.over_budget + s.unreadable;
    let partial = walk_cut || not_read > 0 || s.cut_binaries > 0;
    let mut checks = Vec::new();
    let mut counts = BTreeMap::from([("present", 0usize), ("absent", 0), ("unknown", 0), ("not_assessed", 0)]);
    for d in CHECKS {
        let b = sc.col.buckets.remove(d.id).unwrap_or_default();
        let (mut status, mut observation): (&str, String) = if b.unique > 0 {
            ("present", format!("{} distinct finding(s), {} occurrence(s).", b.unique, b.occurrences))
        } else {
            ("absent", format!("Nothing found in the {} file(s) read.", s.scanned))
        };
        if status == "absent" && partial {
            status = "unknown";
            observation = format!("Nothing found, but {} file(s) were not read or the listing was cut short, so the rest is unchecked.", not_read);
        }
        match d.id {
            "source_maps" => {
                if b.unique > 0 {
                    observation = format!("{} map file(s) or inline map(s), {} embedding the original source.", sc.map_files, sc.maps_with_source);
                } else if dangling > 0 && status != "unknown" {
                    observation = format!("No map file in the package, but {dangling} script(s) still point to one that is not here.");
                }
            }
            "debug_symbols" if b.unique == 0 && s.macho > 0 => {
                status = "unknown";
                observation = format!("{} Mach-O binary(ies) were found; their symbol tables are not read here (see native_layout_show).", s.macho);
            }
            "android_debug_flags" => {
                match &sc.manifest {
                    Some(Ok(m)) => {
                        let flags: Vec<&str> = [
                            ("android:debuggable", m.application.debuggable),
                            ("android:testOnly", m.application.test_only),
                            ("android:usesCleartextTraffic", m.application.uses_cleartext_traffic),
                        ]
                        .iter()
                        .filter(|(_, v)| *v == Some(true))
                        .map(|(n, _)| *n)
                        .collect();
                        if flags.is_empty() && b.unique == 0 {
                            status = "absent";
                            observation = "The manifest sets none of debuggable, testOnly or cleartext traffic.".into();
                        } else {
                            status = "present";
                            observation = format!("The manifest sets: {}.", flags.join(", "));
                        }
                    }
                    Some(Err(())) => {
                        status = if b.unique > 0 { "present" } else { "unknown" };
                        observation = "AndroidManifest.xml was found but could not be decoded.".into();
                    }
                    None if b.unique == 0 => {
                        status = "not_assessed";
                        observation = "No binary AndroidManifest.xml in the input, so this is not an Android package (or it is a bundle format this check does not read).".into();
                    }
                    None => {}
                }
            }
            _ => {}
        }
        *counts.entry(status).or_default() += 1;
        let mut findings = b.shown;
        // The Android manifest findings come from the decoded manifest, not a regex.
        if d.id == "android_debug_flags"
            && let Some(Ok(m)) = &sc.manifest
        {
            for (flag, on) in [
                ("android:debuggable", m.application.debuggable),
                ("android:testOnly", m.application.test_only),
                ("android:usesCleartextTraffic", m.application.uses_cleartext_traffic),
            ] {
                if on == Some(true) {
                    findings
                        .push(json!({"kind": "manifest_flag", "location": {"path": "AndroidManifest.xml"}, "preview": format!("{flag} is true"), "count": 1}));
                }
            }
        }
        checks.push(json!({
            "id": d.id, "title": d.title, "status": status, "observation": observation,
            "findings_total": b.unique, "occurrences": b.occurrences, "findings_shown": findings.len(), "findings": findings,
            "remediation": d.remediation,
        }));
    }

    let present: Vec<&str> = checks.iter().filter(|c| c["status"] == "present").filter_map(|c| c["id"].as_str()).collect();
    let summary = format!(
        "Release exposure of {label}: {} of {} check(s) found something{}; {} unknown, {} not assessed. Not a security verdict.",
        present.len(),
        CHECKS.len(),
        if present.is_empty() { String::new() } else { format!(" ({})", present.join(", ")) },
        counts["unknown"],
        counts["not_assessed"]
    );
    let result = json!({
        "input": {"kind": kind, "name": label, "containers": containers},
        "scope": {
            "files_listed": s.listed, "files_read": s.scanned, "bytes_read": s.bytes,
            "vendor_files_not_read": s.vendor_skipped, "files_not_text_or_unsupported": s.not_text,
            "too_large": s.too_large, "over_total_budget": s.over_budget, "unreadable": s.unreadable,
            "binaries_read_in_part": s.cut_binaries, "listing_cut": walk_cut,
        },
        "summary": counts,
        "checks": checks,
        "not_a_verdict": "This lists what static reading of the shipped files found. It does not say the app is secure, and an absent check means only that nothing was found in what was read.",
    });

    let mut b = EvidenceBuilder::new("app_release_exposure_audit", Subject { kind: "release-artifact".into(), sha256: Some(digest), name: Some(label.clone()) }, env(ctx))
        .params(json!({"input_path": p.input_path, "include_vendor": p.include_vendor, "internal_domain_count": p.internal_domains.len(), "max_findings": p.max_findings}))
        .result(result)
        .summary(summary)
        .confidence(Confidence::Derived)
        .location(Location::new("path", p.input_path.clone()))
        .coverage(if partial {
            Coverage { status: CoverageStatus::Partial, examined: Some(s.scanned), total: Some(s.listed), next_offset: None }
        } else {
            Coverage { status: CoverageStatus::Complete, examined: Some(s.scanned), total: Some(s.listed), next_offset: None }
        })
        .limitation(Limitation::new(
            "not_a_verdict",
            "Static reading of the packaged files only. Absence of a finding does not mean the app is secure; nothing was run and no server was contacted.",
        ))
        .limitation(Limitation::new(
            "pattern_matching",
            "Secrets, hosts and routes are found by patterns, so some matches are harmless (a test key, a documentation URL) and some real ones are missed: encrypted or compressed content, values built at run time, and text stored as UTF-16 are not seen.",
        ))
        .limitation(Limitation::new(
            "values_not_kept",
            "A secret-looking string is reported by kind, place and length only; user names in paths are replaced; the values are not in this record.",
        ))
        .limitations(notes);
    if s.vendor_skipped > 0 {
        b = b.limitation(Limitation::new(
            "vendor_not_read",
            format!("{} file(s) under node_modules or vendor folders were counted but not read; pass include_vendor to read them.", s.vendor_skipped),
        ));
    }
    if s.not_text > 0 {
        b = b.limitation(Limitation::new("unread_kinds", "Pictures, fonts, media, nested archives other than ASAR and databases are listed but not read."));
    }
    if not_read > 0 {
        b = b.limitation(Limitation::new(
            "not_read",
            format!("{not_read} file(s) were not read (over the size or total limit, or unreadable); raise max_file_bytes or max_total_bytes."),
        ));
    }
    if s.cut_binaries > 0 {
        b = b.limitation(Limitation::new(
            "binaries_read_in_part",
            format!("{} binary file(s) are larger than max_file_bytes and were read only up to it.", s.cut_binaries),
        ));
    }
    if walk_cut {
        b = b.limitation(Limitation::new(
            "listing_cut",
            "The listing was cut short by max_files or a folder that could not be read; the rest was not examined.",
        ));
    }
    Ok(ToolOutput::evidence(b.build()?))
}

fn scan_asar(sc: &mut Scanner<'_>, bytes: &[u8], prefix: &str, archive_path: &Path, max_files: usize) {
    let Ok(a) = asar::parse(bytes, max_files) else {
        sc.stats.unreadable += 1;
        return;
    };
    let unpacked_root = PathBuf::from(format!("{}.unpacked", archive_path.display()));
    for e in a.entries.iter().filter(|e| e.kind == asar::AsarKind::File) {
        let name = format!("{prefix}{}", e.path);
        let size = e.size;
        if e.unpacked {
            let src = safe_components(&e.path).ok().map(|c| c.iter().fold(unpacked_root.clone(), |acc, c| acc.join(c)));
            sc.visit(&name, size, |cap| match &src {
                Some(s) => read_disk(s, size, cap),
                None => Err("unsafe name".into()),
            });
        } else {
            sc.visit(&name, size, |cap| {
                if size > cap {
                    Err("over limit".into())
                } else {
                    asar::file_bytes(bytes, &a, e).map(|d| (d.to_vec(), false)).ok_or_else(|| "outside archive".to_string())
                }
            });
        }
    }
    if a.truncated {
        sc.stats.unreadable += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CallOptions, Caller, Engine};

    fn audit(e: &Engine, p: Value) -> Result<Value, ToolError> {
        e.call("app_release_exposure_audit", p, CallOptions::new(Caller::Cli)).map(|o| o.to_json())
    }

    fn check<'a>(r: &'a Value, id: &str) -> &'a Value {
        r["result"]["checks"].as_array().unwrap().iter().find(|c| c["id"] == id).unwrap()
    }

    fn status(r: &Value, id: &str) -> String {
        check(r, id)["status"].as_str().unwrap().to_string()
    }

    /// A fake shipped web app with one of each kind of leak. The secrets are made up for the test.
    fn leaky_app(dir: &Path) {
        std::fs::create_dir_all(dir.join("dist")).unwrap();
        std::fs::create_dir_all(dir.join("tests")).unwrap();
        let key = format!("{}_{}", "ghp", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7");
        let js = format!(
            "var cfg={{api:\"https://api.staging.shop.example/v1\",local:\"http://192.168.4.20:8080/x\",dev:\"http://localhost:3000\"}};\n\
             var t=\"{key}\";var apiKey=\"Zx81-kQ92-pLm07-Wt55\";\n\
             var u=\"https://deploy:hunter22pass@git.shop.example/repo\";\n\
             fetch(\"/actuator/health\");fetch(\"/api/debug/dump\");\n\
             var s={{debug:true,logLevel:\"debug\"}};win.webContents.openDevTools();\n\
             var base=\"C:\\\\Users\\\\jdoe\\\\work\\\\shop\\\\src\\\\app.ts\";\n\
             //# sourceMappingURL=app.js.map\n"
        );
        std::fs::write(dir.join("dist/app.js"), js).unwrap();
        std::fs::write(dir.join("dist/app.js.map"), r#"{"version":3,"sources":["a.ts"],"sourcesContent":["export {}"],"mappings":""}"#).unwrap();
        std::fs::write(dir.join(".env"), "A=1").unwrap();
        std::fs::write(dir.join("tests/a.test.js"), "test()").unwrap();
    }

    #[test]
    fn a_leaky_web_app_is_reported_without_its_secrets() {
        let dir = tempfile::tempdir().unwrap();
        leaky_app(dir.path());
        let e = Engine::new(crate::testing::session());
        let r = audit(&e, json!({"input_path": dir.path()})).unwrap();
        for id in ["source_maps", "embedded_secrets", "internal_hosts", "debug_endpoints", "verbose_logging", "sensitive_files", "test_files", "build_paths"] {
            assert_eq!(status(&r, id), "present", "{id}: {}", check(&r, id));
        }
        // No Android manifest: not assessed, not "absent".
        assert_eq!(status(&r, "android_debug_flags"), "not_assessed");
        assert_eq!(check(&r, "source_maps")["findings"][0]["embeds_original_source"], true);
        let kinds: Vec<&str> = check(&r, "embedded_secrets")["findings"].as_array().unwrap().iter().filter_map(|f| f["kind"].as_str()).collect();
        for k in ["known_token_format", "credential_assignment", "url_credentials"] {
            assert!(kinds.contains(&k), "{k} in {kinds:?}");
        }
        let hosts: Vec<&str> = check(&r, "internal_hosts")["findings"].as_array().unwrap().iter().filter_map(|f| f["kind"].as_str()).collect();
        for k in ["non_production_name", "private_address", "loopback"] {
            assert!(hosts.contains(&k), "{k} in {hosts:?}");
        }
        // Where, and a redacted preview, but never a value, a password or a user name.
        let text = r.to_string();
        for leaked in ["A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7", "Zx81-kQ92-pLm07-Wt55", "hunter22pass", "jdoe"] {
            assert!(!text.contains(leaked), "{leaked} leaked");
        }
        assert_eq!(check(&r, "build_paths")["findings"][0]["user_name_present"], true);
        assert_eq!(check(&r, "embedded_secrets")["findings"][0]["location"]["path"], "dist/app.js");
        assert!(r["limitations"].to_string().contains("not_a_verdict"));
    }

    #[test]
    fn a_clean_app_reports_absent_not_secure() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("index.js"), "console.log('hello');\n").unwrap();
        let e = Engine::new(crate::testing::session());
        let r = audit(&e, json!({"input_path": dir.path()})).unwrap();
        assert_eq!(status(&r, "source_maps"), "absent");
        assert_eq!(status(&r, "embedded_secrets"), "absent");
        assert_eq!(r["result"]["summary"]["present"], 0);
        assert!(r["result"]["not_a_verdict"].as_str().unwrap().contains("does not say the app is secure"));
        assert_eq!(r["coverage"]["status"], "complete");
    }

    #[test]
    fn a_cut_read_makes_absent_unknown() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("big.js"), "x".repeat(4096)).unwrap();
        let e = Engine::new(crate::testing::session());
        let r = audit(&e, json!({"input_path": dir.path(), "max_file_bytes": 1024})).unwrap();
        assert_eq!(status(&r, "embedded_secrets"), "unknown");
        assert_eq!(r["coverage"]["status"], "partial");
        assert_eq!(r["result"]["scope"]["too_large"], 1);
    }

    #[test]
    fn archives_asars_and_vendor_folders_are_read_the_same_way() {
        let dir = tempfile::tempdir().unwrap();
        let js = b"var s={debug:true};\n".to_vec();
        let asar_bytes = asar::build(&[("main.js", &js[..]), ("node_modules/lib/index.js", b"var t={debug:true};")]);
        let asar_path = dir.path().join("app.asar");
        std::fs::write(&asar_path, &asar_bytes).unwrap();
        let e = Engine::new(crate::testing::session());
        let r = audit(&e, json!({"input_path": asar_path})).unwrap();
        assert_eq!(status(&r, "verbose_logging"), "present");
        assert_eq!(check(&r, "verbose_logging")["findings"][0]["location"]["path"], "main.js");
        // The vendor copy is counted, not read, unless asked for.
        assert_eq!(r["result"]["scope"]["vendor_files_not_read"], 1);
        let all = audit(&e, json!({"input_path": asar_path, "include_vendor": true})).unwrap();
        assert!(check(&all, "verbose_logging")["occurrences"].as_u64().unwrap() > check(&r, "verbose_logging")["occurrences"].as_u64().unwrap());
        // A folder holding the ASAR is opened through it.
        let folder = audit(&e, json!({"input_path": dir.path()})).unwrap();
        assert_eq!(check(&folder, "verbose_logging")["findings"][0]["location"]["path"], "app.asar!/main.js");
        // And a ZIP is read like a folder.
        let zip_path = dir.path().join("web.zip");
        std::fs::write(
            &zip_path,
            craft_anything_testkit::electron::zip_stored(&[("a/app.js.map", br#"{"sourcesContent":[]}"#), ("a/app.js", b"//# sourceMappingURL=app.js.map")]),
        )
        .unwrap();
        let z = audit(&e, json!({"input_path": zip_path})).unwrap();
        assert_eq!(status(&z, "source_maps"), "present");
    }

    #[test]
    fn a_program_gives_away_its_build_machine() {
        let dir = tempfile::tempdir().unwrap();
        let mut exe = b"MZ\0\0binary".to_vec();
        exe.extend_from_slice(b"\0\0RSDS\0C:\\Users\\jdoe\\src\\game\\build\\game.pdb\0\0");
        let path = dir.path().join("game.exe");
        std::fs::write(&path, &exe).unwrap();
        std::fs::write(dir.path().join("game.pdb"), b"pdb").unwrap();
        let e = Engine::new(crate::testing::session());
        let r = audit(&e, json!({"input_path": path})).unwrap();
        assert_eq!(status(&r, "build_paths"), "present");
        assert!(!r.to_string().contains("jdoe"));
        assert!(check(&r, "build_paths")["findings"][0]["preview"].as_str().unwrap().ends_with("game.pdb"));
        // The debug file next to the selected program is found too.
        assert_eq!(status(&r, "debug_symbols"), "present");
        let kinds: Vec<&str> = check(&r, "debug_symbols")["findings"].as_array().unwrap().iter().filter_map(|f| f["kind"].as_str()).collect();
        assert!(kinds.contains(&"sibling_symbol_file"), "{kinds:?}");
    }

    #[test]
    fn android_flags_come_from_the_decoded_manifest() {
        let dir = tempfile::tempdir().unwrap();
        let apk = dir.path().join("a.apk");
        let manifest = craft_anything_testkit::android::manifest_axml();
        std::fs::write(&apk, craft_anything_testkit::electron::zip_stored(&[("AndroidManifest.xml", &manifest[..]), ("classes.dex", b"dex\n035\0")])).unwrap();
        let e = Engine::new(crate::testing::session());
        let r = audit(&e, json!({"input_path": apk})).unwrap();
        assert_eq!(status(&r, "android_debug_flags"), "present");
        assert!(check(&r, "android_debug_flags")["observation"].as_str().unwrap().contains("debuggable"));
    }

    #[test]
    fn redaction_keeps_neither_user_nor_secret() {
        let home = Regex::new(RULE_SPECS.iter().find(|(r, _)| *r == Rule::Home).unwrap().1).unwrap();
        let p = redact_path(r"C:\Users\jdoe\code\proj\sub\out\app.pdb", &home);
        assert!(!p.contains("jdoe") && p.ends_with("app.pdb"));
        let p = redact_path("/home/ci-runner/build/app.so", &home);
        assert!(p.contains("<user>"));
        let pv = token_preview(&format!("{}_{}", "ghp", "abcdefghijklmnopqrstuvwxyz0123456789"));
        assert!(pv.starts_with("ghp_<redacted") && !pv.contains("abcdef"));
        assert!(!token_preview("sk-abcdef0123456789").contains("abcdef"));
        assert!(!plausible_secret_value("YOUR_API_KEY_HERE") && !plausible_secret_value("aaaaaaaaaaaa") && !plausible_secret_value("process.env.KEY"));
        assert!(plausible_secret_value("Zx81-kQ92-pLm07"));
        assert_eq!(classify_host("10.1.2.3", &[]), Some("private_address"));
        assert_eq!(classify_host("api.example.com", &[]), None);
        assert_eq!(classify_host("a.corp.example.com", &["corp.example.com".into()]), Some("declared_internal"));
    }

    #[test]
    fn every_pattern_compiles() {
        assert_eq!(rules().len(), RULE_SPECS.len());
    }

    #[test]
    fn bad_input_is_refused() {
        let e = Engine::new(crate::testing::session());
        assert!(audit(&e, json!({"input_path": "relative"})).is_err());
        assert!(audit(&e, json!({"input_path": "C:/definitely/not/here/xyz"})).is_err());
        assert!(audit(&e, json!({"input_path": "/", "bogus": 1})).is_err());
    }
}
