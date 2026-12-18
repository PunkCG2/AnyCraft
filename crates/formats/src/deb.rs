//! Debian binary packages (`.deb`), read from the documented layout: an `ar` container holding
//! `debian-binary` (the format version), a `control.tar.*` (the package's fields, conffile list,
//! checksums and maintainer scripts) and a `data.tar.*` (the files it installs). Nothing is
//! installed, no script is run and no signature is verified.
//!
//! The control file follows the deb-control(5) description: RFC 822 style fields, continuation
//! lines starting with a space or tab, relationship fields as comma-separated lists of `|`
//! alternatives. Compression is read in-process for gzip, xz and Zstandard (and uncompressed tar);
//! other codecs are reported as unsupported rather than guessed at.

use crate::{FormatError, decompress, firmware, tarcpio};
use serde::Serialize;
use std::borrow::Cow;
use std::collections::BTreeSet;

/// Most data members listed.
pub const MAX_MEMBERS: usize = 100_000;
/// Largest control member cap used by [`Limits::default`].
const DEFAULT_CONTROL_BYTES: u64 = 32 << 20;
/// Largest decompressed data archive read by [`Limits::default`].
const DEFAULT_DATA_BYTES: u64 = 512 << 20;
/// Names listed in each cross-check list.
const LIST_CAP: usize = 200;
/// Longest interpreter line kept.
const INTERPRETER_CAP: usize = 200;

#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Cap on a decompressed control archive.
    pub max_control_bytes: u64,
    /// Cap on a decompressed data archive.
    pub max_data_bytes: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Limits { max_control_bytes: DEFAULT_CONTROL_BYTES, max_data_bytes: DEFAULT_DATA_BYTES }
    }
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ArMember {
    pub name: String,
    pub size: u64,
    /// Offset of the member's data from the file start.
    pub data_offset: u64,
    /// What the leading bytes say: `none`, `gzip`, `xz`, `zstd`, `bzip2`, `lzma` or `unknown`.
    pub compression: &'static str,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Finding {
    pub code: &'static str,
    pub message: String,
}

fn finding(code: &'static str, message: impl Into<String>) -> Finding {
    Finding { code, message: message.into() }
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct VersionParts {
    /// The epoch, 0 when none is written.
    pub epoch: u64,
    pub epoch_written: bool,
    pub upstream: String,
    /// `None` for a native package (no hyphen).
    pub revision: Option<String>,
}

/// One alternative of a relationship: `libfoo:any (>= 1.2) [amd64 !i386] <!nocheck>`.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Alternative {
    pub package: String,
    /// The architecture qualifier after a colon (`any`, `native`, `amd64`).
    pub arch_qualifier: Option<String>,
    /// The version operator as written (`<<`, `<=`, `=`, `>=`, `>>`, or the deprecated `<` and `>`).
    pub operator: Option<String>,
    pub version: Option<String>,
    /// The architecture restriction list, `!` kept on negations.
    pub architectures: Vec<String>,
    /// A build-profile restriction, as written.
    pub profiles: Option<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct RelationField {
    pub field: &'static str,
    /// One entry per comma-separated item, each a list of `|` alternatives.
    pub entries: Vec<Vec<Alternative>>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Control {
    pub package: Option<String>,
    pub version: Option<String>,
    pub version_parts: Option<VersionParts>,
    pub architecture: Option<String>,
    pub maintainer: Option<String>,
    pub source: Option<String>,
    pub section: Option<String>,
    pub priority: Option<String>,
    pub installed_size_kib: Option<u64>,
    pub multi_arch: Option<String>,
    pub essential: Option<String>,
    pub homepage: Option<String>,
    pub description_summary: Option<String>,
    pub description_lines: usize,
    pub relations: Vec<RelationField>,
    /// Every field name as written, in order.
    pub field_names: Vec<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Script {
    pub name: String,
    pub size: u64,
    /// The `#!` line, cut to a bounded length.
    pub interpreter_line: Option<String>,
    pub executable: bool,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct DataMember {
    /// Path without the leading `./`.
    pub path: String,
    pub kind: &'static str,
    pub size: u64,
    pub mode: String,
    pub link_target: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
pub struct CrossCheck {
    /// Lines in md5sums.
    pub listed: usize,
    /// Of those, paths that are regular files in the data archive.
    pub present: usize,
    pub missing_from_data: Vec<String>,
    pub missing_from_data_count: usize,
    /// Regular files in the data archive that md5sums does not list (conffiles excluded).
    pub unlisted_files: Vec<String>,
    pub unlisted_files_count: usize,
    /// Conffile paths the data archive does not contain.
    pub conffiles_missing_from_data: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DataInventory {
    pub member: String,
    pub compression: &'static str,
    pub files: usize,
    pub directories: usize,
    pub symlinks: usize,
    pub other: usize,
    pub total_file_bytes: u64,
    pub executables: usize,
    pub setuid: usize,
    pub setgid: usize,
    pub members: Vec<DataMember>,
    pub truncated: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub ar_members: Vec<ArMember>,
    /// The text of `debian-binary`, trimmed.
    pub format_version: Option<String>,
    pub control_member: Option<String>,
    pub control: Option<Control>,
    pub control_files: Vec<String>,
    pub conffiles: Option<Vec<String>>,
    pub md5sums_count: Option<usize>,
    pub scripts: Vec<Script>,
    pub data: Option<DataInventory>,
    pub cross_check: Option<CrossCheck>,
    /// Members that look like signature carriers (`_gpg*`); never verified.
    pub signature_members: Vec<String>,
    pub findings: Vec<Finding>,
}

fn sniff(b: &[u8]) -> &'static str {
    if b.starts_with(&[0x1f, 0x8b]) {
        "gzip"
    } else if b.starts_with(&[0xfd, b'7', b'z', b'X', b'Z', 0]) {
        "xz"
    } else if b.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) || matches!(b.get(..4), Some([0x50..=0x5f, 0x2a, 0x4d, 0x18])) {
        "zstd"
    } else if b.starts_with(b"BZh") {
        "bzip2"
    } else if b.starts_with(&[0x5d, 0, 0]) {
        "lzma"
    } else if tarcpio::tar_header_ok(b.get(..512).unwrap_or(b)) {
        "none"
    } else {
        "unknown"
    }
}

fn ascii_field(f: &[u8]) -> String {
    String::from_utf8_lossy(f).trim_matches(|c: char| c == ' ' || c == '\0').to_string()
}

fn parse_ar(data: &[u8], findings: &mut Vec<Finding>) -> Result<Vec<ArMember>, FormatError> {
    if !data.starts_with(b"!<arch>\n") {
        return Err(FormatError::Malformed("not an ar archive (a Debian package starts with \"!<arch>\")".into()));
    }
    let mut out = Vec::new();
    let mut pos = 8usize;
    while pos < data.len() {
        let Some(h) = data.get(pos..pos + 60) else {
            findings.push(finding("ar_truncated_header", format!("the archive ends inside a member header at byte {pos}")));
            break;
        };
        if h.get(58..60) != Some(b"`\n") {
            findings.push(finding("ar_bad_header", format!("the member header at byte {pos} lacks the closing marker; reading stops there")));
            break;
        }
        let name_field = ascii_field(h.get(..16).unwrap_or(&[]));
        let Some(size) = ascii_field(h.get(48..58).unwrap_or(&[])).parse::<u64>().ok() else {
            findings.push(finding("ar_bad_size", format!("the member header at byte {pos} has a size that is not a number; reading stops there")));
            break;
        };
        let mut data_off = pos + 60;
        let mut data_len = usize::try_from(size).unwrap_or(usize::MAX);
        let raw_len = data_len;
        let mut name = name_field.clone();
        if let Some(n) = name_field.strip_prefix("#1/").and_then(|n| n.parse::<usize>().ok()) {
            let Some(nb) = data.get(data_off..data_off.saturating_add(n)).filter(|_| n <= data_len) else {
                findings.push(finding("ar_bad_name", format!("the long name of the member at byte {pos} runs past its data")));
                break;
            };
            name = ascii_field(nb);
            data_off += n;
            data_len -= n;
        } else if let Some(stripped) = name_field.strip_suffix('/') {
            name = stripped.to_string();
        }
        let end = data_off.saturating_add(data_len);
        let avail = data.len().saturating_sub(data_off).min(data_len);
        if end > data.len() {
            findings.push(finding("ar_truncated_member", format!("member {name} declares {data_len} bytes but only {avail} are present")));
        }
        let body = data.get(data_off..data_off + avail).unwrap_or(&[]);
        if !(name.is_empty() || name == "/" || name == "//") {
            out.push(ArMember { name, size: avail as u64, data_offset: data_off as u64, compression: sniff(body) });
        }
        if end > data.len() {
            break;
        }
        pos = pos.saturating_add(60).saturating_add(raw_len).saturating_add(raw_len % 2);
        if out.len() > 1000 {
            findings.push(finding("ar_too_many_members", "more than 1000 members; reading stops"));
            break;
        }
    }
    Ok(out)
}

fn body<'a>(data: &'a [u8], m: &ArMember) -> &'a [u8] {
    let start = usize::try_from(m.data_offset).unwrap_or(usize::MAX);
    let len = usize::try_from(m.size).unwrap_or(0);
    data.get(start..start.saturating_add(len)).unwrap_or(&[])
}

/// Decompress a member. `Err((code, message))` says why not.
fn unpack<'a>(raw: &'a [u8], codec: &'static str, cap: u64) -> Result<Cow<'a, [u8]>, (&'static str, String)> {
    let map = |e: decompress::DecompressError| match e {
        decompress::DecompressError::TooLarge => ("member_too_large", format!("the {codec} stream expands past the {cap}-byte limit")),
        decompress::DecompressError::Truncated => ("member_damaged", format!("the {codec} stream ends early")),
        decompress::DecompressError::Corrupt => ("member_damaged", format!("the {codec} stream is damaged")),
        decompress::DecompressError::Unsupported(feature) => {
            ("member_unsupported", format!("the {codec} stream declares {feature}, which this reader can't decode"))
        }
    };
    match codec {
        "none" => Ok(Cow::Borrowed(raw)),
        "gzip" => {
            let mut out = Vec::new();
            let mut rest = raw;
            while rest.starts_with(&[0x1f, 0x8b]) {
                let left = cap.saturating_sub(out.len() as u64);
                let (part, used) = firmware::gunzip(rest, left).map_err(|e| match e {
                    firmware::InflateError::TooLarge => ("member_too_large", format!("the gzip stream expands past the {cap}-byte limit")),
                    firmware::InflateError::Truncated => ("member_damaged", "the gzip stream ends early".to_string()),
                    firmware::InflateError::Corrupt => ("member_damaged", "the gzip stream is damaged".to_string()),
                })?;
                out.extend_from_slice(&part);
                rest = rest.get(used..).unwrap_or(&[]);
            }
            Ok(Cow::Owned(out))
        }
        "xz" => decompress::xz(raw, cap).map(Cow::Owned).map_err(map),
        "zstd" => decompress::zstd(raw, cap).map(Cow::Owned).map_err(map),
        other => Err(("member_unsupported_compression", format!("{other} compression is not read here; the archive was not opened"))),
    }
}

/// A member path without a leading `./` or `/` and without a trailing `/`.
fn norm(p: &str) -> &str {
    p.trim_start_matches("./").trim_start_matches('/').trim_end_matches('/')
}

fn kind_name(k: tarcpio::MemberKind) -> &'static str {
    match k {
        tarcpio::MemberKind::File => "file",
        tarcpio::MemberKind::Dir => "directory",
        tarcpio::MemberKind::Symlink => "symlink",
        tarcpio::MemberKind::Hardlink => "hardlink",
        tarcpio::MemberKind::Device => "device",
        tarcpio::MemberKind::Fifo => "fifo",
        tarcpio::MemberKind::Other => "other",
    }
}

/// The fields of the first stanza, continuation lines joined with `\n`.
fn parse_fields(text: &str) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    for line in text.lines() {
        if line.starts_with('#') {
            continue;
        }
        if line.trim().is_empty() {
            if out.is_empty() {
                continue;
            }
            break;
        }
        if line.starts_with([' ', '\t']) {
            if let Some((_, v)) = out.last_mut() {
                v.push('\n');
                let t = line.trim();
                v.push_str(if t == "." { "" } else { t });
            }
        } else if let Some((k, v)) = line.split_once(':') {
            out.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    out
}

/// Split `[epoch:]upstream[-revision]`.
pub fn split_version(v: &str) -> VersionParts {
    let (epoch, rest, written) = match v.split_once(':') {
        Some((e, r)) if !e.is_empty() && e.bytes().all(|b| b.is_ascii_digit()) => (e.parse::<u64>().unwrap_or(0), r, true),
        _ => (0, v, false),
    };
    let (upstream, revision) = match rest.rsplit_once('-') {
        Some((u, r)) => (u.to_string(), Some(r.to_string())),
        None => (rest.to_string(), None),
    };
    VersionParts { epoch, epoch_written: written, upstream, revision }
}

fn parse_alternative(item: &str, issues: &mut Vec<String>) -> Option<Alternative> {
    let item = item.trim();
    let name_end = item.find([' ', '\t', '(', '[', '<']).unwrap_or(item.len());
    let (name, mut rest) = item.split_at(name_end);
    if name.is_empty() {
        issues.push(format!("an alternative has no package name: {item:?}"));
        return None;
    }
    let (package, arch_qualifier) = match name.split_once(':') {
        Some((p, a)) => (p.to_string(), Some(a.to_string())),
        None => (name.to_string(), None),
    };
    let mut alt = Alternative { package, arch_qualifier, operator: None, version: None, architectures: Vec::new(), profiles: None };
    loop {
        rest = rest.trim_start();
        let Some(open) = rest.chars().next() else { break };
        let close = match open {
            '(' => ')',
            '[' => ']',
            '<' => '>',
            _ => {
                issues.push(format!("unexpected text {rest:?} after {}", alt.package));
                break;
            }
        };
        let Some(end) = rest.find(close) else {
            issues.push(format!("unclosed {open} after {}", alt.package));
            break;
        };
        let inner = rest.get(1..end).unwrap_or("").trim();
        match open {
            '(' => {
                let op_len = inner.find(|c: char| !"<>=!".contains(c)).unwrap_or(inner.len());
                let (op, ver) = inner.split_at(op_len);
                if op.is_empty() {
                    alt.version = Some(inner.to_string());
                    issues.push(format!("{}: the version {inner:?} has no operator", alt.package));
                } else {
                    if op == "<" || op == ">" {
                        issues.push(format!("{}: the operator {op} is deprecated; use <<, <=, =, >= or >>", alt.package));
                    } else if !matches!(op, "<<" | "<=" | "=" | ">=" | ">>") {
                        issues.push(format!("{}: unknown version operator {op:?}", alt.package));
                    }
                    alt.operator = Some(op.to_string());
                    alt.version = Some(ver.trim().to_string());
                }
            }
            '[' => alt.architectures = inner.split_whitespace().map(str::to_string).collect(),
            _ => alt.profiles = Some(inner.to_string()),
        }
        rest = rest.get(end + 1..).unwrap_or("");
    }
    Some(alt)
}

/// Parse a relationship field value into items of `|` alternatives. Problems are appended to `issues`.
pub fn parse_relations(value: &str, issues: &mut Vec<String>) -> Vec<Vec<Alternative>> {
    value
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|item| item.split('|').filter_map(|a| parse_alternative(a, issues)).collect::<Vec<_>>())
        .filter(|alts| !alts.is_empty())
        .collect()
}

const RELATION_FIELDS: [&str; 9] = ["Depends", "Pre-Depends", "Recommends", "Suggests", "Enhances", "Conflicts", "Breaks", "Provides", "Replaces"];

fn parse_control(text: &str, findings: &mut Vec<Finding>) -> Control {
    let fields = parse_fields(text);
    let get = |name: &str| fields.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.clone()).filter(|v| !v.is_empty());
    let mut relations = Vec::new();
    for want in RELATION_FIELDS {
        if let Some(v) = get(want) {
            let mut issues = Vec::new();
            let entries = parse_relations(&v, &mut issues);
            for i in issues {
                findings.push(finding("relationship_issue", format!("{want}: {i}")));
            }
            if v.contains("${") {
                findings.push(finding("unexpanded_substvar", format!("{want} still holds a ${{...}} placeholder; the package was built without expanding it")));
            }
            relations.push(RelationField { field: want, entries });
        }
    }
    let description = get("Description");
    let version = get("Version");
    let c = Control {
        package: get("Package"),
        version_parts: version.as_deref().map(split_version),
        version,
        architecture: get("Architecture"),
        maintainer: get("Maintainer"),
        source: get("Source"),
        section: get("Section"),
        priority: get("Priority"),
        installed_size_kib: get("Installed-Size").and_then(|v| v.trim().parse().ok()),
        multi_arch: get("Multi-Arch"),
        essential: get("Essential"),
        homepage: get("Homepage"),
        description_lines: description.as_deref().map_or(0, |d| d.lines().count()),
        description_summary: description.as_deref().and_then(|d| d.lines().next()).map(str::to_string),
        relations,
        field_names: fields.iter().map(|(k, _)| k.clone()).collect(),
    };
    for (field, v) in [("Package", &c.package), ("Version", &c.version), ("Architecture", &c.architecture), ("Maintainer", &c.maintainer)] {
        if v.is_none() {
            findings.push(finding("missing_required_field", format!("the control file has no {field} field")));
        }
    }
    if c.description_summary.is_none() {
        findings.push(finding("missing_required_field", "the control file has no Description field"));
    }
    if let Some(p) = &c.package {
        let ok = p.len() >= 2
            && p.starts_with(|ch: char| ch.is_ascii_lowercase() || ch.is_ascii_digit())
            && p.chars().all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || matches!(ch, '+' | '-' | '.'));
        if !ok {
            findings.push(finding(
                "odd_package_name",
                format!("the package name {p:?} does not follow the naming rules (lower-case letters, digits, + - ., at least two characters)"),
            ));
        }
    }
    if let Some(vp) = &c.version_parts
        && vp.upstream.is_empty()
    {
        findings.push(finding("odd_version", "the version has an empty upstream part"));
    }
    c
}

const SCRIPT_NAMES: [&str; 5] = ["preinst", "postinst", "prerm", "postrm", "config"];

struct ControlTar {
    control: Option<Control>,
    files: Vec<String>,
    conffiles: Option<Vec<String>>,
    md5_paths: Option<Vec<String>>,
    scripts: Vec<Script>,
}

fn read_control_tar(tar_bytes: &[u8], findings: &mut Vec<Finding>) -> Option<ControlTar> {
    let Some(listing) = tarcpio::tar(tar_bytes, 10_000) else {
        findings.push(finding("control_not_tar", "the control archive does not start with a tar header"));
        return None;
    };
    let mut ct = ControlTar { control: None, files: Vec::new(), conffiles: None, md5_paths: None, scripts: Vec::new() };
    for m in listing.members.iter().filter(|m| m.kind == tarcpio::MemberKind::File) {
        let name = norm(&m.name).to_string();
        let data = tarcpio::member_data(tar_bytes, m).unwrap_or(&[]);
        match name.as_str() {
            "control" => ct.control = Some(parse_control(&String::from_utf8_lossy(data), findings)),
            "conffiles" => {
                ct.conffiles = Some(String::from_utf8_lossy(data).lines().map(str::trim).filter(|l| !l.is_empty()).map(str::to_string).collect());
            }
            "md5sums" => {
                let mut paths = Vec::new();
                for line in String::from_utf8_lossy(data).lines().filter(|l| !l.trim().is_empty()) {
                    // "<32 hex digits><two spaces><path>"
                    match line.split_once(' ') {
                        Some((sum, path)) if sum.len() == 32 && sum.bytes().all(|b| b.is_ascii_hexdigit()) => paths.push(norm(path.trim_start()).to_string()),
                        _ => findings.push(finding(
                            "md5sums_bad_line",
                            format!("an md5sums line is not \"<md5>  <path>\": {:?}", line.chars().take(80).collect::<String>()),
                        )),
                    }
                }
                ct.md5_paths = Some(paths);
            }
            n if SCRIPT_NAMES.contains(&n) => {
                let first = data.split(|&b| b == b'\n').next().unwrap_or(&[]);
                let line = first.starts_with(b"#!").then(|| String::from_utf8_lossy(first).trim().chars().take(INTERPRETER_CAP).collect::<String>());
                let executable = m.mode & 0o111 != 0;
                if line.is_none() {
                    findings.push(finding("script_without_interpreter_line", format!("{n} does not start with #!, so the system cannot know how to run it")));
                }
                if !executable {
                    findings.push(finding("script_not_executable", format!("{n} has mode {:04o}, with no execute bit", m.mode & 0o7777)));
                }
                ct.scripts.push(Script { name: n.to_string(), size: m.size, interpreter_line: line, executable });
            }
            _ => {}
        }
        if !name.is_empty() {
            ct.files.push(name);
        }
    }
    if ct.control.is_none() {
        findings.push(finding("no_control_file", "the control archive has no control file"));
    }
    Some(ct)
}

/// Read a `.deb`.
pub fn inspect(data: &[u8], limits: &Limits) -> Result<Report, FormatError> {
    let mut findings = Vec::new();
    let members = parse_ar(data, &mut findings)?;
    let Some(first) = members.first() else {
        return Err(FormatError::Malformed("the ar archive has no members".into()));
    };
    if !members.iter().any(|m| m.name == "debian-binary") {
        return Err(FormatError::Malformed("the ar archive has no debian-binary member, so it is not a Debian binary package".into()));
    }
    if first.name != "debian-binary" {
        findings.push(finding("debian_binary_not_first", format!("the first member is {}, not debian-binary", first.name)));
    }
    let format_version =
        members.iter().find(|m| m.name == "debian-binary").map(|m| String::from_utf8_lossy(body(data, m)).trim().chars().take(32).collect::<String>());
    if let Some(v) = &format_version
        && !v.starts_with("2.")
    {
        findings.push(finding("unknown_format_version", format!("debian-binary says {v:?}; only 2.x is documented, later fields may be misread")));
    }
    let find_member = |prefix: &str| members.iter().find(|m| m.name == prefix || m.name.starts_with(&format!("{prefix}.")));
    let control_member = find_member("control.tar");
    let data_member = find_member("data.tar");
    if control_member.is_none() {
        findings.push(finding("no_control_member", "there is no control.tar member"));
    }
    if data_member.is_none() {
        findings.push(finding("no_data_member", "there is no data.tar member"));
    }
    if let (Some(c), Some(d)) = (control_member, data_member)
        && c.data_offset > d.data_offset
    {
        findings.push(finding("control_after_data", "control.tar comes after data.tar; the format puts it first"));
    }
    let signature_members: Vec<String> = members.iter().filter(|m| m.name.starts_with("_gpg")).map(|m| m.name.clone()).collect();
    for m in &members {
        let known = m.name == "debian-binary" || m.name.starts_with("control.tar") || m.name.starts_with("data.tar") || m.name.starts_with("_gpg");
        if !known {
            findings.push(finding("unknown_member", format!("the archive holds an unexpected member {}", m.name)));
        }
    }

    let mut report = Report {
        ar_members: members.clone(),
        format_version,
        control_member: control_member.map(|m| m.name.clone()),
        control: None,
        control_files: Vec::new(),
        conffiles: None,
        md5sums_count: None,
        scripts: Vec::new(),
        data: None,
        cross_check: None,
        signature_members,
        findings: Vec::new(),
    };

    let mut md5_paths: Option<Vec<String>> = None;
    if let Some(m) = control_member {
        match unpack(body(data, m), m.compression, limits.max_control_bytes) {
            Ok(bytes) => {
                if let Some(ct) = read_control_tar(&bytes, &mut findings) {
                    report.control = ct.control;
                    report.control_files = ct.files;
                    report.conffiles = ct.conffiles;
                    report.md5sums_count = ct.md5_paths.as_ref().map(Vec::len);
                    report.scripts = ct.scripts;
                    md5_paths = ct.md5_paths;
                }
            }
            Err((code, msg)) => findings.push(finding(code, format!("{}: {msg}", m.name))),
        }
    }

    if let Some(m) = data_member {
        match unpack(body(data, m), m.compression, limits.max_data_bytes) {
            Ok(bytes) => match tarcpio::tar(&bytes, MAX_MEMBERS) {
                Some(listing) => {
                    let mut inv = DataInventory {
                        member: m.name.clone(),
                        compression: m.compression,
                        files: 0,
                        directories: 0,
                        symlinks: 0,
                        other: 0,
                        total_file_bytes: 0,
                        executables: 0,
                        setuid: 0,
                        setgid: 0,
                        members: Vec::new(),
                        truncated: listing.truncated,
                    };
                    for mem in &listing.members {
                        match mem.kind {
                            tarcpio::MemberKind::File => {
                                inv.files += 1;
                                inv.total_file_bytes = inv.total_file_bytes.saturating_add(mem.size);
                                if mem.mode & 0o111 != 0 {
                                    inv.executables += 1;
                                }
                                if mem.mode & 0o4000 != 0 {
                                    inv.setuid += 1;
                                }
                                if mem.mode & 0o2000 != 0 {
                                    inv.setgid += 1;
                                }
                            }
                            tarcpio::MemberKind::Dir => inv.directories += 1,
                            tarcpio::MemberKind::Symlink => inv.symlinks += 1,
                            _ => inv.other += 1,
                        }
                        inv.members.push(DataMember {
                            path: norm(&mem.name).to_string(),
                            kind: kind_name(mem.kind),
                            size: mem.size,
                            mode: format!("{:04o}", mem.mode & 0o7777),
                            link_target: mem.link_target.clone(),
                        });
                    }
                    for w in &listing.warnings {
                        findings.push(finding("data_tar_warning", w.clone()));
                    }
                    if inv.truncated {
                        findings.push(finding("data_members_truncated", format!("more than {MAX_MEMBERS} members; later ones are not listed")));
                    }
                    if inv.setuid + inv.setgid > 0 {
                        findings.push(finding("setid_files", format!("{} file(s) carry the setuid or setgid bit", inv.setuid + inv.setgid)));
                    }
                    report.cross_check = Some(cross_check(&inv, md5_paths.as_deref(), report.conffiles.as_deref(), &mut findings));
                    report.data = Some(inv);
                }
                None => findings.push(finding("data_not_tar", format!("{} does not start with a tar header", m.name))),
            },
            Err((code, msg)) => findings.push(finding(code, format!("{}: {msg}", m.name))),
        }
    }
    report.findings = findings;
    Ok(report)
}

fn cross_check(inv: &DataInventory, md5: Option<&[String]>, conffiles: Option<&[String]>, findings: &mut Vec<Finding>) -> CrossCheck {
    let mut cc = CrossCheck::default();
    let files: BTreeSet<&str> = inv.members.iter().filter(|m| m.kind == "file").map(|m| m.path.as_str()).collect();
    let all: BTreeSet<&str> = inv.members.iter().map(|m| m.path.as_str()).collect();
    if let Some(list) = md5 {
        cc.listed = list.len();
        let listed: BTreeSet<&str> = list.iter().map(String::as_str).collect();
        for p in list {
            if files.contains(p.as_str()) {
                cc.present += 1;
            } else {
                cc.missing_from_data_count += 1;
                if cc.missing_from_data.len() < LIST_CAP {
                    cc.missing_from_data.push(p.clone());
                }
            }
        }
        let conf: BTreeSet<&str> = conffiles.unwrap_or(&[]).iter().map(|c| norm(c)).collect();
        for f in &files {
            if !listed.contains(f) && !conf.contains(f) {
                cc.unlisted_files_count += 1;
                if cc.unlisted_files.len() < LIST_CAP {
                    cc.unlisted_files.push((*f).to_string());
                }
            }
        }
        if cc.missing_from_data_count > 0 {
            findings.push(finding(
                "md5sums_path_not_in_data",
                format!("{} path(s) listed in md5sums are not regular files in the data archive", cc.missing_from_data_count),
            ));
        }
        if cc.unlisted_files_count > 0 {
            findings.push(finding(
                "file_not_in_md5sums",
                format!("{} regular file(s) in the data archive are not listed in md5sums (conffiles excluded)", cc.unlisted_files_count),
            ));
        }
    }
    for c in conffiles.unwrap_or(&[]) {
        if !all.contains(norm(c)) {
            cc.conffiles_missing_from_data.push(c.clone());
        }
    }
    if !cc.conffiles_missing_from_data.is_empty() {
        findings.push(finding("conffile_not_in_data", format!("{} conffile(s) are not in the data archive", cc.conffiles_missing_from_data.len())));
    }
    cc
}

#[cfg(test)]
mod tests {
    use super::*;
    use craft_anything_testkit::firmware::gzip;
    use craft_anything_testkit::packages::{ar, tar_modes, xz, zstd_raw};

    const CONTROL: &str = "Package: acme-widgets\nVersion: 2:1.4.0-3~bpo1\nArchitecture: amd64\nMaintainer: Ann <ann@example.invalid>\nInstalled-Size: 12\n\
Depends: libc6 (>= 2.34), libfoo1 | libbar1:any (<< 3) [amd64 !i386], ${misc:Depends}\nPre-Depends: dpkg (>= 1.17)\nProvides: widgets (= 1.4)\n\
Description: widgets for tests\n A longer text.\n .\n More text.\n";

    fn control_tar() -> Vec<u8> {
        tar_modes(&[
            ("./", 0o755, b'5', b"", ""),
            ("./control", 0o644, b'0', CONTROL.as_bytes(), ""),
            ("./conffiles", 0o644, b'0', b"/etc/acme.conf\n", ""),
            ("./md5sums", 0o644, b'0', b"0123456789abcdef0123456789abcdef  usr/bin/acme\n0123456789abcdef0123456789abcdef  usr/share/gone\n", ""),
            ("./postinst", 0o755, b'0', b"#!/bin/sh\nexit 0\n", ""),
            ("./prerm", 0o644, b'0', b"echo no interpreter\n", ""),
        ])
    }

    fn data_tar() -> Vec<u8> {
        tar_modes(&[
            ("./usr/", 0o755, b'5', b"", ""),
            ("./usr/bin/acme", 0o755, b'0', b"ELF", ""),
            ("./usr/bin/acme-su", 0o4755, b'0', b"ELF", ""),
            ("./usr/bin/alias", 0o777, b'2', b"", "acme"),
            ("./etc/acme.conf", 0o644, b'0', b"x", ""),
        ])
    }

    fn deb(control: &[u8], control_name: &str, data: &[u8], data_name: &str) -> Vec<u8> {
        ar(&[("debian-binary", b"2.0\n"), (control_name, control), (data_name, data)])
    }

    #[test]
    fn fields_versions_and_alternatives_are_split() {
        let r = inspect(&deb(&gzip(&control_tar(), None), "control.tar.gz", &gzip(&data_tar(), None), "data.tar.gz"), &Limits::default()).unwrap();
        let c = r.control.unwrap();
        let v = c.version_parts.unwrap();
        assert_eq!((v.epoch, v.upstream.as_str(), v.revision.as_deref()), (2, "1.4.0", Some("3~bpo1")));
        let depends = &c.relations.iter().find(|f| f.field == "Depends").unwrap().entries;
        assert_eq!(depends.len(), 3);
        let alt = &depends[1];
        assert_eq!(alt.len(), 2);
        assert_eq!((alt[1].operator.as_deref(), alt[1].version.as_deref(), alt[1].arch_qualifier.as_deref()), (Some("<<"), Some("3"), Some("any")));
        assert_eq!(alt[1].architectures, vec!["amd64".to_string(), "!i386".to_string()]);
        assert_eq!(c.description_lines, 4);
        assert!(r.findings.iter().any(|f| f.code == "unexpanded_substvar"));
    }

    #[test]
    fn scripts_are_described_not_run_and_oddities_flagged() {
        let r = inspect(&deb(&control_tar(), "control.tar", &data_tar(), "data.tar"), &Limits::default()).unwrap();
        let post = r.scripts.iter().find(|s| s.name == "postinst").unwrap();
        assert_eq!(post.interpreter_line.as_deref(), Some("#!/bin/sh"));
        assert!(post.executable);
        let prerm = r.scripts.iter().find(|s| s.name == "prerm").unwrap();
        assert!(prerm.interpreter_line.is_none() && !prerm.executable);
        assert!(r.findings.iter().any(|f| f.code == "script_without_interpreter_line"));
        assert!(r.findings.iter().any(|f| f.code == "script_not_executable"));
        assert_eq!(r.conffiles.unwrap(), vec!["/etc/acme.conf".to_string()]);
    }

    #[test]
    fn md5sums_are_cross_checked_against_the_data_archive() {
        let r = inspect(&deb(&control_tar(), "control.tar", &data_tar(), "data.tar"), &Limits::default()).unwrap();
        let cc = r.cross_check.unwrap();
        assert_eq!(cc.listed, 2);
        assert_eq!(cc.present, 1);
        assert_eq!(cc.missing_from_data, vec!["usr/share/gone".to_string()]);
        // The setuid binary is a file md5sums does not list; the conffile is excluded from that list.
        assert_eq!(cc.unlisted_files, vec!["usr/bin/acme-su".to_string()]);
        let d = r.data.unwrap();
        assert_eq!((d.files, d.symlinks, d.setuid), (3, 1, 1));
        assert!(d.executables >= 2);
        assert!(r.findings.iter().any(|f| f.code == "setid_files"));
    }

    #[test]
    fn xz_zstd_and_plain_members_are_read_and_other_codecs_are_reported() {
        for (cn, c, dn, d) in [
            ("control.tar.xz", xz(&control_tar()), "data.tar.zst", zstd_raw(&data_tar())),
            ("control.tar.zst", zstd_raw(&control_tar()), "data.tar.xz", xz(&data_tar())),
        ] {
            let r = inspect(&deb(&c, cn, &d, dn), &Limits::default()).unwrap();
            assert!(r.control.is_some() && r.data.is_some(), "{cn} {dn}");
        }
        let r = inspect(&deb(&control_tar(), "control.tar.bz2", &data_tar(), "data.tar"), &Limits::default()).unwrap();
        // bz2 member name over plain bytes: the bytes are read as they are (content decides, not the name).
        assert!(r.control.is_some());
        let mut bz = b"BZh9".to_vec();
        bz.extend_from_slice(&[0; 16]);
        let r = inspect(&deb(&bz, "control.tar.bz2", &data_tar(), "data.tar"), &Limits::default()).unwrap();
        assert!(r.control.is_none());
        assert!(r.findings.iter().any(|f| f.code == "member_unsupported_compression"));
        assert!(r.data.is_some(), "an unsupported control member must not hide the data inventory");
    }

    #[test]
    fn the_decompression_cap_stops_a_big_data_member() {
        let big = tar_modes(&[("./f", 0o644, b'0', &vec![7u8; 64 << 10], "")]);
        let limits = Limits { max_control_bytes: 1 << 20, max_data_bytes: 4096 };
        let r = inspect(&deb(&gzip(&control_tar(), None), "control.tar.gz", &gzip(&big, None), "data.tar.gz"), &limits).unwrap();
        assert!(r.data.is_none());
        assert!(r.findings.iter().any(|f| f.code == "member_too_large"));
        assert!(r.control.is_some());
    }

    #[test]
    fn signatures_and_long_member_names_are_noticed_and_garbage_is_refused() {
        let d = ar(&[("debian-binary", b"2.0\n"), ("control.tar", &control_tar()), ("data.tar", &data_tar()), ("_gpgbuilder-with-a-long-name", b"sig")]);
        let r = inspect(&d, &Limits::default()).unwrap();
        assert_eq!(r.signature_members, vec!["_gpgbuilder-with-a-long-name".to_string()]);
        assert!(inspect(b"plain text", &Limits::default()).is_err());
        assert!(inspect(&ar(&[("hello.txt", b"x")]), &Limits::default()).is_err());
        for len in 0..d.len().min(400) {
            let _ = inspect(d.get(..len).unwrap_or(&[]), &Limits::default());
        }
    }

    #[test]
    fn version_split_matches_the_documented_shape() {
        let native = split_version("1.0");
        assert_eq!((native.epoch, native.revision), (0, None));
        let hy = split_version("1.2-3-4");
        assert_eq!((hy.upstream.as_str(), hy.revision.as_deref()), ("1.2-3", Some("4")));
        assert!(!split_version("a:b").epoch_written);
    }
}
