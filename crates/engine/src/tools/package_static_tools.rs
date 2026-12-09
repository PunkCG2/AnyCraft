//! Static readers for four more package and container kinds: Debian packages (`.deb`), VS Code
//! extensions (`.vsix`), OCI image-layout folders and LabVIEW resource containers (`.vi`, `.ctl`,
//! `.llb`, and the VI tree inside a LabVIEW-built program). Nothing is installed, run, unpacked or
//! signature-checked; layers and maintainer scripts are never executed or extracted.

use super::native_common::{DEFAULT_LIMIT, page, params_json, spec};
use super::static_input::{self, Input, format_err, partial};
use super::static_report::{Report, finish, lim};
use crate::target::TargetKind;
use crate::tool::{CancelToken, Ctx, Effects, Requires, ToolOutput, ToolSpec, Toolset, parse_params, schema_of};
use craft_anything_evidence::{Confidence, Coverage, ErrorCode, Limitation, Subject, ToolError, sha256_hex};
use craft_anything_formats::{deb, labview, oci, vsix};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;

pub fn specs() -> Vec<ToolSpec> {
    vec![
        spec(
            "formats_deb_package_show",
            "Debian package",
            "Read a Debian package (.deb, an ar container): the debian-binary format version, the control file (package, version split into epoch, upstream and revision, architecture, maintainer, and Depends, Pre-Depends, Recommends, Suggests, Enhances, Conflicts, Breaks, Provides and Replaces parsed into alternatives with version operators, architecture qualifiers and restrictions), the conffiles and md5sums lists, the maintainer scripts (preinst, postinst, prerm, postrm, config) with their interpreter line and size, and a bounded inventory of the data archive cross-checked against the md5sums paths. gzip, xz and Zstandard members, and plain tar, are read in-process; other codecs are reported as unsupported. Data members are paged with offset/limit. Built-in; no script is run, nothing is installed and signatures are not verified.",
            "See what a .deb installs, what it depends on and which scripts it would run.",
            Toolset::Formats,
            Effects::EVIDENCE | Effects::CARRIES_TARGET_CONTENT,
            Requires::Nothing,
            schema_of::<PagedPath>,
            formats_deb_package_show,
        ),
        spec(
            "formats_vsix_extension_show",
            "VS Code extension",
            "Read a VS Code extension package (.vsix, a ZIP): its identity from extension.vsixmanifest and from extension/package.json (disagreements are flagged), engines.vscode, target platform, the main and browser entry points and whether each resolves to a member, activation events (the * and onStartupFinished events are flagged as eager), a count of contributions by kind, extension dependencies and packs, untrusted-workspace and virtual-workspace capabilities, enabled API proposals, and a ZIP inventory by kind with SHA-256 hashes of native addons (.node), WebAssembly and executables, plus shell scripts, nested archives and signature files by name. Members are paged with offset/limit. Built-in; nothing is installed or run and signatures are not verified.",
            "See who published a VS Code extension, when it starts and what native code it carries.",
            Toolset::Formats,
            Effects::EVIDENCE | Effects::CARRIES_TARGET_CONTENT,
            Requires::Nothing,
            schema_of::<PagedPath>,
            formats_vsix_extension_show,
        ),
        spec(
            "formats_oci_layout_show",
            "OCI image layout",
            "Read an OCI image-layout folder (oci-layout, index.json, blobs/<algorithm>/<hex>): the layout version, every index entry (media type, digest, size, platform, annotations), nested indexes (bounded depth), each image's config facts (architecture, os, variant, created, author, User, environment variable names, Entrypoint, Cmd, WorkingDir, exposed ports, volumes, labels, StopSignal, rootfs diff ids, history) and its layers, with the SHA-256 of every referenced blob that is present checked by streaming. Findings: missing blobs, digest or size mismatches, unreferenced blobs, unknown media types and symlinked blobs (never followed). Environment values (and history commands that carry them) stay hidden unless include_env_values is true. Layers are never unpacked. The folder form only: a docker save or OCI tar archive is not read. Entries are paged with offset/limit. Built-in.",
            "Check what an OCI container image folder holds and whether its blobs are intact.",
            Toolset::Formats,
            Effects::EVIDENCE | Effects::CARRIES_TARGET_CONTENT,
            Requires::Nothing,
            schema_of::<OciParams>,
            formats_oci_layout_show,
        ),
        spec(
            "formats_labview_rsrc_show",
            "LabVIEW file",
            "Read the resource container of a LabVIEW file (.vi, .ctl, .vit, .llb) or of a LabVIEW-built program that carries one: the header (file type, creator, section offsets), the LabVIEW version from the vers block, and the block inventory with each section's coding (raw or zlib) and, for zlib sections, the decoded byte count only. No payload is returned. Block-diagram (BDH*) and front-panel (FPH*) heaps are never decoded, and their absence is reported as a limitation. Blocks are paged with offset/limit; container picks which one when a program holds several. Built-in.",
            "See which LabVIEW version made a VI and what blocks it holds.",
            Toolset::Formats,
            Effects::EVIDENCE | Effects::CARRIES_TARGET_CONTENT,
            Requires::Nothing,
            schema_of::<LabviewParams>,
            formats_labview_rsrc_show,
        ),
    ]
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PagedPath {
    /// Absolute path of the file; the active target when omitted.
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub offset: usize,
    #[serde(default = "default_limit")]
    pub limit: usize,
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OciParams {
    /// Absolute path of the image-layout folder; the active target when omitted and it is a folder.
    #[serde(default)]
    pub path: Option<String>,
    /// Show environment variable values (and history commands as written). Off by default: values
    /// often hold secrets.
    #[serde(default)]
    pub include_env_values: bool,
    /// Stream-hash each referenced blob that is present. On by default.
    #[serde(default = "yes")]
    pub verify_blobs: bool,
    #[serde(default)]
    pub offset: usize,
    #[serde(default = "default_limit")]
    pub limit: usize,
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LabviewParams {
    /// Absolute path of the file; the active target when omitted.
    #[serde(default)]
    pub path: Option<String>,
    /// Which container to read when a program holds more than one (0 is the first).
    #[serde(default)]
    pub container: usize,
    #[serde(default)]
    pub offset: usize,
    #[serde(default = "default_limit")]
    pub limit: usize,
}

fn default_limit() -> usize {
    DEFAULT_LIMIT
}

fn yes() -> bool {
    true
}

fn put(v: &mut Value, key: &str, val: Value) {
    if let Some(o) = v.as_object_mut() {
        o.insert(key.to_string(), val);
    }
}

fn limitation_list(items: &[(&str, &str)]) -> Vec<Limitation> {
    items.iter().map(|(c, m)| lim(c, *m)).collect()
}

// ---------------------------------------------------------------------------------------------
// .deb

fn formats_deb_package_show(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: PagedPath = parse_params(params)?;
    let input = static_input::load(ctx, p.path.as_deref(), static_input::default_max(ctx))?;
    ctx.report(None, format!("Reading {} as a Debian package", input.name));
    let r = deb::inspect(&input.bytes, &deb::Limits::default())
        .map_err(|e| format_err(e, "a Debian package (an ar archive with debian-binary, control.tar and data.tar)"))?;
    ctx.cancel.check()?;
    let (members, mut coverage) = match &r.data {
        Some(d) => page(&d.members, p.offset, p.limit),
        None => (Vec::new(), Coverage::complete(1)),
    };
    let mut limitations = limitation_list(&[
        (
            "signatures_not_verified",
            "Signature members (_gpg*) are listed by name. No signature is checked, and a package's own md5sums are not a trust anchor.",
        ),
        ("scripts_not_run", "Maintainer scripts are described (size, interpreter line), never run. What a script does is not analysed."),
        ("md5sums_paths_only", "md5sums is compared with the data archive by path. File contents are not hashed against it."),
        (
            "relationships_as_written",
            "Relationships are parsed as written. Nothing is resolved against a package archive, and ${...} placeholders stay as they are.",
        ),
    ]);
    for f in &r.findings {
        if matches!(
            f.code,
            "member_unsupported_compression" | "member_damaged" | "member_too_large" | "data_members_truncated" | "ar_truncated_member" | "ar_truncated_header"
        ) {
            limitations.push(lim(f.code, f.message.clone()));
            coverage = partial(r.data.as_ref().map_or(0, |d| d.members.len()) as u64);
        }
    }
    let total = r.data.as_ref().map_or(0, |d| d.members.len());
    let summary = match &r.control {
        Some(c) => format!(
            "{} {} ({}): {} data member(s), {} maintainer script(s), {} finding(s).",
            c.package.as_deref().unwrap_or("(no package name)"),
            c.version.as_deref().unwrap_or("(no version)"),
            c.architecture.as_deref().unwrap_or("?"),
            total,
            r.scripts.len(),
            r.findings.len()
        ),
        None => format!("No readable control file; {} ar member(s), {} finding(s).", r.ar_members.len(), r.findings.len()),
    };
    let mut result = serde_json::to_value(&r).unwrap_or(Value::Null);
    if let Some(d) = result.get_mut("data") {
        put(d, "members", Value::Array(members));
        put(d, "total_members", json!(total));
    }
    put(&mut result, "sha256", json!(input.subject.sha256));
    finish(
        ctx,
        "formats_deb_package_show",
        &input,
        params_json(&p),
        Report { result, summary, confidence: if r.control.is_some() { Confidence::Observed } else { Confidence::Inferred }, limitations, coverage },
    )
}

// ---------------------------------------------------------------------------------------------
// .vsix

fn formats_vsix_extension_show(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: PagedPath = parse_params(params)?;
    let input = static_input::load(ctx, p.path.as_deref(), static_input::default_max(ctx))?;
    ctx.report(None, format!("Reading {} as a VS Code extension package", input.name));
    let r = vsix::inspect(&input.bytes).map_err(|e| format_err(e, "a VS Code extension package (a ZIP)"))?;
    ctx.cancel.check()?;
    let (members, coverage) = page(&r.members, p.offset, p.limit);
    let mut limitations = limitation_list(&[
        ("signatures_not_verified", "Signature files are listed by name. No signature is verified."),
        (
            "activation_as_declared",
            "Activation events are read as declared. Hosts that start extensions from their contributions, or other triggers, are not modelled.",
        ),
        (
            "kinds_from_names",
            "A member's kind comes from its name and mode bits. Contents are not sniffed, so a renamed binary shows under its new name's kind.",
        ),
        ("not_run", "Nothing is installed or run; what the extension's code does is not analysed."),
    ]);
    if r.members_truncated {
        limitations.push(lim("members_truncated", "The package has more members than the reader's limit; later ones are not listed."));
    }
    for f in &r.findings {
        if matches!(f.code, "member_not_hashed" | "member_encrypted" | "member_unreadable") {
            limitations.push(lim(f.code, f.message.clone()));
        }
    }
    let name = |i: &Option<vsix::Identity>| i.as_ref().and_then(|i| i.id.clone());
    let summary = format!(
        "{} {}: {} member(s), {} eager activation event(s), {} disagreement(s) between manifests, {} finding(s).",
        name(&r.package_identity).or_else(|| name(&r.manifest_identity)).unwrap_or_else(|| "(unnamed extension)".into()),
        r.package_identity.as_ref().or(r.manifest_identity.as_ref()).and_then(|i| i.version.clone()).unwrap_or_default(),
        r.members.len(),
        r.eager_activation.len(),
        r.disagreements.len(),
        r.findings.len()
    );
    let mut result = serde_json::to_value(&r).unwrap_or(Value::Null);
    put(&mut result, "members", Value::Array(members));
    put(&mut result, "total_members", json!(r.members.len()));
    put(&mut result, "sha256", json!(input.subject.sha256));
    finish(
        ctx,
        "formats_vsix_extension_show",
        &input,
        params_json(&p),
        Report { result, summary, confidence: if r.package_identity.is_some() { Confidence::Observed } else { Confidence::Inferred }, limitations, coverage },
    )
}

// ---------------------------------------------------------------------------------------------
// LabVIEW

fn formats_labview_rsrc_show(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: LabviewParams = parse_params(params)?;
    let input = static_input::load(ctx, p.path.as_deref(), static_input::default_max(ctx))?;
    ctx.report(None, format!("Reading {} as a LabVIEW resource container", input.name));
    let found = if labview::looks_like_rsrc(&input.bytes) { vec![0usize] } else { labview::find_containers(&input.bytes, 16) };
    if found.is_empty() {
        return Err(ToolError::unsupported(format!("{} holds no LabVIEW resource container (no RSRC signature with format version 3)", input.name))
            .with_remediation("Run triage to see which tools fit this file."));
    }
    let Some(&at) = found.get(p.container) else {
        return Err(ToolError::invalid(format!("container {} does not exist; {} found", p.container, found.len())));
    };
    let r = labview::inspect(&input.bytes, at).map_err(|e| format_err(e, "a LabVIEW resource container"))?;
    ctx.cancel.check()?;
    let (blocks, mut coverage) = page(&r.blocks, p.offset, p.limit);
    let mut limitations: Vec<Limitation> = r.limitations.iter().map(|l| lim(l.code, l.message.clone())).collect();
    limitations.push(lim(
        "layout_not_checked_everywhere",
        "The block table follows the community's public description and is validated against the file's own offsets. It has not been compared with files from every LabVIEW release.",
    ));
    if at != 0 {
        limitations
            .push(lim("embedded_container", format!("The container starts at byte {at} of a larger file; offsets inside it are relative to that start.")));
    }
    if !r.block_table_read {
        coverage = partial(0);
    }
    let summary = match &r.version {
        Some(v) => format!(
            "{} container by {}: LabVIEW {}.{}.{} ({}), {} block(s).",
            r.header.file_type,
            r.header.creator,
            v.major,
            v.minor,
            v.bugfix,
            v.stage,
            r.blocks.len()
        ),
        None => format!("{} container by {}: version unknown, {} block(s).", r.header.file_type, r.header.creator, r.blocks.len()),
    };
    let mut result = serde_json::to_value(&r).unwrap_or(Value::Null);
    put(&mut result, "blocks", Value::Array(blocks));
    put(&mut result, "total_blocks", json!(r.blocks.len()));
    put(&mut result, "containers_found", json!(found));
    put(&mut result, "sha256", json!(input.subject.sha256));
    finish(
        ctx,
        "formats_labview_rsrc_show",
        &input,
        params_json(&p),
        Report { result, summary, confidence: if r.block_table_read { Confidence::Observed } else { Confidence::Inferred }, limitations, coverage },
    )
}

// ---------------------------------------------------------------------------------------------
// OCI image layout

/// Largest JSON document (index, manifest, config) read from a blob.
const MAX_DOC: u64 = 16 << 20;
/// Deepest nesting of image indexes followed.
const MAX_INDEX_DEPTH: usize = 8;
/// Most descriptors recorded.
const MAX_ENTRIES: usize = 50_000;
/// Most blob files counted when looking for unreferenced ones.
const MAX_BLOB_FILES: usize = 200_000;
const LIST_CAP: usize = 200;

#[derive(Debug, Clone, Serialize)]
struct BlobState {
    present: bool,
    symlink: bool,
    actual_size: Option<u64>,
    size_matches: Option<bool>,
    /// `None` when the digest was not computed (verification off, a sha512 digest, or a symlink).
    digest_matches: Option<bool>,
    note: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
struct OciFinding {
    code: &'static str,
    message: String,
}

fn blob_path(root: &Path, alg: &str, hex: &str) -> PathBuf {
    root.join("blobs").join(alg).join(hex)
}

fn hash_file(path: &Path, cancel: &CancelToken) -> Result<String, ToolError> {
    let mut f = std::fs::File::open(path).map_err(|e| ToolError::io(path.display(), e))?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        cancel.check()?;
        let n = f.read(&mut buf).map_err(|e| ToolError::io(path.display(), e))?;
        if n == 0 {
            break;
        }
        h.update(buf.get(..n).unwrap_or(&[]));
    }
    Ok(h.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

fn check_blob(root: &Path, digest: Option<&str>, declared: Option<u64>, verify: bool, cancel: &CancelToken) -> Result<BlobState, ToolError> {
    let absent =
        |note: &str| BlobState { present: false, symlink: false, actual_size: None, size_matches: None, digest_matches: None, note: Some(note.to_string()) };
    let Some((alg, hex)) = digest.and_then(oci::split_digest) else {
        return Ok(absent("the digest is missing or is not a lower-case sha256: or sha512: digest, so no blob path can be formed"));
    };
    let path = blob_path(root, alg, hex);
    let meta = match std::fs::symlink_metadata(&path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(absent("no such blob")),
        Err(e) => return Err(ToolError::io(path.display(), e)),
    };
    if meta.file_type().is_symlink() {
        return Ok(BlobState {
            present: true,
            symlink: true,
            actual_size: None,
            size_matches: None,
            digest_matches: None,
            note: Some("a symbolic link; not followed or read".into()),
        });
    }
    if !meta.is_file() {
        return Ok(absent("the blob path is not a regular file"));
    }
    let size = meta.len();
    let mut state =
        BlobState { present: true, symlink: false, actual_size: Some(size), size_matches: declared.map(|d| d == size), digest_matches: None, note: None };
    if verify {
        if alg == "sha256" {
            state.digest_matches = Some(hash_file(&path, cancel)? == hex);
        } else {
            state.note = Some(format!("{alg} digests are not computed here"));
        }
    }
    Ok(state)
}

/// Read a blob's JSON document when it is a regular file under the size cap.
fn read_doc(root: &Path, digest: Option<&str>, state: &BlobState) -> Option<Vec<u8>> {
    if !state.present || state.symlink {
        return None;
    }
    let (alg, hex) = digest.and_then(oci::split_digest)?;
    craft_anything_platform::fs::read_file_capped(&blob_path(root, alg, hex), MAX_DOC).ok()
}

fn role_of(media_type: Option<&str>) -> &'static str {
    match media_type {
        Some(m) if m.contains("image.index") || m.contains("manifest.list") => "index",
        Some(m) if m.contains("image.manifest") || m.contains("distribution.manifest.v2") => "manifest",
        _ => "other",
    }
}

fn dir_from_target(ctx: &Ctx<'_>, path: Option<&str>) -> Result<PathBuf, ToolError> {
    let (dir, head): (PathBuf, Option<Arc<[u8]>>) = match path {
        Some(p) => {
            let pb = PathBuf::from(p);
            if !pb.is_absolute() {
                return Err(ToolError::invalid(format!("{p:?} is not an absolute path")));
            }
            let meta = std::fs::metadata(&pb).map_err(|e| ToolError::io(pb.display(), e))?;
            let head = if meta.is_dir() { None } else { Some(Arc::from(read_prefix(&pb))) };
            (pb, head)
        }
        None => {
            let t = &ctx.session.active().map_err(|e| e.with_remediation("Open the image-layout folder first, or pass path."))?.target;
            (t.path.clone(), (t.kind != TargetKind::Directory).then(|| t.bytes.clone()))
        }
    };
    match head {
        None => Ok(dir),
        Some(bytes) => {
            let is_archive = craft_anything_formats::tarcpio::tar_header_ok(bytes.get(..512).unwrap_or(&bytes)) || bytes.starts_with(&[0x1f, 0x8b]);
            Err(if is_archive {
                ToolError::unsupported(format!(
                    "{} is an archive. Only the image-layout folder form is read, not a docker save or OCI tar archive.",
                    dir.display()
                ))
                .with_remediation("Extract the archive to a folder, then pass that folder (it holds oci-layout and index.json).")
            } else {
                ToolError::invalid(format!("{} is a file; pass the image-layout folder", dir.display()))
            })
        }
    }
}

fn read_prefix(p: &Path) -> Vec<u8> {
    let mut buf = Vec::new();
    if let Ok(f) = std::fs::File::open(p) {
        let _ = f.take(1024).read_to_end(&mut buf);
    }
    buf
}

fn formats_oci_layout_show(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: OciParams = parse_params(params)?;
    let root = dir_from_target(ctx, p.path.as_deref())?;
    ctx.report(None, format!("Reading {} as an OCI image layout", root.display()));
    let index_bytes = match craft_anything_platform::fs::read_file_capped(&root.join("index.json"), MAX_DOC) {
        Ok(b) => b,
        Err(e) if e.code == ErrorCode::NotFound => {
            return Err(ToolError::unsupported(format!("{} has no index.json, so it is not an OCI image-layout folder", root.display()))
                .with_remediation("An image layout holds oci-layout, index.json and blobs/<algorithm>/<hex>."));
        }
        Err(e) => return Err(e),
    };
    let top = oci::parse_index(&index_bytes).map_err(|e| format_err(e, "an OCI image index (index.json)"))?;
    let mut findings: Vec<OciFinding> = Vec::new();
    let mut note = |code: &'static str, message: String| findings.push(OciFinding { code, message });

    let layout_version = match craft_anything_platform::fs::read_file_capped(&root.join("oci-layout"), 1 << 16) {
        Ok(b) => match oci::parse_layout_version(&b) {
            Ok(v) => {
                if v.is_none() {
                    note("layout_version_missing", "oci-layout has no imageLayoutVersion".into());
                }
                v
            }
            Err(e) => {
                note("layout_unreadable", format!("oci-layout: {e}"));
                None
            }
        },
        Err(_) => {
            note("layout_marker_missing", "the folder has no oci-layout file".into());
            None
        }
    };
    if !root.join("blobs").is_dir() {
        note("no_blobs_folder", "the folder has no blobs directory".into());
    }

    let mut entries: Vec<Value> = Vec::new();
    let mut images: Vec<Value> = Vec::new();
    let mut referenced: BTreeSet<String> = BTreeSet::new();
    let mut cache: BTreeMap<String, BlobState> = BTreeMap::new();
    let mut queue: VecDeque<(oci::Descriptor, usize, String)> = top.manifests.iter().cloned().map(|d| (d, 0, "index.json".to_string())).collect();
    let mut visited_docs: BTreeSet<String> = BTreeSet::new();
    let mut truncated = false;
    let mut layer_total = 0usize;
    let mut blobs_checked = 0usize;

    // Describe one descriptor: look up (or compute) its blob state, record the entry, raise findings.
    macro_rules! blob_of {
        ($d:expr, $role:expr, $via:expr, $depth:expr) => {{
            let d: &oci::Descriptor = $d;
            let key = format!("{}|{:?}", d.digest.clone().unwrap_or_default(), d.size);
            let state = match cache.get(&key) {
                Some(s) => s.clone(),
                None => {
                    let s = check_blob(&root, d.digest.as_deref(), d.size, p.verify_blobs, &ctx.cancel)?;
                    if s.present && !s.symlink {
                        blobs_checked += 1;
                    }
                    cache.insert(key, s.clone());
                    s
                }
            };
            if let Some(dg) = &d.digest {
                referenced.insert(dg.clone());
            }
            let label = d.digest.clone().unwrap_or_else(|| "(no digest)".into());
            match d.media_type.as_deref() {
                None => note("missing_media_type", format!("{} {label} has no mediaType", $role)),
                Some(m) if !oci::KNOWN_MEDIA_TYPES.contains(&m) => note("unknown_media_type", format!("{} {label} has media type {m}, which the image-spec does not define", $role)),
                _ => {}
            }
            if d.size.is_none() {
                note("missing_size", format!("{} {label} has no size", $role));
            }
            if !state.present && !d.has_urls {
                note("missing_blob", format!("{} {label} is not in the layout ({})", $role, state.note.clone().unwrap_or_default()));
            }
            if state.symlink {
                note("symlinked_blob", format!("{} {label} is a symbolic link; it was not followed", $role));
            }
            if state.size_matches == Some(false) {
                note("blob_size_mismatch", format!("{} {label}: the descriptor says {} bytes, the file has {}", $role, d.size.unwrap_or(0), state.actual_size.unwrap_or(0)));
            }
            if state.digest_matches == Some(false) {
                note("blob_digest_mismatch", format!("{} {label}: the file's SHA-256 is not the digest the descriptor names", $role));
            }
            if entries.len() < MAX_ENTRIES {
                entries.push(json!({"role": $role, "via": $via, "depth": $depth, "descriptor": d, "blob": state}));
            } else {
                truncated = true;
            }
            state
        }};
    }

    while let Some((d, depth, via)) = queue.pop_front() {
        ctx.cancel.check()?;
        let role = role_of(d.media_type.as_deref());
        let state = blob_of!(&d, role, via, depth);
        let Some(digest) = d.digest.clone() else { continue };
        match role {
            "index" => {
                if depth >= MAX_INDEX_DEPTH {
                    note("index_too_deep", format!("index {digest} is nested more than {MAX_INDEX_DEPTH} levels deep; not followed"));
                    continue;
                }
                if !visited_docs.insert(digest.clone()) {
                    note("index_cycle", format!("index {digest} is reached more than once; not followed again"));
                    continue;
                }
                if let Some(doc) = read_doc(&root, Some(&digest), &state) {
                    match oci::parse_index(&doc) {
                        Ok(ix) => queue.extend(ix.manifests.into_iter().map(|m| (m, depth + 1, digest.clone()))),
                        Err(e) => note("index_unreadable", format!("index {digest}: {e}")),
                    }
                }
            }
            "manifest" => {
                if !visited_docs.insert(digest.clone()) {
                    continue;
                }
                let Some(doc) = read_doc(&root, Some(&digest), &state) else { continue };
                let m = match oci::parse_manifest(&doc) {
                    Ok(m) => m,
                    Err(e) => {
                        note("manifest_unreadable", format!("manifest {digest}: {e}"));
                        continue;
                    }
                };
                let mut config_json = Value::Null;
                let mut diff_ids: Vec<String> = Vec::new();
                let mut history_layers = None;
                if let Some(c) = &m.config {
                    let cs = blob_of!(c, "config", digest.clone(), depth + 1);
                    if let Some(cdoc) = read_doc(&root, c.digest.as_deref(), &cs) {
                        match oci::parse_config(&cdoc, p.include_env_values) {
                            Ok(cfg) => {
                                diff_ids = cfg.diff_ids.clone();
                                history_layers = Some(cfg.history.iter().filter(|h| !h.empty_layer).count());
                                config_json = serde_json::to_value(&cfg).unwrap_or(Value::Null);
                            }
                            Err(e) => note("config_unreadable", format!("config {}: {e}", c.digest.clone().unwrap_or_default())),
                        }
                    }
                } else {
                    note("manifest_without_config", format!("manifest {digest} has no config descriptor"));
                }
                let mut layers = Vec::new();
                for (i, l) in m.layers.iter().enumerate() {
                    let ls = blob_of!(l, "layer", digest.clone(), depth + 1);
                    layer_total += 1;
                    layers.push(json!({"index": i, "digest": l.digest, "size": l.size, "media_type": l.media_type, "diff_id": diff_ids.get(i), "blob": ls, "remote_urls": l.has_urls}));
                }
                if !diff_ids.is_empty() && diff_ids.len() != m.layers.len() {
                    note(
                        "layer_count_mismatch",
                        format!("manifest {digest} lists {} layer(s) but the config has {} diff id(s)", m.layers.len(), diff_ids.len()),
                    );
                }
                if let Some(h) = history_layers
                    && h != m.layers.len()
                    && !m.layers.is_empty()
                {
                    note("history_layer_mismatch", format!("manifest {digest}: the history has {h} layer-producing step(s) for {} layer(s)", m.layers.len()));
                }
                images.push(json!({
                    "manifest_digest": digest,
                    "media_type": m.media_type,
                    "artifact_type": m.artifact_type,
                    "platform": d.platform,
                    "annotations": m.annotations,
                    "config_digest": m.config.as_ref().and_then(|c| c.digest.clone()),
                    "config": config_json,
                    "layers": layers,
                }));
            }
            _ => {}
        }
    }

    // Look for blobs nothing refers to, and for symlinks among the blobs.
    let mut unreferenced: Vec<String> = Vec::new();
    let (mut unreferenced_count, mut blob_files, mut symlinks_seen) = (0usize, 0usize, 0usize);
    if let Ok(algs) = std::fs::read_dir(root.join("blobs")) {
        'algs: for a in algs.flatten() {
            let alg = a.file_name().to_string_lossy().into_owned();
            let is_dir = a.file_type().map(|t| t.is_dir()).unwrap_or(false);
            if !is_dir {
                continue;
            }
            if alg != "sha256" && alg != "sha512" {
                note("unknown_blob_algorithm_dir", format!("blobs/{alg} is not a sha256 or sha512 folder"));
                continue;
            }
            let Ok(files) = std::fs::read_dir(a.path()) else { continue };
            for f in files.flatten() {
                ctx.cancel.check()?;
                blob_files += 1;
                if blob_files > MAX_BLOB_FILES {
                    note("blob_listing_truncated", format!("more than {MAX_BLOB_FILES} blob files; the rest were not checked for references"));
                    break 'algs;
                }
                let name = f.file_name().to_string_lossy().into_owned();
                let digest = format!("{alg}:{name}");
                if f.file_type().map(|t| t.is_symlink()).unwrap_or(false) {
                    symlinks_seen += 1;
                    if !referenced.contains(&digest) {
                        note("symlinked_blob", format!("blobs/{alg}/{name} is a symbolic link; it was not followed"));
                    }
                }
                if !referenced.contains(&digest) {
                    unreferenced_count += 1;
                    if unreferenced.len() < LIST_CAP {
                        unreferenced.push(digest);
                    }
                }
            }
        }
    }
    if unreferenced_count > 0 {
        note("unreferenced_blobs", format!("{unreferenced_count} blob file(s) are not referenced from the index"));
    }

    let (paged, coverage) = page(&entries, p.offset, p.limit);
    let mut limitations = limitation_list(&[
        ("layers_not_unpacked", "Layers are never unpacked or listed. Their digests, sizes and diff ids are checked, not their contents."),
        ("directory_form_only", "Only the image-layout folder form is read. A docker save or OCI tar archive must be extracted first."),
        ("signatures_not_verified", "Signatures and attestations (referrers, cosign or notary artifacts) are not verified."),
        ("history_as_written", "History and annotations are the image author's claims, not checked against the layers."),
    ]);
    if p.include_env_values {
        limitations.push(lim("env_values_shown", "Environment values and history commands are shown as written and may hold secrets."));
    } else {
        limitations.push(lim("env_values_hidden", "Environment values are hidden (names only), and secret-looking values in history commands and labels are masked. Pass include_env_values=true to show them."));
    }
    if !p.verify_blobs {
        limitations.push(lim("blobs_not_hashed", "verify_blobs is off: blob sizes were compared, digests were not."));
    }
    if findings.iter().any(|f| f.code == "digest_algorithm_note")
        || cache.values().any(|s| s.present && s.note.as_deref().is_some_and(|n| n.contains("sha512")))
    {
        limitations.push(lim("sha512_not_computed", "Some blobs use sha512 digests; their sizes were compared but their digests were not computed."));
    }
    if truncated {
        limitations.push(lim("entries_truncated", format!("More than {MAX_ENTRIES} descriptors; later ones are not listed.")));
    }
    let summary = format!(
        "OCI layout {}: {} image(s), {layer_total} layer reference(s), {blobs_checked} blob(s) present and checked, {} finding(s).",
        layout_version.as_deref().unwrap_or("(no version)"),
        images.len(),
        findings.len()
    );
    let name = root.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| root.display().to_string());
    let input = Input {
        bytes: Arc::from(Vec::new()),
        subject: Subject { kind: "directory".into(), sha256: Some(sha256_hex(&index_bytes)), name: Some(name.clone()) },
        path: root.clone(),
        name,
        kind: TargetKind::Directory,
    };
    let result = json!({
        "index_sha256": input.subject.sha256,
        "layout_version": layout_version,
        "index": {"schema_version": top.schema_version, "media_type": top.media_type, "annotations": top.annotations, "manifest_count": top.manifests.len()},
        "images": images,
        "total_entries": entries.len(),
        "entries": paged,
        "blob_files": blob_files,
        "symlinked_blob_files": symlinks_seen,
        "unreferenced_blobs": unreferenced,
        "unreferenced_blob_count": unreferenced_count,
        "findings": findings,
    });
    finish(ctx, "formats_oci_layout_show", &input, params_json(&p), Report { result, summary, confidence: Confidence::Observed, limitations, coverage })
}

#[cfg(test)]
mod tests {
    use super::super::native_common::test_support::{call, call_err};
    use crate::Engine;
    use craft_anything_testkit::electron::zip_stored;
    use craft_anything_testkit::firmware::gzip;
    use craft_anything_testkit::packages::{ar, tar_modes};
    use craft_anything_testkit::temp_file;
    use serde_json::{Value, json};
    use sha2::{Digest, Sha256};
    use std::path::Path;

    fn sha(b: &[u8]) -> String {
        Sha256::digest(b).iter().map(|x| format!("{x:02x}")).collect()
    }

    fn put_blob(root: &Path, bytes: &[u8]) -> String {
        let h = sha(bytes);
        let dir = root.join("blobs").join("sha256");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(&h), bytes).unwrap();
        format!("sha256:{h}")
    }

    fn codes(v: &Value) -> Vec<String> {
        v["result"]["findings"].as_array().unwrap().iter().map(|f| f["code"].as_str().unwrap().to_string()).collect()
    }

    /// A one-image layout; returns (root, config digest, layer digest).
    fn layout(dir: &Path) -> (String, String) {
        let layer = b"not really a tar".to_vec();
        let layer_d = put_blob(dir, &layer);
        let config = json!({"architecture": "arm64", "os": "linux", "config": {"User": "svc", "Env": ["TOKEN=s3cr3t", "PATH=/bin"], "Entrypoint": ["/app"], "ExposedPorts": {"8080/tcp": {}}},
            "rootfs": {"type": "layers", "diff_ids": ["sha256:aa"]}, "history": [{"created_by": "COPY app /app"}]})
        .to_string();
        let config_d = put_blob(dir, config.as_bytes());
        let manifest = json!({"schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {"mediaType": "application/vnd.oci.image.config.v1+json", "digest": config_d, "size": config.len()},
            "layers": [{"mediaType": "application/vnd.oci.image.layer.v1.tar", "digest": layer_d, "size": layer.len()}]})
        .to_string();
        let manifest_d = put_blob(dir, manifest.as_bytes());
        let index =
            json!({"schemaVersion": 2, "manifests": [{"mediaType": "application/vnd.oci.image.manifest.v1+json", "digest": manifest_d, "size": manifest.len(),
            "platform": {"architecture": "arm64", "os": "linux"}}]})
            .to_string();
        std::fs::write(dir.join("index.json"), index).unwrap();
        std::fs::write(dir.join("oci-layout"), r#"{"imageLayoutVersion":"1.0.0"}"#).unwrap();
        (config_d, layer_d)
    }

    #[test]
    fn an_intact_layout_gives_config_facts_with_env_values_hidden() {
        let e = Engine::new(crate::testing::session());
        let dir = tempfile::tempdir().unwrap();
        layout(dir.path());
        let v = call(&e, "formats_oci_layout_show", json!({"path": dir.path()}));
        let img = &v["result"]["images"][0];
        assert_eq!(img["config"]["architecture"], "arm64");
        assert_eq!(img["config"]["user"], "svc");
        assert!(img["config"]["env"].as_array().unwrap().iter().any(|x| x["name"] == "TOKEN" && x["value"].is_null()));
        assert!(!v.to_string().contains("s3cr3t"), "environment values must not leak");
        assert_eq!(img["layers"].as_array().unwrap().len(), 1);
        assert_eq!(img["layers"][0]["blob"]["digest_matches"], true);
        // The layer count disagrees with the single bogus diff id only if counts differ: one and one.
        let c = codes(&v);
        assert!(!c.contains(&"blob_digest_mismatch".to_string()) && !c.contains(&"missing_blob".to_string()), "{c:?}");
        let shown = call(&e, "formats_oci_layout_show", json!({"path": dir.path(), "include_env_values": true}));
        assert!(shown.to_string().contains("s3cr3t"));
    }

    #[test]
    fn damage_is_found_missing_changed_extra_and_unreferenced_blobs() {
        let e = Engine::new(crate::testing::session());
        let dir = tempfile::tempdir().unwrap();
        let (config_d, layer_d) = layout(dir.path());
        let blobs = dir.path().join("blobs").join("sha256");
        // Change the layer's bytes (digest and size both break), delete nothing yet.
        std::fs::write(blobs.join(layer_d.trim_start_matches("sha256:")), b"changed!").unwrap();
        put_blob(dir.path(), b"nobody points at this");
        let v = call(&e, "formats_oci_layout_show", json!({"path": dir.path()}));
        let c = codes(&v);
        assert!(c.contains(&"blob_digest_mismatch".to_string()));
        assert!(c.contains(&"blob_size_mismatch".to_string()));
        assert!(c.contains(&"unreferenced_blobs".to_string()));
        assert_eq!(v["result"]["unreferenced_blob_count"], 1);
        std::fs::remove_file(blobs.join(config_d.trim_start_matches("sha256:"))).unwrap();
        let v = call(&e, "formats_oci_layout_show", json!({"path": dir.path()}));
        assert!(codes(&v).contains(&"missing_blob".to_string()));
        // verify_blobs=false skips hashing but still compares sizes.
        let v = call(&e, "formats_oci_layout_show", json!({"path": dir.path(), "verify_blobs": false}));
        assert!(!codes(&v).contains(&"blob_digest_mismatch".to_string()));
        assert!(codes(&v).contains(&"blob_size_mismatch".to_string()));
    }

    #[test]
    fn nested_indexes_unknown_media_types_and_hostile_digests_are_handled() {
        let e = Engine::new(crate::testing::session());
        let dir = tempfile::tempdir().unwrap();
        layout(dir.path());
        let top: Value = serde_json::from_slice(&std::fs::read(dir.path().join("index.json")).unwrap()).unwrap();
        let inner = json!({"schemaVersion": 2, "manifests": top["manifests"].clone()}).to_string();
        let inner_d = put_blob(dir.path(), inner.as_bytes());
        let outer = json!({"schemaVersion": 2, "manifests": [
            {"mediaType": "application/vnd.oci.image.index.v1+json", "digest": inner_d, "size": inner.len()},
            {"mediaType": "application/x-strange", "digest": "sha256:../../outside", "size": 1}]})
        .to_string();
        std::fs::write(dir.path().join("index.json"), outer).unwrap();
        let v = call(&e, "formats_oci_layout_show", json!({"path": dir.path()}));
        assert_eq!(v["result"]["images"].as_array().unwrap().len(), 1, "the image under the nested index is found");
        let c = codes(&v);
        assert!(c.contains(&"unknown_media_type".to_string()));
        assert!(c.contains(&"missing_blob".to_string()), "a hostile digest names no blob");
        assert!(v["result"]["entries"].as_array().unwrap().iter().any(|x| x["depth"] == 1));
    }

    #[cfg(unix)]
    #[test]
    fn a_symlinked_blob_is_reported_and_not_followed() {
        let e = Engine::new(crate::testing::session());
        let dir = tempfile::tempdir().unwrap();
        let (_, layer_d) = layout(dir.path());
        let target = dir.path().join("elsewhere");
        let blobs = dir.path().join("blobs").join("sha256");
        let name = layer_d.trim_start_matches("sha256:");
        std::fs::rename(blobs.join(name), &target).unwrap();
        std::os::unix::fs::symlink(&target, blobs.join(name)).unwrap();
        let v = call(&e, "formats_oci_layout_show", json!({"path": dir.path()}));
        assert!(codes(&v).contains(&"symlinked_blob".to_string()));
    }

    #[test]
    fn a_tar_archive_and_a_non_layout_folder_are_refused_with_a_reason() {
        let e = Engine::new(crate::testing::session());
        let tar = temp_file("image.tar", &tar_modes(&[("oci-layout", 0o644, b'0', b"{}", "")]));
        let err = call_err(&e, "formats_oci_layout_show", json!({"path": tar}));
        assert!(err.message.contains("archive"), "{}", err.message);
        let dir = tempfile::tempdir().unwrap();
        call_err(&e, "formats_oci_layout_show", json!({"path": dir.path()}));
    }

    #[test]
    fn a_deb_reports_control_scripts_and_the_md5sums_cross_check() {
        let e = Engine::new(crate::testing::session());
        let control = tar_modes(&[
            (
                "./control",
                0o644,
                b'0',
                b"Package: demo\nVersion: 1:2.0-1\nArchitecture: all\nMaintainer: A <a@example.invalid>\nDepends: libx (>= 1) | liby\nDescription: d\n",
                "",
            ),
            ("./md5sums", 0o644, b'0', b"0123456789abcdef0123456789abcdef  usr/bin/demo\n", ""),
            ("./postinst", 0o755, b'0', b"#!/bin/sh\n", ""),
        ]);
        let data = tar_modes(&[("./usr/bin/demo", 0o755, b'0', b"x", ""), ("./usr/bin/extra", 0o755, b'0', b"y", "")]);
        let p = temp_file("demo.deb", &ar(&[("debian-binary", b"2.0\n"), ("control.tar.gz", &gzip(&control, None)), ("data.tar.gz", &gzip(&data, None))]));
        let v = call(&e, "formats_deb_package_show", json!({"path": p}));
        assert_eq!(v["result"]["control"]["version_parts"]["epoch"], 1);
        assert_eq!(v["result"]["control"]["relations"][0]["entries"][0].as_array().unwrap().len(), 2);
        assert_eq!(v["result"]["scripts"][0]["interpreter_line"], "#!/bin/sh");
        assert_eq!(v["result"]["cross_check"]["unlisted_files"][0], "usr/bin/extra");
        assert_eq!(v["result"]["data"]["total_members"], 2);
        let page = call(&e, "formats_deb_package_show", json!({"path": p, "offset": 1, "limit": 1}));
        assert_eq!(page["result"]["data"]["members"].as_array().unwrap().len(), 1);
        assert!(v["limitations"].to_string().contains("signatures_not_verified"));
        call_err(&e, "formats_deb_package_show", json!({"path": temp_file("x.txt", b"hello")}));
    }

    #[test]
    fn a_vsix_reports_identity_entry_points_and_hashes_native_code() {
        let e = Engine::new(crate::testing::session());
        let pkg = br#"{"name":"w","publisher":"p","version":"1.0.0","main":"./out/a.js","activationEvents":["*"],"contributes":{"commands":[{}]}}"#;
        let p = temp_file(
            "w.vsix",
            &zip_stored(&[
                ("extension/package.json", pkg),
                ("extension/out/a.js", b"1"),
                ("extension/n.node", b"\x7fELF"),
                ("extension.vsixmanifest", b"<PackageManifest/>"),
            ]),
        );
        let v = call(&e, "formats_vsix_extension_show", json!({"path": p}));
        assert_eq!(v["result"]["entry_points"][0]["resolved_member"], "extension/out/a.js");
        assert_eq!(v["result"]["eager_activation"][0], "*");
        let addon = v["result"]["members"].as_array().unwrap().iter().find(|m| m["kind"] == "native-addon").unwrap();
        assert_eq!(addon["sha256"].as_str().unwrap().len(), 64);
        call_err(&e, "formats_vsix_extension_show", json!({"path": temp_file("x.txt", b"hello")}));
    }

    #[test]
    fn a_labview_container_is_read_and_a_non_labview_file_is_refused() {
        let e = Engine::new(crate::testing::session());
        // Header only: the table can't be read, and the tool says so instead of guessing.
        let mut head = b"RSRC\r\n\0\x03LVINLBVW".to_vec();
        head.extend_from_slice(&[0, 0, 0, 40, 0, 0, 0, 8, 0, 0, 0, 32, 0, 0, 0, 8]);
        head.extend_from_slice(&[0u8; 24]);
        let p = temp_file("a.vi", &head);
        let v = call(&e, "formats_labview_rsrc_show", json!({"path": p}));
        assert_eq!(v["result"]["header"]["file_type"], "LVIN");
        assert_eq!(v["result"]["block_table_read"], false);
        assert!(v["limitations"].to_string().contains("block_table_not_recognised"));
        call_err(&e, "formats_labview_rsrc_show", json!({"path": temp_file("x.txt", b"hello")}));
    }
}
