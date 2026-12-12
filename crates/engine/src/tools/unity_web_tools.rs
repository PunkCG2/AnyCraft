//! Unity WebGL builds: the `*.data` file (a `UnityWebData1.0` container, plain, gzip or brotli
//! compressed) and the build folder it sits in. `game_unity_web_data_list` lists the container's
//! members; the helpers here are also how `game_unity_code_names_show` takes the IL2CPP metadata and
//! the WebAssembly program out of a build.

use super::native_common::{DEFAULT_LIMIT, MAX_LIMIT, params_json, spec};
use super::static_input::{builder, format_err, load_path};
use crate::tool::{Ctx, Effects, Requires, ToolOutput, ToolSpec, Toolset, parse_params, schema_of};
use craft_anything_evidence::{Confidence, Coverage, ErrorCode, Limitation, Location, ToolError};
use craft_anything_formats::unity_web::{self, Unwrapped, WebData};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::VecDeque;
use std::path::{Path, PathBuf};

/// Largest build file read from disk (compressed), and largest it may decompress to.
pub(super) const MAX_COMPRESSED: u64 = 1 << 30;
pub(super) const MAX_DECOMPRESSED: usize = 1 << 30;
/// How deep and how many entries are looked at when finding a build in a folder.
const MAX_DEPTH: usize = 8;
const MAX_ENTRIES: usize = 50_000;

pub fn specs() -> Vec<ToolSpec> {
    vec![spec(
        "game_unity_web_data_list",
        "List a Unity WebGL build's data file",
        "List the members of a Unity WebGL build's data file (path: the *.data or *.data.unityweb file, or the build folder that holds it, found with its loader script beside it): the UnityWebData1.0 container with each member's name, size and offset inside the unpacked container, paged and optionally filtered by part of the name. The file may be uncompressed, gzip or brotli (a .unityweb file is one of these, and which is told). Output is capped: a file that unpacks to more than 1 GiB is refused, never cut. The IL2CPP metadata member (Il2CppData/Metadata/global-metadata.dat) is what game_unity_code_names_show reads; the build's .wasm file is its native program.",
        "See the files packed inside a Unity web game.",
        Toolset::Formats,
        Effects::EVIDENCE | Effects::CARRIES_TARGET_CONTENT,
        Requires::Nothing,
        schema_of::<WebDataParams>,
        game_unity_web_data_list,
    )]
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WebDataParams {
    /// Absolute path of the build's data file (*.data, *.data.unityweb), or of the build folder.
    pub path: String,
    /// Keep only members whose name holds this text (any case).
    #[serde(default)]
    pub contains: Option<String>,
    /// First matching member of the page.
    #[serde(default)]
    pub offset: usize,
    /// Members per page.
    #[serde(default = "default_limit")]
    pub limit: usize,
}

fn default_limit() -> usize {
    DEFAULT_LIMIT
}

/// A build's files, as found in one folder.
#[derive(Debug, Clone)]
pub(super) struct Build {
    pub data: PathBuf,
    /// The WebAssembly program, when the folder has one.
    pub wasm: Option<PathBuf>,
}

fn lower(path: &Path) -> String {
    path.file_name().map(|n| n.to_string_lossy().to_lowercase()).unwrap_or_default()
}

/// True for the names a build's data file has.
pub(super) fn is_data_name(name: &str) -> bool {
    [".data", ".data.unityweb", ".data.br", ".data.gz"].iter().any(|s| name.ends_with(s))
}

/// True for the names a build's WebAssembly program has (older builds: `.wasm.code.unityweb`).
pub(super) fn is_wasm_name(name: &str) -> bool {
    [".wasm", ".wasm.unityweb", ".wasm.code.unityweb", ".wasm.code", ".wasm.br", ".wasm.gz"].iter().any(|s| name.ends_with(s))
}

/// True for the loader script a build keeps beside its data (what tells a build from other `.data`).
fn is_loader_name(name: &str) -> bool {
    name == "unityloader.js" || name.ends_with(".loader.js") || name.ends_with(".loader.js.unityweb")
}

/// The build in this folder, when it holds a data file and a loader script.
fn build_in(dir: &Path) -> Option<Build> {
    let names: Vec<PathBuf> = std::fs::read_dir(dir).ok()?.flatten().filter(|e| e.file_type().is_ok_and(|t| t.is_file())).map(|e| e.path()).collect();
    if !names.iter().any(|p| is_loader_name(&lower(p))) {
        return None;
    }
    let mut data: Vec<&PathBuf> = names.iter().filter(|p| is_data_name(&lower(p))).collect();
    data.sort();
    let wasm = wasm_among(&names);
    data.first().map(|d| Build { data: (*d).clone(), wasm })
}

fn wasm_among(names: &[PathBuf]) -> Option<PathBuf> {
    let mut wasm: Vec<&PathBuf> = names.iter().filter(|p| is_wasm_name(&lower(p))).collect();
    wasm.sort();
    wasm.first().map(|p| (*p).clone())
}

/// True when a loader script sits in the folder of `path` (a Unity WebGL build's mark).
pub(super) fn has_loader_beside(path: &Path) -> bool {
    path.parent()
        .and_then(|dir| std::fs::read_dir(dir).ok())
        .is_some_and(|entries| entries.flatten().any(|e| is_loader_name(&e.file_name().to_string_lossy().to_lowercase())))
}

/// The WebAssembly program in the folder of `data`.
pub(super) fn wasm_beside(data: &Path) -> Option<PathBuf> {
    let dir = data.parent()?;
    let names: Vec<PathBuf> = std::fs::read_dir(dir).ok()?.flatten().filter(|e| e.file_type().is_ok_and(|t| t.is_file())).map(|e| e.path()).collect();
    wasm_among(&names)
}

/// The nearest build under `root` (breadth first, bounded, symbolic links not followed).
pub(super) fn find_build(root: &Path) -> Option<Build> {
    let (mut seen, mut queue) = (0usize, VecDeque::from([(root.to_path_buf(), 0usize)]));
    while let Some((dir, depth)) = queue.pop_front() {
        if let Some(build) = build_in(&dir) {
            return Some(build);
        }
        for entry in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
            seen += 1;
            if seen > MAX_ENTRIES {
                return None;
            }
            if depth < MAX_DEPTH && entry.file_type().is_ok_and(|t| t.is_dir()) {
                queue.push_back((entry.path(), depth + 1));
            }
        }
    }
    None
}

/// Read a build file and take its gzip or brotli wrapper off. Sizes are capped both ways.
pub(super) fn read_unwrapped(path: &Path) -> Result<(Unwrapped, String), ToolError> {
    let input = load_path(&path.display().to_string(), MAX_COMPRESSED)?;
    let unwrapped = unity_web::unwrap(&input.bytes, MAX_DECOMPRESSED).map_err(|e| format_err(e, "a Unity WebGL build file"))?;
    Ok((unwrapped, input.name))
}

/// The container file for `raw`: the file itself, or the data file of the build in the folder.
pub(super) fn locate_data(raw: &str) -> Result<PathBuf, ToolError> {
    let path = PathBuf::from(raw);
    if !path.is_absolute() {
        return Err(
            ToolError::invalid(format!("{raw:?} is not an absolute path")).with_remediation("Pass the full path of the *.data file or the build folder.")
        );
    }
    if !path.is_dir() {
        return Ok(path);
    }
    find_build(&path).map(|b| b.data).ok_or_else(|| {
        ToolError::new(ErrorCode::NotFound, format!("There's no Unity WebGL build under {raw}."))
            .with_remediation("A WebGL build keeps a *.data (or *.data.unityweb) file and its loader script (UnityLoader.js or *.loader.js) in a Build folder.")
    })
}

fn game_unity_web_data_list(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: WebDataParams = parse_params(params)?;
    let path = locate_data(&p.path)?;
    ctx.report(None, format!("Unpacking {}", lower(&path)));
    let (unwrapped, name) = read_unwrapped(&path)?;
    ctx.cancel.check()?;
    let web = WebData::parse(&unwrapped.bytes).map_err(|e| format_err(e, "a UnityWebData1.0 container"))?;
    let needle = p.contains.as_deref().map(str::to_lowercase).filter(|c| !c.is_empty());
    let matching: Vec<_> = web.members.iter().filter(|m| needle.as_deref().is_none_or(|n| m.name.to_lowercase().contains(n))).collect();
    let page: Vec<Value> = matching
        .iter()
        .skip(p.offset)
        .take(p.limit.clamp(1, MAX_LIMIT))
        .map(|m| {
            let mut row = json!({"name": m.name, "size": m.size, "offset": m.offset});
            if m.name.to_lowercase().ends_with("global-metadata.dat") {
                row["next_tool"] = json!("game_unity_code_names_show");
            }
            row
        })
        .collect();
    let total: u64 = web.members.iter().map(|m| m.size).sum();
    let result = json!({
        "path": path.display().to_string(),
        "wrapping": unwrapped.wrapping.name(),
        "unpacked_size": unwrapped.bytes.len(),
        "header_size": web.header_size,
        "member_count": web.members.len(),
        "members_size": total,
        "matching": matching.len(),
        "offset": p.offset,
        "members": page,
    });
    let summary =
        format!("{name}: a Unity WebGL data file ({}), {} members, {} bytes unpacked.", unwrapped.wrapping.name(), web.members.len(), unwrapped.bytes.len());
    let lims = vec![Limitation::new(
        "unpack_cap",
        format!("The file is unpacked in memory up to {MAX_DECOMPRESSED} bytes; one that unpacks to more is refused, not cut."),
    )];
    let ev =
        builder(ctx, "game_unity_web_data_list", craft_anything_evidence::Subject { kind: "archive".into(), sha256: None, name: Some(name) }, params_json(&p))
            .result(result)
            .summary(summary)
            .confidence(Confidence::Observed)
            .limitations(lims)
            .coverage(Coverage::page(page.len() as u64, matching.len() as u64, p.offset as u64))
            .location(Location::new("path", path.display().to_string()))
            .build()?;
    Ok(ToolOutput::Evidence(Box::new(ev)))
}
