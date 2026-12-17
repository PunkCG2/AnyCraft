//! The folders an agent entry point (`craft-anything-cli mcp`) may read and write.
//!
//! The person names them when the server starts (`--automation-read-root`,
//! `--automation-write-root`). Every file path in a tool call's params is checked against them
//! before the tool runs, so text the agent read from a target can't steer it to the rest of the
//! disk. Paths are compared after resolving links and `..`; a path that doesn't exist yet is
//! judged by its nearest folder that does.

use craft_anything_evidence::{ErrorCode, ToolError};
use craft_anything_platform::sync::Mutex;
use serde_json::Value;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, PoisonError};

/// Keys whose string values are file paths on this computer, also when relative.
const PATH_KEYS: &[&str] = &[
    "path",
    "paths",
    "additional_paths",
    "apk_path",
    "candidate_path",
    "capture_path",
    "core",
    "descriptor_set",
    "dwo",
    "handle_file",
    "left",
    "pdb",
    "pictures",
    "right",
    "sup",
    "ui_tree",
    "cwd",
    "folder",
    "input_path",
    "js_glue_files",
    "left_path",
    "local_path",
    "module_path",
    "newer_bundle",
    "observed_har_path",
    "older_bundle",
    "openapi_path",
    "output",
    "output_dir",
    "output_directory",
    "project",
    "project_folder",
    "projects_dir",
    "proto_files",
    "read_roots",
    "right_path",
    "roots",
    "rule_paths",
    "save_path",
    "script_path",
    "source_map_path",
    "source_path",
    "source_paths",
    "wasm",
    "watched_paths",
    "working_directory",
    "write_roots",
    "xml_files",
];

/// Keys that name a program: a bare name is looked up on PATH, so only a value with a folder in
/// it is a file path.
const PROGRAM_KEYS: &[&str] = &["executable", "application_executable", "command", "program"];

/// Keys whose values are never paths on this computer (a device, an archive member, a node, a
/// container, free text), even when they look like one.
const NOT_LOCAL_KEYS: &[&str] = &[
    "device_path",
    "node_path",
    "unit_path",
    "parent_unit_path",
    "path_contains",
    "path_id",
    "file",
    "save_as",
    "launch",
    "packages",
    "base_image",
    "url",
    "urls",
    "text",
    "request",
    "targets",
    "source_text",
    // Search text, filters and selectors: matched against names and rows, never opened.
    "context",
    "contains",
    "display_filter",
    "filter",
    "match",
    "matching",
    "name_contains",
    "new_text",
    "old_text",
    "pattern",
    "patterns",
    "query",
    "selector",
    "url_contains",
    "library",
    "literal_segments",
    "static_urls",
    "reason",
    // A picture inside the project; the tool refuses anything outside it.
    "image",
];

/// A key that is free text in one tool only (elsewhere it may hold a path). A debugger's
/// `command` is a command line (`print 1/0`, `x/4xb main`, `/ http`), not a program: the
/// read-only Rizin tools check it against their own allow-list, and the live debugger sessions
/// ask for consent because their commands can do anything.
const NOT_LOCAL_FOR: &[(&str, &str)] = &[
    ("app_feature_follow", "value"),
    ("js_function_explain", "value"),
    ("lab_task_check", "path"),
    ("lab_task_check", "checks"),
    ("native_cutter_command_run", "command"),
    ("native_gdb_command_run", "command"),
    ("native_rizin_command_run", "command"),
    ("native_rizin_session_command_run", "command"),
];

/// Whether `key` of `tool` is sorted into one of the lists above: a path, a program, a write
/// destination, or never a path. A test keeps every tool's path-like params sorted.
pub fn classified(tool: &str, key: &str) -> bool {
    [PATH_KEYS, PROGRAM_KEYS, NOT_LOCAL_KEYS, WRITE_KEYS].iter().any(|list| list.contains(&key)) || NOT_LOCAL_FOR.contains(&(tool, key))
}

/// Keys that name where a tool writes.
const WRITE_KEYS: &[&str] =
    &["folder", "output", "output_dir", "output_directory", "project", "project_folder", "projects_dir", "save_path", "ui_tree", "write_roots"];

/// A write key that a tool only reads from (it lists or filters by that folder).
const READS_FROM: &[(&str, &str)] = &[("project_list", "projects_dir"), ("project_pins_list", "project")];

/// Tools whose `path` is where they write, not what they read.
const WRITES_TO_PATH: &[&str] = &["core_evidence_export", "core_report_save", "core_report_write"];

/// The read and write roots of one agent entry point. Write roots may be read too, and so may
/// the folders this server's own tools made in the temp folder (an archive's extraction).
#[derive(Debug, Clone)]
pub struct AutomationRoots {
    read: Vec<PathBuf>,
    write: Vec<PathBuf>,
    made: Arc<Mutex<Vec<PathBuf>>>,
}

/// The most temp folders one server remembers.
const MAX_MADE: usize = 4096;

/// One path in a call and whether the tool writes there.
#[derive(Debug, PartialEq, Eq)]
struct Access {
    key: String,
    value: String,
    write: bool,
}

impl AutomationRoots {
    /// The roots as given (relative ones against the current folder). Each must exist; at least
    /// one of each kind is needed.
    pub fn new(read: &[PathBuf], write: &[PathBuf]) -> Result<Self, ToolError> {
        if read.is_empty() || write.is_empty() {
            return Err(ToolError::invalid("An agent entry point needs at least one --automation-read-root and one --automation-write-root.")
                .with_remediation(
                    "Start it as `craft-anything-cli mcp --automation-read-root <folder> --automation-write-root <folder>`: the folders it may read and write.",
                ));
        }
        let canonical = |roots: &[PathBuf], flag: &str| -> Result<Vec<PathBuf>, ToolError> {
            roots
                .iter()
                .map(|root| std::fs::canonicalize(root).map_err(|e| ToolError::invalid(format!("The {flag} {} can't be used: {e}", root.display()))))
                .collect()
        };
        Ok(AutomationRoots { read: canonical(read, "--automation-read-root")?, write: canonical(write, "--automation-write-root")?, made: Arc::default() })
    }

    pub fn read_roots(&self) -> &[PathBuf] {
        &self.read
    }

    pub fn write_roots(&self) -> &[PathBuf] {
        &self.write
    }

    /// Whether `path` is inside a read or a write root.
    pub fn may_read(&self, path: &Path) -> bool {
        resolve(path)
            .is_some_and(|p| inside(&p, &self.read) || inside(&p, &self.write) || inside(&p, &self.made.lock().unwrap_or_else(PoisonError::into_inner)))
    }

    /// Remember the temp folders a tool's `result` says it made (`craft-anything-*` folders
    /// directly in the system temp folder, named under an output, folder or directory key), so
    /// the agent may read what it just extracted. Only a tool's result is looked at, never the
    /// params it echoes, and only folders that exist.
    pub fn note_outputs(&self, result: &Value) {
        let Ok(temp) = std::fs::canonicalize(std::env::temp_dir()) else { return };
        let mut found = Vec::new();
        outputs(None, result, &mut found);
        let mut made = self.made.lock().unwrap_or_else(PoisonError::into_inner);
        for value in found {
            let Some(path) = resolve(Path::new(&value)) else { continue };
            let Some(Component::Normal(name)) = path.strip_prefix(&temp).ok().and_then(|rest| rest.components().next()) else { continue };
            let dir = temp.join(name);
            if name.to_string_lossy().starts_with("craft-anything-") && dir.is_dir() && !made.contains(&dir) && made.len() < MAX_MADE {
                made.push(dir);
            }
        }
    }

    /// Whether `path` is inside a write root.
    pub fn may_write(&self, path: &Path) -> bool {
        resolve(path).is_some_and(|p| inside(&p, &self.write))
    }

    /// `params` with the destinations a tool would otherwise take from Settings pointed inside
    /// a write root: a new project from `rebuild_start` goes in the first write root when the
    /// projects folder (`projects_dir`, from Settings) is outside every write root.
    pub fn with_defaults(&self, tool: &str, mut params: Value, projects_dir: &Path) -> Value {
        if tool == "rebuild_start" && !self.may_write(projects_dir) {
            if params.is_null() {
                params = Value::Object(Default::default());
            }
            if let Some(map) = params.as_object_mut()
                && !["project", "project_folder", "projects_dir"].iter().any(|k| map.get(*k).is_some_and(|v| !v.is_null()))
                && let Some(root) = self.write.first()
            {
                map.insert("projects_dir".into(), Value::String(shown(root)));
            }
        }
        params
    }

    /// Refuse a call to `tool` whose params name a file outside the roots.
    pub fn check_call(&self, tool: &str, params: &Value) -> Result<(), ToolError> {
        let mut found = Vec::new();
        collect(tool, None, params, &mut found);
        for access in found {
            let path = Path::new(&access.value);
            let allowed = if access.write { self.may_write(path) } else { self.may_read(path) };
            if !allowed {
                let (kind, roots) = if access.write { ("write", &self.write) } else { ("read", &self.read) };
                let listed = roots.iter().map(|r| shown(r)).collect::<Vec<_>>().join(", ");
                return Err(ToolError::new(
                    ErrorCode::NoPermission,
                    format!("{tool}: `{}` ({}) is outside the folders this agent may {kind}.", access.key, access.value),
                )
                .with_remediation(format!(
                    "Use a path inside {listed}{}, or ask the person to restart the server with that folder as an --automation-{kind}-root.",
                    if access.write { "" } else { " or a write root" }
                )));
            }
        }
        Ok(())
    }
}

/// Absolute path strings under output-like keys of a tool's result.
fn outputs(key: Option<&str>, value: &Value, out: &mut Vec<String>) {
    match value {
        Value::Object(map) => {
            for (k, v) in map {
                outputs(Some(k), v, out);
            }
        }
        Value::Array(items) => {
            for item in items {
                outputs(key, item, out);
            }
        }
        Value::String(s) if key.is_some_and(|k| ["output", "dir", "folder", "extract"].iter().any(|w| k.contains(w))) && looks_absolute(s) => {
            out.push(s.clone());
        }
        _ => {}
    }
}

/// The `mcp` arguments that name `read` and `write` as roots.
pub fn cli_args(read: &[PathBuf], write: &[PathBuf]) -> Vec<String> {
    let flag = |flag: &str, roots: &[PathBuf]| roots.iter().flat_map(|r| [flag.to_string(), r.display().to_string()]).collect::<Vec<_>>();
    let mut args = flag("--automation-read-root", read);
    args.extend(flag("--automation-write-root", write));
    args
}

/// The roots `setup` registers for coding-agent apps: the person's home folder to read, and the
/// projects folder from Settings to write.
pub fn default_roots() -> (Vec<PathBuf>, Vec<PathBuf>) {
    let write = crate::Settings::load().projects_dir();
    let read = dirs::home_dir().unwrap_or_else(|| write.clone());
    (vec![read], vec![write])
}

/// Every path-like string in `value`, with the key it sits under (array items take their
/// array's key).
fn collect(tool: &str, key: Option<&str>, value: &Value, out: &mut Vec<Access>) {
    match value {
        Value::Object(map) => {
            for (k, v) in map {
                if !NOT_LOCAL_KEYS.contains(&k.as_str()) && !NOT_LOCAL_FOR.contains(&(tool, k.as_str())) {
                    collect(tool, Some(k), v, out);
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                collect(tool, key, item, out);
            }
        }
        Value::String(s) => {
            let key = key.unwrap_or_default();
            if is_local_path(key, s) {
                let write = (WRITE_KEYS.contains(&key) && !READS_FROM.contains(&(tool, key))) || (key == "path" && WRITES_TO_PATH.contains(&tool));
                out.push(Access { key: key.to_string(), value: s.clone(), write });
            }
        }
        _ => {}
    }
}

fn is_local_path(key: &str, s: &str) -> bool {
    if s.is_empty() || s.len() > 4096 || s.contains('\n') || s.contains("://") || s == "-" {
        return false;
    }
    if looks_absolute(s) {
        return true;
    }
    if PROGRAM_KEYS.contains(&key) {
        return s.contains('/') || s.contains('\\');
    }
    PATH_KEYS.contains(&key)
}

/// Rooted or drive-prefixed on this computer (`/x`, `C:\x`, `C:x`, `\\server\x`).
fn looks_absolute(s: &str) -> bool {
    matches!(Path::new(s).components().next(), Some(Component::Prefix(_) | Component::RootDir))
}

/// `path` made absolute, with links and `..` resolved: the nearest existing folder is
/// canonicalized and the rest appended. None when the rest climbs with `..` (it can't be judged).
fn resolve(path: &Path) -> Option<PathBuf> {
    let absolute = std::path::absolute(path).ok()?;
    let mut existing = absolute.as_path();
    let mut rest = Vec::new();
    loop {
        if let Ok(canonical) = std::fs::canonicalize(existing) {
            let mut out = canonical;
            for part in rest.iter().rev() {
                out.push(part);
            }
            return Some(out);
        }
        let name = existing.file_name()?;
        rest.push(name.to_os_string());
        existing = existing.parent()?;
        if rest.iter().any(|p| p == "..") {
            return None;
        }
    }
}

/// A root as the person wrote it: without Windows' `\\?\` prefix that canonicalizing adds.
fn shown(root: &Path) -> String {
    let text = root.display().to_string();
    match text.strip_prefix(r"\\?\") {
        Some(rest) if rest.as_bytes().get(1) == Some(&b':') => rest.to_string(),
        Some(rest) => rest.strip_prefix("UNC\\").map_or_else(|| text.clone(), |unc| format!(r"\\{unc}")),
        None => text,
    }
}

fn inside(path: &Path, roots: &[PathBuf]) -> bool {
    roots.iter().any(|root| path.starts_with(root))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    struct Dirs {
        base: PathBuf,
        read: PathBuf,
        write: PathBuf,
        outside: PathBuf,
    }

    fn dirs() -> Dirs {
        let base = crate::testing::temp_dir();
        let d = Dirs { read: base.join("read"), write: base.join("write"), outside: base.join("outside"), base };
        for p in [&d.read, &d.write, &d.outside] {
            std::fs::create_dir_all(p).unwrap();
        }
        std::fs::write(d.read.join("app.bin"), b"x").unwrap();
        std::fs::write(d.outside.join("secret.txt"), b"x").unwrap();
        d
    }

    fn roots(d: &Dirs) -> AutomationRoots {
        AutomationRoots::new(std::slice::from_ref(&d.read), std::slice::from_ref(&d.write)).unwrap()
    }

    #[test]
    fn both_kinds_of_root_are_required() {
        let d = dirs();
        assert!(AutomationRoots::new(&[], std::slice::from_ref(&d.write)).is_err());
        assert!(AutomationRoots::new(std::slice::from_ref(&d.read), &[]).is_err());
        assert!(AutomationRoots::new(&[d.base.join("missing")], std::slice::from_ref(&d.write)).is_err());
    }

    #[test]
    fn reads_inside_either_root_pass_and_outside_are_refused() {
        let d = dirs();
        let r = roots(&d);
        let read = |p: &Path| r.check_call("core_target_open", &json!({"path": p}));
        assert!(read(&d.read.join("app.bin")).is_ok());
        assert!(read(&d.write.join("made-earlier.bin")).is_ok());
        let err = read(&d.outside.join("secret.txt")).unwrap_err();
        assert_eq!(err.code, ErrorCode::NoPermission);
        // `..` out of a root lands outside it.
        assert!(read(&d.read.join("..").join("outside").join("secret.txt")).is_err());
    }

    #[test]
    fn writes_must_land_in_a_write_root() {
        let d = dirs();
        let r = roots(&d);
        assert!(r.check_call("game_pak_extract", &json!({"output": d.write.join("new/dir/x.umap")})).is_ok());
        assert!(r.check_call("game_pak_extract", &json!({"output": d.read.join("x.umap")})).is_err());
        assert!(r.check_call("core_report_save", &json!({"path": d.read.join("report.md"), "text": "hi"})).is_err());
        assert!(r.check_call("core_report_save", &json!({"path": d.write.join("report.md"), "text": "hi"})).is_ok());
        // A path that doesn't exist yet can't climb back out with `..`.
        assert!(r.check_call("game_pak_extract", &json!({"output": d.write.join("new/../../outside/x")})).is_err());
    }

    #[test]
    fn nested_and_listed_paths_are_checked_and_non_local_ones_are_not() {
        let d = dirs();
        let r = roots(&d);
        let outside = d.outside.join("secret.txt");
        assert!(r.check_call("lab_computer_start", &json!({"source": {"kind": "bundle", "path": outside}})).is_err());
        assert!(r.check_call("js_app_map", &json!({"source_paths": [d.read.join("app.bin"), outside]})).is_err());
        assert!(r.check_call("runtime_walkthrough_record", &json!({"executable": "notepad", "arguments": [outside]})).is_err());
        assert!(r.check_call("adb_file_download", &json!({"device_path": "/sdcard/x", "output_directory": d.write, "url": "https://example.com/a"})).is_ok());
        assert!(r.check_call("game_pak_extract", &json!({"file": "Game/Content/Level.umap", "output": d.write.join("l")})).is_ok());
    }

    #[test]
    fn search_text_is_not_a_path_and_listing_a_projects_folder_is_a_read() {
        let d = dirs();
        let r = roots(&d);
        let outside = d.outside.join("secret.txt");
        assert!(r.check_call("native_strings_find", &json!({"pattern": outside, "path": d.read.join("app.bin")})).is_ok());
        assert!(r.check_call("core_evidence_browse", &json!({"matching": {"path": outside}})).is_ok());
        assert!(r.check_call("project_list", &json!({"projects_dir": d.read})).is_ok());
        assert!(r.check_call("rebuild_start", &json!({"projects_dir": d.read})).is_err());
    }

    #[test]
    fn a_debugger_command_line_is_not_a_program_path() {
        let d = dirs();
        let r = roots(&d);
        for cmd in ["print 1/0", "x/4xb main", "/ http"] {
            assert!(r.check_call("native_gdb_command_run", &json!({"session_id": "s", "command": cmd})).is_ok(), "{cmd}");
            assert!(r.check_call("native_rizin_command_run", &json!({"command": cmd, "path": d.read.join("app.bin")})).is_ok(), "{cmd}");
        }
        // The file such a tool opens is still checked, and so is a program path elsewhere.
        assert!(r.check_call("native_rizin_command_run", &json!({"command": "iI", "path": d.outside.join("secret.txt")})).is_err());
        assert!(r.check_call("runtime_walkthrough_record", &json!({"command": d.outside.join("x.exe")})).is_err());
    }

    #[test]
    fn a_new_project_goes_in_a_write_root_when_settings_point_elsewhere() {
        let d = dirs();
        let r = roots(&d);
        let filled = r.with_defaults("rebuild_start", json!({"request": "x"}), &d.outside);
        assert!(r.check_call("rebuild_start", &filled).is_ok());
        assert!(r.may_write(Path::new(filled["projects_dir"].as_str().unwrap())));
        // The person's choice and a projects folder already inside a write root are kept.
        assert_eq!(r.with_defaults("rebuild_start", json!({"project": "p"}), &d.outside), json!({"project": "p"}));
        assert_eq!(r.with_defaults("rebuild_start", json!({}), &d.write), json!({}));
    }

    #[test]
    fn what_a_tool_extracted_to_the_temp_folder_may_be_read_next() {
        let d = dirs();
        let r = roots(&d);
        let made = std::env::temp_dir().join(format!("craft-anything-extract-roots-{}", std::process::id()));
        let other = std::env::temp_dir().join(format!("someone-else-{}", std::process::id()));
        for dir in [&made, &other] {
            std::fs::create_dir_all(dir).unwrap();
            std::fs::write(dir.join("AndroidManifest.xml"), b"x").unwrap();
        }
        let file = made.join("AndroidManifest.xml");
        assert!(r.check_call("core_target_open", &json!({"path": file})).is_err(), "not before the tool made it");
        // A path the tool only echoes (not an output) and a temp folder that isn't ours are ignored.
        r.note_outputs(&json!({"path": made, "output_directory": other}));
        assert!(r.check_call("core_target_open", &json!({"path": file})).is_err());
        assert!(r.check_call("core_target_open", &json!({"path": other.join("AndroidManifest.xml")})).is_err());
        r.note_outputs(&json!({"output_directory": made, "files_written": 1}));
        assert!(r.check_call("core_target_open", &json!({"path": file})).is_ok());
        // Reading it is all: it is no write root.
        assert!(r.check_call("game_pak_extract", &json!({"output": made.join("more")})).is_err());
        for dir in [&made, &other] {
            std::fs::remove_dir_all(dir).unwrap();
        }
    }

    #[test]
    fn a_path_inside_a_lab_computer_is_not_a_path_here() {
        let d = dirs();
        let r = roots(&d);
        let checks = json!({"id": "lab_1", "name": "t", "checks": [{"kind": "file_exists", "path": "/home/lab/out.txt"}]});
        assert!(r.check_call("lab_task_check", &checks).is_ok());
        // The same path given to a tool that reads this computer is still checked.
        assert!(r.check_call("core_target_open", &json!({"path": d.outside.join("secret.txt")})).is_err());
    }

    #[test]
    fn a_relative_path_is_judged_where_it_resolves() {
        let d = dirs();
        let r = roots(&d);
        // The test runs in the crate folder, outside every root.
        assert!(r.check_call("core_target_open", &json!({"path": "Cargo.toml"})).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn a_link_out_of_a_root_is_followed() {
        let d = dirs();
        let r = roots(&d);
        std::os::unix::fs::symlink(&d.outside, d.read.join("link")).unwrap();
        assert!(r.check_call("core_target_open", &json!({"path": d.read.join("link/secret.txt")})).is_err());
    }
}
