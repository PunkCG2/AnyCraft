//! The build lab's saved state: what is open, what was done to it, checkpoints, tasks and the
//! person's recorded consent.
//!
//! One JSON file per computer, in the lab folder (`<local data>/craft-anything/lab/<id>/`), so a
//! later call, even from another process (each CLI call is one), finds the same computer. The
//! file holds handles of secrets and the paths of their files, never their values. The runtime
//! comes from the session (tests put a fake there) or is found by trying `docker`, then
//! `wsl.exe -e docker`.

use craft_anything_engines::lab::checks::{Check, CheckResult, Overall};
use craft_anything_engines::lab::docker::DockerRuntime;
use craft_anything_engines::lab::image::ImageSpec;
use craft_anything_engines::lab::{BuildRuntime, Cancel};
use craft_anything_evidence::{ErrorCode, ToolError, sha256_hex};
use craft_anything_platform::fs::write_atomic_private;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::tool::Ctx;

/// Most computers open at once.
pub const MAX_OPEN: usize = 3;
/// Most action records kept per computer (older ones are counted, not kept).
pub const MAX_ACTIONS: usize = 2000;

/// A runtime and lab folder chosen by whoever embeds the engine (tests, an app with its own
/// folder). Without one the lab finds Docker and uses the user's local data folder.
pub struct LabSetup {
    pub runtime: Arc<dyn BuildRuntime>,
    pub dir: PathBuf,
}

struct Detected(Arc<dyn BuildRuntime>);

/// A runtime, the lab folder and the call's cancel.
pub struct Lab {
    pub rt: Arc<dyn BuildRuntime>,
    pub dir: PathBuf,
    pub cancel: Cancel,
}

pub fn cancel_of(ctx: &Ctx<'_>) -> Cancel {
    let c = ctx.cancel.clone();
    Arc::new(move || c.is_cancelled())
}

fn default_dir() -> PathBuf {
    dirs::data_local_dir().unwrap_or_else(std::env::temp_dir).join("craft-anything").join("lab")
}

/// The lab for this call, finding Docker the first time.
pub fn lab(ctx: &mut Ctx<'_>) -> Result<Lab, ToolError> {
    let cancel = cancel_of(ctx);
    if let Some(s) = ctx.session.ext.get::<LabSetup>() {
        return Ok(Lab { rt: s.runtime.clone(), dir: s.dir.clone(), cancel });
    }
    if let Some(d) = ctx.session.ext.get::<Detected>() {
        return Ok(Lab { rt: d.0.clone(), dir: default_dir(), cancel });
    }
    match DockerRuntime::detect(&cancel) {
        Ok((rt, _)) => {
            let rt: Arc<dyn BuildRuntime> = Arc::new(rt);
            ctx.session.ext.insert(Arc::new(Detected(rt.clone())));
            Ok(Lab { rt, dir: default_dir(), cancel })
        }
        Err(u) => {
            Err(ToolError::new(ErrorCode::EngineMissing, format!("No container runtime is reachable ({}).", u.tried.join("; "))).with_remediation(u.install))
        }
    }
}

static COUNTER: AtomicU64 = AtomicU64::new(0);

pub fn new_id() -> String {
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
    let h = sha256_hex(format!("lab:{}:{nanos}:{n}", std::process::id()).as_bytes());
    format!("lab_{}", h.get(..24).unwrap_or(&h))
}

pub fn valid_id(id: &str) -> bool {
    id.strip_prefix("lab_").is_some_and(|h| h.len() == 24 && h.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()))
}

/// One thing done to a computer. Typed secrets appear only by handle.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActionRecord {
    pub seq: u64,
    pub at_secs: u64,
    pub action: String,
    pub detail: Value,
    pub outcome: String,
}

/// A changed file at a checkpoint.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FileFact {
    pub path: String,
    /// `A` added, `C` changed, `D` deleted.
    pub change: char,
    pub size: Option<u64>,
    pub sha256: Option<String>,
    pub rank: u32,
    pub class: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Checkpoint {
    pub name: String,
    pub at_secs: u64,
    /// What the changes are measured from: the image the computer started from, or the seed
    /// after a reset.
    pub baseline: String,
    pub files: Vec<FileFact>,
    /// The checkpoint's file contents are saved on this computer (the seed checkpoint's are).
    pub content_saved: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CaptureState {
    pub started_secs: u64,
    pub base: Vec<FileFact>,
    pub relaunched: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Consent {
    pub id: String,
    /// `licence` or `sign_in_seed`.
    pub kind: String,
    /// What the person said, in their own words.
    pub words: String,
    pub scope: String,
    pub at_secs: u64,
    pub at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Task {
    pub name: String,
    pub description: String,
    pub checks: Vec<Check>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StageRecord {
    pub at_secs: u64,
    pub overall: Overall,
    pub results: Vec<CheckResult>,
    pub ok: bool,
    pub why: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Computer {
    pub id: String,
    pub container: String,
    pub generation: u32,
    pub image_tag: String,
    pub seed_tag: String,
    pub spec: ImageSpec,
    pub launch: Vec<String>,
    pub allow_network: bool,
    pub open: bool,
    pub created_secs: u64,
    pub baseline: String,
    pub next_seq: u64,
    pub actions_dropped: u64,
    pub actions: Vec<ActionRecord>,
    pub checkpoints: Vec<Checkpoint>,
    pub capture: Option<CaptureState>,
    pub consents: Vec<Consent>,
    /// Secret handle to the file its value is read from (never the value).
    pub secret_handles: BTreeMap<String, String>,
    pub tasks: BTreeMap<String, Task>,
    /// Task, then stage id, to what was found.
    pub witness: BTreeMap<String, BTreeMap<String, StageRecord>>,
    pub shots: u64,
}

impl Computer {
    pub fn container_name(id: &str, generation: u32) -> String {
        format!("craft-lab-{}-{generation}", id.trim_start_matches("lab_"))
    }

    pub fn seed_tag_for(id: &str) -> String {
        format!("{}:{}", craft_anything_engines::lab::SEED_REPO, id.trim_start_matches("lab_"))
    }

    /// Log an action; returns its sequence number.
    pub fn log(&mut self, action: &str, detail: Value, outcome: &str) -> u64 {
        let seq = self.next_seq;
        self.next_seq += 1;
        self.actions.push(ActionRecord { seq, at_secs: crate::journal::now_utc().0, action: action.into(), detail, outcome: outcome.into() });
        if self.actions.len() > MAX_ACTIONS {
            let drop = self.actions.len() - MAX_ACTIONS;
            self.actions.drain(..drop);
            self.actions_dropped += drop as u64;
        }
        seq
    }
}

pub fn computer_dir(lab: &Lab, id: &str) -> Result<PathBuf, ToolError> {
    if !valid_id(id) {
        return Err(ToolError::invalid(format!("{id:?} is not a lab computer id")).with_remediation("Use the id lab_computer_start returned."));
    }
    Ok(lab.dir.join(id))
}

pub fn load(lab: &Lab, id: &str) -> Result<Computer, ToolError> {
    let file = computer_dir(lab, id)?.join("computer.json");
    let bytes = craft_anything_platform::fs::read_file_capped(&file, 64 * 1024 * 1024).map_err(|e| {
        if e.code == ErrorCode::NotFound {
            ToolError::new(ErrorCode::NotFound, format!("No lab computer {id}.")).with_remediation("Start one with lab_computer_start.")
        } else {
            e
        }
    })?;
    serde_json::from_slice(&bytes).map_err(|e| ToolError::new(ErrorCode::GarbledOutput, format!("the saved state of {id} is unreadable: {e}")))
}

pub fn save(lab: &Lab, c: &Computer) -> Result<(), ToolError> {
    let dir = computer_dir(lab, &c.id)?;
    std::fs::create_dir_all(&dir).map_err(|e| ToolError::io(dir.display(), e))?;
    let bytes = serde_json::to_vec_pretty(c).map_err(|e| ToolError::internal(e.to_string()))?;
    write_atomic_private(&dir.join("computer.json"), &bytes)
}

/// A computer that must be open.
pub fn load_open(lab: &Lab, id: &str) -> Result<Computer, ToolError> {
    let c = load(lab, id)?;
    if !c.open {
        return Err(ToolError::new(ErrorCode::NotFound, format!("{id} is closed.")).with_remediation("Start a new computer with lab_computer_start."));
    }
    Ok(c)
}

/// Ids of the computers saved in the lab folder that are open.
pub fn open_ids(lab: &Lab) -> Vec<String> {
    let Ok(rd) = std::fs::read_dir(&lab.dir) else { return Vec::new() };
    let mut ids: Vec<String> = rd
        .filter_map(Result::ok)
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|n| valid_id(n))
        .filter(|n| load(&Lab { rt: lab.rt.clone(), dir: lab.dir.clone(), cancel: lab.cancel.clone() }, n).is_ok_and(|c| c.open))
        .collect();
    ids.sort();
    ids
}

/// Save a screenshot PNG in the computer's folder; returns its path.
pub fn save_shot(lab: &Lab, c: &mut Computer, png: &[u8]) -> Result<PathBuf, ToolError> {
    let dir = computer_dir(lab, &c.id)?.join("shots");
    std::fs::create_dir_all(&dir).map_err(|e| ToolError::io(dir.display(), e))?;
    c.shots += 1;
    let file = dir.join(format!("{:05}.png", c.shots));
    craft_anything_platform::fs::write_atomic(&file, png)?;
    // Keep the last 200.
    if c.shots > 200 {
        let _ = std::fs::remove_file(dir.join(format!("{:05}.png", c.shots - 200)));
    }
    Ok(file)
}

/// Rank and class of a changed path: user settings and data first, caches and logs last.
pub fn classify(path: &str) -> (u32, &'static str) {
    let lower = path.to_ascii_lowercase();
    let name = lower.rsplit('/').next().unwrap_or("");
    const SIGN_IN: [&str; 11] = ["cookies", "login data", "token", "credential", "keyring", "secrets", "password", "oauth", "id_rsa", ".netrc", "auth.json"];
    if SIGN_IN.iter().any(|k| name.contains(k)) || lower.contains("/.ssh/") || lower.contains("/.gnupg/") {
        return (80, "sign_in");
    }
    let noise_prefix = [
        "/proc/",
        "/sys/",
        "/dev/",
        "/run/",
        "/tmp/",
        "/var/cache/",
        "/var/log/",
        "/var/lib/apt/",
        "/var/lib/dpkg/",
        "/home/lab/.cache/",
        "/usr/sbin/docker-init",
    ];
    if noise_prefix.iter().any(|p| lower.starts_with(p))
        || name.ends_with(".log")
        || name.ends_with(".tmp")
        || name.ends_with(".lock")
        || matches!(name, ".xauthority" | ".xsession-errors" | ".iceauthority" | ".bash_history")
        || lower.contains("/cache/")
    {
        return (5, "noise");
    }
    if lower.starts_with("/home/lab/.config/") || lower.starts_with("/home/lab/.local/share/") {
        return (100, "user_config");
    }
    if lower.starts_with("/home/lab/.") {
        return (95, "user_config");
    }
    if lower.starts_with("/home/lab/") {
        return (90, "user_data");
    }
    if lower.starts_with("/etc/") {
        return (40, "system_config");
    }
    if lower.starts_with("/opt/app/") {
        return (30, "app");
    }
    if lower.starts_with("/usr/") || lower.starts_with("/var/lib/") {
        return (20, "system");
    }
    (10, "other")
}

/// Most changed files hashed per snapshot.
pub const MAX_FACTS: usize = 400;

/// The computer's changed regular files with size and hash, ranked (best first), and how many
/// folders and over-the-limit entries were left out.
pub fn snapshot(lab: &Lab, container: &str) -> Result<(Vec<FileFact>, usize, usize), ToolError> {
    let changes = lab.rt.diff(container, &lab.cancel)?;
    let mut ranked: Vec<(u32, &'static str, &craft_anything_engines::lab::FsChange)> = changes
        .iter()
        .map(|c| {
            let (r, k) = classify(&c.path);
            (r, k, c)
        })
        .collect();
    ranked.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.2.path.cmp(&b.2.path)));
    let skipped = ranked.len().saturating_sub(MAX_FACTS);
    ranked.truncate(MAX_FACTS);
    let to_hash: Vec<String> = ranked
        .iter()
        .filter(|(_, _, c)| c.kind != 'D' && craft_anything_engines::lab::safe_container_path(&c.path) && !c.path.contains('\n'))
        .map(|(_, _, c)| c.path.clone())
        .collect();
    let hashes = lab.rt.hash_files(container, &to_hash, &lab.cancel)?;
    let by_path: BTreeMap<&str, Option<&craft_anything_engines::lab::FileHash>> =
        to_hash.iter().map(String::as_str).zip(hashes.iter().map(Option::as_ref)).collect();
    let mut facts = Vec::new();
    let mut dirs = 0usize;
    for (rank, class, c) in ranked {
        if c.kind == 'D' {
            facts.push(FileFact { path: c.path.clone(), change: 'D', size: None, sha256: None, rank, class: class.into() });
            continue;
        }
        match by_path.get(c.path.as_str()) {
            Some(Some(h)) => {
                facts.push(FileFact { path: c.path.clone(), change: c.kind, size: Some(h.size), sha256: Some(h.sha256.clone()), rank, class: class.into() })
            }
            _ => dirs += 1,
        }
    }
    Ok((facts, dirs, skipped))
}
