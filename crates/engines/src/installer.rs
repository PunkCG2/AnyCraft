//! The engine installer: the one place that downloads, verifies, unpacks, checks and records an
//! engine, for the app's first-run screen, the CLI (`engines install`), the MCP tool
//! (`engines_install`) and an on-demand install after a tool found an engine missing.
//!
//! ```text
//! let selection = Selection::profile("android");            // or ::engine("tshark"), ::all()
//! let options = Options::new(store).accept_terms(true);     // terms are never accepted by default
//! let report = installer::install(&selection, &options, &|p| show(p))?;
//! ```
//!
//! What it promises:
//! - every download is checked against its pinned SHA-256 before anything is unpacked; a file
//!   that doesn't match is deleted and refused. A failed or cut-off download is tried again, then
//!   from the mirrors the recipe lists, and continues where it left off when the server can
//!   resume (HTTP `Range`);
//! - an engine is built in a stage folder, checked (files, and the program run where the recipe
//!   says), and only then swapped into `<store>/<id>`, so a failure or a cancel leaves the old
//!   engine or none, never half of one;
//! - the engine's licence text is kept in its folder, and a marker (`.craft-anything-pin`) records
//!   which pinned version is there, so installing again is skipped until a pin changes;
//! - engines with terms (adb: Google's Android SDK terms) are not downloaded unless the caller
//!   says the person accepted them ([`Options::accept_terms`]).
//!
//! A [`Progress`] reaches the callback for each phase of each engine: downloading, verifying,
//! extracting and checking, with bytes done and total where they are known. Cancel with
//! [`Options::cancel`]; it is checked between chunks and between files.

use crate::install::{self, MemberFilter};
use crate::recipes::{self, Dest, Kind, Mode, Need, Recipe, Step, Terms};
use crate::table::{ArchiveFormat, ExternalEngine, Install};
use craft_anything_evidence::{ErrorCode, ToolError};
use craft_anything_platform::process::{Cancel, Process};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// The file in an engine's folder that says which pinned version is installed.
pub const MARKER: &str = ".craft-anything-pin";
/// Largest single download we accept.
pub const MAX_DOWNLOAD_BYTES: u64 = 1 << 30;
/// How often one URL is tried before the next mirror.
const ATTEMPTS_PER_URL: u32 = 2;
/// Where downloads and stages live, inside the engine store.
const WORK_DIR: &str = ".install";
/// The lock file one install holds in the store (beside `.install`, which is cleared).
const LOCK_FILE: &str = ".install.lock";
/// The most a download without a pinned size (a licence text) may be.
const MAX_UNSIZED_BYTES: u64 = 16 << 20;

/// Every engine that can be installed somewhere, in the order `all` installs them: Java and Ghidra
/// first (the Android decompilers run on that Java), then the rest.
const ALL_ORDER: &[&str] =
    &["java", "ghidra", "adb", "jadx", "apktool", "vineflower", "rizin", "tshark", "yara", "rtl433", "mitmdump", "gdb", "objdump", "unblob", "ilspy"];

// ---- what a caller asks for and gets back -----------------------------------------------------

/// What to install: engines by id, profiles by id (`essential`, `deep`, `android`, `firmware`,
/// `network`, `debug`), or all of them (everything installable on this computer).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Selection {
    pub engines: Vec<String>,
    pub profiles: Vec<String>,
    pub all: bool,
    /// Engines left out of what the rest names (`all` but these).
    pub skip: Vec<String>,
}

impl Selection {
    pub fn engine(id: impl Into<String>) -> Self {
        Selection { engines: vec![id.into()], ..Selection::default() }
    }

    pub fn profile(id: impl Into<String>) -> Self {
        Selection { profiles: vec![id.into()], ..Selection::default() }
    }

    pub fn all() -> Self {
        Selection { all: true, ..Selection::default() }
    }
}

/// How to install.
#[derive(Clone)]
pub struct Options {
    /// The engine store (`<data>/engines`).
    pub store: PathBuf,
    /// The person read and accepted the terms of the engines that have some ([`terms_needed`]).
    /// Never on by default.
    pub accept_terms: bool,
    /// Install again even when the pinned version is already there.
    pub force: bool,
    /// Stops the install when it returns true (checked between chunks and files).
    pub cancel: Option<Cancel>,
    /// Make Ghidra's launch settings independent of where the folder is (a portable install). `None`:
    /// yes when `store` is a portable install's own engine folder.
    pub relocatable: Option<bool>,
    /// The Ghidra folder set in Settings, which a copy of this release in it is used from.
    pub ghidra_install_dir: Option<PathBuf>,
    /// The Java folder set for Ghidra in Settings.
    pub java_home: Option<PathBuf>,
}

impl Options {
    pub fn new(store: impl Into<PathBuf>) -> Self {
        Options { store: store.into(), accept_terms: false, force: false, cancel: None, relocatable: None, ghidra_install_dir: None, java_home: None }
    }

    pub fn accept_terms(mut self, yes: bool) -> Self {
        self.accept_terms = yes;
        self
    }

    pub fn force(mut self, yes: bool) -> Self {
        self.force = yes;
        self
    }

    pub fn cancel(mut self, cancel: Cancel) -> Self {
        self.cancel = Some(cancel);
        self
    }
}

/// The phase an engine's install is in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    Downloading,
    /// Hashing a finished download against its pinned SHA-256.
    Verifying,
    Extracting,
    /// Checking the stage (files, and running the program) before it replaces anything.
    Checking,
}

/// A progress report.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Progress {
    pub engine: String,
    /// This engine's place in the request (from 0) and how many engines it has: with the bytes
    /// below, enough for an overall bar.
    pub index: usize,
    pub count: usize,
    pub phase: Phase,
    /// Bytes done of the current file while downloading and verifying; files done while extracting.
    pub done: u64,
    pub total: Option<u64>,
    /// What is being worked on, in plain words (a file name, a step).
    pub what: String,
}

/// How one engine's install ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Installed,
    /// The pinned version was already there (or the Ghidra already on this computer was used).
    AlreadyInstalled,
    /// The engine has terms the person hasn't accepted, so nothing was downloaded.
    TermsNotAccepted,
    /// Craft Anything can't install it on this computer (no pinned download for it here).
    Unsupported,
    /// Something it needs isn't there (a .NET runtime, unblob's own program).
    MissingPrerequisite,
    Failed,
    Cancelled,
}

impl Status {
    /// Whether the engine can be used after this.
    pub fn is_ready(self) -> bool {
        matches!(self, Status::Installed | Status::AlreadyInstalled)
    }
}

/// The result for one engine.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct EngineResult {
    pub engine: String,
    pub status: Status,
    /// Named by id in the selection (rather than reached through a profile or `all`).
    pub explicit: bool,
    pub version: Option<String>,
    /// What happened or what to do, in plain words.
    pub message: Option<String>,
    pub error: Option<ToolError>,
    /// The terms to show, when `status` is [`Status::TermsNotAccepted`].
    pub terms: Option<Terms>,
    pub install_dir: Option<PathBuf>,
    /// The program, now found in the store.
    pub located: Option<PathBuf>,
    /// Bytes downloaded for it in this run (a file another engine already fetched counts once).
    pub downloaded_bytes: u64,
    pub seconds: f64,
}

/// What an install did, engine by engine.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct InstallReport {
    pub results: Vec<EngineResult>,
    /// Everything asked for is installed or was already (no failure, no refusal of an engine
    /// named by id).
    pub ok: bool,
    /// Engines a profile or `all` reached that were left out (terms not accepted, not available
    /// here, something they need missing): `ok` stays true, but they are not installed.
    pub skipped: Vec<String>,
    pub cancelled: bool,
    pub seconds: f64,
}

impl InstallReport {
    fn finish(results: Vec<EngineResult>, started: Instant) -> Self {
        let cancelled = results.iter().any(|r| r.status == Status::Cancelled);
        let ok = results.iter().all(|r| match r.status {
            Status::Installed | Status::AlreadyInstalled => true,
            Status::Failed | Status::Cancelled => false,
            Status::TermsNotAccepted | Status::Unsupported | Status::MissingPrerequisite => !r.explicit,
        });
        let skipped = results
            .iter()
            .filter(|r| !r.explicit && matches!(r.status, Status::TermsNotAccepted | Status::Unsupported | Status::MissingPrerequisite))
            .map(|r| r.engine.clone())
            .collect();
        InstallReport { results, ok, skipped, cancelled, seconds: started.elapsed().as_secs_f64() }
    }

    /// The result for an engine.
    pub fn get(&self, engine: &str) -> Option<&EngineResult> {
        self.results.iter().find(|r| r.engine == engine)
    }
}

/// What the catalog says about one engine on this computer.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct EngineInfo {
    pub id: String,
    pub name: String,
    pub needed_for: String,
    /// Craft Anything can install it here.
    pub installable: bool,
    /// Already in the engine store: installed here, or put there another way (see `managed`).
    pub installed: bool,
    /// Craft Anything installed this release here (its marker matches). False for a copy found in
    /// the store without a marker, such as a portable copy that came with its engines: it is
    /// used and not downloaded again, but where its files came from wasn't checked.
    pub managed: bool,
    pub version: Option<String>,
    pub licence: Option<String>,
    /// About how much is downloaded, and how much disk the installed engine takes.
    pub download_bytes: u64,
    pub installed_bytes: u64,
    /// Terms to accept first (adb).
    pub terms: Option<Terms>,
}

/// A profile and what installing it takes.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ProfileInfo {
    pub id: String,
    pub title: String,
    pub summary: String,
    /// The engines in it that can be installed here.
    pub engines: Vec<String>,
    /// Engines of the profile that can't be installed here.
    pub unavailable: Vec<String>,
    /// Download and disk for the whole profile, and the download still to do (what isn't in the store).
    pub download_bytes: u64,
    pub installed_bytes: u64,
    pub to_download_bytes: u64,
    pub terms: Vec<Terms>,
    /// Every installable engine of it is in the store.
    pub installed: bool,
}

/// Engines and profiles with their sizes, for a first-run screen or `engines_profiles_list`.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Catalog {
    pub engines: Vec<EngineInfo>,
    pub profiles: Vec<ProfileInfo>,
}

// ---- the environment an install runs in (production values; tests bring their own) -------------

pub(crate) struct Env {
    pub recipes: &'static [Recipe],
    pub os: &'static str,
    pub arch: &'static str,
    pub agent: ureq::Agent,
    pub attempts: u32,
    pub retry_delay: Duration,
}

impl Env {
    pub fn production() -> Self {
        Env {
            recipes: recipes::RECIPES,
            os: std::env::consts::OS,
            arch: std::env::consts::ARCH,
            agent: install::download_config().build().new_agent(),
            attempts: ATTEMPTS_PER_URL,
            retry_delay: Duration::from_secs(1),
        }
    }

    fn recipe(&self, engine: &str) -> Option<&'static Recipe> {
        recipes::recipe_in(self.recipes, engine, self.os, self.arch)
    }
}

// ---- catalog and expansion -----------------------------------------------------------------------

/// Every engine that can be installed on this computer, in the order `all` installs them.
pub fn installable_ids() -> Vec<&'static str> {
    installable_in(&Env::production())
}

fn installable_in(env: &Env) -> Vec<&'static str> {
    let mut ids: Vec<&'static str> = ALL_ORDER.iter().copied().filter(|id| env.recipe(id).is_some()).collect();
    // Anything with a recipe that isn't in the fixed order goes last, so adding one can't hide it.
    for r in env.recipes {
        if env.recipe(r.engine).is_some() && !ids.contains(&r.engine) {
            ids.push(r.engine);
        }
    }
    ids
}

/// Engines that run on Java, and so can't run where there is none.
const RUN_ON_JAVA: &[&str] = &["jadx", "apktool", "vineflower"];

/// What an install of `selection` into `store` installs: [`expand`], with the Java runtime first
/// when an engine that runs on Java is named and no Java is set (`java_home`) or found (the store,
/// PATH, the usual install folders). Ask a person about this list, not about [`expand`]'s.
pub fn expand_with_needs(selection: &Selection, store: &Path, java_home: Option<&Path>) -> Result<Vec<&'static str>, ToolError> {
    let env = Env::production();
    let ids = expand_in(&env, selection)?;
    Ok(with_java(ids, installable_in(&env).contains(&"java"), || java_home.is_some() || crate::locate("java", &crate::Unset, store).is_some()))
}

/// `ids` with Java put first when one of them runs on it and `has_java` says there is none.
fn with_java(mut ids: Vec<&'static str>, java_installable: bool, has_java: impl FnOnce() -> bool) -> Vec<&'static str> {
    if java_installable && !ids.contains(&"java") && ids.iter().any(|id| RUN_ON_JAVA.contains(id)) && !has_java() {
        ids.insert(0, "java");
    }
    ids
}

/// The engines a selection names, once each, in install order. An unknown engine or profile is a
/// `BadInput` error naming what exists.
pub fn expand(selection: &Selection) -> Result<Vec<&'static str>, ToolError> {
    expand_in(&Env::production(), selection)
}

fn expand_in(env: &Env, selection: &Selection) -> Result<Vec<&'static str>, ToolError> {
    let mut ids: Vec<&'static str> = Vec::new();
    let mut push = |id: &'static str| {
        if !ids.contains(&id) {
            ids.push(id);
        }
    };
    for p in &selection.profiles {
        let p = p.trim().to_ascii_lowercase();
        if p == recipes::ALL_PROFILE {
            installable_in(env).into_iter().for_each(&mut push);
        } else if let Some(profile) = recipes::profile(&p) {
            profile.engines.iter().copied().for_each(&mut push);
        } else {
            let known: Vec<&str> = recipes::PROFILES.iter().map(|p| p.id).chain([recipes::ALL_PROFILE]).collect();
            return Err(ToolError::invalid(format!("There is no profile called {p:?}.")).with_remediation(format!("Profiles: {}.", known.join(", "))));
        }
    }
    if selection.all {
        installable_in(env).into_iter().for_each(&mut push);
    }
    for e in &selection.engines {
        let e = e.trim().to_ascii_lowercase();
        match crate::engine(&e) {
            Some(engine) => push(engine.id),
            None => {
                let known: Vec<&str> = installable_in(env);
                return Err(ToolError::invalid(format!("There is no engine called {e:?}."))
                    .with_remediation(format!("Engines that can be installed here: {}.", known.join(", "))));
            }
        }
    }
    for s in &selection.skip {
        let s = s.trim().to_ascii_lowercase();
        let Some(engine) = crate::engine(&s) else {
            return Err(ToolError::invalid(format!("There is no engine called {s:?} to leave out."))
                .with_remediation(format!("Engines that can be installed here: {}.", installable_in(env).join(", "))));
        };
        ids.retain(|id| *id != engine.id);
    }
    if ids.is_empty() {
        return Err(ToolError::invalid("Name an engine, a profile or all.").with_remediation("For example profile \"essential\", or engine \"tshark\"."));
    }
    Ok(ids)
}

/// The terms of the engines in a selection that have some, so they can be shown before asking.
pub fn terms_needed(selection: &Selection) -> Result<Vec<(&'static str, Terms)>, ToolError> {
    let env = Env::production();
    Ok(expand_in(&env, selection)?.into_iter().filter_map(|id| Some((id, env.recipe(id)?.terms?))).collect())
}

/// Engines and profiles with sizes for the engine store `store`.
pub fn catalog(store: &Path) -> Catalog {
    catalog_in(&Env::production(), store)
}

/// How the store holds an engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InStore {
    Absent,
    /// Its program is there and its folder has no marker: put there without the installer (a
    /// portable copy that came with its engines, a folder copied by hand). It is used as it is.
    Unmarked,
    /// This recipe's install: the marker matches and its files are there.
    Installed,
}

/// Whether the store holds this recipe's install. A folder with a marker must match it: a marker
/// for another release is an older install of ours, offered again, and one whose files are gone
/// is not this install any more (unblob.exe comes in the zip; its extractors do not).
fn in_store_as(engine: &'static ExternalEngine, recipe: &Recipe, store: &Path) -> InStore {
    if crate::in_store(engine.id, store).is_none() {
        return InStore::Absent;
    }
    if recipe.kind == Kind::Guided {
        return InStore::Installed;
    }
    let folder = store.join(engine.store_folder());
    if !folder.join(MARKER).exists() {
        return InStore::Unmarked;
    }
    if Plan::new(engine, recipe).is_ok_and(|plan| plan.is_current(recipe, &folder, &plan.pin_id(recipe))) { InStore::Installed } else { InStore::Absent }
}

fn catalog_in(env: &Env, store: &Path) -> Catalog {
    let info = |engine: &'static ExternalEngine| {
        let recipe = env.recipe(engine.id);
        let held = recipe.map_or(InStore::Absent, |r| in_store_as(engine, r, store));
        EngineInfo {
            id: engine.id.to_string(),
            name: engine.name.to_string(),
            needed_for: engine.needed_for.to_string(),
            installable: recipe.is_some(),
            installed: held != InStore::Absent,
            managed: held == InStore::Installed,
            version: recipe.map(|r| r.version.to_string()),
            licence: recipe.map(|r| r.licence.to_string()),
            download_bytes: recipe.map_or(0, |r| r.download_bytes(env.os, env.arch)),
            installed_bytes: recipe.map_or(0, |r| r.installed_bytes),
            terms: recipe.and_then(|r| r.terms),
        }
    };
    let engines: Vec<EngineInfo> = installable_in(env).into_iter().filter_map(crate::engine).map(info).collect();
    let by_id: HashMap<&str, &EngineInfo> = engines.iter().map(|e| (e.id.as_str(), e)).collect();
    let mut profiles: Vec<ProfileInfo> = recipes::PROFILES.iter().map(|p| profile_info(p.id, p.title, p.summary, p.engines, &by_id)).collect();
    let every: Vec<&'static str> = installable_in(env);
    profiles.push(profile_info(recipes::ALL_PROFILE, "Everything", "Every engine Craft Anything can install on this computer.", &every, &by_id));
    Catalog { engines, profiles }
}

fn profile_info(id: &str, title: &str, summary: &str, members: &[&str], by_id: &HashMap<&str, &EngineInfo>) -> ProfileInfo {
    let here: Vec<&EngineInfo> = members.iter().filter_map(|m| by_id.get(m).copied()).collect();
    ProfileInfo {
        id: id.to_string(),
        title: title.to_string(),
        summary: summary.to_string(),
        engines: here.iter().map(|e| e.id.clone()).collect(),
        unavailable: members.iter().filter(|m| !by_id.contains_key(**m)).map(|m| m.to_string()).collect(),
        download_bytes: here.iter().map(|e| e.download_bytes).sum(),
        installed_bytes: here.iter().map(|e| e.installed_bytes).sum(),
        to_download_bytes: here.iter().filter(|e| !e.installed).map(|e| e.download_bytes).sum(),
        terms: here.iter().filter_map(|e| e.terms).collect(),
        installed: !here.is_empty() && here.iter().all(|e| e.installed),
    }
}

// ---- the install -------------------------------------------------------------------------------

/// Install what `selection` names into `options.store`. An engine that fails does not stop the
/// others (a cancel does); each ends with a result. `Err` only for a request that can't be read.
pub fn install(selection: &Selection, options: &Options, progress: &dyn Fn(&Progress)) -> Result<InstallReport, ToolError> {
    install_in(&Env::production(), selection, options, progress)
}

pub(crate) fn install_in(env: &Env, selection: &Selection, options: &Options, progress: &dyn Fn(&Progress)) -> Result<InstallReport, ToolError> {
    let started = Instant::now();
    let java_installable = installable_in(env).contains(&"java");
    let ids = with_java(expand_in(env, selection)?, java_installable, || {
        options.java_home.is_some() || crate::locate("java", &crate::Unset, &options.store).is_some()
    });
    let explicit: HashSet<String> = selection.engines.iter().map(|e| e.trim().to_ascii_lowercase()).collect();
    let root = options.store.join(WORK_DIR);
    std::fs::create_dir_all(&options.store).map_err(|e| ToolError::io(options.store.display(), e))?;
    // One install at a time per store: a second one (the app and the CLI, or two MCP servers)
    // would clear the first one's stage and append to its partial downloads. The lock is held
    // until `_lock` drops, and the system releases it if the process dies.
    let _lock = lock_store(&options.store)?;
    clear_leftovers(&root);
    let run = Run { env, options, progress, root, fetched: RefCell::new(HashMap::new()) };
    let mut results = Vec::with_capacity(ids.len());
    let mut stopped = false;
    for (index, id) in ids.iter().enumerate() {
        if stopped || options.cancel.as_ref().is_some_and(|c| c()) {
            stopped = true;
            let mut r = EngineResult::new(id, explicit.contains(*id));
            r.status = Status::Cancelled;
            r.message = Some("Not started: the install was cancelled.".into());
            results.push(r);
            continue;
        }
        let mut r = run.install_one(id, index, ids.len(), explicit.contains(*id));
        if r.status == Status::Cancelled {
            stopped = true;
        }
        r.seconds = (r.seconds * 100.0).round() / 100.0;
        results.push(r);
    }
    run.finish();
    Ok(InstallReport::finish(results, started))
}

/// The store's install lock, taken without waiting: `Err` when another install holds it.
fn lock_store(store: &Path) -> Result<std::fs::File, ToolError> {
    let path = store.join(LOCK_FILE);
    let file = craft_anything_platform::fs::open_lock_file(&path, true)?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(std::fs::TryLockError::WouldBlock) => Err(ToolError::new(ErrorCode::FileError, "Another engine install is running into this folder.")
            .with_remediation("Wait for it to finish (or cancel it), then try again.")),
        Err(std::fs::TryLockError::Error(e)) => Err(ToolError::io(path.display(), e)),
    }
}

/// Remove stages and scratch folders a killed install left behind. Finished downloads are removed
/// too (they are checked again anyway); partial ones stay, to be resumed.
fn clear_leftovers(root: &Path) {
    let Ok(entries) = std::fs::read_dir(root) else { return };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.file_name().is_some_and(|n| n == "dl") {
            remove_finished_downloads(&path);
        } else {
            let _ = std::fs::remove_dir_all(&path);
            let _ = std::fs::remove_file(&path);
        }
    }
}

/// Every file in `dl` but the partial downloads, which wait there to be resumed.
fn remove_finished_downloads(dl: &Path) {
    for f in std::fs::read_dir(dl).into_iter().flatten().flatten() {
        if f.path().extension().is_none_or(|e| e != "part") {
            let _ = std::fs::remove_file(f.path());
        }
    }
}

impl EngineResult {
    fn new(id: &str, explicit: bool) -> Self {
        EngineResult {
            engine: id.to_string(),
            status: Status::Failed,
            explicit,
            version: None,
            message: None,
            error: None,
            terms: None,
            install_dir: None,
            located: None,
            downloaded_bytes: 0,
            seconds: 0.0,
        }
    }
}

struct Run<'a> {
    env: &'a Env,
    options: &'a Options,
    progress: &'a dyn Fn(&Progress),
    root: PathBuf,
    /// Verified downloads of this run by SHA-256, so a file two engines share (gdb and objdump)
    /// is fetched once.
    fetched: RefCell<HashMap<String, PathBuf>>,
}

/// What an engine's install ended with, before it becomes a result.
struct Outcome {
    status: Status,
    message: Option<String>,
    terms: Option<Terms>,
    install_dir: Option<PathBuf>,
    located: Option<PathBuf>,
}

impl Outcome {
    fn plain(status: Status, message: impl Into<String>) -> Self {
        Outcome { status, message: Some(message.into()), terms: None, install_dir: None, located: None }
    }
}

/// Tells the caller where an engine is in its install.
struct Emit<'a> {
    progress: &'a dyn Fn(&Progress),
    engine: &'a str,
    index: usize,
    count: usize,
    last: Cell<Option<Instant>>,
}

impl Emit<'_> {
    fn send(&self, phase: Phase, done: u64, total: Option<u64>, what: &str) {
        // A report for every chunk would flood a screen or a protocol; the first and the last of
        // a run always go through.
        let finished = total.is_some_and(|t| done >= t);
        let recent = self.last.get().is_some_and(|t| t.elapsed() < Duration::from_millis(100));
        if recent && !finished && done != 0 {
            return;
        }
        self.last.set(Some(Instant::now()));
        (self.progress)(&Progress { engine: self.engine.to_string(), index: self.index, count: self.count, phase, done, total, what: what.to_string() });
    }
}

impl Run<'_> {
    fn cancelled(&self) -> bool {
        self.options.cancel.as_ref().is_some_and(|c| c())
    }

    fn finish(&self) {
        let dl = self.root.join("dl");
        remove_finished_downloads(&dl);
        // Gone when nothing is left in it (partial downloads wait here for a resume).
        let _ = std::fs::remove_dir(&dl);
        let _ = std::fs::remove_dir(&self.root);
    }

    fn install_one(&self, id: &'static str, index: usize, count: usize, explicit: bool) -> EngineResult {
        let started = Instant::now();
        let mut result = EngineResult::new(id, explicit);
        let emit = Emit { progress: self.progress, engine: id, index, count, last: Cell::new(None) };
        result.version = self.env.recipe(id).map(|r| r.version.to_string());
        let downloaded = Cell::new(0u64);
        match self.install_engine(id, &emit, &downloaded) {
            Ok(o) => {
                result.status = o.status;
                result.message = o.message;
                result.terms = o.terms;
                result.install_dir = o.install_dir;
                result.located = o.located;
            }
            Err(e) if e.code == ErrorCode::Cancelled => {
                result.status = Status::Cancelled;
                result.message = Some("The install was cancelled; nothing was changed.".into());
            }
            Err(e) => {
                result.status = Status::Failed;
                result.message = Some(e.for_people());
                result.error = Some(e);
            }
        }
        result.downloaded_bytes = downloaded.get();
        result.seconds = started.elapsed().as_secs_f64();
        result
    }

    fn install_engine(&self, id: &'static str, emit: &Emit<'_>, downloaded: &Cell<u64>) -> Result<Outcome, ToolError> {
        let Some(engine) = crate::engine(id) else {
            return Ok(Outcome::plain(Status::Unsupported, format!("There is no engine called {id:?}.")));
        };
        let Some(recipe) = self.env.recipe(id) else {
            let how = match engine.install {
                Install::Guided { how, .. } => how.to_string(),
                _ => format!("Install {} by hand, then set its path in Settings → Engines.", engine.name),
            };
            return Ok(Outcome::plain(
                Status::Unsupported,
                format!("{} can't be installed for you on {} ({}). {how}", engine.name, self.env.os, self.env.arch),
            ));
        };
        if recipe.kind == Kind::Guided {
            if let Some(o) = self.refused(recipe) {
                return Ok(o);
            }
            return self.guided(engine, recipe, emit, downloaded);
        }
        let plan = Plan::new(engine, recipe)?;
        let folder = self.options.store.join(engine.store_folder());
        let pin = plan.pin_id(recipe);
        if !self.options.force && plan.is_current(recipe, &folder, &pin) && crate::in_store(id, &self.options.store).is_some() {
            return Ok(Outcome {
                status: Status::AlreadyInstalled,
                message: Some(format!("{} {} is already installed.", engine.name, recipe.version)),
                terms: None,
                install_dir: Some(folder.clone()),
                located: crate::in_store(id, &self.options.store),
            });
        }
        if let Some(o) = self.refused(recipe) {
            return Ok(o);
        }
        if let Some(why) = unmet_need(recipe, &folder, self.options.cancel.as_ref()) {
            return Ok(Outcome::plain(Status::MissingPrerequisite, why));
        }
        self.pipeline(&Job { engine, recipe, plan: &plan, folder: &folder, pin: &pin }, emit, downloaded)
    }

    /// The outcome for an engine whose terms haven't been accepted, if that is the case.
    fn refused(&self, recipe: &Recipe) -> Option<Outcome> {
        let terms = recipe.terms?;
        if self.options.accept_terms {
            return None;
        }
        let mut o = Outcome::plain(
            Status::TermsNotAccepted,
            format!(
                "{} is used under the {}: {}. Nothing was downloaded. Read them, and install again with the terms accepted.",
                recipe.engine, terms.name, terms.url
            ),
        );
        o.terms = Some(terms);
        Some(o)
    }

    // ---- Ghidra and Java: their own setup does the work --------------------------------------

    fn guided(&self, engine: &'static ExternalEngine, recipe: &Recipe, emit: &Emit<'_>, downloaded: &Cell<u64>) -> Result<Outcome, ToolError> {
        use crate::ghidra::get;
        let store = &self.options.store;
        let cancel = self.options.cancel.clone();
        let did_download = Cell::new(false);
        let progress = |what: &str, got: u64, total: Option<u64>| {
            let phase = if what.starts_with("Setting up") { Phase::Extracting } else { Phase::Downloading };
            if phase == Phase::Downloading && got > 0 {
                did_download.set(true);
                downloaded.set(downloaded.get().max(got));
            }
            emit.send(phase, got, total, what);
        };
        let located = match engine.id {
            get::ID => {
                let launcher = get::install(store, self.options.ghidra_install_dir.as_deref(), self.options.java_home.as_deref(), cancel, &progress)?;
                let relocatable = self.options.relocatable.unwrap_or_else(|| crate::bundled_first(store));
                if relocatable && launcher.starts_with(store) {
                    blank_java_override(&launcher)?;
                }
                launcher
            }
            _ => {
                get::install_java(store, cancel, &progress)?;
                crate::in_store("java", store)
                    .ok_or_else(|| ToolError::new(ErrorCode::GarbledOutput, "Java was installed, but no java program was found in it."))?
            }
        };
        let inside = located.starts_with(store);
        let status = if did_download.get() { Status::Installed } else { Status::AlreadyInstalled };
        let message = if inside {
            format!("{} {} is installed.", engine.name, recipe.version)
        } else {
            format!("{} is already on this computer, at {}; it is used as it is.", engine.name, located.display())
        };
        Ok(Outcome { status, message: Some(message), terms: None, install_dir: Some(store.join(engine.store_folder())), located: Some(located) })
    }

    // ---- everything else: download, stage, check, swap ---------------------------------------

    fn pipeline(&self, job: &Job<'_>, emit: &Emit<'_>, downloaded: &Cell<u64>) -> Result<Outcome, ToolError> {
        let Job { engine, recipe, plan, folder, pin } = *job;
        let store = &self.options.store;
        // 1. Everything is downloaded and verified before anything on disk changes.
        let mut files: HashMap<&str, PathBuf> = HashMap::new();
        for dl in plan.downloads.iter().chain(&plan.licences) {
            let (path, bytes) = self.obtain(dl, emit)?;
            downloaded.set(downloaded.get() + bytes);
            files.insert(dl.key.as_str(), path);
        }
        // 2. The stage: built beside the engine, removed whatever happens.
        let unique = format!("{}-{}", engine.id, std::process::id());
        let stage = self.root.join(format!("stage-{unique}"));
        let scratch = self.root.join(format!("scratch-{unique}"));
        let _cleanup = Cleanup(vec![stage.clone(), scratch.clone()]);
        for dir in [&stage, &scratch] {
            let _ = std::fs::remove_dir_all(dir);
        }
        std::fs::create_dir_all(&stage).map_err(|e| ToolError::io(stage.display(), e))?;
        self.build(plan, recipe, &files, &stage, &scratch, emit)?;
        for (dl, l) in plan.licences.iter().zip(recipe.licences) {
            let from = files.get(dl.key.as_str()).ok_or_else(|| ToolError::internal("a licence file wasn't downloaded"))?;
            let to = stage.join(l.to);
            if let Some(parent) = to.parent() {
                std::fs::create_dir_all(parent).map_err(|e| ToolError::io(parent.display(), e))?;
            }
            std::fs::copy(from, &to).map_err(|e| ToolError::io(to.display(), e))?;
        }
        // 3. Checked before it replaces anything.
        self.check(recipe, &stage, emit)?;
        if !matches!(recipe.mode, Mode::Merge(_)) && !stage_has_program(engine, &stage) {
            return Err(ToolError::new(ErrorCode::GarbledOutput, format!("{} was unpacked, but its program isn't in it.", engine.name))
                .with_remediation("Please report this: the download no longer has the layout Craft Anything expects."));
        }
        std::fs::write(stage.join(MARKER), pin).map_err(|e| ToolError::io(stage.display(), e))?;
        if self.cancelled() {
            return Err(ToolError::cancelled());
        }
        // 4. The swap.
        swap_in(&stage, folder, recipe.mode)?;
        Ok(Outcome {
            status: Status::Installed,
            message: Some(format!("{} {} is installed.", engine.name, recipe.version)),
            terms: None,
            install_dir: Some(folder.to_path_buf()),
            located: crate::in_store(engine.id, store),
        })
    }

    /// A verified copy of a download in `<store>/.install/dl`, fetched if this run hasn't already.
    /// Returns its path and the bytes fetched for this call.
    fn obtain(&self, dl: &Dl, emit: &Emit<'_>) -> Result<(PathBuf, u64), ToolError> {
        if let Some(path) = self.fetched.borrow().get(dl.sha256) {
            return Ok((path.clone(), 0));
        }
        let dir = self.root.join("dl");
        std::fs::create_dir_all(&dir).map_err(|e| ToolError::io(dir.display(), e))?;
        let dest = dir.join(format!("{}.{}", dl.sha256, dl.format.extension()));
        let part = dir.join(format!("{}.part", dl.sha256));
        let mut fetched = 0u64;
        let what = dl.urls.first().and_then(|u| u.rsplit('/').next()).unwrap_or("download").to_string();
        let source = Source { urls: &dl.urls, sha256: dl.sha256, size: dl.size };
        fetch_verified(self.env, &source, &part, &dest, self.options.cancel.as_ref(), &mut |phase, done, total, bytes_new| {
            fetched += bytes_new;
            emit.send(phase, done, total.or(dl.size), &what);
        })?;
        // A later engine that shares this file gets it from `fetched` above, counted as 0 bytes.
        self.fetched.borrow_mut().insert(dl.sha256.to_string(), dest.clone());
        Ok((dest, fetched))
    }

    fn build(&self, plan: &Plan, recipe: &Recipe, files: &HashMap<&str, PathBuf>, stage: &Path, scratch: &Path, emit: &Emit<'_>) -> Result<(), ToolError> {
        let default_steps = [Step::Unpack { artifact: "pin", into: Dest::Stage(""), strip: "", include: &[], exclude: &[] }];
        let steps: &[Step] = if recipe.steps.is_empty() { &default_steps } else { recipe.steps };
        let cancel = self.options.cancel.as_ref();
        for step in steps {
            if self.cancelled() {
                return Err(ToolError::cancelled());
            }
            match *step {
                Step::Unpack { artifact, into, strip, include, exclude } => {
                    let dl = plan.download(artifact)?;
                    let file = files.get(artifact).ok_or_else(|| ToolError::internal(format!("{artifact} wasn't downloaded")))?;
                    let dest = match into {
                        Dest::Stage(rel) => stage.join(rel),
                        Dest::Scratch => scratch.join(artifact),
                    };
                    std::fs::create_dir_all(&dest).map_err(|e| ToolError::io(dest.display(), e))?;
                    let strip = if strip.is_empty() { dl.strip } else { Some(strip) };
                    let filter = MemberFilter { include, exclude };
                    emit.send(Phase::Extracting, 0, None, artifact);
                    extract(file, dl.format, &dest, strip, &filter, cancel, &|m| {
                        emit.send(Phase::Extracting, 0, None, &format!("{artifact} {}", m.trim_start_matches("unpacking ").trim()))
                    })?;
                }
                Step::Place { artifact, from, to } => place(&scratch.join(artifact), stage, artifact, from, to)?,
                Step::Prune(patterns) => prune(stage, patterns)?,
                Step::Text { to, text } => {
                    let path = stage.join(to);
                    if let Some(parent) = path.parent() {
                        std::fs::create_dir_all(parent).map_err(|e| ToolError::io(parent.display(), e))?;
                    }
                    std::fs::write(&path, text).map_err(|e| ToolError::io(path.display(), e))?;
                }
            }
        }
        Ok(())
    }

    fn check(&self, recipe: &Recipe, stage: &Path, emit: &Emit<'_>) -> Result<(), ToolError> {
        emit.send(Phase::Checking, 0, None, "the files");
        for f in recipe.check.files.iter().copied().chain(recipe.licences.iter().map(|l| l.to)) {
            if !stage.join(f).exists() {
                return Err(ToolError::new(ErrorCode::GarbledOutput, format!("{} was unpacked, but {f} isn't in it.", recipe.engine))
                    .with_remediation("Please report this: the download no longer has the layout Craft Anything expects."));
            }
        }
        for run in recipe.check.runs {
            if self.cancelled() {
                return Err(ToolError::cancelled());
            }
            emit.send(Phase::Checking, 0, None, &format!("running {}", run.exe));
            run_check(recipe.engine, run, stage, self.options.cancel.as_ref())?;
        }
        Ok(())
    }
}

/// What one engine's install works from.
#[derive(Clone, Copy)]
struct Job<'a> {
    engine: &'static ExternalEngine,
    recipe: &'static Recipe,
    plan: &'a Plan,
    folder: &'a Path,
    pin: &'a str,
}

/// Removes folders when dropped, so an install that returns early (or is cancelled) leaves none.
struct Cleanup(Vec<PathBuf>);

impl Drop for Cleanup {
    fn drop(&mut self) {
        for dir in &self.0 {
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}

// ---- the plan: what to download for a recipe ------------------------------------------------------

struct Dl {
    key: String,
    urls: Vec<String>,
    sha256: &'static str,
    size: Option<u64>,
    format: ArchiveFormat,
    strip: Option<&'static str>,
}

struct Plan {
    downloads: Vec<Dl>,
    licences: Vec<Dl>,
}

impl Plan {
    fn new(engine: &ExternalEngine, recipe: &Recipe) -> Result<Plan, ToolError> {
        let mut downloads: Vec<Dl> = recipe
            .artifacts
            .iter()
            .map(|a| Dl {
                key: a.name.to_string(),
                urls: std::iter::once(a.url).chain(a.mirrors.iter().copied()).map(str::to_string).collect(),
                sha256: a.sha256,
                size: Some(a.size),
                format: a.format,
                strip: None,
            })
            .collect();
        let uses_pin = !matches!(recipe.kind, Kind::Steps) || recipe.steps.iter().any(|s| matches!(s, Step::Unpack { artifact: "pin", .. }));
        if uses_pin {
            let pin = engine.host_pin().or_else(|| engine.pin_for(std::env::consts::OS, std::env::consts::ARCH));
            let pin = pin.ok_or_else(|| ToolError::new(ErrorCode::NotSupported, format!("No pinned download for {} on this computer.", engine.name)))?;
            downloads.push(Dl {
                key: "pin".into(),
                urls: vec![pin.url.to_string()],
                sha256: pin.sha256,
                size: Some(pin.size),
                format: pin.format,
                strip: pin.strip_prefix,
            });
        }
        let licences = recipe
            .licences
            .iter()
            .map(|l| Dl {
                key: format!("licence:{}", l.to),
                urls: vec![l.url.to_string()],
                sha256: l.sha256,
                size: None,
                format: ArchiveFormat::File { name: "licence" },
                strip: None,
            })
            .collect();
        Ok(Plan { downloads, licences })
    }

    fn download(&self, key: &str) -> Result<&Dl, ToolError> {
        self.downloads.iter().find(|d| d.key == key).ok_or_else(|| ToolError::internal(format!("the recipe has no download called {key}")))
    }

    /// The text of the marker: the engine, its version and a digest of the whole recipe and the
    /// pinned hashes, so changing anything about how it is installed installs it again.
    fn pin_id(&self, recipe: &Recipe) -> String {
        let mut h = Sha256::new();
        h.update(format!("{recipe:?}").as_bytes());
        for dl in self.downloads.iter().chain(&self.licences) {
            h.update(dl.sha256.as_bytes());
        }
        let digest = hex::encode(h.finalize());
        format!("{} {} {}", recipe.engine, recipe.version, digest.get(..32).unwrap_or(&digest))
    }

    /// Whether `folder` holds exactly this install: the marker matches and its files are there.
    fn is_current(&self, recipe: &Recipe, folder: &Path, pin: &str) -> bool {
        std::fs::read_to_string(folder.join(MARKER)).is_ok_and(|m| m.trim() == pin)
            && recipe.check.files.iter().chain(recipe.licences.iter().map(|l| &l.to)).all(|f| folder.join(f).exists())
    }
}

// ---- Needs -------------------------------------------------------------------------------------

/// Why an engine can't be installed yet, if something it needs is missing.
fn unmet_need(recipe: &Recipe, folder: &Path, cancel: Option<&Cancel>) -> Option<String> {
    match recipe.needs? {
        Need::File(name) => (!folder.join(name).is_file()).then(|| {
            format!("{name} isn't in {}: its extractors are installed beside it, and it comes with the Craft Anything package, so there is nothing to install here.", folder.display())
        }),
        Need::Dotnet(min) => {
            let mut p = Process::new("dotnet").arg("--list-runtimes").timeout(Duration::from_secs(30));
            if let Some(c) = cancel {
                p = p.cancel(c.clone());
            }
            let found = p.run().ok().filter(|o| o.success).is_some_and(|o| {
                o.stdout_text().lines().any(|l| {
                    l.strip_prefix("Microsoft.NETCore.App ").and_then(|v| v.split('.').next()).and_then(|m| m.parse::<u32>().ok()).is_some_and(|m| m >= min)
                })
            });
            (!found).then(|| {
                format!("{} needs a .NET {min} or newer runtime (and dotnet on PATH). Install it from https://dotnet.microsoft.com/download (for example `winget install Microsoft.DotNet.Runtime.{min}`), then install again.", recipe.engine)
            })
        }
    }
}

// ---- downloading -------------------------------------------------------------------------------

/// What one attempt at a URL ended with.
struct Failed {
    error: ToolError,
    /// Trying the same URL again can help.
    retry: bool,
}

impl From<ToolError> for Failed {
    fn from(error: ToolError) -> Self {
        Failed { error, retry: true }
    }
}

/// Where a pinned file comes from: its addresses (the first, then its mirrors), its SHA-256 and,
/// when pinned, its exact size.
struct Source<'a> {
    urls: &'a [String],
    sha256: &'a str,
    size: Option<u64>,
}

/// Download `source` into `dest`, checked against its SHA-256. The bytes are written to `part` and
/// continue from there when the server can resume. `progress` gets (phase, done, total, bytes that
/// just arrived).
fn fetch_verified(
    env: &Env,
    source: &Source<'_>,
    part: &Path,
    dest: &Path,
    cancel: Option<&Cancel>,
    progress: &mut dyn FnMut(Phase, u64, Option<u64>, u64),
) -> Result<(), ToolError> {
    let sha256 = source.sha256;
    let verify = |progress: &mut dyn FnMut(Phase, u64, Option<u64>, u64)| -> Result<String, ToolError> {
        let len = std::fs::metadata(part).map(|m| m.len()).unwrap_or(0);
        hash_file(part, cancel, &mut |done| progress(Phase::Verifying, done, Some(len), 0))
    };
    let keep = || -> Result<(), ToolError> {
        let _ = std::fs::remove_file(dest);
        std::fs::rename(part, dest).map_err(|e| ToolError::io(dest.display(), e))
    };
    // A partial file that is already whole (cancelled while it was checked, or killed before it
    // was moved) is checked as it is: asking the server for the bytes after its end would get a
    // 416 and throw it away.
    let have = std::fs::metadata(part).map(|m| m.len()).unwrap_or(0);
    if have > 0 && source.size.is_some_and(|s| have >= s) {
        if verify(progress)?.eq_ignore_ascii_case(sha256) {
            return keep();
        }
        let _ = std::fs::remove_file(part);
    }
    let mut last: Option<ToolError> = None;
    let mut mismatch: Option<ToolError> = None;
    let cancelled = || cancel.is_some_and(|c| c());
    let attempts = env.attempts.max(1);
    for url in source.urls {
        let mut attempt = 0;
        while attempt < attempts {
            attempt += 1;
            if cancelled() {
                return Err(ToolError::cancelled());
            }
            match attempt_download(env, url, source.size, part, cancel, progress) {
                Ok(resumed) => {
                    let got = verify(progress)?;
                    if got.eq_ignore_ascii_case(sha256) {
                        return keep();
                    }
                    // Never keep what doesn't match. Bytes added to an old partial file may be the
                    // fault: try that URL again from the start, without counting the resumed try;
                    // a whole download that doesn't match is this source's word against the pin,
                    // so the next mirror gets its turn.
                    let _ = std::fs::remove_file(part);
                    mismatch = Some(install::integrity_error(url, sha256, &got));
                    if !resumed {
                        break;
                    }
                    attempt -= 1;
                }
                Err(f) if f.error.code == ErrorCode::Cancelled => return Err(f.error),
                Err(f) => {
                    let retry = f.retry;
                    last = Some(f.error);
                    if !retry {
                        break;
                    }
                    if attempt < attempts && !pause(env.retry_delay * attempt, cancel) {
                        return Err(ToolError::cancelled());
                    }
                }
            }
        }
    }
    Err(mismatch.or(last).unwrap_or_else(|| ToolError::internal("there was no address to download from")))
}

/// Wait up to `d`, ending early (false) when cancelled.
fn pause(d: Duration, cancel: Option<&Cancel>) -> bool {
    let end = Instant::now() + d;
    while Instant::now() < end {
        if cancel.is_some_and(|c| c()) {
            return false;
        }
        std::thread::sleep(Duration::from_millis(20).min(d));
    }
    true
}

fn hash_file(path: &Path, cancel: Option<&Cancel>, progress: &mut dyn FnMut(u64)) -> Result<String, ToolError> {
    let mut f = std::fs::File::open(path).map_err(|e| ToolError::io(path.display(), e))?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    let mut done = 0u64;
    progress(0);
    loop {
        if cancel.is_some_and(|c| c()) {
            return Err(ToolError::cancelled());
        }
        let n = f.read(&mut buf).map_err(|e| ToolError::io(path.display(), e))?;
        if n == 0 {
            break;
        }
        h.update(buf.get(..n).unwrap_or_default());
        done += n as u64;
        progress(done);
    }
    Ok(hex::encode(h.finalize()))
}

/// One try at one URL: appends to `part` (asking the server to continue from its length when
/// there is one). Returns whether it continued an earlier partial file.
fn attempt_download(
    env: &Env,
    url: &str,
    size: Option<u64>,
    part: &Path,
    cancel: Option<&Cancel>,
    progress: &mut dyn FnMut(Phase, u64, Option<u64>, u64),
) -> Result<bool, Failed> {
    if !url.starts_with("https://") {
        return Err(Failed { error: ToolError::invalid("engine downloads must use https"), retry: false });
    }
    let have = std::fs::metadata(part).map(|m| m.len()).unwrap_or(0);
    let mut request = env.agent.get(url);
    if have > 0 {
        request = request.header("Range", format!("bytes={have}-"));
    }
    let response = request.call().map_err(|e| install::call_error(url, e))?;
    let status = response.status().as_u16();
    let content_length = response.headers().get("content-length").and_then(|v| v.to_str().ok()).and_then(|s| s.parse::<u64>().ok());
    let (start, total) = match status {
        206 => {
            // `bytes <start>-<end>/<total>`: it must continue exactly where our file ends.
            let range = response.headers().get("content-range").and_then(|v| v.to_str().ok()).unwrap_or_default().to_string();
            let from = range.strip_prefix("bytes ").and_then(|r| r.split('-').next()).and_then(|s| s.trim().parse::<u64>().ok());
            if from != Some(have) {
                let _ = std::fs::remove_file(part);
                return Err(Failed {
                    error: ToolError::new(ErrorCode::EngineMissing, format!("The server continued {url} from the wrong place.")),
                    retry: true,
                });
            }
            (have, range.rsplit('/').next().and_then(|t| t.trim().parse::<u64>().ok()).or(content_length.map(|l| l + have)))
        }
        200..=299 => (0, content_length),
        416 => {
            // Our partial file doesn't fit the file any more: start again.
            let _ = std::fs::remove_file(part);
            return Err(Failed { error: install::status_error(status, url), retry: true });
        }
        s => {
            let permanent = matches!(s, 401 | 403 | 404 | 410);
            return Err(Failed { error: install::status_error(s, url), retry: !permanent });
        }
    };
    // A pinned file is never larger than its pin (a server sending more is wrong, and the hash
    // would only say so after all of it arrived); other files are kept to a small size.
    let limit = size.unwrap_or(MAX_UNSIZED_BYTES).min(MAX_DOWNLOAD_BYTES);
    if total.is_some_and(|t| t > limit) {
        let _ = std::fs::remove_file(part);
        return Err(Failed { error: too_large(url, limit), retry: false });
    }
    let mut file = if start > 0 { std::fs::OpenOptions::new().append(true).open(part) } else { std::fs::File::create(part) }
        .map_err(|e| Failed::from(ToolError::io(part.display(), e)))?;
    let mut body = response.into_body().into_reader().take(limit + 1);
    let mut got = start;
    let mut chunk = vec![0u8; 256 * 1024];
    progress(Phase::Downloading, got, total, 0);
    loop {
        if cancel.is_some_and(|c| c()) {
            return Err(Failed { error: ToolError::cancelled(), retry: false });
        }
        let n = match body.read(&mut chunk) {
            Ok(n) => n,
            Err(e) if craft_anything_platform::retry::interrupted(&e) => continue,
            // The connection broke: what arrived stays in `part`, and the next try resumes from it.
            Err(e) => return Err(Failed::from(ToolError::new(ErrorCode::EngineMissing, format!("The download broke off: {e}")))),
        };
        if n == 0 {
            break;
        }
        if got + n as u64 > limit {
            let _ = std::fs::remove_file(part);
            return Err(Failed { error: too_large(url, limit), retry: false });
        }
        file.write_all(chunk.get(..n).unwrap_or_default()).map_err(|e| Failed::from(ToolError::io(part.display(), e)))?;
        got += n as u64;
        progress(Phase::Downloading, got, total, n as u64);
    }
    file.flush().map_err(|e| Failed::from(ToolError::io(part.display(), e)))?;
    if total.is_some_and(|t| got < t) {
        return Err(Failed::from(ToolError::new(
            ErrorCode::EngineMissing,
            format!("The download of {url} ended early ({got} of {} bytes).", total.unwrap_or(0)),
        )));
    }
    Ok(start > 0)
}

fn too_large(url: &str, limit: u64) -> ToolError {
    ToolError::new(ErrorCode::OverLimit, format!("The download of {url} is larger than the {limit} bytes it should be."))
        .with_remediation("Try again later; if it keeps happening, install this engine by hand.")
}

// ---- unpacking -----------------------------------------------------------------------------------

impl ArchiveFormat {
    /// The file extension a download of this kind is kept under (msiexec and tar go by it).
    fn extension(self) -> &'static str {
        match self {
            ArchiveFormat::Zip => "zip",
            ArchiveFormat::TarGz => "tar.gz",
            ArchiveFormat::TarXz => "tar.xz",
            ArchiveFormat::TarZst => "tar.zst",
            ArchiveFormat::SevenZ => "7z",
            ArchiveFormat::Msi => "msi",
            ArchiveFormat::File { .. } => "bin",
        }
    }
}

/// Unpack a downloaded file into `dest`.
fn extract(
    file: &Path,
    format: ArchiveFormat,
    dest: &Path,
    strip: Option<&str>,
    filter: &MemberFilter<'_>,
    cancel: Option<&Cancel>,
    report: &dyn Fn(&str),
) -> Result<(), ToolError> {
    match format {
        ArchiveFormat::SevenZ => extract_7z(file, dest, strip, filter, cancel),
        ArchiveFormat::Msi => extract_msi(file, dest, cancel),
        _ => {
            let data = std::fs::read(file).map_err(|e| ToolError::io(file.display(), e))?;
            install::unpack_filtered(&data, format, dest, strip, filter, cancel, report).map(|_| ())
        }
    }
}

/// Windows' own `tar.exe` (bsdtar) reads 7z; no 7z crate is in the lock file. The system one is
/// named by its full path: a GNU `tar` earlier on PATH (Git for Windows') can't read 7z.
fn extract_7z(file: &Path, dest: &Path, strip: Option<&str>, filter: &MemberFilter<'_>, cancel: Option<&Cancel>) -> Result<(), ToolError> {
    let tar = system_tool("tar.exe").ok_or_else(|| {
        ToolError::new(ErrorCode::NotSupported, "tar.exe (Windows 10 version 1803 or later) is needed to unpack this 7z archive.")
            .with_remediation("Install this engine by hand, or update Windows.")
    })?;
    let prefix = strip.unwrap_or_default();
    let components = prefix.split('/').filter(|c| !c.is_empty()).count();
    let mut p = Process::new(tar).arg("-x").arg("-f").arg(file).arg("-C").arg(dest).timeout(Duration::from_secs(30 * 60));
    if components > 0 {
        p = p.arg("--strip-components").arg(components.to_string());
    }
    for pattern in filter.exclude {
        p = p.arg("--exclude").arg(format!("{prefix}{pattern}"));
    }
    for member in filter.include {
        p = p.arg(format!("{prefix}{member}"));
    }
    if let Some(c) = cancel {
        p = p.cancel(c.clone());
    }
    p.label("tar.exe").run_checked().map(|_| ())
}

/// An administrative install (`msiexec /a`): it copies the package's files into `dest`, installs
/// nothing and needs no administrator rights.
fn extract_msi(file: &Path, dest: &Path, cancel: Option<&Cancel>) -> Result<(), ToolError> {
    let msiexec = system_tool("msiexec.exe").ok_or_else(|| {
        ToolError::new(ErrorCode::NotSupported, "msiexec.exe is needed to unpack this installer package and is only on Windows.")
            .with_remediation("Install this engine by hand.")
    })?;
    // msiexec reads `TARGETDIR="C:\a b"` itself: the usual quoting of the whole argument
    // ("TARGETDIR=C:\a b") makes it show its usage dialog and wait, so the value is quoted by hand.
    let mut p = Process::new(msiexec).arg("/a").arg(file).arg("/qn").raw_arg(format!("TARGETDIR=\"{}\"", dest.display())).timeout(Duration::from_secs(15 * 60));
    if let Some(c) = cancel {
        p = p.cancel(c.clone());
    }
    p.label("msiexec").run_checked().map(|_| ())
}

/// A program of Windows itself (`System32`), by full path.
fn system_tool(name: &str) -> Option<PathBuf> {
    if !cfg!(windows) {
        return None;
    }
    let root = std::env::var_os("SystemRoot").or_else(|| std::env::var_os("windir"))?;
    Some(Path::new(&root).join("System32").join(name)).filter(|p| p.is_file())
}

// ---- laying out the stage -----------------------------------------------------------------------

/// Copy (or move) a file or folder from an artifact's scratch folder into the stage.
fn place(scratch: &Path, stage: &Path, artifact: &str, from: &str, to: &str) -> Result<(), ToolError> {
    let src = scratch.join(from);
    if !src.exists() {
        return Err(ToolError::new(ErrorCode::GarbledOutput, format!("{from} isn't in the {artifact} download."))
            .with_remediation("Please report this: the download no longer has the layout Craft Anything expects."));
    }
    let name = src.file_name().unwrap_or_default().to_os_string();
    if src.is_dir() && to.is_empty() {
        return move_children(&src, stage);
    }
    let dest = if to.is_empty() || to.ends_with('/') { stage.join(to).join(&name) } else { stage.join(to) };
    if let Some(parent) = dest.parent() {
        std::fs::create_dir_all(parent).map_err(|e| ToolError::io(parent.display(), e))?;
    }
    move_tree(&src, &dest)
}

fn move_children(from: &Path, to: &Path) -> Result<(), ToolError> {
    for entry in std::fs::read_dir(from).map_err(|e| ToolError::io(from.display(), e))?.flatten() {
        move_tree(&entry.path(), &to.join(entry.file_name()))?;
    }
    Ok(())
}

/// Move a file or folder: renamed when the destination is free (fast, even for thousands of
/// files), merged into it when it is a folder that exists.
fn move_tree(from: &Path, to: &Path) -> Result<(), ToolError> {
    if from.is_dir() && to.is_dir() {
        return move_children(from, to);
    }
    if !to.exists() && std::fs::rename(from, to).is_ok() {
        return Ok(());
    }
    if from.is_dir() {
        std::fs::create_dir_all(to).map_err(|e| ToolError::io(to.display(), e))?;
        return move_children(from, to);
    }
    std::fs::copy(from, to).map(|_| ()).map_err(|e| ToolError::io(to.display(), e))
}

/// Remove stage entries that match a pattern.
fn prune(stage: &Path, patterns: &[&str]) -> Result<(), ToolError> {
    let mut stack = vec![(stage.to_path_buf(), String::new())];
    while let Some((dir, rel)) = stack.pop() {
        for entry in std::fs::read_dir(&dir).map_err(|e| ToolError::io(dir.display(), e))?.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            let rel = if rel.is_empty() { name } else { format!("{rel}/{name}") };
            let path = entry.path();
            let is_dir = entry.file_type().is_ok_and(|t| t.is_dir());
            if patterns.iter().any(|p| recipes::pattern_matches(p, &rel)) {
                let removed = if is_dir { std::fs::remove_dir_all(&path) } else { std::fs::remove_file(&path) };
                removed.map_err(|e| ToolError::io(path.display(), e))?;
            } else if is_dir {
                stack.push((path, rel));
            }
        }
    }
    Ok(())
}

/// Whether the engine's program is in the stage (what `locate` will look for), for engines whose
/// program comes from the archive.
fn stage_has_program(engine: &ExternalEngine, stage: &Path) -> bool {
    if crate::in_managed(stage, engine.host_exes()).is_some() {
        return true;
    }
    // A single-file install is found by the name its pin gives it.
    engine.pins().iter().any(|p| matches!(p.format, ArchiveFormat::File { name } if stage.join(name).is_file()))
}

/// Run a recipe's check program in the stage.
fn run_check(engine: &str, run: &recipes::RunCheck, stage: &Path, cancel: Option<&Cancel>) -> Result<(), ToolError> {
    let mut p = Process::new(stage.join(run.exe)).args(run.args).timeout(Duration::from_secs(120)).label(format!("{engine} check"));
    if !run.path.is_empty() {
        let mut dirs: Vec<PathBuf> = run.path.iter().map(|d| stage.join(d)).collect();
        dirs.extend(std::env::var_os("PATH").map(|p| std::env::split_paths(&p).collect::<Vec<_>>()).unwrap_or_default());
        if let Ok(joined) = std::env::join_paths(dirs) {
            p = p.env("PATH", joined);
        }
    }
    for (var, dir) in run.env_dirs {
        p = p.env(var, stage.join(dir));
    }
    if let Some(c) = cancel {
        p = p.cancel(c.clone());
    }
    let out = p.run()?;
    let text = format!("{}{}", out.stdout_text(), out.stderr_text());
    if !out.success || !text.contains(run.expect) {
        let shown = craft_anything_platform::process::output_excerpt(&text);
        return Err(ToolError::new(ErrorCode::ProgramFailed, format!("{engine} was unpacked, but running {} didn't work: {shown}", run.exe))
            .with_remediation("Please report this, with the engine and your Windows version."));
    }
    Ok(())
}

/// Replace the engine's folder (or the named parts of it) with the checked stage. The old one is
/// kept aside until the new one is in, and put back if that fails.
fn swap_in(stage: &Path, folder: &Path, mode: Mode) -> Result<(), ToolError> {
    match mode {
        Mode::Replace => swap_one(stage, folder, true),
        Mode::Merge(names) => {
            std::fs::create_dir_all(folder).map_err(|e| ToolError::io(folder.display(), e))?;
            for name in names.iter().copied().chain([MARKER]) {
                let from = stage.join(name);
                if from.exists() {
                    // The parts of a folder the package ships (unblob's): replaced, they never
                    // hold a marker of their own.
                    swap_one(&from, &folder.join(name), false)?;
                }
            }
            Ok(())
        }
    }
}

/// Put `from` in place of `to`. With `keep_foreign`, a `to` folder without our marker is kept
/// beside it rather than deleted.
fn swap_one(from: &Path, to: &Path, keep_foreign: bool) -> Result<(), ToolError> {
    if let Some(parent) = to.parent() {
        std::fs::create_dir_all(parent).map_err(|e| ToolError::io(parent.display(), e))?;
    }
    let aside = to.with_file_name(format!(".{}.old-{}", to.file_name().unwrap_or_default().to_string_lossy(), std::process::id()));
    let _ = std::fs::remove_dir_all(&aside);
    let had = to.exists();
    if had {
        std::fs::rename(to, &aside).map_err(|e| ToolError::io(to.display(), e).with_remediation("Close the program if it is running, then try again."))?;
    }
    if let Err(e) = std::fs::rename(from, to) {
        if had {
            let _ = std::fs::rename(&aside, to);
        }
        return Err(ToolError::io(to.display(), e));
    }
    // A folder Craft Anything didn't install (no marker: an engine store pointed at a folder the
    // person uses) is kept beside the new one rather than deleted.
    if keep_foreign && had && aside.is_dir() && !aside.join(MARKER).exists() {
        let kept = to.with_file_name(format!("{}.kept-{}", to.file_name().unwrap_or_default().to_string_lossy(), std::process::id()));
        if std::fs::rename(&aside, &kept).is_ok() {
            return Ok(());
        }
    }
    let _ = std::fs::remove_dir_all(&aside);
    let _ = std::fs::remove_file(&aside);
    Ok(())
}

/// A guided Ghidra install writes the absolute path of its Java into `launch.properties`; for a
/// portable install that path would break when the folder moves, so it is left empty and the app
/// hands Ghidra the Java in the engine store at launch.
fn blank_java_override(launcher: &Path) -> Result<(), ToolError> {
    let Some(props) = launcher.parent().map(|d| d.join("launch.properties")) else { return Ok(()) };
    let Ok(text) = std::fs::read_to_string(&props) else { return Ok(()) };
    let blanked: Vec<String> =
        text.lines().map(|l| if l.trim_start().starts_with("JAVA_HOME_OVERRIDE") { "JAVA_HOME_OVERRIDE=".to_string() } else { l.to_string() }).collect();
    std::fs::write(&props, blanked.join("\n") + "\n").map_err(|e| ToolError::io(props.display(), e))
}

#[cfg(test)]
#[path = "installer_tests.rs"]
mod tests;
