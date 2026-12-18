//! `engines install` and `engines list`, the progress lines on stderr, and `--install-missing`
//! (offer to install the engine a tool needed, then run the tool once more).
//!
//! stdout carries the result as JSON (or the chosen format); everything meant for a person at a
//! terminal (progress, questions, the summary) goes to stderr, so a script can read stdout.

use crate::output::Format;
use crate::{Context, Io, fail, interrupt_token};
use clap::{Args, Subcommand};
use craft_anything_engine::Settings;
use craft_anything_engines::installer::{self, Catalog, Options, Phase, Progress, Selection, Status};
use craft_anything_evidence::{ErrorCode, ToolError};
use craft_anything_platform::sync::Mutex;
use serde_json::{Value, json};
use std::io::{BufRead as _, IsTerminal as _, Write as _};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

#[derive(Debug, Subcommand)]
pub enum EnginesCommand {
    /// Download and install engines (a profile, engines by id, or all) into Craft Anything's own folder.
    Install(InstallArgs),
    /// The engines that can be installed here and the profiles that group them, with sizes and licences.
    List,
}

#[derive(Debug, Args)]
pub struct InstallArgs {
    /// A profile: essential, deep (Ghidra and its Java), android, firmware, network, debug, or all. Repeatable.
    #[arg(long)]
    pub profile: Vec<String>,
    /// An engine by id (tshark, gdb, jadx…). Repeatable, or comma separated.
    #[arg(long, value_delimiter = ',')]
    pub engine: Vec<String>,
    /// Every engine that can be installed on this computer.
    #[arg(long)]
    pub all: bool,
    /// Leave these engines out of the profiles or --all (repeatable, or comma separated).
    #[arg(long, value_delimiter = ',')]
    pub skip: Vec<String>,
    /// You have read and accept the terms of engines that have some (adb: Google's Android SDK
    /// terms, https://developer.android.com/studio/terms). Without it, adb is only installed when
    /// you answer yes at the terminal.
    #[arg(long)]
    pub accept_terms: bool,
    /// Install again even when the pinned version is already there.
    #[arg(long)]
    pub force: bool,
}

pub fn run(io: &mut Io<'_>, context: &Context, command: &EnginesCommand, f: Format) -> i32 {
    match command {
        EnginesCommand::List => list(io, context, f),
        EnginesCommand::Install(a) => install(io, context, a, f),
    }
}

/// The engine store of the settings this run uses (a test's own settings folder keeps its own store).
fn store_and_settings(context: &Context) -> (PathBuf, Settings) {
    let settings = match &context.config_dir {
        Some(dir) => {
            let mut settings = Settings::load_from(&dir.join("config.toml"));
            settings.engines.store_dir.get_or_insert_with(|| dir.join("engines"));
            settings
        }
        None => Settings::load(),
    };
    (settings.engine_store_dir(), settings)
}

fn options_for(store: PathBuf, settings: &Settings, accept_terms: bool, force: bool, cancel: craft_anything_engine::CancelToken) -> Options {
    let mut o = Options::new(store).accept_terms(accept_terms).force(force);
    o.cancel = Some(Arc::new(move || cancel.is_cancelled()));
    o.java_home = settings.engines.ghidra.java_home.clone();
    o.ghidra_install_dir = settings.engines.ghidra.install_dir.clone();
    o
}

fn list(io: &mut Io<'_>, context: &Context, f: Format) -> i32 {
    let (store, _) = store_and_settings(context);
    let catalog = installer::catalog(&store);
    let mut v = serde_json::to_value(&catalog).unwrap_or(Value::Null);
    if let Some(o) = v.as_object_mut() {
        o.insert("engine_store".into(), json!(store.display().to_string()));
    }
    io.emit(&v, f);
    0
}

fn install(io: &mut Io<'_>, context: &Context, a: &InstallArgs, f: Format) -> i32 {
    let mut profiles = a.profile.clone();
    if a.all {
        profiles.push("all".into());
    }
    let selection = Selection { engines: a.engine.clone(), profiles, all: false, skip: a.skip.clone() };
    let ids = match installer::expand(&selection) {
        Ok(ids) => ids,
        Err(e) => return fail(io, &e, f),
    };
    let (store, settings) = store_and_settings(context);
    let catalog = installer::catalog(&store);
    // Terms are asked about, never assumed: a flag, or a yes typed at a terminal. A coding agent
    // the app started (`AGENT_ENV`) can't accept them for the person with the flag.
    let agent = std::env::var_os(craft_anything_engine::AGENT_ENV).is_some();
    if agent && a.accept_terms {
        eprintln!("--accept-terms is ignored when an agent runs this: the person accepts the terms themselves.");
    }
    let accepted = (a.accept_terms && !agent) || (terms_pending(&catalog, &ids, a.force) && ask_terms(&catalog, &ids, a.force));
    // Held for the whole install: Ctrl-C cancels it only while the watcher runs.
    let watch = interrupt_token(io, context);
    let options = options_for(store, &settings, accepted, a.force, (*watch).clone());
    let printer = LinePrinter::new();
    eprintln!("Installing into {}", options.store.display());
    let report = match installer::install(&selection, &options, &|p| printer.engine_progress(p)) {
        Ok(r) => r,
        Err(e) => {
            printer.finish();
            return fail(io, &e, f);
        }
    };
    printer.finish();
    // The Ghidra just set up is the one to use: a folder saved in Settings that selects another
    // copy would still win discovery (as `engines_install` does for the app and agents).
    if let Some(path) = report.get("ghidra").filter(|r| r.status.is_ready()).and_then(|r| r.located.clone()) {
        let mut settings = settings;
        if settings.ghidra_folder_selects_other(&path) {
            settings.engines.ghidra.install_dir = None;
            if let Err(e) = settings.save() {
                eprintln!("Ghidra is installed, but the Ghidra folder in Settings could not be cleared: {}", e.for_people());
            }
        }
    }
    summary(&report);
    io.emit(&serde_json::to_value(&report).unwrap_or(Value::Null), f);
    if context.interrupt.is_set() {
        return 130;
    }
    i32::from(!report.ok)
}

/// The summary a person reads on stderr.
fn summary(report: &installer::InstallReport) {
    eprintln!();
    for r in &report.results {
        let word = match r.status {
            Status::Installed => "installed",
            Status::AlreadyInstalled => "already installed",
            Status::TermsNotAccepted => "skipped (terms not accepted)",
            Status::Unsupported => "not available here",
            Status::MissingPrerequisite => "skipped (something it needs is missing)",
            Status::Failed => "FAILED",
            Status::Cancelled => "cancelled",
        };
        let note = r.message.as_deref().filter(|_| !r.status.is_ready()).map(|m| format!(": {m}")).unwrap_or_default();
        eprintln!("  {:<12} {word} ({:.1}s){note}", r.engine, r.seconds);
    }
}

// ---- terms and questions ---------------------------------------------------------------------------

/// Whether an engine about to be installed (again, with `force`) has terms to accept.
fn terms_pending(catalog: &Catalog, ids: &[&str], force: bool) -> bool {
    ids.iter().any(|id| catalog.engines.iter().any(|e| e.id == *id && e.terms.is_some() && (force || !e.installed)))
}

/// A person at a terminal answers; anyone else (a script, a pipe) never accepts for them.
fn interactive() -> bool {
    std::io::stdin().is_terminal() && std::io::stderr().is_terminal()
}

fn ask_line(question: &str) -> Option<String> {
    let mut err = std::io::stderr();
    let _ = write!(err, "{question}");
    let _ = err.flush();
    let mut line = String::new();
    std::io::stdin().lock().read_line(&mut line).ok()?;
    Some(line.trim().to_ascii_lowercase())
}

/// Show the terms of the engines about to be installed and ask for an explicit yes.
fn ask_terms(catalog: &Catalog, ids: &[&str], force: bool) -> bool {
    if !interactive() {
        return false;
    }
    let mut asked = false;
    for e in catalog.engines.iter().filter(|e| ids.contains(&e.id.as_str()) && (force || !e.installed)) {
        let Some(t) = e.terms else { continue };
        eprintln!();
        eprintln!("{} is used under the {}:", e.name, t.name);
        eprintln!("    {}", t.url);
        eprintln!("Craft Anything does not redistribute it: it is downloaded from the publisher.");
        match ask_line("Do you accept those terms and want it installed? (yes/no) ") {
            Some(a) if a == "yes" || a == "y" => asked = true,
            _ => return false,
        }
    }
    asked
}

/// A size for people: megabytes, or kilobytes for a small file.
fn size(bytes: u64) -> String {
    if bytes >= 1 << 20 { format!("{} MB", bytes >> 20) } else { format!("{} KB", (bytes >> 10).max(1)) }
}

// ---- progress on stderr ----------------------------------------------------------------------------------

/// Writes progress as one line that is redrawn on a terminal, and as occasional lines in a log.
pub struct LinePrinter {
    tty: bool,
    state: Mutex<PrintState>,
}

struct PrintState {
    last: Option<Instant>,
    last_key: String,
    drawn: bool,
    last_decile: u64,
}

impl LinePrinter {
    pub fn new() -> Self {
        LinePrinter {
            tty: std::io::stderr().is_terminal(),
            state: Mutex::new(PrintState { last: None, last_key: String::new(), drawn: false, last_decile: 0 }),
        }
    }

    /// A progress report from the installer.
    pub fn engine_progress(&self, p: &Progress) {
        let phase = match p.phase {
            Phase::Downloading => "downloading",
            Phase::Verifying => "verifying",
            Phase::Extracting => "unpacking",
            Phase::Checking => "checking",
        };
        let bytes = match (p.phase, p.total) {
            (Phase::Downloading | Phase::Verifying, Some(t)) if t > 0 => format!("  {} of {} ({}%)", size(p.done), size(t), p.done * 100 / t),
            _ => String::new(),
        };
        let line = format!("[{}/{}] {}: {phase} {}{bytes}", p.index + 1, p.count, p.engine, p.what);
        let decile = p.total.filter(|t| *t > 0).map_or(0, |t| p.done * 10 / t);
        self.line(&format!("{} {phase} {}", p.engine, p.what), decile, &line);
    }

    /// A progress message from a tool (`engines_install`).
    pub fn tool_progress(&self, fraction: Option<f32>, message: &str) {
        let decile = fraction.map_or(0, |f| (f.clamp(0.0, 1.0) * 10.0) as u64);
        // The part before the numbers names what changed.
        let key = message.split(':').take(2).collect::<Vec<_>>().join(":");
        self.line(&key, decile, message);
    }

    fn line(&self, key: &str, decile: u64, text: &str) {
        let mut s = self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let changed = s.last_key != key;
        if self.tty {
            // Redrawn at most four times a second; a change of step is always drawn.
            if !changed && s.last.is_some_and(|t| t.elapsed() < Duration::from_millis(250)) {
                return;
            }
            let mut err = std::io::stderr();
            if changed && s.drawn {
                let _ = writeln!(err);
            }
            let _ = write!(err, "\r\x1b[2K{text}");
            let _ = err.flush();
            s.drawn = true;
        } else {
            // A log gets a line when the step changes and at every tenth of a download.
            if !changed && decile == s.last_decile {
                return;
            }
            eprintln!("{text}");
        }
        s.last = Some(Instant::now());
        s.last_key = key.to_string();
        s.last_decile = decile;
    }

    /// End the redrawn line.
    pub fn finish(&self) {
        let mut s = self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.tty && s.drawn {
            eprintln!();
        }
        s.drawn = false;
    }
}

// ---- --install-missing ----------------------------------------------------------------------------------

/// The engine an `engine_missing` error says is missing.
pub fn missing_engine(e: &ToolError) -> Option<String> {
    if e.code != ErrorCode::EngineMissing {
        return None;
    }
    e.details.as_ref()?.get("engine")?.as_str().map(str::to_string).filter(|id| craft_anything_engines::engine(id).is_some())
}

/// A tool failed because `id` isn't installed: ask whether to install it (size, licence, and for
/// adb the terms), and install it when the answer is yes. `true` when it is there now, so the tool
/// can be run again. Never installs without a terminal to ask at.
pub fn offer_install(context: &Context, id: &str, cancel: craft_anything_engine::CancelToken) -> bool {
    if !interactive() {
        eprintln!(
            "craft-anything-cli: --install-missing didn't install {id}: there is no terminal to ask at. Run `craft-anything-cli engines install --engine {id}` yourself."
        );
        return false;
    }
    let (store, settings) = store_and_settings(context);
    let catalog = installer::catalog(&store);
    let Some(info) = catalog.engines.iter().find(|e| e.id == id) else {
        eprintln!("craft-anything-cli: {id} can't be installed for you on this computer. Install it by hand and set its path in Settings → Engines.");
        return false;
    };
    let mb = size;
    eprintln!();
    eprintln!("{} isn't installed, and this needs it ({}).", info.name, info.needed_for);
    eprintln!(
        "  download about {}, about {} on disk, licence {}",
        mb(info.download_bytes),
        mb(info.installed_bytes),
        info.licence.as_deref().unwrap_or("see its folder")
    );
    let accepted = match info.terms {
        Some(t) => {
            eprintln!("  {id} is used under the {}: {}", t.name, t.url);
            ask_line("Accept those terms and install it? (yes/no) ").is_some_and(|a| a == "yes" || a == "y")
        }
        None => ask_line("Install it now? (y/N) ").is_some_and(|a| a == "yes" || a == "y"),
    };
    if !accepted {
        eprintln!("Not installed.");
        return false;
    }
    let options = options_for(store, &settings, info.terms.is_some(), false, cancel);
    let printer = LinePrinter::new();
    let result = installer::install(&Selection::engine(id), &options, &|p| printer.engine_progress(p));
    printer.finish();
    match result {
        Ok(report) => {
            summary(&report);
            report.ok && report.results.iter().all(|r| r.status.is_ready())
        }
        Err(e) => {
            eprintln!("craft-anything-cli: {}", e.for_people());
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_an_engine_missing_error_naming_a_known_engine_offers_an_install() {
        let missing = |code, engine: &str| ToolError::new(code, "x").with_details(json!({"engine": engine}));
        assert_eq!(missing_engine(&missing(ErrorCode::EngineMissing, "adb")).as_deref(), Some("adb"));
        assert_eq!(missing_engine(&missing(ErrorCode::EngineMissing, "no-such-engine")), None, "an id we don't know is never installed");
        assert_eq!(missing_engine(&missing(ErrorCode::BadInput, "adb")), None);
        assert_eq!(missing_engine(&ToolError::new(ErrorCode::EngineMissing, "no details")), None);
    }

    #[test]
    fn sizes_are_shown_in_megabytes_and_kilobytes() {
        assert_eq!(size(88_768_512), "84 MB");
        assert_eq!(size(17_000), "16 KB");
        assert_eq!(size(10), "1 KB");
    }
}
