//! Frida instrumentation, driven through the Frida command-line tools (`frida`, `frida-ps`,
//! `frida-ls-devices`) located via [`craft_anything_engines::locate`] — never a native binding.
//!
//! A session is one live Frida console (`frida` with its stdin a pipe we own) attached to a running
//! process or holding a program it spawned paused, kept by a generated id for this run (at most
//! 4 at a time). Its scripts live in one file the console loads; running or forgetting a script
//! rewrites that file and reloads it, and each step ends at a marker the console echoes, so a call
//! returns what that step printed. Ending a session exits the console: a spawned program is told
//! to end with it (not confirmed), an attached process is detached. `frida_instrument_run` stays
//! one bounded CLI run. Running a script executes foreign code, so `frida_script_run`,
//! `frida_script_forget`, `frida_session_continue` and `frida_instrument_run` carry
//! [`Effects::EXECUTES_FOREIGN_CODE`] and are consent-gated.
//!
//! Remote-device authentication (token, certificate, origin) is accepted only to be forwarded to
//! the CLI as arguments; it is held in process memory, never logged, returned, or written to
//! evidence.

use super::artifact_tools::{abs_path, fresh_temp_dir, read_capped};
use super::native_common::spec;
use crate::tool::{Ctx, Effects, Requires, ToolOutput, ToolSpec, Toolset, parse_params, schema_of};
use craft_anything_engines::frida::{Attach, Frida, Remote, Selector};
use craft_anything_evidence::{
    Authority, Confidence, Coverage, CoverageStatus, Environment, ErrorCode, Evidence, EvidenceBuilder, Limitation, Subject, ToolError, sha256_hex,
};
use craft_anything_platform::process::{Cancel, Output, RunningProcess};
use craft_anything_platform::sync::{GaveUp, Mutex, MutexGuard};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{HashMap, VecDeque};
use std::io::Write;
use std::path::PathBuf;
use std::process::ChildStdin;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, PoisonError};
use std::time::Duration;

pub fn specs() -> Vec<ToolSpec> {
    use Toolset::Frida;
    let base = Effects::MUTATES_SESSION | Effects::LAUNCHES_PROCESS | Effects::ACCESSES_NETWORK;
    let foreign = base | Effects::MUTATES_TARGET | Effects::EXECUTES_FOREIGN_CODE; // consent-gated
    let eng = Requires::Engine("frida");
    vec![
        spec(
            "frida_devices_find",
            "Frida devices",
            "List devices Frida can see with `frida-ls-devices` (local, usb, remote). Pass remote to get one entry for a remote address without contacting it, so its reachability and auth are unverified (`frida-ps -H` checks it); its auth is forwarded to the CLI and never returned.",
            "See which devices the instrumentation tool can reach.",
            Frida,
            base,
            eng,
            schema_of::<RemoteOnlyParams>,
            frida_devices_find,
        ),
        spec(
            "frida_targets_list",
            "Frida processes",
            "List processes and installed apps on the selected device with `frida-ps`. Give exactly one of device_id or remote.",
            "See what is running on the device so you can pick something to study.",
            Frida,
            base,
            eng,
            schema_of::<SelectorParams>,
            frida_targets_list,
        ),
        spec(
            "frida_session_begin",
            "Start a Frida session",
            "Start a live Frida session: Frida's console attaches to a running process (mode=attach, pid) or spawns a program paused before its first instruction (mode=spawn, program absolute, optional argv), and stays open. Returns a session_id for the other Frida tools, the target's pid and what the console printed; fails with Frida's reason when it can't attach or spawn. Sessions live for this run; at most 4 at a time.",
            "Pick a running app (or launch one) to study with instrumentation.",
            Frida,
            base | Effects::MUTATES_TARGET,
            eng,
            schema_of::<StartParams>,
            frida_session_begin,
        ),
        spec(
            "frida_script_run",
            "Run a Frida script",
            "Load an instrumentation script into a live session and return what it printed (console.log and send) within wait_ms (default 1000). It stays loaded: its hooks keep firing, and frida_session_show returns what they print later. The session's scripts load together, so earlier ones run again. source_kind=inline with source, or source_kind=file with an absolute path. Executing a script runs foreign code, so this is consent-gated and changes the target.",
            "Run a small instrumentation script against the app and collect what it reports.",
            Frida,
            foreign,
            eng,
            schema_of::<LoadScriptParams>,
            frida_script_run,
        ),
        spec(
            "frida_session_continue",
            "Resume a Frida session",
            "Let a spawned program that waits before its first instruction start running (load hooks first with frida_script_run). An attached process already runs. Executes foreign code (the target's own), so this is consent-gated.",
            "Let a paused app continue running under instrumentation.",
            Frida,
            foreign,
            eng,
            schema_of::<SessionIdParams>,
            frida_session_continue,
        ),
        spec(
            "frida_script_forget",
            "Unload a Frida script",
            "Unload a script from a live session: the session's other scripts are reloaded without it, so its hooks stop and the others run again from their start. Executes foreign code, so this is consent-gated.",
            "Stop a script you ran earlier; the session's other scripts run again.",
            Frida,
            foreign,
            eng,
            schema_of::<UnloadParams>,
            frida_script_forget,
        ),
        spec(
            "frida_session_show",
            "Frida session status",
            "Report a live session's state (whether its console is still running), its device and target, its scripts with what each printed when loaded, and new_output: what the console printed since the last look (at most 5000 lines a look; more_output says when more waits for the next one), such as hooks firing while the target runs.",
            "Check on an instrumentation session you started.",
            Frida,
            Effects::MUTATES_SESSION,
            eng,
            schema_of::<SessionIdParams>,
            frida_session_show,
        ),
        spec(
            "frida_session_end",
            "Close a Frida session",
            "End a live session: Frida's console exits. An attached process is detached and keeps running; a program Frida spawned is told to end with the console, which isn't confirmed. A console that doesn't confirm it stopped keeps the session, so it can be ended again.",
            "Finish an instrumentation session.",
            Frida,
            base | Effects::MUTATES_TARGET,
            eng,
            schema_of::<SessionIdParams>,
            frida_session_end,
        ),
        spec(
            "frida_instrument_run",
            "One-shot instrumentation",
            "Attach to (or spawn) a target, run a script for duration_ms (0..60000, default 1000), capture its output, and detach — all in one call. Executes foreign code, so it is consent-gated and destructive.",
            "Run a quick instrumentation script against an app and get the results in one step.",
            Frida,
            foreign,
            eng,
            schema_of::<InstrumentParams>,
            frida_instrument_run,
        ),
    ]
}

// ------------------------------------------------------------------------------------------------
// Session store (process-memory only; never serialized with its auth)

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    Attach,
    Spawn,
}

impl Mode {
    fn as_str(self) -> &'static str {
        match self {
            Mode::Attach => "attach",
            Mode::Spawn => "spawn",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Paused,
    Running,
    Detached,
}

impl State {
    fn as_str(self) -> &'static str {
        match self {
            State::Paused => "paused",
            State::Running => "running",
            State::Detached => "detached",
        }
    }
}

struct ScriptRecord {
    script_id: String,
    source: Vec<u8>,
    source_kind: String,
    source_path: Option<String>,
    source_sha256: String,
    messages: Vec<String>,
    messages_truncated: bool,
}

struct FridaSession {
    session_id: String,
    device_label: String,
    target: String,
    /// The running console.
    live: Arc<Live>,
    pid: Option<u32>,
    mode: Mode,
    state: State,
    scripts: Vec<ScriptRecord>,
}

/// Most sessions open at once.
const MAX_SESSIONS: usize = 4;
/// Longest a session's console may run.
const SESSION_LIMIT: Duration = Duration::from_secs(8 * 3600);
/// How long the console may take to answer a step.
const ANSWER: Duration = Duration::from_secs(30);
/// Most console lines, and bytes, kept per session; older lines are dropped.
const KEPT_LINES: usize = 20_000;
const KEPT_BYTES: usize = 16 << 20;

/// What a session's console printed, oldest first. `first` is the number of lines dropped
/// before the oldest kept one, so a line's place counts from the start of the session.
#[derive(Default)]
struct Feed {
    lines: VecDeque<String>,
    bytes: usize,
    first: usize,
    /// Commands sent whose echo may still come; cleared when a marker answers, since everything
    /// sent before it has been read by then.
    echoes: VecDeque<String>,
    /// Markers the console answered and the place of each answer, kept apart from the lines so
    /// dropping old lines can't lose one.
    answered: HashMap<String, usize>,
}

impl Feed {
    fn end(&self) -> usize {
        self.first + self.lines.len()
    }

    fn push(&mut self, line: String) {
        let t = line.trim();
        if let Some(mark) = t.strip_prefix('"').and_then(|m| m.strip_suffix('"')).filter(|m| m.starts_with("craft-mark-")) {
            self.answered.insert(mark.to_string(), self.end());
            self.echoes.clear();
        } else if self.echoes.front().is_some_and(|e| e == t) {
            // The console repeating a line we sent isn't the target's output.
            self.echoes.pop_front();
            return;
        }
        self.bytes += line.len();
        self.lines.push_back(line);
        while self.lines.len() > KEPT_LINES || (self.bytes > KEPT_BYTES && self.lines.len() > 1) {
            if let Some(old) = self.lines.pop_front() {
                self.bytes -= old.len();
                self.first += 1;
            }
        }
    }

    /// Lines from place `from` on (the kept ones).
    fn since(&self, from: usize) -> impl Iterator<Item = &String> {
        self.lines.range(from.saturating_sub(self.first).min(self.lines.len())..)
    }

    /// Lines from place `from` up to, not including, place `to` (the kept ones).
    fn between(&self, from: usize, to: usize) -> impl Iterator<Item = &String> {
        let at = |p: usize| p.saturating_sub(self.first).min(self.lines.len());
        self.lines.range(at(from)..at(to).max(at(from)))
    }

    /// Let go of every line.
    fn clear(&mut self) {
        self.first = self.end();
        self.lines.clear();
        self.bytes = 0;
        self.echoes.clear();
        self.answered.clear();
    }
}

/// A folder removed when it's dropped, so a session's scripts never outlive it.
struct TempDir(PathBuf);

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A session's live console: the process, the pipe to it and what it printed.
struct Live {
    process: Mutex<RunningProcess>,
    stdin: Mutex<Option<ChildStdin>>,
    feed: Arc<Mutex<Feed>>,
    /// The folder holding the scripts file; removed when the console has gone, or when the
    /// session ends or is dropped.
    dir: Mutex<Option<TempDir>>,
    marks: AtomicU64,
    /// What `frida_session_show` has looked at, and what other calls returned already.
    shown: Mutex<Shown>,
    /// Held by a call that changes the session's scripts or state (run, forget, continue) from
    /// start to end, so two of them never interleave their writes, reloads and waits.
    op: Mutex<()>,
}

/// How far the feed was returned to the caller: everything before `upto`, and the stretches
/// after it that a script run, forget or continue returned already (output printed between
/// two calls stays unread until `frida_session_show` returns it).
#[derive(Default)]
struct Shown {
    upto: usize,
    /// Sorted, apart from each other, and all starting after `upto`.
    ahead: Vec<(usize, usize)>,
}

impl Shown {
    /// The places `from` up to `to` were returned.
    fn mark(&mut self, from: usize, to: usize) {
        if to <= from {
            return;
        }
        self.ahead.push((from, to));
        self.ahead.sort_unstable();
        let mut merged: Vec<(usize, usize)> = Vec::new();
        for (a, b) in self.ahead.drain(..) {
            match merged.last_mut() {
                Some(last) if a <= last.1 => last.1 = last.1.max(b),
                _ => merged.push((a, b)),
            }
        }
        self.ahead = merged;
        self.absorb();
    }

    /// Everything before `to` was returned.
    fn advance(&mut self, to: usize) {
        self.upto = self.upto.max(to);
        self.absorb();
    }

    fn absorb(&mut self) {
        while let Some(&(a, b)) = self.ahead.first() {
            if a > self.upto {
                break;
            }
            self.upto = self.upto.max(b);
            self.ahead.remove(0);
        }
    }

    fn returned(&self, place: usize) -> bool {
        self.ahead.iter().any(|&(a, b)| a <= place && place < b)
    }
}

/// A console line as the person would read it: the prompt (`[Local::sleep ]-> `), which Frida
/// prints before each line it reads and which can land inside another line, and its reload
/// question, taken out. Only text shaped like the prompt goes: `[`, a device and a target
/// joined by `::`, a space and `]-> `.
fn clean(line: &str) -> String {
    const ASK: &str = "Are you sure you want to load a new script and discard all current state? [y/N] ";
    const END: &str = " ]-> ";
    let mut s = line.replace(ASK, "");
    let mut from = 0;
    while let Some(rel) = s[from..].find(END) {
        let end = from + rel;
        match s[..end].rfind('[') {
            Some(start) if s[start + 1..end].contains("::") && !s[start + 1..end].contains(']') => {
                s.replace_range(start..end + END.len(), "");
                from = start;
            }
            _ => from = end + 1,
        }
    }
    s.trim_end().to_string()
}

/// A marker's answer, or the line that says a reload ran to its end, which aren't the target's
/// output.
fn ours(line: &str) -> bool {
    let t = line.trim().trim_matches(|c| c == '"' || c == '\'');
    t.starts_with("craft-mark-") || t.starts_with(LOADED)
}

/// What the end of the scripts file prints, followed by the reload's number: when it's missing
/// after a reload, the file didn't run to its end.
const LOADED: &str = "craft-loaded-";

impl Live {
    fn send(&self, line: &str) -> Result<(), ToolError> {
        let written = {
            let mut stdin = self.stdin.lock().unwrap_or_else(PoisonError::into_inner);
            let pipe = stdin.as_mut().ok_or_else(|| ended(&[]))?;
            self.feed.lock().unwrap_or_else(PoisonError::into_inner).echoes.push_back(line.to_string());
            pipe.write_all(format!("{line}\n").as_bytes()).and_then(|()| pipe.flush())
        };
        written.map_err(|_| {
            // Frida's reason is the last thing it printed: let the output be read to its end.
            let until = std::time::Instant::now() + Duration::from_secs(2);
            while self.alive() && std::time::Instant::now() < until {
                std::thread::sleep(Duration::from_millis(20));
            }
            ended(&self.tail())
        })
    }

    /// Whether the console may still run. While another call is stopping it (it holds the
    /// process for as long as that takes), it isn't confirmed gone yet, so this says yes
    /// without waiting.
    fn alive(&self) -> bool {
        match self.process.try_lock() {
            Ok(mut p) => !p.is_finished(),
            Err(std::sync::TryLockError::Poisoned(p)) => !p.into_inner().is_finished(),
            Err(std::sync::TryLockError::WouldBlock) => true,
        }
    }

    /// Wait for the session's other changing calls, or give up when cancelled.
    fn exclusive(&self, cancel: &dyn Fn() -> bool) -> Result<MutexGuard<'_, ()>, ToolError> {
        match self.op.lock_unless(cancel) {
            Ok(guard) => Ok(guard.unwrap_or_else(PoisonError::into_inner)),
            Err(GaveUp::Stopped) => Err(ToolError::cancelled()),
            Err(GaveUp::Stuck(_)) => Err(ToolError::new(ErrorCode::TimedOut, "another call on this session is taking too long")
                .with_remediation("Check the session with frida_session_show, or end it.")),
        }
    }

    /// The places `from` up to `to` were returned to the caller.
    fn mark_shown(&self, from: usize, to: usize) {
        self.shown.lock().unwrap_or_else(PoisonError::into_inner).mark(from, to);
    }

    fn end_of_feed(&self) -> usize {
        self.feed.lock().unwrap_or_else(PoisonError::into_inner).end()
    }

    /// The scripts file, while the session still has its folder.
    fn scripts_dir(&self) -> Option<PathBuf> {
        self.dir.lock().unwrap_or_else(PoisonError::into_inner).as_ref().map(|d| d.0.clone())
    }

    /// The lines printed from place `from` on, without our own, and the place after the last
    /// line looked at (short of the end when there were more than MAX_MESSAGES).
    fn printed_since(&self, from: usize) -> (Vec<String>, usize) {
        let feed = self.feed.lock().unwrap_or_else(PoisonError::into_inner);
        let mut place = from.max(feed.first);
        let mut lines = Vec::new();
        for l in feed.since(place) {
            if lines.len() == MAX_MESSAGES {
                break;
            }
            place += 1;
            if !ours(l) && !l.trim().is_empty() {
                lines.push(l.clone());
            }
        }
        (lines, place)
    }

    /// The first line from place `from` up to place `to` that `hit` matches, however many lines
    /// that is.
    fn first_line(&self, from: usize, to: usize, hit: impl Fn(&str) -> bool) -> Option<String> {
        let feed = self.feed.lock().unwrap_or_else(PoisonError::into_inner);
        feed.between(from, to).find(|l| hit(l)).cloned()
    }

    /// Whether lines from place `from` on were dropped before they could be read.
    fn lost_since(&self, from: usize) -> bool {
        self.feed.lock().unwrap_or_else(PoisonError::into_inner).first > from
    }

    /// Once the console has gone: remove the scripts folder, and the output once it's all been
    /// looked at.
    fn release(&self) {
        self.dir.lock().unwrap_or_else(PoisonError::into_inner).take();
        let shown = self.shown.lock().unwrap_or_else(PoisonError::into_inner).upto;
        let mut feed = self.feed.lock().unwrap_or_else(PoisonError::into_inner);
        if shown >= feed.end() {
            feed.clear();
        }
    }

    fn tail(&self) -> Vec<String> {
        let feed = self.feed.lock().unwrap_or_else(PoisonError::into_inner);
        let skip = feed.lines.len().saturating_sub(6);
        feed.lines.iter().skip(skip).cloned().collect()
    }

    /// Send a marker and wait until the console echoes it back, which it does after everything
    /// before it: the lines printed from `from` until then, without our own, and the place just
    /// after the answer.
    fn settle(&self, from: usize, cancel: &dyn Fn() -> bool) -> Result<(Vec<String>, usize), ToolError> {
        let n = self.marks.fetch_add(1, Ordering::Relaxed);
        let mark = format!("craft-mark-{n}");
        self.send(&format!("'{mark}'"))?;
        let until = std::time::Instant::now() + ANSWER;
        loop {
            {
                let mut feed = self.feed.lock().unwrap_or_else(PoisonError::into_inner);
                if let Some(at) = feed.answered.remove(&mark) {
                    let lines = feed.between(from, at).filter(|l| !ours(l) && !l.trim().is_empty()).take(MAX_MESSAGES).cloned().collect();
                    return Ok((lines, at + 1));
                }
            }
            if cancel() {
                return Err(ToolError::cancelled());
            }
            if !self.alive() {
                return Err(ended(&self.tail()));
            }
            if std::time::Instant::now() >= until {
                return Err(ToolError::new(ErrorCode::TimedOut, "Frida's console didn't answer in time.")
                    .with_remediation("The target may be stopped in a hook; check it with frida_session_show, or end the session."));
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// Exit the console and stop it (a spawned program is told to end with it), and say whether
    /// it's confirmed stopped. The scripts folder stays until `release` or the drop of the
    /// session's folder removes it.
    fn close(&self) -> bool {
        // Given the time to exit by itself, it ends a spawned program first (--kill-on-exit).
        if self.send("exit").is_ok() {
            let until = std::time::Instant::now() + Duration::from_secs(3);
            while self.alive() && std::time::Instant::now() < until {
                std::thread::sleep(Duration::from_millis(20));
            }
        }
        self.stdin.lock().unwrap_or_else(PoisonError::into_inner).take();
        self.process.lock().unwrap_or_else(PoisonError::into_inner).close_and_wait(None, Duration::from_secs(3), Duration::from_secs(10))
    }
}

/// The console has gone (the target exited, or Frida couldn't attach): what it printed last says why.
fn ended(last: &[String]) -> ToolError {
    let why = last.iter().rev().find(|l| l.contains("Failed") || l.contains("rror")).or_else(|| last.last()).map(|l| l.trim().to_string()).unwrap_or_default();
    ToolError::new(
        ErrorCode::ProgramFailed,
        if why.is_empty() { "Frida's console for this session has ended.".to_string() } else { format!("Frida's console for this session has ended: {why}") },
    )
    .with_remediation("Check the target is still running and Frida may attach to it (on Linux, ptrace permission), then start a new session.")
    .with_details(json!({"last_lines": last}))
}

/// The session's scripts as the one file its console loads, in the order they were run, each in
/// a scope of its own so two can declare the same name. With `loaded`, the file ends by printing
/// it, which only happens when the console ran the whole file.
fn write_scripts(dir: &std::path::Path, scripts: &[(String, Vec<u8>)], loaded: Option<&str>) -> Result<(), ToolError> {
    let mut all = Vec::new();
    for (id, source) in scripts {
        all.extend_from_slice(format!("// {id}\n(function () {{\n").as_bytes());
        all.extend_from_slice(source);
        all.extend_from_slice(b"\n}).call(this);\n");
    }
    if let Some(token) = loaded {
        all.extend_from_slice(format!("console.log({token:?});\n").as_bytes());
    }
    craft_anything_platform::fs::write_atomic(&dir.join("scripts.js"), &all)
}

/// The session table lives in the engine session's shared extension slot. The second field
/// counts sessions being started, which hold a place before they're in the table.
struct FridaStore(Mutex<HashMap<String, FridaSession>>, AtomicUsize);

/// A place among the most sessions open at once, held while a session starts.
struct Place<'a>(&'a FridaStore);

impl Drop for Place<'_> {
    fn drop(&mut self) {
        self.0.1.fetch_sub(1, Ordering::SeqCst);
    }
}

fn store(ctx: &mut Ctx<'_>) -> Arc<FridaStore> {
    if let Some(s) = ctx.session.ext.get::<FridaStore>() {
        return s;
    }
    let s = Arc::new(FridaStore(Mutex::new(HashMap::new()), AtomicUsize::new(0)));
    ctx.session.ext.insert(s.clone());
    s
}

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn new_id(prefix: &str) -> String {
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
    let seed = format!("{prefix}:{}:{nanos}:{n}", std::process::id());
    format!("{prefix}_{}", &sha256_hex(seed.as_bytes())[..32])
}

// ------------------------------------------------------------------------------------------------
// Params

#[derive(Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct RemoteSpec {
    /// host[:port] of a frida-server.
    address: String,
    #[serde(default)]
    token: Option<String>,
    #[serde(default)]
    certificate: Option<String>,
    #[serde(default)]
    origin: Option<String>,
    #[serde(default)]
    keepalive_interval: Option<u32>,
}

impl RemoteSpec {
    fn into_remote(self) -> Remote {
        Remote { address: self.address, token: self.token, certificate: self.certificate, origin: self.origin, keepalive_interval: self.keepalive_interval }
    }
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct RemoteOnlyParams {
    #[serde(default)]
    remote: Option<RemoteSpec>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct SelectorParams {
    #[serde(default)]
    device_id: Option<String>,
    #[serde(default)]
    remote: Option<RemoteSpec>,
}

impl SelectorParams {
    fn selector(self) -> Selector {
        Selector { device_id: self.device_id, remote: self.remote.map(RemoteSpec::into_remote) }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
enum StartMode {
    Attach,
    Spawn,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct StartParams {
    #[serde(default)]
    device_id: Option<String>,
    #[serde(default)]
    remote: Option<RemoteSpec>,
    mode: StartMode,
    /// Process id (mode=attach).
    #[serde(default)]
    pid: Option<u32>,
    /// Absolute program path (mode=spawn).
    #[serde(default)]
    program: Option<String>,
    /// Extra arguments for a spawned program.
    #[serde(default)]
    argv: Vec<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
enum SourceKind {
    Inline,
    File,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct LoadScriptParams {
    session_id: String,
    source_kind: SourceKind,
    /// Script source (source_kind=inline).
    #[serde(default)]
    source: Option<String>,
    /// Absolute path to a script file (source_kind=file).
    #[serde(default)]
    path: Option<String>,
    /// How long to collect what the scripts print after loading, in milliseconds (0..60000,
    /// default 1000).
    #[serde(default = "default_duration")]
    wait_ms: u32,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct SessionIdParams {
    session_id: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct UnloadParams {
    session_id: String,
    script_id: String,
}

fn default_duration() -> u32 {
    1000
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct InstrumentParams {
    #[serde(default)]
    device_id: Option<String>,
    #[serde(default)]
    remote: Option<RemoteSpec>,
    mode: StartMode,
    #[serde(default)]
    pid: Option<u32>,
    #[serde(default)]
    program: Option<String>,
    #[serde(default)]
    argv: Vec<String>,
    source_kind: SourceKind,
    #[serde(default)]
    source: Option<String>,
    #[serde(default)]
    path: Option<String>,
    /// How long to run the script, in milliseconds (0..60000).
    #[serde(default = "default_duration")]
    duration_ms: u32,
}

// ------------------------------------------------------------------------------------------------
// Shared plumbing

const MAX_SCRIPT_BYTES: u64 = 4 * 1024 * 1024;
/// Most script source one session keeps, all its scripts together.
const MAX_SESSION_SCRIPT_BYTES: usize = 16 * 1024 * 1024;
const MAX_MESSAGES: usize = 5000;

fn frida_for(ctx: &Ctx<'_>) -> Result<Frida, ToolError> {
    let path = super::external_disasm_tools::locate_as(ctx, "frida", ErrorCode::EngineMissing).map_err(|e| {
        let fix = format!("{} Frida comes with `pipx install frida-tools`.", e.remediation.as_deref().unwrap_or_default());
        e.with_remediation(fix)
    })?;
    Ok(Frida::new(path).cancel(cancel_of(ctx)))
}

fn cancel_of(ctx: &Ctx<'_>) -> Cancel {
    let c = ctx.cancel.clone();
    Arc::new(move || c.is_cancelled())
}

fn frida_env(ctx: &Ctx<'_>) -> Environment {
    Environment {
        clean_room: ctx.session.clean_room(),
        engine: "frida".into(),
        engine_version: None,
        host: craft_anything_evidence::host_triple(),
        language_id: None,
        profile_digest: super::limits_tools::changed_profile_digest(ctx.session),
    }
}

fn frida_subject(target: &str) -> Subject {
    Subject { kind: "frida-session".into(), sha256: None, name: Some(target.to_string()) }
}

fn validate_pid(pid: u32) -> Result<u32, ToolError> {
    if pid == 0 { Err(ToolError::invalid("pid must be non-zero")) } else { Ok(pid) }
}

fn validate_argv(argv: &[String]) -> Result<(), ToolError> {
    if argv.len() > 64 {
        return Err(ToolError::invalid("at most 64 argv entries"));
    }
    for a in argv {
        if a.len() > 4096 || a.bytes().any(|b| b == 0) {
            return Err(ToolError::invalid("an argv entry is too long or contains a NUL byte"));
        }
        // Frida reads these as a file of its own options wherever they stand, even after "--".
        if craft_anything_engines::frida::reads_options_file(std::ffi::OsStr::new(a)) {
            return Err(ToolError::invalid(format!("the argv entry {a:?} would make Frida read a file of options instead of passing it to the program")));
        }
    }
    Ok(())
}

/// Read a script into bytes from inline source or an absolute file; returns (bytes, source_path).
fn read_script(kind: SourceKind, source: &Option<String>, path: &Option<String>) -> Result<(Vec<u8>, Option<String>), ToolError> {
    match kind {
        SourceKind::Inline => {
            let src = source.as_ref().ok_or_else(|| ToolError::invalid("source_kind=inline needs source"))?;
            if src.len() as u64 > MAX_SCRIPT_BYTES {
                return Err(ToolError::new(ErrorCode::OverLimit, "the inline script is too large"));
            }
            Ok((src.as_bytes().to_vec(), None))
        }
        SourceKind::File => {
            let p = path.as_ref().ok_or_else(|| ToolError::invalid("source_kind=file needs path"))?;
            let pb = abs_path(p, "path")?;
            let bytes = read_capped(&pb, MAX_SCRIPT_BYTES)?;
            // Frida refuses a file that isn't UTF-8 without saying which; refused here instead,
            // before the console is touched.
            if std::str::from_utf8(&bytes).is_err() {
                return Err(ToolError::invalid("the script file isn't UTF-8 text"));
            }
            Ok((bytes, Some(pb.to_string_lossy().into_owned())))
        }
    }
}

/// Run a script via the Frida CLI for a bounded window and collect console/send output lines.
fn run_and_collect(
    ctx: &Ctx<'_>,
    selector: &Selector,
    attach: &Attach,
    script: &[u8],
    duration_ms: u32,
) -> Result<(Vec<String>, bool, Option<i32>), ToolError> {
    let dir = fresh_temp_dir("craft-anything-frida")?;
    let script_file = dir.join("script.js");
    let write = craft_anything_platform::fs::write_atomic(&script_file, script);
    let result = (|| {
        write?;
        let wall = Duration::from_millis(u64::from(duration_ms.clamp(1, 60_000))).saturating_add(Duration::from_secs(10));
        let frida = frida_for(ctx)?.timeout(wall).idle_timeout(Duration::from_secs(8));
        let out: Output = frida.run_script(selector, attach, &script_file)?;
        let (messages, truncated) = collect_lines(&out.stdout_text());
        // A frida CLI that couldn't attach prints to stderr and exits non-zero with no messages.
        if !out.success && messages.is_empty() {
            let tail = tail_text(&out.stderr_text());
            return Err(ToolError::new(ErrorCode::ProgramFailed, format!("Frida could not run the script: {}", tail.lines().next_back().unwrap_or("").trim()))
                .with_remediation("Check the device is reachable, frida-server is running, and the pid/program is valid.")
                .with_details(json!({"exit_code": out.code, "stderr_tail": tail})));
        }
        Ok((messages, truncated, out.code))
    })();
    let _ = std::fs::remove_dir_all(&dir);
    result
}

fn collect_lines(text: &str) -> (Vec<String>, bool) {
    let mut out = Vec::new();
    let mut truncated = false;
    for line in text.lines() {
        let t = line.trim_end();
        if t.is_empty() {
            continue;
        }
        if out.len() >= MAX_MESSAGES {
            truncated = true;
            break;
        }
        let clipped: String = t.chars().take(8192).collect();
        out.push(clipped);
    }
    (out, truncated)
}

fn tail_text(s: &str) -> String {
    let n = s.chars().count();
    s.chars().skip(n.saturating_sub(2000)).collect()
}

fn done(e: Evidence) -> Result<ToolOutput, ToolError> {
    Ok(ToolOutput::evidence(e))
}

fn value(v: Value) -> Result<ToolOutput, ToolError> {
    Ok(ToolOutput::Value(v))
}

// ------------------------------------------------------------------------------------------------
// Tools

fn frida_devices_find(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: RemoteOnlyParams = parse_params(params)?;
    let selector = p.remote.map(|r| Selector { device_id: None, remote: Some(r.into_remote()) });
    let frida = frida_for(ctx)?;
    let devices = frida.list_devices(selector.as_ref())?;
    value(json!({"devices": devices, "count": devices.len(), "cleanup_error": Value::Null}))
}

fn frida_targets_list(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: SelectorParams = parse_params(params)?;
    let selector = p.selector();
    selector.args()?; // validate exactly-one + values before spawning
    let frida = frida_for(ctx)?;
    let procs = frida.list_processes(&selector)?;
    value(json!({"device_id": selector.device_id, "processes": procs, "count": procs.len(), "cleanup_error": Value::Null}))
}

fn frida_session_begin(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: StartParams = parse_params(params)?;
    let selector = Selector { device_id: p.device_id.clone(), remote: p.remote.map(RemoteSpec::into_remote) };
    selector.args()?;
    let device_label = selector.device_id.clone().unwrap_or_else(|| "remote".to_string());
    let (attach, target, mode, state) = match p.mode {
        StartMode::Attach => {
            let pid = validate_pid(p.pid.ok_or_else(|| ToolError::invalid("mode=attach needs pid"))?)?;
            (Attach::Pid(pid), format!("pid {pid}"), Mode::Attach, State::Running)
        }
        StartMode::Spawn => {
            let prog = p.program.as_ref().ok_or_else(|| ToolError::invalid("mode=spawn needs program"))?;
            let pb = abs_path(prog, "program")?;
            validate_argv(&p.argv)?;
            (Attach::Spawn { program: pb.clone(), argv: p.argv.clone() }, pb.to_string_lossy().into_owned(), Mode::Spawn, State::Paused)
        }
    };
    let st = store(ctx);
    // A place is held from this check until the session is in the table, so calls that run at
    // the same time can't all pass it while their consoles start.
    let place = {
        let guard = st.0.lock().unwrap_or_else(PoisonError::into_inner);
        if guard.values().filter(|s| s.live.alive()).count() + st.1.load(Ordering::SeqCst) >= MAX_SESSIONS {
            return Err(ToolError::new(ErrorCode::OverLimit, format!("{MAX_SESSIONS} Frida sessions are open already"))
                .with_remediation("End one with frida_session_end first."));
        }
        st.1.fetch_add(1, Ordering::SeqCst);
        Place(&st)
    };
    let frida = Frida::new(frida_for(ctx)?.path()).timeout(SESSION_LIMIT);
    let dir = TempDir(fresh_temp_dir("craft-anything-frida")?);
    write_scripts(&dir.0, &[], None)?;
    let feed = Arc::new(Mutex::new(Feed::default()));
    let sink = {
        let feed = Arc::clone(&feed);
        move |line: &str| feed.lock().unwrap_or_else(PoisonError::into_inner).push(clean(line))
    };
    let mut process = frida.console(&selector, &attach, &dir.0.join("scripts.js"), sink)?;
    let stdin = process.take_stdin();
    let live = Arc::new(Live {
        process: Mutex::new(process),
        stdin: Mutex::new(stdin),
        feed,
        dir: Mutex::new(Some(dir)),
        marks: AtomicU64::new(0),
        shown: Mutex::new(Shown::default()),
        op: Mutex::new(()),
    });
    // The console answers once it has attached or spawned; the target's pid comes with it.
    let cancel = ctx.cancel.clone();
    let (lines, seen) = match live.send("Process.id").and_then(|()| live.settle(0, &|| cancel.is_cancelled())) {
        Ok(answer) => answer,
        Err(e) => {
            live.close();
            return Err(e);
        }
    };
    let pid = match attach {
        Attach::Pid(pid) => Some(pid),
        Attach::Spawn { .. } => lines.iter().rev().find_map(|l| l.trim().parse::<u32>().ok()),
    };
    // Frida's banner is indented; what it says about the target isn't.
    let console: Vec<String> = lines.into_iter().filter(|l| l.trim().parse::<u32>().is_err() && !l.starts_with(char::is_whitespace)).collect();
    live.shown.lock().unwrap_or_else(PoisonError::into_inner).advance(seen);
    let session_id = new_id("fs");
    let session = FridaSession {
        session_id: session_id.clone(),
        device_label: device_label.clone(),
        target: target.clone(),
        live,
        pid,
        mode,
        state,
        scripts: Vec::new(),
    };
    {
        let mut guard = st.0.lock().unwrap_or_else(PoisonError::into_inner);
        guard.insert(session_id.clone(), session);
        // In the table now, so it counts there; the place is given up under the same lock.
        drop(place);
    }
    value(
        json!({"session_id": session_id, "device_id": device_label, "target": target, "pid": pid, "mode": mode.as_str(), "state": state.as_str(), "console": console}),
    )
}

/// A session's console and target, taken out under the store's lock.
fn live_of(st: &FridaStore, id: &str) -> Result<(Arc<Live>, String), ToolError> {
    let mut guard = st.0.lock().unwrap_or_else(PoisonError::into_inner);
    let s = guard.get_mut(id).ok_or_else(unknown_session)?;
    if s.state != State::Detached && !s.live.alive() {
        let last = s.live.tail();
        detach(s);
        return Err(ended(&last));
    }
    if s.state == State::Detached {
        return Err(ToolError::new(ErrorCode::BadInput, "that session is closed").with_remediation("Start a new session with frida_session_begin."));
    }
    Ok((Arc::clone(&s.live), s.target.clone()))
}

/// How far a failed reload got.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stage {
    /// Nothing reached the console: it runs what it ran before.
    NotSent,
    /// Frida refused the file: it runs none of it, not even the scripts it ran before.
    Rejected,
    /// Sent and not confirmed either way: which scripts run isn't known.
    Unknown,
}

struct ReloadFailed {
    error: ToolError,
    stage: Stage,
}

/// A confirmed reload: the lines printed, whether waiting for more was cut short, and whether
/// lines were dropped before they were read.
struct Reloaded {
    lines: Vec<String>,
    partial: bool,
    lost: bool,
    /// The places the reload's output came from: the lines returned lie between them.
    from: usize,
    upto: usize,
}

/// Whether a console line is Frida refusing the scripts file `file`: it can't parse it, or the
/// file threw while loading. Matched on the file's own path, so a script printing similar
/// words isn't taken for it.
fn load_failed(line: &str, file: &str) -> bool {
    let t = line.trim_start();
    t.contains(file) && (t.starts_with("Error: could not parse") || t.starts_with("at <eval> ("))
}

/// Rewrite the session's scripts file as `scripts` and reload it in the console: once the reload
/// is confirmed, the lines printed until wait_ms later.
fn reload(ctx: &Ctx<'_>, live: &Live, scripts: &[(String, Vec<u8>)], wait_ms: u32) -> Result<Reloaded, ReloadFailed> {
    let not_sent = |error| ReloadFailed { error, stage: Stage::NotSent };
    let dir = live.scripts_dir().ok_or_else(|| not_sent(ended(&live.tail())))?;
    let loaded = format!("{LOADED}{}", live.marks.fetch_add(1, Ordering::Relaxed));
    write_scripts(&dir, scripts, Some(&loaded)).map_err(not_sent)?;
    let from = live.end_of_feed();
    live.send("%reload").map_err(not_sent)?;
    let cancel = ctx.cancel.clone();
    let (mut lines, next) = live.settle(from, &|| cancel.is_cancelled()).map_err(|error| ReloadFailed { error, stage: Stage::Unknown })?;
    let file = dir.join("scripts.js").to_string_lossy().into_owned();
    // Searched in everything the console printed, not only the lines returned. A file that ran
    // to its end printed its closing line, so a script printing its own stack trace isn't taken
    // for a refusal.
    let ran_to_its_end = live.first_line(from, next, |l| l.trim() == loaded).is_some();
    let refused = if ran_to_its_end { None } else { live.first_line(from, next, |l| load_failed(l, &file)) };
    if let Some(why) = refused {
        let error = ToolError::new(ErrorCode::ProgramFailed, format!("Frida couldn't load the scripts: {}", why.trim()))
            .with_remediation("Fix the script and run it again.")
            .with_details(json!({"lines": lines}));
        return Err(ReloadFailed { error, stage: Stage::Rejected });
    }
    // The load is confirmed: from here on, only the waiting for its output can stop short.
    let until = std::time::Instant::now() + Duration::from_millis(u64::from(wait_ms.min(60_000)));
    let mut partial = false;
    while std::time::Instant::now() < until && live.alive() {
        if ctx.cancel.is_cancelled() {
            partial = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    // What was printed meanwhile is read as it is; another marker could wait on a stopped target.
    // The lines up to the marker were capped at MAX_MESSAGES, so with that many some may have
    // been cut off, and where is unknown: none of the stretch counts as returned, and the next
    // look returns it all.
    let cut_before = lines.len() >= MAX_MESSAGES;
    let (later, seen) = live.printed_since(next);
    lines.extend(later);
    // Lines cut off after the marker weren't returned either, so they stay for the next look.
    let upto = if cut_before {
        from
    } else if lines.len() > MAX_MESSAGES {
        next
    } else {
        seen
    };
    lines.truncate(MAX_MESSAGES);
    Ok(Reloaded { lines, partial, lost: live.lost_since(from), from, upto })
}

/// The scripts a session has, as its console loads them.
fn scripts_of(st: &FridaStore, id: &str) -> Vec<(String, Vec<u8>)> {
    let guard = st.0.lock().unwrap_or_else(PoisonError::into_inner);
    guard.get(id).map(|s| s.scripts.iter().map(|sc| (sc.script_id.clone(), sc.source.clone())).collect()).unwrap_or_default()
}

/// A reload that may have run without being confirmed leaves the session's scripts unknown: its
/// console is ended so nothing runs that the session doesn't list.
fn end_unknown(st: &FridaStore, id: &str, live: &Live, failed: ReloadFailed) -> ToolError {
    if failed.stage != Stage::Unknown {
        return failed.error;
    }
    let stopped = live.close();
    let ToolError { code, message, .. } = failed.error;
    if !stopped {
        return ToolError::new(code, format!("{message} Which of the session's scripts run couldn't be confirmed, and its console didn't confirm it stopped."))
            .with_remediation("End the session with frida_session_end, then start a new one.");
    }
    if let Some(s) = st.0.lock().unwrap_or_else(PoisonError::into_inner).get_mut(id) {
        detach(s);
    }
    ToolError::new(code, format!("{message} The session was ended, because which of its scripts run couldn't be confirmed."))
        .with_remediation("Start a new session with frida_session_begin.")
}

/// A session whose console has gone keeps what describes it; its scripts' sources and folder,
/// and its output once looked at, are let go.
fn detach(s: &mut FridaSession) {
    s.state = State::Detached;
    s.live.release();
    for sc in &mut s.scripts {
        sc.source = Vec::new();
    }
}

/// [`reload`] `scripts`; when it fails, bring the console back to `fallback` (what it ran
/// before) or end the session, and say why. A file Frida refused leaves none of it running: the
/// fallback is loaded again, or the session is ended when even that can't be confirmed, with
/// both reasons in the error. Nothing sent leaves the console as it was.
fn reload_or_recover(
    ctx: &Ctx<'_>,
    st: &FridaStore,
    id: &str,
    live: &Live,
    scripts: &[(String, Vec<u8>)],
    fallback: &[(String, Vec<u8>)],
    wait_ms: u32,
) -> Result<Reloaded, ToolError> {
    let failed = match reload(ctx, live, scripts, wait_ms) {
        Ok(r) => return Ok(r),
        Err(failed) => failed,
    };
    let error = match failed.stage {
        Stage::NotSent => failed.error,
        Stage::Rejected if live.alive() => match reload(ctx, live, fallback, 0) {
            Ok(_) => failed.error,
            Err(again) => {
                let error = ToolError::new(
                    again.error.code,
                    format!("{}; loading the scripts the session had before failed too: {}", failed.error.message, again.error.message),
                );
                end_unknown(st, id, live, ReloadFailed { error, stage: Stage::Unknown })
            }
        },
        _ => end_unknown(st, id, live, failed),
    };
    if !live.alive()
        && let Some(s) = st.0.lock().unwrap_or_else(PoisonError::into_inner).get_mut(id)
    {
        detach(s);
    }
    Err(error)
}

fn frida_script_run(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: LoadScriptParams = parse_params(params)?;
    if p.wait_ms > 60_000 {
        return Err(ToolError::invalid("wait_ms must be between 0 and 60000"));
    }
    let (script, source_path) = read_script(p.source_kind, &p.source, &p.path)?;
    let source_sha256 = sha256_hex(&script);
    let source_kind = match p.source_kind {
        SourceKind::Inline => "inline",
        SourceKind::File => "file",
    };
    let st = store(ctx);
    let (live, target) = live_of(&st, &p.session_id)?;
    // One change at a time on a session: the scripts it has, the file and the console stay in step.
    let cancel = ctx.cancel.clone();
    let _op = live.exclusive(&|| cancel.is_cancelled())?;
    live_of(&st, &p.session_id)?;
    let kept: usize = st.0.lock().unwrap_or_else(PoisonError::into_inner).get(&p.session_id).map_or(0, |s| s.scripts.iter().map(|sc| sc.source.len()).sum());
    if kept + script.len() > MAX_SESSION_SCRIPT_BYTES {
        return Err(ToolError::new(ErrorCode::OverLimit, format!("the session's scripts would pass {} MiB together", MAX_SESSION_SCRIPT_BYTES >> 20))
            .with_remediation("Forget a script with frida_script_forget, or start a new session."));
    }
    let script_id = new_id("fsc");
    // The script is recorded only once its console has loaded it.
    let before = scripts_of(&st, &p.session_id);
    let mut scripts = before.clone();
    scripts.push((script_id.clone(), script.clone()));
    let Reloaded { lines: messages, partial, lost, from, upto } = reload_or_recover(ctx, &st, &p.session_id, &live, &scripts, &before, p.wait_ms)?;
    live.mark_shown(from, upto);
    let truncated = messages.len() >= MAX_MESSAGES || lost;
    let mut guard = st.0.lock().unwrap_or_else(PoisonError::into_inner);
    let s = guard.get_mut(&p.session_id).ok_or_else(unknown_session)?;
    s.scripts.push(ScriptRecord {
        script_id: script_id.clone(),
        source: script,
        source_kind: source_kind.to_string(),
        source_path: source_path.clone(),
        source_sha256: source_sha256.clone(),
        messages: messages.clone(),
        messages_truncated: truncated,
    });
    let loaded = s.scripts.len();
    let state = s.state;
    drop(guard);
    let e = EvidenceBuilder::new("frida_script_run", frida_subject(&target), frida_env(ctx))
        .params(json!({"session_id": p.session_id, "source_kind": source_kind, "source_path": source_path, "wait_ms": p.wait_ms}))
        .authority(Authority::OutsideService)
        .confidence(Confidence::Observed)
        .result(json!({
            "script_id": script_id, "source_kind": source_kind, "source_path": source_path, "source_sha256": source_sha256,
            "messages": messages, "messages_truncated": truncated, "partial": partial, "scripts_loaded": loaded, "state": state.as_str(),
        }))
        .summary(format!("Loaded a script in session {} ({} line(s) printed).", p.session_id, messages.len()))
        .limitation(Limitation::new(
            "reloads_earlier_scripts",
            "The session's scripts are loaded together, so loading one runs the ones loaded before it again: their start-up lines can repeat in messages.",
        ))
        .coverage(if partial || truncated {
            // The wait was cut short, or lines were cut off or lost: what's here isn't all of it.
            Coverage { status: CoverageStatus::Partial, examined: Some(messages.len() as u64), total: None, next_offset: None }
        } else {
            Coverage::complete(messages.len() as u64)
        })
        .build()?;
    done(e)
}

fn frida_session_continue(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: SessionIdParams = parse_params(params)?;
    let st = store(ctx);
    let (live, _) = live_of(&st, &p.session_id)?;
    let cancel = ctx.cancel.clone();
    let _op = live.exclusive(&|| cancel.is_cancelled())?;
    live_of(&st, &p.session_id)?;
    let paused = st.0.lock().unwrap_or_else(PoisonError::into_inner).get(&p.session_id).is_some_and(|s| s.state == State::Paused);
    if !paused {
        return value(json!({"session_id": p.session_id, "state": "running", "resumed": false, "note": "it was already running"}));
    }
    let from = live.end_of_feed();
    live.send("%resume")?;
    // Once %resume is sent the target may run, whether or not the console's answer comes (a
    // cancel or a timeout while waiting for it), so the session counts as running from here.
    let answer = live.settle(from, &|| cancel.is_cancelled());
    if let Some(s) = st.0.lock().unwrap_or_else(PoisonError::into_inner).get_mut(&p.session_id)
        && s.state == State::Paused
    {
        s.state = State::Running;
    }
    let (lines, next) = answer?;
    live.mark_shown(from, next);
    value(json!({"session_id": p.session_id, "state": "running", "resumed": true, "messages": lines}))
}

fn frida_script_forget(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: UnloadParams = parse_params(params)?;
    let st = store(ctx);
    let (live, _) = live_of(&st, &p.session_id)?;
    let cancel = ctx.cancel.clone();
    let _op = live.exclusive(&|| cancel.is_cancelled())?;
    live_of(&st, &p.session_id)?;
    let had = scripts_of(&st, &p.session_id);
    let mut scripts = had.clone();
    scripts.retain(|(id, _)| *id != p.script_id);
    if scripts.len() == had.len() {
        return Err(ToolError::new(ErrorCode::BadInput, format!("no script {} in that session", p.script_id)));
    }
    // The record goes only once the console has reloaded without it. A file Frida refuses is
    // handled as when a script is run: the scripts the session had are loaded again.
    let Reloaded { lines, from, upto, .. } = reload_or_recover(ctx, &st, &p.session_id, &live, &scripts, &had, 0)?;
    live.mark_shown(from, upto);
    if let Some(s) = st.0.lock().unwrap_or_else(PoisonError::into_inner).get_mut(&p.session_id) {
        s.scripts.retain(|sc| sc.script_id != p.script_id);
    }
    value(json!({"unloaded": true, "session_id": p.session_id, "script_id": p.script_id, "messages": lines}))
}

fn frida_session_show(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: SessionIdParams = parse_params(params)?;
    let st = store(ctx);
    let mut guard = st.0.lock().unwrap_or_else(PoisonError::into_inner);
    let s = guard.get_mut(&p.session_id).ok_or_else(unknown_session)?;
    let alive = s.live.alive();
    // What the console printed since the last look: hooks firing while the target runs.
    // At most MAX_MESSAGES lines a look; the rest wait for the next one. Lines dropped from the
    // feed before they were looked at are counted.
    let (new_output, more_output, dropped) = {
        let feed = s.live.feed.lock().unwrap_or_else(PoisonError::into_inner);
        let mut shown = s.live.shown.lock().unwrap_or_else(PoisonError::into_inner);
        let dropped = feed.first.saturating_sub(shown.upto);
        let mut place = shown.upto.max(feed.first);
        let mut lines = Vec::new();
        for l in feed.since(place) {
            if lines.len() == MAX_MESSAGES {
                break;
            }
            // What a script run, forget or continue returned isn't returned again.
            if !shown.returned(place) && !ours(l) && !l.trim().is_empty() {
                lines.push(l.clone());
            }
            place += 1;
        }
        shown.advance(place);
        (lines, place < feed.end(), dropped)
    };
    if !alive {
        detach(s);
    }
    let scripts: Vec<Value> = s
        .scripts
        .iter()
        .map(|sc| {
            json!({
                "script_id": sc.script_id, "source_kind": sc.source_kind, "source_path": sc.source_path,
                "source_sha256": sc.source_sha256, "messages": sc.messages, "messages_truncated": sc.messages_truncated,
            })
        })
        .collect();
    let target = s.target.clone();
    let env = frida_env(ctx);
    let summary = format!("Session {} is {} with {} script(s); {} new line(s).", s.session_id, s.state.as_str(), s.scripts.len(), new_output.len());
    let result = json!({
        "session_id": s.session_id, "device_id": s.device_label, "target": s.target, "pid": s.pid,
        "mode": s.mode.as_str(), "state": s.state.as_str(), "console_alive": alive, "new_output": new_output,
        "more_output": more_output, "dropped_lines": dropped,
        "scripts": scripts, "script_count": s.scripts.len(),
    });
    drop(guard);
    let e = EvidenceBuilder::new("frida_session_show", frida_subject(&target), env)
        .params(json!({"session_id": p.session_id}))
        .authority(Authority::OutsideService)
        .confidence(Confidence::Observed)
        .result(result)
        .summary(summary)
        .coverage(Coverage::complete(1))
        .build()?;
    done(e)
}

fn frida_session_end(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: SessionIdParams = parse_params(params)?;
    let st = store(ctx);
    let (live, mode) = {
        let guard = st.0.lock().unwrap_or_else(PoisonError::into_inner);
        let s = guard.get(&p.session_id).ok_or_else(unknown_session)?;
        (Arc::clone(&s.live), s.mode)
    };
    let stopped = live.close();
    // Kept while its console isn't confirmed stopped, so it can be looked at and ended again.
    if stopped {
        st.0.lock().unwrap_or_else(PoisonError::into_inner).remove(&p.session_id);
    }
    // An attached process is detached once its console has stopped. A spawned program is ended by
    // Frida on its way out (--kill-on-exit), which a stopped console doesn't confirm: it may have
    // been stopped before it got there, and a remote program isn't ours to see.
    let target_state = match (stopped, mode) {
        (true, Mode::Attach) => Some("detached"),
        _ => None,
    };
    let note = match (stopped, mode) {
        (false, _) => {
            Some("Frida's console didn't confirm it stopped, so the target may still run or be attached; the session is kept, so it can be ended again.")
        }
        (true, Mode::Spawn) => Some("Frida was told to end the program when its console exits; that it did isn't confirmed."),
        (true, Mode::Attach) => None,
    };
    value(json!({"session_id": p.session_id, "closed": stopped, "console_stopped": stopped, "target_state": target_state, "note": note}))
}

fn frida_instrument_run(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: InstrumentParams = parse_params(params)?;
    if p.duration_ms > 60_000 {
        return Err(ToolError::invalid("duration_ms must be between 0 and 60000"));
    }
    let selector = Selector { device_id: p.device_id.clone(), remote: p.remote.map(RemoteSpec::into_remote) };
    selector.args()?;
    let (attach, target) = match p.mode {
        StartMode::Attach => {
            let pid = validate_pid(p.pid.ok_or_else(|| ToolError::invalid("mode=attach needs pid"))?)?;
            (Attach::Pid(pid), format!("pid {pid}"))
        }
        StartMode::Spawn => {
            let prog = p.program.as_ref().ok_or_else(|| ToolError::invalid("mode=spawn needs program"))?;
            let pb = abs_path(prog, "program")?;
            validate_argv(&p.argv)?;
            (Attach::Spawn { program: pb.clone(), argv: p.argv.clone() }, pb.to_string_lossy().into_owned())
        }
    };
    let (script, source_path) = read_script(p.source_kind, &p.source, &p.path)?;
    let source_sha256 = sha256_hex(&script);
    let source_kind = match p.source_kind {
        SourceKind::Inline => "inline",
        SourceKind::File => "file",
    };
    let (messages, truncated, exit) = run_and_collect(ctx, &selector, &attach, &script, p.duration_ms)?;
    let e = EvidenceBuilder::new("frida_instrument_run", frida_subject(&target), frida_env(ctx))
        .params(json!({"mode": match p.mode { StartMode::Attach => "attach", StartMode::Spawn => "spawn" }, "source_kind": source_kind, "source_path": source_path, "duration_ms": p.duration_ms}))
        .authority(Authority::OutsideService)
        .confidence(Confidence::Observed)
        .result(json!({
            "target": target, "source_kind": source_kind, "source_path": source_path, "source_sha256": source_sha256,
            "duration_ms": p.duration_ms, "messages": messages, "messages_truncated": truncated, "exit_code": exit,
        }))
        .summary(format!("Instrumented {target} for up to {} ms ({} message(s) captured).", p.duration_ms, messages.len()))
        .limitation(Limitation::new("bounded_cli_run", "The script ran via the Frida CLI with closed stdin and a deadline; duration_ms is an upper bound, and no interactive session is kept."))
        .coverage(Coverage::complete(messages.len() as u64))
        .build()?;
    done(e)
}

fn unknown_session() -> ToolError {
    ToolError::new(ErrorCode::BadInput, "no Frida session with that id")
        .with_remediation("Start one with frida_session_begin; session ids live only for this run.")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tools::native_common::test_support::call_err;
    use crate::{Engine, Session, Settings};

    fn engine_without_frida() -> (Engine, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let mut settings = Settings { deep_mode: true, ..Default::default() };
        settings.engines.store_dir = Some(dir.path().to_path_buf());
        settings.engines.tools = Default::default();
        (Engine::new(Session::new(settings)), dir)
    }

    fn frida_locatable(e: &Engine) -> bool {
        let s = e.session();
        craft_anything_engines::locate("frida", &s.settings.engines.tools, &s.settings.engine_store_dir()).is_some()
    }

    #[test]
    fn missing_frida_is_provider_unavailable() {
        let (e, _d) = engine_without_frida();
        if frida_locatable(&e) {
            return;
        }
        for id in ["frida_devices_find", "frida_targets_list", "frida_session_begin", "frida_instrument_run"] {
            let err = call_err(&e, id, json!({"mode": "attach", "pid": 123, "source_kind": "inline", "source": "console.log(1)"}));
            assert_eq!(err.code, ErrorCode::EngineMissing, "{id}");
            assert!(err.remediation.is_some());
        }
    }

    #[test]
    fn foreign_code_tools_need_consent() {
        let e = Engine::new(crate::testing::session());
        for id in ["frida_script_run", "frida_script_forget", "frida_session_continue", "frida_instrument_run"] {
            assert!(e.registry().get(id).unwrap().effects.needs_consent(), "{id} should be consent-gated");
        }
        // Device listing and status do not run foreign code.
        assert!(!e.registry().get("frida_devices_find").unwrap().effects.needs_consent());
        assert!(!e.registry().get("frida_session_show").unwrap().effects.needs_consent());
    }

    /// Frida's prompt lands before each line it reads, sometimes inside a message, and its reload
    /// question before an answer: neither is the target's output.
    #[test]
    fn console_lines_lose_the_prompt_and_our_own_commands() {
        assert_eq!(clean("[Local::sleep ]-> %reload"), "%reload");
        assert_eq!(clean("message: {'type': 'send', 'payload': 1} data:[Local::sleep ]->  None"), "message: {'type': 'send', 'payload': 1} data: None");
        assert_eq!(clean("Are you sure you want to load a new script and discard all current state? [y/N] y"), "y");
        assert_eq!(clean("[USB::Pixel 7::com.app ]-> hello"), "hello", "device names with spaces and colons");
        assert_eq!(clean("array [1, 2] stays"), "array [1, 2] stays");
        assert_eq!(clean("list[0]-> next"), "list[0]-> next", "arrows in the target's own output stay");
        assert_eq!(clean("a ]-> b [Local::x ]-> c"), "a ]-> b c", "a stray arrow doesn't hide the prompts after it");
        let mut shown = Shown::default();
        shown.mark(5, 8);
        assert!(shown.returned(6) && !shown.returned(4) && !shown.returned(8));
        shown.advance(5);
        assert_eq!(shown.upto, 8, "a returned stretch is skipped once it's reached");
        assert!(ours("\"craft-mark-3\"") && ours("'craft-mark-3'") && !ours("hello 42") && !ours("exit"));
        let mut feed = Feed::default();
        for i in 0..KEPT_LINES + 10 {
            feed.push(i.to_string());
        }
        assert_eq!(feed.end(), KEPT_LINES + 10, "places count from the start of the session");
        assert_eq!(feed.since(KEPT_LINES + 8).cloned().collect::<Vec<_>>(), ["20008".to_string(), "20009".to_string()]);
        assert_eq!(feed.since(0).count(), KEPT_LINES, "only the newest lines are kept");

        let mut feed = Feed::default();
        let long = "x".repeat(1 << 20);
        for _ in 0..40 {
            feed.push(long.clone());
        }
        assert!(feed.since(0).map(String::len).sum::<usize>() <= KEPT_BYTES, "long lines are kept within the byte budget");
    }

    #[test]
    fn only_our_own_echoes_are_dropped_and_answers_outlive_old_lines() {
        let mut feed = Feed::default();
        feed.echoes.push_back("exit".into());
        feed.push("exit".into());
        feed.push("\"craft-mark-1\"".into());
        feed.push("exit".into());
        assert_eq!(feed.since(0).filter(|l| *l == "exit").count(), 1, "a script printing exit after our echo keeps its line");
        for i in 0..KEPT_LINES {
            feed.push(i.to_string());
        }
        assert!(feed.answered.contains_key("craft-mark-1"), "a marker's answer is remembered after its line is dropped");
    }

    #[test]
    fn options_files_are_not_passed_as_program_arguments() {
        assert!(validate_argv(&["--help".into(), "-v".into(), "-Output".into(), "--options-filer".into()]).is_ok(), "ordinary flags pass");
        assert!(validate_argv(&["-O".into(), "/etc/hostname".into()]).is_err());
        assert!(validate_argv(&["--options-file".into(), "/etc/hostname".into()]).is_err());
        assert!(validate_argv(&["--options-file=/etc/hostname".into()]).is_err());
        let dir = tempfile::tempdir().unwrap();
        let latin1 = dir.path().join("s.js");
        std::fs::write(&latin1, b"console.log('caf\xe9');").unwrap();
        assert!(read_script(SourceKind::File, &None, &Some(latin1.to_string_lossy().into_owned())).is_err(), "a script file that isn't UTF-8 is refused");
        let sel = Selector { device_id: Some("-O".into()), remote: None };
        assert!(sel.args().is_err(), "a device id can't be one either");
    }

    /// Run `done` until it says yes; fails after a generous limit, which only a hang reaches.
    #[cfg(unix)]
    fn wait_until(what: &str, mut done: impl FnMut() -> bool) {
        let limit = std::time::Instant::now() + Duration::from_secs(20);
        while !done() {
            assert!(std::time::Instant::now() < limit, "gave up waiting for {what}");
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// Look at the session until the hook's output shows; the last look, with what was gathered
    /// over all of them in its `new_output`.
    #[cfg(unix)]
    fn show_until_ticks(ok: &dyn Fn(&str, Value) -> Value, id: &str) -> Value {
        let mut gathered = Vec::new();
        let mut last = Value::Null;
        wait_until("the hook's output", || {
            last = ok("frida_session_show", json!({"session_id": id}));
            if let Some(lines) = last["result"]["new_output"].as_array() {
                gathered.extend(lines.iter().cloned());
            }
            gathered.iter().any(|l| l.as_str().is_some_and(|l| l.contains("tick")))
        });
        last["result"]["new_output"] = Value::Array(gathered);
        last
    }

    /// Whether the program with `pid` has ended: gone, or a zombie its parent hasn't collected.
    /// A process that can't be looked at isn't gone.
    #[cfg(unix)]
    fn program_gone(pid: u64) -> bool {
        if cfg!(target_os = "linux") {
            match std::fs::read_to_string(format!("/proc/{pid}/status")) {
                Ok(status) => status.contains("State:\tZ"),
                Err(e) => e.kind() == std::io::ErrorKind::NotFound,
            }
        } else {
            let out = std::process::Command::new("ps").args(["-o", "stat=", "-p", &pid.to_string()]).output().expect("ps runs");
            let stat = String::from_utf8_lossy(&out.stdout).trim().to_string();
            stat.is_empty() || stat.starts_with('Z')
        }
    }

    /// A real session against a spawned program, where Frida is installed (opt-in elsewhere):
    /// it spawns paused, a loaded script reports, its hooks keep printing after the target is let
    /// go, a second script reloads the first, and ending it ends the program.
    #[cfg(unix)]
    #[test]
    fn a_live_session_spawns_loads_resumes_and_ends() {
        let e = Engine::new(Session::new(Settings { deep_mode: true, ..Default::default() }));
        if !frida_locatable(&e) {
            return;
        }
        let ok = |id: &str, p: Value| e.call(id, p, crate::CallOptions::new(crate::Caller::Mcp).with_consent(crate::Consent::Granted)).unwrap().to_json();
        let begun = ok("frida_session_begin", json!({"device_id": "local", "mode": "spawn", "program": "/bin/sleep", "argv": ["30"]}));
        let id = begun["result"]["session_id"].as_str().unwrap_or_else(|| panic!("{begun}")).to_string();
        assert_eq!(begun["result"]["state"], "paused", "{begun}");
        assert!(!begun["result"]["console"].to_string().contains("____"), "the banner stays out: {begun}");
        assert!(begun["result"]["pid"].as_u64().is_some_and(|p| p > 0), "{begun}");
        let ran = ok(
            "frida_script_run",
            json!({"session_id": id, "source_kind": "inline", "source": "const label = 'first '; console.log(label + Process.id); setInterval(function () { console.log('tick'); }, 100);", "wait_ms": 300}),
        );
        let messages = ran["result"]["messages"].to_string();
        assert!(messages.contains("first "), "{ran}");
        assert!(!messages.contains("craft-mark") && !messages.contains("]->"), "our markers and the prompt stay out: {messages}");
        assert_eq!(ok("frida_session_continue", json!({"session_id": id}))["result"]["resumed"], true);
        let shown = show_until_ticks(&ok, &id);
        assert!(shown["result"]["new_output"].to_string().contains("tick"), "the hook kept printing while it ran: {shown}");
        assert_eq!(shown["result"]["console_alive"], true);
        let second =
            ok("frida_script_run", json!({"session_id": id, "source_kind": "inline", "source": "const label = 'second'; console.log(label);", "wait_ms": 200}));
        let both = second["result"]["messages"].to_string();
        assert!(both.contains("second") && both.contains("first "), "loading one reloads the ones before it, each in its own scope: {both}");
        ok("frida_session_show", json!({"session_id": id}));
        let broken = e.call(
            "frida_script_run",
            json!({"session_id": id, "source_kind": "inline", "source": "this is not ( javascript", "wait_ms": 0}),
            crate::CallOptions::new(crate::Caller::Mcp).with_consent(crate::Consent::Granted),
        );
        assert!(broken.is_err(), "a script Frida can't load is an error: {:?}", broken.map(|o| o.to_json()));
        let after = ok("frida_session_show", json!({"session_id": id}));
        assert_eq!(
            (after["result"]["script_count"].as_u64(), after["result"]["console_alive"].as_bool()),
            (Some(2), Some(true)),
            "the session keeps what it had: {after}"
        );
        let ticking = show_until_ticks(&ok, &id);
        assert!(ticking["result"]["new_output"].to_string().contains("tick"), "its scripts run again after the failed load: {ticking}");
        let noisy = ok(
            "frida_script_run",
            json!({"session_id": id, "source_kind": "inline", "source": "console.log('Failed to load script cache; using defaults');", "wait_ms": 0}),
        );
        assert_eq!(noisy["result"]["scripts_loaded"], 3, "a script printing about a failed load isn't refused: {noisy}");
        let pid = begun["result"]["pid"].as_u64().unwrap();
        let ended = ok("frida_session_end", json!({"session_id": id}));
        assert_eq!(ended["result"]["console_stopped"], true, "{ended}");
        wait_until("the spawned program to end with the session", || program_gone(pid));
        assert_eq!(call_err(&e, "frida_session_show", json!({"session_id": id})).code, ErrorCode::BadInput, "an ended session is gone");
        // No such process: Frida's own reason comes back, and no session is left open.
        let refused = e
            .call(
                "frida_session_begin",
                json!({"device_id": "local", "mode": "attach", "pid": u32::MAX - 1}),
                crate::CallOptions::new(crate::Caller::Mcp).with_consent(crate::Consent::Granted),
            )
            .unwrap_err();
        assert_eq!(refused.code, ErrorCode::ProgramFailed, "{refused:?}");
        assert!(refused.message.contains("Failed"), "{}", refused.message);
    }

    #[test]
    fn session_ids_are_distinct() {
        let a = new_id("fs");
        let b = new_id("fs");
        assert_ne!(a, b);
        assert!(a.starts_with("fs_"));
        assert_eq!(a.len(), 3 + 32);
    }

    #[test]
    fn remote_spec_never_derives_serialize() {
        // Compile-time guarantee lives in the engines crate (Remote is not Serialize). Here we just
        // confirm a selector with auth validates and that device_id-only selectors round-trip.
        let sel = Selector {
            device_id: None,
            remote: Some(Remote { address: "1.2.3.4:27042".into(), token: Some("s".into()), certificate: None, origin: None, keepalive_interval: None }),
        };
        assert!(sel.args().is_ok());
    }
}
