//! Live Frida sessions, held between calls.
//!
//! A [`LiveSession`] is one `frida` REPL process that holds the attach to a process, or a program
//! it spawned paused until [`LiveSession::resume`] (and ends when the session does). Each loaded script runs in its own quiet
//! `frida -q -t inf` [`ScriptHost`] attached to the same process, so a script is unloaded by ending
//! only its host, and the session goes on. Both are driven through the Frida CLI's documented
//! options and its REPL's line input; nothing here links to Frida.
//!
//! The REPL echoes input and prompts on the same stream as results, so each wait sends a marker
//! expression and reads until the marker's value comes back: the REPL handles one line at a time,
//! so every line sent before the marker has been handled by then.

use crate::frida::{Attach, Frida, Selector};
use craft_anything_evidence::{ErrorCode, ToolError};
use craft_anything_platform::process::{Process, RunningProcess, StdinMode};
use craft_anything_platform::sync::Mutex;
use std::collections::VecDeque;
use std::ffi::OsString;
use std::io::Write;
use std::path::PathBuf;
use std::process::ChildStdin;
use std::sync::{Arc, PoisonError};
use std::time::{Duration, Instant};

/// Lines kept per process between reads; older ones are dropped and counted.
pub const MAX_KEPT_LINES: usize = 5000;
/// Characters kept of one line.
pub const MAX_LINE_CHARS: usize = 8192;
/// A held process ends on its own after this long, whatever happens to Craft Anything.
const HELD_FOR: Duration = Duration::from_secs(8 * 3600);
const PID_MARK: &str = "__craft_pid_";
const DONE_MARK: &str = "__craft_done_";

#[derive(Default)]
struct Inbox {
    lines: VecDeque<String>,
    dropped: u64,
}

type Shared = Arc<Mutex<Inbox>>;

fn sink(shared: &Shared) -> impl Fn(&str) + Send + Sync + 'static {
    let s = shared.clone();
    move |l: &str| {
        let mut b = s.lock().unwrap_or_else(PoisonError::into_inner);
        if b.lines.len() >= MAX_KEPT_LINES {
            b.lines.pop_front();
            b.dropped += 1;
        }
        b.lines.push_back(l.chars().take(MAX_LINE_CHARS).collect());
    }
}

fn take_inbox(shared: &Shared) -> (Vec<String>, u64) {
    let mut b = shared.lock().unwrap_or_else(PoisonError::into_inner);
    (b.lines.drain(..).collect(), b.dropped)
}

/// Start a held `frida` process with piped stdin, its output lines collected as they come.
fn held(frida: &Frida, args: Vec<OsString>) -> Result<(RunningProcess, ChildStdin, Shared), ToolError> {
    let inbox: Shared = Arc::default();
    let mut proc = Process::new(frida.path())
        .args(args)
        .stdin(StdinMode::Piped)
        .timeout(HELD_FOR)
        // Lines reach the inbox through the sinks; the end-of-run copy only needs a tail.
        .stdout_cap(64 * 1024)
        .stderr_cap(64 * 1024)
        .on_stdout_line(sink(&inbox))
        .on_stderr_line(sink(&inbox))
        .label("frida")
        .remediation("Install Frida, or set its path in Settings → Engines.")
        .spawn()?;
    let stdin = proc.take_stdin().ok_or_else(|| ToolError::internal("Frida started without a stdin pipe"))?;
    Ok((proc, stdin, inbox))
}

/// Remove every REPL prompt (`[Local::name ]-> `) from a line; output can arrive after a prompt
/// on the same line.
pub fn strip_prompts(line: &str) -> String {
    let mut s = line.to_string();
    while let Some(end) = s.find("]->") {
        let Some(start) = s[..end].rfind('[') else { break };
        let mut stop = end + 3;
        if s[stop..].starts_with(' ') {
            stop += 1;
        }
        s.replace_range(start..stop, "");
    }
    s
}

/// The value of a marker expression the REPL printed (`"__craft_pid_42"` → `42`).
fn marker_value<'a>(line: &'a str, mark: &str) -> Option<&'a str> {
    line.trim().strip_prefix('"')?.strip_suffix('"')?.strip_prefix(mark)
}

/// What the REPL printed, sorted: the session's events (the program's output, script and REPL
/// messages, errors), without prompts, echoed input, markers and the banner.
#[derive(Default)]
struct Sorted {
    events: Vec<String>,
    pid: Option<u32>,
    done: Vec<u64>,
}

fn sort_lines(lines: Vec<String>, sent: &VecDeque<String>, sorted: &mut Sorted) {
    for raw in lines {
        let line = strip_prompts(&raw);
        let t = line.trim_end();
        if t.trim().is_empty() || t.trim() == "Thank you for using Frida!" {
            continue;
        }
        if let Some(v) = marker_value(t, PID_MARK) {
            sorted.pid = sorted.pid.or(v.parse().ok());
            continue;
        }
        if let Some(v) = marker_value(t, DONE_MARK) {
            if let Ok(n) = v.parse() {
                sorted.done.push(n);
            }
            continue;
        }
        if sent.iter().any(|c| c == t.trim()) {
            continue;
        }
        if sorted.events.len() < MAX_KEPT_LINES {
            sorted.events.push(t.to_string());
        }
    }
}

/// Drop the start-up banner: everything up to the line naming the device it connected to.
fn without_banner(lines: Vec<String>) -> Vec<String> {
    match lines.iter().position(|l| l.contains("Connected to ")) {
        Some(i) => lines.into_iter().skip(i + 1).collect(),
        None => lines.into_iter().filter(|l| !l.starts_with("   ")).collect(),
    }
}

/// The line that says what went wrong: Frida's first error, else its last line.
fn headline(said: &str) -> &str {
    let lines = || said.lines().map(str::trim).filter(|l| !l.is_empty());
    lines().find(|l| l.starts_with("Error") || l.starts_with("Failed")).or_else(|| lines().next_back()).unwrap_or("no output")
}

fn last_words(lines: &[String]) -> String {
    let start = lines.len().saturating_sub(12);
    lines[start..].join("\n")
}

/// One `frida` REPL holding a session with a process.
pub struct LiveSession {
    proc: RunningProcess,
    stdin: Option<ChildStdin>,
    inbox: Shared,
    sorted: Sorted,
    sent: VecDeque<String>,
    seq: u64,
    pub pid: u32,
    pub spawned: bool,
    pub paused: bool,
}

impl std::fmt::Debug for LiveSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LiveSession").field("pid", &self.pid).field("spawned", &self.spawned).field("paused", &self.paused).finish()
    }
}

impl LiveSession {
    /// Attach to a process, or spawn a program paused (its output comes back as events), and wait
    /// until the REPL answers from inside it. Returns the session and what Frida said on the way.
    pub fn start(frida: &Frida, selector: &Selector, attach: &Attach, wait: Duration, cancelled: &dyn Fn() -> bool) -> Result<(Self, Vec<String>), ToolError> {
        let mut args = selector.args()?;
        let spawned = match attach {
            Attach::Pid(pid) => {
                args.extend([OsString::from("-p"), OsString::from(pid.to_string())]);
                false
            }
            Attach::Spawn { program, argv } => {
                args.extend([
                    OsString::from("-f"),
                    program.as_os_str().to_owned(),
                    OsString::from("--pause"),
                    OsString::from("--stdio"),
                    OsString::from("pipe"),
                    OsString::from("--kill-on-exit"),
                ]);
                if !argv.is_empty() {
                    args.push(OsString::from("--"));
                    args.extend(argv.iter().map(OsString::from));
                }
                true
            }
        };
        let (proc, stdin, inbox) = held(frida, args)?;
        let mut s = LiveSession { proc, stdin: Some(stdin), inbox, sorted: Sorted::default(), sent: VecDeque::new(), seq: 0, pid: 0, spawned, paused: spawned };
        s.send(&format!("\"{PID_MARK}\" + Process.id"))?;
        let deadline = Instant::now() + wait;
        let mut startup = Vec::new();
        loop {
            let (lines, _) = take_inbox(&s.inbox);
            startup.extend(lines.iter().cloned());
            sort_lines(lines, &s.sent, &mut s.sorted);
            if let Some(pid) = s.sorted.pid {
                s.pid = pid;
                break;
            }
            let ended = s.proc.is_finished();
            if ended || Instant::now() >= deadline || cancelled() {
                let said = last_words(&without_banner(startup.iter().map(|l| strip_prompts(l)).collect()));
                s.proc.kill_and_wait(Duration::from_secs(5));
                let what = if ended { "Frida could not start the session" } else { "Frida did not answer from inside the process in time" };
                return Err(ToolError::new(ErrorCode::ProgramFailed, format!("{what}: {}", headline(&said)))
                    .with_remediation("Check the pid or program, that the device is reachable, and that this account may debug the process.")
                    .with_details(serde_json::json!({"frida_said": said})));
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let notes = without_banner(startup.iter().map(|l| strip_prompts(l)).collect())
            .into_iter()
            .map(|l| l.trim_end().to_string())
            .filter(|l| !l.trim().is_empty() && marker_value(l, PID_MARK).is_none() && !s.sent.iter().any(|c| c == l.trim()))
            .collect();
        s.sorted.events.clear();
        Ok((s, notes))
    }

    fn send(&mut self, line: &str) -> Result<(), ToolError> {
        let stdin = self.stdin.as_mut().ok_or_else(|| ToolError::new(ErrorCode::NotFound, "this Frida session has ended"))?;
        stdin.write_all(format!("{line}\n").as_bytes()).and_then(|_| stdin.flush()).map_err(|e| {
            ToolError::new(ErrorCode::NotFound, format!("could not talk to Frida: {e}")).with_remediation("The session has ended; start a new one.")
        })?;
        if self.sent.len() >= 64 {
            self.sent.pop_front();
        }
        self.sent.push_back(line.trim().to_string());
        Ok(())
    }

    fn pump(&mut self) {
        let (lines, _) = take_inbox(&self.inbox);
        sort_lines(lines, &self.sent, &mut self.sorted);
    }

    /// Send one REPL line and wait until the REPL has handled it. False when the wait ran out.
    fn run(&mut self, line: &str, wait: Duration, cancelled: &dyn Fn() -> bool) -> Result<bool, ToolError> {
        self.seq += 1;
        let n = self.seq;
        self.send(line)?;
        self.send(&format!("\"{DONE_MARK}{n}\""))?;
        let deadline = Instant::now() + wait;
        loop {
            self.pump();
            if self.sorted.done.contains(&n) {
                self.sorted.done.retain(|d| *d > n);
                return Ok(true);
            }
            if self.proc.is_finished() || Instant::now() >= deadline || cancelled() {
                return Ok(false);
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// Let a spawned program's main thread run. Returns whether Frida confirmed it in time.
    pub fn resume(&mut self, wait: Duration, cancelled: &dyn Fn() -> bool) -> Result<bool, ToolError> {
        let ok = self.run("%resume", wait, cancelled)?;
        if ok {
            self.paused = false;
        }
        Ok(ok)
    }

    /// Whether the REPL still holds the session (it ends when the process does).
    pub fn is_alive(&mut self) -> bool {
        !self.proc.is_finished()
    }

    /// Events since the last call, and how many lines were dropped so far.
    pub fn take_events(&mut self) -> (Vec<String>, u64) {
        self.pump();
        let dropped = self.inbox.lock().unwrap_or_else(PoisonError::into_inner).dropped;
        (std::mem::take(&mut self.sorted.events), dropped)
    }

    /// Detach: ask the REPL to exit, then make sure it has. An attached process keeps running; a
    /// program the session spawned ends with it (`--kill-on-exit`), so none is left suspended.
    /// Returns the last events.
    pub fn close(mut self, grace: Duration) -> Vec<String> {
        self.end(grace);
        self.take_events().0
    }

    fn end(&mut self, grace: Duration) {
        if self.stdin.is_none() && self.proc.is_finished() {
            return;
        }
        let _ = self.send("exit");
        let deadline = Instant::now() + grace;
        while !self.proc.is_finished() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        self.stdin = None;
        self.proc.kill_and_wait(Duration::from_secs(5));
    }
}

impl Drop for LiveSession {
    // The kill must be confirmed here: a session dropped as Craft Anything exits would otherwise
    // leave Frida, and a program it spawned, running after us.
    fn drop(&mut self) {
        self.end(Duration::from_secs(2));
    }
}

/// One loaded script, running in its own quiet `frida` attached to the session's process.
pub struct ScriptHost {
    proc: RunningProcess,
    _stdin: ChildStdin,
    inbox: Shared,
    dir: Option<PathBuf>,
}

impl std::fmt::Debug for ScriptHost {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ScriptHost").field("pid", &self.proc.pid()).finish()
    }
}

impl ScriptHost {
    /// Load `script_file` into `pid` and watch it for `settle`. The host owns `dir` (the script's
    /// folder) and removes it when it ends. Returns the host and the lines it printed so far.
    pub fn start(
        frida: &Frida,
        selector: &Selector,
        pid: u32,
        script_file: &std::path::Path,
        dir: PathBuf,
        settle: Duration,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<(Self, Vec<String>), ToolError> {
        let mut args = selector.args()?;
        args.extend([OsString::from("-p"), OsString::from(pid.to_string()), OsString::from("-q"), OsString::from("-t"), OsString::from("inf")]);
        // An exception in the script ends its host, so a broken script reads as unloaded, not running.
        args.extend([OsString::from("--no-auto-reload"), OsString::from("--exit-on-error"), OsString::from("-l"), script_file.as_os_str().to_owned()]);
        let (proc, stdin, inbox) = match held(frida, args) {
            Ok(h) => h,
            Err(e) => {
                let _ = std::fs::remove_dir_all(&dir);
                return Err(e);
            }
        };
        let mut host = ScriptHost { proc, _stdin: stdin, inbox, dir: Some(dir) };
        let deadline = Instant::now() + settle;
        let mut lines = Vec::new();
        loop {
            lines.extend(take_inbox(&host.inbox).0);
            if host.proc.is_finished() {
                lines.extend(take_inbox(&host.inbox).0);
                let said = last_words(&lines);
                return Err(ToolError::new(ErrorCode::ProgramFailed, format!("Frida could not load the script: {}", headline(&said)))
                    .with_remediation("Check the script for errors and that the session's process is still running.")
                    .with_details(serde_json::json!({"frida_said": said})));
            }
            if Instant::now() >= deadline || cancelled() {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        Ok((host, lines.into_iter().filter(|l| !l.trim().is_empty()).collect()))
    }

    /// Lines since the last call, and how many were dropped so far.
    pub fn take_lines(&mut self) -> (Vec<String>, u64) {
        let (lines, dropped) = take_inbox(&self.inbox);
        (lines.into_iter().filter(|l| !l.trim().is_empty()).collect(), dropped)
    }

    /// Whether the script is still loaded (its host still running).
    pub fn is_running(&mut self) -> bool {
        !self.proc.is_finished()
    }

    /// Unload the script: end its host, which detaches it, and remove its folder.
    pub fn stop(mut self) -> Vec<String> {
        self.proc.kill_and_wait(Duration::from_secs(5));
        self.take_lines().0
    }
}

impl Drop for ScriptHost {
    fn drop(&mut self) {
        self.proc.kill_and_wait(Duration::from_secs(5));
        if let Some(d) = self.dir.take() {
            // The host may still hold the file for a moment after the kill.
            for _ in 0..10 {
                if std::fs::remove_dir_all(&d).is_ok() || !d.exists() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prompts_are_removed_wherever_they_appear() {
        assert_eq!(strip_prompts("[Local::ping.exe ]-> Process.id"), "Process.id");
        assert_eq!(strip_prompts("message: [Local::ping.exe ]-> {'type': 'send'} data: None"), "message: {'type': 'send'} data: None");
        assert_eq!(strip_prompts("[Local::PID::17528 ]->"), "");
        assert_eq!(strip_prompts("a[1] -> b"), "a[1] -> b");
    }

    #[test]
    fn markers_echoes_and_banner_are_not_events() {
        let sent: VecDeque<String> = ["%resume".to_string(), "\"__craft_done_1\"".to_string()].into();
        let mut s = Sorted::default();
        let lines = [
            "[Local::x ]-> %resume",
            "[Local::x ]-> stdout> hello",
            "\"__craft_done_1\"",
            "\"__craft_pid_4608\"",
            "Thank you for using Frida!",
            "Process terminated",
        ]
        .map(String::from)
        .to_vec();
        sort_lines(lines, &sent, &mut s);
        assert_eq!(s.events, vec!["stdout> hello", "Process terminated"]);
        assert_eq!(s.pid, Some(4608));
        assert_eq!(s.done, vec![1]);
        let banner = ["     ____", "   . . . .   Connected to Local System (id=local)", "Attaching..."].map(String::from).to_vec();
        assert_eq!(without_banner(banner), vec!["Attaching..."]);
    }

    #[test]
    fn the_error_line_is_named_not_the_stack() {
        assert_eq!(headline("Error: could not parse 'x.js' line 1\n    at <anonymous> (/frida/repl-1.js:1:16)"), "Error: could not parse 'x.js' line 1");
        assert_eq!(headline("Attaching...\nFailed to attach: unable to find process with pid 9"), "Failed to attach: unable to find process with pid 9");
        assert_eq!(headline("just this"), "just this");
    }
}
