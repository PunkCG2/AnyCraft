//! Installing a missing engine through the client: the question to the person, the retry,
//! `engines_install`'s own confirmation, progress and cancelling. Nothing is downloaded: the
//! installer here puts a stand-in program in the engine store.
use super::*;
use craft_anything_engine::{Ctx, Requires, ToolSpec, Toolset};
use std::collections::VecDeque;
use std::sync::atomic::AtomicBool;

fn probe(_ctx: &mut Ctx<'_>, _params: Value) -> Result<ToolOutput, ToolError> {
    Ok(ToolOutput::Value(json!({"probe": "ran"})))
}

/// A tool that needs the yara engine and does nothing else.
fn probe_spec() -> ToolSpec {
    ToolSpec {
        id: "probe_needs_yara",
        title: "Probe",
        summary: "Needs yara.",
        beginner: "Needs yara.",
        toolset: Toolset::Formats,
        effects: Effects::READ_ONLY,
        requires: Requires::Engine("yara"),
        input_schema: || json!({"type": "object"}),
        run: probe,
    }
}

/// An installer that records what it was asked and, unless told to wait for a cancel, puts a
/// stand-in `yara` in the engine store.
#[derive(Default)]
struct Fake {
    calls: Mutex<Vec<Value>>,
    wait_for_cancel: bool,
    started: AtomicBool,
    saw_cancel: AtomicBool,
}

impl Installer for Fake {
    fn install(&self, engine: &Engine, args: Value, opts: CallOptions<'_>) -> Result<ToolOutput, ToolError> {
        self.calls.lock().unwrap().push(args);
        self.started.store(true, Ordering::SeqCst);
        (opts.progress)(Progress { fraction: Some(0.5), message: "yara (1/1): downloading stand-in".into() });
        if self.wait_for_cancel {
            let until = Instant::now() + Duration::from_secs(10);
            while Instant::now() < until {
                if opts.cancel.is_cancelled() {
                    self.saw_cancel.store(true, Ordering::SeqCst);
                    return Err(ToolError::cancelled());
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            return Err(ToolError::internal("the cancel never came"));
        }
        let store = engine.session().settings.engine_store_dir();
        let yara = craft_anything_engines::engine("yara").unwrap();
        let dir = store.join(yara.store_folder());
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(yara.host_exes()[0]), b"stand-in").unwrap();
        Ok(ToolOutput::Value(json!({"ok": true})))
    }
}

impl Fake {
    fn calls(&self) -> Vec<Value> {
        self.calls.lock().unwrap().clone()
    }
}

type Holds = Box<dyn Fn(&[Value]) -> bool + Send>;

enum Step {
    Send(Value),
    /// Answer the next question the server put to the client with this action.
    Answer(&'static str),
    /// Wait until this holds for what the server has sent so far.
    Until(Holds),
}

/// A client that plays its steps in order against the server's output.
struct Script {
    sent: Buf,
    steps: VecDeque<Step>,
    answered: usize,
    current: Vec<u8>,
    pos: usize,
}

fn output(buf: &Buf) -> Vec<Value> {
    String::from_utf8(buf.0.lock().unwrap().clone()).unwrap().lines().filter_map(|l| serde_json::from_str(l).ok()).collect()
}

fn wait_for(buf: &Buf, what: &str, holds: impl Fn(&[Value]) -> bool) {
    let deadline = Instant::now() + Duration::from_secs(15);
    while !holds(&output(buf)) {
        assert!(Instant::now() < deadline, "timed out waiting for {what}: {:?}", output(buf));
        std::thread::sleep(Duration::from_millis(5));
    }
}

impl std::io::Read for Script {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        while self.pos >= self.current.len() {
            match self.steps.pop_front() {
                None => return Ok(0),
                Some(Step::Send(v)) => self.current = format!("{v}\n").into_bytes(),
                Some(Step::Answer(action)) => {
                    let n = self.answered;
                    wait_for(&self.sent, "a question", |o| o.iter().filter(|m| m["method"] == "elicitation/create").count() > n);
                    let q = output(&self.sent).into_iter().filter(|m| m["method"] == "elicitation/create").nth(n).unwrap();
                    self.answered += 1;
                    self.current = format!("{}\n", json!({"jsonrpc": "2.0", "id": q["id"], "result": {"action": action}})).into_bytes();
                }
                Some(Step::Until(f)) => {
                    wait_for(&self.sent, "the server", &f);
                    self.current.clear();
                }
            }
            self.pos = 0;
        }
        let n = buf.len().min(self.current.len() - self.pos);
        buf[..n].copy_from_slice(&self.current[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

fn initialize(elicitation: bool) -> Step {
    let capabilities = if elicitation { json!({"elicitation": {}}) } else { json!({}) };
    Step::Send(req(1, "initialize", json!({"protocolVersion": "2025-06-18", "capabilities": capabilities, "clientInfo": {"name": "t", "version": "1"}})))
}

fn answered(id: u64) -> Step {
    Step::Until(Box::new(move |o| o.iter().any(|m| m["id"] == json!(id))))
}

/// Run `steps` against a server whose engine has the probe tool and whose installer is `fake`.
fn play(opts: ServerOptions, fake: &Arc<Fake>, steps: Vec<Step>) -> Vec<Value> {
    let engine = Engine::shared_with(craft_anything_engine::testing::session(), vec![probe_spec()], Vec::new());
    let buf = Buf::default();
    let client = Script { sent: buf.clone(), steps: steps.into(), answered: 0, current: Vec::new(), pos: 0 };
    serve_with_installer(engine, ServerOptions { all_tools: true, ..opts }, fake.clone(), std::io::BufReader::new(client), Box::new(buf.clone())).unwrap();
    output(&buf)
}

fn questions(out: &[Value]) -> Vec<String> {
    out.iter().filter(|m| m["method"] == "elicitation/create").map(|m| m["params"]["message"].as_str().unwrap().to_string()).collect()
}

fn error_text(out: &[Value], id: u64) -> String {
    let r = response(out, id)["result"].clone();
    assert_eq!(r["isError"], true, "{r}");
    r["content"][0]["text"].as_str().unwrap().to_string()
}

fn call_probe(id: u64) -> Step {
    Step::Send(req(id, "tools/call", json!({"name": "probe_needs_yara", "arguments": {}})))
}

fn install_call(id: u64, args: Value) -> Step {
    Step::Send(req(id, "tools/call", json!({"name": "engines_install", "arguments": args, "_meta": {"progressToken": "install-1"}})))
}

#[test]
fn a_missing_engine_is_installed_after_the_person_accepts_and_the_call_runs_again() {
    let fake = Arc::new(Fake::default());
    let out = play(ServerOptions::default(), &fake, vec![initialize(true), call_probe(2), Step::Answer("accept"), answered(2)]);
    let asked = questions(&out);
    assert_eq!(asked.len(), 1, "{asked:?}");
    assert!(asked[0].starts_with("This tool needs YARA") && asked[0].contains("Install it now?"), "{}", asked[0]);
    assert_eq!(fake.calls(), vec![json!({"engine": "yara", "accept_terms": false})]);
    let r = response(&out, 2)["result"].clone();
    assert_eq!(r["isError"], false, "the retried call ran: {r}");
    assert_eq!(r["structuredContent"]["result"]["probe"], "ran", "{r}");
}

#[test]
fn declining_the_install_returns_the_original_error() {
    for action in ["decline", "cancel"] {
        let fake = Arc::new(Fake::default());
        let out = play(ServerOptions::default(), &fake, vec![initialize(true), call_probe(2), Step::Answer(action), answered(2)]);
        assert!(fake.calls().is_empty(), "{action}: nothing was installed");
        let text = error_text(&out, 2);
        assert!(text.contains("engine_missing") && text.contains("\"engine\":\"yara\""), "{action}: {text}");
    }
}

#[test]
fn without_elicitation_the_error_names_how_to_install() {
    let fake = Arc::new(Fake::default());
    let out = play(ServerOptions { allow_run: true, ..Default::default() }, &fake, vec![initialize(false), call_probe(2), answered(2)]);
    assert!(questions(&out).is_empty());
    assert!(fake.calls().is_empty(), "no one can say yes, so nothing is installed");
    let text = error_text(&out, 2);
    assert!(text.contains("engines_install") && text.contains("craft-anything-cli engines install --engine yara"), "{text}");
}

#[test]
fn a_failed_install_is_reported_and_the_call_is_not_retried() {
    struct Failing;
    impl Installer for Failing {
        fn install(&self, _: &Engine, _: Value, _: CallOptions<'_>) -> Result<ToolOutput, ToolError> {
            Err(ToolError::new(ErrorCode::ProgramFailed, "the download failed"))
        }
    }
    let engine = Engine::shared_with(craft_anything_engine::testing::session(), vec![probe_spec()], Vec::new());
    let buf = Buf::default();
    let steps = vec![initialize(true), call_probe(2), Step::Answer("accept"), answered(2)];
    let client = Script { sent: buf.clone(), steps: steps.into(), answered: 0, current: Vec::new(), pos: 0 };
    serve_with_installer(
        engine,
        ServerOptions { all_tools: true, ..Default::default() },
        Arc::new(Failing),
        std::io::BufReader::new(client),
        Box::new(buf.clone()),
    )
    .unwrap();
    let text = error_text(&output(&buf), 2);
    assert!(text.contains("the download failed"), "{text}");
}

#[test]
fn adb_terms_are_named_and_only_the_answer_accepts_them() {
    // The model sets accept_terms itself: the person is asked anyway, and `no` installs nothing.
    let fake = Arc::new(Fake::default());
    let out = play(
        ServerOptions::default(),
        &fake,
        vec![initialize(true), install_call(2, json!({"engine": "adb", "accept_terms": true})), Step::Answer("decline"), answered(2)],
    );
    let asked = questions(&out);
    assert_eq!(asked.len(), 1, "{asked:?}");
    assert!(
        asked[0].contains("Android SDK") && asked[0].contains("https://developer.android.com/studio/terms") && asked[0].contains("under those terms"),
        "{}",
        asked[0]
    );
    assert!(fake.calls().is_empty(), "the model's accept_terms is no consent");
    assert!(error_text(&out, 2).contains("consent_required"));

    // The person says yes: the terms are accepted from that answer, even though the model sent none.
    let fake = Arc::new(Fake::default());
    play(ServerOptions::default(), &fake, vec![initialize(true), install_call(2, json!({"engine": "adb"})), Step::Answer("accept"), answered(2)]);
    assert_eq!(fake.calls().len(), 1);
    assert_eq!(fake.calls()[0]["accept_terms"], true);
}

#[test]
fn adb_without_a_way_to_ask_is_refused_even_with_allow_run_and_accept_terms() {
    let fake = Arc::new(Fake::default());
    let out = play(
        ServerOptions { allow_run: true, ..Default::default() },
        &fake,
        vec![initialize(false), install_call(2, json!({"engine": "adb", "accept_terms": true})), answered(2)],
    );
    assert!(fake.calls().is_empty());
    let text = error_text(&out, 2);
    assert!(text.contains("consent_required") && text.contains("terms"), "{text}");
}

#[test]
fn engines_install_needs_the_persons_yes_and_never_passes_accept_terms_for_engines_without_terms() {
    // asked, accepted: runs, with accept_terms off whatever the model sent
    let fake = Arc::new(Fake::default());
    let out = play(
        ServerOptions::default(),
        &fake,
        vec![initialize(true), install_call(2, json!({"engine": "yara", "accept_terms": true})), Step::Answer("accept"), answered(2)],
    );
    assert_eq!(questions(&out).len(), 1);
    assert_eq!(fake.calls()[0]["accept_terms"], false);
    assert_eq!(response(&out, 2)["result"]["isError"], false);

    // asked, declined: nothing runs
    let fake = Arc::new(Fake::default());
    let out = play(ServerOptions::default(), &fake, vec![initialize(true), install_call(2, json!({"engine": "yara"})), Step::Answer("decline"), answered(2)]);
    assert!(fake.calls().is_empty());
    assert!(error_text(&out, 2).contains("consent_required"));

    // no way to ask and no --allow-run: refused with the ways to approve
    let fake = Arc::new(Fake::default());
    let out = play(ServerOptions::default(), &fake, vec![initialize(false), install_call(2, json!({"engine": "yara"})), answered(2)]);
    assert!(fake.calls().is_empty());
    let text = error_text(&out, 2);
    assert!(text.contains("consent_required") && text.contains("--allow-run"), "{text}");

    // --allow-run is the person's standing yes for engines without terms
    let fake = Arc::new(Fake::default());
    let out =
        play(ServerOptions { allow_run: true, ..Default::default() }, &fake, vec![initialize(false), install_call(2, json!({"engine": "yara"})), answered(2)]);
    assert_eq!(fake.calls().len(), 1);
    assert_eq!(response(&out, 2)["result"]["isError"], false);
}

#[test]
fn the_question_names_the_folder_or_the_vendor_installer_and_nothing_is_asked_when_there_is_nothing_to_install() {
    // An engine: the folder it goes into is named.
    let fake = Arc::new(Fake::default());
    let out = play(ServerOptions::default(), &fake, vec![initialize(true), install_call(2, json!({"engine": "yara"})), Step::Answer("decline"), answered(2)]);
    let asked = questions(&out);
    assert!(asked.len() == 1 && asked[0].contains("engines"), "{asked:?}");
    // A game engine's vendor installer: what runs is named, not an engine folder.
    let fake = Arc::new(Fake::default());
    let out = play(ServerOptions::default(), &fake, vec![initialize(true), install_call(2, json!({"engine": "unity"})), Step::Answer("decline"), answered(2)]);
    let asked = questions(&out);
    assert!(asked.len() == 1 && asked[0].contains("Unity Hub installer") && asked[0].contains("open it"), "{asked:?}");
    assert!(fake.calls().is_empty());
    // A selection that names nothing installable: no question, the tool says why.
    let fake = Arc::new(Fake::default());
    let out = play(ServerOptions::default(), &fake, vec![initialize(true), install_call(2, json!({"engine": "nope"})), answered(2)]);
    assert!(questions(&out).is_empty());
    assert_eq!(fake.calls().len(), 1);
}

#[test]
fn install_progress_reaches_the_client_under_its_token() {
    let fake = Arc::new(Fake::default());
    let out = play(ServerOptions::default(), &fake, vec![initialize(true), install_call(2, json!({"engine": "yara"})), Step::Answer("accept"), answered(2)]);
    let at = |m: &Value| out.iter().position(|o| o == m).unwrap();
    let progress: Vec<&Value> = out.iter().filter(|m| m["method"] == "notifications/progress" && m["params"]["progressToken"] == "install-1").collect();
    assert!(progress.iter().any(|m| m["params"]["message"].as_str().is_some_and(|s| s.contains("downloading stand-in"))), "{progress:?}");
    assert!(at(progress[0]) < at(&response(&out, 2)), "progress comes before the result");
}

#[test]
fn cancelling_the_request_stops_the_install() {
    let fake = Arc::new(Fake { wait_for_cancel: true, ..Default::default() });
    let (started, saw) = (fake.clone(), fake.clone());
    let out = play(
        ServerOptions::default(),
        &fake,
        vec![
            initialize(true),
            install_call(2, json!({"engine": "yara"})),
            Step::Answer("accept"),
            Step::Until(Box::new(move |_| started.started.load(Ordering::SeqCst))),
            Step::Send(json!({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 2}})),
            Step::Until(Box::new(move |_| saw.saw_cancel.load(Ordering::SeqCst))),
        ],
    );
    assert!(fake.saw_cancel.load(Ordering::SeqCst));
    assert!(out.iter().all(|m| m["id"] != json!(2)), "a cancelled request gets no answer");
}
