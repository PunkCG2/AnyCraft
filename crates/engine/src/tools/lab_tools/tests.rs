use super::*;
use crate::tools::lab_state::LabSetup;
use crate::{CallOptions, Caller, Consent, Engine};
use craft_anything_engines::lab::fake::FakeRuntime;
use std::sync::Arc;

struct Lab {
    e: Engine,
    fake: FakeRuntime,
    dir: std::path::PathBuf,
}

fn lab() -> Lab {
    let fake = FakeRuntime::new();
    let dir = crate::testing::temp_dir();
    let mut s = crate::testing::session();
    s.ext.insert(Arc::new(LabSetup { runtime: Arc::new(fake.clone()), dir: dir.join("lab") }));
    Lab { e: Engine::new(s), fake, dir }
}

impl Lab {
    fn try_call(&self, tool: &str, params: Value) -> Result<Value, ToolError> {
        let opts = CallOptions::new(Caller::Mcp).with_consent(Consent::Granted);
        self.e.call(tool, params, opts).map(|o| o.to_json())
    }

    fn call(&self, tool: &str, params: Value) -> Value {
        self.try_call(tool, params).unwrap_or_else(|e| panic!("{tool} failed: {} {:?}", e.message, e.details))
    }

    fn start(&self) -> (String, String) {
        self.fake.set_image_files(&[("/etc/hostname", b"lab")]);
        let v = self.call("lab_computer_start", json!({"source": {"kind": "apt", "package": "xterm"}, "startup_wait_seconds": 0}));
        (v["result"]["id"].as_str().unwrap().to_string(), v["result"]["container"].as_str().unwrap().to_string())
    }

    fn act(&self, id: &str, action: Value) -> Value {
        self.call("lab_computer_act", json!({"id": id, "action": action}))
    }
}

fn paths(v: &Value) -> Vec<String> {
    v["result"]["changed_files"].as_array().unwrap().iter().map(|f| f["path"].as_str().unwrap().to_string()).collect()
}

#[test]
fn start_returns_an_id_and_a_screenshot_that_changes_after_input() {
    let l = lab();
    let first = l.fake.builds();
    let v = l.call("lab_computer_start", json!({"source": {"kind": "apt", "package": "xterm"}, "startup_wait_seconds": 0}));
    assert!(v["result"]["screenshot"]["base64"].as_str().is_some_and(|b| !b.is_empty()));
    assert_eq!(l.fake.builds(), first + 1);
    // The same request reuses the cached image.
    let again = l.call("lab_computer_start", json!({"source": {"kind": "apt", "package": "xterm"}, "startup_wait_seconds": 0}));
    assert_eq!(l.fake.builds(), first + 1);
    assert_eq!(again["result"]["image"]["reused_cache"], true);
    let id = v["result"]["id"].as_str().unwrap();
    let shot = l.act(id, json!({"kind": "screenshot"}));
    let before = shot["result"]["screenshot"]["sha256"].clone();
    let clicked = l.act(id, json!({"kind": "click", "x": 10, "y": 20}));
    assert_ne!(clicked["result"]["screenshot"]["sha256"], before, "the screen follows the input");
    assert!(clicked["result"]["screenshot"].get("base64").is_none(), "only a screenshot action carries the picture inline");
}

#[test]
fn input_outside_the_screen_is_refused() {
    let l = lab();
    let (id, _) = l.start();
    assert!(l.try_call("lab_computer_act", json!({"id": id, "action": {"kind": "click", "x": 99999, "y": 1}})).is_err());
    assert!(l.try_call("lab_computer_act", json!({"id": id, "action": {"kind": "key", "chord": "ctrl+$(id)"}})).is_err());
}

#[test]
fn a_typed_secret_reaches_the_computer_by_stdin_and_appears_nowhere_else() {
    let l = lab();
    let (id, container) = l.start();
    let file = l.dir.join("pw.txt");
    std::fs::write(&file, "hunter2-Correct-Horse\n").unwrap();
    let out = l.act(&id, json!({"kind": "type_secret", "handle": "login", "handle_file": file}));
    let _ = l.act(&id, json!({"kind": "type", "text": "plain words"}));
    assert_eq!(out["result"]["detail"]["handle"], "login");
    assert!(l.fake.stdin_seen(&container).iter().any(|b| b == b"hunter2-Correct-Horse"), "it was delivered, without the line break");
    let argv = l.fake.inputs(&container).join("\n");
    assert!(!argv.contains("hunter2"), "never on a command line");
    let state = std::fs::read_to_string(l.dir.join("lab").join(&id).join("computer.json")).unwrap();
    assert!(!state.contains("hunter2") && !out.to_string().contains("hunter2"), "not in the log or the evidence");
    assert!(state.contains("login"), "the handle is");
    // A later use needs only the handle.
    l.act(&id, json!({"kind": "type_secret", "handle": "login"}));
    assert!(l.try_call("lab_computer_act", json!({"id": id, "action": {"kind": "type_secret", "handle": "other"}})).is_err());
}

#[test]
fn changed_files_are_ranked_with_settings_before_caches_and_logs() {
    let l = lab();
    let (id, c) = l.start();
    l.fake.set_file(&c, "/var/log/app.log", b"x");
    l.fake.set_file(&c, "/home/lab/.cache/app/blob", b"x");
    l.fake.set_file(&c, "/home/lab/.config/app/settings.json", br#"{"theme":"dark"}"#);
    l.fake.set_file(&c, "/home/lab/Documents/note.txt", b"hello");
    let v = l.call("lab_checkpoint_mark", json!({"id": id, "name": "end"}));
    let p = paths(&v);
    let pos = |s: &str| p.iter().position(|x| x == s).unwrap();
    assert!(pos("/home/lab/.config/app/settings.json") < pos("/home/lab/Documents/note.txt"));
    assert!(pos("/home/lab/Documents/note.txt") < pos("/home/lab/.cache/app/blob"));
    assert!(pos("/home/lab/.cache/app/blob") < pos("/var/log/app.log") || pos("/var/log/app.log") < pos("/home/lab/.cache/app/blob"));
    assert!(pos("/home/lab/.config/app/settings.json") < pos("/var/log/app.log"));
    assert!(l.try_call("lab_checkpoint_mark", json!({"id": id, "name": "whatever"})).is_err());
}

#[test]
fn a_capture_reports_only_what_changed_since_it_started_and_drafts_unverified_checks() {
    let l = lab();
    let (id, c) = l.start();
    l.fake.set_file(&c, "/home/lab/.config/before.conf", b"old");
    l.call("lab_capture_start", json!({"id": id}));
    assert!(l.try_call("lab_capture_start", json!({"id": id})).is_err(), "one capture at a time");
    l.fake.set_file(&c, "/home/lab/.config/app/settings.json", br#"{"theme":"dark"}"#);
    let v = l.call("lab_capture_stop", json!({"id": id}));
    let p = paths(&v);
    assert!(p.contains(&"/home/lab/.config/app/settings.json".to_string()));
    assert!(!p.contains(&"/home/lab/.config/before.conf".to_string()), "already there at the start");
    let drafts = v["result"]["draft_task"]["checks"].as_array().unwrap();
    assert!(drafts.iter().any(|d| d["check"]["kind"] == "json_path_equals" && d["draft"] == true));
    assert!(v["limitations"].to_string().contains("not run") || v["limitations"].to_string().contains("were not run"));
    assert!(l.try_call("lab_capture_stop", json!({"id": id})).is_err());
}

#[test]
fn witness_stages_judge_a_task_and_a_reset_restores_the_seed() {
    let l = lab();
    let (id, c) = l.start();
    let checks = json!([
        {"kind": "file_exists", "path": "/home/lab/out.txt"},
        {"kind": "file_contains", "path": "/home/lab/out.txt", "text": "done"},
    ]);
    let seed = l.call("lab_task_check", json!({"id": id, "name": "t1", "checks": checks, "stage": "seed"}));
    assert_eq!(seed["result"]["stage"]["ok"], true, "{seed}");
    // The edit that does the task.
    l.fake.set_file(&c, "/home/lab/out.txt", b"all done");
    let edit = l.call("lab_task_check", json!({"id": id, "name": "t1", "stage": "after_edit"}));
    assert_eq!(edit["result"]["passed"], true);
    assert_eq!(edit["result"]["stage"]["ok"], true);
    // An edit that is nearly right must fail.
    l.fake.set_file(&c, "/home/lab/out.txt", b"almost");
    let near = l.call("lab_task_check", json!({"id": id, "name": "t1", "stage": "near_miss"}));
    assert_eq!(near["result"]["stage"]["ok"], true);
    assert_eq!(near["result"]["witness_complete"], false);
    let reset = l.act(&id, json!({"kind": "reset"}));
    assert_ne!(reset["result"]["container"].as_str().unwrap(), c, "the container is recreated from the seed");
    let after = l.call("lab_task_check", json!({"id": id, "name": "t1", "stage": "after_reset"}));
    assert_eq!(after["result"]["stage"]["ok"], true, "{after}");
    assert_eq!(after["result"]["witness_complete"], true);
}

#[test]
fn a_task_that_passes_at_the_seed_is_not_a_fair_test() {
    let l = lab();
    let (id, _) = l.start();
    let v = l.call("lab_task_check", json!({"id": id, "name": "t2", "checks": [{"kind": "file_exists", "path": "/etc/hostname"}], "stage": "seed"}));
    assert_eq!(v["result"]["stage"]["ok"], false);
}

#[test]
fn the_screen_judge_says_it_is_not_available_and_is_never_a_pass() {
    let l = lab();
    let (id, c) = l.start();
    l.fake.set_file(&c, "/home/lab/out.txt", b"x");
    let v = l.call(
        "lab_task_check",
        json!({"id": id, "name": "t3", "checks": [{"kind": "file_exists", "path": "/home/lab/out.txt"}, {"kind": "screen_judge", "expect": "a dialog is open"}], "stage": "after_edit"}),
    );
    assert_eq!(v["result"]["passed"], false);
    assert_eq!(v["result"]["overall"], "unjudged");
    assert_eq!(v["result"]["results"][1]["status"], "not_available");
    assert_eq!(v["result"]["stage"]["ok"], false, "passing is not established");
    assert!(v["limitations"].to_string().contains("not available"));
}

#[test]
fn consent_needs_the_persons_words() {
    let l = lab();
    let (id, _) = l.start();
    for words in ["", "   "] {
        assert!(l.try_call("lab_consent_record", json!({"id": id, "kind": "licence", "words": words, "scope": "the app licence"})).is_err());
    }
    let ok = l.call("lab_consent_record", json!({"id": id, "kind": "licence", "words": "Yes, I accept the licence", "scope": "the app licence"}));
    assert_eq!(ok["result"]["words"], "Yes, I accept the licence");
    assert!(ok["result"]["at"].as_str().is_some_and(|t| t.ends_with('Z')));
}

#[test]
fn an_export_refuses_a_declared_secret_in_any_encoding_and_writes_nothing() {
    let l = lab();
    let (id, _) = l.start();
    let secret = l.dir.join("s.txt");
    std::fs::write(&secret, "Zebra-Passw0rd-42").unwrap();
    use base64::Engine as _;
    let hidden = base64::engine::general_purpose::STANDARD.encode("xx Zebra-Passw0rd-42 yy");
    l.call("lab_task_check", json!({"id": id, "name": "leaky", "checks": [{"kind": "file_contains", "path": "/home/lab/a", "text": hidden}]}));
    let out = l.dir.join("bundle");
    let err = l
        .try_call("lab_environment_export", json!({"id": id, "output_directory": out, "declared_secrets": [{"handle": "login", "file": secret}]}))
        .unwrap_err();
    assert!(err.message.contains("tasks.json") && err.message.contains("login") && err.message.contains("base64"), "{}", err.message);
    assert!(!err.message.contains("Zebra") && !format!("{:?}", err.details).contains("Zebra"));
    assert!(!out.exists(), "nothing was written");
}

#[test]
fn an_export_withholds_sign_in_files_until_there_is_consent() {
    let l = lab();
    let (id, c) = l.start();
    l.fake.set_file(&c, "/home/lab/.config/app/settings.json", br#"{"theme":"dark"}"#);
    l.fake.set_file(&c, "/home/lab/.config/app/Cookies", b"session-cookie");
    l.call("lab_checkpoint_mark", json!({"id": id, "name": "seed"}));
    let plain = l.dir.join("plain");
    let v = l.call("lab_environment_export", json!({"id": id, "output_directory": plain}));
    assert!(plain.join("seed_files/home/lab/.config/app/settings.json").is_file());
    assert!(!plain.join("seed_files/home/lab/.config/app/Cookies").exists());
    assert!(plain.join("environment/Dockerfile").is_file() && plain.join("manifest.json").is_file());
    assert!(v["result"]["withheld"].to_string().contains("Cookies"));
    let refused = l.try_call("lab_environment_export", json!({"id": id, "output_directory": l.dir.join("with"), "include_sign_in_files": true})).unwrap_err();
    assert_eq!(refused.code, ErrorCode::ConsentRequired);
    l.call("lab_consent_record", json!({"id": id, "kind": "sign_in_seed", "words": "Go ahead and keep my sign-in", "scope": "test account"}));
    l.call("lab_environment_export", json!({"id": id, "output_directory": l.dir.join("with"), "include_sign_in_files": true}));
    assert!(l.dir.join("with/seed_files/home/lab/.config/app/Cookies").is_file());
}

#[test]
fn closing_retries_until_the_teardown_is_confirmed_and_reports_what_is_left() {
    let l = lab();
    let (id, c) = l.start();
    l.fake.fail_removals(1);
    let v = l.call("lab_computer_close", json!({"id": id}));
    assert_eq!(v["result"]["teardown_confirmed"], true);
    assert!(l.fake.removals_attempted() >= 2, "it retried");
    assert!(!l.fake.container_names().contains(&c));
    assert!(l.fake.image_tags().iter().all(|t| !t.starts_with("craft-anything-lab-seed")), "the seed image went with it");
    assert!(l.try_call("lab_computer_act", json!({"id": id, "action": {"kind": "screenshot"}})).is_err(), "a closed computer takes no input");

    let (id2, c2) = l.start();
    l.fake.fail_removals(100);
    let stuck = l.call("lab_computer_close", json!({"id": id2}));
    assert_eq!(stuck["result"]["teardown_confirmed"], false);
    assert!(stuck["result"]["leftovers"].to_string().contains(&c2));
    assert_eq!(stuck["result"]["retry_with"], "lab_computer_close");
    l.fake.fail_removals(0);
    assert_eq!(l.call("lab_computer_close", json!({"id": id2}))["result"]["teardown_confirmed"], true);
}

#[test]
fn a_missing_runtime_is_reported_with_how_to_install_it() {
    let l = lab();
    l.fake.set_reachable(false);
    let check = l.call("lab_runtime_check", json!({}));
    assert_eq!(check["result"]["available"], false);
    assert!(check["result"]["install"].as_str().is_some_and(|t| t.contains("WSL")));
    let err = l.try_call("lab_computer_start", json!({"source": {"kind": "apt", "package": "xterm"}})).unwrap_err();
    assert_eq!(err.code, ErrorCode::EngineMissing);
    assert!(err.remediation.is_some_and(|r| r.contains("Docker")));
}

#[test]
fn a_deb_without_its_hash_and_a_bundle_without_a_launch_command_are_refused() {
    let l = lab();
    assert!(
        l.try_call("lab_computer_start", json!({"source": {"kind": "deb_url", "url": "https://example.org/a.deb", "sha256": ""}, "launch": ["a"]})).is_err()
    );
    let dir = l.dir.join("app");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("run.sh"), "echo").unwrap();
    assert!(l.try_call("lab_computer_start", json!({"source": {"kind": "bundle", "path": dir}})).is_err());
    assert!(
        l.try_call("lab_computer_start", json!({"source": {"kind": "bundle", "path": dir}, "launch": ["/opt/app/run.sh"], "startup_wait_seconds": 0})).is_ok()
    );
}

#[test]
fn the_lab_runs_only_in_deep_mode_and_asks_first() {
    let fake = FakeRuntime::new();
    let mut s = crate::testing::session();
    s.ext.insert(Arc::new(LabSetup { runtime: Arc::new(fake), dir: crate::testing::temp_dir() }));
    let e = Engine::new(s);
    let params = json!({"source": {"kind": "apt", "package": "xterm"}, "startup_wait_seconds": 0});
    let asked = e.call("lab_computer_start", params.clone(), CallOptions::new(Caller::Mcp)).err().unwrap();
    assert_eq!(asked.code, ErrorCode::ConsentRequired);
    assert!(!crate::clean_room::allows("lab_computer_start") && !crate::clean_room::allows("lab_computer_act"));
}

/// The real thing: needs Docker (in WSL on Windows). Run with `CRAFT_LAB_DOCKER=1 cargo test -p
/// craft-anything-engine lab_tools -- --ignored`.
#[test]
#[ignore = "needs a container runtime; set CRAFT_LAB_DOCKER=1"]
fn real_docker_round_trip() {
    if std::env::var_os("CRAFT_LAB_DOCKER").is_none() {
        return;
    }
    let mut s = crate::testing::session();
    s.ext.insert(Arc::new(LabSetup {
        runtime: Arc::new(
            craft_anything_engines::lab::docker::DockerRuntime::detect(&(Arc::new(|| false) as Cancel)).map(|(r, _)| r).expect("docker is reachable"),
        ),
        dir: crate::testing::temp_dir(),
    }));
    let e = Engine::new(s);
    let opts = || CallOptions::new(Caller::Mcp).with_consent(Consent::Granted);
    let call = |t: &str, p: Value| e.call(t, p, opts()).map(|o| o.to_json()).unwrap_or_else(|er| panic!("{t}: {}", er.message));
    let v = call("lab_computer_start", json!({"source": {"kind": "apt", "package": "xterm"}, "packages": ["fonts-dejavu-core"]}));
    let id = v["result"]["id"].as_str().unwrap().to_string();
    let first = v["result"]["screenshot"]["sha256"].clone();
    call("lab_checkpoint_mark", json!({"id": id, "name": "seed"}));
    call("lab_capture_start", json!({"id": id}));
    call("lab_computer_act", json!({"id": id, "action": {"kind": "click", "x": 100, "y": 100}}));
    call("lab_computer_act", json!({"id": id, "action": {"kind": "type", "text": "echo hi > /home/lab/out.txt\n"}}));
    let stop = call("lab_capture_stop", json!({"id": id}));
    assert!(stop["result"]["changed_total"].is_number());
    let shot = call("lab_computer_act", json!({"id": id, "action": {"kind": "screenshot"}}));
    assert_ne!(shot["result"]["screenshot"]["sha256"], first, "typing changed the screen");
    call("lab_computer_close", json!({"id": id}));
}

#[test]
fn closing_after_a_reset_leaves_no_container_of_any_generation() {
    let l = lab();
    let (id, _) = l.start();
    l.act(&id, json!({"kind": "reset"}));
    l.act(&id, json!({"kind": "reset"}));
    assert_eq!(l.call("lab_computer_close", json!({"id": id}))["result"]["teardown_confirmed"], true);
    assert!(l.fake.container_names().is_empty());
}
