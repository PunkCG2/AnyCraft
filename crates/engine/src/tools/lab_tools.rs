//! The build lab: a small Linux computer in a container, to install an app in, drive, watch and
//! check. Nine tools (start, close, act, capture start and stop, checkpoint, consent, export,
//! check) plus `lab_runtime_check`.
//!
//! Everything goes through [`BuildRuntime`] (Docker, native or inside WSL; a fake in tests), and
//! the state lives in [`super::lab_state`]. Starting a computer and acting on it run an app we did
//! not write, so they carry [`Effects::EXECUTES_FOREIGN_CODE`] and ask first; nothing here runs in
//! Clean room. Typed secrets are read from a file the person names, go to the container through
//! standard input, and are logged by handle only. Nothing here judges a screen: that check says it
//! is not available. Measuring a task with a model solver is not implemented.

use super::lab_state::{self as st, CaptureState, Checkpoint, Computer, Consent, FileFact, Lab, Task, cancel_of, lab, load, load_open, save};
use super::native_common::spec;
use crate::tool::{Ctx, Effects, Requires, ToolOutput, ToolSpec, Toolset, parse_params, schema_of};
use craft_anything_engines::lab::checks::{self, Check, Overall, Stage, Status};
use craft_anything_engines::lab::docker::INSTALL_HELP;
use craft_anything_engines::lab::image::{AppSource, AptRepo, ImageSpec};
use craft_anything_engines::lab::secrets::{self, Secret};
use craft_anything_engines::lab::{Cancel, ContainerSpec, safe_container_path};
use craft_anything_evidence::{Authority, Confidence, Coverage, ErrorCode, EvidenceBuilder, Limitation, Subject, ToolError, sha256_hex};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::time::Duration;

pub fn specs() -> Vec<ToolSpec> {
    use Toolset::Lab;
    let run = Effects::MUTATES_SESSION | Effects::LAUNCHES_PROCESS | Effects::WRITES_FILESYSTEM;
    let foreign = run | Effects::EXECUTES_FOREIGN_CODE;
    vec![
        spec(
            "lab_runtime_check",
            "Is the build lab's container runtime available?",
            "Report whether Docker is reachable (a native `docker`, or Docker Engine inside WSL called as `wsl.exe -e docker`), its version, and how to install it when it is not. Starts no container.",
            "Check whether the helper that runs the practice computer is installed.",
            Lab,
            Effects::MUTATES_SESSION | Effects::LAUNCHES_PROCESS,
            Requires::Nothing,
            schema_of::<Empty>,
            lab_runtime_check,
        ),
        spec(
            "lab_computer_start",
            "Start a build computer",
            "Start a Linux computer in a container (virtual display, light window manager) with an app installed from an apt package (optionally from an extra repository with a checksummed key), a .deb URL (SHA-256 required) or a local bundle folder. The image is built from a Dockerfile we write and cached by content hash. No network at run time unless allow_network. Returns an id and a first screenshot. It installs and runs software, so it asks for consent.",
            "Start a practice computer with an app installed, and see its screen.",
            Lab,
            foreign | Effects::ACCESSES_NETWORK,
            Requires::Nothing,
            schema_of::<StartParams>,
            lab_computer_start,
        ),
        spec(
            "lab_computer_close",
            "Close a build computer",
            "Tear a build computer down: remove its container and its saved seed image, confirm they are gone (retrying), and report anything left over. Safe to call again when teardown was not confirmed.",
            "Shut the practice computer down and clean up after it.",
            Lab,
            Effects::MUTATES_SESSION | Effects::LAUNCHES_PROCESS | Effects::MAY_DISCARD_DATA,
            Requires::Nothing,
            schema_of::<CloseParams>,
            lab_computer_close,
        ),
        spec(
            "lab_computer_act",
            "Act on a build computer",
            "Do one thing on a build computer and return a screenshot: screenshot, click, drag, scroll, type text, type a secret (read from a file by handle; only the handle is ever logged), press a key chord, wait, or reset to the seed (recreates the container from the saved seed image and restarts the app). Every action is logged in the evidence. Drives an app, so it asks for consent.",
            "Click, type or look at the practice computer's screen.",
            Lab,
            foreign,
            Requires::Nothing,
            schema_of::<ActParams>,
            lab_computer_act,
        ),
        spec(
            "lab_capture_start",
            "Start capturing file changes",
            "Start watching a build computer's file system: records the files already changed (container diff plus checksums) as the baseline, so lab_capture_stop can report what the app changed since. Optionally starts the app again. Only one capture at a time per computer.",
            "Begin recording which files the app changes.",
            Lab,
            foreign,
            Requires::Nothing,
            schema_of::<CaptureStartParams>,
            lab_capture_start,
        ),
        spec(
            "lab_capture_stop",
            "Stop capturing file changes",
            "Stop the capture and return its checkpoints, the files changed since it started (ranked: user settings and data first, caches and logs last), and draft task and check suggestions to review. Drafts are suggestions, not tests that were run.",
            "Finish recording and see what changed, with suggested checks.",
            Lab,
            run,
            Requires::Nothing,
            schema_of::<IdParams>,
            lab_capture_stop,
        ),
        spec(
            "lab_checkpoint_mark",
            "Mark a checkpoint",
            "Name a point in a build computer's life (seed, end, near_miss, or task_end:<name>) and list the files changed since the computer's baseline, ranked by relevance with size and SHA-256. The seed checkpoint also saves the changed files' contents so an export can include them.",
            "Mark a moment in the practice session and see what changed.",
            Lab,
            run,
            Requires::Nothing,
            schema_of::<CheckpointParams>,
            lab_checkpoint_mark,
        ),
        spec(
            "lab_consent_record",
            "Record consent",
            "Record a licence acceptance or a sign-in seeding consent the person gave in their own words: their quoted words, the scope it covers, and the time. Refuses an empty quote. Never inferred from anything but what the person said.",
            "Write down what the person agreed to, in their words.",
            Lab,
            Effects::MUTATES_SESSION | Effects::WRITES_FILESYSTEM,
            Requires::Nothing,
            schema_of::<ConsentParams>,
            lab_consent_record,
        ),
        spec(
            "lab_environment_export",
            "Export a build environment",
            "Write an environment bundle (Dockerfile, start script, bundle files, seed files, tasks and checks, witness results, consents, a manifest) into a new folder. Refuses, naming the file and handle, when any declared secret appears in any file as raw text, base64, hex, URL-encoded or UTF-16. Sign-in files are withheld unless include_sign_in_files is set and a sign-in consent is recorded.",
            "Save the practice setup as a folder you can rebuild from, without leaking secrets.",
            Lab,
            Effects::MUTATES_SESSION | Effects::LAUNCHES_PROCESS | Effects::WRITES_FILESYSTEM,
            Requires::Nothing,
            schema_of::<ExportParams>,
            lab_environment_export,
        ),
        spec(
            "lab_task_check",
            "Check a task",
            "Evaluate a task's saved-state checks (file exists, file contains text, JSON value at a pointer equals) on a build computer. With a stage (seed, after_edit, near_miss, after_reset) the result is recorded as a witness stage and judged: the seed must fail, the edit must pass, a near miss must fail, a reset must restore the seed's results. A screen_judge check is reported as not available; no model is used, and it is never counted as passed or failed.",
            "Check whether a task was done, and prove the check is fair.",
            Lab,
            Effects::MUTATES_SESSION | Effects::LAUNCHES_PROCESS | Effects::WRITES_FILESYSTEM,
            Requires::Nothing,
            schema_of::<TaskCheckParams>,
            lab_task_check,
        ),
    ]
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Empty {}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum SourceParam {
    /// An apt package, from the distribution or from `repository`.
    Apt {
        package: String,
        #[serde(default)]
        repository: Option<RepoParam>,
    },
    /// A .deb file at an https address; `sha256` is required.
    DebUrl { url: String, sha256: String },
    /// A folder on this computer, copied to /opt/app (give `launch`).
    Bundle { path: String },
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RepoParam {
    /// https address of the apt repository.
    pub uri: String,
    pub suite: String,
    /// Components, space separated (default `main`).
    #[serde(default)]
    pub components: Option<String>,
    /// https address of the repository's signing key.
    pub key_url: String,
    /// SHA-256 of the key file, from the publisher.
    pub key_sha256: String,
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct StartParams {
    pub source: SourceParam,
    /// A debian: or ubuntu: image (default debian:12-slim).
    #[serde(default)]
    pub base_image: Option<String>,
    /// Extra apt packages installed first.
    #[serde(default)]
    pub packages: Vec<String>,
    /// The program to start, as argv (no shell). Default for an apt package: the package name.
    #[serde(default)]
    pub launch: Option<Vec<String>>,
    /// Screen width (320-3840, default 1280).
    #[serde(default)]
    pub width: Option<u32>,
    /// Screen height (200-2160, default 800).
    #[serde(default)]
    pub height: Option<u32>,
    /// Allow the running computer to reach the network (default false).
    #[serde(default)]
    pub allow_network: bool,
    /// Seconds to let the app start before the first screenshot (0-30, default 3).
    #[serde(default)]
    pub startup_wait_seconds: Option<u32>,
    /// Build the image again even when a cached one exists.
    #[serde(default)]
    pub rebuild: bool,
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct IdParams {
    /// The computer's id (lab_...).
    pub id: String,
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CloseParams {
    pub id: String,
}

#[derive(Debug, Clone, Copy, Default, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Button {
    #[default]
    Left,
    Middle,
    Right,
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Act {
    Screenshot,
    Click {
        x: i32,
        y: i32,
        #[serde(default)]
        button: Button,
        #[serde(default)]
        double: bool,
    },
    Drag {
        from_x: i32,
        from_y: i32,
        to_x: i32,
        to_y: i32,
    },
    /// Scroll at a point; dy > 0 scrolls down, dx > 0 right (wheel clicks, at most 50).
    Scroll {
        x: i32,
        y: i32,
        #[serde(default)]
        dx: i32,
        #[serde(default)]
        dy: i32,
    },
    /// Type text (at most 2000 characters). It is logged. Use type_secret for anything private.
    Type {
        text: String,
    },
    /// Type a secret. `handle` names it (lower-case letters, digits, _ and -); `handle_file` is an
    /// absolute path of a file holding the value, needed the first time a handle is used. Only the
    /// handle is logged.
    TypeSecret {
        handle: String,
        #[serde(default)]
        handle_file: Option<String>,
    },
    /// A key chord such as `ctrl+s`, `Return`, `alt+F4`.
    Key {
        chord: String,
    },
    /// Wait 0-60 seconds.
    Wait {
        seconds: u32,
    },
    /// Throw the computer's changes away: recreate it from the seed and restart the app.
    Reset,
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ActParams {
    pub id: String,
    pub action: Act,
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CaptureStartParams {
    pub id: String,
    /// Start the app again first (when it was closed).
    #[serde(default)]
    pub restart_app: bool,
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CheckpointParams {
    pub id: String,
    /// `seed`, `end`, `near_miss` or `task_end:<name>` (name: lower-case letters, digits, _ and -).
    pub name: String,
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ConsentParams {
    pub id: String,
    /// `licence` or `sign_in_seed`.
    pub kind: String,
    /// What the person said, in their own words, quoted.
    pub words: String,
    /// What it covers (the licence, or which sign-in state).
    pub scope: String,
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SecretDecl {
    pub handle: String,
    /// Absolute path of the file holding the value.
    pub file: String,
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ExportParams {
    pub id: String,
    /// A folder that does not exist yet (its parent must).
    pub output_directory: String,
    /// Secrets that must not appear in the bundle, as handle and file. Handles used with
    /// type_secret are included automatically.
    #[serde(default)]
    pub declared_secrets: Vec<SecretDecl>,
    /// Include files classed as sign-in state. Needs a recorded sign_in_seed consent.
    #[serde(default)]
    pub include_sign_in_files: bool,
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TaskCheckParams {
    pub id: String,
    /// The task's name (lower-case letters, digits, _ and -).
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    /// The checks. Given: the task is saved (replacing an earlier one with this name). Omitted:
    /// the saved task is used.
    #[serde(default)]
    pub checks: Option<Vec<Check>>,
    /// Record this run as a witness stage and judge it.
    #[serde(default)]
    pub stage: Option<Stage>,
}

// ---------------------------------------------------------------------------------------------
// Shared helpers

fn subject(id: &str) -> Subject {
    Subject { kind: "lab_computer".into(), sha256: None, name: Some(id.to_string()) }
}

fn builder(ctx: &Ctx<'_>, op: &str, id: &str) -> EvidenceBuilder {
    EvidenceBuilder::new(op, subject(id), super::limits_tools::environment(ctx.session))
        .engine("docker", None)
        .authority(Authority::OurRun)
        .confidence(Confidence::Observed)
}

fn now() -> u64 {
    crate::journal::now_utc().0
}

fn sleep(cancel: &Cancel, ms: u64) -> Result<(), ToolError> {
    let end = std::time::Instant::now() + Duration::from_millis(ms);
    while std::time::Instant::now() < end {
        if cancel() {
            return Err(ToolError::cancelled());
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    Ok(())
}

fn shot_json(png: &[u8], file: &Path, inline: bool) -> Result<Value, ToolError> {
    let (w, h) = super::web_common::png_dimensions(png)?;
    let mut v = json!({"media_type": "image/png", "bytes": png.len(), "width": w, "height": h, "sha256": sha256_hex(png), "file": file});
    if inline {
        let art = super::web_common::png_artifact(png)?;
        if let (Value::Object(m), Some(b)) = (&mut v, art.get("base64")) {
            m.insert("base64".into(), b.clone());
        }
    }
    Ok(v)
}

fn good_name(n: &str) -> bool {
    !n.is_empty() && n.len() <= 40 && n.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'))
}

fn argv_ok(argv: &[String]) -> Result<(), ToolError> {
    if argv.is_empty() || argv.len() > 64 || argv.iter().any(|a| a.is_empty() || a.len() > 1024 || a.contains('\0')) {
        return Err(ToolError::invalid("launch must be 1-64 non-empty arguments of at most 1024 bytes"));
    }
    Ok(())
}

fn limitation_unreviewed() -> Limitation {
    Limitation::new("not_a_model_judgement", "Nothing here judges a screen: screenshots are returned for a person or agent to look at.")
}

// ---------------------------------------------------------------------------------------------
// Tools

fn lab_runtime_check(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let _: Empty = parse_params(params)?;
    let cancel = cancel_of(ctx);
    let (available, kind, version, tried, install) = if let Some(s) = ctx.session.ext.get::<st::LabSetup>() {
        match s.runtime.probe(&cancel) {
            Ok(i) => (true, Some(i.kind), Some(i.server_version), Vec::new(), None),
            Err(e) => (false, None, None, vec![e.message], Some(INSTALL_HELP.to_string())),
        }
    } else {
        match craft_anything_engines::lab::docker::DockerRuntime::detect(&cancel) {
            Ok((_, i)) => (true, Some(i.kind), Some(i.server_version), Vec::new(), None),
            Err(u) => (false, None, None, u.tried, Some(u.install)),
        }
    };
    let summary = if available {
        format!("The container runtime is available: {} {}.", kind.clone().unwrap_or_default(), version.clone().unwrap_or_default())
    } else {
        format!("No container runtime is reachable. {INSTALL_HELP}")
    };
    let e = builder(ctx, "lab_runtime_check", "runtime")
        .params(json!({}))
        .result(json!({"available": available, "kind": kind, "server_version": version, "tried": tried, "install": install}))
        .summary(summary)
        .coverage(Coverage::complete(1))
        .build()?;
    Ok(ToolOutput::evidence(e))
}

fn lab_computer_start(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: StartParams = parse_params(params)?;
    let source = match p.source {
        SourceParam::Apt { package, repository } => AppSource::Apt {
            package,
            repository: repository.map(|r| AptRepo {
                uri: r.uri,
                suite: r.suite,
                components: r.components.unwrap_or_else(|| "main".into()),
                key_url: r.key_url,
                key_sha256: r.key_sha256,
            }),
        },
        SourceParam::DebUrl { url, sha256 } => AppSource::DebUrl { url, sha256 },
        SourceParam::Bundle { path } => AppSource::Bundle { path: path.into() },
    };
    let spec = ImageSpec {
        base_image: p.base_image.unwrap_or_else(|| "debian:12-slim".into()),
        packages: p.packages,
        source,
        width: p.width.unwrap_or(1280),
        height: p.height.unwrap_or(800),
    };
    let launch = match (&p.launch, &spec.source) {
        (Some(l), _) => l.clone(),
        (None, AppSource::Apt { package, .. }) => vec![package.clone()],
        (None, _) => return Err(ToolError::invalid("launch is needed for a .deb or a bundle: the program to start, as argv")),
    };
    argv_ok(&launch)?;
    let wait_ms = u64::from(p.startup_wait_seconds.unwrap_or(3).min(30)) * 1000;
    let context = spec.context()?;
    let lab = lab(ctx)?;
    let info = lab.rt.probe(&lab.cancel).map_err(|e| {
        ToolError::new(ErrorCode::EngineMissing, format!("The container runtime is not reachable: {}", e.message)).with_remediation(INSTALL_HELP)
    })?;
    if st::open_ids(&lab).len() >= st::MAX_OPEN {
        return Err(ToolError::new(ErrorCode::OverLimit, format!("{} build computers are already open", st::MAX_OPEN))
            .with_remediation("Close one with lab_computer_close."));
    }
    let tag = context.tag();
    let cached = !p.rebuild && lab.rt.image_exists(&tag, &lab.cancel)?;
    if !cached {
        ctx.report(None, "Building the image (the first build downloads packages and can take several minutes)");
        lab.rt.build_image(&tag, &context.tar()?, &lab.cancel)?;
    }
    let id = st::new_id();
    let container = Computer::container_name(&id, 0);
    let seed_tag = Computer::seed_tag_for(&id);
    ctx.report(None, "Starting the computer");
    lab.rt
        .run_container(&ContainerSpec { image: tag.clone(), name: container.clone(), allow_network: p.allow_network, memory_mb: 2048, cpus: 2 }, &lab.cancel)?;
    let started = (|| -> Result<Vec<u8>, ToolError> {
        sleep(&lab.cancel, 800)?;
        lab.rt.launch_app(&container, &launch, &lab.cancel)?;
        sleep(&lab.cancel, wait_ms)?;
        let png = lab.rt.screenshot(&container, &lab.cancel)?;
        lab.rt.commit(&container, &seed_tag, &lab.cancel)?;
        Ok(png)
    })();
    let png = match started {
        Ok(p) => p,
        Err(e) => {
            let _ = lab.rt.remove_container(&container, &lab.cancel);
            let _ = lab.rt.remove_image(&seed_tag, &lab.cancel);
            return Err(e);
        }
    };
    let mut c = Computer {
        id: id.clone(),
        container: container.clone(),
        generation: 0,
        image_tag: tag.clone(),
        seed_tag: seed_tag.clone(),
        spec: spec.clone(),
        launch: launch.clone(),
        allow_network: p.allow_network,
        open: true,
        created_secs: now(),
        baseline: "image".into(),
        next_seq: 1,
        actions_dropped: 0,
        actions: Vec::new(),
        checkpoints: Vec::new(),
        capture: None,
        consents: Vec::new(),
        secret_handles: BTreeMap::new(),
        tasks: BTreeMap::new(),
        witness: BTreeMap::new(),
        shots: 0,
    };
    c.log("start", json!({"image": tag, "cached": cached, "launch": launch, "allow_network": p.allow_network}), "started");
    let file = st::save_shot(&lab, &mut c, &png)?;
    save(&lab, &c)?;
    let shot = shot_json(&png, &file, true)?;
    let mut lims = vec![limitation_unreviewed()];
    for n in &context.notes {
        lims.push(Limitation::new("bundle_note", n.clone()));
    }
    if !p.allow_network {
        lims.push(Limitation::new("no_network", "The running computer has no network; only the image build downloaded anything."));
    }
    let e = builder(ctx, "lab_computer_start", &id)
        .params(json!({"image": tag, "launch": launch, "width": spec.width, "height": spec.height, "allow_network": p.allow_network, "rebuild": p.rebuild}))
        .result(json!({
            "id": id, "container": container, "runtime": info, "image": {"tag": tag, "reused_cache": cached},
            "seed_image": seed_tag, "launch": launch, "screen": {"width": spec.width, "height": spec.height}, "screenshot": shot,
            "continue_with": ["lab_computer_act", "lab_checkpoint_mark", "lab_capture_start"],
        }))
        .summary(format!("Started {id} ({}x{}); the image was {}.", spec.width, spec.height, if cached { "reused from the cache" } else { "built" }))
        .limitations(lims)
        .coverage(Coverage::complete(1))
        .build()?;
    Ok(ToolOutput::evidence(e))
}

fn lab_computer_close(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: CloseParams = parse_params(params)?;
    let lab = lab(ctx)?;
    let mut c = load(&lab, &p.id)?;
    let mut confirmed = false;
    let mut last_error: Option<String> = None;
    let prefix = format!("craft-lab-{}-", p.id.trim_start_matches("lab_"));
    for attempt in 0..3u32 {
        if attempt > 0 {
            sleep(&lab.cancel, 1000)?;
        }
        // Every container this computer ever had (a reset makes a new one), not only the current name.
        let step = (|| -> Result<bool, ToolError> {
            let mut names: Vec<String> = lab.rt.list_containers(&lab.cancel)?.into_iter().filter(|n| n.starts_with(&prefix)).collect();
            if !names.contains(&c.container) {
                names.push(c.container.clone());
            }
            for n in &names {
                lab.rt.remove_container(n, &lab.cancel)?;
            }
            for n in &names {
                if lab.rt.container_exists(n, &lab.cancel)? {
                    return Ok(false);
                }
            }
            Ok(true)
        })();
        match step {
            Ok(true) => {
                confirmed = true;
                break;
            }
            Ok(false) => last_error = Some("a container still exists after removal".into()),
            Err(e) if e.code == ErrorCode::Cancelled => return Err(e),
            Err(e) => last_error = Some(e.message),
        }
    }
    let seed_error = if confirmed { lab.rt.remove_image(&c.seed_tag, &lab.cancel).err().map(|e| e.message) } else { None };
    let mut leftovers: Vec<String> = Vec::new();
    match lab.rt.list_containers(&lab.cancel) {
        Ok(l) => leftovers.extend(l.into_iter().filter(|n| n.starts_with(&prefix)).map(|n| format!("container {n}"))),
        Err(e) => leftovers.push(format!("could not list containers: {}", e.message)),
    }
    match lab.rt.list_seed_images(&lab.cancel) {
        Ok(l) => leftovers.extend(l.into_iter().filter(|t| *t == c.seed_tag).map(|t| format!("image {t}"))),
        Err(e) => leftovers.push(format!("could not list images: {}", e.message)),
    }
    let clean = confirmed && leftovers.is_empty();
    if confirmed {
        c.open = false;
    }
    c.log("close", json!({"confirmed": confirmed}), if clean { "closed" } else { "teardown not confirmed" });
    save(&lab, &c)?;
    let mut lims = Vec::new();
    let reason = last_error.clone().or(seed_error.clone());
    if !clean {
        lims.push(Limitation::new(
            "teardown_unconfirmed",
            format!("Teardown is not confirmed ({}). Call lab_computer_close again to retry.", reason.clone().unwrap_or_else(|| leftovers.join("; "))),
        ));
    }
    let e = builder(ctx, "lab_computer_close", &p.id)
        .params(json!({"id": p.id}))
        .result(json!({
            "id": p.id, "closed": confirmed, "teardown_confirmed": clean, "leftovers": leftovers, "error": reason,
            "retry_with": if clean { Value::Null } else { json!("lab_computer_close") },
        }))
        .summary(if clean {
            format!("Closed {} and confirmed nothing is left over.", p.id)
        } else {
            format!("Teardown of {} is not confirmed; {} leftover(s).", p.id, leftovers.len())
        })
        .limitations(lims)
        .coverage(Coverage::complete(1))
        .build()?;
    Ok(ToolOutput::evidence(e))
}

fn bounded(v: i32, max: u32, what: &str) -> Result<i32, ToolError> {
    if v < 0 || v as u32 >= max { Err(ToolError::invalid(format!("{what} {v} is outside the {max}-pixel screen"))) } else { Ok(v) }
}

fn wheel(n: i32) -> Result<u32, ToolError> {
    if n.unsigned_abs() > 50 { Err(ToolError::invalid("scroll at most 50 wheel clicks at a time")) } else { Ok(n.unsigned_abs()) }
}

fn read_secret(path: &str) -> Result<Vec<u8>, ToolError> {
    let p = Path::new(path);
    if !p.is_absolute() {
        return Err(ToolError::invalid("the secret's file must be an absolute path"));
    }
    let mut b = craft_anything_platform::fs::read_file_capped(p, 4096)?;
    while b.last().is_some_and(|c| matches!(c, b'\n' | b'\r')) {
        b.pop();
    }
    if b.is_empty() {
        return Err(ToolError::invalid("the secret file is empty"));
    }
    Ok(b)
}

struct Done {
    log: &'static str,
    detail: Value,
    summary: String,
}

fn done(log: &'static str, detail: Value, summary: String) -> Done {
    Done { log, detail, summary }
}

fn lab_computer_act(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: ActParams = parse_params(params)?;
    let lab = lab(ctx)?;
    let mut c = load_open(&lab, &p.id)?;
    let (w, h) = (c.spec.width, c.spec.height);
    let name = c.container.clone();
    let xd = |args: Vec<String>, stdin: Option<&[u8]>| lab.rt.xdotool(&name, &args, stdin, &lab.cancel);
    let s = |v: &[&str]| -> Vec<String> { v.iter().map(|x| (*x).to_string()).collect() };
    let mut inline = false;
    let d: Done = match &p.action {
        Act::Screenshot => {
            inline = true;
            done("screenshot", json!({}), "Took a screenshot.".into())
        }
        Act::Click { x, y, button, double } => {
            let (x, y) = (bounded(*x, w, "x")?, bounded(*y, h, "y")?);
            let b = match button {
                Button::Left => "1",
                Button::Middle => "2",
                Button::Right => "3",
            };
            let mut a = vec!["mousemove".to_string(), x.to_string(), y.to_string(), "click".into()];
            if *double {
                a.extend(s(&["--repeat", "2", "--delay", "80"]));
            }
            a.push(b.into());
            xd(a, None)?;
            done("click", json!({"x": x, "y": y, "button": button, "double": double}), format!("Clicked at {x},{y}."))
        }
        Act::Drag { from_x, from_y, to_x, to_y } => {
            let (fx, fy) = (bounded(*from_x, w, "from_x")?, bounded(*from_y, h, "from_y")?);
            let (tx, ty) = (bounded(*to_x, w, "to_x")?, bounded(*to_y, h, "to_y")?);
            let a = vec![
                "mousemove".to_string(),
                fx.to_string(),
                fy.to_string(),
                "mousedown".into(),
                "1".into(),
                "mousemove".into(),
                "--sync".into(),
                tx.to_string(),
                ty.to_string(),
                "mouseup".into(),
                "1".into(),
            ];
            xd(a, None)?;
            done("drag", json!({"from": [fx, fy], "to": [tx, ty]}), format!("Dragged from {fx},{fy} to {tx},{ty}."))
        }
        Act::Scroll { x, y, dx, dy } => {
            let (x, y) = (bounded(*x, w, "x")?, bounded(*y, h, "y")?);
            let (nx, ny) = (wheel(*dx)?, wheel(*dy)?);
            if nx == 0 && ny == 0 {
                return Err(ToolError::invalid("scroll needs a non-zero dx or dy"));
            }
            xd(vec!["mousemove".into(), x.to_string(), y.to_string()], None)?;
            if ny > 0 {
                xd(vec!["click".into(), "--repeat".into(), ny.to_string(), if *dy > 0 { "5".into() } else { "4".into() }], None)?;
            }
            if nx > 0 {
                xd(vec!["click".into(), "--repeat".into(), nx.to_string(), if *dx > 0 { "7".into() } else { "6".into() }], None)?;
            }
            done("scroll", json!({"x": x, "y": y, "dx": dx, "dy": dy}), format!("Scrolled at {x},{y}."))
        }
        Act::Type { text } => {
            if text.is_empty() || text.chars().count() > 2000 || text.contains('\0') {
                return Err(ToolError::invalid("text must be 1-2000 characters"));
            }
            xd(vec!["type".into(), "--delay".into(), "20".into(), "--clearmodifiers".into(), "--".into(), text.clone()], None)?;
            done("type", json!({"text": text}), format!("Typed {} character(s).", text.chars().count()))
        }
        Act::TypeSecret { handle, handle_file } => {
            if !good_name(handle) {
                return Err(ToolError::invalid("handle must be 1-40 lower-case letters, digits, _ or -"));
            }
            let file = match (handle_file, c.secret_handles.get(handle)) {
                (Some(f), _) => f.clone(),
                (None, Some(f)) => f.clone(),
                (None, None) => {
                    return Err(ToolError::invalid(format!("the handle {handle:?} has no file yet"))
                        .with_remediation("Give handle_file: the absolute path of a file that holds the secret."));
                }
            };
            let mut secret = read_secret(&file)?;
            let r = xd(s(&["type", "--delay", "20", "--clearmodifiers", "--file", "-"]), Some(&secret));
            secret.fill(0);
            r?;
            c.secret_handles.insert(handle.clone(), file);
            done("type_secret", json!({"handle": handle}), format!("Typed the secret {handle}."))
        }
        Act::Key { chord } => {
            let parts: Vec<&str> = chord.split('+').collect();
            if parts.len() > 6 || parts.iter().any(|k| k.is_empty() || k.len() > 24 || !k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')) {
                return Err(ToolError::invalid("chord must be up to 6 key names joined by +, such as ctrl+shift+t"));
            }
            xd(vec!["key".into(), "--clearmodifiers".into(), "--".into(), chord.clone()], None)?;
            done("key", json!({"chord": chord}), format!("Pressed {chord}."))
        }
        Act::Wait { seconds } => {
            if *seconds > 60 {
                return Err(ToolError::invalid("wait at most 60 seconds"));
            }
            sleep(&lab.cancel, u64::from(*seconds) * 1000)?;
            done("wait", json!({"seconds": seconds}), format!("Waited {seconds} s."))
        }
        Act::Reset => {
            let old = c.container.clone();
            lab.rt.remove_container(&old, &lab.cancel)?;
            if lab.rt.container_exists(&old, &lab.cancel)? {
                return Err(ToolError::new(ErrorCode::CleanupFailed, "the old container could not be removed, so nothing was reset")
                    .with_remediation("Try again, or close the computer with lab_computer_close."));
            }
            let generation = c.generation + 1;
            let fresh = Computer::container_name(&c.id, generation);
            lab.rt.run_container(
                &ContainerSpec { image: c.seed_tag.clone(), name: fresh.clone(), allow_network: c.allow_network, memory_mb: 2048, cpus: 2 },
                &lab.cancel,
            )?;
            // Save the new container's name at once: the old one is gone, so a failure below must not leave the state pointing at it.
            c.container = fresh.clone();
            c.generation = generation;
            c.baseline = "seed".into();
            c.capture = None;
            save(&lab, &c)?;
            sleep(&lab.cancel, 800)?;
            lab.rt.launch_app(&fresh, &c.launch, &lab.cancel)?;
            sleep(&lab.cancel, 1500)?;
            done("reset", json!({"generation": generation}), "Reset to the seed.".into())
        }
    };
    if matches!(p.action, Act::Click { .. } | Act::Drag { .. } | Act::Scroll { .. } | Act::Type { .. } | Act::TypeSecret { .. } | Act::Key { .. }) {
        sleep(&lab.cancel, 300)?;
    }
    let png = lab.rt.screenshot(&c.container, &lab.cancel)?;
    let file = st::save_shot(&lab, &mut c, &png)?;
    let shot = shot_json(&png, &file, inline)?;
    let seq = c.log(d.log, d.detail.clone(), "ok");
    save(&lab, &c)?;
    let mut lims = vec![limitation_unreviewed()];
    if d.log == "type_secret" {
        lims.push(Limitation::new(
            "secret_may_show",
            "The secret was typed by handle and is not in this record. If the app shows the field unmasked, a screenshot of it could.",
        ));
    }
    let e = builder(ctx, "lab_computer_act", &p.id)
        .params(json!({"id": p.id, "action": d.log, "detail": d.detail}))
        .result(json!({"id": p.id, "seq": seq, "action": d.log, "detail": d.detail, "screenshot": shot, "container": c.container, "generation": c.generation}))
        .summary(d.summary)
        .limitations(lims)
        .coverage(Coverage::complete(1))
        .build()?;
    Ok(ToolOutput::evidence(e))
}

fn facts_json(facts: &[FileFact], cap: usize) -> Value {
    json!(facts.iter().take(cap).collect::<Vec<_>>())
}

fn save_seed_contents(lab: &Lab, c: &Computer, facts: &[FileFact]) -> Result<(usize, Vec<String>), ToolError> {
    let dir = st::computer_dir(lab, &c.id)?.join("seed_files");
    std::fs::create_dir_all(&dir).map_err(|e| ToolError::io(dir.display(), e))?;
    let mut saved = 0usize;
    let mut notes = Vec::new();
    for f in facts.iter().filter(|f| f.change != 'D' && f.rank > 5) {
        if saved >= 60 {
            notes.push("only the 60 highest-ranked files' contents were saved".into());
            break;
        }
        let (Some(sha), Some(size)) = (&f.sha256, f.size) else { continue };
        if size > 1024 * 1024 {
            notes.push(format!("{}: over 1 MiB, content not saved", f.path));
            continue;
        }
        if let Some(r) = lab.rt.read_file(&c.container, &f.path, 1024 * 1024, &lab.cancel)? {
            craft_anything_platform::fs::write_atomic_private(&dir.join(sha), &r.bytes)?;
            saved += 1;
        }
    }
    Ok((saved, notes))
}

fn lab_checkpoint_mark(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: CheckpointParams = parse_params(params)?;
    let ok_name = matches!(p.name.as_str(), "seed" | "end" | "near_miss") || p.name.strip_prefix("task_end:").is_some_and(good_name);
    if !ok_name {
        return Err(ToolError::invalid(format!("checkpoint name {:?} is not allowed", p.name)).with_remediation("Use seed, end, near_miss or task_end:<name>."));
    }
    let lab = lab(ctx)?;
    let mut c = load_open(&lab, &p.id)?;
    let (facts, dirs, skipped) = st::snapshot(&lab, &c.container)?;
    let (saved, notes) = if p.name == "seed" { save_seed_contents(&lab, &c, &facts)? } else { (0, Vec::new()) };
    c.checkpoints.retain(|k| k.name != p.name);
    c.checkpoints.push(Checkpoint { name: p.name.clone(), at_secs: now(), baseline: c.baseline.clone(), files: facts.clone(), content_saved: saved > 0 });
    c.log("checkpoint", json!({"name": p.name}), "marked");
    save(&lab, &c)?;
    let mut lims = Vec::new();
    if skipped > 0 {
        lims.push(Limitation::new("files_over_cap", format!("{skipped} lower-ranked change(s) were not hashed or listed.")));
    }
    for n in &notes {
        lims.push(Limitation::new("seed_content", n.clone()));
    }
    lims.push(Limitation::new(
        "baseline",
        format!("Changes are measured from {}.", if c.baseline == "seed" { "the seed (after a reset)" } else { "the image the computer started from" }),
    ));
    let e = builder(ctx, "lab_checkpoint_mark", &p.id)
        .params(json!({"id": p.id, "name": p.name}))
        .result(json!({
            "id": p.id, "name": p.name, "changed_files": facts_json(&facts, 200), "changed_total": facts.len(), "folders_not_listed": dirs,
            "contents_saved": saved, "baseline": c.baseline,
        }))
        .summary(format!("Marked {}: {} changed file(s), best first.", p.name, facts.len()))
        .limitations(lims)
        .coverage(Coverage::complete(facts.len() as u64))
        .build()?;
    Ok(ToolOutput::evidence(e))
}

fn lab_capture_start(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: CaptureStartParams = parse_params(params)?;
    let lab = lab(ctx)?;
    let mut c = load_open(&lab, &p.id)?;
    if c.capture.is_some() {
        return Err(ToolError::invalid("a capture is already running on this computer").with_remediation("Stop it with lab_capture_stop first."));
    }
    if p.restart_app {
        lab.rt.launch_app(&c.container, &c.launch, &lab.cancel)?;
    }
    let (base, _, skipped) = st::snapshot(&lab, &c.container)?;
    let n = base.len();
    c.capture = Some(CaptureState { started_secs: now(), base, relaunched: p.restart_app });
    c.log("capture_start", json!({"restart_app": p.restart_app}), "started");
    save(&lab, &c)?;
    let mut lims = Vec::new();
    if skipped > 0 {
        lims.push(Limitation::new("files_over_cap", format!("{skipped} lower-ranked change(s) were not part of the baseline.")));
    }
    let e = builder(ctx, "lab_capture_start", &p.id)
        .params(json!({"id": p.id, "restart_app": p.restart_app}))
        .result(json!({"id": p.id, "capturing": true, "baseline_files": n, "continue_with": "lab_capture_stop"}))
        .summary(format!("Capture started with {n} file(s) already changed."))
        .limitations(lims)
        .coverage(Coverage::complete(1))
        .build()?;
    Ok(ToolOutput::evidence(e))
}

/// Draft checks from changed files: suggestions to review, never run.
fn drafts(lab: &Lab, c: &Computer, changed: &[FileFact]) -> Result<Vec<Value>, ToolError> {
    let mut out: Vec<Value> = Vec::new();
    for f in changed.iter().filter(|f| f.change != 'D' && f.rank >= 20 && f.class != "sign_in" && f.class != "noise") {
        if out.len() >= 10 {
            break;
        }
        let read = lab.rt.read_file(&c.container, &f.path, 64 * 1024, &lab.cancel)?;
        let from_content = match read {
            Some(r) if !r.truncated => {
                if f.path.ends_with(".json") {
                    match serde_json::from_slice::<Value>(&r.bytes) {
                        Ok(Value::Object(m)) => m.iter().find(|(_, v)| v.is_string() || v.is_number() || v.is_boolean()).map(|(k, v)| Check::JsonPathEquals {
                            path: f.path.clone(),
                            pointer: format!("/{}", k.replace('~', "~0").replace('/', "~1")),
                            equals: v.clone(),
                        }),
                        _ => None,
                    }
                } else {
                    std::str::from_utf8(&r.bytes).ok().and_then(|t| {
                        t.lines()
                            .map(str::trim)
                            .find(|l| !l.is_empty() && l.len() <= 120)
                            .map(|l| Check::FileContains { path: f.path.clone(), text: l.to_string() })
                    })
                }
            }
            _ => None,
        };
        let check = from_content.unwrap_or(Check::FileExists { path: f.path.clone() });
        out.push(json!({"check": check, "reason": format!("{} changed ({}, rank {})", f.path, f.class, f.rank), "draft": true}));
    }
    Ok(out)
}

fn lab_capture_stop(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: IdParams = parse_params(params)?;
    let lab = lab(ctx)?;
    let mut c = load_open(&lab, &p.id)?;
    let Some(cap) = c.capture.clone() else {
        return Err(ToolError::invalid("no capture is running on this computer").with_remediation("Start one with lab_capture_start."));
    };
    let (now_facts, _, skipped) = st::snapshot(&lab, &c.container)?;
    let base: BTreeMap<&str, &FileFact> = cap.base.iter().map(|f| (f.path.as_str(), f)).collect();
    let mut changed: Vec<FileFact> =
        now_facts.iter().filter(|f| base.get(f.path.as_str()).is_none_or(|b| b.sha256 != f.sha256 || b.change != f.change)).cloned().collect();
    let current: BTreeSet<&str> = now_facts.iter().map(|f| f.path.as_str()).collect();
    let reverted: Vec<String> = cap.base.iter().filter(|b| !current.contains(b.path.as_str())).map(|b| b.path.clone()).collect();
    changed.sort_by(|a, b| b.rank.cmp(&a.rank).then_with(|| a.path.cmp(&b.path)));
    let draft_checks = drafts(&lab, &c, &changed)?;
    c.checkpoints.retain(|k| k.name != "end");
    c.checkpoints.push(Checkpoint { name: "end".into(), at_secs: now(), baseline: c.baseline.clone(), files: now_facts, content_saved: false });
    let names: Vec<String> = c.checkpoints.iter().map(|k| k.name.clone()).collect();
    c.capture = None;
    c.log("capture_stop", json!({"changed": changed.len()}), "stopped");
    save(&lab, &c)?;
    let mut lims = vec![Limitation::new(
        "drafts_unverified",
        "The draft checks are suggestions made from what changed. They were not run against a seed, an edit or a near miss; review them and prove them with lab_task_check stages.",
    )];
    if skipped > 0 {
        lims.push(Limitation::new("files_over_cap", format!("{skipped} lower-ranked change(s) were not hashed.")));
    }
    let draft_task =
        if draft_checks.is_empty() { Value::Null } else { json!({"name": "task_1", "description": "Draft: review before use.", "checks": draft_checks}) };
    let e = builder(ctx, "lab_capture_stop", &p.id)
        .params(json!({"id": p.id}))
        .result(json!({
            "id": p.id, "started_secs": cap.started_secs, "checkpoints": names, "changed_files": facts_json(&changed, 200), "changed_total": changed.len(),
            "reverted_since_start": reverted, "draft_task": draft_task,
        }))
        .summary(format!("Capture stopped: {} file(s) changed since it started, {} draft check(s).", changed.len(), draft_checks.len()))
        .limitations(lims)
        .coverage(Coverage::complete(changed.len() as u64))
        .build()?;
    Ok(ToolOutput::evidence(e))
}

fn lab_consent_record(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: ConsentParams = parse_params(params)?;
    if !matches!(p.kind.as_str(), "licence" | "sign_in_seed") {
        return Err(ToolError::invalid("kind must be licence or sign_in_seed"));
    }
    let words = p.words.trim();
    if words.is_empty() {
        return Err(ToolError::invalid("consent needs the person's own words")
            .with_remediation("Ask the person, and pass what they said, quoted. Nothing is recorded without it."));
    }
    if words.chars().count() > 2000 || p.scope.trim().is_empty() || p.scope.chars().count() > 300 {
        return Err(ToolError::invalid("words must be at most 2000 characters, and scope 1-300"));
    }
    let lab = lab(ctx)?;
    let mut c = load_open(&lab, &p.id)?;
    let (secs, date, time) = crate::journal::now_utc();
    let id = format!("consent_{}", c.consents.len() + 1);
    let at = format!("{date}T{time}Z");
    c.consents.push(Consent {
        id: id.clone(),
        kind: p.kind.clone(),
        words: words.to_string(),
        scope: p.scope.trim().to_string(),
        at_secs: secs,
        at: at.clone(),
    });
    c.log("consent", json!({"id": id, "kind": p.kind}), "recorded");
    save(&lab, &c)?;
    let e = builder(ctx, "lab_consent_record", &p.id)
        .params(json!({"id": p.id, "kind": p.kind, "scope": p.scope}))
        .result(json!({"id": p.id, "consent_id": id, "kind": p.kind, "words": words, "scope": p.scope.trim(), "at": at}))
        .summary(format!("Recorded {} consent {id}.", p.kind))
        .confidence(Confidence::Observed)
        .coverage(Coverage::complete(1))
        .build()?;
    Ok(ToolOutput::evidence(e))
}

fn lab_task_check(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: TaskCheckParams = parse_params(params)?;
    if !good_name(&p.name) {
        return Err(ToolError::invalid("name must be 1-40 lower-case letters, digits, _ or -"));
    }
    let lab = lab(ctx)?;
    let mut c = load_open(&lab, &p.id)?;
    if let Some(list) = &p.checks {
        if list.is_empty() || list.len() > 50 {
            return Err(ToolError::invalid("a task has 1-50 checks"));
        }
        for k in list {
            k.validate()?;
        }
        c.tasks.insert(p.name.clone(), Task { name: p.name.clone(), description: p.description.clone().unwrap_or_default(), checks: list.clone() });
        c.witness.remove(&p.name);
    }
    let task = c
        .tasks
        .get(&p.name)
        .cloned()
        .ok_or_else(|| ToolError::invalid(format!("no task named {:?} is saved", p.name)).with_remediation("Pass checks to define it."))?;
    let mut results = Vec::new();
    for (i, k) in task.checks.iter().enumerate() {
        results.push(checks::evaluate(lab.rt.as_ref(), &c.container, i, k, &lab.cancel)?);
    }
    let overall = checks::overall(&results);
    let mut verdict = None;
    if let Some(stage) = p.stage {
        let seed = c.witness.get(&p.name).and_then(|w| w.get("seed")).map(|r| r.results.clone());
        let (ok, why) = checks::stage_verdict(stage, &results, seed.as_deref());
        c.witness
            .entry(p.name.clone())
            .or_default()
            .insert(stage.id().into(), st::StageRecord { at_secs: now(), overall, results: results.clone(), ok, why: why.clone() });
        verdict = Some((stage, ok, why));
    }
    c.log("task_check", json!({"task": p.name, "stage": p.stage.map(Stage::id)}), "checked");
    save(&lab, &c)?;
    let all = [Stage::Seed, Stage::AfterEdit, Stage::NearMiss, Stage::AfterReset];
    let w = c.witness.get(&p.name);
    let table: Vec<Value> = all
        .iter()
        .map(|s| {
            let r = w.and_then(|m| m.get(s.id()));
            json!({"stage": s.id(), "expectation": s.expectation(), "recorded": r.is_some(), "ok": r.map(|r| r.ok), "why": r.map(|r| r.why.clone())})
        })
        .collect();
    let missing: Vec<&str> = all.iter().filter(|s| w.and_then(|m| m.get(s.id())).is_none()).map(|s| s.id()).collect();
    let complete = missing.is_empty() && all.iter().all(|s| w.and_then(|m| m.get(s.id())).is_some_and(|r| r.ok));
    let mut lims = Vec::new();
    if results.iter().any(|r| r.status == Status::NotAvailable) {
        lims.push(Limitation::new(
            "screen_judge_not_available",
            "A screen_judge check is not available (no model is used). It is neither passed nor failed, and a task with one is not established as passing.",
        ));
    }
    let summary = match &verdict {
        Some((s, ok, why)) => format!("Task {} at {}: {:?}; stage {}: {why}.", p.name, s.id(), overall, if *ok { "ok" } else { "NOT ok" }),
        None => format!("Task {}: {:?}.", p.name, overall),
    };
    let e = builder(ctx, "lab_task_check", &p.id)
        .params(json!({"id": p.id, "name": p.name, "stage": p.stage.map(Stage::id), "checks": task.checks.len()}))
        .result(json!({
            "id": p.id, "task": p.name, "overall": overall, "passed": overall == Overall::Passed, "results": results,
            "stage": verdict.as_ref().map(|(s, ok, why)| json!({"stage": s.id(), "ok": ok, "why": why, "expectation": s.expectation()})),
            "witness": table, "witness_complete": complete, "witness_missing": missing,
        }))
        .summary(summary)
        .limitations(lims)
        .coverage(Coverage::complete(results.len() as u64))
        .build()?;
    Ok(ToolOutput::evidence(e))
}

fn lab_environment_export(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: ExportParams = parse_params(params)?;
    let lab = lab(ctx)?;
    let c = load(&lab, &p.id)?;
    if p.include_sign_in_files && !c.consents.iter().any(|k| k.kind == "sign_in_seed") {
        return Err(ToolError::new(ErrorCode::ConsentRequired, "Sign-in files need a recorded sign_in_seed consent first.")
            .with_remediation("Ask the person, then call lab_consent_record with kind sign_in_seed and their words."));
    }
    let context = c.spec.context()?;
    let mut files: Vec<(String, Vec<u8>)> = vec![("environment/Dockerfile".into(), context.dockerfile.clone().into_bytes())];
    for f in &context.files {
        files.push((format!("environment/{}", f.path), f.bytes.clone()));
    }
    let mut withheld: Vec<Value> = Vec::new();
    let mut notes: Vec<String> = Vec::new();
    match c.checkpoints.iter().find(|k| k.name == "seed") {
        Some(k) if k.content_saved => {
            let dir = st::computer_dir(&lab, &c.id)?.join("seed_files");
            for f in k.files.iter().filter(|f| f.change != 'D' && f.rank > 5) {
                let Some(sha) = &f.sha256 else { continue };
                if f.class == "sign_in" && !p.include_sign_in_files {
                    withheld.push(json!({"path": f.path, "class": f.class, "reason": "sign-in state is withheld unless include_sign_in_files is set with a recorded consent"}));
                    continue;
                }
                let Ok(bytes) = std::fs::read(dir.join(sha)) else { continue };
                if !safe_container_path(&f.path) {
                    continue;
                }
                files.push((format!("seed_files{}", f.path), bytes));
            }
        }
        Some(_) => notes.push("the seed checkpoint saved no file contents, so no seed files are included".into()),
        None => notes.push("no seed checkpoint was marked, so no seed files are included".into()),
    }
    let tasks: Vec<&Task> = c.tasks.values().collect();
    let json_file = |v: &Value| serde_json::to_vec_pretty(v).map_err(|e| ToolError::internal(e.to_string()));
    files.push(("tasks.json".into(), json_file(&json!({"tasks": tasks}))?));
    files.push(("witness.json".into(), json_file(&json!(c.witness))?));
    files.push(("consents.json".into(), json_file(&json!(c.consents))?));
    let mut spec_json = serde_json::to_value(&c.spec).map_err(|e| ToolError::internal(e.to_string()))?;
    if let Some(src) = spec_json.get_mut("source").and_then(Value::as_object_mut).filter(|m| m.contains_key("path")) {
        src.insert("path".into(), json!("bundle (copied to environment/bundle)"));
    }
    // Secrets: those declared and those typed through handles.
    let mut handles: BTreeMap<String, String> = c.secret_handles.clone();
    for d in &p.declared_secrets {
        if !good_name(&d.handle) {
            return Err(ToolError::invalid("a secret handle must be 1-40 lower-case letters, digits, _ or -"));
        }
        handles.insert(d.handle.clone(), d.file.clone());
    }
    let mut secret_list = Vec::new();
    for (h, f) in &handles {
        let mut v = read_secret(f)?;
        secret_list.extend(Secret::new(h.clone(), &v));
        v.fill(0);
    }
    let manifest_files: Vec<Value> = files.iter().map(|(n, b)| json!({"path": n, "bytes": b.len(), "sha256": sha256_hex(b)})).collect();
    let manifest = json!({
        "format": 1, "environment_id": c.id, "image_tag": c.image_tag, "spec": spec_json, "launch": c.launch, "files": manifest_files,
        "withheld": withheld, "secret_handles_checked": handles.keys().collect::<Vec<_>>(), "notes": notes,
        "rebuild": "docker build -t lab-environment environment/",
    });
    files.push(("manifest.json".into(), json_file(&manifest)?));
    let total: usize = files.iter().map(|(_, b)| b.len()).sum();
    if total > 128 * 1024 * 1024 {
        return Err(ToolError::new(ErrorCode::OverLimit, "the bundle is over 128 MiB"));
    }
    let leaks = secrets::scan(&files, &secret_list);
    if !leaks.is_empty() {
        let list: Vec<String> = leaks.iter().map(|l| format!("{} (secret {}, as {})", l.file, l.handle, l.encoding)).collect();
        return Err(ToolError::new(
            ErrorCode::BadInput,
            format!("Refusing to export: a declared secret appears in {} file(s): {}", leaks.len(), list.join("; ")),
        )
        .with_remediation("Remove the secret from those files (or leave them out), then export again. Nothing was written.")
        .with_details(json!({"leaks": leaks})));
    }
    let out = super::artifact_tools::create_absent_dir(&p.output_directory)?;
    let written = (|| -> Result<(), ToolError> {
        for (name, bytes) in &files {
            let dest = out.join(name);
            if let Some(parent) = dest.parent() {
                std::fs::create_dir_all(parent).map_err(|e| ToolError::io(parent.display(), e))?;
            }
            craft_anything_platform::fs::write_atomic(&dest, bytes)?;
        }
        Ok(())
    })();
    if let Err(e) = written {
        let _ = std::fs::remove_dir_all(&out);
        return Err(e);
    }
    let e = builder(ctx, "lab_environment_export", &p.id)
        .params(json!({"id": p.id, "output_directory": p.output_directory, "secret_handles": handles.keys().collect::<Vec<_>>(), "include_sign_in_files": p.include_sign_in_files}))
        .result(json!({
            "id": p.id, "output_directory": out, "files": manifest_files, "withheld": withheld, "notes": notes,
            "secrets_checked": handles.keys().collect::<Vec<_>>(),
            "encodings_checked": ["raw", "base64", "hex", "url_encoded", "utf16le", "utf16be"],
        }))
        .summary(format!("Exported {} file(s) to {}; {} withheld.", files.len(), out.display(), withheld.len()))
        .limitation(Limitation::new("secrets_scan", "Only the declared secrets and handles used with type_secret were looked for; a secret nobody declared cannot be found."))
        .location(craft_anything_evidence::Location::new("path", out.to_string_lossy()))
        .coverage(Coverage::complete(files.len() as u64))
        .build()?;
    Ok(ToolOutput::evidence(e))
}

#[cfg(test)]
mod tests;
