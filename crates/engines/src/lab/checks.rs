//! Task checks: questions about the saved state of a lab computer, and the witness stages that
//! prove a task is a fair test (it fails at the start, passes after the edit, a near miss still
//! fails, and a reset puts things back).
//!
//! There is no model here. A "screen judge" check exists only to say plainly that it is not
//! available: it is never counted as passed or failed.

use super::{BuildRuntime, Cancel, PathKind, safe_container_path};
use craft_anything_evidence::ToolError;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Most bytes of a file a check reads.
pub const MAX_CHECK_BYTES: usize = 4 * 1024 * 1024;

/// One question about saved state.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Check {
    /// The file exists.
    FileExists { path: String },
    /// The file exists and its text contains `text`.
    FileContains { path: String, text: String },
    /// The file is JSON and the value at the JSON pointer (`/a/b/0`) equals `equals`.
    JsonPathEquals { path: String, pointer: String, equals: Value },
    /// A judgement of the screen against a description. Not available: no model is used.
    ScreenJudge { expect: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Passed,
    Failed,
    /// Could not be evaluated at all (the screen judge).
    NotAvailable,
    /// The check could not be run (the file could not be read, the JSON is invalid).
    Error,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CheckResult {
    pub index: usize,
    pub kind: String,
    pub status: Status,
    pub detail: String,
}

impl Check {
    pub fn kind(&self) -> &'static str {
        match self {
            Check::FileExists { .. } => "file_exists",
            Check::FileContains { .. } => "file_contains",
            Check::JsonPathEquals { .. } => "json_path_equals",
            Check::ScreenJudge { .. } => "screen_judge",
        }
    }

    /// Refuse a malformed check before it is run.
    pub fn validate(&self) -> Result<(), ToolError> {
        let path_ok = |p: &str| {
            if safe_container_path(p) { Ok(()) } else { Err(ToolError::invalid(format!("check path {p:?} must be an absolute path in the computer"))) }
        };
        match self {
            Check::FileExists { path } => path_ok(path),
            Check::FileContains { path, text } => {
                path_ok(path)?;
                if text.is_empty() || text.len() > 4096 {
                    return Err(ToolError::invalid("file_contains text must be 1-4096 bytes"));
                }
                Ok(())
            }
            Check::JsonPathEquals { path, pointer, .. } => {
                path_ok(path)?;
                if !(pointer.is_empty() || pointer.starts_with('/')) {
                    return Err(ToolError::invalid("pointer must be a JSON pointer such as /settings/theme"));
                }
                Ok(())
            }
            Check::ScreenJudge { expect } => {
                if expect.trim().is_empty() {
                    return Err(ToolError::invalid("screen_judge needs the description to judge against"));
                }
                Ok(())
            }
        }
    }
}

/// Run one check against the computer `name`.
pub fn evaluate(rt: &dyn BuildRuntime, name: &str, index: usize, check: &Check, cancel: &Cancel) -> Result<CheckResult, ToolError> {
    let kind = check.kind();
    let mk = |status, detail: String| CheckResult { index, kind: kind.to_string(), status, detail };
    Ok(match check {
        Check::ScreenJudge { .. } => mk(
            Status::NotAvailable,
            "Not available: judging a screen needs a model, and none is used here. This check was not counted as passed or failed.".into(),
        ),
        Check::FileExists { path } => match rt.stat(name, path, cancel)? {
            PathKind::File => mk(Status::Passed, format!("{path} exists")),
            PathKind::Dir => mk(Status::Passed, format!("{path} exists (a folder)")),
            PathKind::Missing => mk(Status::Failed, format!("{path} does not exist")),
        },
        Check::FileContains { path, text } => match rt.read_file(name, path, MAX_CHECK_BYTES, cancel)? {
            None => mk(Status::Failed, format!("{path} does not exist")),
            Some(f) => {
                let hay = String::from_utf8_lossy(&f.bytes);
                if hay.contains(text.as_str()) {
                    mk(Status::Passed, format!("{path} contains the text"))
                } else if f.truncated {
                    mk(Status::Error, format!("{path} is longer than {MAX_CHECK_BYTES} bytes; only its start was searched and the text was not in it"))
                } else {
                    mk(Status::Failed, format!("{path} does not contain the text"))
                }
            }
        },
        Check::JsonPathEquals { path, pointer, equals } => match rt.read_file(name, path, MAX_CHECK_BYTES, cancel)? {
            None => mk(Status::Failed, format!("{path} does not exist")),
            Some(f) if f.truncated => mk(Status::Error, format!("{path} is longer than {MAX_CHECK_BYTES} bytes")),
            Some(f) => match serde_json::from_slice::<Value>(&f.bytes) {
                Err(e) => mk(Status::Error, format!("{path} is not valid JSON: {e}")),
                Ok(v) => match v.pointer(pointer) {
                    None => mk(Status::Failed, format!("{path} has nothing at {pointer}")),
                    Some(found) if found == equals => mk(Status::Passed, format!("{pointer} in {path} has the expected value")),
                    Some(_) => mk(Status::Failed, format!("{pointer} in {path} has a different value")),
                },
            },
        },
    })
}

/// The witness stages of a task.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Stage {
    /// The untouched start: the task must not pass.
    Seed,
    /// After the edit that does the task: every check must pass.
    AfterEdit,
    /// After an edit that is almost right: the task must not pass.
    NearMiss,
    /// After resetting to the seed: the task must not pass, and each check must match the seed's.
    AfterReset,
}

impl Stage {
    pub fn id(self) -> &'static str {
        match self {
            Stage::Seed => "seed",
            Stage::AfterEdit => "after_edit",
            Stage::NearMiss => "near_miss",
            Stage::AfterReset => "after_reset",
        }
    }

    pub fn expectation(self) -> &'static str {
        match self {
            Stage::Seed => "the task must not pass at the seed",
            Stage::AfterEdit => "every check must pass after the edit",
            Stage::NearMiss => "the near miss must fail at least one check",
            Stage::AfterReset => "after a reset the task must fail again, with the same results as the seed",
        }
    }
}

/// How a set of results reads as a whole.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Overall {
    Passed,
    Failed,
    /// Nothing failed, but some checks could not be evaluated, so passing is not established.
    Unjudged,
}

pub fn overall(results: &[CheckResult]) -> Overall {
    if results.iter().any(|r| matches!(r.status, Status::Failed | Status::Error)) {
        Overall::Failed
    } else if results.iter().any(|r| r.status == Status::NotAvailable) {
        Overall::Unjudged
    } else {
        Overall::Passed
    }
}

/// Whether `results` meet the stage's expectation; `seed` are the results recorded at the seed.
/// Returns (ok, why).
pub fn stage_verdict(stage: Stage, results: &[CheckResult], seed: Option<&[CheckResult]>) -> (bool, String) {
    let o = overall(results);
    let failed = results.iter().any(|r| r.status == Status::Failed);
    match stage {
        Stage::Seed if failed => (true, "a check fails at the seed, as it must".into()),
        Stage::Seed => (false, "no check failed at the seed, so the task would pass without any work".into()),
        Stage::AfterEdit => match o {
            Overall::Passed => (true, "every check passes".into()),
            Overall::Unjudged => (false, "a check could not be judged, so passing is not established".into()),
            Overall::Failed => (false, "a check fails after the edit".into()),
        },
        Stage::NearMiss if failed => (true, "the near miss fails a check, as it must".into()),
        Stage::NearMiss => (false, "no check failed for the near miss, so it counts as a pass".into()),
        Stage::AfterReset => {
            let Some(seed) = seed else { return (false, "no seed result is recorded to compare the reset with".into()) };
            let same = seed.len() == results.len() && seed.iter().zip(results).all(|(a, b)| a.status == b.status);
            match (failed, same) {
                (true, true) => (true, "the reset restored the seed's results".into()),
                (false, _) => (false, "no check failed after the reset".into()),
                (true, false) => (false, "the results after the reset differ from the seed's".into()),
            }
        }
    }
}
