//! Per-run analysis limits: a small registry of caps that tools consult, with bounds, launch
//! values and a revision. Changes affect new work in this session only and are never saved;
//! they last until the session ends (settings_show / settings_set keep the saved settings).

use crate::session::Session;
use crate::tool::{Ctx, Effects, Requires, ToolOutput, ToolSpec, Toolset, empty_schema, parse_params, schema_of};
use craft_anything_evidence::{ErrorCode, ToolError};
use craft_anything_platform::sync::Mutex;
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::sync::{Arc, PoisonError};

/// One limit a tool really reads.
pub struct LimitDef {
    pub id: &'static str,
    pub unit: &'static str,
    pub min: u64,
    pub max: u64,
    pub launch: u64,
    pub applies_to: &'static str,
}

const MIB: u64 = 1 << 20;

/// Every limit in the registry. Add one only when a tool reads it through [`limit`].
pub const LIMITS: &[LimitDef] = &[
    LimitDef {
        id: "static_read_max_bytes",
        unit: "bytes",
        min: MIB,
        max: 2048 * MIB,
        launch: super::static_input::DEFAULT_MAX_BYTES,
        applies_to: "Format, byte-search, record and package tools that read a file or the active target whole (a larger input is refused with over_limit).",
    },
    LimitDef {
        id: "evidence_import_max_bytes",
        unit: "bytes",
        min: MIB,
        max: 2048 * MIB,
        launch: super::session_tools::MAX_BUNDLE_BYTES,
        applies_to: "core_evidence_import (a bigger bundle file is refused).",
    },
    LimitDef {
        id: "capture_timeout_max_ms",
        unit: "milliseconds",
        min: 1_000,
        max: 3_600_000,
        launch: super::process_tools::MAX_TIMEOUT_MS,
        applies_to: "runtime_walkthrough_record: the largest timeout_ms a call may ask for.",
    },
];

#[derive(Default)]
struct State {
    revision: u64,
    values: BTreeMap<&'static str, u64>,
}

type Slot = Mutex<State>;

fn slot(session: &mut Session) -> Arc<Slot> {
    if let Some(s) = session.ext.get::<Slot>() {
        return s;
    }
    let s = Arc::new(Mutex::new(State::default()));
    session.ext.insert(s.clone());
    s
}

/// The value in force for limit `id` in this session (its launch value unless changed).
pub fn limit(session: &Session, id: &str) -> u64 {
    let launch = LIMITS.iter().find(|d| d.id == id).map_or(0, |d| d.launch);
    session.ext.get::<Slot>().and_then(|s| s.lock().unwrap_or_else(PoisonError::into_inner).values.get(id).copied()).unwrap_or(launch)
}

/// SHA-256 of the limits in force (every id and value, in registry order).
fn profile_digest_of(value: impl Fn(&LimitDef) -> u64) -> String {
    let text: String = LIMITS.iter().map(|d| format!("{}={}\n", d.id, value(d))).collect();
    craft_anything_evidence::sha256_hex(text.as_bytes())
}

/// The digest of the launch limits: the profile of every record that carries no digest.
pub fn launch_profile_digest() -> String {
    profile_digest_of(|d| d.launch)
}

/// The digest of this session's limits when any differs from its launch value, else `None`
/// (records made under the launch limits carry no digest, so their ids do not change).
pub fn changed_profile_digest(session: &Session) -> Option<String> {
    LIMITS.iter().any(|d| limit(session, d.id) != d.launch).then(|| profile_digest_of(|d| limit(session, d.id)))
}

/// The evidence environment for built-in engines, carrying the limits profile when it was changed.
pub fn environment(session: &Session) -> craft_anything_evidence::Environment {
    let mut env = craft_anything_evidence::Environment::builtin(session.clean_room());
    env.profile_digest = changed_profile_digest(session);
    env
}

pub fn specs() -> Vec<ToolSpec> {
    vec![
        ToolSpec {
            id: "settings_limits_show",
            title: "Analysis limits",
            summary: "The per-run analysis limits tools really read (input size caps, import size, capture timeout): current value, launch value, bounds, where each applies and a revision. They differ from saved settings: they last only until this session ends.",
            beginner: "See the size and time limits analysis runs under.",
            toolset: Toolset::Setup,
            effects: Effects::READ_ONLY,
            requires: Requires::Nothing,
            input_schema: empty_schema,
            run: settings_limits_show,
        },
        ToolSpec {
            id: "settings_limits_set",
            title: "Change analysis limits",
            summary: "Change or reset analysis limits for new work in this session only (never saved). All changes are checked first and applied together; an out-of-bounds value is refused with its bounds. Pass expected_revision from settings_limits_show to detect a concurrent change.",
            beginner: "Raise or lower a size or time limit for this session.",
            toolset: Toolset::Setup,
            effects: Effects::MUTATES_SESSION.union(Effects::IDEMPOTENT),
            requires: Requires::Nothing,
            input_schema: schema_of::<SetParams>,
            run: settings_limits_set,
        },
    ]
}

fn view(session: &Session) -> Value {
    let revision = session.ext.get::<Slot>().map_or(0, |s| s.lock().unwrap_or_else(PoisonError::into_inner).revision);
    let items: Vec<Value> = LIMITS
        .iter()
        .map(|d| {
            let now = limit(session, d.id);
            json!({"id": d.id, "value": now, "launch_value": d.launch, "changed": now != d.launch, "unit": d.unit, "min": d.min, "max": d.max, "applies_to": d.applies_to})
        })
        .collect();
    json!({"revision": revision, "limits": items, "scope": "this session only; not saved; affects work started after the change"})
}

fn settings_limits_show(ctx: &mut Ctx<'_>, _params: Value) -> Result<ToolOutput, ToolError> {
    Ok(ToolOutput::Value(view(ctx.session)))
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SetParams {
    /// Limit id to new value, e.g. `{"static_read_max_bytes": 536870912}`.
    #[serde(default)]
    pub set: BTreeMap<String, u64>,
    /// Limit ids to put back to their launch value; `all` resets every limit.
    #[serde(default)]
    pub reset: Vec<String>,
    /// The revision from settings_limits_show; a different current revision gives stale_revision.
    #[serde(default)]
    pub expected_revision: Option<u64>,
}

fn find(id: &str) -> Result<&'static LimitDef, ToolError> {
    LIMITS.iter().find(|d| d.id == id).ok_or_else(|| {
        let ids: Vec<&str> = LIMITS.iter().map(|d| d.id).collect();
        ToolError::invalid(format!("There's no limit {id:?}.")).with_remediation(format!("Limits: {}.", ids.join(", ")))
    })
}

fn settings_limits_set(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: SetParams = parse_params(params)?;
    if p.set.is_empty() && p.reset.is_empty() {
        return Err(ToolError::invalid("Nothing to change.").with_remediation("Pass set (id to value) or reset (ids, or \"all\")."));
    }
    // Check everything before changing anything.
    let mut next: Vec<(&'static str, Option<u64>)> = Vec::new();
    for r in &p.reset {
        if r == "all" {
            next.extend(LIMITS.iter().map(|d| (d.id, None)));
        } else {
            next.push((find(r)?.id, None));
        }
    }
    for (id, v) in &p.set {
        let d = find(id)?;
        if *v < d.min || *v > d.max {
            return Err(ToolError::new(ErrorCode::BadSettings, format!("{} must be {}..={} {}; got {v}.", d.id, d.min, d.max, d.unit))
                .with_remediation(format!("Pass a value from {} to {}.", d.min, d.max)));
        }
        if p.reset.iter().any(|r| r == id || r == "all") {
            return Err(ToolError::invalid(format!("{id} is in both set and reset.")));
        }
        next.push((d.id, Some(*v)));
    }
    let s = slot(ctx.session);
    {
        let mut st = s.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(rev) = p.expected_revision
            && rev != st.revision
        {
            return Err(ToolError::new(ErrorCode::StaleRevision, format!("The limits are at revision {}, not {rev}.", st.revision))
                .with_remediation("Read them again with settings_limits_show."));
        }
        for (id, v) in next {
            match v {
                Some(v) => st.values.insert(id, v),
                None => st.values.remove(id),
            };
        }
        st.revision += 1;
    }
    Ok(ToolOutput::Value(view(ctx.session)))
}

#[cfg(test)]
mod tests {
    use crate::{CallOptions, Caller, Engine};
    use serde_json::{Value, json};

    fn call(e: &Engine, id: &str, p: Value) -> Result<Value, craft_anything_evidence::ToolError> {
        e.call(id, p, CallOptions::new(Caller::Cli)).map(|o| o.to_json()["result"].clone())
    }

    #[test]
    fn a_change_is_bounded_versioned_and_reversible() {
        let e = Engine::new(crate::testing::session());
        let before = call(&e, "settings_limits_show", json!({})).unwrap();
        let rev = before["revision"].as_u64().unwrap();
        let launch = before["limits"][0]["launch_value"].as_u64().unwrap();
        let id = before["limits"][0]["id"].as_str().unwrap().to_string();
        let max = before["limits"][0]["max"].as_u64().unwrap();

        assert!(call(&e, "settings_limits_set", json!({"set": {&id: max + 1}})).is_err(), "above its bound");
        assert!(call(&e, "settings_limits_set", json!({"set": {"nope": 5}})).is_err());
        assert_eq!(call(&e, "settings_limits_show", json!({})).unwrap()["revision"], rev, "a refused change changes nothing");

        let low = before["limits"][0]["min"].as_u64().unwrap();
        let after = call(&e, "settings_limits_set", json!({"set": {&id: low}, "expected_revision": rev})).unwrap();
        assert!(after["revision"].as_u64().unwrap() > rev);
        assert!(after["limits"][0]["value"].as_u64().unwrap() < launch);
        assert_eq!(after["limits"][0]["changed"], true);

        let stale = call(&e, "settings_limits_set", json!({"reset": ["all"], "expected_revision": rev})).unwrap_err();
        assert_eq!(stale.code, craft_anything_evidence::ErrorCode::StaleRevision);

        let back = call(&e, "settings_limits_set", json!({"reset": ["all"]})).unwrap();
        assert_eq!(back["limits"][0]["value"].as_u64().unwrap(), launch);
    }

    /// The limit is not decoration: a tool that reads a file refuses one over the lowered cap.
    #[test]
    fn a_lowered_input_cap_is_enforced_by_a_tool() {
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("big.bin");
        std::fs::write(&f, vec![7u8; 2 * 1024 * 1024]).unwrap();
        let e = Engine::new(crate::testing::session());
        let search = || call(&e, "native_bytes_find", json!({"path": f, "pattern": "07 07"}));
        assert!(search().is_ok(), "{:?}", search().err());
        call(&e, "settings_limits_set", json!({"set": {"static_read_max_bytes": 1024 * 1024}})).unwrap();
        assert_eq!(search().unwrap_err().code, craft_anything_evidence::ErrorCode::OverLimit);
    }
}
