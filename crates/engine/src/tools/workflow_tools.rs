//! Investigation workflow helpers: reset the session, follow an evidence record's links, and say
//! which tools apply to a target. None of them reads inside a target.

use super::session_tools::{EvidenceFilter, core_evidence_export};
use crate::target::TargetKind;
use crate::tool::{Ctx, Effects, Requires, ToolOutput, ToolSpec, Toolset, parse_params, schema_of};
use craft_anything_evidence::{ErrorCode, ToolError};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::{BTreeSet, VecDeque};
use std::sync::OnceLock;

pub fn specs() -> Vec<ToolSpec> {
    vec![
        ToolSpec {
            id: "core_investigation_reset",
            title: "Reset the investigation",
            summary: "Start over: close the open targets (annotations are saved first) and, only when clear_evidence is true, also drop this session's evidence and open questions after optionally writing them to save_path. Evidence stored in an open project stays on disk and returns when the project is refreshed or reopened; investigation notes (brief, plan, findings) are not touched.",
            beginner: "Close everything you have open and start fresh. Your saved project findings are kept.",
            toolset: Toolset::Core,
            effects: Effects::MUTATES_SESSION.union(Effects::MAY_DISCARD_DATA).union(Effects::WRITES_FILESYSTEM),
            requires: Requires::Nothing,
            input_schema: schema_of::<ResetParams>,
            run: core_investigation_reset,
        },
        ToolSpec {
            id: "core_evidence_links_show",
            title: "Evidence links",
            summary: "One evidence record plus the records it was derived from, transitively, bounded by max_depth and max_records. Links to records that cannot be found are listed as missing, never dropped. view=links gives only the graph (no payloads), summary adds each record's summary view, complete adds full records. Optional filters (operation, target_sha256, analysis_profile_digest, procedure_address) mark which visited records match without cutting the walk; the result says how many matched and which filters applied.",
            beginner: "See what a finding was built on.",
            toolset: Toolset::Core,
            effects: Effects::READ_ONLY,
            requires: Requires::Nothing,
            input_schema: schema_of::<LinksParams>,
            run: core_evidence_links_show,
        },
        ToolSpec {
            id: "core_tools_availability_show",
            title: "Which tools fit this target",
            summary: "For the active (or named) open target: which built-in tools can run now and which cannot, each with a reason code (clean_room, missing_engine, wrong_os, no_target) and how to fix it, plus tools whose family does not usually handle this kind of target (a heuristic from the tool's name family, not a guarantee). Plugin tools are not included.",
            beginner: "See which tools work for what you have open, and why the others don't.",
            toolset: Toolset::Core,
            effects: Effects::READ_ONLY,
            requires: Requires::Nothing,
            input_schema: schema_of::<AvailabilityParams>,
            run: core_tools_availability_show,
        },
    ]
}

// ---- reset ----

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ResetParams {
    /// Close every open target (default true).
    #[serde(default = "yes")]
    pub close_targets: bool,
    /// Also drop this session's evidence records and open questions (default false).
    #[serde(default)]
    pub clear_evidence: bool,
    /// With clear_evidence: write a bundle (like core_evidence_export) here first; if that fails nothing is cleared.
    #[serde(default)]
    pub save_path: Option<String>,
    /// Allow save_path to replace an existing file.
    #[serde(default)]
    pub overwrite: bool,
}

fn yes() -> bool {
    true
}

fn core_investigation_reset(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: ResetParams = parse_params(params)?;
    if p.save_path.is_some() && !p.clear_evidence {
        return Err(
            ToolError::invalid("save_path only applies with clear_evidence=true.").with_remediation("Use core_evidence_export to save without clearing.")
        );
    }
    let records = ctx.session.ledger_len();
    let unknowns = ctx.session.unknowns().count();
    let mut saved = Value::Null;
    if let Some(path) = &p.save_path {
        let out = core_evidence_export(ctx, json!({"path": path, "overwrite": p.overwrite}))?;
        saved = match out {
            ToolOutput::Value(v) => v,
            ToolOutput::Evidence(_) => Value::Null,
        };
    }
    let mut closed = Vec::new();
    if p.close_targets {
        let ids: Vec<_> = ctx.session.targets().map(|t| t.target.id.clone()).collect();
        // Save every target's annotations before closing any, so a failure loses nothing.
        for id in &ids {
            ctx.session.set_active(id)?;
            ctx.session.save_annotations()?;
        }
        for id in ids {
            if ctx.session.close_target(&id).is_some() {
                closed.push(id);
            }
        }
    }
    if p.clear_evidence {
        ctx.session.clear_ledger();
    }
    let kept_on_disk = ctx.session.project.is_some();
    Ok(ToolOutput::Value(json!({
        "targets_closed": closed,
        "evidence_cleared": if p.clear_evidence { records } else { 0 },
        "unknowns_cleared": if p.clear_evidence { unknowns } else { 0 },
        "saved_bundle": saved,
        "evidence_records_now": ctx.session.ledger_len(),
        "project_records_kept_on_disk": kept_on_disk,
        "note": "Investigation notes (brief, plan, findings) and a project's stored evidence were not deleted. Restore a saved bundle with core_evidence_import.",
    })))
}

// ---- links ----

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum LinkView {
    /// The graph only: ids, depth, operation and whether each was found.
    Links,
    #[default]
    /// The graph plus each record's summary view.
    Summary,
    /// The graph plus full records.
    Complete,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LinksParams {
    /// The evidence id to start from.
    pub evidence_id: String,
    #[serde(default)]
    pub view: LinkView,
    /// How many links deep to follow (default 5, at most 20).
    #[serde(default)]
    pub max_depth: Option<usize>,
    /// How many records to visit at most (default 50, at most 500).
    #[serde(default)]
    pub max_records: Option<usize>,
    /// Mark only records produced by this operation as matching (the walk still passes through the others).
    #[serde(default)]
    pub operation: Option<String>,
    /// Mark only records about a target with this SHA-256.
    #[serde(default)]
    pub target_sha256: Option<String>,
    /// Mark only records made under this analysis-limits profile digest (see core_evidence_show).
    #[serde(default)]
    pub analysis_profile_digest: Option<String>,
    /// Mark only records about this procedure address (0x-hex).
    #[serde(default)]
    pub procedure_address: Option<String>,
}

fn core_evidence_links_show(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: LinksParams = parse_params(params)?;
    let max_depth = p.max_depth.unwrap_or(5).min(20);
    let max_records = p.max_records.unwrap_or(50).clamp(1, 500);
    let filter = EvidenceFilter::new(p.operation.clone(), None, p.target_sha256.clone(), p.analysis_profile_digest.clone(), p.procedure_address.clone())?;
    let root = ctx.session.resolve_evidence(&p.evidence_id)?;
    let mut matched = 0usize;
    let mut seen: BTreeSet<String> = BTreeSet::from([root.id.clone()]);
    let mut queue: VecDeque<(String, usize)> = VecDeque::from([(root.id.clone(), 0)]);
    let (mut nodes, mut edges, mut missing) = (Vec::new(), Vec::new(), BTreeSet::new());
    let mut cut_by_depth = false;
    let mut cut_by_count = false;
    while let Some((id, depth)) = queue.pop_front() {
        if nodes.len() >= max_records {
            cut_by_count = true;
            break;
        }
        let Ok(ev) = ctx.session.resolve_evidence(&id) else {
            missing.insert(id);
            continue;
        };
        let is_match = filter.matches(&ev);
        matched += usize::from(is_match);
        let mut node = json!({"id": ev.id, "depth": depth, "operation": ev.operation, "intact": ev.verify(), "links": ev.links, "matches_filters": is_match});
        match p.view {
            LinkView::Links => {}
            LinkView::Summary => node["record"] = ev.summary_view(),
            LinkView::Complete => node["record"] = serde_json::to_value(&ev).unwrap_or(Value::Null),
        }
        nodes.push(node);
        for to in &ev.links {
            edges.push(json!({"from": ev.id, "to": to}));
            if depth >= max_depth {
                cut_by_depth = true;
            } else if seen.insert(to.clone()) {
                queue.push_back((to.clone(), depth + 1));
            }
        }
    }
    // Ids still queued when the record budget ran out were not looked at: neither found nor missing.
    let unvisited: Vec<String> = queue.into_iter().map(|(id, _)| id).collect();
    Ok(ToolOutput::Value(json!({
        "root": root.id,
        "nodes": nodes,
        "edges": edges,
        "missing": missing,
        "unvisited": unvisited,
        "matched": matched,
        "visited": nodes.len(),
        "filters": filter.applied(),
        "truncated": {"by_depth": cut_by_depth, "by_record_count": cut_by_count},
        "note": "A missing id means the record is not in this session or its project store, not that it never existed.",
    })))
}

// ---- availability ----

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AvailabilityParams {
    /// An open target's id; the active one when omitted. With none open, availability is judged without a target.
    #[serde(default)]
    pub target_id: Option<String>,
    /// Only this toolset (`native`, `android`, ...).
    #[serde(default)]
    pub toolset: Option<String>,
}

fn builtin_specs() -> &'static [ToolSpec] {
    static S: OnceLock<Vec<ToolSpec>> = OnceLock::new();
    S.get_or_init(super::all)
}

use TargetKind as K;

/// Kinds a tool family usually handles; `None` means the family is not tied to a kind.
fn family_kinds(id: &str) -> Option<&'static [TargetKind]> {
    let area = id.split('_').next().unwrap_or("");
    match area {
        "android" => Some(&[K::Apk, K::Dex, K::Zip, K::Directory, K::Unknown]),
        "java" => Some(&[K::Jar, K::JavaClass, K::Zip, K::Directory, K::Unknown]),
        "managed" => Some(&[K::Managed, K::Pe, K::Zip, K::Directory, K::Unknown]),
        "apple" => Some(&[K::MachO, K::MachOFat, K::Plist, K::Zip, K::Directory, K::Unknown]),
        "db" => Some(&[K::Sqlite, K::Unknown]),
        "packets" => Some(&[K::NetworkCapture, K::Unknown]),
        "firmware" => Some(&[K::Firmware, K::RawBinary, K::Unknown]),
        "native" => Some(&[K::Elf, K::Pe, K::MachO, K::MachOFat, K::Managed, K::DosCom, K::RawBinary, K::Firmware, K::Unknown]),
        _ => None,
    }
}

fn core_tools_availability_show(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: AvailabilityParams = parse_params(params)?;
    let session = &*ctx.session;
    let target = match &p.target_id {
        Some(id) => Some(session.target(id).ok_or_else(|| ToolError::new(ErrorCode::NotFound, format!("No open target {id}")))?),
        None => session.active().ok(),
    };
    if let Some(ts) = &p.toolset
        && Toolset::from_id(ts).is_none()
    {
        return Err(ToolError::invalid(format!("Unknown toolset {ts:?}.")).with_remediation("Use an id from `craft-anything-cli capabilities`."));
    }
    let (mut available, mut unlikely, mut unavailable) = (Vec::new(), Vec::new(), Vec::new());
    for spec in builtin_specs().iter().filter(|s| p.toolset.as_deref().is_none_or(|t| s.toolset.id() == t)) {
        let mut av = crate::tool_availability(spec, session);
        let mut code = None;
        if !av.available {
            code = Some(match (crate::clean_room::availability(spec.id, session.clean_room()).is_some(), spec.requires) {
                (true, _) => "clean_room",
                (_, Requires::Os(_)) => "wrong_os",
                (_, Requires::Target) => "no_target",
                _ => "missing_engine",
            });
        }
        // A target-needing tool is judged against the chosen target, not only the active one.
        if spec.requires == Requires::Target && target.is_some() && code == Some("no_target") {
            av = crate::Availability { available: true, reason: None, remediation: None };
            code = None;
        }
        if let Some(code) = code {
            unavailable.push(json!({"tool": spec.id, "code": code, "reason": av.reason, "remediation": av.remediation}));
        } else if let (Some(t), Some(kinds)) = (target, family_kinds(spec.id))
            && !kinds.contains(&t.target.kind)
        {
            unlikely.push(json!({"tool": spec.id, "code": "wrong_kind", "reason": format!("{} tools usually handle other kinds of target than {}; they can still be tried on a file passed as path.", spec.id.split('_').next().unwrap_or(""), t.target.kind.plain())}));
        } else {
            available.push(spec.id);
        }
    }
    Ok(ToolOutput::Value(json!({
        "target": target.map(|t| json!({"target_id": t.target.id, "kind": t.target.kind, "description": t.target.kind.plain()})),
        "mode": if session.clean_room() { "clean-room" } else { "deep" },
        "counts": {"available": available.len(), "unlikely_for_this_kind": unlikely.len(), "unavailable": unavailable.len()},
        "available": available,
        "unlikely_for_this_kind": unlikely,
        "unavailable": unavailable,
        "limitations": "wrong_kind comes from the tool name family, not from reading the target. Availability of engines is checked by path only, not by starting them. Plugin tools are not listed.",
    })))
}

#[cfg(test)]
mod tests {
    use crate::{CallOptions, Caller, Engine};
    use serde_json::{Value, json};

    fn call(e: &Engine, id: &str, p: Value) -> Result<Value, craft_anything_evidence::ToolError> {
        e.call(id, p, CallOptions::new(Caller::Cli)).map(|o| o.to_json()["result"].clone())
    }

    fn open(e: &Engine, dir: &std::path::Path, name: &str, bytes: &[u8]) -> String {
        let f = dir.join(name);
        std::fs::write(&f, bytes).unwrap();
        call(e, "core_target_open", json!({"path": f})).unwrap()["target_id"].as_str().unwrap().to_string()
    }

    fn record(e: &Engine, tag: &str) -> String {
        // A hand-made, valid record: build, then import through a bundle file.
        let mut ev = craft_anything_evidence::EvidenceBuilder::new(
            "test_op",
            craft_anything_evidence::Subject::default(),
            craft_anything_evidence::Environment::builtin(false),
        )
        .params(json!({"tag": tag}))
        .build()
        .unwrap();
        ev.summary = tag.into();
        e.session().record(ev.clone()).unwrap();
        ev.id
    }

    #[test]
    fn reset_closes_targets_keeps_evidence_unless_asked_and_saves_first() {
        let dir = tempfile::tempdir().unwrap();
        let e = Engine::new(crate::testing::session());
        open(&e, dir.path(), "a.bin", b"\x7fELF\x02\x01\x01aaaa");
        open(&e, dir.path(), "b.bin", b"\x7fELF\x02\x01\x01bbbb");
        call(&e, "core_target_triage", json!({})).unwrap();
        call(&e, "core_unknown_add", json!({"question": "Why?"})).unwrap();
        let had = call(&e, "core_session_show", json!({})).unwrap()["evidence_records"].as_u64().unwrap();
        assert!(had > 0);

        let r = call(&e, "core_investigation_reset", json!({})).unwrap();
        assert_eq!(r["targets_closed"].as_array().unwrap().len(), 2);
        let s = call(&e, "core_session_show", json!({})).unwrap();
        assert_eq!(s["open"], false);
        assert_eq!(s["evidence_records"].as_u64().unwrap(), had, "evidence kept by default");
        assert_eq!(s["unknowns"], 1);

        assert!(call(&e, "core_investigation_reset", json!({"save_path": dir.path().join("x.json")})).is_err(), "save_path needs clear_evidence");
        let bundle = dir.path().join("bundle.json");
        let r = call(&e, "core_investigation_reset", json!({"clear_evidence": true, "save_path": bundle})).unwrap();
        assert_eq!(r["evidence_cleared"].as_u64().unwrap(), had);
        assert!(bundle.exists());
        let s = call(&e, "core_session_show", json!({})).unwrap();
        assert_eq!((s["evidence_records"].as_u64(), s["unknowns"].as_u64()), (Some(0), Some(0)));
        // The saved bundle brings it back.
        let back = call(&e, "core_evidence_import", json!({"path": bundle})).unwrap();
        assert_eq!(back["imported"].as_u64().unwrap(), had);
    }

    #[test]
    fn a_failed_save_clears_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let e = Engine::new(crate::testing::session());
        open(&e, dir.path(), "a.bin", b"\x7fELF\x02\x01\x01aaaa");
        call(&e, "core_target_triage", json!({})).unwrap();
        let existing = dir.path().join("there.json");
        std::fs::write(&existing, b"keep me").unwrap();
        assert!(call(&e, "core_investigation_reset", json!({"clear_evidence": true, "save_path": existing})).is_err());
        let s = call(&e, "core_session_show", json!({})).unwrap();
        assert_eq!(s["open"], true, "the target is still open");
        assert!(s["evidence_records"].as_u64().unwrap() > 0);
        assert_eq!(std::fs::read(&existing).unwrap(), b"keep me");
    }

    #[test]
    fn links_are_followed_transitively_bounded_and_missing_ones_listed() {
        let e = Engine::new(crate::testing::session());
        let a = record(&e, "a");
        let b = {
            let mut ev = e.session().evidence(&a).cloned().unwrap();
            ev.params = json!({"tag": "b"});
            ev.links = vec![a.clone()];
            ev.id = ev.compute_id().unwrap();
            e.session().record(ev.clone()).unwrap();
            ev.id
        };
        let c = {
            let mut ev = e.session().evidence(&b).cloned().unwrap();
            ev.params = json!({"tag": "c"});
            ev.links = vec![b.clone(), "ev_".to_string() + &"0".repeat(64)];
            ev.id = ev.compute_id().unwrap();
            e.session().record(ev.clone()).unwrap();
            ev.id
        };
        let full = call(&e, "core_evidence_links_show", json!({"evidence_id": c, "view": "links"})).unwrap();
        let ids: Vec<&str> = full["nodes"].as_array().unwrap().iter().map(|n| n["id"].as_str().unwrap()).collect();
        assert!(ids.contains(&a.as_str()) && ids.contains(&b.as_str()), "transitive: {ids:?}");
        assert_eq!(full["missing"].as_array().unwrap().len(), 1, "the dangling link is reported");
        assert!(full["nodes"][0].get("record").is_none(), "links view carries no payload");

        let shallow = call(&e, "core_evidence_links_show", json!({"evidence_id": c, "max_depth": 1})).unwrap();
        assert!(shallow["nodes"].as_array().unwrap().len() < ids.len());
        assert_eq!(shallow["truncated"]["by_depth"], true);
        assert!(shallow["nodes"][0].get("record").is_some());
        assert!(call(&e, "core_evidence_links_show", json!({"evidence_id": "ev_nope"})).is_err());
    }

    #[test]
    fn availability_separates_wrong_kind_from_unavailable_and_follows_the_mode() {
        let dir = tempfile::tempdir().unwrap();
        let e = Engine::new(crate::testing::session());
        let none = call(&e, "core_tools_availability_show", json!({})).unwrap();
        assert!(none["target"].is_null());
        assert!(none["unavailable"].as_array().unwrap().iter().any(|u| u["code"] == "no_target"));

        let id = open(&e, dir.path(), "x.bin", b"\x7fELF\x02\x01\x01aaaa");
        let v = call(&e, "core_tools_availability_show", json!({"target_id": id})).unwrap();
        let unlikely: Vec<&str> = v["unlikely_for_this_kind"].as_array().unwrap().iter().map(|u| u["tool"].as_str().unwrap()).collect();
        assert!(unlikely.iter().any(|t| t.starts_with("android_")), "an ELF is not an Android package");
        let available: Vec<&str> = v["available"].as_array().unwrap().iter().map(|t| t.as_str().unwrap()).collect();
        assert!(available.contains(&"native_functions_list") && !available.contains(&"android_package_show"));
        assert!(v["unavailable"].as_array().unwrap().iter().all(|u| u["code"] != "no_target"));

        e.session().settings.deep_mode = false;
        let clean = call(&e, "core_tools_availability_show", json!({"target_id": id})).unwrap();
        assert!(clean["counts"]["available"].as_u64() < v["counts"]["available"].as_u64());
        assert!(clean["unavailable"].as_array().unwrap().iter().any(|u| u["code"] == "clean_room" && u["tool"] == "native_functions_list"));
        assert!(call(&e, "core_tools_availability_show", json!({"target_id": "nope"})).is_err());
        assert!(call(&e, "core_tools_availability_show", json!({"toolset": "nope"})).is_err());
    }
}
