//! Built-in analysis guidance: which tools to chain for a kind of target.
//!
//! The text lives in `guidance.md` (compiled in with `include_str!`, so it can be edited as
//! plain Markdown). These tools read only that text: they touch no target and start no analysis.

use crate::tool::{Ctx, Effects, Requires, ToolOutput, ToolSpec, Toolset, empty_schema, parse_params, schema_of};
use craft_anything_evidence::{ErrorCode, ToolError};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};
use std::sync::OnceLock;

const SOURCE: &str = include_str!("guidance.md");

pub fn specs() -> Vec<ToolSpec> {
    vec![
        ToolSpec {
            id: "core_guidance_list",
            title: "Analysis workflows",
            summary: "List the built-in analysis workflows (triage a Windows program, an Android app, firmware, an Electron app, a website, a capture, a rebuild...), each with its sections. Documentation only: it reads no target and starts no analysis.",
            beginner: "See step-by-step guides for common kinds of things to look into.",
            toolset: Toolset::Core,
            effects: Effects::READ_ONLY,
            requires: Requires::Nothing,
            input_schema: empty_schema,
            run: core_guidance_list,
        },
        ToolSpec {
            id: "core_guidance_search",
            title: "Search the guides",
            summary: "Search the built-in workflows by words. Every non-generic word must match; a workflow whose own title or tags match ranks before one that matches only inside a section. Returns locators for core_guidance_read.",
            beginner: "Find the guide that fits what you want to do.",
            toolset: Toolset::Core,
            effects: Effects::READ_ONLY,
            requires: Requires::Nothing,
            input_schema: schema_of::<SearchParams>,
            run: core_guidance_search,
        },
        ToolSpec {
            id: "core_guidance_read",
            title: "Read a guide",
            summary: "Read one workflow, or one section of it by number (locator `workflow-id#2`). An unknown or out-of-range locator is reported, never guessed.",
            beginner: "Read a step-by-step guide.",
            toolset: Toolset::Core,
            effects: Effects::READ_ONLY,
            requires: Requires::Nothing,
            input_schema: schema_of::<ReadParams>,
            run: core_guidance_read,
        },
    ]
}

#[derive(Debug)]
struct Section {
    heading: String,
    body: String,
}

#[derive(Debug)]
struct Workflow {
    id: String,
    title: String,
    tags: String,
    when: String,
    sections: Vec<Section>,
}

fn parse(src: &str) -> Vec<Workflow> {
    let mut out: Vec<Workflow> = Vec::new();
    let mut in_comment = false;
    for line in src.lines() {
        if line.trim_start().starts_with("<!--") {
            in_comment = true;
        }
        if in_comment {
            if line.contains("-->") {
                in_comment = false;
            }
            continue;
        }
        if let Some(id) = line.strip_prefix("## workflow:") {
            out.push(Workflow { id: id.trim().to_string(), title: String::new(), tags: String::new(), when: String::new(), sections: Vec::new() });
        } else if let Some(h) = line.strip_prefix("### ") {
            if let Some(w) = out.last_mut() {
                w.sections.push(Section { heading: h.trim().to_string(), body: String::new() });
            }
        } else if let Some(w) = out.last_mut() {
            if let Some(s) = w.sections.last_mut() {
                if !line.trim().is_empty() {
                    if !s.body.is_empty() {
                        s.body.push('\n');
                    }
                    s.body.push_str(line.trim());
                }
            } else if let Some(v) = line.strip_prefix("title:") {
                w.title = v.trim().to_string();
            } else if let Some(v) = line.strip_prefix("tags:") {
                w.tags = v.trim().to_string();
            } else if let Some(v) = line.strip_prefix("when:") {
                w.when = v.trim().to_string();
            }
        }
    }
    out
}

fn workflows() -> &'static [Workflow] {
    static W: OnceLock<Vec<Workflow>> = OnceLock::new();
    W.get_or_init(|| parse(SOURCE))
}

fn locator(w: &Workflow, n: usize) -> String {
    format!("{}#{n}", w.id)
}

fn core_guidance_list(_ctx: &mut Ctx<'_>, _params: Value) -> Result<ToolOutput, ToolError> {
    let items: Vec<Value> = workflows()
        .iter()
        .map(|w| {
            let sections: Vec<Value> = w.sections.iter().enumerate().map(|(i, s)| json!({"locator": locator(w, i + 1), "heading": s.heading})).collect();
            json!({"id": w.id, "title": w.title, "when": w.when, "tags": w.tags, "sections": sections})
        })
        .collect();
    Ok(ToolOutput::Value(json!({
        "workflows": items,
        "total": items.len(),
        "note": "Guidance text only. It names tools to try; it ran nothing and says nothing about any open target.",
    })))
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SearchParams {
    /// Words to look for, e.g. `android permissions` or `bios uefi`.
    pub query: String,
    /// Most results to return (default 10, at most 50).
    #[serde(default)]
    pub limit: Option<usize>,
}

/// Words too common to narrow anything down.
const GENERIC: &[&str] =
    &["a", "an", "the", "of", "to", "for", "and", "or", "in", "on", "how", "do", "i", "my", "with", "what", "is", "it", "app", "file", "tool", "tools"];

fn words(s: &str) -> Vec<String> {
    s.split(|c: char| !c.is_alphanumeric()).filter(|w| !w.is_empty()).map(str::to_lowercase).collect()
}

fn core_guidance_search(_ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: SearchParams = parse_params(params)?;
    let all = words(&p.query);
    let wanted: Vec<&String> = all.iter().filter(|w| !GENERIC.contains(&w.as_str())).collect();
    if wanted.is_empty() {
        return Err(
            ToolError::invalid("The query has only generic words.").with_remediation("Name a kind of target or a tool, e.g. `firmware` or `apk permissions`.")
        );
    }
    let limit = p.limit.unwrap_or(10).clamp(1, 50);
    // (rank, hit): rank 0 = the workflow's own title/tags/when match, 1 = a section matches.
    let mut hits: Vec<(u8, Value)> = Vec::new();
    for w in workflows() {
        let own = format!("{} {} {} {}", w.id, w.title, w.tags, w.when).to_lowercase();
        let whole = |extra: &str| format!("{own} {}", extra.to_lowercase());
        if wanted.iter().all(|q| own.contains(q.as_str())) {
            hits.push((0, json!({"locator": w.id, "title": w.title, "match": "workflow", "when": w.when})));
        }
        for (i, s) in w.sections.iter().enumerate() {
            let text = whole(&format!("{} {}", s.heading, s.body));
            if wanted.iter().all(|q| text.contains(q.as_str())) && !wanted.iter().all(|q| own.contains(q.as_str())) {
                hits.push((1, json!({"locator": locator(w, i + 1), "title": w.title, "heading": s.heading, "match": "section"})));
            }
        }
    }
    hits.sort_by_key(|(r, _)| *r);
    let total = hits.len();
    let results: Vec<Value> = hits.into_iter().take(limit).map(|(_, v)| v).collect();
    Ok(ToolOutput::Value(json!({"query": p.query, "words_used": wanted, "results": results, "total": total, "truncated": total > limit})))
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ReadParams {
    /// A workflow id (`android-app`) or a section locator (`android-app#3`) from core_guidance_list or core_guidance_search.
    pub locator: String,
}

fn core_guidance_read(_ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: ReadParams = parse_params(params)?;
    let (id, n) = match p.locator.split_once('#') {
        Some((id, n)) => (id.trim(), Some(n.trim().parse::<usize>().map_err(|_| ToolError::invalid(format!("{:?} is not a section number", n)))?)),
        None => (p.locator.trim(), None),
    };
    let w = workflows().iter().find(|w| w.id == id).ok_or_else(|| {
        ToolError::new(ErrorCode::NotFound, format!("No workflow {id:?}"))
            .with_remediation("List the ids with core_guidance_list, or search with core_guidance_search.")
    })?;
    match n {
        None => {
            let sections: Vec<Value> =
                w.sections.iter().enumerate().map(|(i, s)| json!({"locator": locator(w, i + 1), "heading": s.heading, "text": s.body})).collect();
            Ok(ToolOutput::Value(json!({"id": w.id, "title": w.title, "when": w.when, "sections": sections})))
        }
        Some(n) => {
            let s = n.checked_sub(1).and_then(|i| w.sections.get(i)).ok_or_else(|| {
                ToolError::new(ErrorCode::NotFound, format!("{} has {} sections; there is no section {n}", w.id, w.sections.len()))
                    .with_remediation("The guide may have been edited since you got this locator; list it again with core_guidance_list.")
            })?;
            Ok(ToolOutput::Value(json!({"locator": locator(w, n), "title": w.title, "heading": s.heading, "text": s.body})))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CallOptions, Caller, Engine};

    fn call(e: &Engine, id: &str, p: Value) -> Result<Value, ToolError> {
        e.call(id, p, CallOptions::new(Caller::Cli)).map(|o| o.to_json()["result"].clone())
    }

    /// A renamed or removed tool must not stay named in the guides.
    #[test]
    fn every_tool_the_guides_name_exists() {
        let r = crate::Registry::with_all_tools();
        let mut named = 0;
        for chunk in SOURCE.split('`').skip(1).step_by(2) {
            if chunk.chars().all(|c| c.is_ascii_lowercase() || c == '_' || c.is_ascii_digit()) && chunk.contains('_') {
                named += 1;
                assert!(r.get(chunk).is_some(), "guidance names {chunk}, which is not a tool");
            }
        }
        assert!(named > 50, "the guides should name many tools");
    }

    #[test]
    fn workflows_parse_with_sections_and_unique_ids() {
        let ws = workflows();
        assert!(ws.len() >= 12);
        for w in ws {
            assert!(!w.title.is_empty() && !w.sections.is_empty(), "{}", w.id);
            assert!(w.sections.iter().all(|s| !s.body.is_empty()), "{} has an empty section", w.id);
            assert_eq!(ws.iter().filter(|o| o.id == w.id).count(), 1);
        }
    }

    #[test]
    fn search_requires_every_word_and_ranks_workflow_matches_first() {
        let e = Engine::new(crate::testing::session());
        let v = call(&e, "core_guidance_search", json!({"query": "uefi firmware"})).unwrap();
        assert_eq!(v["results"][0]["locator"], "bios-uefi");
        let narrow = call(&e, "core_guidance_search", json!({"query": "android zzzznotaword"})).unwrap();
        assert_eq!(narrow["total"], 0);
        let broad = call(&e, "core_guidance_search", json!({"query": "android"})).unwrap();
        assert!(broad["total"].as_u64() > narrow["total"].as_u64());
        let ranks: Vec<&str> = broad["results"].as_array().unwrap().iter().map(|r| r["match"].as_str().unwrap()).collect();
        let first_section = ranks.iter().position(|m| *m == "section").unwrap_or(ranks.len());
        assert!(ranks[..first_section].iter().all(|m| *m == "workflow") && ranks[first_section..].iter().all(|m| *m == "section"));
        assert!(call(&e, "core_guidance_search", json!({"query": "the app"})).is_err(), "only generic words");
    }

    #[test]
    fn read_returns_a_section_and_reports_bad_locators() {
        let e = Engine::new(crate::testing::session());
        let whole = call(&e, "core_guidance_read", json!({"locator": "android-app"})).unwrap();
        let n = whole["sections"].as_array().unwrap().len();
        let one = call(&e, "core_guidance_read", json!({"locator": "android-app#1"})).unwrap();
        assert_eq!(one["text"], whole["sections"][0]["text"]);
        assert!(call(&e, "core_guidance_read", json!({"locator": format!("android-app#{}", n + 1)})).is_err());
        assert!(call(&e, "core_guidance_read", json!({"locator": "android-app#0"})).is_err());
        assert!(call(&e, "core_guidance_read", json!({"locator": "no-such"})).is_err());
        let list = call(&e, "core_guidance_list", json!({})).unwrap();
        assert_eq!(list["total"].as_u64().unwrap() as usize, workflows().len());
    }
}
