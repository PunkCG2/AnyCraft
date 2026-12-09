//! The tail every static file reader shares: wrap a result and its honest limits in an evidence
//! record about the input file.

use super::static_input::{Input, builder};
use crate::tool::{Ctx, ToolOutput};
use craft_anything_evidence::{Authority, Confidence, Coverage, Limitation, Location, ToolError};
use serde_json::Value;

/// What a reader returns: the structured result, a one-line summary and what it can't claim.
pub struct Report {
    pub result: Value,
    pub summary: String,
    pub confidence: Confidence,
    pub limitations: Vec<Limitation>,
    pub coverage: Coverage,
}

pub fn lim(code: &str, message: impl Into<String>) -> Limitation {
    Limitation::new(code, message.into())
}

/// Evidence about `input` from the built-in engine.
pub fn finish(ctx: &Ctx<'_>, op: &str, input: &Input, params: Value, r: Report) -> Result<ToolOutput, ToolError> {
    let ev = builder(ctx, op, input.subject.clone(), params)
        .result(r.result)
        .summary(r.summary)
        .confidence(r.confidence)
        .authority(Authority::OriginalFiles)
        .limitations(r.limitations)
        .coverage(r.coverage)
        .location(Location::new("path", input.path.display().to_string()))
        .build()?;
    Ok(ToolOutput::Evidence(Box::new(ev)))
}

/// A view name that isn't one of `allowed`, as an error naming the choices.
pub fn bad_view(view: &str, allowed: &[&str]) -> ToolError {
    ToolError::invalid(format!("view {view:?} isn't one of: {}", allowed.join(", ")))
}
