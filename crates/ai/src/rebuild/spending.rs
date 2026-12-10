//! The spending limit on builds billed to an API key (#399): before each builder turn, what API
//! keys were billed for the project's builds (`usage.json`'s `api_billed_usd`) is held against the
//! project's `build_budget_usd`. Subscription and local-model builds never count and are never
//! stopped by it. With a limit set, a cost that can't be known never counts as money left.

use crate::{AgentEvent, BackendConfig, Billing, billing_of};
use craft_anything_engine::tools::project_tools::{BUILD_BUDGET_TOOL, USAGE_RESET_TOOL};
use craft_anything_engine::workspace::{MANIFEST, USAGE_FILE, UsageRead};
use craft_anything_evidence::{ErrorCode, ToolError};
use std::path::Path;

/// What the run knows about its builder's spending beside `usage.json`.
#[derive(Debug, Default)]
pub(super) struct SpendWatch {
    /// The builder is billed to an API key: only then does the limit hold it.
    pub key_billed: bool,
    /// A finished builder turn on the key reported no price or no usage, so what it cost isn't known.
    pub unaccounted: bool,
    /// Whether any report since it was last cleared left its cost unknown (see
    /// [`turn_unaccounted`]), whichever conversation it was. A builder turn clears it before it
    /// starts and reads it after, so its automatic retries count and other turns' reports don't.
    pub last_turn_unaccounted: bool,
    /// What API keys were billed for turns whose record couldn't be saved to usage.json. Each turn
    /// adds its own cost to the file, so a failed save would drop it for good: the run counts it
    /// here and adds it to the next save that works ([`Worker::record_usage`](super::Worker)).
    pub unsaved_billed_usd: f64,
}

/// What a finished turn's report says a key was billed, when it says (not an estimate).
pub(super) fn billed_in(e: &AgentEvent) -> f64 {
    match e {
        AgentEvent::TurnDone { cost_usd: Some(c), cost_is_estimate: false, .. } if c.is_finite() && *c >= 0.0 => *c,
        _ => 0.0,
    }
}

/// Whether a builder on `config` is billed to an API key (our own loop on a paid service). A
/// coding agent's own sign-in reports its cost as an estimate, which isn't what a key was billed.
pub(super) fn key_billed(config: &BackendConfig) -> bool {
    billing_of(config) == Billing::ApiKey
}

/// A finished turn whose report leaves what a key was billed unknown: no price, a price that is
/// only an estimate, tokens it couldn't count, or no use at all. A priced turn whose record
/// couldn't be saved isn't one: its cost is known and counted in [`SpendWatch::unsaved_billed_usd`].
pub(super) fn turn_unaccounted(e: &AgentEvent) -> bool {
    match e {
        AgentEvent::TurnDone { input_tokens, output_tokens, tokens_unknown, cost_usd, cost_is_estimate, .. } => {
            *tokens_unknown || *cost_is_estimate || !cost_usd.is_some_and(|c| c.is_finite() && c >= 0.0) || (*input_tokens == 0 && *output_tokens == 0)
        }
        _ => false,
    }
}

/// The project's spending limit as read from craft.json just now.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) enum LimitRead {
    /// None: no limit.
    Known(Option<f64>),
    /// craft.json couldn't be read, so the limit isn't known. The run's own copy may be from
    /// before the person lowered it, so it isn't used instead.
    Unreadable,
}

/// What the limit says before a builder turn.
#[derive(Debug, Clone, PartialEq)]
pub(super) enum Spend {
    Go,
    /// API keys were billed the limit or more.
    Reached {
        limit: f64,
        billed: f64,
    },
    /// The last finished turn's cost isn't known.
    UnknownTurn {
        limit: f64,
    },
    /// `usage.json` can't be read, so what was billed isn't known.
    Unreadable {
        limit: f64,
    },
    /// craft.json can't be read, so the limit isn't known.
    ProjectUnreadable,
}

/// The decision before a builder turn, from the project's limit, its usage record and what the
/// run saw. A builder not billed to a key is never stopped, whatever can or can't be read.
pub(super) fn before_turn(limit: LimitRead, usage: UsageRead, watch: &SpendWatch) -> Spend {
    if !watch.key_billed {
        return Spend::Go;
    }
    let limit = match limit {
        LimitRead::Unreadable => return Spend::ProjectUnreadable,
        LimitRead::Known(None) => return Spend::Go,
        LimitRead::Known(Some(limit)) => limit,
    };
    if watch.unaccounted {
        return Spend::UnknownTurn { limit };
    }
    match usage.known() {
        None => Spend::Unreadable { limit },
        Some(u) => {
            let billed = u.api_billed_usd + watch.unsaved_billed_usd;
            if billed + 1e-9 >= limit { Spend::Reached { limit, billed } } else { Spend::Go }
        }
    }
}

/// Whether a raise the person allowed may be written: only while the saved limit is still the one
/// the card was based on. One they changed meanwhile is theirs, and is checked again instead.
pub(super) fn raise_still_applies(card_limit: f64, saved_now: Option<f64>) -> bool {
    saved_now.is_some_and(|now| (now - card_limit).abs() < 1e-9)
}

/// The most the tool takes, so a raise from the card is one it would accept.
pub(super) const MAX_LIMIT: f64 = 10_000.0;

/// What raising the limit from the card sets it to: what was billed plus as much again as the
/// limit (at least $5), in whole cents. None when the most the tool takes leaves no room past what
/// was billed: a raise there would change nothing.
pub(super) fn raised(limit: f64, billed: f64) -> Option<f64> {
    let next = billed.max(limit) + limit.max(5.0);
    let to = ((next * 100.0).ceil() / 100.0).min(MAX_LIMIT);
    (to > billed && to > limit).then_some(to)
}

pub(super) fn usd(x: f64) -> String {
    format!("${x:.2}")
}

impl Spend {
    /// The approval card's title (an action the person allows) and detail.
    pub(super) fn card(&self) -> (String, String) {
        match *self {
            Spend::Go => (String::new(), String::new()),
            Spend::Reached { limit, billed } => (
                format!("Keep building past this project's {} spending limit", usd(limit)),
                match raised(limit, billed) {
                    Some(to) => format!(
                        "API keys have been billed {} for this project's builds. Allow to raise the limit to {} and carry on; don't allow to stop the build here.",
                        usd(billed),
                        usd(to)
                    ),
                    None => format!(
                        "API keys have been billed {} for this project's builds, and the limit can't be raised further. Allow to carry on for one more turn, with the limit as it is; don't allow to stop the build here.",
                        usd(billed)
                    ),
                },
            ),
            Spend::UnknownTurn { limit } => (
                "Keep building though the last turn's cost isn't known".to_string(),
                format!(
                    "This project has a {} spending limit, but the builder's AI reported no price or no usage for its last turn, so it can't be counted. Allow to carry on; don't allow to stop the build here.",
                    usd(limit)
                ),
            ),
            Spend::ProjectUnreadable => (
                "Keep building though this project's spending limit can't be read".to_string(),
                format!(
                    "{MANIFEST} can't be read, so this project's spending limit isn't known. Allow to carry on for one more turn; don't allow to stop the build here."
                ),
            ),
            Spend::Unreadable { limit } => (
                "Keep building though this project's spending can't be read".to_string(),
                format!(
                    "{USAGE_FILE} can't be read, so what API keys were billed against this project's {} spending limit isn't known. Allow to carry on for one more turn; don't allow to stop the build here.",
                    usd(limit)
                ),
            ),
        }
    }

    /// Why the build stopped (under Auto mode, or when the person didn't allow it), and how to
    /// carry on.
    pub(super) fn stopped(&self, project: &Path) -> ToolError {
        let cli = BUILD_BUDGET_TOOL.replace('_', "-");
        let raise = |to: Option<f64>| match to {
            Some(to) => format!(
                "To raise the limit: craft-anything-cli {cli} --project \"{}\" --budget-usd {to}, then press Try again. Builds on a subscription or a model on your own computer don't count against it.",
                project.display()
            ),
            None => format!(
                "The limit can't be raised further. To remove it: craft-anything-cli {cli} --project \"{}\" --no-limit, then press Try again. Builds on a subscription or a model on your own computer don't count against it.",
                project.display()
            ),
        };
        match *self {
            Spend::Go => ToolError::internal("the spending limit stopped a build it allowed"),
            Spend::Reached { limit, billed } => ToolError::new(
                ErrorCode::OverLimit,
                format!("The build stopped at this project's {} spending limit: API keys have been billed {} for its builds.", usd(limit), usd(billed)),
            )
            .with_remediation(raise(raised(limit, billed))),
            Spend::UnknownTurn { limit } => ToolError::new(
                ErrorCode::OverLimit,
                format!(
                    "The build stopped: the builder's AI reported no price or no usage for its last turn, so what is left of this project's {} spending limit isn't known.",
                    usd(limit)
                ),
            )
            .with_remediation("Press Try again to carry on anyway (that turn isn't counted), or choose an AI whose price Craft Anything knows."),
            Spend::ProjectUnreadable => ToolError::new(
                ErrorCode::OverLimit,
                format!("The build stopped: {MANIFEST} can't be read, so this project's spending limit isn't known."),
            )
            .with_remediation(format!("Check that the project folder is there and its {MANIFEST} can be opened, then press Try again.")),
            Spend::Unreadable { limit } => ToolError::new(
                ErrorCode::OverLimit,
                format!(
                    "The build stopped: {USAGE_FILE} can't be read, so what API keys were billed against this project's {} spending limit isn't known.",
                    usd(limit)
                ),
            )
            .with_remediation(format!("Set it aside and start counting again with {USAGE_RESET_TOOL} (the project screen offers it too), then press Try again.")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use craft_anything_engine::workspace::ProjectUsage;

    fn billed(usd: f64) -> UsageRead {
        UsageRead::Known(ProjectUsage { api_billed_usd: usd, cost_usd: usd, priced: true, ..ProjectUsage::default() })
    }

    /// #399: only what API keys were billed counts, at or past the limit; a subscription or
    /// local build is never stopped, and with no limit nothing stops.
    #[test]
    fn a_key_billed_build_stops_at_its_limit_and_nothing_else_does() {
        let key = SpendWatch { key_billed: true, ..SpendWatch::default() };
        let plan = SpendWatch::default();
        let ten = LimitRead::Known(Some(10.0));
        assert_eq!(before_turn(ten, billed(4.0), &key), Spend::Go, "under the limit");
        assert!(matches!(before_turn(ten, billed(10.0), &key), Spend::Reached { .. }), "at the limit");
        assert!(matches!(before_turn(ten, billed(12.0), &key), Spend::Reached { .. }), "past it");
        // A subscription's estimate is in cost_usd only, and a plan's build isn't held by the limit.
        let estimated = UsageRead::Known(ProjectUsage { cost_usd: 50.0, priced: true, ..ProjectUsage::default() });
        assert_eq!(before_turn(ten, estimated, &key), Spend::Go, "an estimate isn't money billed");
        assert_eq!(before_turn(ten, billed(50.0), &plan), Spend::Go, "a build not on a key is never stopped");
        assert_eq!(before_turn(LimitRead::Known(None), billed(50.0), &key), Spend::Go, "no limit");
        // A project record that can't be read stops a build on a key, never one that isn't.
        assert_eq!(before_turn(LimitRead::Unreadable, billed(0.0), &key), Spend::ProjectUnreadable);
        assert_eq!(before_turn(LimitRead::Unreadable, UsageRead::Unreadable, &plan), Spend::Go);
    }

    /// With a limit set, a cost that isn't known never counts as money left.
    #[test]
    fn an_unknown_cost_stops_a_key_billed_build() {
        let key = SpendWatch { key_billed: true, ..SpendWatch::default() };
        let ten = LimitRead::Known(Some(10.0));
        assert!(matches!(before_turn(ten, UsageRead::Unreadable, &key), Spend::Unreadable { .. }));
        let unpriced = SpendWatch { key_billed: true, unaccounted: true, ..SpendWatch::default() };
        assert!(matches!(before_turn(ten, billed(0.0), &unpriced), Spend::UnknownTurn { .. }));
        let done = |input, cost| AgentEvent::TurnDone {
            backend: "x".into(),
            input_tokens: input,
            output_tokens: 5,
            tokens_unknown: false,
            cost_usd: cost,
            cost_is_estimate: false,
        };
        assert!(!turn_unaccounted(&done(100, Some(0.01))), "a priced turn counts");
        assert!(turn_unaccounted(&done(100, None)), "no price");
        let silent = AgentEvent::TurnDone {
            backend: "x".into(),
            input_tokens: 0,
            output_tokens: 0,
            tokens_unknown: false,
            cost_usd: Some(0.0),
            cost_is_estimate: false,
        };
        assert!(turn_unaccounted(&silent), "no use reported");
    }

    /// A priced turn whose record couldn't be saved still counts: $9 saved, a $2 turn that
    /// couldn't be saved and a $0.50 one that was make $11.50 against a $10 limit, not $9.50.
    #[test]
    fn a_turn_whose_record_failed_still_counts_against_the_limit() {
        let failed = AgentEvent::TurnDone {
            backend: "x".into(),
            input_tokens: 100,
            output_tokens: 5,
            tokens_unknown: false,
            cost_usd: Some(2.0),
            cost_is_estimate: false,
        };
        assert!(!turn_unaccounted(&failed), "its cost is known");
        let watch = SpendWatch { key_billed: true, unsaved_billed_usd: billed_in(&failed), ..SpendWatch::default() };
        assert!(matches!(before_turn(LimitRead::Known(Some(10.0)), billed(9.5), &watch), Spend::Reached { .. }));
        assert_eq!(before_turn(LimitRead::Known(Some(10.0)), billed(9.5), &SpendWatch { key_billed: true, ..SpendWatch::default() }), Spend::Go);
    }

    /// A raise is written only over the limit the card was based on.
    #[test]
    fn a_raise_is_written_only_over_the_limit_the_card_showed() {
        assert!(raise_still_applies(10.0, Some(10.0)));
        assert!(!raise_still_applies(10.0, Some(4.0)), "lowered while the card waited");
        assert!(!raise_still_applies(10.0, None), "removed while the card waited");
    }

    /// A raise from the card clears what was billed, so the next turn isn't stopped at once. At
    /// the most the tool takes, no raise is promised, and the stop says how to remove the limit.
    #[test]
    fn a_raise_from_the_card_leaves_room() {
        for (limit, spent) in [(10.0, 10.0), (10.0, 31.5), (0.0, 0.0)] {
            let to = raised(limit, spent).unwrap();
            assert!(to > spent && to > limit, "{limit} {spent} → {to}");
        }
        let capped = Spend::Reached { limit: MAX_LIMIT, billed: MAX_LIMIT };
        assert_eq!(raised(MAX_LIMIT, MAX_LIMIT), None);
        let (_, detail) = capped.card();
        assert!(detail.contains("one more turn") && !detail.contains("raise the limit to"), "{detail}");
        let fix = capped.stopped(Path::new("p")).remediation.unwrap_or_default();
        assert!(fix.contains("--no-limit") && !fix.contains("--budget-usd"), "{fix}");
    }
}
