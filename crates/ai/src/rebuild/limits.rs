//! What a build tells the person about its project's build limits before it starts (R5.3): a new
//! project's card naming the limits it will use, with Start and Change, and a project from before
//! the limits' defaults changed its one-time card saying the command time limit's new ceiling and,
//! for a builder billed to an API key with no spending limit, offering one. Under Auto mode, with
//! the new-project card turned off in Settings, or for a builder no limit of ours holds, a line in
//! the build's feed says it instead. Each is told once: the project's `limits_to_tell` is cleared.

use super::spending::{MAX_LIMIT, usd};
use craft_anything_engine::inbox::Answer;
use craft_anything_engine::workspace::LimitsToTell;
use craft_anything_evidence::{ErrorCode, ToolError};

/// The new-project card's choices. The app keeps its own copy of the settings, so when the person
/// picks [`START_EVERY`] there it turns the setting off itself too.
pub const START: &str = "Start";
pub const START_EVERY: &str = "Start, and use these for every new project";
pub const CHANGE: &str = "Change";
/// The changed-limits card's choices beside the offered amount.
pub const ANOTHER_AMOUNT: &str = "Another amount";
pub const NO_LIMIT: &str = "No limit";
pub const GOT_IT: &str = "Got it";

/// What the cards say, read just before each one is shown.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) struct Facts {
    /// The builder is billed to an API key, so the spending limit holds it.
    pub key_billed: bool,
    /// It is a coding agent on a key that takes no cap of its own: the limit is checked only between
    /// its turns, so one turn may go over it (R5.3).
    pub between_turns: bool,
    /// We run or set the builder's command time limit, so the person's ceiling holds it.
    pub commands_by_us: bool,
    /// The project's spending limit now; none: no limit.
    pub spending: Option<f64>,
    /// What a new project's spending limit is in Settings (or the built-in one, when Settings
    /// starts new projects with none): the amount the changed-limits card offers.
    pub offer: f64,
    /// The command time limit in effect, in minutes, and whether it is the one in Settings.
    pub command_minutes: u64,
    pub command_from_settings: bool,
}

/// A card: a question with its choices.
#[derive(Debug, Clone, PartialEq)]
pub(super) struct Card {
    pub title: String,
    pub detail: String,
    pub choices: Vec<String>,
    pub allow_text: bool,
}

/// How the project is told about its limits before this build.
#[derive(Debug, Clone, PartialEq)]
pub(super) enum Telling {
    Card(Card),
    /// A line in the build's feed: nobody is asked.
    Line(String),
}

/// What an answer to a card asks for.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) enum Reply {
    /// Build now; `every`: new projects' first builds don't show the card any more.
    Start { every: bool },
    /// Show where to change them, then ask again.
    Change,
    /// Set the offered spending limit (none: no limit).
    Spending(Option<f64>),
    /// Ask how much.
    AskAmount,
    /// Read: nothing to set.
    Told,
}

/// "45 min", "2 h", "1 h 30 min".
fn minutes_words(minutes: u64) -> String {
    match (minutes / 60, minutes % 60) {
        (0, m) => format!("{m} min"),
        (h, 0) => format!("{h} h"),
        (h, m) => format!("{h} h {m} min"),
    }
}

fn command_words(f: &Facts) -> String {
    let from = if f.command_from_settings { ", from Settings" } else { "" };
    format!("{}{from}", minutes_words(f.command_minutes))
}

/// The limits that hold this builder, in words; empty when none does.
fn limits_words(f: &Facts) -> Vec<String> {
    let mut out = Vec::new();
    if f.key_billed {
        out.push(match f.spending {
            Some(limit) if f.between_turns => format!(
                "a spending limit of {} (what API keys may be billed for its builds before a build stops and asks; it is checked between the builder's turns, so one turn may go over it)",
                usd(limit)
            ),
            Some(limit) => format!("a spending limit of {} (what API keys may be billed for its builds before a build stops and asks)", usd(limit)),
            None => "no spending limit (builds billed to an API key go on until you set one)".to_string(),
        });
    }
    if f.commands_by_us {
        out.push(format!("a command time limit of {} (the longest one of the builder's commands may run)", command_words(f)));
    }
    out
}

const WHERE_TO_CHANGE: &str = "Build limits on this project's page";

/// The changed-limits card offers a spending limit only to a builder billed to an API key on a
/// project with none: each of its answers then sets one or keeps none, so it never raises or
/// removes one, whoever answers.
fn offers_spending(f: &Facts) -> bool {
    f.key_billed && f.spending.is_none()
}

/// How the project owing `owed` is told before this build. Nobody is asked under Auto mode, for a
/// new project when Settings says not to (`ask_new` off), or when no limit of ours holds this
/// builder (a coding agent whose commands we don't run, signed in to its own account): then the
/// feed says so.
pub(super) fn telling(owed: LimitsToTell, f: &Facts, auto_mode: bool, ask_new: bool) -> Telling {
    let limits = limits_words(f);
    if limits.is_empty() {
        return Telling::Line(format!(
            "Craft Anything doesn't bill this builder to an API key or limit its commands, so neither build limit holds it. {WHERE_TO_CHANGE} shows both."
        ));
    }
    let command_now = format!(
        "The longest one of the builder's commands may run is now {}. Raise it under {WHERE_TO_CHANGE}, or for every project in Settings › Builds (at most 8 h).",
        command_words(f)
    );
    match owed {
        LimitsToTell::New if auto_mode || !ask_new => {
            Telling::Line(format!("This build uses this project's limits: {}. Change them under {WHERE_TO_CHANGE}.", limits.join("; ")))
        }
        LimitsToTell::New => Telling::Card(Card {
            title: "Before the first build: this project's limits".into(),
            detail: format!(
                "This project's builds have {}.\n\nStart builds with these. Change shows where to set them, and asks again before the build starts. \"{START_EVERY}\" stops this card for new projects; \"Show the limits before a new project's first build\" in Settings › Builds brings it back.",
                limits.join(", and ")
            ),
            choices: vec![START.into(), START_EVERY.into(), CHANGE.into()],
            allow_text: false,
        }),
        LimitsToTell::Changed if auto_mode => {
            let mut line = if f.commands_by_us { command_now } else { String::new() };
            if f.key_billed {
                let spending = match f.spending {
                    Some(limit) => format!("This project's spending limit is {}.", usd(limit)),
                    None => format!("This project has no spending limit: builds billed to an API key go on until you set one under {WHERE_TO_CHANGE}."),
                };
                line = [line, spending].into_iter().filter(|s| !s.is_empty()).collect::<Vec<_>>().join(" ");
            }
            Telling::Line(line)
        }
        LimitsToTell::Changed => {
            let mut parts = Vec::new();
            if f.commands_by_us {
                parts.push(command_now);
            }
            let choices = if offers_spending(f) {
                parts.push(format!(
                    "This project has no spending limit. A build billed to an API key can stop and ask once API keys were billed an amount you pick for this project's builds: {}, another amount (type it), or no limit, as now.",
                    usd(f.offer)
                ));
                vec![usd(f.offer), ANOTHER_AMOUNT.into(), NO_LIMIT.into()]
            } else {
                if let (true, Some(limit)) = (f.key_billed, f.spending) {
                    parts.push(format!("This project's spending limit is {}; change it under {WHERE_TO_CHANGE}.", usd(limit)));
                }
                vec![GOT_IT.into()]
            };
            let title = if offers_spending(f) { "Build limits have changed" } else { "The command time limit has changed" };
            Telling::Card(Card { title: title.into(), detail: parts.join("\n\n"), allow_text: offers_spending(f), choices })
        }
    }
}

/// An amount of dollars someone typed ("25", "$12.50", "1,250"), if it is one the limit may be. A
/// comma is taken only as a thousands separator (each group after the first has three digits), so
/// "12,50" or "1,2" isn't an amount, rather than being read as 1250 or 12.
pub(super) fn amount(text: &str) -> Option<f64> {
    let t = text.trim();
    let t = t.strip_prefix('$').unwrap_or(t).trim();
    let (whole, cents) = t.split_once('.').map_or((t, None), |(w, c)| (w, Some(c)));
    let digits = |g: &str| !g.is_empty() && g.bytes().all(|b| b.is_ascii_digit());
    let mut groups = whole.split(',');
    let first = groups.next()?;
    let grouped = whole.contains(',');
    if (grouped && (!digits(first) || first.len() > 3)) || !groups.all(|g| g.len() == 3 && digits(g)) || cents.is_some_and(|c| c.contains(',')) {
        return None;
    }
    let plain = whole.replace(',', "");
    let n: f64 = cents.map_or_else(|| plain.clone(), |c| format!("{plain}.{c}")).parse().ok()?;
    (n.is_finite() && (0.0..=MAX_LIMIT).contains(&n)).then_some(n)
}

/// What `answer` to the card `owed` showed with `f` asks for. Anything else typed on the new
/// project's card is taken as Change: the build starts only on Start.
pub(super) fn reply(owed: LimitsToTell, f: &Facts, answer: &Answer) -> Reply {
    let choice = answer.choice.as_deref();
    match owed {
        LimitsToTell::New => match choice {
            Some(START) => Reply::Start { every: false },
            Some(START_EVERY) => Reply::Start { every: true },
            _ => Reply::Change,
        },
        LimitsToTell::Changed if !offers_spending(f) => Reply::Told,
        LimitsToTell::Changed => match choice {
            Some(NO_LIMIT) => Reply::Spending(None),
            Some(c) if c == usd(f.offer) => Reply::Spending(Some(f.offer)),
            Some(_) => Reply::AskAmount,
            None => answer.text.as_deref().and_then(amount).map_or(Reply::AskAmount, |n| Reply::Spending(Some(n))),
        },
    }
}

/// What an answer to the card asking how much asks for: that amount, or to be asked again.
pub(super) fn reply_amount(answer: &Answer) -> Reply {
    answer.choice.as_deref().or(answer.text.as_deref()).and_then(amount).map_or(Reply::AskAmount, |n| Reply::Spending(Some(n)))
}

/// The card asking how much, after "Another amount"; `refused`: what was typed before, which
/// wasn't an amount the limit may be.
pub(super) fn amount_card(refused: Option<&str>) -> Card {
    let why = refused.map_or_else(String::new, |t| format!("\"{}\" isn't an amount from $0 to {}, so it wasn't taken. ", t.trim(), usd(MAX_LIMIT)));
    Card {
        title: "How much may API keys be billed for this project's builds?".into(),
        detail: format!(
            "{why}Type an amount in dollars, up to {}. A build stops and asks once API keys were billed this much for this project.",
            usd(MAX_LIMIT)
        ),
        choices: Vec::new(),
        allow_text: true,
    }
}

/// Said in the feed after Change.
pub(super) const CHANGE_LINE: &str =
    "Change them under Build limits on this project's page (or with project_build_budget and project_command_limit), then press Start on the next card.";

/// The card after Change: it lists no values, which would be out of date once the person changes
/// them, and waits for Start.
pub(super) fn after_change_card() -> Card {
    Card {
        title: "Set this project's limits, then press Start".into(),
        detail: format!(
            "Set them under {WHERE_TO_CHANGE} (or with project_build_budget and project_command_limit), then press Start. The build starts with the limits saved then, and its feed names them."
        ),
        choices: vec![START.into()],
        allow_text: false,
    }
}

/// What an answer to the card after Change asks for: only Start starts the build.
pub(super) fn reply_after_change(answer: &Answer) -> Reply {
    if answer.choice.as_deref() == Some(START) { Reply::Start { every: false } } else { Reply::Change }
}

/// The feed line when the build starts from a card: the limits in effect as saved now.
pub(super) fn starting_line(f: &Facts) -> String {
    format!("Starting with this project's limits as saved now: {}.", limits_words(f).join("; "))
}

/// Why the build didn't start: nobody answered the card in time (`timed_out`), or it was asked
/// as often as it may be without a Start.
pub(super) fn not_started(owed: LimitsToTell, timed_out: bool) -> ToolError {
    let (code, why) = if timed_out { (ErrorCode::TimedOut, "nobody answered") } else { (ErrorCode::BadInput, "it wasn't started from") };
    let message = match owed {
        LimitsToTell::New => format!("The build didn't start: {why} the card that names this project's limits."),
        LimitsToTell::Changed => format!("The build didn't start: {why} the card about this project's build limits."),
    };
    let fix = match owed {
        LimitsToTell::New => {
            "Press Try again (or start the build again) to see the card again. To stop this card for new projects, turn off \"Show the limits before a new project's first build\" in Settings › Builds."
        }
        LimitsToTell::Changed => "Press Try again (or start the build again) to see the card again.",
    };
    ToolError::new(code, message).with_remediation(fix)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn facts(key_billed: bool, commands_by_us: bool, spending: Option<f64>) -> Facts {
        Facts { key_billed, between_turns: false, commands_by_us, spending, offer: 10.0, command_minutes: 120, command_from_settings: true }
    }

    /// A builder no limit of ours holds is told so in the feed, never shown a card naming limits
    /// that don't reach it (rule 15).
    #[test]
    fn a_builder_no_limit_holds_gets_a_line_not_a_card() {
        for owed in [LimitsToTell::New, LimitsToTell::Changed] {
            let Telling::Line(line) = telling(owed, &facts(false, false, None), false, true) else { panic!("{owed:?} asked") };
            assert!(line.contains("doesn't bill"), "{line}");
        }
    }

    /// R5.3: a coding agent on a key checked only between its turns is told one turn may go over
    /// the limit; one held request by request isn't.
    #[test]
    fn an_agent_checked_between_turns_is_told_one_turn_may_go_over() {
        let between = Facts { between_turns: true, ..facts(true, false, Some(10.0)) };
        let Telling::Card(card) = telling(LimitsToTell::New, &between, false, true) else { panic!() };
        assert!(card.detail.contains("one turn may go over"), "{}", card.detail);
        let Telling::Card(held) = telling(LimitsToTell::New, &facts(true, false, Some(10.0)), false, true) else { panic!() };
        assert!(!held.detail.contains("one turn may go over"), "{}", held.detail);
    }

    /// The changed-limits card never offers to raise or remove a limit the project has: only one
    /// with none is offered a choice, so an agent answering it can't spend more.
    #[test]
    fn only_a_project_with_no_spending_limit_is_offered_one() {
        let Telling::Card(with) = telling(LimitsToTell::Changed, &facts(true, true, Some(4.0)), false, true) else { panic!() };
        assert!(!with.choices.iter().any(|c| c == NO_LIMIT), "{with:?}");
        assert_eq!(reply(LimitsToTell::Changed, &facts(true, true, Some(4.0)), &Answer { choice: Some(NO_LIMIT.into()), ..Default::default() }), Reply::Told);
        let typed = Answer { text: Some("$25".into()), ..Default::default() };
        assert_eq!(reply(LimitsToTell::Changed, &facts(true, true, None), &typed), Reply::Spending(Some(25.0)));
        assert_eq!(amount("lots"), None);
        assert_eq!(amount("-3"), None);
    }

    /// A comma is a thousands separator only: "12,50" and "1,2" aren't read as 1250 and 12.
    #[test]
    fn a_comma_is_only_a_thousands_separator() {
        assert_eq!(amount("1,250"), Some(1250.0));
        assert_eq!(amount("$1,234.50"), Some(1234.5));
        for not in ["12,50", "1,2", ",250", "1250,", "1,2345", "12.5,0", "10001"] {
            assert_eq!(amount(not), None, "{not}");
        }
    }
}
