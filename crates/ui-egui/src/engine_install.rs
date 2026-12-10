//! Installing engines from the app: profiles on the first run, individual engines in Settings →
//! Engines, and the offer that appears when a tool needs an engine that isn't here.
//!
//! Nothing here downloads anything. Every install is the `engines_install` tool run on a worker
//! (the same one the CLI and MCP use, so cancelling works and the window stays responsive), and the
//! list of what can be installed is `engines_profiles_list`. The screens only draw state and press
//! buttons. Terms (adb: Google's Android SDK terms) are shown with a link and an explicit box; an
//! engine with terms is left out of the request until the box is ticked, and the rest still installs.

use crate::i18n::{tr, trf};
use crate::state::Modal;
use crate::theme::{self, Tokens};
use crate::{CraftApp, Done, Route, icons, widgets};
use craft_anything_engine::evidence::{ErrorCode, ToolError, human_bytes};
use craft_anything_engine::tools::setup_tools::{InstallStep, parse_install_progress};
use craft_anything_engine::{CallOptions, Caller, Consent, ToolOutput};
use egui::{RichText, Ui, Vec2};
use serde_json::{Value, json};
use std::collections::BTreeSet;

/// The tool whose result lists what can be installed.
pub const LIST_TOOL: &str = "engines_profiles_list";
/// The tool every install goes through.
pub const INSTALL_TOOL: &str = "engines_install";
/// The profile that stands for every engine.
const ALL_PROFILE: &str = "all";

// ---- what the catalog says ------------------------------------------------------------------

/// Terms to accept before an engine is downloaded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TermsRow {
    pub name: String,
    pub url: String,
}

/// One engine that can be installed here.
#[derive(Debug, Clone, PartialEq)]
pub struct EngineRow {
    pub id: String,
    pub name: String,
    pub needed_for: String,
    pub installed: bool,
    pub version: Option<String>,
    pub licence: Option<String>,
    pub download_bytes: u64,
    pub installed_bytes: u64,
    pub terms: Option<TermsRow>,
}

/// A group of engines installed together.
#[derive(Debug, Clone, PartialEq)]
pub struct ProfileRow {
    pub id: String,
    pub title: String,
    pub summary: String,
    pub engines: Vec<String>,
    pub installed_bytes: u64,
    pub to_download_bytes: u64,
    pub installed: bool,
}

/// `engines_profiles_list`, read.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct CatalogView {
    pub engines: Vec<EngineRow>,
    pub profiles: Vec<ProfileRow>,
}

fn text(v: &Value, key: &str) -> String {
    v.get(key).and_then(Value::as_str).unwrap_or_default().to_string()
}

fn number(v: &Value, key: &str) -> u64 {
    v.get(key).and_then(Value::as_u64).unwrap_or(0)
}

impl CatalogView {
    /// Read the tool's result. `None` when it isn't the shape the tool promises.
    pub fn from_json(v: &Value) -> Option<CatalogView> {
        let engines = v.get("engines")?.as_array()?;
        let profiles = v.get("profiles")?.as_array()?;
        let engines = engines
            .iter()
            .map(|e| EngineRow {
                id: text(e, "id"),
                name: text(e, "name"),
                needed_for: text(e, "needed_for"),
                installed: e.get("installed").and_then(Value::as_bool).unwrap_or(false),
                version: e.get("version").and_then(Value::as_str).map(str::to_string),
                licence: e.get("licence").and_then(Value::as_str).map(str::to_string),
                download_bytes: number(e, "download_bytes"),
                installed_bytes: number(e, "installed_bytes"),
                terms: e.get("terms").filter(|t| t.is_object()).map(|t| TermsRow { name: text(t, "name"), url: text(t, "url") }),
            })
            .collect();
        let profiles = profiles
            .iter()
            .map(|p| ProfileRow {
                id: text(p, "id"),
                title: text(p, "title"),
                summary: text(p, "summary"),
                engines: p.get("engines").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str).map(str::to_string).collect(),
                installed_bytes: number(p, "installed_bytes"),
                to_download_bytes: number(p, "to_download_bytes"),
                installed: p.get("installed").and_then(Value::as_bool).unwrap_or(false),
            })
            .collect();
        Some(CatalogView { engines, profiles })
    }

    pub fn engine(&self, id: &str) -> Option<&EngineRow> {
        self.engines.iter().find(|e| e.id == id)
    }

    /// An engine's name for people (its id when the catalog doesn't know it).
    pub fn name_of(&self, id: &str) -> String {
        tr(&self.engine(id).map_or_else(|| craft_anything_engines::engine(id).map_or_else(|| id.to_string(), |e| e.name.to_string()), |e| e.name.clone()))
    }

    /// The engines of the picked profiles, once each, in the order the installer wants them.
    pub fn selection(&self, picked: &BTreeSet<String>) -> Vec<String> {
        let mut ids: BTreeSet<&str> = BTreeSet::new();
        for p in self.profiles.iter().filter(|p| picked.contains(&p.id)) {
            ids.extend(p.engines.iter().map(String::as_str));
        }
        self.engines.iter().filter(|e| ids.contains(e.id.as_str())).map(|e| e.id.clone()).collect()
    }

    /// The distinct terms of these engines.
    pub fn terms_of(&self, engines: &[String]) -> Vec<TermsRow> {
        let mut out: Vec<TermsRow> = Vec::new();
        for t in engines.iter().filter_map(|id| self.engine(id)).filter_map(|e| e.terms.clone()) {
            if !out.contains(&t) {
                out.push(t);
            }
        }
        out
    }

    /// What these engines still download: those not installed yet.
    pub fn to_download(&self, engines: &[String]) -> u64 {
        engines.iter().filter_map(|id| self.engine(id)).filter(|e| !e.installed).map(|e| e.download_bytes).sum()
    }
}

/// A size for people: whole megabytes, or gigabytes with one decimal.
pub fn size_words(bytes: u64) -> String {
    human_bytes(bytes)
}

// ---- what an install did ----------------------------------------------------------------------

/// How one engine ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RowStatus {
    Installed,
    AlreadyInstalled,
    /// Left out because its terms weren't accepted.
    TermsNotAccepted,
    Unsupported,
    MissingPrerequisite,
    Failed,
    Cancelled,
}

impl RowStatus {
    fn parse(s: &str) -> RowStatus {
        match s {
            "installed" => RowStatus::Installed,
            "already_installed" => RowStatus::AlreadyInstalled,
            "terms_not_accepted" => RowStatus::TermsNotAccepted,
            "unsupported" => RowStatus::Unsupported,
            "missing_prerequisite" => RowStatus::MissingPrerequisite,
            "cancelled" => RowStatus::Cancelled,
            _ => RowStatus::Failed,
        }
    }

    pub fn ready(self) -> bool {
        matches!(self, RowStatus::Installed | RowStatus::AlreadyInstalled)
    }

    /// Worth a Retry button.
    fn retryable(self) -> bool {
        matches!(self, RowStatus::Failed | RowStatus::Cancelled | RowStatus::MissingPrerequisite)
    }

    fn words(self) -> String {
        match self {
            RowStatus::Installed => tr("Installed"),
            RowStatus::AlreadyInstalled => tr("Already installed"),
            RowStatus::TermsNotAccepted => tr("Skipped: terms not accepted"),
            RowStatus::Unsupported => tr("Can't be installed on this computer"),
            RowStatus::MissingPrerequisite => tr("Needs something else first"),
            RowStatus::Failed => tr("Failed"),
            RowStatus::Cancelled => tr("Cancelled"),
        }
    }
}

/// One engine's result.
#[derive(Debug, Clone, PartialEq)]
pub struct Row {
    pub engine: String,
    pub status: RowStatus,
    pub message: Option<String>,
}

/// What the last install ended with.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Outcome {
    pub rows: Vec<Row>,
    pub cancelled: bool,
    /// The whole request failed before any engine had a result.
    pub error: Option<String>,
}

impl Outcome {
    /// Read the tool's answer: its value, or the error whose details carry the per-engine results.
    pub fn from_result(result: &Result<ToolOutput, ToolError>) -> Outcome {
        let (results, cancelled, error) = match result {
            Ok(out) => (out.to_json().get("result").and_then(|r| r.get("results")).cloned(), false, None),
            Err(e) => (e.details.as_ref().and_then(|d| d.get("results")).cloned(), e.code == ErrorCode::Cancelled, Some(e.for_people())),
        };
        let rows: Vec<Row> = results
            .as_ref()
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .map(|r| Row {
                engine: text(r, "engine"),
                status: RowStatus::parse(&text(r, "status")),
                message: r
                    .get("message")
                    .and_then(Value::as_str)
                    .or_else(|| r.pointer("/error/message").and_then(Value::as_str))
                    .filter(|m| !m.is_empty())
                    .map(str::to_string),
            })
            .collect();
        // A request that failed with per-engine results says it all in the rows.
        let error = if rows.is_empty() { error } else { None };
        Outcome { rows, cancelled, error }
    }

    pub fn row(&self, engine: &str) -> Option<&Row> {
        self.rows.iter().find(|r| r.engine == engine)
    }

    fn problems(&self) -> usize {
        self.rows.iter().filter(|r| !r.status.ready() && r.status != RowStatus::TermsNotAccepted).count()
    }
}

// ---- the flow ---------------------------------------------------------------------------------

/// An install in progress.
#[derive(Debug, Clone)]
pub struct Run {
    pub job: u64,
    /// The engines asked for, in install order.
    pub engines: Vec<String>,
}

/// What to run again once the engine a tool needed is installed.
#[derive(Debug, Clone)]
pub enum Rerun {
    Tool { tool: String, params: Value, route: Route, detach: bool },
    Acted { tool: &'static str, params: Value },
}

/// A tool that needs an engine that isn't here, and the offer to install it.
#[derive(Debug, Clone)]
pub struct Offer {
    pub engine: String,
    pub rerun: Rerun,
}

/// Everything the install screens remember.
#[derive(Debug, Default)]
pub struct InstallFlow {
    pub catalog: Option<CatalogView>,
    pub catalog_error: Option<String>,
    pub loading: bool,
    /// Profile ids ticked.
    pub picked: BTreeSet<String>,
    /// The terms were read and accepted (this session).
    pub accepted: bool,
    pub run: Option<Run>,
    pub last: Option<Outcome>,
    /// Engines left out of the last request because their terms weren't accepted.
    pub skipped: Vec<String>,
    pub offer: Option<Offer>,
    /// Said to assistive technology, and shown, when the state changes.
    pub announcement: String,
    /// After an install, the person asked to pick more engines: the selection shows again.
    pub choosing: bool,
    /// An install just started: Cancel takes the keyboard focus the Install button had.
    focus_cancel: bool,
    /// The catalog was asked for again while an earlier ask was still running.
    reload_again: bool,
    seeded: bool,
    /// A Retry runs one engine again: the other engines of the results it came from that didn't
    /// install stay in the results it ends with, so retrying one doesn't hide the others.
    kept: Vec<Row>,
    /// The message the last install put up, taken down when the next one ends.
    last_toast: Option<String>,
}

impl InstallFlow {
    pub fn running(&self) -> bool {
        self.run.is_some()
    }

    /// An install has ended and its results stand in for the question "install what?".
    pub fn showing_results(&self) -> bool {
        self.last.is_some() && !self.running() && !self.choosing
    }

    /// "Skip for now" is for before an install starts, and after one was cancelled.
    pub fn skip_allowed(&self) -> bool {
        !self.running() && self.last.as_ref().is_none_or(|l| l.cancelled)
    }

    /// An install ended: what is now installed is installed in the list too, until it is read again.
    fn mark_installed(&mut self, outcome: &Outcome) {
        let Some(catalog) = self.catalog.as_mut() else { return };
        for e in &mut catalog.engines {
            if outcome.row(&e.id).is_some_and(|r| r.status.ready()) {
                e.installed = true;
            }
        }
        let engines = catalog.engines.clone();
        for p in catalog.profiles.iter_mut().filter(|p| !p.engines.is_empty()) {
            if p.engines.iter().all(|id| engines.iter().find(|e| &e.id == id).is_some_and(|e| e.installed)) {
                p.installed = true;
                p.to_download_bytes = 0;
            }
        }
    }

    /// The engines a tick of the profile boxes asks for.
    pub fn selection(&self) -> Vec<String> {
        self.catalog.as_ref().map(|c| c.selection(&self.picked)).unwrap_or_default()
    }
}

/// The step an install is at, from the running job's progress line.
fn current_step(app: &CraftApp) -> Option<(Option<f32>, String, Option<InstallStep>)> {
    let run = app.engine_install.run.as_ref()?;
    let job = app.jobs.running().find(|j| j.id == run.job)?;
    let p = job.progress()?;
    let step = parse_install_progress(&p.message);
    Some((p.fraction, p.message, step))
}

/// An install's progress line (`jadx (2/5): downloading jadx.zip: 3 of 40 MB`) in the app's
/// language: the engine and the phase are translated; the file and sizes after them are kept.
pub fn progress_words(message: &str) -> String {
    let Some(step) = parse_install_progress(message) else { return tr(message) };
    let detail = message.split_once("): ").map(|(_, rest)| rest.trim_start_matches(step.verb.as_str()).trim()).unwrap_or_default();
    let name = craft_anything_engines::engine(&step.engine).map_or_else(|| step.engine.clone(), |e| tr(e.name));
    let head = trf(
        "{engine} ({n}/{count}): {phase}",
        &[("engine", &name), ("n", &(step.index + 1).to_string()), ("count", &step.count.to_string()), ("phase", &phase_words(&step.verb))],
    );
    if detail.is_empty() { head } else { format!("{head} {detail}") }
}

fn phase_words(verb: &str) -> String {
    match verb {
        "downloading" => tr("Downloading"),
        "verifying" => tr("Checking the download"),
        "unpacking" => tr("Unpacking"),
        "checking" => tr("Testing it"),
        _ => tr("Working"),
    }
}

impl CraftApp {
    /// Ask what can be installed (the `engines_profiles_list` tool, on a worker).
    pub fn load_engine_catalog(&mut self) {
        if self.headless {
            return;
        }
        // An ask that is still running read the folder before this change: ask again after it.
        if self.engine_install.loading {
            self.engine_install.reload_again = true;
            return;
        }
        self.engine_install.loading = true;
        let engine = self.engine.clone();
        self.jobs.spawn(tr("Looking at what can be installed"), false, move |_| {
            let result = engine.call(LIST_TOOL, json!({}), CallOptions::new(Caller::Ui)).map(|o| o.to_json().get("result").cloned().unwrap_or(Value::Null));
            Ok(Done::EngineCatalog(result))
        });
    }

    pub(crate) fn engine_catalog_loaded(&mut self, result: Result<Value, ToolError>) {
        let flow = &mut self.engine_install;
        flow.loading = false;
        match result.map_err(|e| e.for_people()).and_then(|v| CatalogView::from_json(&v).ok_or_else(|| tr("The list of engines couldn't be read."))) {
            Ok(catalog) => {
                // First time: the essentials are ticked, if they aren't installed already.
                if !flow.seeded {
                    flow.seeded = true;
                    if let Some(p) = catalog.profiles.iter().find(|p| p.id == "essential" && !p.installed) {
                        flow.picked.insert(p.id.clone());
                    }
                }
                flow.catalog = Some(catalog);
                flow.catalog_error = None;
            }
            Err(e) => flow.catalog_error = Some(e),
        }
        if std::mem::take(&mut self.engine_install.reload_again) {
            self.load_engine_catalog();
        }
    }

    /// Install these engines (the `engines_install` tool, on a worker). An engine with terms is
    /// left out unless they were accepted; the rest still installs.
    pub fn install_engines(&mut self, engines: Vec<String>, force: bool) {
        if self.engine_install.run.is_some() || engines.is_empty() {
            return;
        }
        let accepted = self.engine_install.accepted;
        let gated = |id: &String| self.engine_install.catalog.as_ref().and_then(|c| c.engine(id)).is_some_and(|e| e.terms.is_some());
        let (skipped, go): (Vec<String>, Vec<String>) = engines.into_iter().partition(|id| !accepted && gated(id));
        self.engine_install.skipped = skipped;
        self.engine_install.kept.clear();
        self.engine_install.last = None;
        self.engine_install.choosing = false;
        if go.is_empty() {
            self.engine_install.announcement = tr("Nothing was installed: accept the terms first.");
            return;
        }
        let engine = self.engine.clone();
        let params = json!({"engines": go, "accept_terms": accepted, "force": force});
        let job = self.jobs.spawn(tr("Installing engines"), true, move |j| {
            let progress = j.reporter();
            let opts = CallOptions::new(Caller::Ui).with_cancel(j.cancel.clone()).with_progress(&progress);
            Ok(Done::EnginesInstalled { result: engine.call(INSTALL_TOOL, params, opts) })
        });
        self.engine_install.announcement = tr("Installing engines…");
        self.engine_install.run = Some(Run { job, engines: go });
        self.engine_install.focus_cancel = true;
    }

    /// Stop the install that is running. What was finished stays; an engine in the middle leaves
    /// nothing half-installed.
    pub fn cancel_engine_install(&mut self) {
        if let Some(run) = &self.engine_install.run {
            self.jobs.cancel(run.job);
            self.engine_install.announcement = tr("Cancelling…");
        }
    }

    pub(crate) fn engines_installed(&mut self, result: Result<ToolOutput, ToolError>) {
        let outcome = Outcome::from_result(&result);
        self.engine_install.run = None;
        self.finish_install(outcome);
    }

    /// The worker itself failed (it hit a bug), so there are no per-engine results.
    pub(crate) fn engine_install_job_failed(&mut self, job: u64, why: &str) {
        if self.engine_install.run.as_ref().is_some_and(|r| r.job == job) {
            self.engine_install.run = None;
            self.finish_install(Outcome { error: Some(why.to_string()), ..Outcome::default() });
        }
    }

    /// Retry one engine of the results on screen; the others that didn't install stay listed.
    fn retry_engine(&mut self, id: String) {
        let kept: Vec<Row> = self.engine_install.last.iter().flat_map(|o| o.rows.iter()).filter(|r| r.engine != id && !r.status.ready()).cloned().collect();
        self.install_engines(vec![id], false);
        if self.engine_install.running() {
            self.engine_install.kept = kept;
        }
    }

    fn finish_install(&mut self, mut outcome: Outcome) {
        outcome.rows.extend(std::mem::take(&mut self.engine_install.kept));
        let names = |app: &CraftApp, f: &dyn Fn(&Row) -> bool| -> String {
            let c = app.engine_install.catalog.clone().unwrap_or_default();
            outcome.rows.iter().filter(|r| f(r)).map(|r| c.name_of(&r.engine)).collect::<Vec<_>>().join(", ")
        };
        let said = if outcome.cancelled {
            tr("Installation cancelled. What was finished stays installed.")
        } else if let Some(e) = &outcome.error {
            trf("The installation didn't finish: {why}", &[("why", e)])
        } else if outcome.problems() > 0 {
            let bad = names(self, &|r| !r.status.ready() && r.status != RowStatus::TermsNotAccepted);
            trf("Some engines weren't installed: {names}. You can try them again.", &[("names", &bad)])
        } else {
            let n = outcome.rows.iter().filter(|r| r.status.ready()).count();
            let mut line = trf("Engines installed: {n}.", &[("n", &n.to_string())]);
            if !self.engine_install.skipped.is_empty() || outcome.rows.iter().any(|r| r.status == RowStatus::TermsNotAccepted) {
                line = format!("{line} {}", tr("Engines with terms were skipped until you accept them."));
            }
            line
        };
        let failed = outcome.error.is_some() || outcome.cancelled || outcome.problems() > 0;
        self.engine_install.announcement = said.clone();
        self.engine_install.last = Some(outcome.clone());
        self.engine_install.mark_installed(&outcome);
        // What the rest of the app shows about engines is looked at again.
        self.refresh_game_engines();
        if self.ghidra.job.is_none() {
            if let Some(path) = outcome.row("ghidra").filter(|r| r.status.ready()).and_then(|_| self.ghidra_installed_path()) {
                self.ghidra_got(path);
            } else {
                self.ghidra.status = None;
            }
        }
        self.load_engine_catalog();
        // The last install's message is out of date now: this one's takes its place.
        if let Some(old) = self.engine_install.last_toast.replace(said.clone()) {
            self.drop_toast(&old);
        }
        self.toast(said, failed);
        // A tool was waiting for its engine: run it again now, or say why it can't be.
        if let Some(offer) = self.engine_install.offer.take() {
            if outcome.row(&offer.engine).is_some_and(|r| r.status.ready()) {
                if self.state.modal == Some(Modal::InstallEngines) {
                    self.state.modal = None;
                }
                self.rerun(offer.rerun);
            } else {
                self.engine_install.offer = Some(offer);
            }
        }
    }

    /// The Ghidra launcher the store holds now.
    fn ghidra_installed_path(&mut self) -> Option<std::path::PathBuf> {
        self.settings.ghidra_status().install.map(|i| i.launcher)
    }

    fn rerun(&mut self, rerun: Rerun) {
        match rerun {
            // Not asked again for consent: the tool decides, as the first time.
            Rerun::Tool { tool, params, route, detach } => self.run_tool_with(&tool, params, route, Consent::NotAsked, detach),
            Rerun::Acted { tool, params } => {
                let title = self.engine.registry().get(tool).map(|s| s.title.to_string()).unwrap_or_else(|| tool.to_string());
                self.act(tool, params, title);
            }
        }
    }

    /// A tool failed because an engine it needs isn't here: offer to install it. Only for engines
    /// the app can install itself (Ghidra, Unity, Unreal and Godot have their own screens).
    pub(crate) fn offer_install_for(&mut self, error: &ToolError, rerun: impl FnOnce() -> Rerun) -> bool {
        if error.code != ErrorCode::EngineMissing {
            return false;
        }
        let Some(engine) = error.details.as_ref().and_then(|d| d.get("engine")).and_then(Value::as_str) else { return false };
        if engine == craft_anything_engines::ghidra::get::ID || !craft_anything_engines::installer::installable_ids().contains(&engine) {
            return false;
        }
        if self.engine_install.run.is_some() {
            return false;
        }
        self.engine_install.offer = Some(Offer { engine: engine.to_string(), rerun: rerun() });
        self.engine_install.last = None;
        self.engine_install.accepted = false;
        self.engine_install.announcement = String::new();
        self.state.modal = Some(Modal::InstallEngines);
        if self.engine_install.catalog.is_none() {
            self.load_engine_catalog();
        }
        true
    }
}

// ---- drawing ----------------------------------------------------------------------------------

/// Where the install panel is drawn.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Place {
    FirstRun,
    Settings,
}

/// An overall bar that assistive technology reads as a progress indicator.
fn bar(ui: &mut Ui, fraction: Option<f32>, name: &str) {
    let t = Tokens::get(ui.ctx());
    let w = ui.available_width().clamp(40.0, 520.0);
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(w, theme::space::SM), egui::Sense::hover());
    ui.painter().rect_filled(rect, rect.height() / 2.0, t.separator);
    let (from, to) = match fraction {
        Some(f) => (0.0, f.clamp(0.0, 1.0)),
        None => {
            let x = (ui.input(|i| i.time) * 0.6).fract() as f32;
            ((x - 0.25).max(0.0), x)
        }
    };
    let fill = egui::Rect::from_x_y_ranges(rect.left() + rect.width() * from..=rect.left() + rect.width() * to, rect.y_range());
    ui.painter().rect_filled(fill, rect.height() / 2.0, t.accent);
    let label = match fraction {
        Some(f) => format!("{name}: {:.0}%", f.clamp(0.0, 1.0) * 100.0),
        None => name.to_string(),
    };
    resp.widget_info(|| egui::WidgetInfo::labeled(egui::Role::ProgressIndicator, true, &label));
    if let Some(f) = fraction {
        ui.ctx().accesskit_node_builder(resp.id, |n| {
            n.set_min_numeric_value(0.0);
            n.set_max_numeric_value(100.0);
            n.set_numeric_value(f64::from(f.clamp(0.0, 1.0)) * 100.0);
        });
    }
    widgets::animate(ui, std::time::Duration::from_millis(100));
}

/// The line that says what just happened. A polite live region, so it is read when it changes
/// even though the keyboard focus is elsewhere.
fn announce(ui: &mut Ui, line: &str) {
    if line.is_empty() {
        return;
    }
    let t = Tokens::get(ui.ctx());
    let shown = ui.add(egui::Label::new(RichText::new(line).color(t.text_dim).size(theme::SMALL)).wrap());
    shown.ctx.accesskit_node_builder(shown.id, |n| n.set_live(egui::accesskit::Live::Polite));
}

fn caption(ui: &mut Ui, line: String) {
    let t = Tokens::get(ui.ctx());
    ui.add(egui::Label::new(RichText::new(line).color(t.text_dim).size(theme::CAPTION)).wrap());
}

/// "About 120 MB to download · 300 MB on disk", or that it is installed.
fn profile_sizes(p: &ProfileRow) -> String {
    if p.installed {
        tr("Installed")
    } else {
        trf("Download {download} · {disk} on disk", &[("download", &size_words(p.to_download_bytes)), ("disk", &size_words(p.installed_bytes))])
    }
}

/// The install panel: the profiles, the terms, Install; the progress while it runs; and the result.
/// Returns true when "Skip for now" was pressed (first run only).
pub fn panel(app: &mut CraftApp, ui: &mut Ui, place: Place) -> bool {
    let t = Tokens::get(ui.ctx());
    if app.engine_install.catalog.is_none() && !app.engine_install.loading && app.engine_install.catalog_error.is_none() {
        app.load_engine_catalog();
    }
    let mut skip = false;
    let running = app.engine_install.running();
    let Some(catalog) = app.engine_install.catalog.clone() else {
        if let Some(e) = app.engine_install.catalog_error.clone() {
            ui.label(RichText::new(e).color(t.danger));
            if widgets::secondary(ui, Some("refresh-cw"), "Try again").clicked() {
                app.engine_install.catalog_error = None;
                app.load_engine_catalog();
            }
        } else {
            ui.horizontal(|ui| {
                ui.add(widgets::Spinner::new().color(t.accent));
                ui.label(RichText::new(tr("Looking at what can be installed…")).color(t.text_dim));
            });
        }
        if place == Place::FirstRun {
            skip = widgets::link(ui, "Skip for now").clicked();
        }
        return skip;
    };

    if running {
        progress_view(app, ui, &catalog);
        ui.add_space(theme::space::MD);
    }

    // The first run, after an install: what happened, not the question again.
    if place == Place::FirstRun && app.engine_install.showing_results() {
        announce(ui, &app.engine_install.announcement.clone());
        results_view(app, ui, &catalog);
        ui.add_space(theme::space::SM);
        for p in catalog.profiles.iter().filter(|p| p.installed && !p.engines.is_empty()) {
            let title = if p.id == ALL_PROFILE { tr("All") } else { tr(&p.title) };
            ui.horizontal_wrapped(|ui| {
                icons::show(ui, "check", theme::icon::SM, t.success);
                ui.label(RichText::new(format!("{title}: {}", tr("Installed"))).color(t.text_dim).size(theme::SMALL));
            });
        }
        let more = catalog.profiles.iter().any(|p| !p.installed && !p.engines.is_empty());
        ui.horizontal_wrapped(|ui| {
            if more && widgets::secondary(ui, Some("download"), "Choose more engines").clicked() {
                app.engine_install.choosing = true;
            }
            if app.engine_install.skip_allowed() && widgets::secondary(ui, None, "Skip for now").clicked() {
                skip = true;
            }
        });
        return skip;
    }

    // The profiles.
    let before = app.engine_install.picked.clone();
    ui.add_enabled_ui(!running, |ui| {
        for p in catalog.profiles.iter().filter(|p| !p.engines.is_empty()) {
            let mut on = app.engine_install.picked.contains(&p.id) && !p.installed;
            widgets::panel(&t).show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.add_enabled_ui(!p.installed, |ui| {
                    let title = if p.id == ALL_PROFILE { tr("All") } else { tr(&p.title) };
                    if widgets::toggle(ui, &mut on, &title).changed() {
                        if on {
                            app.engine_install.picked.insert(p.id.clone());
                        } else {
                            app.engine_install.picked.remove(&p.id);
                        }
                    }
                });
                ui.add(egui::Label::new(RichText::new(tr(&p.summary)).color(t.text_dim).size(theme::SMALL)).wrap());
                let sizes = profile_sizes(p);
                ui.horizontal_wrapped(|ui| {
                    if p.installed {
                        icons::show(ui, "check", theme::icon::SM, t.success);
                    }
                    ui.label(RichText::new(sizes).color(t.text_faint).size(theme::CAPTION));
                });
            });
            ui.add_space(theme::space::XS);
        }
    });
    // "All" and the others agree with each other.
    let after = app.engine_install.picked.clone();
    if after != before {
        let every: Vec<String> =
            catalog.profiles.iter().filter(|p| !p.installed && p.id != ALL_PROFILE && !p.engines.is_empty()).map(|p| p.id.clone()).collect();
        let picked = &mut app.engine_install.picked;
        if after.contains(ALL_PROFILE) && !before.contains(ALL_PROFILE) {
            picked.extend(every);
        } else if !after.contains(ALL_PROFILE) && before.contains(ALL_PROFILE) {
            picked.clear();
        } else if every.iter().all(|id| picked.contains(id)) {
            picked.insert(ALL_PROFILE.to_string());
        } else {
            picked.remove(ALL_PROFILE);
        }
    }

    let selection = app.engine_install.selection();
    terms_block(app, ui, &catalog, &selection, running);
    ui.add_space(theme::space::SM);

    let download = catalog.to_download(&selection);
    // Everything picked is installed already: nothing for Install to do (Reinstall is per engine).
    let all_there = !selection.is_empty() && selection.iter().all(|id| catalog.engine(id).is_some_and(|e| e.installed));
    if all_there {
        caption(ui, tr("Everything selected is already installed."));
    } else if !selection.is_empty() {
        caption(ui, trf("Engines selected: {n} · about {download} to download", &[("n", &selection.len().to_string()), ("download", &size_words(download))]));
    }
    ui.horizontal_wrapped(|ui| {
        let label = if download > 0 { trf("Install ({download})", &[("download", &size_words(download))]) } else { tr("Install") };
        let button =
            ui.add(widgets::Button::new(widgets::ButtonKind::Primary, &label).icon(Some("download")).enabled(!running && !selection.is_empty() && !all_there));
        widgets::named(button.clone(), "Install");
        if button.clicked() {
            app.install_engines(selection.clone(), false);
        }
        if place == Place::FirstRun && app.engine_install.skip_allowed() && widgets::secondary(ui, None, "Skip for now").clicked() {
            skip = true;
        }
    });

    announce(ui, &app.engine_install.announcement.clone());
    results_view(app, ui, &catalog);
    skip
}

/// Overall bar, the engine and phase it is on, each engine's state, and Cancel.
fn progress_view(app: &mut CraftApp, ui: &mut Ui, catalog: &CatalogView) {
    let t = Tokens::get(ui.ctx());
    let (fraction, step) = current_step(app).map_or((None, None), |(f, _, s)| (f, s));
    let current = step.as_ref().map(|s| s.engine.clone());
    // An engine the installer added (the Java an engine runs on, first) joins the list when it
    // starts, so it is listed and then shows as finished.
    if let (Some(c), Some(run)) = (&current, app.engine_install.run.as_mut())
        && !run.engines.contains(c)
    {
        run.engines.insert(0, c.clone());
    }
    let Some(run) = app.engine_install.run.clone() else { return };
    widgets::panel(&t).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.label(theme::heading(tr("Installing engines"), theme::BODY));
        let line = match &step {
            Some(s) => trf("{engine}: {phase}", &[("engine", &catalog.name_of(&s.engine)), ("phase", &phase_words(&s.verb))]),
            None => tr("Starting…"),
        };
        bar(ui, fraction, &tr("Installing engines"));
        ui.label(RichText::new(line).color(t.text_dim).size(theme::SMALL));
        ui.add_space(theme::space::XS);
        let position = current.as_ref().and_then(|c| run.engines.iter().position(|e| e == c));
        for (i, id) in run.engines.iter().enumerate() {
            let (icon, color, state) = match position {
                Some(p) if i < p => ("check", t.success, tr("Finished")),
                Some(p) if i == p => ("download", t.accent_ink, tr("In progress")),
                _ => ("circle-dashed", t.text_faint, tr("Waiting")),
            };
            ui.horizontal(|ui| {
                icons::show(ui, icon, theme::icon::SM, color);
                let name = catalog.name_of(id);
                let r = ui.label(RichText::new(&name).size(theme::SMALL));
                ui.label(RichText::new(state.clone()).color(t.text_faint).size(theme::CAPTION));
                // The state is part of the row's name, so it is read with it.
                r.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Label, true, format!("{name}: {state}")));
            });
        }
        ui.add_space(theme::space::SM);
        let cancel = widgets::secondary(ui, Some("x"), "Cancel");
        // The Install button the keyboard was on is disabled now: focus goes to what can be pressed.
        if std::mem::take(&mut app.engine_install.focus_cancel) {
            cancel.request_focus();
            // Started from further down (an engine in Settings): the progress comes into view
            // where it is drawn, instead of the page moving under the pointer unseen.
            cancel.scroll_to_me(Some(egui::Align::Center));
        }
        if cancel.clicked() {
            app.cancel_engine_install();
        }
    });
}

/// Terms that apply to what is selected: their name, a link and the box to tick.
fn terms_block(app: &mut CraftApp, ui: &mut Ui, catalog: &CatalogView, selection: &[String], running: bool) {
    let t = Tokens::get(ui.ctx());
    let terms = catalog.terms_of(selection);
    for terms in terms {
        widgets::panel(&t).show(ui, |ui| {
            ui.set_width(ui.available_width());
            let who: Vec<String> =
                selection.iter().filter(|id| catalog.engine(id).and_then(|e| e.terms.as_ref()) == Some(&terms)).map(|id| catalog.name_of(id)).collect();
            ui.add(
                egui::Label::new(
                    RichText::new(trf("{engines} is used under {terms}.", &[("engines", &who.join(", ")), ("terms", &tr(&terms.name))]))
                        .color(t.text)
                        .size(theme::SMALL),
                )
                .wrap(),
            );
            if widgets::link(ui, "Read the terms").on_hover_text(&terms.url).clicked() {
                ui.ctx().open_url(egui::OpenUrl::new_tab(&terms.url));
            }
            ui.label(RichText::new(&terms.url).color(t.text_faint).size(theme::CAPTION));
            let mut yes = app.engine_install.accepted;
            ui.add_enabled_ui(!running, |ui| {
                if widgets::toggle(ui, &mut yes, &trf("I have read and accept {terms}", &[("terms", &tr(&terms.name))])).changed() {
                    app.engine_install.accepted = yes;
                }
            });
            if !app.engine_install.accepted {
                caption(ui, tr("Without this, it is skipped and everything else is still installed."));
            }
        });
        ui.add_space(theme::space::XS);
    }
}

/// What the last install did, engine by engine, with Retry for those that didn't work.
fn results_view(app: &mut CraftApp, ui: &mut Ui, catalog: &CatalogView) {
    let t = Tokens::get(ui.ctx());
    let Some(last) = app.engine_install.last.clone() else { return };
    ui.add_space(theme::space::SM);
    if let Some(e) = &last.error {
        ui.add(egui::Label::new(RichText::new(e).color(t.danger).size(theme::SMALL)).wrap());
    }
    let skipped = app.engine_install.skipped.clone();
    let running = app.engine_install.running();
    let mut retry: Option<String> = None;
    for row in &last.rows {
        let (icon, color) = match row.status {
            s if s.ready() => ("check", t.success),
            RowStatus::TermsNotAccepted => ("circle-dashed", t.warning),
            _ => ("triangle-alert", t.danger),
        };
        let name = catalog.name_of(&row.engine);
        ui.horizontal_wrapped(|ui| {
            icons::show(ui, icon, theme::icon::SM, color);
            let words = format!("{name}: {}", row.status.words());
            ui.label(RichText::new(words).size(theme::SMALL));
            if row.status.retryable() {
                ui.add_enabled_ui(!running, |ui| {
                    let r = widgets::secondary(ui, Some("refresh-cw"), "Retry");
                    let r = widgets::named(r, &trf("Retry {engine}", &[("engine", &name)]));
                    if r.clicked() {
                        retry = Some(row.engine.clone());
                    }
                });
            }
        });
        if let Some(m) = row.message.as_ref().filter(|_| !row.status.ready()) {
            ui.add(egui::Label::new(RichText::new(tr(m)).color(t.text_faint).size(theme::CAPTION)).wrap());
        }
    }
    // Engines the request left out before it started.
    for id in skipped.iter().filter(|id| last.row(id).is_none()) {
        ui.horizontal_wrapped(|ui| {
            icons::show(ui, "circle-dashed", theme::icon::SM, t.warning);
            ui.label(RichText::new(format!("{}: {}", catalog.name_of(id), RowStatus::TermsNotAccepted.words())).size(theme::SMALL));
        });
    }
    if let Some(id) = retry {
        app.retry_engine(id);
    }
}

/// Settings → Engines: the profiles and every engine with its size and licence.
pub fn settings_panel(app: &mut CraftApp, ui: &mut Ui) {
    let t = Tokens::get(ui.ctx());
    widgets::caption(ui, "Install engines");
    ui.label(
        RichText::new(tr(
            "Craft Anything can download the engines it uses into its own folder. Each download is checked against its publisher's checksum first.",
        ))
        .color(t.text_faint)
        .size(theme::CAPTION),
    );
    ui.add_space(theme::space::SM);
    panel(app, ui, Place::Settings);
    let Some(catalog) = app.engine_install.catalog.clone() else { return };
    ui.add_space(theme::space::MD);
    widgets::caption(ui, "Engines one by one");
    ui.add_space(theme::space::XS);
    let running = app.engine_install.running();
    let mut install: Option<(String, bool)> = None;
    for e in &catalog.engines {
        widgets::panel(&t).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new(tr(&e.name)).font(theme::semibold(theme::SMALL)));
                if e.installed {
                    widgets::pill(ui, "Installed", t.on_accent, t.accent);
                }
            });
            ui.add(egui::Label::new(RichText::new(tr(&e.needed_for)).color(t.text_dim).size(theme::CAPTION)).wrap());
            let mut facts: Vec<String> = Vec::new();
            facts.extend(e.version.clone());
            facts.extend(e.licence.as_ref().map(|l| trf("Licence: {licence}", &[("licence", l)])));
            facts.push(trf("Download {download} · {disk} on disk", &[("download", &size_words(e.download_bytes)), ("disk", &size_words(e.installed_bytes))]));
            ui.add(egui::Label::new(RichText::new(facts.join(" · ")).color(t.text_faint).size(theme::CAPTION)).wrap());
            // The installer brings Java along for an engine that runs on it when none is found.
            if !e.installed && matches!(e.id.as_str(), "jadx" | "apktool" | "vineflower") && catalog.engine("java").is_some_and(|j| !j.installed) {
                ui.add(
                    egui::Label::new(RichText::new(tr("If no Java is found, the Java runtime is installed with it.")).color(t.text_faint).size(theme::CAPTION))
                        .wrap(),
                );
            }
            let needs_terms = e.terms.is_some() && !app.engine_install.accepted;
            if let Some(terms) = &e.terms {
                let mut yes = app.engine_install.accepted;
                ui.add_enabled_ui(!running, |ui| {
                    if widgets::toggle(ui, &mut yes, &trf("I have read and accept {terms}", &[("terms", &tr(&terms.name))])).changed() {
                        app.engine_install.accepted = yes;
                    }
                });
                if widgets::caption_link(ui, "Read the terms").on_hover_text(&terms.url).clicked() {
                    ui.ctx().open_url(egui::OpenUrl::new_tab(&terms.url));
                }
            }
            let label = if e.installed { "Reinstall" } else { "Install" };
            ui.add_enabled_ui(!running && !needs_terms, |ui| {
                let r = widgets::secondary(ui, Some("download"), label);
                let r = widgets::named(r, &trf(if e.installed { "Reinstall {engine}" } else { "Install {engine}" }, &[("engine", &tr(&e.name))]));
                if r.clicked() {
                    install = Some((e.id.clone(), e.installed));
                }
            });
        });
        ui.add_space(theme::space::XS);
    }
    if let Some((id, force)) = install {
        app.install_engines(vec![id], force);
    }
}

/// The dialog that offers to install the engine a tool needs, installs it, and runs the tool again.
pub fn offer_modal(app: &mut CraftApp, ui: &mut Ui, close: &mut bool) {
    let t = Tokens::get(ui.ctx());
    let Some(offer) = app.engine_install.offer.clone() else {
        *close = true;
        return;
    };
    if app.engine_install.catalog.is_none() && !app.engine_install.loading && app.engine_install.catalog_error.is_none() {
        app.load_engine_catalog();
    }
    let catalog = app.engine_install.catalog.clone().unwrap_or_default();
    let name = catalog.name_of(&offer.engine);
    let running = app.engine_install.running();
    ui.label(theme::heading(trf("Install {engine}?", &[("engine", &name)]), theme::SECTION));
    ui.add_space(theme::space::SM);
    let line = match catalog.engine(&offer.engine) {
        Some(e) => {
            let size = if e.installed { tr("already downloaded") } else { size_words(e.download_bytes) };
            let licence = e.licence.clone().unwrap_or_else(|| tr("licence in its folder"));
            trf("This uses {engine} ({size}, {licence}). Install now?", &[("engine", &name), ("size", &size), ("licence", &licence)])
        }
        None => trf("This uses {engine}. Install now?", &[("engine", &name)]),
    };
    ui.add(egui::Label::new(RichText::new(line).size(theme::BODY).line_height(Some(theme::leading(theme::BODY)))).wrap());
    ui.add_space(theme::space::SM);
    if let Some(e) = catalog.engine(&offer.engine) {
        ui.add(egui::Label::new(RichText::new(tr(&e.needed_for)).color(t.text_dim).size(theme::SMALL)).wrap());
    }
    ui.add_space(theme::space::MD);
    let ids = vec![offer.engine.clone()];
    terms_block(app, ui, &catalog, &ids, running);
    if running {
        progress_view(app, ui, &catalog);
    }
    announce(ui, &app.engine_install.announcement.clone());
    results_view(app, ui, &catalog);
    ui.add_space(theme::space::MD);
    ui.horizontal(|ui| {
        let accepted = app.engine_install.accepted || catalog.engine(&offer.engine).is_none_or(|e| e.terms.is_none());
        let again = app.engine_install.last.is_some();
        let label = if again { "Try again" } else { "Install now" };
        if !running && widgets::primary_icon(ui, Some("download"), label, accepted).clicked() {
            app.install_engines(ids.clone(), false);
        }
        if !running && widgets::secondary(ui, None, if again { "Close" } else { "Not now" }).clicked() {
            app.engine_install.offer = None;
            *close = true;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use craft_anything_engine::Mode;
    use egui_kittest::Harness;
    use egui_kittest::kittest::{NodeT, Queryable};

    fn catalog_json() -> Value {
        json!({
            "engines": [
                {"id": "java", "name": "Java runtime", "needed_for": "Ghidra", "installable": true, "installed": false, "version": "21", "licence": "GPL-2.0 with Classpath exception", "download_bytes": 200_000_000u64, "installed_bytes": 400_000_000u64, "terms": null},
                {"id": "adb", "name": "Android platform tools (adb)", "needed_for": "Android", "installable": true, "installed": false, "version": "35", "licence": "Apache-2.0", "download_bytes": 8_000_000u64, "installed_bytes": 20_000_000u64,
                 "terms": {"id": "android-sdk", "name": "Android SDK terms", "url": "https://developer.android.com/studio/terms"}},
                {"id": "jadx", "name": "jadx", "needed_for": "Android", "installable": true, "installed": false, "version": "1", "licence": "Apache-2.0", "download_bytes": 30_000_000u64, "installed_bytes": 60_000_000u64, "terms": null}
            ],
            "profiles": [
                {"id": "essential", "title": "Essentials", "summary": "What most people need.", "engines": ["java"], "unavailable": [], "download_bytes": 200_000_000u64, "installed_bytes": 400_000_000u64, "to_download_bytes": 200_000_000u64, "terms": [], "installed": false},
                {"id": "android", "title": "Android", "summary": "Look inside phone apps.", "engines": ["adb", "jadx"], "unavailable": [], "download_bytes": 38_000_000u64, "installed_bytes": 80_000_000u64, "to_download_bytes": 38_000_000u64, "terms": [], "installed": false},
                {"id": "all", "title": "Everything", "summary": "Every engine.", "engines": ["java", "adb", "jadx"], "unavailable": [], "download_bytes": 238_000_000u64, "installed_bytes": 480_000_000u64, "to_download_bytes": 238_000_000u64, "terms": [], "installed": false}
            ]
        })
    }

    fn app_with_catalog() -> CraftApp {
        let mut app = crate::demo::app(crate::demo::engine(Mode::Beginner, true));
        app.engine_catalog_loaded(Ok(catalog_json()));
        app
    }

    fn panel_harness(app: CraftApp, place: Place) -> Harness<'static, CraftApp> {
        let mut ready = false;
        Harness::builder().with_size(egui::vec2(900.0, 1100.0)).build_ui_state(
            move |ui, app: &mut CraftApp| {
                if !ready {
                    CraftApp::setup_context(ui.ctx());
                    ready = true;
                    return;
                }
                egui::ScrollArea::vertical().show(ui, |ui| {
                    panel(app, ui, place);
                });
            },
            app,
        )
    }

    #[test]
    fn the_panel_lists_profiles_with_their_sizes() {
        let mut h = panel_harness(app_with_catalog(), Place::FirstRun);
        h.run_steps(3);
        h.get_by_label("Essentials");
        h.get_by_label("Android");
        h.get_by_label("All");
        // Each profile says what it downloads and what it takes on disk.
        assert!(h.query_all_by_label_contains(&size_words(200_000_000)).count() >= 1);
        assert!(h.query_all_by_label_contains(&size_words(400_000_000)).count() >= 1);
        h.get_by_label("Skip for now");
    }

    #[test]
    fn adb_is_left_out_until_its_terms_are_accepted() {
        let mut h = panel_harness(app_with_catalog(), Place::FirstRun);
        h.run_steps(3);
        // Nothing with terms is selected: no terms are asked for.
        assert!(h.query_by_label_contains("Android SDK terms").is_none());
        h.get_by_label("Android").click();
        h.run_steps(3);
        h.get_by_label_contains("is used under Android SDK terms");
        // The terms: its name, a link, and a box that starts unticked.
        h.get_by_label("Read the terms");
        let box_label = "I have read and accept Android SDK terms";
        assert!(!h.get_by_label(box_label).accesskit_node().is_disabled());
        assert!(!h.state().engine_install.accepted);
        // Without the tick the engine isn't part of the request, so the rest goes ahead.
        let selection = h.state().engine_install.selection();
        assert!(selection.contains(&"adb".to_string()) && selection.contains(&"jadx".to_string()));
        let gated: Vec<String> = {
            let app = h.state();
            let c = app.engine_install.catalog.as_ref().unwrap();
            selection.iter().filter(|id| c.engine(id).is_some_and(|e| e.terms.is_some())).cloned().collect()
        };
        assert_eq!(gated, vec!["adb".to_string()]);
        // Install with the box unticked leaves adb out and downloads nothing for it. (Only adb is
        // asked for here, so the test starts no download.)
        h.state_mut().install_engines(vec!["adb".to_string()], false);
        assert_eq!(h.state().engine_install.skipped, vec!["adb".to_string()]);
        assert!(!h.state().engine_install.running(), "nothing is left to install, so no worker starts");
    }

    #[test]
    fn the_terms_box_is_a_checkbox_that_can_be_ticked_by_keyboard() {
        let mut h = panel_harness(app_with_catalog(), Place::FirstRun);
        h.run_steps(3);
        h.get_by_label("Android").click();
        h.run_steps(3);
        let node = h.get_by_label("I have read and accept Android SDK terms");
        assert_eq!(node.accesskit_node().role(), egui::accesskit::Role::CheckBox);
        node.focus();
        h.run_steps(1);
        h.key_press(egui::Key::Space);
        h.run_steps(3);
        assert!(h.state().engine_install.accepted);
    }

    #[test]
    fn a_result_is_announced_in_a_live_region_and_failures_can_be_retried() {
        let mut app = app_with_catalog();
        app.finish_install(Outcome {
            rows: vec![
                Row { engine: "jadx".into(), status: RowStatus::Installed, message: None },
                Row { engine: "java".into(), status: RowStatus::Failed, message: Some("The download broke off.".into()) },
            ],
            ..Outcome::default()
        });
        let mut h = panel_harness(app, Place::Settings);
        h.run_steps(3);
        h.get_by_label("Retry Java runtime");
        h.get_by_label_contains("Java runtime: Failed");
        let live = h.get_by_label_contains("Some engines weren't installed");
        assert_eq!(live.accesskit_node().live(), egui::accesskit::Live::Polite);
    }

    #[test]
    fn a_missing_engine_offers_the_install_and_remembers_what_to_run_again() {
        let mut app = app_with_catalog();
        let error = ToolError::new(ErrorCode::EngineMissing, "adb isn't installed.").with_details(json!({"engine": "jadx", "tool": "android_decompile"}));
        let offered =
            app.offer_install_for(&error, || Rerun::Tool { tool: "android_decompile".into(), params: json!({}), route: Route::Silent, detach: false });
        assert!(offered);
        assert_eq!(app.state.modal, Some(Modal::InstallEngines));
        // Not for Ghidra (it has its own dialog), for an unknown engine, or for another error.
        let ghidra = ToolError::new(ErrorCode::EngineMissing, "x").with_details(json!({"engine": "ghidra"}));
        assert!(!app.offer_install_for(&ghidra, || Rerun::Acted { tool: "settings_show", params: json!({}) }));
        let other = ToolError::new(ErrorCode::ProgramFailed, "x").with_details(json!({"engine": "jadx"}));
        assert!(!app.offer_install_for(&other, || Rerun::Acted { tool: "settings_show", params: json!({}) }));

        let mut ready = false;
        let mut h = Harness::builder().with_size(egui::vec2(700.0, 800.0)).build_ui_state(
            move |ui, app: &mut CraftApp| {
                if !ready {
                    CraftApp::setup_context(ui.ctx());
                    ready = true;
                    return;
                }
                let mut close = false;
                offer_modal(app, ui, &mut close);
            },
            app,
        );
        h.run_steps(3);
        h.get_by_label_contains("This uses jadx (");
        h.get_by_label_contains("Apache-2.0");
        h.get_by_label("Install now");
        h.get_by_label("Not now");
    }

    #[test]
    fn a_tool_that_failed_for_a_missing_engine_offers_the_install_then_runs_again() {
        let mut app = app_with_catalog();
        let error = ToolError::new(ErrorCode::EngineMissing, "jadx isn't installed.").with_details(json!({"engine": "jadx", "tool": "settings_show"}));
        app.tool_done("settings_show".into(), json!({}), Route::Silent, Err(error), false);
        assert_eq!(app.state.modal, Some(Modal::InstallEngines), "the failure opens the offer");
        assert_eq!(app.engine_install.offer.as_ref().map(|o| o.engine.as_str()), Some("jadx"));
        // The install failed: the offer stays, so it can be tried again, and the tool is not run.
        let before = app.jobs.list.len();
        app.finish_install(Outcome { rows: vec![Row { engine: "jadx".into(), status: RowStatus::Failed, message: None }], ..Outcome::default() });
        assert!(app.engine_install.offer.is_some() && app.state.modal == Some(Modal::InstallEngines));
        assert_eq!(app.jobs.list.len(), before);
        // The install worked: the dialog closes and the tool runs again.
        app.finish_install(Outcome { rows: vec![Row { engine: "jadx".into(), status: RowStatus::Installed, message: None }], ..Outcome::default() });
        assert!(app.engine_install.offer.is_none() && app.state.modal.is_none());
        assert!(app.jobs.list.len() > before, "the waiting tool was started again");
    }

    #[test]
    fn the_offer_for_adb_needs_the_terms_before_install_now_works() {
        let mut app = app_with_catalog();
        let error = ToolError::new(ErrorCode::EngineMissing, "adb isn't installed.").with_details(json!({"engine": "adb"}));
        assert!(app.offer_install_for(&error, || Rerun::Tool { tool: "adb_devices_list".into(), params: json!({}), route: Route::Silent, detach: false }));
        let mut ready = false;
        let mut h = Harness::builder().with_size(egui::vec2(700.0, 900.0)).build_ui_state(
            move |ui, app: &mut CraftApp| {
                if !ready {
                    CraftApp::setup_context(ui.ctx());
                    ready = true;
                    return;
                }
                let mut close = false;
                offer_modal(app, ui, &mut close);
            },
            app,
        );
        h.run_steps(3);
        h.get_by_label("Read the terms");
        assert!(h.get_by_label("Install now").accesskit_node().is_disabled(), "adb is not downloaded before the terms are accepted");
        h.get_by_label("I have read and accept Android SDK terms").click();
        h.run_steps(3);
        assert!(!h.get_by_label("Install now").accesskit_node().is_disabled());
    }

    fn engines_step(app: CraftApp) -> Harness<'static, CraftApp> {
        let mut app = app;
        app.state.first_run = crate::state::FirstRunStep::Engines;
        let mut ready = false;
        Harness::builder().with_size(egui::vec2(900.0, 900.0)).build_ui_state(
            move |ui, app: &mut CraftApp| {
                if !ready {
                    CraftApp::setup_context(ui.ctx());
                    ready = true;
                    return;
                }
                crate::first_run::show(app, ui);
            },
            app,
        )
    }

    fn running(app: &mut CraftApp) {
        app.engine_install.run = Some(Run { job: u64::MAX, engines: vec!["java".into()] });
        app.engine_install.focus_cancel = true;
    }

    #[test]
    fn continue_waits_while_an_install_from_this_step_runs() {
        let mut app = app_with_catalog();
        running(&mut app);
        let mut h = engines_step(app);
        h.run_steps(3);
        assert!(h.get_by_label("Continue").accesskit_node().is_disabled());
        assert!(h.query_by_label("Skip for now").is_none(), "Skip is for before an install starts");
        h.get_by_label("Cancel");
        // Keyboard focus is on something that can be pressed, never on the disabled button.
        assert!(!h.get_by_label("Continue").accesskit_node().is_focused());
        assert!(h.get_by_label("Cancel").accesskit_node().is_focused(), "the install's Cancel takes the focus");
        // The install ends, with a failure: Continue works again.
        h.state_mut().engine_install.run = None;
        h.state_mut().finish_install(Outcome { rows: vec![Row { engine: "java".into(), status: RowStatus::Failed, message: None }], ..Outcome::default() });
        h.run_steps(3);
        assert!(!h.get_by_label("Continue").accesskit_node().is_disabled());
        h.get_by_label("Continue").click();
        h.run_steps(3);
        assert_eq!(h.state().state.first_run, crate::state::FirstRunStep::Done);
    }

    #[test]
    fn install_is_off_when_everything_selected_is_already_installed() {
        let mut app = app_with_catalog();
        let mut c = catalog_json();
        c["engines"][0]["installed"] = json!(true);
        app.engine_catalog_loaded(Ok(c));
        app.engine_install.picked = ["essential".to_string()].into_iter().collect();
        let mut h = engines_step(app);
        h.run_steps(3);
        h.get_by_label("Everything selected is already installed.");
        assert!(h.get_by_label("Install").accesskit_node().is_disabled());
    }

    #[test]
    fn a_retry_keeps_the_other_engines_that_did_not_install_and_replaces_the_old_message() {
        let mut app = app_with_catalog();
        let failed = |id: &str| Row { engine: id.into(), status: RowStatus::Failed, message: None };
        app.finish_install(Outcome { rows: vec![failed("jadx"), failed("apktool")], ..Outcome::default() });
        let first = app.state.toasts.last().map(|(t, _)| t.clone()).unwrap();
        // Retry jadx: apktool, which also failed, stays in the results.
        app.engine_install.kept = vec![failed("apktool")];
        app.finish_install(Outcome { rows: vec![Row { engine: "jadx".into(), status: RowStatus::Installed, message: None }], ..Outcome::default() });
        let last = app.engine_install.last.clone().unwrap();
        assert!(last.row("jadx").is_some_and(|r| r.status.ready()) && last.row("apktool").is_some_and(|r| !r.status.ready()), "{last:?}");
        assert!(!app.state.toasts.iter().any(|(t, _)| *t == first), "the first install's message is taken down");
    }

    #[test]
    fn a_cancelled_install_can_be_skipped_but_a_finished_one_shows_results() {
        let mut app = app_with_catalog();
        app.finish_install(Outcome { cancelled: true, error: Some("cancelled".into()), ..Outcome::default() });
        let mut h = engines_step(app);
        h.run_steps(3);
        h.get_by_label("Skip for now");
        assert!(!h.get_by_label("Continue").accesskit_node().is_disabled());
    }

    #[test]
    fn after_an_install_the_step_shows_results_not_the_question_also_after_back() {
        let mut app = app_with_catalog();
        running(&mut app);
        app.engine_install.run = None;
        app.finish_install(Outcome {
            rows: vec![
                Row { engine: "java".into(), status: RowStatus::Installed, message: None },
                Row { engine: "jadx".into(), status: RowStatus::Failed, message: Some("The download broke off.".into()) },
            ],
            ..Outcome::default()
        });
        let mut h = engines_step(app);
        h.run_steps(3);
        assert!(h.query_by_label("Add engines now?").is_none() && h.query_by_label("Install").is_none(), "the question is not asked again");
        h.get_by_label("Here is what happened");
        h.get_by_label_contains("Java runtime: Installed");
        h.get_by_label("Retry jadx");
        assert!(h.query_by_label("Skip for now").is_none(), "an install ran, so there is nothing to skip");
        // The profile whose engines are all installed shows as installed.
        h.get_by_label("Essentials: Installed");
        assert!(!h.get_by_label("Continue").accesskit_node().is_disabled());
        // Back and forward again: the results stand.
        h.state_mut().state.first_run = crate::state::FirstRunStep::Purpose;
        h.run_steps(3);
        h.state_mut().state.first_run = crate::state::FirstRunStep::Engines;
        h.run_steps(3);
        h.get_by_label("Here is what happened");
        h.get_by_label("Retry jadx");
        // The person can still ask for more.
        h.get_by_label("Choose more engines").click();
        h.run_steps(3);
        h.get_by_label("Add engines now?");
    }

    #[test]
    fn a_catalog_asked_for_during_an_earlier_ask_is_asked_again() {
        let mut app = app_with_catalog();
        app.headless = false;
        app.engine_install.loading = true;
        app.load_engine_catalog();
        assert!(app.engine_install.reload_again, "an install ended while the list was being read: it is read again");
        app.headless = true;
    }

    #[test]
    fn progress_lines_keep_the_file_and_sizes() {
        let line = craft_anything_engine::tools::setup_tools::install_progress_message("jadx", 1, 5, "downloading", "jadx.zip: 3 of 40 MB");
        let words = progress_words(&line);
        assert!(words.contains("(2/5)") && words.contains("jadx.zip: 3 of 40 MB"), "{words}");
        assert_eq!(progress_words("Looking for engines"), "Looking for engines");
    }

    #[test]
    fn outcomes_are_read_from_a_value_and_from_an_error() {
        let ok = Ok(ToolOutput::Value(json!({"ok": true, "results": [{"engine": "jadx", "status": "installed"}]})));
        let o = Outcome::from_result(&ok);
        assert!(o.row("jadx").unwrap().status.ready() && o.problems() == 0);
        let err = Err(ToolError::new(ErrorCode::ProgramFailed, "1 of 2 engines were not installed").with_details(
            json!({"results": [{"engine": "jadx", "status": "installed"}, {"engine": "java", "status": "failed", "error": {"message": "no space"}}]}),
        ));
        let o = Outcome::from_result(&err);
        assert_eq!(o.problems(), 1);
        assert_eq!(o.row("java").unwrap().message.as_deref(), Some("no space"));
        let cancelled = Err(ToolError::cancelled());
        assert!(Outcome::from_result(&cancelled).cancelled);
    }
}
