//! The live request figures: the label in the title bar and the list it opens.

use crate::CraftApp;
use crate::i18n::{tr, trf};
use crate::state::Modal;
use crate::theme::{self, Tokens};
use crate::widgets;
use craft_anything_ai::requests::{self, Live, Progress};
use craft_anything_engine::ai_requests::{AiRequest, RequestResult, RequestType};
use egui::{Id, RichText, Sense, Ui, Vec2};
use std::time::{Duration, Instant};

const LABEL: &str = "request-label";
const FOCUS_LIST: &str = "request-list-takes-focus";
const FOCUS_LABEL: &str = "request-list-gives-focus-back";

pub(crate) fn label(app: &mut CraftApp, ui: &mut Ui, height: f32, scale: f32) {
    let live = requests::live(Instant::now());
    let Some(text) = words(&live, Instant::now()) else { return };
    announce(ui, &live);
    if !live.in_progress.is_empty() || live.rates.values().any(|n| *n > 0) {
        // The figures change with time, with nothing else to ask for a frame.
        ui.ctx().request_repaint_after(Duration::from_secs(1));
    }
    let resp = button(ui, &text, height, scale);
    if resp.clicked() {
        app.state.modal = Some(Modal::Requests);
        ui.data_mut(|d| {
            d.insert_temp(Id::unique(FOCUS_LIST), true);
            d.insert_temp(Id::unique(FOCUS_LABEL), true);
        });
    } else if app.state.modal.is_none() && ui.data_mut(|d| d.remove_temp::<bool>(Id::unique(FOCUS_LABEL))).is_some() {
        resp.request_focus();
    }
}

pub(crate) fn list(app: &mut CraftApp, ui: &mut Ui, close: &mut bool) {
    let t = Tokens::get(ui.ctx());
    let live = requests::live(Instant::now());
    ui.label(theme::heading(tr("AI requests"), theme::SECTION));
    ui.add_space(theme::space::XS);
    let scope = tr("Requests from this window to API backends. Other apps and other Craft Anything processes aren't included.");
    ui.add(wrapped(RichText::new(scope).color(t.text_dim)));
    ui.add_space(theme::space::SM);
    let done = widgets::primary(ui, "Close");
    if ui.data_mut(|d| d.remove_temp::<bool>(Id::unique(FOCUS_LIST))).is_some() {
        done.request_focus();
    }
    if done.gained_focus() {
        done.scroll_to_me(None);
    }
    if done.clicked() {
        *close = true;
    }
    ui.add_space(theme::space::MD);
    for (backend, rate) in &live.rates {
        let mut line = rate_words(backend, *rate);
        if let Some(limit) = app.backend_options.get(backend).and_then(|o| o.requests_per_minute).filter(|n| *n > 0) {
            let spacing = trf("request spacing: at most {n} per minute", &[("n", &limit.to_string())]);
            line = format!("{line} · {spacing}");
        }
        ui.label(line);
    }
    ui.separator();
    if live.finished.is_empty() {
        ui.label(tr("No request is finished yet."));
    }
    for request in &live.finished {
        let r = ui.add(wrapped(RichText::new(row(request))).sense(Sense::focusable_noninteractive()));
        widgets::focus_ring(ui, &r, r.rect);
        if r.gained_focus() {
            r.scroll_to_me(None);
        }
        ui.add_space(theme::space::SM);
    }
}

fn wrapped(text: RichText) -> egui::Label {
    egui::Label::new(text.size(theme::BODY).line_height(Some(theme::leading(theme::BODY)))).wrap()
}

/// The name to show for a backend: a connection test of a server not yet named has none.
fn named(backend: &str) -> String {
    if backend.trim().is_empty() { tr("AI without a name") } else { backend.to_string() }
}

fn words(live: &Live, now: Instant) -> Option<String> {
    let backend = live.newest.as_deref()?;
    let rate = rate_words(backend, live.rates.get(backend).copied().unwrap_or(0));
    let Some(delay) = live.delay(now) else { return Some(rate) };
    let seconds = delay.seconds.to_string();
    let values = [("n", seconds.as_str())];
    let mut state = match delay.progress {
        Progress::Held => trf("held {n} s", &values),
        Progress::Retry { refused: true, .. } => trf("429, retry in {n} s", &values),
        Progress::Retry { refused: false, .. } => trf("retry in {n} s", &values),
        Progress::NoReply | Progress::Receiving => trf("no reply {n} s", &values),
    };
    if delay.backend != backend {
        state = format!("{}: {state}", named(&delay.backend));
    }
    Some(format!("{rate} · {state}"))
}

#[derive(Clone, Default)]
struct Announced {
    refusal: String,
    retry: String,
    text: String,
    /// Whether `text` holds the words of the coming retry.
    text_has_retry: bool,
}

impl Announced {
    fn update(&mut self, refusal: Option<String>, retry: Option<String>) {
        let retry_ended = retry.is_none() && !self.retry.is_empty();
        let new_refusal = refusal.filter(|r| *r != self.refusal);
        let new_retry = retry.filter(|r| *r != self.retry);
        let fresh: Vec<&str> = [new_refusal.as_deref(), new_retry.as_deref()].into_iter().flatten().collect();
        if !fresh.is_empty() {
            self.text = fresh.join(" ");
            self.text_has_retry = new_retry.is_some();
        }
        if let Some(r) = new_refusal {
            self.refusal = r;
        }
        if let Some(r) = new_retry {
            self.retry = r;
        }
        if retry_ended {
            // A refusal said in this same frame stays.
            if self.text_has_retry {
                self.text.clear();
                self.text_has_retry = false;
            }
            self.retry.clear();
        }
    }
}

/// Says a new refusal or coming retry once: the text holds nothing that changes each second, and an
/// older refusal doesn't come back when its retry starts.
fn announce(ui: &mut Ui, live: &Live) {
    let id = Id::unique("request-announcement");
    let mut said: Announced = ui.data(|d| d.get_temp(id)).unwrap_or_default();
    let refusal = live
        .finished
        .iter()
        .find(|r| r.result == RequestResult::RateLimited)
        .map(|r| trf("{backend}: new HTTP 429 refusal of the request sent at {time}", &[("backend", &named(&r.backend)), ("time", time_of(r))]));
    let coming = live.in_progress.iter().filter_map(|r| match r.progress {
        Progress::Retry { refused, .. } => Some((refused, &r.backend)),
        _ => None,
    });
    let retry = coming.min_by_key(|(refused, _)| !refused).map(|(refused, backend)| {
        let backend = named(backend);
        let values = [("backend", backend.as_str())];
        if refused {
            trf("{backend}: HTTP 429. Craft Anything will send the request again.", &values)
        } else {
            trf("{backend}: Craft Anything will send the request again.", &values)
        }
    });
    said.update(refusal, retry);
    let node = ui.interact(egui::Rect::from_min_size(ui.cursor().min, Vec2::ZERO), id, Sense::hover());
    node.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Label, true, &said.text));
    ui.ctx().accesskit_node_builder(node.id, |n| n.set_live(egui::accesskit::Live::Polite));
    ui.data_mut(|d| d.insert_temp(id, said));
}

fn time_of(r: &AiRequest) -> &str {
    r.started.split_once('T').map_or(r.started.as_str(), |(_, time)| time.trim_end_matches('Z'))
}

fn rate_words(backend: &str, rate: usize) -> String {
    trf("{backend} · {n} req/min", &[("backend", &named(backend)), ("n", &rate.to_string())])
}

fn row(r: &AiRequest) -> String {
    let time = time_of(r);
    let kind = match r.request_type {
        RequestType::ModelReply => tr("Model reply"),
        RequestType::Summary => tr("Summary"),
        RequestType::ModelList => tr("Model list"),
        RequestType::ContextSize => tr("Context size lookup"),
        RequestType::ConnectionTest => tr("Connection test"),
    };
    let mut head = [format!("{time} UTC"), named(&r.backend), r.model.clone(), kind].into_iter().filter(|part| !part.is_empty()).collect::<Vec<_>>();
    if r.retry {
        head.push(tr("retry"));
    }
    let seconds = |ms: u64| trf("{n} s", &[("n", &format!("{:.1}", Duration::from_millis(ms).as_secs_f64()))]);
    let known = |ms: Option<u64>| ms.map_or_else(|| tr("unknown"), seconds);
    let text = match r.first_text_ms {
        None if r.result == RequestResult::Success => tr("none"),
        ms => known(ms),
    };
    let times = trf(
        "Held {held} · first data {data} · first text {text} · total {total}",
        &[("held", &seconds(r.held_ms)), ("data", &known(r.first_data_ms)), ("text", &text), ("total", &seconds(r.total_ms))],
    );
    let result = match r.result {
        RequestResult::Success => tr("Success"),
        RequestResult::Stopped => tr("Stopped"),
        RequestResult::RateLimited => tr("HTTP 429: the service refused the request. The cause can be your request rate or high demand."),
        RequestResult::Failed => tr("Error"),
    };
    let result = match r.status.filter(|_| r.result != RequestResult::RateLimited) {
        Some(status) => trf("{result} (HTTP {status})", &[("result", &result), ("status", &status.to_string())]),
        None => result,
    };
    let tokens = |n: Option<u64>| n.map_or_else(|| tr("unknown"), |n| n.to_string());
    let used = trf("Tokens: {input} in, {output} out", &[("input", &tokens(r.input_tokens)), ("output", &tokens(r.output_tokens))]);
    let mut lines = vec![head.join(" · "), times, result, used];
    if let Some(secs) = r.retry_after_secs {
        lines.push(trf("Retry time from the service: {n} s", &[("n", &secs.to_string())]));
    }
    lines.join("\n")
}

fn button(ui: &mut Ui, text: &str, height: f32, scale: f32) -> egui::Response {
    let t = Tokens::get(ui.ctx());
    let size = theme::CAPTION * scale;
    let g = widgets::label_galley(ui, text, size, t.text_dim);
    let pill = widgets::pill_size(g.size(), size);
    let (rect, _) = ui.allocate_exact_size(Vec2::new(pill.x, height * scale), Sense::hover());
    // A fixed id: the list gives focus back to it, whatever else the bar shows.
    let resp = ui.interact(rect, Id::unique(LABEL), Sense::click());
    let shape = egui::Rect::from_center_size(rect.center(), pill);
    let hover = widgets::hover_t(ui, &resp);
    let fill = if resp.is_pointer_button_down_on() { t.pressed } else { theme::mix(t.raised, t.hover, hover) };
    ui.painter().rect_filled(shape, pill.y / 2.0, fill);
    ui.painter().galley_with_override_text_color(shape.center() - g.size() / 2.0, g, t.text_dim);
    widgets::focus_ring(ui, &resp, shape);
    resp.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Button, true, text));
    resp.on_hover_cursor(egui::CursorIcon::PointingHand)
}

#[cfg(test)]
mod tests {
    use super::{Announced, rate_words};

    #[test]
    fn a_test_of_a_server_with_no_name_yet_is_not_shown_as_blank() {
        assert!(!rate_words("", 1).starts_with(' '));
    }

    #[test]
    fn a_refusal_that_comes_with_a_new_retry_is_said_with_it() {
        let mut said = Announced::default();
        said.update(Some("refused".into()), Some("coming".into()));
        assert!(said.text.contains("refused") && said.text.contains("coming"), "{}", said.text);
    }

    #[test]
    fn the_retry_words_go_when_the_retry_ends_after_a_joined_announcement() {
        let mut said = Announced::default();
        said.update(Some("refused".into()), Some("coming".into()));
        said.update(Some("refused".into()), None);
        assert!(!said.text.contains("coming"), "{}", said.text);
    }

    #[test]
    fn a_refusal_that_ends_a_coming_retry_is_still_said() {
        let mut said = Announced::default();
        said.update(None, Some("coming".into()));
        said.update(Some("refused".into()), None);
        assert_eq!(said.text, "refused");
    }
}
