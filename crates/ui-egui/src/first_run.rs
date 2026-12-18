//! First run: Welcome → Who builds (and answers) → Limits → Purpose → Engines → Done. Six short
//! screens, all skippable. Making something needs a builder, so that's what the AI step sets up first.

use crate::i18n::tr;
use crate::state::FirstRunStep;
use crate::theme::{self, Tokens};
use crate::{CraftApp, icons, widgets};
use craft_anything_ai::{BackendKind, Detected};
use craft_anything_engine::Mode;
use egui::{Align2, RichText, Ui, Vec2};

pub fn show(app: &mut CraftApp, ui: &mut Ui) {
    let step = app.state.first_run;
    let (full, _) = ui.allocate_exact_size(ui.available_size(), egui::Sense::hover());
    let footer_height = (theme::space::XXL + theme::space::LG).min(full.height());
    let split = full.bottom() - footer_height;
    let body = egui::Rect::from_min_max(full.min, egui::pos2(full.right(), split));
    let footer = egui::Rect::from_min_max(egui::pos2(full.left(), split), full.max);

    // Reserve the footer first. Only the column inside the full-width scroller is centred, so
    // its bar belongs at the edge of the window, not at the edge of the column.
    let mut scroll_ui = ui.new_child(egui::UiBuilder::new().id_salt("first-run-body").max_rect(body).layout(egui::Layout::top_down(egui::Align::Min)));
    scroll_ui.set_clip_rect(ui.clip_rect().intersect(body));
    egui::ScrollArea::vertical().id_salt(step.index()).auto_shrink([false, false]).max_height(body.height()).min_scrolled_height(0.0).show(
        &mut scroll_ui,
        |ui| {
            ui.add_space(((body.height() - 500.0) / 2.0).clamp(theme::space::SM, theme::space::XXL));
            let mut column = ui.available_rect_before_wrap();
            let width = (column.width() - 2.0 * theme::space::LG).clamp(1.0, 640.0);
            let center = column.center().x;
            column.min.x = center - width / 2.0;
            column.max.x = center + width / 2.0;
            ui.scope_builder(egui::UiBuilder::new().max_rect(column).layout(egui::Layout::top_down(egui::Align::Center)), |ui| {
                ui.set_width(width);
                match step {
                    FirstRunStep::Welcome => welcome(app, ui),
                    FirstRunStep::Brain => brain(app, ui),
                    FirstRunStep::Limits => limits(app, ui),
                    FirstRunStep::Purpose => purpose(app, ui, width),
                    FirstRunStep::Engines => engines(app, ui),
                    FirstRunStep::Done => done(app, ui),
                }
            });
            ui.add_space(theme::space::MD);
        },
    );

    show_footer(app, ui, footer, step);
}

fn show_footer(app: &mut CraftApp, ui: &mut Ui, footer: egui::Rect, step: FirstRunStep) {
    let t = Tokens::get(ui.ctx());
    let separator = egui::Rect::from_min_size(footer.min, egui::vec2(footer.width(), ui.ctx().pixels_per_point().recip()));
    ui.painter().rect_filled(separator, 0.0, t.separator);
    let row = footer.shrink2(egui::vec2(theme::space::LG.min(footer.width() / 4.0), theme::space::XS.min(footer.height() / 2.0)));
    let (mut progress_left, mut progress_right) = (row.left(), row.right());
    let navigation = match step {
        FirstRunStep::Brain => Some((FirstRunStep::Welcome, FirstRunStep::Limits)),
        FirstRunStep::Limits => Some((FirstRunStep::Brain, FirstRunStep::Purpose)),
        FirstRunStep::Purpose => Some((FirstRunStep::Limits, FirstRunStep::Engines)),
        FirstRunStep::Engines => Some((FirstRunStep::Purpose, FirstRunStep::Done)),
        FirstRunStep::Welcome | FirstRunStep::Done => None,
    };
    if let Some((prev, next)) = navigation {
        let mut back_ui = ui.new_child(egui::UiBuilder::new().id_salt("first-run-back").max_rect(row).layout(egui::Layout::left_to_right(egui::Align::Center)));
        let back = widgets::secondary(&mut back_ui, None, "Back");
        progress_left = back.rect.right() + theme::space::SM;
        if back.clicked() {
            app.state.first_run = prev;
        }
        let mut next_ui = ui.new_child(egui::UiBuilder::new().id_salt("first-run-next").max_rect(row).layout(egui::Layout::right_to_left(egui::Align::Center)));
        // While an install started on the Engines step runs, Continue waits for it to end.
        let busy = step == FirstRunStep::Engines && app.engine_install.running();
        let next_button = widgets::primary_icon(&mut next_ui, None, "Continue", !busy);
        if busy && next_button.has_focus() {
            next_button.surrender_focus();
        }
        progress_right = next_button.rect.left() - theme::space::SM;
        if !busy && next_button.clicked() {
            app.state.first_run = next;
        }
    }

    // The progress pips and label use only the space left by the fixed buttons.
    let names = ["Welcome", "AI", "Limits", "Purpose", "Engines", "Ready"];
    let label = format!("{:02} / {:02}   {}", step.index() + 1, names.len(), tr(names[step.index()]));
    let galley = widgets::label_galley(ui, &label, theme::LABEL, t.text_dim);
    let fits = |width: f32| row.center().x - width / 2.0 >= progress_left && row.center().x + width / 2.0 <= progress_right;
    if !fits(galley.size().x) {
        return;
    }
    let bar = egui::vec2(theme::ControlSize::Small.height(), theme::space::XS);
    let gap = theme::space::XS;
    let bars_width = names.len() as f32 * (bar.x + gap) - gap;
    let mut center = row.center();
    if fits(bars_width) {
        let top = center.y - (bar.y + gap + galley.size().y) / 2.0;
        let start = center.x - bars_width / 2.0;
        for i in 0..names.len() {
            let rect = egui::Rect::from_min_size(egui::pos2(start + i as f32 * (bar.x + gap), top), bar);
            ui.painter().rect_filled(rect, bar.y / 2.0, if i <= step.index() { t.accent } else { t.separator });
        }
        center.y = top + bar.y + gap + galley.size().y / 2.0;
    }
    let rect = egui::Rect::from_center_size(center, galley.size());
    ui.painter().galley_with_override_text_color(rect.min, galley, t.text_dim);
    ui.interact(rect, ui.make_persistent_id("first-run-progress"), egui::Sense::hover())
        .widget_info(|| egui::WidgetInfo::labeled(egui::Role::Label, true, &label));
}

fn welcome(app: &mut CraftApp, ui: &mut Ui) {
    let t = Tokens::get(ui.ctx());
    ui.add(crate::app_icon(132.0));
    ui.add_space(theme::space::XL);
    ui.label(theme::heading(tr("Craft Anything"), theme::TITLE));
    ui.add_space(theme::space::SM);
    ui.label(RichText::new(tr("Find out how any software works, then craft your own.")).size(theme::LEAD).color(t.text_dim));
    ui.add_space(theme::space::XXL);
    let width = ui.available_width();
    let card = 270.0;
    let gap = theme::space::LG;
    let mut choices = |ui: &mut Ui, card_width| {
        if choice_card(ui, card_width, "graduation-cap", "I'm new to this", "Plain words, big buttons, and I'll explain everything.").clicked() {
            app.settings.mode = Mode::Beginner;
            app.state.first_run = FirstRunStep::Brain;
        }
        ui.add_space(gap);
        if choice_card(ui, card_width, "terminal", "Show me everything", "Every tool as well: a workbench with functions, bytes, references and evidence.")
            .clicked()
        {
            app.settings.mode = Mode::Experienced;
            app.state.first_run = FirstRunStep::Brain;
        }
    };
    if width >= card * 2.0 + gap {
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 0.0;
            ui.add_space((width - card * 2.0 - gap) / 2.0);
            choices(ui, card);
        });
    } else {
        choices(ui, card.min(width));
    }
    ui.add_space(theme::space::XL);
    if widgets::link(ui, "Skip setup").on_hover_text(tr("Start with Simple mode; you can set up AI later in Settings.")).clicked() {
        app.finish_first_run();
    }
}

fn choice_card(ui: &mut Ui, w: f32, icon: &str, title: &str, blurb: &str) -> egui::Response {
    widgets::big_card(ui, Vec2::new(w, 200.0), icon, title, blurb, None)
}

fn header(ui: &mut Ui, title: &str, sub: &str) {
    let t = Tokens::get(ui.ctx());
    ui.label(theme::heading(tr(title), theme::TITLE));
    ui.add_space(theme::space::XS);
    ui.label(RichText::new(tr(sub)).size(theme::BODY).color(t.text_dim));
    ui.add_space(theme::space::XL);
}

fn brain(app: &mut CraftApp, ui: &mut Ui) {
    let t = Tokens::get(ui.ctx());
    widgets::pill(ui, "AI", t.text_dim, t.raised);
    ui.add_space(theme::space::MD);
    header(
        ui,
        "Who builds what you make",
        "A coding agent such as Claude Code builds it, and an AI answers your questions in plain words. Change this any time in Settings → AI.",
    );
    // Use the same builder rule as Make and Start. An answering backend is not necessarily a builder.
    widgets::card(&t).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal_wrapped(|ui| match app.default_builder() {
            Some(name) => {
                icons::show(ui, "check", theme::icon::MD, t.success);
                ui.label(RichText::new(crate::i18n::trf("{name} builds what you make.", &[("name", &name)])).color(t.text_dim));
            }
            None => {
                icons::show(ui, "triangle-alert", theme::icon::MD, t.warning);
                ui.label(
                    RichText::new(tr("Nothing can build yet: install a coding agent such as Claude Code, Codex or Gemini CLI and sign in to it once (many sign in with your own subscription, so no API key is needed), or add an API key below."))
                        .color(t.text_dim),
                );
            }
        });
    });
    ui.add_space(theme::space::MD);
    // A host from ~/.ssh/config isn't an AI on this computer; it is added in Settings → AI, where
    // its remote command can be given and checked.
    let detected: Vec<Detected> =
        app.detected.clone().unwrap_or_default().into_iter().filter(|d| d.suggestion.ssh_host.as_deref().is_none_or(|h| h.trim().is_empty())).collect();
    let tab = ui
        .horizontal_wrapped(|ui| {
            let tab = crate::detect_tabs::buttons(ui, &mut app.state.detect_tab, &detected, &app.detect_left_out);
            if widgets::secondary(ui, Some("refresh-cw"), "Look again").clicked() {
                app.detect_backends();
            }
            tab
        })
        .inner;
    crate::detect_tabs::blurb(ui, tab);
    if app.detecting {
        ui.horizontal_wrapped(|ui| {
            ui.add(crate::widgets::Spinner::new().color(t.accent));
            ui.label(RichText::new(tr("Looking for AI on this computer…")).color(t.text_dim));
        });
    }
    ui.add_space(theme::space::SM);
    if tab != crate::detect_tabs::DetectTab::Custom {
        if !app.detecting {
            crate::detect_tabs::left_out_line(ui, &app.detect_left_out, tab);
        }
        let mut shown = 0;
        for d in detected.iter().filter(|d| crate::detect_tabs::tab_of(d) == tab) {
            brain_card(app, ui, d);
            ui.add_space(theme::space::SM);
            shown += 1;
        }
        if !app.detecting && shown == 0 && !detected.is_empty() {
            ui.label(RichText::new(tr("Nothing of this kind was found.")).color(t.text_faint));
        }
        if !app.detecting && detected.is_empty() && app.backends.is_empty() {
            widgets::card(&t).show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal_wrapped(|ui| {
                    icons::show(ui, "radar", theme::icon::XL, t.text_faint);
                    ui.vertical(|ui| {
                        ui.label(RichText::new(tr("We didn't find an AI on this computer yet")).font(theme::medium(theme::BODY)));
                        ui.label(
                            RichText::new(tr("Install a coding agent such as Claude Code, Codex or Gemini CLI and sign in to it once, then press Look again. Many sign in with your own subscription, so no API key is needed. Or add any engine that speaks the OpenAI API, such as llama.cpp, or a hosted service with its key."))
                                .color(t.text_dim),
                        );
                    });
                });
            });
            ui.add_space(theme::space::SM);
        }
    }

    // Show the existing endpoint form inline. Selecting its tab hides only the detection list,
    // not the form state: service, model discovery, Test, Add, masking and cancellation stay shared.
    widgets::card(&t).show(ui, |ui| {
        ui.set_width(ui.available_width());
        crate::settings_ui::server_form(app, ui);
    });
    ui.add_space(theme::space::MD);
    let none_on = app.state.backend.is_none();
    let r = option_row(ui, "circle-stop", "No AI for now", "The built-in engines still show you everything they find.", none_on);
    // No AI, so no builds to limit: Limits is skipped and keeps the Settings defaults.
    if r.clicked() {
        app.choose_backend(None);
        app.state.first_run = FirstRunStep::Purpose;
    }
}

/// Engines: pick what to install now, or skip. The app works without any of it.
fn engines(app: &mut CraftApp, ui: &mut Ui) {
    let t = Tokens::get(ui.ctx());
    widgets::pill(ui, "Engines", t.text_dim, t.raised);
    ui.add_space(theme::space::MD);
    if app.engine_install.showing_results() {
        header(
            ui,
            "Here is what happened",
            "Press Continue when you are ready. Anything that didn't work can be tried again, or added later in Settings → Engines.",
        );
    } else {
        header(
            ui,
            "Add engines now?",
            "Engines are the programs Craft Anything uses for deeper looks: Ghidra, Android and network tools and more. Looking at a file's structure needs none of them. Add them now or later in Settings → Engines.",
        );
    }
    ui.set_width(ui.available_width());
    let mut left_align = ui.new_child(egui::UiBuilder::new().max_rect(ui.available_rect_before_wrap()).layout(egui::Layout::top_down(egui::Align::Min)));
    let skip = crate::engine_install::panel(app, &mut left_align, crate::engine_install::Place::FirstRun);
    let used = left_align.min_rect();
    ui.allocate_rect(used, egui::Sense::hover());
    if skip {
        app.state.first_run = FirstRunStep::Done;
    }
}

/// The builds' limits, stored as the Settings defaults (Settings → Builds has the same two rows).
/// The spending limit counts only builds billed to an API key, so it is offered only for such a
/// builder, or a coding agent that may use one (then checked between its turns, as the step says);
/// for another the step says its builds aren't counted, never that a limit holds them.
fn limits(app: &mut CraftApp, ui: &mut Ui) {
    let t = Tokens::get(ui.ctx());
    header(ui, "Limits on builds", "They keep a builder's work in bounds. Change them any time in Settings → Builds.");
    let builder = app.default_builder_config().cloned();
    let mut changed = false;
    widgets::card(&t).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.with_layout(egui::Layout::top_down(egui::Align::Min), |ui| {
            let b = &mut app.settings.build;
            crate::settings_ui::row(
                ui,
                "Command time limit",
                "The longest one of the builder's commands may run. A command that asks for no limit stops after 20 minutes, or at this limit if it is lower; it may ask for up to this.",
                |ui| {
                    let minutes = format!(" {}", tr("min"));
                    changed |= crate::settings_ui::number(ui, &mut b.command_limit_minutes, craft_anything_engine::settings::COMMAND_LIMIT_MINUTES, "", &minutes);
                },
            );
            if let Some(note) = builder.as_ref().and_then(crate::project::command_limit_note) {
                limit_note(ui, note);
            }
            let billing = builder.as_ref().map(craft_anything_ai::billing_of);
            match builder.as_ref() {
                Some(c) if matches!(billing, Some(craft_anything_ai::Billing::ApiKey | craft_anything_ai::Billing::AgentSignIn)) => {
                    crate::settings_ui::row(
                        ui,
                        "Spending limit for new projects",
                        "A build stops and asks once API keys were billed this much for it. Each project keeps its own once created.",
                        |ui| {
                            let mut on = b.spending_limit_usd.is_some();
                            if widgets::toggle(ui, &mut on, "Stop at a limit").changed() {
                                b.spending_limit_usd = on.then_some(craft_anything_engine::workspace::BUILD_BUDGET_USD);
                                changed = true;
                            }
                            match &mut b.spending_limit_usd {
                                Some(v) => changed |= crate::settings_ui::number(ui, v, 0.0..=10_000.0, "$", ""),
                                None => {
                                    ui.label(RichText::new(tr("No limit")).color(t.text_dim));
                                }
                            }
                        },
                    );
                    // A coding agent counts only when it uses a key, and is checked between its turns (R5.3).
                    if billing == Some(craft_anything_ai::Billing::AgentSignIn) {
                        limit_note(
                            ui,
                            crate::i18n::trf(
                                "{builder}'s builds count only when it uses an API key. Its spending is then checked between its turns, so one turn may go over the limit.",
                                &[("builder", &c.name)],
                            ),
                        );
                    }
                }
                Some(c) => limit_note(
                    ui,
                    crate::i18n::trf(
                        "Craft Anything counts only builds it bills to an API key itself, so {builder}'s builds aren't counted against a spending limit.",
                        &[("builder", &c.name)],
                    ),
                ),
                None => {}
            }
        });
    });
    if changed {
        app.settings_changed();
    }
}

/// A sentence about a limit, under its row.
fn limit_note(ui: &mut Ui, words: String) {
    let t = Tokens::get(ui.ctx());
    ui.add(egui::Label::new(RichText::new(words).color(t.text_dim).size(theme::SMALL)).wrap());
    ui.add_space(theme::space::MD);
}

fn kind_icon(k: BackendKind) -> &'static str {
    match k {
        BackendKind::Anthropic | BackendKind::Openai | BackendKind::Openrouter | BackendKind::Gemini => "key-round",
        BackendKind::OpenaiCompatible => "server",
        BackendKind::AgentCli => "terminal",
    }
}

fn brain_card(app: &mut CraftApp, ui: &mut Ui, d: &Detected) {
    const ICON_SIZE: f32 = theme::ControlSize::Large.height();
    let t = Tokens::get(ui.ctx());
    let name = d.suggestion.name.clone();
    let on = app.state.backend.as_ref() == Some(&name);
    let configured = app.backends.iter().any(|b| b.name == name);
    let frame = egui::Frame::new()
        .fill(if on { t.accent_soft } else { t.card })
        .stroke(egui::Stroke::new(1.0, if on { t.accent } else { t.card_border }))
        .corner_radius(t.r_lg())
        .inner_margin(theme::pad::CARD);
    frame.show(ui, |ui| {
        ui.set_width(ui.available_width());
        let heading_font = theme::semibold(theme::CARD);
        let reason_font = egui::FontId::proportional(theme::SMALL);
        let text_height = ui.fonts_mut(|fonts| fonts.row_height(&heading_font) + fonts.row_height(&reason_font));
        let height = ICON_SIZE.max(text_height + ui.spacing().item_spacing.y).max(theme::ControlSize::Medium.height());
        let (header, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), height), egui::Sense::hover());
        let mut row = ui.new_child(
            egui::UiBuilder::new().id_salt(("first-run-provider-header", &name)).max_rect(header).layout(egui::Layout::right_to_left(egui::Align::Center)),
        );
        row.set_clip_rect(ui.clip_rect().intersect(header));
        // Allocate the translated action first. A long detection reason must never take
        // the space that makes the action visible and clickable.
        if on {
            widgets::pill(&mut row, "Selected", t.on_accent, t.accent);
        } else if configured {
            if widgets::secondary(&mut row, None, "Use this").clicked() {
                app.choose_backend(Some(name.clone()));
            }
        } else if !d.needs_key && widgets::primary(&mut row, "Use this").clicked() {
            app.add_backend(d.suggestion.clone(), None);
        }

        let left = row.available_rect_before_wrap();
        let mut lead =
            row.new_child(egui::UiBuilder::new().id_salt("provider-heading").max_rect(left).layout(egui::Layout::left_to_right(egui::Align::Center)));
        lead.set_clip_rect(row.clip_rect().intersect(left));
        let (icon, _) = lead.allocate_exact_size(Vec2::splat(ICON_SIZE), egui::Sense::hover());
        lead.painter().rect_filled(icon, t.radius, t.raised);
        icons::paint(&lead, icon, kind_icon(d.suggestion.kind), theme::icon::LG, t.accent_ink);
        #[cfg(test)]
        lead.ctx().data_mut(|data| data.insert_temp(provider_icon_rect_id(&name), icon));
        lead.vertical(|ui| {
            ui.add(egui::Label::new(theme::heading(&name, theme::CARD)).truncate());
            ui.add(egui::Label::new(RichText::new(&d.reason).color(t.text_dim).size(theme::SMALL)).truncate()).on_hover_text(d.reason.as_str());
        });
        // Hosted API providers accept a pasted key even when the environment already has one, so a
        // different key can be stored without editing environment variables (#1358).
        if crate::detect_tabs::can_paste_key(d) && !configured {
            ui.add_space(theme::space::SM);
            // In the words' column, not centred in the card: the field starts under the name and
            // ends where Connect does.
            ui.horizontal_top(|ui| {
                // The same icon and gap as the compact header.
                ui.add_space(ICON_SIZE + ui.spacing().item_spacing.x);
                ui.vertical(|ui| {
                    let card = crate::settings_ui::KeyCard {
                        first_run: true,
                        hint: "Paste your API key (kept in your system keychain)",
                        width: ui.available_width(),
                        connect: "Connect",
                    };
                    crate::settings_ui::key_controls(app, ui, d, card);
                });
            });
        }
    });
}

#[cfg(test)]
fn provider_icon_rect_id(name: &str) -> egui::Id {
    egui::Id::unique(("first-run-provider-icon", name))
}

fn option_row(ui: &mut Ui, icon: &str, title: &str, sub: &str, on: bool) -> egui::Response {
    let t = Tokens::get(ui.ctx());
    let w = ui.available_width();
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(w, 64.0), egui::Sense::click());
    let h = widgets::hover_t(ui, &resp);
    let fill = if on { t.accent_soft } else { theme::mix(t.card, t.raised, h) };
    let stroke = if on { egui::Stroke::new(1.0, t.accent) } else { egui::Stroke::new(1.0, theme::mix(t.card_border, t.field_border, h)) };
    ui.painter().rect(rect, t.radius_lg, fill, stroke, egui::StrokeKind::Inside);
    let ir = egui::Rect::from_min_size(rect.min + Vec2::new(14.0, 12.0), Vec2::splat(40.0));
    ui.painter().rect_filled(ir, t.radius, t.raised);
    icons::paint(ui, ir, icon, theme::icon::LG, if on { t.accent_ink } else { t.icon });
    ui.painter().text(egui::pos2(ir.right() + 14.0, rect.top() + 14.0), Align2::LEFT_TOP, tr(title), theme::semibold(theme::BODY), t.text);
    ui.painter().text(egui::pos2(ir.right() + 14.0, rect.top() + 35.0), Align2::LEFT_TOP, tr(sub), egui::FontId::proportional(theme::SMALL), t.text_dim);
    if on {
        icons::paint(ui, egui::Rect::from_center_size(egui::pos2(rect.right() - 26.0, rect.center().y), Vec2::splat(20.0)), "check", theme::icon::LG, t.accent);
    }
    widgets::focus_ring(ui, &resp, rect);
    resp.widget_info(|| egui::WidgetInfo::selected(egui::Role::Button, true, on, tr(title)));
    resp.on_hover_cursor(egui::CursorIcon::PointingHand)
}

fn purpose(app: &mut CraftApp, ui: &mut Ui, width: f32) {
    let t = Tokens::get(ui.ctx());
    header(ui, "What brings you here?", "One line, in plain words. It stays on this computer and is never sent anywhere.");
    ui.allocate_ui(Vec2::new(width, 400.0), |ui| {
        for (p, title, sub) in crate::state::purposes() {
            let on = app.state.purpose == p;
            if option_row(ui, purpose_icon(p), title, sub, on).clicked() {
                app.state.purpose = p;
            }
            ui.add_space(theme::space::SM);
        }
    });
    ui.add_space(theme::space::XS);
    // Shown, not a hover tip in link colour: a click on it did nothing and read as broken (#71).
    ui.scope(|ui| {
        ui.set_max_width(width);
        ui.label(RichText::new(tr("Why we ask")).size(theme::SMALL).color(t.text_dim).strong());
        ui.label(RichText::new(tr(
            "Looking inside software you own or are allowed to examine is normal and often protected (learning, compatibility, security). Saying why helps you keep to it; it stays on this computer.",
        ))
        .size(theme::SMALL)
        .color(t.text_dim));
    });
}

fn purpose_icon(p: craft_anything_engine::project::Purpose) -> &'static str {
    use craft_anything_engine::project::Purpose::*;
    match p {
        OwnOrAuthorized => "user",
        Education => "graduation-cap",
        Interoperability => "link",
        Security => "shield-check",
        Preservation => "history",
    }
}

fn done(app: &mut CraftApp, ui: &mut Ui) {
    let t = Tokens::get(ui.ctx());
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(72.0), egui::Sense::hover());
    ui.painter().rect(rect, rect.width() / 2.0, t.accent_soft, egui::Stroke::new(1.0, t.accent), egui::StrokeKind::Inside);
    icons::paint(ui, rect, "check", theme::icon::XXL, t.accent);
    ui.add_space(theme::space::LG);
    ui.label(theme::heading(tr("You're all set"), theme::TITLE));
    ui.add_space(theme::space::SM);
    let brain = app.state.backend.clone().unwrap_or_else(|| tr("the built-in engines"));
    let builds = match app.default_builder() {
        Some(b) => crate::i18n::trf("{name} builds what you make; answers come from {brain}.", &[("name", &b), ("brain", &brain)]),
        None => crate::i18n::trf("Answers come from {brain}. To build, set up a coding agent in Settings → AI.", &[("brain", &brain)]),
    };
    ui.label(RichText::new(builds).size(theme::BODY).color(t.text_dim));
    ui.add_space(theme::space::SM);
    ui.label(
        RichText::new(tr(
            "Say what you want to make, or drop an app or file on the window to look inside it. Everything runs in Clean room mode unless you switch on Deep.",
        ))
        .size(theme::BODY)
        .color(t.text_dim),
    );
    ui.add_space(theme::space::XXL);
    if widgets::primary_icon(ui, Some("rocket"), "Let's go", true).clicked() {
        app.finish_first_run();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use craft_anything_ai::BackendConfig;
    use egui_kittest::Harness;
    use egui_kittest::kittest::Queryable;

    fn synthetic_reason() -> String {
        // Synthetic Windows path assembled from test literals, not from a real user or installation.
        format!(r"C:\StartGuideFixtures\{}\fixture-agent.exe", ["long-synthetic-folder"; 16].join("\\"))
    }

    fn guide(step: FirstRunStep, size: Vec2, zoom: f32) -> Harness<'static, CraftApp> {
        let reason = synthetic_reason();
        let detected = |name: &str| Detected {
            suggestion: BackendConfig {
                name: name.to_owned(),
                kind: BackendKind::AgentCli,
                model: "claude-code".to_owned(),
                base_url: None,
                ssh_host: None,
                enabled: true,
            },
            reason: reason.clone(),
            needs_key: false,
        };
        let mut app = crate::demo::app(crate::demo::engine(Mode::Beginner, true));
        app.state.first_run = step;
        app.state.detect_tab = Some(crate::detect_tabs::DetectTab::Harnesses);
        let selected = detected("Fixture harness B");
        app.backends = vec![selected.suggestion.clone()];
        app.state.backend = Some(selected.suggestion.name.clone());
        app.detected = Some(vec![detected("Fixture harness A"), selected]);
        let mut initialized = false;
        Harness::builder().with_size(size).with_pixels_per_point(zoom).build_ui_state(
            move |ui, app| {
                if initialized {
                    show(app, ui);
                } else {
                    CraftApp::setup_context(ui.ctx());
                    ui.ctx().request_repaint();
                    initialized = true;
                }
            },
            app,
        )
    }

    #[test]
    fn short_guide_keeps_keyboard_navigation_above_the_window_edge() {
        let height = 250.0;
        let mut h = guide(FirstRunStep::Brain, egui::vec2(720.0, height), 1.0);
        h.state_mut().state.detect_tab = Some(crate::detect_tabs::DetectTab::Custom);
        h.run_steps(3);
        let back = h.get_by_label("Back").rect();
        let next = h.get_by_label("Continue").rect();
        assert!(next.bottom() <= height && back.bottom() <= height);
        assert!(back.right() < next.left() && (back.center().y - next.center().y).abs() < 1.0);

        // Bring the server field from below the fold into view without touching the fixed nav.
        let key_before = h.get_by_label("API key").rect();
        assert!(key_before.top() > next.bottom(), "the short viewport initially hides the key field");
        h.get_by_label("API key").scroll_to_me();
        h.run_steps(3);
        assert!(h.get_by_label("API key").rect().top() < key_before.top(), "the body really scrolled");
        assert_eq!(h.get_by_label("Back").rect(), back);
        assert_eq!(h.get_by_label("Continue").rect(), next);
        h.get_by_label("Back").focus();
        h.run_steps(1);
        h.key_press(egui::Key::Tab);
        h.run_steps(1);
        h.key_press(egui::Key::Enter);
        h.run_steps(2);
        assert!(matches!(h.state().state.first_run, FirstRunStep::Limits));
        assert_eq!(h.get_by_label("Continue").rect(), next);
        h.get_by_label("Back").focus();
        h.run_steps(1);
        h.key_press(egui::Key::Enter);
        h.run_steps(2);
        assert!(matches!(h.state().state.first_run, FirstRunStep::Brain));
    }

    /// Only builds billed to an API key count against a spending limit, so Limits offers one only
    /// for such a builder or a coding agent that may use one (saying one of its turns may go over),
    /// says the others' builds aren't counted, and follows a builder changed after the step was visited.
    #[test]
    fn limits_offer_a_spending_limit_only_for_a_builder_billed_to_an_api_key() {
        let mut h = guide(FirstRunStep::Limits, egui::vec2(900.0, 900.0), 1.0);
        let builder = |kind, base_url: Option<&str>| BackendConfig {
            name: "Fixture builder".to_owned(),
            kind,
            model: "fixture-model".to_owned(),
            base_url: base_url.map(str::to_owned),
            ssh_host: None,
            enabled: true,
        };
        let local = Some("http://127.0.0.1:11434/v1");
        for (config, keyed) in [
            (builder(BackendKind::AgentCli, None), true),
            (builder(BackendKind::Anthropic, None), true),
            (builder(BackendKind::OpenaiCompatible, local), false),
        ] {
            let kind = config.kind;
            let app = h.state_mut();
            app.detected = Some(Vec::new());
            app.backends = vec![config];
            h.run_steps(3);
            assert!(h.query_all_by_label("Command time limit").next().is_some(), "{kind:?}: the command limit is always asked");
            let offered = h.query_all_by_label("Spending limit for new projects").next().is_some();
            let not_counted = h.query_by_label_contains("aren't counted against a spending limit").is_some();
            assert_eq!(offered, keyed, "{kind:?}");
            assert_eq!(not_counted, !keyed, "{kind:?}: a builder with no spending limit is told so, never shown one");
            let may_go_over = h.query_by_label_contains("one turn may go over").is_some();
            assert_eq!(may_go_over, kind == BackendKind::AgentCli, "{kind:?}: only an agent checked between its turns says so");
        }
    }

    #[test]
    fn inline_setup_keeps_shared_controls_and_service_at_combined_scale() {
        // 150% app scale × 150% OS scale; smallest 760×520 physical test window.
        let effective_scale = 1.5 * 1.5;
        let size = egui::vec2(760.0, 520.0) / effective_scale;
        let mut h = guide(FirstRunStep::Brain, size, effective_scale);
        let service = craft_anything_ai::providers::services().iter().enumerate().find(|(i, s)| *i != 0 && !s.needs_address).unwrap().0;
        let app = h.state_mut();
        app.state.detect_tab = Some(crate::detect_tabs::DetectTab::Providers);
        app.server_form.service = service;
        // Only an answering backend is selected. It must not be described as a builder.
        app.backends.clear();
        app.state.backend = Some("Fixture answering backend".into());
        app.detected = Some(Vec::new());
        h.run_steps(3);

        h.get_by_label_contains("Nothing can build yet");
        h.get_by_label("Look again");
        h.get_by_label("Service");
        h.get_by_label("Model");
        h.get_by_label("Test");
        assert_eq!(h.state().server_form.service, service, "painting must not reset the selected service");

        h.get_by_label("Custom endpoint").scroll_to_me();
        h.run_steps(3);
        h.get_by_label("Custom endpoint").focus();
        h.run_steps(1);
        h.key_press(egui::Key::Enter);
        h.run_steps(3);
        assert_eq!(h.state().state.detect_tab, Some(crate::detect_tabs::DetectTab::Custom));
        assert_eq!(h.state().server_form.service, service, "changing tabs preserves the selected service");

        h.get_by_label("No AI for now").scroll_to_me();
        h.run_steps(3);
        let test = h.get_by_label("Test").rect();
        let next = h.get_by_label("Continue").rect();
        assert!(test.left() >= 0.0 && test.right() <= size.x && test.top() >= 0.0 && test.bottom() <= next.top(), "Test must be reachable above the footer");
        let back = h.get_by_label("Back").rect();
        assert!(back.right() < next.left() && next.bottom() <= size.y, "fixed navigation fits beside the scrolling form");
    }

    #[test]
    fn provider_key_cards_keep_a_compact_header_and_the_fixed_footer() {
        let provider = |name: &str, kind, needs_key| Detected {
            suggestion: BackendConfig { name: name.to_owned(), kind, model: "fixture-model".to_owned(), base_url: None, ssh_host: None, enabled: true },
            reason: synthetic_reason(),
            needs_key,
        };
        for (size, scale) in [(egui::vec2(2048.0, 1300.0), 1.0), (egui::vec2(520.0, 720.0), 1.5)] {
            let mut h = guide(FirstRunStep::Brain, size, scale);
            let keyed = provider("Gemini", BackendKind::Gemini, true);
            let ready = provider("Fixture ready provider", BackendKind::Openai, false);
            let app = h.state_mut();
            app.state.detect_tab = Some(crate::detect_tabs::DetectTab::Providers);
            app.state.backend = None;
            app.backends = vec![ready.suggestion.clone()];
            app.detected = Some(vec![keyed, ready]);
            h.run_steps(3);

            let title = h.get_by_label("Gemini").rect();
            let icon = h.ctx.data(|data| data.get_temp::<egui::Rect>(provider_icon_rect_id("Gemini"))).expect("painted leading icon");
            let field = h.get_by_label("Gemini key").rect();
            let next_title = h.get_by_label("Fixture ready provider").rect();
            let action = tr("Use this");
            let use_this = h.get_by_label(&action).rect();
            let next = h.get_by_label("Continue").rect();
            let back = h.get_by_label("Back").rect();

            assert!(icon.right() < title.left() && (icon.top()..=icon.bottom()).contains(&title.center().y), "{size:?}: icon {icon:?}, title {title:?}");
            assert!(field.top() >= icon.bottom() && field.top() - title.bottom() < icon.height() * 2.0, "{size:?}: blank gap before key {field:?}");
            assert!(next_title.top() >= field.bottom() && next_title.top() - field.bottom() < icon.height() * 3.0, "{size:?}: blank gap before next card");
            assert!(next_title.right() < use_this.left(), "{size:?}: translated action must have its own space");
            assert!(back.right() < next.left() && (back.center().y - next.center().y).abs() < 1.0);

            h.get_by_label(&action).scroll_to_me();
            h.run_steps(3);
            assert_eq!(h.get_by_label("Back").rect(), back, "scrolling the cards must not move Back");
            assert_eq!(h.get_by_label("Continue").rect(), next, "scrolling the cards must not move Continue");
            let action_rect = h.get_by_label(&action).rect();
            assert!(action_rect.bottom() < next.top(), "{size:?}: the provider action stays above the fixed footer");
            h.get_by_label(&action).click();
            h.run_steps(3);
            assert_eq!(h.state().state.backend.as_deref(), Some("Fixture ready provider"));
        }
    }

    #[test]
    fn scaled_guide_stacks_welcome_cards_and_preserves_harness_actions() {
        let mut h = guide(FirstRunStep::Welcome, egui::vec2(520.0, 720.0), 1.5);
        h.run_steps(3);
        let simple = h.get_by_label("I'm new to this").rect();
        let experienced = h.get_by_label("Show me everything").rect();
        assert!(simple.bottom() < experienced.top(), "the scaled window needs the two choices stacked");
        assert!((simple.center().x - experienced.center().x).abs() < 1.0);

        h.state_mut().state.first_run = FirstRunStep::Brain;
        h.run_steps(3);
        let select = h.get_by_label("Use this").rect();
        let selected = h.get_by_label("Selected").rect();
        let mut reasons = h.get_all_by_label(&synthetic_reason()).map(|node| node.rect()).collect::<Vec<_>>();
        reasons.sort_by(|a, b| a.top().total_cmp(&b.top()));
        assert_eq!(reasons.len(), 2, "both cards expose the full reason to assistive technology");
        assert!(reasons[0].right() < select.left(), "the path must end before Use this");
        assert!(reasons[1].right() < selected.left(), "the path must end before Selected");
        assert!((select.right() - selected.right()).abs() < 1.0, "both actions stay anchored at the right edge of their card");

        h.state_mut().state.detect_tab = Some(crate::detect_tabs::DetectTab::Custom);
        h.run_steps(3);
        // AccessKit reports the full bounds even when a control is clipped below the fold.
        h.get_by_label("API key").scroll_to_me();
        h.run_steps(3);
        let server = h.get_by_label("Server address").rect();
        let key = h.get_by_label("API key").rect();
        let footer = h.get_by_label("Continue").rect();
        assert!(server.right().max(key.right()) <= footer.right(), "the form stays inside the scaled window");
        assert!(key.bottom() < footer.top(), "the form cannot overlap the fixed footer");
    }
}
