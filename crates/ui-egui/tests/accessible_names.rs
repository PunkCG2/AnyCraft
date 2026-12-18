//! Every control a keyboard can reach has a name a screen reader can say, and text that opens a
//! page is a link (WCAG 4.1.2, #2813). Each main screen is drawn and its AccessKit tree walked.

use craft_anything_engine::Mode;
use craft_anything_ui_egui::state::{Screen, SettingsTab};
use craft_anything_ui_egui::{CraftApp, demo};
use egui::accesskit::{Action, Role};
use egui_kittest::Harness;
use egui_kittest::kittest::{By, NodeT, Queryable};

fn harness(make: impl FnOnce() -> CraftApp + 'static) -> Harness<'static, CraftApp> {
    let mut h = Harness::builder().with_size(egui::vec2(1280.0, 820.0)).with_max_steps(32).build_eframe(move |cc| {
        CraftApp::setup_context(&cc.egui_ctx);
        make()
    });
    h.run_steps(6);
    h
}

/// What's wrong with each control on the screen `h` shows, one line per control.
fn problems(screen: &str, h: &Harness<'static, CraftApp>) -> Vec<String> {
    let mut found = Vec::new();
    for node in h.query_all(By::new().predicate(|_| true)) {
        let node = node.accesskit_node();
        let role = node.role();
        let focusable = node.data().supports_action(Action::Focus);
        let name = node.label().unwrap_or_default();
        let text = node.value().unwrap_or_default();
        let at = node.bounding_box().map(|r| format!("({:.0}, {:.0})", r.x0, r.y0)).unwrap_or_default();
        // A label's text is its name (egui puts it in the value).
        let named = !name.trim().is_empty() || (role == Role::Label && !text.trim().is_empty());
        if (focusable || role == Role::ComboBox) && !named {
            found.push(format!("{screen}: a {role:?} at {at} has no name (value {text:?})"));
        }
        // Text that takes focus is there to be clicked: a link, or a button, says so.
        if focusable && role == Role::Label {
            found.push(format!("{screen}: the clickable text {text:?} at {at} is not a link"));
        }
    }
    found
}

fn screens() -> Vec<(String, Harness<'static, CraftApp>)> {
    let mut shown = Vec::new();
    for mode in [Mode::Beginner, Mode::Experienced] {
        shown.push((
            format!("{mode:?} Home"),
            harness(move || {
                let mut a = demo::app(demo::engine(mode, true));
                demo::fill_projects(&mut a);
                a
            }),
        ));
        shown.push((
            format!("{mode:?} New project"),
            harness(move || {
                let mut a = demo::app(demo::engine(mode, true));
                a.state.screen = Screen::Home;
                a
            }),
        ));
        shown.push((
            format!("{mode:?} project"),
            harness(move || {
                let mut a = demo::app(demo::engine(mode, true));
                demo::fill_project(&mut a);
                a.settings.mode = mode;
                a
            }),
        ));
        shown.push((
            format!("{mode:?} Ask"),
            harness(move || {
                let mut a = demo::app(demo::engine(mode, true));
                demo::fill_ask(&mut a);
                a
            }),
        ));
        for tab in
            [SettingsTab::General, SettingsTab::Engines, SettingsTab::Ai, SettingsTab::Builds, SettingsTab::Plugins, SettingsTab::Safety, SettingsTab::About]
        {
            shown.push((
                format!("{mode:?} Settings {tab:?}"),
                harness(move || {
                    let mut a = demo::app(demo::engine(mode, true));
                    a.detected = Some(demo::detected());
                    a.state.settings_open = true;
                    a.state.settings_tab = tab;
                    a
                }),
            ));
        }
    }
    shown.push((
        "Workbench".into(),
        harness(|| {
            let mut a = demo::app(demo::engine(Mode::Experienced, true));
            demo::fill_workbench(&mut a);
            a.state.screen = Screen::Workbench;
            a
        }),
    ));
    shown
}

#[test]
fn every_focusable_control_on_the_main_screens_has_a_name() {
    let mut found = Vec::new();
    for (screen, h) in screens() {
        found.extend(problems(&screen, &h));
    }
    found.dedup();
    assert!(found.is_empty(), "{} control(s) without a name or role:\n{}", found.len(), found.join("\n"));
}
