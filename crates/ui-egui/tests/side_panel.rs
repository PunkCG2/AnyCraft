//! The project page's side panel keeps what it shows inside it, in every UI language (#2943). A
//! program of its own: the UI language is process-wide.

use craft_anything_engine::Mode;
use craft_anything_engine::workspace::{TargetRef, Workspace};
use craft_anything_ui_egui::state::Screen;
use craft_anything_ui_egui::{CraftApp, demo, i18n, theme};
use egui_kittest::Harness;

/// Anything in the panel wider than it (a limit's drop-down, an action's long translation) made
/// egui trim the panel from its left edge, and the feed was drawn over it. A project with no
/// original shows both: the build limits and the offer to add pictures of the original. At
/// 1920×1152, where it was seen, and at 1280×820, where the panel scrolls and its scroll bar takes
/// room. About 1.5 s in a debug build: a whole app in every language.
#[test]
fn the_side_panel_keeps_what_it_shows_inside_it_in_every_language() {
    let d = tempfile::tempdir().unwrap();
    for lang in i18n::LANGUAGES.iter().map(|l| l.code) {
        let ws = Workspace::create(d.path(), "Site", "Make it", TargetRef::None).unwrap();
        let mut h = Harness::builder().with_size(egui::vec2(1920.0, 1152.0)).with_max_steps(32).build_eframe(move |cc| {
            CraftApp::setup_context(&cc.egui_ctx);
            let mut app = demo::app(demo::engine(Mode::Beginner, true));
            app.settings.language = lang.into();
            i18n::set_language(lang);
            // The fonts depend on the language, as when it is changed in Settings.
            theme::install_fonts(&cc.egui_ctx);
            app.workspace = Some(ws);
            app.state.screen = Screen::Project;
            app
        });
        for size in [egui::vec2(1920.0, 1152.0), egui::vec2(1280.0, 820.0)] {
            h.set_size(size);
            // Sizes measured on one frame are used on the next.
            h.run_steps(5);
            let shapes = &h.output().shapes;
            let progress = i18n::tr("Progress");
            let side = shapes
                .iter()
                .find_map(|s| matches!(&s.shape, egui::Shape::Text(t) if t.galley.text() == progress).then_some(s.clip_rect.min.x))
                .unwrap_or_else(|| panic!("{lang}: the side panel is shown beside the feed at {size:?}"));
            for s in shapes.iter().filter(|s| s.clip_rect.min.x >= side) {
                let right = s.shape.visual_bounding_rect().max.x;
                assert!(right <= size.x + 0.5, "{lang} at {size:?}: the side panel draws to x = {right}");
            }
        }
    }
}
