//! A target with no saved annotations opens quietly; one whose saved annotations can't be read
//! still opens with none, and says why. This is its own test binary because it installs the
//! process's logger, which the engine's unit tests leave to one test in `website_tools`.

use craft_anything_engine::Session;
use craft_anything_engine::project::{Project, Purpose};
use craft_anything_engine::target::Target;
use craft_anything_platform::sync::Mutex;
use std::sync::PoisonError;

struct Capture(Mutex<Vec<String>>);

impl log::Log for Capture {
    fn enabled(&self, _: &log::Metadata<'_>) -> bool {
        true
    }
    fn log(&self, record: &log::Record<'_>) {
        if record.level() == log::Level::Warn {
            self.0.lock().unwrap_or_else(PoisonError::into_inner).push(record.args().to_string());
        }
    }
    fn flush(&self) {}
}

static CAPTURE: Capture = Capture(Mutex::new(Vec::new()));

fn warnings_about(name: &str) -> usize {
    CAPTURE.0.lock().unwrap_or_else(PoisonError::into_inner).iter().filter(|m| m.contains(name)).count()
}

#[test]
fn adding_a_target_warns_about_unreadable_annotations_but_not_missing_ones() {
    log::set_logger(&CAPTURE).expect("this test binary installs the only logger");
    log::set_max_level(log::LevelFilter::Warn);

    let dir = craft_anything_engine::testing::temp_dir();
    let project = Project::create(&dir.join("p.cany"), "P", Purpose::Education).unwrap();
    let mut session = Session::isolated(&dir.join("cfg"));
    session.open_project(project.clone()).unwrap();

    let missing = Target::from_bytes(dir.join("missing-annotations.bin"), "missing-annotations.bin".into(), b"\x7fELF\x02\x01 one".to_vec());
    let id = session.add_target(missing);
    assert!(session.target(&id).unwrap().annotations.comments.is_empty());
    assert_eq!(warnings_about("missing-annotations.bin"), 0, "no saved annotations is the normal first use");

    let corrupt = Target::from_bytes(dir.join("corrupt-annotations.bin"), "corrupt-annotations.bin".into(), b"\x7fELF\x02\x01 two".to_vec());
    let saved = project.root.join("annotations");
    std::fs::create_dir_all(&saved).unwrap();
    std::fs::write(saved.join(format!("{}.json", corrupt.sha256)), b"not json").unwrap();
    let id = session.add_target(corrupt);
    assert!(session.target(&id).unwrap().annotations.comments.is_empty());
    assert_eq!(warnings_about("corrupt-annotations.bin"), 1, "unreadable saved annotations are reported");
}
