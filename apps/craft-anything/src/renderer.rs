//! Windows: which way the window draws, and the next one to try after a start that failed (#794).
//!
//! DX12 on the graphics card is the usual way. Some systems refuse it in a way no driver update
//! fixes: there `CreatePipelineState` rejects egui's own pipeline (`egui_pipeline`, "The parameter
//! is incorrect", 0x80070057) on AMD, Intel and NVIDIA cards alike, and on WARP too, while Vulkan or
//! OpenGL draw fine. Software (WARP) alone was the only retry, so such a start failed every time.
//!
//! So the renderers form a chain, DX12 → WARP → Vulkan → OpenGL. Each start writes the renderer it
//! uses here, and what it draws with in its start mark ([`Used`], [`crate::start_guard`]), before
//! the window is asked for; a start that never opened its window makes the next one take the next
//! renderer after the one it failed with, and a renderer that worked is kept. That covers a driver that crashes the process natively as well as a wgpu error the app
//! catches. Vulkan and OpenGL come last because loading their drivers is what crashed some Intel
//! systems before any window (#196, #394): they are reached only once DX12 has failed.
//!
//! The choice is kept for this app version only: an update starts from DX12 again, so a system that
//! was fixed meanwhile is back on the fast way. `WGPU_BACKEND` and `CRAFT_ANYTHING_RENDERER` still
//! decide when set, and then nothing here is used.
//!
//! The person may also choose a renderer in Settings (R5.2: a Radeon that keeps a core busy on DX12
//! idles on OpenGL). Then every start uses it and the chain's file is left alone, unless a start
//! with it never opened its window (its start mark says so, and what it drew with): that is kept in
//! a second file beside the first ([`set_failed_choice`]), and from the next start the chain decides
//! again, as with Automatic, until a start happens with another choice (or the app is updated). A
//! choice is used only by a start that could write its start mark, so a failing one can't be
//! picked again and again. Settings itself is never rewritten; the app says why the choice is set
//! aside.

use craft_anything_engine::settings::RendererChoice;
use std::path::{Path, PathBuf};

/// Beside the settings, with `desktop.log` and the start mark.
const FILE: &str = "renderer";
/// Beside it: the renderer chosen in Settings that a start never opened its window with.
const CHOSEN_FILE: &str = "chosen-renderer";
/// The file's own format, so a later one can read it or start afresh.
const FORMAT: u32 = 1;

/// A way to draw the window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Renderer {
    /// DX12 on the graphics card.
    Dx12,
    /// DX12 with Windows' software renderer.
    Warp,
    Vulkan,
    Gl,
}

/// The order they are tried in.
const CHAIN: [Renderer; 4] = [Renderer::Dx12, Renderer::Warp, Renderer::Vulkan, Renderer::Gl];

impl Renderer {
    /// The same renderer as Settings names it: its word and title are the ones used here.
    pub fn choice(self) -> RendererChoice {
        match self {
            Renderer::Dx12 => RendererChoice::Dx12,
            Renderer::Warp => RendererChoice::Warp,
            Renderer::Vulkan => RendererChoice::Vulkan,
            Renderer::Gl => RendererChoice::Gl,
        }
    }

    /// The renderer chosen in Settings; `None` for Automatic.
    pub fn chosen(choice: RendererChoice) -> Option<Self> {
        CHAIN.into_iter().find(|r| r.choice() == choice)
    }

    pub fn name(self) -> &'static str {
        self.choice().name()
    }

    /// What people read in the start-failure dialog (and in Settings).
    #[cfg_attr(not(windows), expect(dead_code, reason = "only Windows picks its renderer"))]
    pub fn title(self) -> &'static str {
        self.choice().title()
    }

    fn from_name(name: &str) -> Option<Self> {
        CHAIN.into_iter().find(|r| r.name() == name)
    }

    /// The one to try after this one failed; `None` after the last.
    pub fn next(self) -> Option<Self> {
        CHAIN.iter().position(|r| *r == self).and_then(|i| CHAIN.get(i.saturating_add(1))).copied()
    }

    /// Whether this one draws with WARP.
    #[cfg_attr(not(windows), expect(dead_code, reason = "only Windows picks its renderer"))]
    pub fn software(self) -> bool {
        self == Renderer::Warp
    }

    #[cfg(windows)]
    pub fn backends(self) -> eframe::wgpu::Backends {
        use eframe::wgpu::Backends;
        match self {
            Renderer::Dx12 | Renderer::Warp => Backends::DX12,
            Renderer::Vulkan => Backends::VULKAN,
            Renderer::Gl => Backends::GL,
        }
    }
}

/// The renderer for this start: the remembered one, or the next after it when the last start never
/// opened its window. After the last there's nothing new to try, so it starts over from DX12 (the
/// driver may have been updated meanwhile) rather than staying on one that failed.
pub fn choose(remembered: Option<Renderer>, last_start_failed: bool) -> Renderer {
    let current = remembered.unwrap_or(Renderer::Dx12);
    if last_start_failed { current.next().unwrap_or(Renderer::Dx12) } else { current }
}

/// Whether a start that failed before its window should start again at once with the next
/// renderer, and which: only when wgpu said what went wrong (any other early bug isn't the
/// renderer's fault, and the next start moves on anyway), and only while there is a next one, so
/// it never loops.
pub fn relaunch_with(current: Renderer, error: &str) -> Option<Renderer> {
    if graphics_error(error) { current.next() } else { None }
}

fn graphics_error(error: &str) -> bool {
    error.to_ascii_lowercase().contains("wgpu")
}

/// What a start drew with, as it writes it in the start mark ([`crate::start_guard`]) before the
/// window is asked for. A start that never opened its window leaves it there, so the next start
/// reads what failed from the same file that says it failed: the two can't disagree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Used {
    /// `WGPU_BACKEND` or `CRAFT_ANYTHING_RENDERER` decided.
    Environment,
    /// The renderer chosen in Settings.
    Chosen(Renderer),
    /// The chain's renderer, and the choice it stood in for, if any (so a chain start that fails
    /// keeps the choice set aside even when [`set_failed_choice`] couldn't save that).
    Chain(Renderer, Option<Renderer>),
    /// A mark this version can't read (another app version's, an older one without a record, or
    /// one cut short): the start failed with something unknown, so the choice isn't blamed and the
    /// chain moves on from its remembered renderer, as before records were kept.
    Unknown,
}

impl Used {
    /// The words written in the start mark, with the app version that wrote them.
    pub fn record(self, app_version: &str) -> String {
        let used = match self {
            Used::Environment => "environment".into(),
            Used::Chosen(r) => format!("chosen {}", r.name()),
            Used::Chain(r, None) => format!("chain {}", r.name()),
            Used::Chain(r, Some(aside)) => format!("chain {} aside {}", r.name(), aside.name()),
            Used::Unknown => String::new(),
        };
        format!("app={app_version} {used}")
    }

    /// The record a start of this app version wrote; anything else (another version's included,
    /// so an update tries the choice again) is [`Used::Unknown`].
    pub fn read(text: &str, app_version: &str) -> Used {
        let mut words = text.split_whitespace();
        if words.next() != Some(format!("app={app_version}").as_str()) {
            return Used::Unknown;
        }
        let words: Vec<&str> = words.collect();
        let renderer = |i: usize| words.get(i).and_then(|w| Renderer::from_name(w));
        match (words.as_slice(), renderer(1), renderer(3)) {
            (["environment"], _, _) => Used::Environment,
            (["chosen", _], Some(r), _) => Used::Chosen(r),
            (["chain", _], Some(r), _) => Used::Chain(r, None),
            (["chain", _, "aside", _], Some(r), Some(aside)) => Used::Chain(r, Some(aside)),
            _ => Used::Unknown,
        }
    }
}

/// The person's choice, set aside for this start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SetAside {
    pub chosen: Renderer,
    pub why: Why,
}

/// Why the chosen renderer isn't used this start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Why {
    /// The start before this one used it and never opened its window.
    JustFailed,
    /// An earlier start with it never opened its window, and it is still the choice.
    Failed,
    /// This start couldn't write its start mark, so a failure with the choice couldn't be seen and
    /// it would be tried again and again: it isn't used until the mark can be written.
    NotRecorded,
}

/// How this start draws.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pick {
    /// `WGPU_BACKEND` or `CRAFT_ANYTHING_RENDERER` decide.
    Environment,
    /// The renderer chosen in Settings; `then` is what the next start draws with if this one never
    /// opens its window.
    Chosen { renderer: Renderer, then: Renderer },
    /// The chain, as with Automatic; `set_aside` when it stands in for the choice.
    Chain { renderer: Renderer, set_aside: Option<SetAside> },
}

/// The chain's renderer after `last` (`None`: the last start opened its window, or there was none).
/// Only the chain's own failure moves it on from the renderer that failed; a chosen renderer that
/// failed moves it on only when the chain is on that same renderer; the environment's leaves it.
fn chain(remembered: Option<Renderer>, last: Option<Used>) -> Renderer {
    match last {
        None | Some(Used::Environment) => choose(remembered, false),
        Some(Used::Chain(failed, _)) => choose(Some(failed), true),
        Some(Used::Chosen(failed)) => choose(remembered, remembered.unwrap_or(Renderer::Dx12) == failed),
        Some(Used::Unknown) => choose(remembered, true),
    }
}

/// The renderer for this start, in this order: the environment, the person's choice in Settings
/// (`chosen`, `None` for Automatic) unless it is set aside, then the chain. The choice is set aside
/// when the last start used it and failed (`last`), when an earlier start did (`failed_choice`, the
/// fact [`set_failed_choice`] keeps), or when the last start was the chain standing in for it.
pub fn decide(environment: bool, chosen: Option<Renderer>, failed_choice: Option<Renderer>, remembered: Option<Renderer>, last: Option<Used>) -> Pick {
    if environment {
        return Pick::Environment;
    }
    let renderer = chain(remembered, last);
    let aside = |chosen, why| Pick::Chain { renderer, set_aside: Some(SetAside { chosen, why }) };
    match chosen {
        None => Pick::Chain { renderer, set_aside: None },
        Some(c) if last == Some(Used::Chosen(c)) => aside(c, Why::JustFailed),
        Some(c) if failed_choice == Some(c) || matches!(last, Some(Used::Chain(_, Some(a))) if a == c) => aside(c, Why::Failed),
        Some(c) => Pick::Chosen { renderer: c, then: chain(remembered, Some(Used::Chosen(c))) },
    }
}

/// The pick this start really uses, once the start mark said whether it holds this start's record.
/// Without it a failure couldn't be seen, so the choice would be tried again and again (and an
/// automatic relaunch would loop): the chain decides, exactly as with Automatic. Any other pick is
/// kept.
pub fn with_record(pick: Pick, recorded: bool, remembered: Option<Renderer>, last: Option<Used>) -> Pick {
    match pick {
        Pick::Chosen { renderer, .. } if !recorded => {
            Pick::Chain { renderer: chain(remembered, last), set_aside: Some(SetAside { chosen: renderer, why: Why::NotRecorded }) }
        }
        other => other,
    }
}

impl Pick {
    /// The renderer this start draws with; `None` when the environment decides.
    pub fn renderer(self) -> Option<Renderer> {
        match self {
            Pick::Environment => None,
            Pick::Chosen { renderer, .. } | Pick::Chain { renderer, .. } => Some(renderer),
        }
    }

    /// What this start writes in its start mark.
    pub fn used(self) -> Used {
        match self {
            Pick::Environment => Used::Environment,
            Pick::Chosen { renderer, .. } => Used::Chosen(renderer),
            Pick::Chain { renderer, set_aside } => Used::Chain(renderer, set_aside.map(|s| s.chosen)),
        }
    }

    /// What the next start draws with if this one never opens its window: what [`decide`] gives
    /// the next start reading this one's record.
    pub fn after_failure(self) -> Option<Renderer> {
        match self {
            Pick::Environment => None,
            Pick::Chosen { then, .. } => Some(then),
            Pick::Chain { renderer, .. } => Some(choose(Some(renderer), true)),
        }
    }

    /// Whether a start that failed before its window should start again at once, and with which
    /// renderer (see [`relaunch_with`]). The caller does so only when this start's record is in
    /// the start mark. Then it can't loop: after the chosen renderer the next start reads that it
    /// failed and takes the chain, a chain start's record keeps the choice set aside, and the chain
    /// ends after OpenGL.
    pub fn relaunch_with(self, error: &str) -> Option<Renderer> {
        match self {
            Pick::Environment => None,
            Pick::Chosen { then, .. } => graphics_error(error).then_some(then),
            Pick::Chain { renderer, .. } => relaunch_with(renderer, error),
        }
    }

    /// What [`set_failed_choice`] should keep after this start, given the `kept` fact: `Some(new)`
    /// to write it, `None` to leave it. A choice that just failed is kept; another choice (or
    /// Automatic) clears it; while it is set aside, or the environment decides, it is left.
    pub fn failed_choice(self, kept: Option<Renderer>) -> Option<Option<Renderer>> {
        match self {
            Pick::Chain { set_aside: Some(SetAside { chosen, why: Why::JustFailed }), .. } => Some(Some(chosen)),
            Pick::Chain { set_aside: Some(_), .. } | Pick::Environment => None,
            Pick::Chosen { .. } | Pick::Chain { set_aside: None, .. } => kept.is_some().then_some(None),
        }
    }
}

fn chosen_file(dir: &Path) -> PathBuf {
    dir.join(CHOSEN_FILE)
}

/// The chosen renderer a start with which never opened its window, for this app version. A file
/// from another version or format, or one that can't be read, means none.
pub fn failed_choice(dir: &Path, app_version: &str) -> Option<Renderer> {
    let text = std::fs::read_to_string(chosen_file(dir)).ok()?;
    let mut format = None;
    let mut version = None;
    let mut renderer = None;
    let mut state = None;
    for line in text.lines() {
        match line.split_once('=') {
            Some(("format", v)) => format = v.trim().parse::<u32>().ok(),
            Some(("app", v)) => version = Some(v.trim()),
            Some(("renderer", v)) => renderer = Renderer::from_name(v.trim()),
            Some(("state", v)) => state = Some(v.trim()),
            _ => {}
        }
    }
    (format == Some(FORMAT) && version == Some(app_version) && state == Some("failed")).then_some(renderer).flatten()
}

/// Keeps that a start with the chosen `failed` renderer never opened its window; `None` removes
/// the file. Best effort: if it can't be kept, a later start tries the choice again once its window
/// has opened with the chain (never in a loop: see [`Pick::relaunch_with`]).
pub fn set_failed_choice(dir: &Path, app_version: &str, failed: Option<Renderer>) {
    let Some(renderer) = failed else {
        if let Err(e) = std::fs::remove_file(chosen_file(dir))
            && e.kind() != std::io::ErrorKind::NotFound
        {
            log::warn!("couldn't clear the failed chosen renderer: {e}");
        }
        return;
    };
    let text = format!("format={FORMAT}\napp={app_version}\nrenderer={}\nstate=failed\n", renderer.name());
    if let Err(e) = std::fs::create_dir_all(dir)
        .map_err(|e| e.to_string())
        .and_then(|()| craft_anything_platform::fs::write_atomic(&chosen_file(dir), text.as_bytes()).map_err(|e| e.to_string()))
    {
        log::warn!("couldn't keep the failed chosen renderer: {e}");
    }
}

fn file(dir: &Path) -> PathBuf {
    dir.join(FILE)
}

/// The renderer remembered for this app version, if any. A file from another version, another
/// format or one that can't be read means none.
pub fn remembered(dir: &Path, app_version: &str) -> Option<Renderer> {
    let text = std::fs::read_to_string(file(dir)).ok()?;
    let mut format = None;
    let mut version = None;
    let mut renderer = None;
    for line in text.lines() {
        match line.split_once('=') {
            Some(("format", v)) => format = v.trim().parse::<u32>().ok(),
            Some(("app", v)) => version = Some(v.trim()),
            Some(("renderer", v)) => renderer = Renderer::from_name(v.trim()),
            _ => {}
        }
    }
    (format == Some(FORMAT) && version == Some(app_version)).then_some(renderer).flatten()
}

/// Remembers the renderer this start uses, before the window is asked for. Best effort: a folder
/// that can't be written to only means no fallback.
pub fn remember(dir: &Path, app_version: &str, renderer: Renderer) {
    let text = format!("format={FORMAT}\napp={app_version}\nrenderer={}\n", renderer.name());
    if std::fs::create_dir_all(dir).is_ok()
        && let Err(e) = craft_anything_platform::fs::write_atomic(&file(dir), text.as_bytes())
    {
        log::warn!("couldn't remember the renderer: {e}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// #794: DX12 and WARP both refused egui's pipeline, Vulkan drew. Each failed start moves on one
    /// step, a start that opened its window stays where it is, and after OpenGL it starts over.
    #[test]
    fn each_failed_start_tries_the_next_renderer_and_a_working_one_is_kept() {
        assert_eq!(choose(None, false), Renderer::Dx12, "a first start draws the usual way");
        assert_eq!(choose(None, true), Renderer::Warp, "the old fallback is still the first retry");
        assert_eq!(choose(Some(Renderer::Warp), true), Renderer::Vulkan);
        assert_eq!(choose(Some(Renderer::Vulkan), true), Renderer::Gl);
        assert_eq!(choose(Some(Renderer::Gl), true), Renderer::Dx12, "after the last, start over");
        assert_eq!(choose(Some(Renderer::Vulkan), false), Renderer::Vulkan, "one that worked is kept");
    }

    #[test]
    fn only_a_graphics_error_starts_again_and_never_past_the_last() {
        let text = "internal error before the window was shown: wgpu error: Validation Error\n\nCaused by:\n  In Device::create_render_pipeline, label = 'egui_pipeline'";
        assert_eq!(relaunch_with(Renderer::Dx12, text), Some(Renderer::Warp));
        assert_eq!(relaunch_with(Renderer::Warp, text), Some(Renderer::Vulkan));
        assert_eq!(relaunch_with(Renderer::Gl, text), None, "nothing left: the dialog says why");
        assert_eq!(relaunch_with(Renderer::Dx12, "internal error before the window was shown: settings"), None);
    }

    #[test]
    fn the_choice_is_kept_for_this_version_only() {
        let d = tempfile::tempdir().unwrap();
        let dir = d.path().join("config");
        assert_eq!(remembered(&dir, "0.4.0"), None, "nothing yet");
        remember(&dir, "0.4.0", Renderer::Vulkan);
        assert_eq!(remembered(&dir, "0.4.0"), Some(Renderer::Vulkan));
        assert_eq!(remembered(&dir, "0.4.1"), None, "an update starts from DX12 again");
        remember(&dir, "0.4.0", Renderer::Gl);
        assert_eq!(remembered(&dir, "0.4.0"), Some(Renderer::Gl), "the latest is kept");
    }

    #[test]
    fn a_file_we_cannot_read_means_none_and_no_crash() {
        let d = tempfile::tempdir().unwrap();
        for text in ["", "renderer=vulkan", "format=2\napp=0.4.0\nrenderer=vulkan", "format=1\napp=0.4.0\nrenderer=metal", "\u{0}\u{ff}garbage"] {
            std::fs::write(file(d.path()), text).unwrap();
            assert_eq!(remembered(d.path(), "0.4.0"), None, "{text:?}");
        }
        // A folder that is a file: nothing written, nothing remembered.
        let not_a_folder = d.path().join("not-a-folder");
        std::fs::write(&not_a_folder, "").unwrap();
        remember(&not_a_folder, "0.4.0", Renderer::Gl);
        assert_eq!(remembered(&not_a_folder, "0.4.0"), None);
    }

    /// R5.2: the environment still wins, a renderer chosen in Settings beats the remembered chain
    /// and leaves it where it was, and Automatic is the chain as before: it moves on after its own
    /// failed start and keeps a renderer that worked.
    #[test]
    fn the_environment_beats_the_choice_and_the_choice_beats_the_chain() {
        let remembered = [None, Some(Renderer::Dx12), Some(Renderer::Warp), Some(Renderer::Vulkan), Some(Renderer::Gl)];
        for chosen in [None, Some(Renderer::Gl), Some(Renderer::Vulkan)] {
            assert_eq!(decide(true, chosen, None, Some(Renderer::Vulkan), Some(Used::Chosen(Renderer::Gl))), Pick::Environment);
        }
        for r in remembered {
            assert_eq!(decide(false, None, None, r, None), Pick::Chain { renderer: choose(r, false), set_aside: None }, "Automatic: {r:?}");
            if let Some(failed) = r {
                let after = decide(false, None, None, r, Some(Used::Chain(failed, None)));
                assert_eq!(after, Pick::Chain { renderer: choose(r, true), set_aside: None }, "Automatic after {r:?} failed");
            }
            assert_eq!(decide(false, None, None, r, Some(Used::Unknown)).renderer(), Some(choose(r, true)), "an older start mark");
            for last in [None, Some(Used::Chain(Renderer::Warp, None)), Some(Used::Environment)] {
                let chosen = decide(false, Some(Renderer::Gl), None, r, last);
                assert!(matches!(chosen, Pick::Chosen { renderer: Renderer::Gl, .. }), "the choice beats {r:?} after {last:?}: {chosen:?}");
            }
        }
        // A failed start with another choice says nothing against this one.
        assert!(matches!(decide(false, Some(Renderer::Gl), None, None, Some(Used::Chosen(Renderer::Vulkan))), Pick::Chosen { renderer: Renderer::Gl, .. }));
    }

    /// Never locked out: a start with the chosen renderer that never opened its window hands the
    /// next starts to the chain, which then moves on by its own failures, until another is chosen.
    #[test]
    fn a_chosen_renderer_that_failed_is_set_aside_for_the_chain() {
        let just_failed = decide(false, Some(Renderer::Gl), None, Some(Renderer::Dx12), Some(Used::Chosen(Renderer::Gl)));
        let Pick::Chain { renderer, set_aside: Some(set_aside) } = just_failed else { panic!("{just_failed:?}") };
        assert_eq!((set_aside.chosen, set_aside.why), (Renderer::Gl, Why::JustFailed));
        assert_eq!(renderer, Renderer::Dx12, "DX12 didn't fail, OpenGL did: the chain stays where it was");
        assert_eq!(just_failed.failed_choice(None), Some(Some(Renderer::Gl)), "kept for later starts");
        // The chain was on the same renderer that failed: it moves on from it.
        assert_eq!(decide(false, Some(Renderer::Dx12), None, None, Some(Used::Chosen(Renderer::Dx12))).renderer(), Some(Renderer::Warp));
        // While it is set aside, the chain decides as with Automatic, failures and all, whether the
        // fact was kept or the chain's own start mark carries it.
        for (r, last) in [(None, None), (Some(Renderer::Warp), Some(Used::Chain(Renderer::Warp, None))), (Some(Renderer::Vulkan), None)] {
            let later = decide(false, Some(Renderer::Gl), Some(Renderer::Gl), r, last);
            assert_eq!(later, Pick::Chain { renderer: chain(r, last), set_aside: Some(SetAside { chosen: Renderer::Gl, why: Why::Failed }) });
            assert_eq!(later.failed_choice(Some(Renderer::Gl)), None, "left as it is");
        }
        let carried = decide(false, Some(Renderer::Gl), None, Some(Renderer::Warp), Some(Used::Chain(Renderer::Warp, Some(Renderer::Gl))));
        assert_eq!(carried, Pick::Chain { renderer: Renderer::Vulkan, set_aside: Some(SetAside { chosen: Renderer::Gl, why: Why::Failed }) });
        // Another choice is tried again, and clears the fact.
        let other = decide(false, Some(Renderer::Vulkan), Some(Renderer::Gl), None, None);
        assert!(matches!(other, Pick::Chosen { renderer: Renderer::Vulkan, .. }));
        assert_eq!(other.failed_choice(Some(Renderer::Gl)), Some(None));
    }

    /// The start mark says what a start drew with, and anything else reads as an older mark.
    #[test]
    fn a_start_mark_record_round_trips() {
        for r in CHAIN {
            for used in [Used::Environment, Used::Chosen(r), Used::Chain(r, None), Used::Chain(r, Some(Renderer::Gl))] {
                assert_eq!(Used::read(&used.record("0.7.0"), "0.7.0"), used);
            }
        }
        for text in [
            "",
            "chosen gl",
            "app=0.7.0",
            "app=0.7.0 chosen",
            "app=0.7.0 chosen metal",
            "app=0.7.0 chain gl aside",
            "app=0.7.0 chain gl beside dx12",
            "\u{0}\u{ff}",
        ] {
            assert_eq!(Used::read(text, "0.7.0"), Used::Unknown, "{text:?}");
        }
    }

    /// An update tries the choice again: a start of another version that failed with it doesn't
    /// set it aside, and the chain moves on from this version's remembered renderer as it did
    /// before records were kept.
    #[test]
    fn another_versions_failed_start_blames_nothing_here() {
        let last = Some(Used::read(&Used::Chosen(Renderer::Gl).record("0.6.0"), "0.7.0"));
        assert_eq!(last, Some(Used::Unknown));
        let pick = decide(false, Some(Renderer::Gl), None, None, last);
        assert!(matches!(pick, Pick::Chosen { renderer: Renderer::Gl, .. }), "{pick:?}");
        assert_eq!(pick.failed_choice(None), None, "nothing kept against it");
        assert_eq!(decide(false, None, None, None, last).renderer(), Some(choose(None, true)));
    }

    /// What a start leaves on disk, as `pick_renderer` writes it: the start mark (if it can be
    /// written; one that can't keeps what was there), the kept failed choice (if it can be
    /// written) and the chain's file. A start that opens its window removes the start mark.
    #[derive(Debug, Clone, Default)]
    struct Disk {
        mark: Option<String>,
        failed_choice: Option<Renderer>,
        remembered: Option<Renderer>,
    }

    /// One start: the pick it uses and whether its start mark holds its record.
    fn start(disk: &mut Disk, chosen: Option<Renderer>, mark_ok: bool, failed_choice_ok: bool, opens: bool) -> (Pick, bool) {
        let last = disk.mark.as_deref().map(|text| Used::read(text, "0.7.0"));
        let wanted = decide(false, chosen, disk.failed_choice, disk.remembered, last);
        if mark_ok {
            disk.mark = Some(wanted.used().record("0.7.0"));
        }
        let pick = with_record(wanted, mark_ok, disk.remembered, last);
        if let Some(kept) = pick.failed_choice(disk.failed_choice)
            && failed_choice_ok
        {
            disk.failed_choice = kept;
        }
        if let Pick::Chain { renderer, .. } = pick {
            disk.remembered = Some(renderer);
        }
        if opens {
            disk.mark = None;
        }
        (pick, mark_ok)
    }

    /// Every failure is blamed on the renderer that start drew with: a choice is set aside only after
    /// a start with it failed, a chain start that fails moves the chain on and never the choice, and
    /// relaunches (made only when the start mark holds the record) go where the next start goes and
    /// end, whichever writes fail.
    #[test]
    fn failures_are_blamed_on_what_drew_and_relaunches_end() {
        let wgpu = "internal error before the window was shown: wgpu error: Validation Error";
        for chosen in [Renderer::Dx12, Renderer::Warp, Renderer::Gl] {
            for failed_choice_ok in [true, false] {
                for remembered in [None, Some(Renderer::Vulkan)] {
                    let mut disk = Disk { remembered, ..Disk::default() };
                    let mut previous: Option<Pick> = None;
                    let mut promised = None;
                    for starts in 1.. {
                        assert!(starts <= 1 + CHAIN.len(), "relaunches never end: {chosen:?} {failed_choice_ok} {remembered:?}");
                        let (pick, recorded) = start(&mut disk, Some(chosen), true, failed_choice_ok, false);
                        if let Some(promised) = promised {
                            assert_eq!(pick.renderer(), Some(promised), "the relaunch draws as promised");
                        }
                        match previous {
                            None => assert!(matches!(pick, Pick::Chosen { .. }), "a first start uses the choice"),
                            // After the choice failed: the chain, and the choice is set aside.
                            Some(Pick::Chosen { .. }) => {
                                assert!(matches!(pick, Pick::Chain { set_aside: Some(SetAside { why: Why::JustFailed, .. }), .. }), "{pick:?}")
                            }
                            // After the chain failed: the chain moves on from what drew, and the
                            // choice stays aside (the chain's record carries it if nothing else does).
                            Some(Pick::Chain { renderer, .. }) => {
                                assert_eq!(pick.renderer(), Some(choose(Some(renderer), true)));
                                assert!(matches!(pick, Pick::Chain { set_aside: Some(SetAside { why: Why::Failed, .. }), .. }), "{pick:?}");
                            }
                            Some(Pick::Environment) => panic!("no environment here"),
                        }
                        if let Some(kept) = disk.failed_choice {
                            assert_eq!(kept, chosen, "only the choice that failed is kept");
                        }
                        let Some(next) = pick.relaunch_with(wgpu).filter(|_| recorded) else { break };
                        assert_eq!(Some(next), pick.after_failure());
                        (previous, promised) = (Some(pick), Some(next));
                    }
                }
            }
        }
    }

    /// A start whose mark can't be written can't have its failure seen, so it doesn't use the
    /// choice: it draws as Automatic would and doesn't relaunch, and the choice isn't blamed for
    /// what this start drew with.
    #[test]
    fn a_start_that_cant_write_its_mark_does_not_use_the_choice_or_relaunch() {
        for chosen in [Renderer::Dx12, Renderer::Gl] {
            for (remembered, last) in [(None, None), (Some(Renderer::Vulkan), Some(Used::Chain(Renderer::Vulkan, None)))] {
                let wanted = decide(false, Some(chosen), None, remembered, last);
                assert_eq!(with_record(wanted, true, remembered, last), wanted, "a written mark changes nothing");
                let used = with_record(wanted, false, remembered, last);
                let Pick::Chain { renderer, set_aside: Some(s) } = used else { panic!("{used:?}") };
                assert_eq!(Some(renderer), decide(false, None, None, remembered, last).renderer(), "as Automatic would");
                assert_eq!((s.chosen, s.why), (chosen, Why::NotRecorded));
                assert_eq!(used.failed_choice(None), None, "nothing is blamed");
            }
        }
        // A GL start opened its window; the next start can't write its mark, draws with the chain
        // and dies: what is left says nothing against GL, which is used again next time.
        let mut disk = Disk::default();
        let (first, _) = start(&mut disk, Some(Renderer::Gl), true, true, true);
        assert!(matches!(first, Pick::Chosen { renderer: Renderer::Gl, .. }));
        let (second, recorded) = start(&mut disk, Some(Renderer::Gl), false, true, false);
        assert!(matches!(second, Pick::Chain { set_aside: Some(SetAside { why: Why::NotRecorded, .. }), .. }) && !recorded);
        assert_eq!(disk.failed_choice, None);
        let (third, _) = start(&mut disk, Some(Renderer::Gl), true, true, false);
        assert!(matches!(third, Pick::Chosen { renderer: Renderer::Gl, .. }), "{third:?}");
        // Other picks are kept as they are.
        assert_eq!(with_record(Pick::Environment, false, None, None), Pick::Environment);
        let automatic = decide(false, None, None, Some(Renderer::Warp), None);
        assert_eq!(with_record(automatic, false, Some(Renderer::Warp), None), automatic);
    }

    /// A start with the environment's renderer that fails blames neither the choice nor the chain.
    #[test]
    fn an_environment_start_that_fails_blames_nothing() {
        let last = Some(Used::Environment);
        assert!(matches!(decide(false, Some(Renderer::Gl), None, None, last), Pick::Chosen { renderer: Renderer::Gl, .. }));
        assert_eq!(decide(false, None, None, Some(Renderer::Vulkan), last).renderer(), Some(Renderer::Vulkan));
        assert_eq!(Pick::Environment.failed_choice(Some(Renderer::Gl)), None, "a kept failure stays");
        assert_eq!(Pick::Environment.relaunch_with("wgpu error"), None);
    }

    #[test]
    fn the_failed_choice_is_kept_for_this_version_and_cleared() {
        let d = tempfile::tempdir().unwrap();
        let dir = d.path().join("config");
        assert_eq!(failed_choice(&dir, "0.7.0"), None);
        set_failed_choice(&dir, "0.7.0", Some(Renderer::Gl));
        assert_eq!(failed_choice(&dir, "0.7.0"), Some(Renderer::Gl));
        assert_eq!(remembered(&dir, "0.7.0"), None, "the chain's file isn't touched");
        assert_eq!(failed_choice(&dir, "0.7.1"), None, "an update tries the choice again");
        set_failed_choice(&dir, "0.7.0", None);
        assert_eq!(failed_choice(&dir, "0.7.0"), None);
        set_failed_choice(&dir, "0.7.0", None);
        for text in ["", "format=1\napp=0.7.0\nrenderer=gl\nstate=trying", "format=1\napp=0.7.0\nrenderer=metal\nstate=failed", "\u{0}\u{ff}"] {
            std::fs::write(chosen_file(&dir), text).unwrap();
            assert_eq!(failed_choice(&dir, "0.7.0"), None, "{text:?}");
        }
    }

    /// Settings shows the engine's titles and stores its words; the app's are the same ones.
    #[test]
    fn every_choice_but_automatic_is_a_renderer_with_the_same_word_and_title() {
        let renderers: Vec<Renderer> = RendererChoice::ALL.into_iter().filter_map(Renderer::chosen).collect();
        assert_eq!(renderers, CHAIN, "each renderer once, Automatic none");
        for r in CHAIN {
            assert_eq!(Renderer::chosen(r.choice()), Some(r));
            assert_eq!(Renderer::from_name(r.choice().name()), Some(r), "the remembered file reads Settings' words");
        }
    }

    #[test]
    fn names_round_trip() {
        for r in CHAIN {
            assert_eq!(Renderer::from_name(r.name()), Some(r));
        }
        assert_eq!(Renderer::Gl.next(), None);
    }
}
