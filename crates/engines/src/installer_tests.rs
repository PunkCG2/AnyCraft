//! The installer against local HTTPS servers: hashes, retries, mirrors, resuming, the pin marker,
//! terms, cancelling, and the layout a recipe builds. Nothing here touches the network.

use super::*;
use crate::install::download_tests::{Server, Tls};
use crate::recipes::{Artifact, Check, LicenceFile, Mode, Recipe, Terms};
use craft_anything_platform::sync::Mutex;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

fn leak<T>(v: T) -> &'static T {
    Box::leak(Box::new(v))
}

fn leak_str(s: &str) -> &'static str {
    Box::leak(s.to_string().into_boxed_str())
}

fn sha(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn http(body: &[u8]) -> Vec<u8> {
    let mut out = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len()).into_bytes();
    out.extend_from_slice(body);
    out
}

fn status(code: u16) -> Vec<u8> {
    format!("HTTP/1.1 {code} Nope\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").into_bytes()
}

/// The program name `yara` has on this computer: the fixture archive holds it.
fn yara_exe() -> &'static str {
    crate::engine("yara").and_then(|e| e.host_exes().first().copied()).unwrap_or("yara")
}

/// A zip holding a yara program and a text file next to it.
fn yara_zip(extra: &[(&str, &[u8])]) -> Vec<u8> {
    let mut files: Vec<(&str, &[u8])> = vec![(yara_exe(), b"MZ pretend program"), ("README.txt", b"read me")];
    files.extend_from_slice(extra);
    craft_anything_testkit::electron::zip_stored(&files)
}

fn artifact(urls: &[String], sha256: &str, size: u64) -> Artifact {
    let mirrors: Vec<&'static str> = urls.iter().skip(1).map(|u| leak_str(u)).collect();
    Artifact {
        name: "yara",
        url: leak_str(urls.first().map_or("", String::as_str)),
        mirrors: Box::leak(mirrors.into_boxed_slice()),
        sha256: leak_str(sha256),
        size,
        format: ArchiveFormat::Zip,
    }
}

/// A recipe for `yara` that unpacks one zip, with the given extras.
fn yara_recipe(a: Artifact, change: impl FnOnce(&mut Recipe)) -> &'static [Recipe] {
    let mut r = Recipe {
        engine: "yara",
        os: None,
        arch: None,
        kind: Kind::Steps,
        version: "1.0",
        licence: "BSD-3-Clause",
        licence_in_archive: &["README.txt"],
        installed_bytes: 1,
        terms: None,
        needs: None,
        artifacts: leak([a]),
        licences: &[],
        mode: Mode::Replace,
        steps: leak([Step::Unpack { artifact: "yara", into: Dest::Stage(""), strip: "", include: &[], exclude: &[] }]),
        check: Check { files: leak([yara_exe(), "README.txt"]), runs: &[] },
    };
    change(&mut r);
    leak([r])
}

fn env(tls: &Tls, recipes: &'static [Recipe]) -> Env {
    Env { recipes, os: "windows", arch: "x86_64", agent: tls.agent.clone(), attempts: 2, retry_delay: Duration::ZERO }
}

fn run(env: &Env, store: &Path, options: impl FnOnce(Options) -> Options, engines: &[&str]) -> InstallReport {
    let selection = Selection { engines: engines.iter().map(|e| e.to_string()).collect(), ..Selection::default() };
    install_in(env, &selection, &options(Options::new(store)), &|_| {}).unwrap()
}

fn only(report: &InstallReport) -> &EngineResult {
    assert_eq!(report.results.len(), 1, "{report:?}");
    &report.results[0]
}

/// Nothing of an install is left in the store but engine folders.
fn assert_no_leftovers(store: &Path) {
    let work = store.join(WORK_DIR);
    let stages: Vec<_> =
        std::fs::read_dir(&work).into_iter().flatten().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).filter(|n| n != "dl").collect();
    assert!(stages.is_empty(), "stage folders left behind: {stages:?}");
}

#[test]
fn a_download_that_doesnt_match_its_hash_is_refused_and_nothing_is_installed() {
    let tls = Tls::new();
    let zip = yara_zip(&[]);
    let size = zip.len() as u64;
    let server = Server::start(Some(tls.server.clone()), move |_| http(&zip));
    let recipes = yara_recipe(artifact(&[format!("{}/yara.zip", server.url)], &"0".repeat(64), size), |_| {});
    let store = tempfile::tempdir().unwrap();
    let report = run(&env(&tls, recipes), store.path(), |o| o, &["yara"]);
    let r = only(&report);
    assert_eq!(r.status, Status::Failed);
    assert_eq!(r.error.as_ref().map(|e| e.code), Some(ErrorCode::FileHashMismatch), "{r:?}");
    assert!(!report.ok);
    assert!(!store.path().join("yara").exists(), "no engine folder");
    assert_no_leftovers(store.path());
    let downloads: Vec<_> = std::fs::read_dir(store.path().join(WORK_DIR).join("dl")).into_iter().flatten().flatten().collect();
    assert!(downloads.is_empty(), "the refused file was deleted: {downloads:?}");
}

#[test]
fn a_cut_download_is_tried_again_then_the_mirror_is_used() {
    let tls = Tls::new();
    let zip = yara_zip(&[]);
    let broken = Server::start(Some(tls.server.clone()), |_| status(503));
    let good = Server::start(Some(tls.server.clone()), {
        let zip = zip.clone();
        move |_| http(&zip)
    });
    let urls = [format!("{}/yara.zip", broken.url), format!("{}/yara.zip", good.url)];
    let recipes = yara_recipe(artifact(&urls, &sha(&zip), zip.len() as u64), |_| {});
    let store = tempfile::tempdir().unwrap();
    let report = run(&env(&tls, recipes), store.path(), |o| o, &["yara"]);
    assert_eq!(only(&report).status, Status::Installed, "{report:?}");
    assert_eq!(broken.seen.load(Ordering::SeqCst), 2, "the first address was tried twice");
    assert_eq!(good.seen.load(Ordering::SeqCst), 1, "then the mirror once");
    assert_eq!(std::fs::read(store.path().join("yara").join("README.txt")).unwrap(), b"read me");
}

#[test]
fn a_failure_that_clears_up_is_retried_on_the_same_address() {
    let tls = Tls::new();
    let zip = yara_zip(&[]);
    let calls = Arc::new(AtomicUsize::new(0));
    let server = Server::start(Some(tls.server.clone()), {
        let (zip, calls) = (zip.clone(), calls.clone());
        move |_| if calls.fetch_add(1, Ordering::SeqCst) == 0 { status(504) } else { http(&zip) }
    });
    let recipes = yara_recipe(artifact(&[format!("{}/yara.zip", server.url)], &sha(&zip), zip.len() as u64), |_| {});
    let store = tempfile::tempdir().unwrap();
    let report = run(&env(&tls, recipes), store.path(), |o| o, &["yara"]);
    assert_eq!(only(&report).status, Status::Installed, "{report:?}");
    assert_eq!(server.seen.load(Ordering::SeqCst), 2);
}

#[test]
fn a_file_that_is_gone_is_not_asked_for_twice() {
    let tls = Tls::new();
    let gone = Server::start(Some(tls.server.clone()), |_| status(404));
    let recipes = yara_recipe(artifact(&[format!("{}/yara.zip", gone.url)], &"1".repeat(64), 10), |_| {});
    let store = tempfile::tempdir().unwrap();
    let report = run(&env(&tls, recipes), store.path(), |o| o, &["yara"]);
    assert_eq!(only(&report).status, Status::Failed);
    assert_eq!(gone.seen.load(Ordering::SeqCst), 1, "a 404 doesn't clear up");
}

#[test]
fn a_cut_off_download_continues_where_it_stopped() {
    let tls = Tls::new();
    let filler: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
    let zip = yara_zip(&[("big.bin", &filler)]);
    let requests = Arc::new(Mutex::new(Vec::<String>::new()));
    let calls = Arc::new(AtomicUsize::new(0));
    let cut = zip.len() / 3;
    let server = Server::start(Some(tls.server.clone()), {
        let (zip, requests, calls) = (zip.clone(), requests.clone(), calls.clone());
        move |request| {
            requests.lock().unwrap().push(request.to_ascii_lowercase());
            let wanted =
                request.to_ascii_lowercase().split("range: bytes=").nth(1).and_then(|r| r.split('-').next()).and_then(|n| n.trim().parse::<usize>().ok());
            match (calls.fetch_add(1, Ordering::SeqCst), wanted) {
                // The first answer promises everything and is cut short.
                (0, _) => {
                    let mut out = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", zip.len()).into_bytes();
                    out.extend_from_slice(&zip[..cut]);
                    out
                }
                (_, Some(from)) => {
                    let rest = &zip[from..];
                    let mut out = format!(
                        "HTTP/1.1 206 Partial Content\r\nContent-Length: {}\r\nContent-Range: bytes {from}-{}/{}\r\nConnection: close\r\n\r\n",
                        rest.len(),
                        zip.len() - 1,
                        zip.len()
                    )
                    .into_bytes();
                    out.extend_from_slice(rest);
                    out
                }
                (_, None) => http(&zip),
            }
        }
    });
    let recipes = yara_recipe(artifact(&[format!("{}/yara.zip", server.url)], &sha(&zip), zip.len() as u64), |_| {});
    let store = tempfile::tempdir().unwrap();
    let report = run(&env(&tls, recipes), store.path(), |o| o, &["yara"]);
    let r = only(&report);
    assert_eq!(r.status, Status::Installed, "{report:?}");
    let seen = requests.lock().unwrap().clone();
    assert_eq!(seen.len(), 2, "{seen:?}");
    assert!(!seen[0].contains("range:") && seen[1].contains("range: bytes="), "the second request asks to continue: {seen:?}");
    assert!(
        r.downloaded_bytes <= zip.len() as u64 + 1024 && r.downloaded_bytes >= zip.len() as u64,
        "nothing was fetched twice: {} of {}",
        r.downloaded_bytes,
        zip.len()
    );
    assert_eq!(std::fs::read(store.path().join("yara").join("big.bin")).unwrap(), filler);
}

#[test]
fn a_server_that_ignores_the_range_request_gets_the_file_from_the_start() {
    let tls = Tls::new();
    let zip = yara_zip(&[("big.bin", &[7u8; 50_000])]);
    let calls = Arc::new(AtomicUsize::new(0));
    let server = Server::start(Some(tls.server.clone()), {
        let (zip, calls) = (zip.clone(), calls.clone());
        move |_| {
            if calls.fetch_add(1, Ordering::SeqCst) == 0 {
                let mut out = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", zip.len()).into_bytes();
                out.extend_from_slice(&zip[..1000]);
                out
            } else {
                // A plain 200 with the whole file, whatever the request asked.
                http(&zip)
            }
        }
    });
    let recipes = yara_recipe(artifact(&[format!("{}/yara.zip", server.url)], &sha(&zip), zip.len() as u64), |_| {});
    let store = tempfile::tempdir().unwrap();
    let report = run(&env(&tls, recipes), store.path(), |o| o, &["yara"]);
    assert_eq!(only(&report).status, Status::Installed, "{report:?}");
}

#[test]
fn a_whole_partial_download_is_checked_instead_of_fetched_again() {
    let tls = Tls::new();
    let zip = yara_zip(&[]);
    let server = Server::start(Some(tls.server.clone()), {
        let zip = zip.clone();
        move |_| http(&zip)
    });
    let recipes = yara_recipe(artifact(&[format!("{}/yara.zip", server.url)], &sha(&zip), zip.len() as u64), |_| {});
    let store = tempfile::tempdir().unwrap();
    // Cancelled while it was being checked: every byte is already there.
    let dl = store.path().join(WORK_DIR).join("dl");
    std::fs::create_dir_all(&dl).unwrap();
    std::fs::write(dl.join(format!("{}.part", sha(&zip))), &zip).unwrap();
    let report = run(&env(&tls, recipes), store.path(), |o| o, &["yara"]);
    assert_eq!(only(&report).status, Status::Installed, "{report:?}");
    assert_eq!(server.seen.load(Ordering::SeqCst), 0, "nothing was downloaded again");
}

#[test]
fn a_second_install_into_the_same_store_is_refused_while_one_runs() {
    let store = tempfile::tempdir().unwrap();
    let held = lock_store(store.path()).unwrap();
    assert!(lock_store(store.path()).is_err(), "the second one is refused");
    drop(held);
    assert!(lock_store(store.path()).is_ok(), "free again once the first ends");
}

#[test]
fn a_folder_craft_anything_did_not_install_is_kept_not_deleted() {
    let tls = Tls::new();
    let zip = yara_zip(&[]);
    let server = Server::start(Some(tls.server.clone()), {
        let zip = zip.clone();
        move |_| http(&zip)
    });
    let recipes = yara_recipe(artifact(&[format!("{}/yara.zip", server.url)], &sha(&zip), zip.len() as u64), |_| {});
    let store = tempfile::tempdir().unwrap();
    // The store points at a folder the person uses, which already has a `yara` folder of theirs.
    std::fs::create_dir_all(store.path().join("yara")).unwrap();
    std::fs::write(store.path().join("yara").join("notes.txt"), b"mine").unwrap();
    assert_eq!(only(&run(&env(&tls, recipes), store.path(), |o| o, &["yara"])).status, Status::Installed);
    let kept: Vec<_> = std::fs::read_dir(store.path())
        .unwrap()
        .flatten()
        .filter(|e| e.path().join("notes.txt").is_file())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    assert!(kept.len() == 1 && kept[0] != "yara", "their folder is kept beside the engine: {kept:?}");
}

#[test]
fn installing_again_is_skipped_until_a_pin_changes_or_it_is_forced() {
    let tls = Tls::new();
    let zip = yara_zip(&[]);
    let server = Server::start(Some(tls.server.clone()), {
        let zip = zip.clone();
        move |_| http(&zip)
    });
    let url = format!("{}/yara.zip", server.url);
    let recipes = yara_recipe(artifact(std::slice::from_ref(&url), &sha(&zip), zip.len() as u64), |_| {});
    let store = tempfile::tempdir().unwrap();
    let env1 = env(&tls, recipes);
    assert_eq!(only(&run(&env1, store.path(), |o| o, &["yara"])).status, Status::Installed);
    let marker = std::fs::read_to_string(store.path().join("yara").join(MARKER)).unwrap();
    assert!(marker.starts_with("yara 1.0 "), "{marker}");
    let requests = server.seen.load(Ordering::SeqCst);

    let again = run(&env1, store.path(), |o| o, &["yara"]);
    assert_eq!(only(&again).status, Status::AlreadyInstalled);
    assert!(only(&again).located.is_some());
    assert_eq!(server.seen.load(Ordering::SeqCst), requests, "nothing was downloaded");

    // A marker that doesn't match, or a missing file, installs it again.
    let forced = run(&env1, store.path(), |o| o.force(true), &["yara"]);
    assert_eq!(only(&forced).status, Status::Installed);
    assert!(server.seen.load(Ordering::SeqCst) > requests);
    std::fs::remove_file(store.path().join("yara").join("README.txt")).unwrap();
    std::fs::write(store.path().join("yara").join(MARKER), "yara 0.9 old").unwrap();
    assert_eq!(only(&run(&env1, store.path(), |o| o, &["yara"])).status, Status::Installed, "an older marker installs the new pin");
    assert!(store.path().join("yara").join("README.txt").is_file());

    // A bumped version in the recipe is a different pin.
    let bumped = yara_recipe(artifact(&[url], &sha(&zip), zip.len() as u64), |r| r.version = "1.1");
    assert_eq!(only(&run(&env(&tls, bumped), store.path(), |o| o, &["yara"])).status, Status::Installed);
    assert!(std::fs::read_to_string(store.path().join("yara").join(MARKER)).unwrap().starts_with("yara 1.1 "));
}

#[test]
fn terms_are_asked_for_and_never_assumed_accepted() {
    let tls = Tls::new();
    let zip = yara_zip(&[]);
    let server = Server::start(Some(tls.server.clone()), {
        let zip = zip.clone();
        move |_| http(&zip)
    });
    let terms = Terms { id: "x", name: "The X Terms", url: "https://example.invalid/terms" };
    let recipes = yara_recipe(artifact(&[format!("{}/yara.zip", server.url)], &sha(&zip), zip.len() as u64), |r| r.terms = Some(terms));
    let store = tempfile::tempdir().unwrap();
    let e = env(&tls, recipes);
    let report = run(&e, store.path(), |o| o, &["yara"]);
    let r = only(&report);
    assert_eq!(r.status, Status::TermsNotAccepted);
    assert_eq!(r.terms, Some(terms));
    assert!(!report.ok, "an engine named by id that wasn't installed is a failure");
    assert_eq!(server.seen.load(Ordering::SeqCst), 0, "nothing was downloaded");
    assert!(!store.path().join("yara").exists());
    // Through a profile or `all` it is left out without failing the rest.
    let by_profile = install_in(&e, &Selection::all(), &Options::new(store.path()), &|_| {}).unwrap();
    assert!(by_profile.ok && by_profile.get("yara").is_some_and(|r| r.status == Status::TermsNotAccepted), "{by_profile:?}");
    assert_eq!(server.seen.load(Ordering::SeqCst), 0);

    let accepted = run(&e, store.path(), |o| o.accept_terms(true), &["yara"]);
    assert_eq!(only(&accepted).status, Status::Installed, "{accepted:?}");
}

/// adb is refused without the terms in the real table, before any request (this runs offline).
#[test]
fn adb_needs_the_android_terms_accepted_first() {
    let store = tempfile::tempdir().unwrap();
    let report = install(&Selection::engine("adb"), &Options::new(store.path()), &|_| {}).unwrap();
    let r = only(&report);
    assert_eq!(r.status, Status::TermsNotAccepted, "{r:?}");
    assert_eq!(r.terms.map(|t| t.url), Some("https://developer.android.com/studio/terms"));
    assert_eq!(r.downloaded_bytes, 0);
    assert!(!report.ok);
    assert!(!store.path().join("adb").exists());
    // The profile leaves adb out and says why, and what it asked for shows the terms first.
    let terms = terms_needed(&Selection::profile("android")).unwrap();
    assert_eq!(terms.iter().map(|(id, _)| *id).collect::<Vec<_>>(), ["adb"]);
    // Through the older single-engine function too.
    let err = install::install("adb", store.path(), None, None, &|_| {}).unwrap_err();
    assert_eq!(err.code, ErrorCode::ConsentRequired);
}

#[test]
fn a_cancelled_install_leaves_no_half_installed_engine() {
    let tls = Tls::new();
    let filler = vec![9u8; 2_000_000];
    let zip = yara_zip(&[("big.bin", &filler)]);
    let server = Server::start(Some(tls.server.clone()), {
        let zip = zip.clone();
        move |_| http(&zip)
    });
    let recipes = yara_recipe(artifact(&[format!("{}/yara.zip", server.url)], &sha(&zip), zip.len() as u64), |_| {});
    let e = env(&tls, recipes);
    let store = tempfile::tempdir().unwrap();
    // Stopped as soon as the server has been asked.
    let seen = server.seen.clone();
    let cancel: Cancel = Arc::new(move || seen.load(Ordering::SeqCst) > 0);
    let report = run(&e, store.path(), |o| o.cancel(cancel), &["yara"]);
    assert_eq!(only(&report).status, Status::Cancelled, "{report:?}");
    assert!(report.cancelled && !report.ok);
    assert!(!store.path().join("yara").exists(), "no engine folder");
    assert_no_leftovers(store.path());

    // Stopped after everything is downloaded, before the swap: an older install is untouched.
    let store = tempfile::tempdir().unwrap();
    assert_eq!(only(&run(&e, store.path(), |o| o, &["yara"])).status, Status::Installed);
    let old = std::fs::read(store.path().join("yara").join(yara_exe())).unwrap();
    std::fs::write(store.path().join("yara").join(MARKER), "yara 0.1 older").unwrap();
    let tripped = Arc::new(AtomicBool::new(false));
    let phases = {
        let tripped = tripped.clone();
        move |p: &Progress| {
            if p.phase == Phase::Checking {
                tripped.store(true, Ordering::SeqCst);
            }
        }
    };
    let flag = tripped.clone();
    let cancel: Cancel = Arc::new(move || flag.load(Ordering::SeqCst));
    let selection = Selection::engine("yara");
    let report = install_in(&e, &selection, &Options::new(store.path()).cancel(cancel), &phases).unwrap();
    assert_eq!(only(&report).status, Status::Cancelled, "{report:?}");
    assert_eq!(std::fs::read(store.path().join("yara").join(yara_exe())).unwrap(), old, "the old install is as it was");
    assert_eq!(std::fs::read_to_string(store.path().join("yara").join(MARKER)).unwrap(), "yara 0.1 older");
    assert_no_leftovers(store.path());
}

#[test]
fn an_install_that_fails_its_check_leaves_nothing_behind() {
    let tls = Tls::new();
    let zip = yara_zip(&[]);
    let server = Server::start(Some(tls.server.clone()), {
        let zip = zip.clone();
        move |_| http(&zip)
    });
    let recipes = yara_recipe(artifact(&[format!("{}/yara.zip", server.url)], &sha(&zip), zip.len() as u64), |r| {
        r.check = Check { files: leak([yara_exe(), "NOT-IN-THE-ARCHIVE.txt"]), runs: &[] };
    });
    let store = tempfile::tempdir().unwrap();
    let report = run(&env(&tls, recipes), store.path(), |o| o, &["yara"]);
    let r = only(&report);
    assert_eq!(r.status, Status::Failed);
    assert!(r.message.as_deref().unwrap_or_default().contains("NOT-IN-THE-ARCHIVE.txt"), "{r:?}");
    assert!(!store.path().join("yara").exists());
    assert_no_leftovers(store.path());
}

#[test]
fn a_download_two_engines_share_is_fetched_once() {
    let tls = Tls::new();
    // The archive holds the program of both engines.
    let rtl_exe = crate::engine("rtl433").and_then(|e| e.host_exes().first().copied()).unwrap_or("rtl_433");
    let zip = yara_zip(&[(rtl_exe, b"second program")]);
    let server = Server::start(Some(tls.server.clone()), {
        let zip = zip.clone();
        move |_| http(&zip)
    });
    let a = artifact(&[format!("{}/yara.zip", server.url)], &sha(&zip), zip.len() as u64);
    // Two recipes (yara and rtl_433 here) over the same archive, as gdb and objdump are.
    let first = yara_recipe(a, |_| {})[0];
    let second = {
        let mut r = yara_recipe(a, |_| {})[0];
        r.engine = "rtl433";
        r.check = Check { files: leak(["README.txt"]), runs: &[] };
        r
    };
    let both: &'static [Recipe] = leak([first, second]);
    let store = tempfile::tempdir().unwrap();
    let report = run(&env(&tls, both), store.path(), |o| o, &["yara", "rtl433"]);
    assert_eq!(server.seen.load(Ordering::SeqCst), 1, "{report:?}");
    assert_eq!(report.get("yara").map(|r| r.status), Some(Status::Installed));
    let rtl = report.get("rtl433").unwrap();
    assert_eq!(rtl.downloaded_bytes, 0, "the second engine used the file the first fetched");
}

#[test]
fn a_recipe_lays_out_the_stage_prunes_and_adds_licences() {
    let tls = Tls::new();
    let zip = craft_anything_testkit::electron::zip_stored(&[
        ("pkg/bin/tool.exe", b"program"),
        ("pkg/bin/gui.exe", b"window"),
        ("pkg/share/data.txt", b"data"),
        ("pkg/docs/manual.html", b"<html>"),
        ("other/ignored.txt", b"outside"),
    ]);
    let licence_body = b"The licence text".to_vec();
    let zip_server = Server::start(Some(tls.server.clone()), {
        let zip = zip.clone();
        move |_| http(&zip)
    });
    let licence_server = Server::start(Some(tls.server.clone()), {
        let body = licence_body.clone();
        move |_| http(&body)
    });
    let mut a = artifact(&[format!("{}/x.zip", zip_server.url)], &sha(&zip), zip.len() as u64);
    a.name = "pkg";
    let licences: &'static [LicenceFile] =
        leak([LicenceFile { to: "licenses/pkg/LICENSE", url: leak_str(&format!("{}/LICENSE", licence_server.url)), sha256: leak_str(&sha(&licence_body)) }]);
    let recipes = yara_recipe(a, |r| {
        r.licences = licences;
        r.steps = leak([
            Step::Unpack { artifact: "pkg", into: Dest::Scratch, strip: "pkg/", include: &[], exclude: &["docs"] },
            Step::Place { artifact: "pkg", from: "bin", to: "" },
            Step::Place { artifact: "pkg", from: "share/data.txt", to: "data/" },
            Step::Prune(&["gui.exe", "*.html"]),
            Step::Text { to: "NOTE.md", text: "kept" },
        ]);
        r.check = Check { files: leak(["tool.exe", "data/data.txt", "NOTE.md"]), runs: &[] };
    });
    // The program name is only found by `locate` for the real engine; this recipe is checked by its files.
    let store = tempfile::tempdir().unwrap();
    let report = run(&env(&tls, recipes), store.path(), |o| o, &["yara"]);
    let r = only(&report);
    // A stage without the engine's program is refused even when the recipe's own files are all there.
    assert_eq!(r.status, Status::Failed, "{r:?}");
    assert!(r.message.as_deref().unwrap_or_default().contains("program"), "{r:?}");

    // With the program in it, the layout comes out as the recipe says.
    let recipes = yara_recipe(artifact(&[format!("{}/x.zip", zip_server.url)], &sha(&zip), zip.len() as u64), |r| {
        r.artifacts = leak([Artifact { name: "pkg", ..artifact(&[format!("{}/x.zip", zip_server.url)], &sha(&zip), zip.len() as u64) }]);
        r.licences = licences;
        let exe = yara_exe();
        r.steps = leak([
            Step::Unpack { artifact: "pkg", into: Dest::Scratch, strip: "pkg/", include: &[], exclude: &["docs"] },
            Step::Place { artifact: "pkg", from: "bin/tool.exe", to: exe },
            Step::Place { artifact: "pkg", from: "share", to: "" },
            Step::Place { artifact: "pkg", from: "bin/gui.exe", to: "gui.exe" },
            Step::Prune(&["gui.exe", "*.html"]),
            Step::Text { to: "NOTE.md", text: "kept" },
        ]);
        r.check = Check { files: leak([exe, "data.txt", "NOTE.md", "licenses/pkg/LICENSE"]), runs: &[] };
    });
    let report = run(&env(&tls, recipes), store.path(), |o| o, &["yara"]);
    assert_eq!(only(&report).status, Status::Installed, "{report:?}");
    let dir = store.path().join("yara");
    assert_eq!(std::fs::read(dir.join(yara_exe())).unwrap(), b"program");
    assert_eq!(std::fs::read(dir.join("data.txt")).unwrap(), b"data", "a folder placed with an empty target merges into the root");
    assert!(!dir.join("gui.exe").exists(), "pruned");
    assert!(!dir.join("docs").exists() && !dir.join("manual.html").exists(), "excluded when unpacking");
    assert_eq!(std::fs::read(dir.join("licenses/pkg/LICENSE")).unwrap(), licence_body);
    assert_eq!(std::fs::read_to_string(dir.join("NOTE.md")).unwrap(), "kept");
}

#[test]
fn a_merge_install_replaces_only_its_folders() {
    let tls = Tls::new();
    let zip = craft_anything_testkit::electron::zip_stored(&[("bin/extractor.exe", b"new"), ("licenses/x/LICENSE", b"text")]);
    let server = Server::start(Some(tls.server.clone()), {
        let zip = zip.clone();
        move |_| http(&zip)
    });
    let recipes = yara_recipe(artifact(&[format!("{}/x.zip", server.url)], &sha(&zip), zip.len() as u64), |r| {
        r.mode = Mode::Merge(&["bin", "licenses"]);
        r.needs = Some(Need::File("own-program.exe"));
        r.check = Check { files: &["bin/extractor.exe", "licenses/x/LICENSE"], runs: &[] };
    });
    let e = env(&tls, recipes);
    let store = tempfile::tempdir().unwrap();
    // The program the extractors belong to must be there first.
    let report = run(&e, store.path(), |o| o, &["yara"]);
    assert_eq!(only(&report).status, Status::MissingPrerequisite, "{report:?}");
    assert_eq!(server.seen.load(Ordering::SeqCst), 0, "nothing was downloaded");

    let dir = store.path().join("yara");
    std::fs::create_dir_all(dir.join("bin")).unwrap();
    std::fs::write(dir.join("own-program.exe"), b"mine").unwrap();
    std::fs::write(dir.join("bin/old-extractor.exe"), b"old").unwrap();
    let report = run(&e, store.path(), |o| o, &["yara"]);
    assert_eq!(only(&report).status, Status::Installed, "{report:?}");
    assert_eq!(std::fs::read(dir.join("own-program.exe")).unwrap(), b"mine", "the program beside it stays");
    assert!(!dir.join("bin/old-extractor.exe").exists(), "its own folder is replaced whole");
    let kept: Vec<_> =
        std::fs::read_dir(&dir).unwrap().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).filter(|n| n.contains(".kept-")).collect();
    assert!(kept.is_empty(), "the package's own folders are replaced, not kept aside: {kept:?}");
    assert_eq!(std::fs::read(dir.join("bin/extractor.exe")).unwrap(), b"new");
    assert!(dir.join(MARKER).is_file());
}

#[test]
fn http_downloads_are_refused() {
    let tls = Tls::new();
    let recipes = yara_recipe(artifact(&["http://localhost:1/yara.zip".to_string()], &"2".repeat(64), 10), |_| {});
    let store = tempfile::tempdir().unwrap();
    let report = run(&env(&tls, recipes), store.path(), |o| o, &["yara"]);
    let r = only(&report);
    assert_eq!(r.status, Status::Failed);
    assert!(r.error.as_ref().is_some_and(|e| e.message.contains("https")), "{r:?}");
}

#[test]
fn progress_reports_each_phase_in_order_with_bytes() {
    let tls = Tls::new();
    let filler = vec![3u8; 600_000];
    let zip = yara_zip(&[("big.bin", &filler)]);
    let server = Server::start(Some(tls.server.clone()), {
        let zip = zip.clone();
        move |_| http(&zip)
    });
    let recipes = yara_recipe(artifact(&[format!("{}/yara.zip", server.url)], &sha(&zip), zip.len() as u64), |_| {});
    let store = tempfile::tempdir().unwrap();
    let seen = Mutex::new(Vec::<Progress>::new());
    let report = install_in(&env(&tls, recipes), &Selection::engine("yara"), &Options::new(store.path()), &|p| seen.lock().unwrap().push(p.clone())).unwrap();
    assert!(report.ok, "{report:?}");
    let seen = seen.into_inner().unwrap();
    let phases: Vec<Phase> = seen.iter().map(|p| p.phase).fold(Vec::new(), |mut v, p| {
        if v.last() != Some(&p) {
            v.push(p);
        }
        v
    });
    assert_eq!(phases, [Phase::Downloading, Phase::Verifying, Phase::Extracting, Phase::Checking]);
    assert!(seen.iter().all(|p| p.engine == "yara" && p.index == 0 && p.count == 1));
    let last_download = seen.iter().rfind(|p| p.phase == Phase::Downloading).unwrap();
    assert_eq!((last_download.done, last_download.total), (zip.len() as u64, Some(zip.len() as u64)));
}

// ---- expansion and the catalog (the real table) --------------------------------------------------------

fn sel(profile: &str) -> Selection {
    Selection::profile(profile)
}

#[test]
fn an_engine_that_runs_on_java_brings_java_only_where_there_is_none() {
    assert_eq!(with_java(vec!["jadx"], true, || false), ["java", "jadx"]);
    assert_eq!(with_java(vec!["jadx"], true, || true), ["jadx"], "a Java that is there is used");
    assert_eq!(with_java(vec!["yara"], true, || false), ["yara"]);
    assert_eq!(with_java(vec!["java", "jadx"], true, || false), ["java", "jadx"], "not twice");
    assert_eq!(with_java(vec!["jadx"], false, || false), ["jadx"], "not where Java can't be installed");
}

#[test]
fn profiles_expand_to_their_engines_without_repeats() {
    assert_eq!(expand(&sel("essential")).unwrap(), ["objdump", "rizin", "yara"]);
    assert_eq!(expand(&sel("android")).unwrap(), ["java", "jadx", "apktool", "vineflower", "adb"]);
    assert_eq!(expand(&sel("network")).unwrap(), ["tshark", "mitmdump"]);
    assert_eq!(expand(&sel("debug")).unwrap(), ["gdb"]);
    assert_eq!(expand(&sel("firmware")).unwrap(), ["unblob"]);
    assert_eq!(expand(&sel("deep")).unwrap(), expand(&sel("programs")).unwrap());
    assert!(expand(&sel("deep")).unwrap().contains(&"ghidra"));
    let mixed = Selection { engines: vec!["yara".into(), "ADB".into()], profiles: vec!["essential".into(), "android".into()], all: false, skip: Vec::new() };
    let ids = expand(&mixed).unwrap();
    assert_eq!(ids.iter().filter(|i| **i == "yara").count(), 1);
    assert_eq!(ids.iter().filter(|i| **i == "adb").count(), 1);
    assert_eq!(ids.len(), 8, "essential (3) and android (5) share nothing: {ids:?}");
    // Left out of what the rest names, and only a real engine can be.
    let without = Selection { skip: vec!["ADB".into()], ..sel("android") };
    assert!(!expand(&without).unwrap().contains(&"adb"));
    assert!(expand(&Selection { skip: vec!["nope".into()], ..sel("android") }).is_err());
}

#[test]
fn unknown_names_and_empty_requests_are_refused_with_what_exists() {
    let e = expand(&sel("nope")).unwrap_err();
    assert_eq!(e.code, ErrorCode::BadInput);
    assert!(e.remediation.unwrap().contains("essential"));
    assert_eq!(expand(&Selection::engine("not-an-engine")).unwrap_err().code, ErrorCode::BadInput);
    assert_eq!(expand(&Selection::default()).unwrap_err().code, ErrorCode::BadInput);
}

#[test]
fn all_is_every_engine_that_can_be_installed_here() {
    let all = expand(&Selection::all()).unwrap();
    assert_eq!(all, installable_ids());
    assert_eq!(expand(&sel("all")).unwrap(), all);
    for id in &all {
        assert!(crate::engine(id).is_some_and(ExternalEngine::installable_here), "{id}");
    }
    // Everything installable on this computer is in `all`, and adb is, wherever it has a pin.
    assert!(all.contains(&"adb") && all.contains(&"jadx"));
    #[cfg(windows)]
    for id in ["ghidra", "java", "tshark", "yara", "rtl433", "mitmdump", "gdb", "objdump", "unblob", "ilspy", "rizin"] {
        assert!(all.contains(&id), "{id} is installable on Windows");
    }
}

#[test]
fn the_catalog_has_sizes_for_every_engine_and_profile() {
    let store = tempfile::tempdir().unwrap();
    let c = catalog(store.path());
    assert!(!c.engines.is_empty());
    for e in &c.engines {
        assert!(e.installable && e.download_bytes > 0 && e.installed_bytes > 0, "{e:?}");
        assert!(e.version.is_some() && e.licence.is_some(), "{e:?}");
        assert!(!e.installed);
    }
    let by_id = |id: &str| c.engines.iter().find(|e| e.id == id);
    for p in &c.profiles {
        let sum: u64 = p.engines.iter().filter_map(|id| by_id(id)).map(|e| e.download_bytes).sum();
        assert_eq!(p.download_bytes, sum, "{}", p.id);
        assert_eq!(p.to_download_bytes, p.download_bytes, "{}: nothing is installed yet", p.id);
        assert!(!p.installed || p.engines.is_empty());
    }
    let android = c.profiles.iter().find(|p| p.id == "android").unwrap();
    assert!(android.terms.iter().any(|t| t.url == "https://developer.android.com/studio/terms"));
    assert_eq!(android.engines, ["java", "jadx", "apktool", "vineflower", "adb"]);
    let all = c.profiles.iter().find(|p| p.id == "all").unwrap();
    assert!(all.download_bytes >= c.profiles.iter().filter(|p| p.id != "all").map(|p| p.download_bytes).max().unwrap_or(0));

    // A program put in the store without the installer (no marker) is there: it is not offered
    // for download again, and it is not counted as one Craft Anything installed.
    let apktool = crate::engine("apktool").unwrap();
    std::fs::create_dir_all(store.path().join(apktool.store_folder())).unwrap();
    std::fs::write(store.path().join("apktool").join("apktool.jar"), b"PK").unwrap();
    let c = catalog(store.path());
    assert!(c.engines.iter().any(|e| e.id == "apktool" && e.installed && !e.managed));
    let android = c.profiles.iter().find(|p| p.id == "android").unwrap();
    assert!(android.to_download_bytes < android.download_bytes, "an engine already there is not downloaded again");

    // A marker for another release is an older install of ours: offered again.
    std::fs::write(store.path().join("apktool").join(MARKER), "apktool 0.0.1 old").unwrap();
    let c = catalog(store.path());
    assert!(c.engines.iter().any(|e| e.id == "apktool" && !e.installed));

    // With this recipe's marker and its files it is counted as installed and drops out of what is
    // left to download.
    let recipe = Env::production().recipe("apktool").unwrap();
    let plan = Plan::new(apktool, recipe).unwrap();
    std::fs::write(store.path().join("apktool").join(MARKER), plan.pin_id(recipe)).unwrap();
    let files: Vec<&str> = recipe.check.files.iter().copied().chain(recipe.licences.iter().map(|l| l.to)).collect();
    if let Some(first) = files.first() {
        // A file of the install gone: not this install any more.
        let c = catalog(store.path());
        assert!(c.engines.iter().any(|e| e.id == "apktool" && !e.installed), "{first} is missing");
    }
    for f in files {
        let path = store.path().join("apktool").join(f);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, b"x").unwrap();
    }
    let c = catalog(store.path());
    assert!(c.engines.iter().any(|e| e.id == "apktool" && e.installed && e.managed));
    let android = c.profiles.iter().find(|p| p.id == "android").unwrap();
    assert!(android.to_download_bytes < android.download_bytes);
}
