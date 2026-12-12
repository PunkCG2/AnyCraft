//! A runtime that keeps everything in memory, for tests of everything above the runtime.
//!
//! It has no display or app: a test plays the app by changing files with [`FakeRuntime::set_file`].
//! Screenshots are small real PNGs whose pixels follow the input received, so "the screen changed"
//! is observable. Failures can be scripted (`fail_removals`, `reachable`).

use super::{BuildRuntime, Cancel, ContainerSpec, FileHash, FileRead, FsChange, IMAGE_REPO, PathKind, RuntimeInfo, SEED_REPO, bad_input, safe_container_path};
use craft_anything_evidence::{ErrorCode, ToolError, sha256_hex};
use craft_anything_platform::sync::Mutex;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, PoisonError};

type Files = BTreeMap<String, Vec<u8>>;

#[derive(Default)]
struct Container {
    base: Files,
    files: Files,
    /// Every input received, one line each; secrets arrive only through `stdin_seen`.
    inputs: Vec<String>,
    stdin_seen: Vec<Vec<u8>>,
    launched: Vec<Vec<String>>,
}

#[derive(Default)]
struct State {
    reachable: bool,
    images: BTreeMap<String, Files>,
    containers: BTreeMap<String, Container>,
    builds: usize,
    fail_removals: usize,
    removals_attempted: usize,
    build_files: Files,
}

/// The in-memory runtime.
#[derive(Clone, Default)]
pub struct FakeRuntime(Arc<Mutex<State>>);

impl FakeRuntime {
    pub fn new() -> Self {
        let f = FakeRuntime::default();
        f.with(|s| s.reachable = true);
        f
    }

    fn with<T>(&self, f: impl FnOnce(&mut State) -> T) -> T {
        f(&mut self.0.lock().unwrap_or_else(PoisonError::into_inner))
    }

    /// Files every newly built image holds.
    pub fn set_image_files(&self, files: &[(&str, &[u8])]) {
        self.with(|s| s.build_files = files.iter().map(|(p, b)| ((*p).to_string(), b.to_vec())).collect());
    }

    /// Play the app: write a file in a container.
    pub fn set_file(&self, container: &str, path: &str, bytes: &[u8]) {
        self.with(|s| {
            if let Some(c) = s.containers.get_mut(container) {
                c.files.insert(path.to_string(), bytes.to_vec());
            }
        });
    }

    /// Play the app: delete a file in a container.
    pub fn delete_file(&self, container: &str, path: &str) {
        self.with(|s| {
            if let Some(c) = s.containers.get_mut(container) {
                c.files.remove(path);
            }
        });
    }

    pub fn set_reachable(&self, yes: bool) {
        self.with(|s| s.reachable = yes);
    }

    /// The next `n` container removals fail (teardown cannot be confirmed).
    pub fn fail_removals(&self, n: usize) {
        self.with(|s| s.fail_removals = n);
    }

    pub fn removals_attempted(&self) -> usize {
        self.with(|s| s.removals_attempted)
    }

    pub fn builds(&self) -> usize {
        self.with(|s| s.builds)
    }

    pub fn container_names(&self) -> Vec<String> {
        self.with(|s| s.containers.keys().cloned().collect())
    }

    pub fn image_tags(&self) -> Vec<String> {
        self.with(|s| s.images.keys().cloned().collect())
    }

    /// Input lines (arguments) a container received.
    pub fn inputs(&self, container: &str) -> Vec<String> {
        self.with(|s| s.containers.get(container).map(|c| c.inputs.clone()).unwrap_or_default())
    }

    /// What arrived on standard input of input commands (where typed secrets go).
    pub fn stdin_seen(&self, container: &str) -> Vec<Vec<u8>> {
        self.with(|s| s.containers.get(container).map(|c| c.stdin_seen.clone()).unwrap_or_default())
    }

    pub fn launches(&self, container: &str) -> Vec<Vec<String>> {
        self.with(|s| s.containers.get(container).map(|c| c.launched.clone()).unwrap_or_default())
    }
}

fn crc32(data: &[u8]) -> u32 {
    let mut c = 0xFFFF_FFFFu32;
    for &b in data {
        c ^= u32::from(b);
        for _ in 0..8 {
            c = if c & 1 != 0 { 0xEDB8_8320 ^ (c >> 1) } else { c >> 1 };
        }
    }
    !c
}

fn adler32(data: &[u8]) -> u32 {
    let (mut a, mut b) = (1u32, 0u32);
    for &x in data {
        a = (a + u32::from(x)) % 65521;
        b = (b + a) % 65521;
    }
    (b << 16) | a
}

fn chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    let mut body = kind.to_vec();
    body.extend_from_slice(data);
    out.extend_from_slice(&body);
    out.extend_from_slice(&crc32(&body).to_be_bytes());
}

/// An 8x8 greyscale PNG whose pixels come from `seed`.
fn png(seed: &[u8]) -> Vec<u8> {
    let digest = sha256_hex(seed);
    let px: Vec<u8> = digest.as_bytes().iter().cycle().take(64).copied().collect();
    let mut raw = Vec::new();
    for row in px.chunks(8) {
        raw.push(0);
        raw.extend_from_slice(row);
    }
    let mut z = vec![0x78, 0x01, 0x01];
    z.extend_from_slice(&(raw.len() as u16).to_le_bytes());
    z.extend_from_slice(&(!(raw.len() as u16)).to_le_bytes());
    z.extend_from_slice(&raw);
    z.extend_from_slice(&adler32(&raw).to_be_bytes());
    let mut out = b"\x89PNG\r\n\x1a\n".to_vec();
    let mut ihdr = Vec::new();
    ihdr.extend_from_slice(&8u32.to_be_bytes());
    ihdr.extend_from_slice(&8u32.to_be_bytes());
    ihdr.extend_from_slice(&[8, 0, 0, 0, 0]);
    chunk(&mut out, b"IHDR", &ihdr);
    chunk(&mut out, b"IDAT", &z);
    chunk(&mut out, b"IEND", &[]);
    out
}

fn missing(what: &str) -> ToolError {
    ToolError::new(ErrorCode::NotFound, format!("no such {what}"))
}

impl BuildRuntime for FakeRuntime {
    fn probe(&self, _: &Cancel) -> Result<RuntimeInfo, ToolError> {
        if self.with(|s| s.reachable) {
            Ok(RuntimeInfo { kind: "fake".into(), server_version: "0.0".into() })
        } else {
            Err(ToolError::new(ErrorCode::EngineMissing, "the fake runtime is switched off"))
        }
    }

    fn image_exists(&self, tag: &str, _: &Cancel) -> Result<bool, ToolError> {
        Ok(self.with(|s| s.images.contains_key(tag)))
    }

    fn build_image(&self, tag: &str, context_tar: &[u8], _: &Cancel) -> Result<(), ToolError> {
        if !context_tar.starts_with(b"Dockerfile") {
            return Err(ToolError::new(ErrorCode::ProgramFailed, "the build context has no Dockerfile"));
        }
        self.with(|s| {
            s.builds += 1;
            let files = s.build_files.clone();
            s.images.insert(tag.to_string(), files);
        });
        Ok(())
    }

    fn run_container(&self, spec: &ContainerSpec, _: &Cancel) -> Result<(), ToolError> {
        self.with(|s| {
            let files = s.images.get(&spec.image).cloned().ok_or_else(|| missing("image"))?;
            if s.containers.contains_key(&spec.name) {
                return Err(ToolError::new(ErrorCode::ProgramFailed, "the name is already in use"));
            }
            s.containers.insert(spec.name.clone(), Container { base: files.clone(), files, ..Container::default() });
            Ok(())
        })
    }

    fn launch_app(&self, name: &str, argv: &[String], _: &Cancel) -> Result<(), ToolError> {
        self.with(|s| s.containers.get_mut(name).map(|c| c.launched.push(argv.to_vec())).ok_or_else(|| missing("container")))
    }

    fn screenshot(&self, name: &str, _: &Cancel) -> Result<Vec<u8>, ToolError> {
        self.with(|s| {
            let c = s.containers.get(name).ok_or_else(|| missing("container"))?;
            Ok(png(c.inputs.join("\n").as_bytes()))
        })
    }

    fn xdotool(&self, name: &str, args: &[String], stdin: Option<&[u8]>, _: &Cancel) -> Result<(), ToolError> {
        self.with(|s| {
            let c = s.containers.get_mut(name).ok_or_else(|| missing("container"))?;
            c.inputs.push(args.join(" "));
            if let Some(b) = stdin {
                c.stdin_seen.push(b.to_vec());
            }
            Ok(())
        })
    }

    fn stat(&self, name: &str, path: &str, _: &Cancel) -> Result<PathKind, ToolError> {
        if !safe_container_path(path) {
            return Err(bad_input("the path"));
        }
        self.with(|s| {
            let c = s.containers.get(name).ok_or_else(|| missing("container"))?;
            let dir = format!("{}/", path.trim_end_matches('/'));
            Ok(if c.files.contains_key(path) {
                PathKind::File
            } else if c.files.keys().any(|k| k.starts_with(&dir)) {
                PathKind::Dir
            } else {
                PathKind::Missing
            })
        })
    }

    fn hash_files(&self, name: &str, paths: &[String], _: &Cancel) -> Result<Vec<Option<FileHash>>, ToolError> {
        self.with(|s| {
            let c = s.containers.get(name).ok_or_else(|| missing("container"))?;
            Ok(paths.iter().map(|p| c.files.get(p).map(|b| FileHash { size: b.len() as u64, sha256: sha256_hex(b) })).collect())
        })
    }

    fn read_file(&self, name: &str, path: &str, max_bytes: usize, _: &Cancel) -> Result<Option<FileRead>, ToolError> {
        self.with(|s| {
            let c = s.containers.get(name).ok_or_else(|| missing("container"))?;
            Ok(c.files.get(path).map(|b| FileRead { bytes: b.iter().copied().take(max_bytes).collect(), truncated: b.len() > max_bytes }))
        })
    }

    fn write_file(&self, name: &str, path: &str, bytes: &[u8], _: &Cancel) -> Result<(), ToolError> {
        self.with(|s| {
            let c = s.containers.get_mut(name).ok_or_else(|| missing("container"))?;
            c.files.insert(path.to_string(), bytes.to_vec());
            Ok(())
        })
    }

    fn commit(&self, name: &str, image_tag: &str, _: &Cancel) -> Result<(), ToolError> {
        self.with(|s| {
            let files = s.containers.get(name).map(|c| c.files.clone()).ok_or_else(|| missing("container"))?;
            s.images.insert(image_tag.to_string(), files);
            Ok(())
        })
    }

    fn diff(&self, name: &str, _: &Cancel) -> Result<Vec<FsChange>, ToolError> {
        self.with(|s| {
            let c = s.containers.get(name).ok_or_else(|| missing("container"))?;
            let paths: BTreeSet<&String> = c.base.keys().chain(c.files.keys()).collect();
            Ok(paths
                .into_iter()
                .filter_map(|p| match (c.base.get(p), c.files.get(p)) {
                    (None, Some(_)) => Some(FsChange { kind: 'A', path: p.clone() }),
                    (Some(_), None) => Some(FsChange { kind: 'D', path: p.clone() }),
                    (Some(a), Some(b)) if a != b => Some(FsChange { kind: 'C', path: p.clone() }),
                    _ => None,
                })
                .collect())
        })
    }

    fn remove_container(&self, name: &str, _: &Cancel) -> Result<(), ToolError> {
        self.with(|s| {
            s.removals_attempted += 1;
            if s.fail_removals > 0 {
                s.fail_removals -= 1;
                return Err(ToolError::new(ErrorCode::ProgramFailed, "removing the container failed: device busy"));
            }
            s.containers.remove(name);
            Ok(())
        })
    }

    fn container_exists(&self, name: &str, _: &Cancel) -> Result<bool, ToolError> {
        Ok(self.with(|s| s.containers.contains_key(name)))
    }

    fn remove_image(&self, tag: &str, _: &Cancel) -> Result<(), ToolError> {
        if !tag.starts_with(SEED_REPO) && !tag.starts_with(IMAGE_REPO) {
            return Err(bad_input("the image name"));
        }
        self.with(|s| s.images.remove(tag));
        Ok(())
    }

    fn list_containers(&self, _: &Cancel) -> Result<Vec<String>, ToolError> {
        Ok(self.container_names())
    }

    fn list_seed_images(&self, _: &Cancel) -> Result<Vec<String>, ToolError> {
        Ok(self.image_tags().into_iter().filter(|t| t.starts_with(SEED_REPO)).collect())
    }
}
