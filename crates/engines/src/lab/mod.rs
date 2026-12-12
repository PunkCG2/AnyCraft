//! The build lab: a small Linux "computer" (a container with a virtual display and a light window
//! manager) in which an app can be installed, driven by mouse and keyboard, watched for file
//! changes and checked.
//!
//! Everything that touches a container goes through [`BuildRuntime`]. [`docker::DockerRuntime`] is
//! the real one: it calls the `docker` command line, either a native `docker` on `PATH` or
//! `wsl.exe -e docker` for Docker Engine inside WSL, always through
//! [`craft_anything_platform::process`]. [`fake::FakeRuntime`] keeps everything in memory for tests.
//! Nothing user-supplied reaches a shell: names and packages are checked against allowlists and
//! passed as separate arguments, and the image's own build lines are quoted after validation.

pub mod checks;
pub mod docker;
pub mod fake;
pub mod image;
pub mod secrets;

use craft_anything_evidence::ToolError;
pub use craft_anything_platform::process::Cancel;
use serde::{Deserialize, Serialize};

/// The label every container and image the lab makes carries, so leftovers can be found.
pub const LAB_LABEL: &str = "craft-anything-lab";
/// Repository name of cached application images (`craft-anything-lab:<hash>`).
pub const IMAGE_REPO: &str = "craft-anything-lab";
/// Repository name of seed snapshots (`craft-anything-lab-seed:<id>`).
pub const SEED_REPO: &str = "craft-anything-lab-seed";
/// The X display inside the container.
pub const DISPLAY: &str = ":99";
/// The user the app runs as, and its home folder.
pub const LAB_HOME: &str = "/home/lab";

/// What a probe of the runtime found.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RuntimeInfo {
    /// `docker` or `docker-in-wsl` (or `fake`).
    pub kind: String,
    pub server_version: String,
}

/// How a container is created.
#[derive(Debug, Clone)]
pub struct ContainerSpec {
    pub image: String,
    pub name: String,
    pub allow_network: bool,
    pub memory_mb: u32,
    pub cpus: u32,
}

/// What a path inside a container is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PathKind {
    Missing,
    File,
    Dir,
}

/// One line of `docker diff`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FsChange {
    /// `A` added, `C` changed, `D` deleted.
    pub kind: char,
    pub path: String,
}

/// Size and SHA-256 of a file in a container.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileHash {
    pub size: u64,
    pub sha256: String,
}

/// A file read from a container.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileRead {
    pub bytes: Vec<u8>,
    /// The file was longer than the cap; `bytes` is its start.
    pub truncated: bool,
}

/// A container runtime. Every method is bounded in time, honours `cancel` and returns an error
/// instead of panicking; names are the container name the caller chose in [`ContainerSpec`].
pub trait BuildRuntime: Send + Sync {
    /// Whether the runtime is reachable, and what it is.
    fn probe(&self, cancel: &Cancel) -> Result<RuntimeInfo, ToolError>;
    fn image_exists(&self, tag: &str, cancel: &Cancel) -> Result<bool, ToolError>;
    /// Build `tag` from a tar archive that holds a `Dockerfile` and what it copies.
    fn build_image(&self, tag: &str, context_tar: &[u8], cancel: &Cancel) -> Result<(), ToolError>;
    /// Start a container in the background and return once it exists.
    fn run_container(&self, spec: &ContainerSpec, cancel: &Cancel) -> Result<(), ToolError>;
    /// Start the app (argv, no shell) on the container's display, detached.
    fn launch_app(&self, name: &str, argv: &[String], cancel: &Cancel) -> Result<(), ToolError>;
    /// A PNG of the whole screen.
    fn screenshot(&self, name: &str, cancel: &Cancel) -> Result<Vec<u8>, ToolError>;
    /// Run `xdotool` with these arguments; `stdin` goes to its standard input (never to argv).
    fn xdotool(&self, name: &str, args: &[String], stdin: Option<&[u8]>, cancel: &Cancel) -> Result<(), ToolError>;
    fn stat(&self, name: &str, path: &str, cancel: &Cancel) -> Result<PathKind, ToolError>;
    /// Size and SHA-256 of each path, in order; `None` for a path that is not a regular file.
    fn hash_files(&self, name: &str, paths: &[String], cancel: &Cancel) -> Result<Vec<Option<FileHash>>, ToolError>;
    fn read_file(&self, name: &str, path: &str, max_bytes: usize, cancel: &Cancel) -> Result<Option<FileRead>, ToolError>;
    fn write_file(&self, name: &str, path: &str, bytes: &[u8], cancel: &Cancel) -> Result<(), ToolError>;
    /// Save the container's file system as an image.
    fn commit(&self, name: &str, image_tag: &str, cancel: &Cancel) -> Result<(), ToolError>;
    /// What changed in the container's file system since its image.
    fn diff(&self, name: &str, cancel: &Cancel) -> Result<Vec<FsChange>, ToolError>;
    /// Stop and delete a container; one that is already gone is fine.
    fn remove_container(&self, name: &str, cancel: &Cancel) -> Result<(), ToolError>;
    fn container_exists(&self, name: &str, cancel: &Cancel) -> Result<bool, ToolError>;
    /// Delete an image; one that is already gone is fine.
    fn remove_image(&self, tag: &str, cancel: &Cancel) -> Result<(), ToolError>;
    /// Names of the lab's containers (running or not).
    fn list_containers(&self, cancel: &Cancel) -> Result<Vec<String>, ToolError>;
    /// Tags of the lab's seed snapshots.
    fn list_seed_images(&self, cancel: &Cancel) -> Result<Vec<String>, ToolError>;
}

/// `name` is safe as a container or image name part: lower-case letters, digits, `_`, `-`, `.`.
pub fn safe_name(name: &str) -> bool {
    !name.is_empty() && name.len() <= 80 && name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-' | b'.'))
}

/// `path` is an absolute path inside a container with no NUL or line break.
pub fn safe_container_path(path: &str) -> bool {
    path.starts_with('/') && path.len() <= 1024 && !path.contains(['\0', '\n', '\r']) && !path.split('/').any(|c| c == "..")
}

/// The error for a name or path that failed its check.
pub(crate) fn bad_input(what: &str) -> ToolError {
    ToolError::invalid(format!("{what} is not allowed"))
}
