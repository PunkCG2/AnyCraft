//! The real runtime: the `docker` command line, native or inside WSL.
//!
//! On Windows the usual setup is Docker Engine inside a WSL distribution, called as
//! `wsl.exe -e docker …`. A native `docker` on `PATH` is used first when it answers. Every call is
//! one [`Process`] with a deadline, capped output and the caller's cancel; arguments are separate
//! argv items, so nothing is parsed by a shell on our side. Input that must not appear in a
//! command line (typed secrets) goes through standard input.

use super::{
    BuildRuntime, Cancel, ContainerSpec, DISPLAY, FileHash, FileRead, FsChange, IMAGE_REPO, LAB_LABEL, PathKind, RuntimeInfo, SEED_REPO, bad_input,
    safe_container_path, safe_name,
};
use craft_anything_evidence::{ErrorCode, ToolError};
use craft_anything_platform::process::{Output, Process};
use craft_anything_platform::which::which;
use std::path::PathBuf;
use std::time::Duration;

const QUICK: Duration = Duration::from_secs(60);
const BUILD: Duration = Duration::from_secs(30 * 60);
const MAX_SHOT: usize = 32 * 1024 * 1024;

/// How to reach Docker.
#[derive(Debug, Clone)]
enum Launcher {
    Native(PathBuf),
    /// `wsl.exe -e docker`.
    Wsl(PathBuf),
}

#[derive(Debug, Clone)]
pub struct DockerRuntime {
    launcher: Launcher,
}

/// Why no runtime was found, and what to do about it.
#[derive(Debug, Clone)]
pub struct Unavailable {
    pub tried: Vec<String>,
    pub install: String,
}

pub const INSTALL_HELP: &str = "Install Docker Engine inside WSL: on Windows run `wsl --install -d Ubuntu`, then in Ubuntu follow Docker's \"Install Docker Engine on Ubuntu\" guide (apt repository) and add yourself to the docker group (`sudo usermod -aG docker $USER`, then restart WSL with `wsl --shutdown`). On Linux or macOS install Docker Engine or Docker Desktop so `docker` is on PATH. Check with `docker run --rm hello-world`.";

/// Text of a program's output without the NULs a Windows program's UTF-16 text leaves behind.
fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(&bytes.iter().copied().filter(|b| *b != 0).collect::<Vec<u8>>()).trim().to_string()
}

impl DockerRuntime {
    fn native(path: PathBuf) -> Self {
        DockerRuntime { launcher: Launcher::Native(path) }
    }

    fn wsl(path: PathBuf) -> Self {
        DockerRuntime { launcher: Launcher::Wsl(path) }
    }

    /// Find a working runtime: native `docker` first, then `wsl.exe -e docker`.
    pub fn detect(cancel: &Cancel) -> Result<(DockerRuntime, RuntimeInfo), Unavailable> {
        let mut tried = Vec::new();
        let mut candidates = Vec::new();
        if let Some(p) = which("docker") {
            candidates.push(DockerRuntime::native(p));
        }
        if let Some(p) = which("wsl").filter(|_| cfg!(windows)) {
            candidates.push(DockerRuntime::wsl(p));
        }
        if candidates.is_empty() {
            tried.push(if cfg!(windows) { "neither docker nor wsl.exe is on PATH".to_string() } else { "docker is not on PATH".to_string() });
        }
        for c in candidates {
            match c.probe(cancel) {
                Ok(info) => return Ok((c, info)),
                Err(e) => tried.push(format!("{}: {}", c.describe(), e.message)),
            }
        }
        Err(Unavailable { tried, install: INSTALL_HELP.to_string() })
    }

    pub fn describe(&self) -> &'static str {
        match self.launcher {
            Launcher::Native(_) => "docker",
            Launcher::Wsl(_) => "docker in WSL",
        }
    }

    fn cmd(&self, args: &[&str]) -> Process {
        match &self.launcher {
            Launcher::Native(p) => Process::new(p).args(args).label("docker"),
            Launcher::Wsl(p) => Process::new(p).arg("-e").arg("docker").args(args).label("docker (wsl.exe)"),
        }
        .remediation(INSTALL_HELP)
        .timeout(QUICK)
    }

    fn run(&self, args: &[&str], cancel: &Cancel) -> Result<Output, ToolError> {
        self.cmd(args).cancel(cancel.clone()).run()
    }

    fn checked(&self, what: &str, out: Output) -> Result<Output, ToolError> {
        if out.success {
            Ok(out)
        } else {
            let t = text(&out.stderr_tail_or_all());
            Err(ToolError::new(
                ErrorCode::ProgramFailed,
                format!("{what} failed: {}", if t.is_empty() { "no message".to_string() } else { t.chars().take(600).collect() }),
            )
            .with_details(serde_json::json!({"exit_code": out.code})))
        }
    }

    /// `docker exec` into `name` with `extra` leading options.
    fn exec(&self, name: &str, opts: &[&str], argv: &[String], stdin: Option<&[u8]>, wall: Duration, cancel: &Cancel) -> Result<Output, ToolError> {
        if !safe_name(name) {
            return Err(bad_input("the container name"));
        }
        let mut args: Vec<String> = vec!["exec".into()];
        if stdin.is_some() {
            args.push("-i".into());
        }
        args.extend(opts.iter().map(|s| (*s).to_string()));
        args.push(name.into());
        args.extend(argv.iter().cloned());
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let mut p = self.cmd(&refs).timeout(wall).cancel(cancel.clone()).stdout_cap(MAX_SHOT);
        if let Some(b) = stdin {
            p = p.stdin_bytes(b.to_vec());
        }
        p.run()
    }
}

/// Why `docker build` failed, said plainly: a download whose SHA-256 differs from the one given
/// is named, and otherwise the end of the build's output is kept (where the error is) without
/// the builder's deprecation notice.
fn build_failure(stdout: &str, stderr: &str, code: Option<i32>) -> ToolError {
    let all = format!("{stdout}\n{stderr}");
    let mismatch = |file: &str| all.lines().any(|l| l.trim_end().ends_with(&format!("{file}: FAILED")));
    let details = serde_json::json!({"exit_code": code});
    if mismatch("/etc/apt/keyrings/lab.asc") {
        return ToolError::invalid("The repository key downloaded from key_url does not have the SHA-256 given in key_sha256, so nothing was installed.")
            .with_remediation("Check key_sha256 against the key file the repository's publisher gives (its SHA-256, not its fingerprint).")
            .with_details(details);
    }
    if mismatch("/tmp/app.deb") {
        return ToolError::invalid("The .deb downloaded from url does not have the SHA-256 given in sha256, so it was not installed.")
            .with_remediation("Check sha256 against the one the publisher gives for that exact file.")
            .with_details(details);
    }
    let kept: Vec<&str> = all
        .lines()
        .filter(|l| {
            let l = l.trim();
            !l.is_empty()
                && !l.starts_with("DEPRECATED: The legacy builder")
                && !l.starts_with("Install the buildx component")
                && !l.starts_with("https://docs.docker.com/go/buildx")
        })
        .collect();
    let tail: String = kept.iter().rev().take(12).rev().copied().collect::<Vec<_>>().join("\n");
    let tail: String = tail.chars().rev().take(1200).collect::<Vec<_>>().into_iter().rev().collect();
    ToolError::new(ErrorCode::ProgramFailed, format!("building the image failed: {}", if tail.is_empty() { "no message" } else { &tail })).with_details(details)
}

trait StderrExt {
    fn stderr_tail_or_all(&self) -> Vec<u8>;
}

impl StderrExt for Output {
    fn stderr_tail_or_all(&self) -> Vec<u8> {
        if self.stderr_tail.is_empty() { self.stderr.clone() } else { self.stderr_tail.clone() }
    }
}

impl BuildRuntime for DockerRuntime {
    fn probe(&self, cancel: &Cancel) -> Result<RuntimeInfo, ToolError> {
        let out = self.run(&["version", "--format", "{{.Server.Version}}"], cancel)?;
        let out = self.checked("docker version", out)?;
        let v = text(&out.stdout);
        if v.is_empty() {
            return Err(ToolError::new(ErrorCode::GarbledOutput, "docker did not report a server version"));
        }
        let kind = match self.launcher {
            Launcher::Native(_) => "docker",
            Launcher::Wsl(_) => "docker-in-wsl",
        };
        Ok(RuntimeInfo { kind: kind.into(), server_version: v })
    }

    fn image_exists(&self, tag: &str, cancel: &Cancel) -> Result<bool, ToolError> {
        let out = self.run(&["image", "inspect", "--format", "{{.Id}}", tag], cancel)?;
        Ok(out.success)
    }

    fn build_image(&self, tag: &str, context_tar: &[u8], cancel: &Cancel) -> Result<(), ToolError> {
        let out = self
            .cmd(&["build", "--label", &format!("{LAB_LABEL}=1"), "-t", tag, "-"])
            .timeout(BUILD)
            .idle_timeout(Duration::from_secs(15 * 60))
            .stdin_bytes(context_tar.to_vec())
            .cancel(cancel.clone())
            .run()?;
        if out.success {
            return Ok(());
        }
        Err(build_failure(&text(&out.stdout), &text(&out.stderr_tail_or_all()), out.code))
    }

    fn run_container(&self, spec: &ContainerSpec, cancel: &Cancel) -> Result<(), ToolError> {
        if !safe_name(&spec.name) || !spec.image.starts_with(IMAGE_REPO) {
            return Err(bad_input("the container name or image"));
        }
        let label = format!("{LAB_LABEL}=1");
        let mem = format!("{}m", spec.memory_mb);
        let cpus = spec.cpus.to_string();
        let mut args = vec![
            "run",
            "-d",
            "--init",
            "--name",
            &spec.name,
            "--label",
            &label,
            "--memory",
            &mem,
            "--cpus",
            &cpus,
            "--pids-limit",
            "1024",
            "--shm-size",
            "256m",
            "--security-opt",
            "no-new-privileges",
            "--cap-drop",
            "ALL",
        ];
        if !spec.allow_network {
            args.extend(["--network", "none"]);
        }
        args.push(&spec.image);
        let out = self.run(&args, cancel)?;
        self.checked("starting the container", out).map(|_| ())
    }

    fn launch_app(&self, name: &str, argv: &[String], cancel: &Cancel) -> Result<(), ToolError> {
        let display = format!("DISPLAY={DISPLAY}");
        let out = self.exec(name, &["-d", "-e", &display], argv, None, QUICK, cancel)?;
        self.checked("starting the app", out).map(|_| ())
    }

    fn screenshot(&self, name: &str, cancel: &Cancel) -> Result<Vec<u8>, ToolError> {
        let display = format!("DISPLAY={DISPLAY}");
        let argv: Vec<String> = ["import", "-window", "root", "png:-"].iter().map(|s| (*s).to_string()).collect();
        let out = self.exec(name, &["-e", &display], &argv, None, Duration::from_secs(60), cancel)?;
        let out = self.checked("taking a screenshot", out)?;
        if !out.stdout.starts_with(b"\x89PNG") {
            return Err(ToolError::new(ErrorCode::GarbledOutput, "the screenshot did not come back as a PNG"));
        }
        Ok(out.stdout)
    }

    fn xdotool(&self, name: &str, args: &[String], stdin: Option<&[u8]>, cancel: &Cancel) -> Result<(), ToolError> {
        let display = format!("DISPLAY={DISPLAY}");
        let mut argv = vec!["xdotool".to_string()];
        argv.extend(args.iter().cloned());
        let out = self.exec(name, &["-e", &display], &argv, stdin, Duration::from_secs(60), cancel)?;
        self.checked("sending input", out).map(|_| ())
    }

    fn stat(&self, name: &str, path: &str, cancel: &Cancel) -> Result<PathKind, ToolError> {
        if !safe_container_path(path) {
            return Err(bad_input("the path"));
        }
        let argv: Vec<String> = ["sh", "-c", "if [ -d \"$1\" ]; then echo dir; elif [ -e \"$1\" ]; then echo file; else echo none; fi", "sh", path]
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        let out = self.exec(name, &[], &argv, None, QUICK, cancel)?;
        let out = self.checked("looking at a path", out)?;
        Ok(match text(&out.stdout).as_str() {
            "dir" => PathKind::Dir,
            "file" => PathKind::File,
            _ => PathKind::Missing,
        })
    }

    fn hash_files(&self, name: &str, paths: &[String], cancel: &Cancel) -> Result<Vec<Option<FileHash>>, ToolError> {
        if paths.iter().any(|p| !safe_container_path(p)) {
            return Err(bad_input("a path"));
        }
        let mut all = Vec::with_capacity(paths.len());
        for batch in paths.chunks(40) {
            let mut argv: Vec<String> = [
                "sh",
                "-c",
                "for f; do if [ -f \"$f\" ] && [ ! -L \"$f\" ]; then printf '%s %s\\n' \"$(stat -c %s -- \"$f\")\" \"$(sha256sum -- \"$f\" | cut -d' ' -f1)\"; else echo -; fi; done",
                "sh",
            ]
            .iter()
            .map(|s| (*s).to_string())
            .collect();
            argv.extend(batch.iter().cloned());
            let out = self.exec(name, &[], &argv, None, Duration::from_secs(300), cancel)?;
            let out = self.checked("hashing files", out)?;
            let t = text(&out.stdout);
            let lines: Vec<&str> = t.lines().collect();
            if lines.len() != batch.len() {
                return Err(ToolError::new(ErrorCode::GarbledOutput, "hashing files returned a different number of lines than files"));
            }
            for l in lines {
                all.push(l.split_once(' ').and_then(|(size, sha)| Some(FileHash { size: size.parse().ok()?, sha256: sha.to_string() })));
            }
        }
        Ok(all)
    }

    fn read_file(&self, name: &str, path: &str, max_bytes: usize, cancel: &Cancel) -> Result<Option<FileRead>, ToolError> {
        if !safe_container_path(path) {
            return Err(bad_input("the path"));
        }
        let argv: Vec<String> = ["head", "-c", &(max_bytes.saturating_add(1)).to_string(), "--", path].iter().map(|s| (*s).to_string()).collect();
        let out = self.exec(name, &[], &argv, None, Duration::from_secs(120), cancel)?;
        if !out.success {
            let e = text(&out.stderr);
            if e.contains("No such file") || e.contains("Is a directory") {
                return Ok(None);
            }
            return self.checked("reading a file", out).map(|_| None);
        }
        let mut bytes = out.stdout;
        let truncated = bytes.len() > max_bytes;
        bytes.truncate(max_bytes);
        Ok(Some(FileRead { bytes, truncated }))
    }

    fn write_file(&self, name: &str, path: &str, bytes: &[u8], cancel: &Cancel) -> Result<(), ToolError> {
        if !safe_container_path(path) {
            return Err(bad_input("the path"));
        }
        let argv: Vec<String> = ["sh", "-c", "mkdir -p \"$(dirname \"$1\")\" && cat > \"$1\"", "sh", path].iter().map(|s| (*s).to_string()).collect();
        let out = self.exec(name, &[], &argv, Some(bytes), Duration::from_secs(120), cancel)?;
        self.checked("writing a file", out).map(|_| ())
    }

    fn commit(&self, name: &str, image_tag: &str, cancel: &Cancel) -> Result<(), ToolError> {
        if !safe_name(name) || !image_tag.starts_with(SEED_REPO) {
            return Err(bad_input("the container or image name"));
        }
        let out = self.cmd(&["commit", name, image_tag]).timeout(Duration::from_secs(600)).cancel(cancel.clone()).run()?;
        self.checked("saving the seed", out).map(|_| ())
    }

    fn diff(&self, name: &str, cancel: &Cancel) -> Result<Vec<FsChange>, ToolError> {
        if !safe_name(name) {
            return Err(bad_input("the container name"));
        }
        let out = self.cmd(&["diff", name]).timeout(Duration::from_secs(120)).cancel(cancel.clone()).stdout_cap(32 * 1024 * 1024).run()?;
        let out = self.checked("listing file changes", out)?;
        Ok(String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter_map(|l| {
                let kind = l.chars().next().filter(|c| matches!(c, 'A' | 'C' | 'D'))?;
                let path = l.get(2..)?.trim_end_matches('\r');
                (!path.is_empty()).then(|| FsChange { kind, path: path.to_string() })
            })
            .collect())
    }

    fn remove_container(&self, name: &str, cancel: &Cancel) -> Result<(), ToolError> {
        if !safe_name(name) {
            return Err(bad_input("the container name"));
        }
        let out = self.cmd(&["rm", "-f", "-v", name]).timeout(Duration::from_secs(120)).cancel(cancel.clone()).run()?;
        if out.success || text(&out.stderr).contains("No such container") { Ok(()) } else { self.checked("removing the container", out).map(|_| ()) }
    }

    fn container_exists(&self, name: &str, cancel: &Cancel) -> Result<bool, ToolError> {
        if !safe_name(name) {
            return Err(bad_input("the container name"));
        }
        let out = self.run(&["container", "inspect", "--format", "{{.Id}}", name], cancel)?;
        if out.success {
            return Ok(true);
        }
        if text(&out.stderr).contains("No such") { Ok(false) } else { self.checked("looking for the container", out).map(|_| true) }
    }

    fn remove_image(&self, tag: &str, cancel: &Cancel) -> Result<(), ToolError> {
        if !tag.starts_with(SEED_REPO) && !tag.starts_with(IMAGE_REPO) {
            return Err(bad_input("the image name"));
        }
        let out = self.run(&["rmi", tag], cancel)?;
        if out.success || text(&out.stderr).contains("No such image") { Ok(()) } else { self.checked("removing the image", out).map(|_| ()) }
    }

    fn list_containers(&self, cancel: &Cancel) -> Result<Vec<String>, ToolError> {
        let filter = format!("label={LAB_LABEL}=1");
        let out = self.run(&["ps", "-a", "--filter", &filter, "--format", "{{.Names}}"], cancel)?;
        let out = self.checked("listing containers", out)?;
        Ok(text(&out.stdout).lines().map(|l| l.trim().to_string()).filter(|l| !l.is_empty()).collect())
    }

    fn list_seed_images(&self, cancel: &Cancel) -> Result<Vec<String>, ToolError> {
        let filter = format!("reference={SEED_REPO}:*");
        let out = self.run(&["image", "ls", "--filter", &filter, "--format", "{{.Repository}}:{{.Tag}}"], cancel)?;
        let out = self.checked("listing images", out)?;
        Ok(text(&out.stdout).lines().map(|l| l.trim().to_string()).filter(|l| !l.is_empty()).collect())
    }
}

#[cfg(test)]
mod tests {
    use super::build_failure;

    #[test]
    fn a_checksum_mismatch_is_named_and_other_build_errors_keep_their_end() {
        let key = build_failure("/etc/apt/keyrings/lab.asc: FAILED\n", "sha256sum: WARNING: 1 computed checksum did NOT match", Some(1));
        assert!(key.message.contains("key_sha256"), "{}", key.message);
        let deb = build_failure("Step 4/9\n/tmp/app.deb: FAILED\n", "", Some(1));
        assert!(deb.message.contains("sha256"), "{}", deb.message);
        let other = build_failure(
            "DEPRECATED: The legacy builder is deprecated and will be removed in a future release.\nStep 1/2\nE: Unable to locate package nosuchpkg\n",
            "The command returned a non-zero code: 100",
            Some(1),
        );
        assert!(other.message.contains("Unable to locate package nosuchpkg") && !other.message.contains("DEPRECATED"), "{}", other.message);
    }
}
