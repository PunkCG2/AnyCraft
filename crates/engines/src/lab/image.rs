//! The image of a lab computer: the Dockerfile we write, its build context and its content hash.
//!
//! The image is named by the hash of everything that goes into it, so the same request reuses the
//! cached image. Every value that reaches a Dockerfile line is checked first (no quotes, spaces
//! or shell characters), and the downloaded package or repository key must match a SHA-256 given
//! in the request: the build fails when it does not.

use super::{DISPLAY, IMAGE_REPO};
use craft_anything_evidence::{ErrorCode, ToolError, sha256_hex};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

pub const MAX_BUNDLE_FILES: usize = 5000;
pub const MAX_BUNDLE_BYTES: u64 = 64 * 1024 * 1024;
const MAX_BUNDLE_DEPTH: usize = 16;
const MAX_PACKAGES: usize = 40;

/// An extra apt repository.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AptRepo {
    /// `https://` address of the repository.
    pub uri: String,
    pub suite: String,
    pub components: String,
    /// `https://` address of its signing key.
    pub key_url: String,
    /// SHA-256 of the key file; the build fails when the download differs.
    pub key_sha256: String,
}

/// Where the app comes from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AppSource {
    /// A package from the distribution's repositories, or from `repository`.
    Apt { package: String, repository: Option<AptRepo> },
    /// A `.deb` file downloaded over HTTPS; its SHA-256 is required.
    DebUrl { url: String, sha256: String },
    /// A folder on this computer, copied to `/opt/app`.
    Bundle { path: PathBuf },
}

/// Everything that decides what the image holds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageSpec {
    pub base_image: String,
    /// Extra apt packages installed before the app.
    pub packages: Vec<String>,
    pub source: AppSource,
    pub width: u32,
    pub height: u32,
}

/// The files of an image's build context (path, bytes, executable).
pub struct Context {
    pub dockerfile: String,
    pub files: Vec<ContextFile>,
    /// Files skipped from a bundle (links, over a limit) as notes.
    pub notes: Vec<String>,
}

pub struct ContextFile {
    pub path: String,
    pub bytes: Vec<u8>,
    pub executable: bool,
}

/// A value that may go inside single quotes on a Dockerfile line.
fn quotable(s: &str) -> bool {
    !s.is_empty() && s.len() <= 2048 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"._~:/?&=%+@,-#".contains(&b))
}

fn https_url(s: &str, what: &str) -> Result<(), ToolError> {
    if s.starts_with("https://") && s.len() > 12 && quotable(s) {
        Ok(())
    } else {
        Err(ToolError::invalid(format!("{what} must be an https:// address of plain characters (letters, digits and . _ ~ : / ? & = % + @ , - #)")))
    }
}

fn sha256_ok(s: &str, what: &str) -> Result<(), ToolError> {
    if s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()) {
        Ok(())
    } else {
        Err(ToolError::invalid(format!("{what} must be a 64-digit SHA-256 in hex"))
            .with_remediation("Take it from the publisher, not from the download itself."))
    }
}

/// A package name as apt writes them.
pub fn package_ok(p: &str) -> bool {
    p.len() >= 2
        && p.len() <= 100
        && p.as_bytes().first().is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && p.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'+' | b'.' | b'-'))
}

fn word_ok(s: &str) -> bool {
    !s.is_empty() && s.len() <= 80 && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/'))
}

impl ImageSpec {
    /// Refuse a spec that could not be built safely.
    pub fn validate(&self) -> Result<(), ToolError> {
        let base_ok = (self.base_image.starts_with("debian:") || self.base_image.starts_with("ubuntu:"))
            && self.base_image.len() <= 60
            && self.base_image.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b':' | b'.' | b'-' | b'_'));
        if !base_ok {
            return Err(ToolError::invalid(format!("base_image {:?} must be a debian: or ubuntu: image, for example debian:12-slim", self.base_image)));
        }
        if self.packages.len() > MAX_PACKAGES || self.packages.iter().any(|p| !package_ok(p)) {
            return Err(ToolError::invalid(format!("packages must be at most {MAX_PACKAGES} apt package names (lower-case letters, digits, + . -)")));
        }
        if !(320..=3840).contains(&self.width) || !(200..=2160).contains(&self.height) {
            return Err(ToolError::invalid("the screen must be 320-3840 wide and 200-2160 high"));
        }
        match &self.source {
            AppSource::Apt { package, repository } => {
                if !package_ok(package) {
                    return Err(ToolError::invalid(format!("package {package:?} is not an apt package name")));
                }
                if let Some(r) = repository {
                    https_url(&r.uri, "repository uri")?;
                    https_url(&r.key_url, "repository key_url")?;
                    sha256_ok(&r.key_sha256, "repository key_sha256")?;
                    if !word_ok(&r.suite) || !r.components.split(' ').all(word_ok) {
                        return Err(ToolError::invalid("repository suite and components must be plain words"));
                    }
                }
            }
            AppSource::DebUrl { url, sha256 } => {
                https_url(url, "the .deb url")?;
                sha256_ok(sha256, "the .deb sha256")?;
            }
            AppSource::Bundle { path } => {
                if !path.is_absolute() {
                    return Err(ToolError::invalid("the bundle folder must be an absolute path"));
                }
            }
        }
        Ok(())
    }

    /// The Dockerfile and the files it copies. Reads the bundle folder when there is one.
    pub fn context(&self) -> Result<Context, ToolError> {
        self.validate()?;
        let mut notes = Vec::new();
        let mut files = Vec::new();
        let start = format!(
            "#!/bin/sh\nrm -f /tmp/.X99-lock /tmp/.X11-unix/X99\nXvfb {DISPLAY} -screen 0 {}x{}x24 -nolisten tcp &\ni=0\nwhile [ ! -e /tmp/.X11-unix/X99 ] && [ $i -lt 100 ]; do sleep 0.1; i=$((i+1)); done\nopenbox &\nexec sleep infinity\n",
            self.width, self.height
        );
        files.push(ContextFile { path: "lab-start".into(), bytes: start.into_bytes(), executable: true });
        let mut d = String::new();
        d.push_str(&format!("FROM {}\nENV DEBIAN_FRONTEND=noninteractive DISPLAY={DISPLAY}\n", self.base_image));
        let mut base =
            vec!["ca-certificates".to_string(), "curl".into(), "xvfb".into(), "openbox".into(), "xdotool".into(), "imagemagick".into(), "x11-utils".into()];
        base.extend(self.packages.iter().cloned());
        d.push_str(&format!("RUN apt-get update && apt-get install -y --no-install-recommends {} && rm -rf /var/lib/apt/lists/*\n", base.join(" ")));
        match &self.source {
            AppSource::Apt { package, repository } => {
                if let Some(r) = repository {
                    d.push_str(&format!(
                        "RUN mkdir -p /etc/apt/keyrings && curl -fsSL -o /etc/apt/keyrings/lab.asc '{}' && echo '{}  /etc/apt/keyrings/lab.asc' | sha256sum -c - && echo 'deb [signed-by=/etc/apt/keyrings/lab.asc] {} {} {}' > /etc/apt/sources.list.d/lab.list\n",
                        r.key_url,
                        r.key_sha256.to_ascii_lowercase(),
                        r.uri,
                        r.suite,
                        r.components
                    ));
                }
                d.push_str(&format!("RUN apt-get update && apt-get install -y --no-install-recommends {package} && rm -rf /var/lib/apt/lists/*\n"));
            }
            AppSource::DebUrl { url, sha256 } => {
                d.push_str(&format!(
                    "RUN curl -fsSL -o /tmp/app.deb '{url}' && echo '{}  /tmp/app.deb' | sha256sum -c - && apt-get update && apt-get install -y --no-install-recommends /tmp/app.deb && rm -rf /tmp/app.deb /var/lib/apt/lists/*\n",
                    sha256.to_ascii_lowercase()
                ));
            }
            AppSource::Bundle { path } => {
                read_bundle(path, &mut files, &mut notes)?;
                d.push_str("COPY bundle/ /opt/app/\n");
            }
        }
        d.push_str(
            "COPY lab-start /usr/local/bin/lab-start\nRUN useradd -m -s /bin/bash lab\nUSER lab\nWORKDIR /home/lab\nCMD [\"/usr/local/bin/lab-start\"]\n",
        );
        Ok(Context { dockerfile: d, files, notes })
    }
}

impl Context {
    /// The image tag: a hash of the Dockerfile and every file in the context.
    pub fn tag(&self) -> String {
        let mut h = String::new();
        h.push_str(&self.dockerfile);
        let mut files: Vec<&ContextFile> = self.files.iter().collect();
        files.sort_by(|a, b| a.path.cmp(&b.path));
        for f in files {
            h.push_str(&format!("\n{}:{}:{}", f.path, f.executable, sha256_hex(&f.bytes)));
        }
        let digest = sha256_hex(h.as_bytes());
        format!("{IMAGE_REPO}:{}", digest.get(..24).unwrap_or(&digest))
    }

    /// The build context as a tar archive (`Dockerfile` first).
    pub fn tar(&self) -> Result<Vec<u8>, ToolError> {
        let mut out = Vec::new();
        tar_entry(&mut out, "Dockerfile", self.dockerfile.as_bytes(), false)?;
        for f in &self.files {
            tar_entry(&mut out, &f.path, &f.bytes, f.executable)?;
        }
        out.extend_from_slice(&[0u8; 1024]);
        Ok(out)
    }
}

/// Walk a bundle folder into `bundle/<relative path>` entries: regular files only, within limits.
fn read_bundle(root: &Path, files: &mut Vec<ContextFile>, notes: &mut Vec<String>) -> Result<(), ToolError> {
    let meta = std::fs::symlink_metadata(root).map_err(|e| ToolError::io(root.display(), e))?;
    if !meta.is_dir() {
        return Err(ToolError::invalid(format!("{} is not a folder", root.display())));
    }
    let mut total = 0u64;
    let mut count = 0usize;
    let mut stack = vec![(root.to_path_buf(), String::new(), 0usize)];
    while let Some((dir, rel, depth)) = stack.pop() {
        let mut entries: Vec<_> = std::fs::read_dir(&dir).map_err(|e| ToolError::io(dir.display(), e))?.filter_map(Result::ok).collect();
        entries.sort_by_key(std::fs::DirEntry::file_name);
        for e in entries {
            let name = e.file_name().to_string_lossy().into_owned();
            let rel_path = if rel.is_empty() { name.clone() } else { format!("{rel}/{name}") };
            let Ok(ft) = e.file_type() else { continue };
            if ft.is_symlink() {
                notes.push(format!("{rel_path}: a link, not copied"));
            } else if ft.is_dir() {
                if depth + 1 > MAX_BUNDLE_DEPTH {
                    return Err(over(format!("the bundle is nested deeper than {MAX_BUNDLE_DEPTH} folders")));
                }
                stack.push((e.path(), rel_path, depth + 1));
            } else if ft.is_file() {
                let len = e.metadata().map(|m| m.len()).unwrap_or(0);
                count += 1;
                total = total.saturating_add(len);
                if count > MAX_BUNDLE_FILES || total > MAX_BUNDLE_BYTES {
                    return Err(over(format!("the bundle has more than {MAX_BUNDLE_FILES} files or {} MiB", MAX_BUNDLE_BYTES >> 20)));
                }
                let bytes = std::fs::read(e.path()).map_err(|er| ToolError::io(e.path().display(), er))?;
                #[cfg(unix)]
                let executable = {
                    use std::os::unix::fs::PermissionsExt as _;
                    e.metadata().map(|m| m.permissions().mode() & 0o111 != 0).unwrap_or(false)
                };
                // Windows has no execute bit; keep scripts and files without an extension runnable.
                #[cfg(not(unix))]
                let executable = !name.contains('.') || name.ends_with(".sh");
                files.push(ContextFile { path: format!("bundle/{rel_path}"), bytes, executable });
            }
        }
    }
    if count == 0 {
        return Err(ToolError::invalid("the bundle folder has no files"));
    }
    Ok(())
}

fn over(msg: String) -> ToolError {
    ToolError::new(ErrorCode::OverLimit, msg)
}

/// One ustar entry. A name over 100 bytes is split into prefix and name; over 255 is refused.
fn tar_entry(out: &mut Vec<u8>, path: &str, data: &[u8], executable: bool) -> Result<(), ToolError> {
    let (prefix, name) = if path.len() <= 100 {
        ("", path)
    } else {
        let cut = path.char_indices().filter(|(_, c)| *c == '/').map(|(i, _)| i).find(|&i| i <= 155 && path.len() - i - 1 <= 100 && path.len() - i - 1 > 0);
        match cut {
            Some(i) => (path.get(..i).unwrap_or(""), path.get(i + 1..).unwrap_or("")),
            None => return Err(ToolError::invalid(format!("the file name {path:?} is too long for the build context"))),
        }
    };
    let mut h = [0u8; 512];
    let put = |h: &mut [u8; 512], at: usize, s: &[u8]| {
        for (i, b) in s.iter().enumerate() {
            if let Some(slot) = h.get_mut(at + i) {
                *slot = *b;
            }
        }
    };
    put(&mut h, 0, name.as_bytes());
    put(&mut h, 100, format!("{:07o}\0", if executable { 0o755 } else { 0o644 }).as_bytes());
    put(&mut h, 108, b"0000000\0");
    put(&mut h, 116, b"0000000\0");
    put(&mut h, 124, format!("{:011o}\0", data.len()).as_bytes());
    put(&mut h, 136, b"00000000000\0");
    put(&mut h, 148, b"        ");
    put(&mut h, 156, b"0");
    put(&mut h, 257, b"ustar\0");
    put(&mut h, 263, b"00");
    put(&mut h, 345, prefix.as_bytes());
    let sum: u32 = h.iter().map(|b| u32::from(*b)).sum();
    put(&mut h, 148, format!("{sum:06o}\0 ").as_bytes());
    out.extend_from_slice(&h);
    out.extend_from_slice(data);
    let pad = (512 - data.len() % 512) % 512;
    out.extend(std::iter::repeat_n(0u8, pad));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(source: AppSource) -> ImageSpec {
        ImageSpec { base_image: "debian:12-slim".into(), packages: vec![], source, width: 1024, height: 768 }
    }

    #[test]
    fn the_tag_follows_what_goes_in_the_image_and_nothing_else() {
        let a = spec(AppSource::Apt { package: "xterm".into(), repository: None }).context().unwrap();
        let b = spec(AppSource::Apt { package: "xterm".into(), repository: None }).context().unwrap();
        let c = spec(AppSource::Apt { package: "mousepad".into(), repository: None }).context().unwrap();
        let mut wide = spec(AppSource::Apt { package: "xterm".into(), repository: None });
        wide.width = 1280;
        assert_eq!(a.tag(), b.tag());
        assert_ne!(a.tag(), c.tag());
        assert_ne!(a.tag(), wide.context().unwrap().tag());
    }

    #[test]
    fn values_that_reach_a_shell_line_are_refused_when_they_could_break_out() {
        let bad_deb = spec(AppSource::DebUrl { url: "https://example.org/a.deb';rm -rf /;'".into(), sha256: "0".repeat(64) });
        assert!(bad_deb.validate().is_err());
        let http = spec(AppSource::DebUrl { url: "http://example.org/a.deb".into(), sha256: "0".repeat(64) });
        assert!(http.validate().is_err(), "plain http is refused");
        let no_hash = spec(AppSource::DebUrl { url: "https://example.org/a.deb".into(), sha256: String::new() });
        assert!(no_hash.validate().is_err(), "a .deb needs its hash");
        let mut pk = spec(AppSource::Apt { package: "xterm".into(), repository: None });
        pk.packages = vec!["vim; curl evil".into()];
        assert!(pk.validate().is_err());
        let mut base = spec(AppSource::Apt { package: "xterm".into(), repository: None });
        base.base_image = "alpine:3".into();
        assert!(base.validate().is_err());
    }

    #[test]
    fn a_deb_is_checked_against_its_hash_inside_the_build() {
        let c = spec(AppSource::DebUrl { url: "https://example.org/a.deb".into(), sha256: "AB".repeat(32) }).context().unwrap();
        assert!(c.dockerfile.contains("sha256sum -c") && c.dockerfile.contains(&"ab".repeat(32)));
    }

    #[test]
    fn the_context_tar_is_read_back_whole() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("a/b")).unwrap();
        std::fs::write(dir.path().join("a/b/hello.txt"), b"hello").unwrap();
        let c = spec(AppSource::Bundle { path: dir.path().to_path_buf() }).context().unwrap();
        let tar = c.tar().unwrap();
        assert_eq!(tar.len() % 512, 0);
        assert!(tar.windows(5).any(|w| w == b"hello"));
        assert!(tar.starts_with(b"Dockerfile"));
        assert!(c.dockerfile.contains("COPY bundle/"));
    }

    #[test]
    fn a_bundle_over_its_file_limit_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        for i in 0..(MAX_BUNDLE_FILES + 1) {
            std::fs::write(dir.path().join(format!("f{i}")), b"x").unwrap();
        }
        let e = spec(AppSource::Bundle { path: dir.path().to_path_buf() }).context().err().unwrap();
        assert_eq!(e.code, ErrorCode::OverLimit);
    }
}
