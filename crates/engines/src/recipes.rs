//! Install recipes: everything about how a managed engine gets onto the computer beyond its
//! plain pin in [`crate::table`]: which files to download (URL, SHA-256, size, mirrors), how to
//! unpack and lay them out, which parts to leave out, the licence texts to keep beside it, terms
//! the person must accept first, and the check that proves it runs. [`crate::installer`] runs a
//! recipe; the profiles ([`PROFILES`]) group engines for a first-run screen or an on-demand
//! install.
//!
//! The pins that used to live only in the Windows portable package's PowerShell scripts
//! (`install-engines.ps1`, `unblob/extractors/fetch-extractors.ps1`) are here, so there is one
//! place to read and to bump them. Every download is pinned by SHA-256, so a mirror's copy of a
//! file is as safe as the original's.
//!
//! Layout rules, all relative to the engine's folder in the engine store (`<store>/<id>`):
//! - A recipe builds a *stage* folder, checks it, and only then swaps it into place, so an install
//!   that fails or is cancelled leaves the old engine (or none) and nothing half-written.
//! - `Replace` swaps the whole folder; `Merge` swaps only the named sub-folders (unblob's own
//!   program sits in the same folder as the extractors the installer adds).

use crate::table::ArchiveFormat;

/// One file to download for an engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Artifact {
    /// A short name the steps refer to; unique within a recipe.
    pub name: &'static str,
    /// The exact, versioned download URL (never a moving "latest" link).
    pub url: &'static str,
    /// Other places with the same file, tried after `url` (the SHA-256 makes any copy safe).
    pub mirrors: &'static [&'static str],
    /// Lowercase hex SHA-256 of the file.
    pub sha256: &'static str,
    /// The download's size in bytes.
    pub size: u64,
    pub format: ArchiveFormat,
}

/// A licence text fetched from a pinned tag of the upstream project and kept in the engine's folder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LicenceFile {
    /// Where it goes, relative to the engine's folder (`LICENSE.md`, `licenses/zstd/COPYING`).
    pub to: &'static str,
    pub url: &'static str,
    pub sha256: &'static str,
}

/// Terms the person must accept before the engine is downloaded (never accepted by default).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub struct Terms {
    /// A stable id for "I accepted these".
    pub id: &'static str,
    /// What they are called.
    pub name: &'static str,
    /// Where they can be read.
    pub url: &'static str,
}

/// What an engine needs to be on the computer before it can be installed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Need {
    /// A .NET runtime of at least this major version (`dotnet --list-runtimes`).
    Dotnet(u32),
    /// This file already in the engine's folder (unblob's program, which ships with the package:
    /// only its extractors are installed here).
    File(&'static str),
}

/// How the finished stage replaces what was there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// The engine's whole folder is replaced.
    Replace,
    /// Only these sub-folders of the engine's folder are replaced; the rest stays.
    Merge(&'static [&'static str]),
}

/// Where an unpack goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dest {
    /// A folder in the stage (`""` is the stage itself).
    Stage(&'static str),
    /// A scratch folder named after the artifact, for [`Step::Place`] to pick files from.
    Scratch,
}

/// One step of building the stage.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// Unpack an artifact (`"pin"`: the engine's pin from the table). `strip` is a leading folder
    /// to drop (empty: the pin's own `strip_prefix`, if any). `include` and `exclude` are patterns
    /// on the member path after stripping ([`pattern_matches`]); no include means everything.
    Unpack { artifact: &'static str, into: Dest, strip: &'static str, include: &'static [&'static str], exclude: &'static [&'static str] },
    /// Copy a file or folder from an artifact's scratch folder into the stage. A `to` ending in
    /// `/` is a folder the file goes into under its own name; otherwise it is the new path.
    Place { artifact: &'static str, from: &'static str, to: &'static str },
    /// Remove stage entries matching these patterns ([`pattern_matches`]).
    Prune(&'static [&'static str]),
    /// Write a text file into the stage.
    Text { to: &'static str, text: &'static str },
}

/// A program to run on the stage before it is swapped in, to prove it works.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RunCheck {
    /// The program, relative to the stage.
    pub exe: &'static str,
    pub args: &'static [&'static str],
    /// Stage folders put first on `PATH` while it runs.
    pub path: &'static [&'static str],
    /// Environment variables that name a stage folder (`PYTHONHOME` = `opt`).
    pub env_dirs: &'static [(&'static str, &'static str)],
    /// Text its output must contain (empty: only a successful exit).
    pub expect: &'static str,
}

/// What proves an install is whole.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Check {
    /// Files (relative to the stage) that must exist: the program and its licence text.
    pub files: &'static [&'static str],
    pub runs: &'static [RunCheck],
}

/// How a recipe is carried out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// The engine's pin from the table, unpacked into the folder (with its `strip_prefix`).
    Pin,
    /// The recipe's own artifacts and steps.
    Steps,
    /// Ghidra and Java: their own setup ([`crate::ghidra::get`]) does it; the recipe holds what is
    /// known about them (sizes, licences).
    Guided,
}

/// Everything about installing one engine on one kind of host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Recipe {
    pub engine: &'static str,
    /// Host OS as in `std::env::consts::OS`; `None` = any.
    pub os: Option<&'static str>,
    /// Host architecture as in `std::env::consts::ARCH`; `None` = any.
    pub arch: Option<&'static str>,
    pub kind: Kind,
    /// The version people see ("17.2", "r37.0.1").
    pub version: &'static str,
    /// The licence's SPDX id, or a short name for a licence that has none.
    pub licence: &'static str,
    /// Licence texts that come inside the archive (informational for `Pin` and `Guided`; for
    /// `Steps` they are in `check.files`).
    pub licence_in_archive: &'static [&'static str],
    /// About how much disk the installed engine takes, in bytes.
    pub installed_bytes: u64,
    pub terms: Option<Terms>,
    pub needs: Option<Need>,
    pub artifacts: &'static [Artifact],
    pub licences: &'static [LicenceFile],
    pub mode: Mode,
    pub steps: &'static [Step],
    pub check: Check,
}

impl Recipe {
    pub fn matches(&self, os: &str, arch: &str) -> bool {
        self.os.is_none_or(|o| o == os) && self.arch.is_none_or(|a| a == arch)
    }

    /// Bytes to download on a host: the recipe's artifacts, plus the pin when the recipe uses one.
    pub fn download_bytes(&self, os: &str, arch: &str) -> u64 {
        let own: u64 = self.artifacts.iter().map(|a| a.size).sum();
        let uses_pin = !matches!(self.kind, Kind::Steps) || self.steps.iter().any(|s| matches!(s, Step::Unpack { artifact: "pin", .. }));
        let pin = if uses_pin { crate::engine(self.engine).and_then(|e| e.pin_for(os, arch)).map_or(0, |p| p.size) } else { 0 };
        own + pin
    }
}

/// Whether `pattern` names `path` or a folder above it. `*` matches any run of characters,
/// slashes included (as in `tar --exclude`); everything else must match exactly. Both use `/`.
pub fn pattern_matches(pattern: &str, path: &str) -> bool {
    let path = path.trim_matches('/');
    let mut end = 0usize;
    for part in path.split('/') {
        end += part.len();
        if wildcard(pattern.as_bytes(), path.as_bytes().get(..end).unwrap_or_default()) {
            return true;
        }
        end += 1;
    }
    false
}

fn wildcard(pattern: &[u8], text: &[u8]) -> bool {
    match pattern.split_first() {
        None => text.is_empty(),
        Some((b'*', rest)) => (0..=text.len()).any(|i| wildcard(rest, text.get(i..).unwrap_or_default())),
        Some((c, rest)) => text.split_first().is_some_and(|(t, tail)| t == c && wildcard(rest, tail)),
    }
}

/// The recipe for an engine on a host. A `Pin` or `Guided` recipe needs the engine's table pin for
/// the host; without it the engine can't be installed there.
pub fn recipe_for(engine: &str, os: &str, arch: &str) -> Option<&'static Recipe> {
    recipe_in(RECIPES, engine, os, arch)
}

/// [`recipe_for`] over a given list (the installer's tests bring their own).
pub fn recipe_in(recipes: &'static [Recipe], engine: &str, os: &str, arch: &str) -> Option<&'static Recipe> {
    let r = recipes.iter().find(|r| r.engine == engine && r.matches(os, arch))?;
    let needs_pin = !matches!(r.kind, Kind::Steps) || r.steps.iter().any(|s| matches!(s, Step::Unpack { artifact: "pin", .. }));
    if needs_pin && crate::engine(engine)?.pin_for(os, arch).is_none() {
        return None;
    }
    Some(r)
}

/// A group of engines for one purpose, installed together.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Profile {
    pub id: &'static str,
    pub title: &'static str,
    pub summary: &'static str,
    pub engines: &'static [&'static str],
}

/// The profiles, in the order a first-run screen lists them. `all` is every engine that can be
/// installed on the host (see [`crate::installer::installable_ids`]), not a fixed list.
pub const PROFILES: &[Profile] = &[
    Profile { id: "essential", title: "Essentials", summary: "A second disassembler, Rizin, and YARA rule scanning.", engines: &["objdump", "rizin", "yara"] },
    Profile {
        id: "deep",
        title: "Programs (Deep mode)",
        summary: "Ghidra's decompiler for Deep mode, with the Java it runs on.",
        engines: &["java", "ghidra"],
    },
    Profile {
        id: "android",
        title: "Android apps",
        // JADX, Apktool and Vineflower run on Java: without the managed one they only work where
        // Java is already installed.
        summary: "Decompile and decode Android apps (with the Java they run on), and talk to a phone.",
        engines: &["java", "jadx", "apktool", "vineflower", "adb"],
    },
    Profile { id: "firmware", title: "Firmware", summary: "The extractors unblob calls to unpack firmware images.", engines: &["unblob"] },
    Profile { id: "network", title: "Network", summary: "Read packet captures and record an app's traffic.", engines: &["tshark", "mitmdump"] },
    Profile { id: "debug", title: "Debugging", summary: "GDB for native programs.", engines: &["gdb"] },
];

/// The profile named `all`, which has no fixed list.
pub const ALL_PROFILE: &str = "all";

/// A profile by id (`programs` is another name for `deep`).
pub fn profile(id: &str) -> Option<&'static Profile> {
    let id = if id == "programs" { "deep" } else { id };
    PROFILES.iter().find(|p| p.id == id)
}

const ANDROID_TERMS: Terms =
    Terms { id: "android-sdk", name: "Android Software Development Kit License Agreement", url: "https://developer.android.com/studio/terms" };

const NO_FILES: &[&str] = &[];
const NO_LICENCES: &[LicenceFile] = &[];
const NO_ARTIFACTS: &[Artifact] = &[];
const NO_STEPS: &[Step] = &[];
const NO_RUNS: &[RunCheck] = &[];
const MB: u64 = 1024 * 1024;

const fn files(files: &'static [&'static str]) -> Check {
    Check { files, runs: NO_RUNS }
}

const fn zip(name: &'static str, url: &'static str, sha256: &'static str, size: u64) -> Artifact {
    Artifact { name, url, mirrors: &[], sha256, size, format: ArchiveFormat::Zip }
}

const fn licence(to: &'static str, url: &'static str, sha256: &'static str) -> LicenceFile {
    LicenceFile { to, url, sha256 }
}

const fn unpack_all(artifact: &'static str) -> Step {
    Step::Unpack { artifact, into: Dest::Stage(""), strip: "", include: &[], exclude: &[] }
}

const fn scratch(artifact: &'static str) -> Step {
    Step::Unpack { artifact, into: Dest::Scratch, strip: "", include: &[], exclude: &[] }
}

const fn place(artifact: &'static str, from: &'static str, to: &'static str) -> Step {
    Step::Place { artifact, from, to }
}

/// A Windows x86-64 recipe with its own artifacts.
const fn windows(engine: &'static str, version: &'static str, licence: &'static str) -> Recipe {
    Recipe {
        engine,
        os: Some("windows"),
        arch: Some("x86_64"),
        kind: Kind::Steps,
        version,
        licence,
        licence_in_archive: &[],
        installed_bytes: 0,
        terms: None,
        needs: None,
        artifacts: NO_ARTIFACTS,
        licences: NO_LICENCES,
        mode: Mode::Replace,
        steps: NO_STEPS,
        check: Check { files: NO_FILES, runs: NO_RUNS },
    }
}

/// A recipe that unpacks the engine's table pin as it is.
const fn pinned(engine: &'static str, version: &'static str, licence: &'static str, installed_bytes: u64) -> Recipe {
    Recipe {
        engine,
        os: None,
        arch: None,
        kind: Kind::Pin,
        version,
        licence,
        licence_in_archive: &[],
        installed_bytes,
        terms: None,
        needs: None,
        artifacts: NO_ARTIFACTS,
        licences: NO_LICENCES,
        mode: Mode::Replace,
        steps: NO_STEPS,
        check: Check { files: NO_FILES, runs: NO_RUNS },
    }
}

// ---- tshark: Wireshark's official MSI, unpacked with an administrative install (it only copies
// files, installs nothing and needs no administrator rights). The MSI is Authenticode-signed by the
// Wireshark Foundation. The GUI (Wireshark.exe, Qt and the media libraries only it loads) is left out.

const TSHARK_ARTIFACTS: &[Artifact] = &[Artifact {
    name: "wireshark",
    url: "https://www.wireshark.org/download/win64/Wireshark-5.0.0-x64.msi",
    mirrors: &[],
    sha256: "5902804c0ef0e2333546456e16390e5af2611783789148fc2b5d29136b1419c3",
    size: 88_768_512,
    format: ArchiveFormat::Msi,
}];

const TSHARK_STEPS: &[Step] = &[
    scratch("wireshark"),
    place("wireshark", "PFiles64/Wireshark", ""),
    Step::Prune(&[
        "Wireshark.exe",
        "Qt6*.dll",
        "libuiqt_plugin.dll",
        "d3dcompiler_47.dll",
        "dxcompiler.dll",
        "dxil.dll",
        "opengl32sw.dll",
        "WinSparkle.dll",
        "avcodec-*.dll",
        "avformat-*.dll",
        "avutil-*.dll",
        "swresample-*.dll",
        "swscale-*.dll",
        "*.html",
        "iconengines",
        "imageformats",
        "platforms",
        "styles",
        "translations",
        "multimedia",
        "networkinformation",
        "tls",
        "generic",
        "Wireshark User's Guide",
    ]),
];

const TSHARK_RUNS: &[RunCheck] = &[RunCheck { exe: "tshark.exe", args: &["--version"], path: &[], env_dirs: &[], expect: "TShark" }];

// ---- YARA, rtl_433, mitmdump: official release zips.

const YARA_ARTIFACTS: &[Artifact] = &[zip(
    "yara",
    "https://github.com/VirusTotal/yara/releases/download/v4.6.0/yara-4.6.0-2443-win64.zip",
    "5e7124f173ed442458429ac0f79a4db2c024cc183c595737d477a7575d81e6dc",
    2_238_893,
)];
const YARA_LICENCES: &[LicenceFile] = &[licence(
    "COPYING",
    "https://raw.githubusercontent.com/VirusTotal/yara/v4.6.0/COPYING",
    "efdabc1c1f655528b8c3a59b03668d446746d87273fab76f8af800b6e8891bd2",
)];
const YARA_RUNS: &[RunCheck] = &[RunCheck { exe: "yara64.exe", args: &["--version"], path: &[], env_dirs: &[], expect: "4.6.0" }];

const RTL433_ARTIFACTS: &[Artifact] = &[zip(
    "rtl433",
    "https://github.com/merbanan/rtl_433/releases/download/25.12/rtl_433-win-x64-25.12.zip",
    "ed42651d2a2a94f6419f7675955bd65449d8247e27822c65c363595b715b7de6",
    1_806_689,
)];
const RTL433_LICENCES: &[LicenceFile] = &[licence(
    "COPYING",
    "https://raw.githubusercontent.com/merbanan/rtl_433/25.12/COPYING",
    "ab15fd526bd8dd18a9e77ebc139656bf4d33e97fc7238cd11bf60e2b9b8666c6",
)];

/// mitmproxy publishes no checksum; this one was pinned on the first download (2026-12-08).
const MITMDUMP_ARTIFACTS: &[Artifact] = &[zip(
    "mitmproxy",
    "https://downloads.mitmproxy.org/12.3.1/mitmproxy-12.3.1-windows-x86_64.zip",
    "336c03e7215876af329f57c44b1b738cfb22cd29dc7cd4c0714f15c7648af829",
    88_418_256,
)];
const MITMDUMP_STEPS: &[Step] = &[Step::Unpack { artifact: "mitmproxy", into: Dest::Stage(""), strip: "", include: &["mitmdump.exe"], exclude: &[] }];
const MITMDUMP_LICENCES: &[LicenceFile] = &[licence(
    "LICENSE",
    "https://raw.githubusercontent.com/mitmproxy/mitmproxy/v12.3.1/LICENSE",
    "cc4ab04ed7180af6c0ede7147f9ec2aa05212c088d7b3c8e38bbffe91c9c8f82",
)];

// ---- GDB (with its Python) and objdump: one pinned MinGW-w64 build from the mingw-builds project
// (niXman/mingw-builds-binaries, release 16.2.0-rt_v14-rev1, x86_64 posix-seh-ucrt). Its
// build-info.txt lists the exact upstream source tarballs and patches of every part; it is kept next
// to the programs. Only what gdb and objdump need is taken from the 108 MB archive (read by
// Windows' own tar.exe, which reads 7z).

const MINGW_ARTIFACTS: &[Artifact] = &[Artifact {
    name: "mingw",
    url: "https://github.com/niXman/mingw-builds-binaries/releases/download/16.2.0-rt_v14-rev1/x86_64-16.2.0-release-posix-seh-ucrt-rt_v14-rev1.7z",
    mirrors: &[],
    sha256: "26788998d615856a915e1eeacb0854fce87bc608fa9a0c16f96bcbfdcf3415c0",
    size: 107_890_935,
    format: ArchiveFormat::SevenZ,
}];

/// gdb.exe is a launcher; Craft Anything runs gdborig.exe with `PYTHONHOME` = `opt` and `opt/bin`
/// first on `PATH` (`gdb::direct_gdb`). Python's headers, link libraries, Tcl/Tk, docs and test
/// suites are not needed to run gdb.
const GDB_STEPS: &[Step] = &[Step::Unpack {
    artifact: "mingw",
    into: Dest::Stage(""),
    strip: "mingw64/",
    include: &[
        "bin/gdb.exe",
        "bin/gdborig.exe",
        "bin/gdbserver.exe",
        "bin/gdb-add-index",
        "bin/libgcc_s_seh-1.dll",
        "bin/libstdc++-6.dll",
        "bin/libwinpthread-1.dll",
        "share/gdb",
        "opt",
        "licenses",
        "build-info.txt",
    ],
    exclude: &[
        "opt/include",
        "opt/info",
        "opt/share/man",
        "opt/share/doc",
        "opt/lib/cmake",
        "opt/lib/pkgconfig",
        "opt/lib/tcl8.6",
        "opt/lib/tk8.6",
        "opt/lib/tcl8",
        "opt/lib/itcl4.2.1",
        "opt/lib/dde1.4",
        "opt/lib/reg1.3",
        "opt/lib/python3.14/test",
        "opt/lib/python3.14/idlelib",
        "opt/lib/python3.14/tkinter",
        "opt/lib/python3.14/turtledemo",
        "opt/lib/python3.14/ensurepip",
        "opt/lib/*.a",
        "opt/bin/tcl*.dll",
        "opt/bin/tk*.dll",
        "opt/bin/idle*",
        "opt/bin/pydoc*",
        "opt/bin/python3.14w.exe",
    ],
}];
const GDB_RUNS: &[RunCheck] = &[
    RunCheck { exe: "bin/gdb.exe", args: &["--version"], path: &["opt/bin"], env_dirs: &[("PYTHONHOME", "opt")], expect: "GNU gdb" },
    // Python inside gdb, the way the app runs it.
    RunCheck {
        exe: "bin/gdborig.exe",
        args: &["-batch", "-nx", "-ex", "python print(6*7)"],
        path: &["opt/bin"],
        env_dirs: &[("PYTHONHOME", "opt")],
        expect: "42",
    },
];

const OBJDUMP_STEPS: &[Step] = &[Step::Unpack {
    artifact: "mingw",
    into: Dest::Stage(""),
    strip: "mingw64/",
    include: &[
        "bin/objdump.exe",
        "bin/libwinpthread-1.dll",
        "licenses/binutils",
        "licenses/mingw-w64",
        "licenses/winpthreads",
        "licenses/gcc",
        "build-info.txt",
    ],
    exclude: &[],
}];
const OBJDUMP_RUNS: &[RunCheck] = &[RunCheck { exe: "bin/objdump.exe", args: &["--version"], path: &[], env_dirs: &[], expect: "objdump" }];

// ---- ilspycmd: the win-x64 NuGet package holds the program itself (a framework-dependent build),
// so no `dotnet tool install` and no SDK are needed, only a .NET 8+ runtime.

const ILSPY_ARTIFACTS: &[Artifact] = &[zip(
    "ilspycmd",
    "https://api.nuget.org/v3-flatcontainer/ilspycmd.win-x64/11.2.0.10050/ilspycmd.win-x64.11.2.0.10050.nupkg",
    "b67478eb22fedff149c37e7dd4512d716c5e1dbe7425a591ae8cf8eb773da158",
    9_134_969,
)];
const ILSPY_STEPS: &[Step] = &[Step::Unpack { artifact: "ilspycmd", into: Dest::Stage(""), strip: "tools/any/win-x64/", include: &[], exclude: &[] }];
const ILSPY_LICENCES: &[LicenceFile] = &[licence(
    "LICENSE",
    "https://raw.githubusercontent.com/icsharpcode/ILSpy/v11.2/LICENSE",
    "5527fe802347740da8ec2b510cffa4d22939c7f0773ae342a85a2e2b64e4a34b",
)];
const ILSPY_RUNS: &[RunCheck] = &[RunCheck { exe: "ilspycmd.exe", args: &["--version"], path: &[], env_dirs: &[], expect: "" }];

// ---- unblob's external extractors (7-Zip, unar, lz4, zstd, lzop, upx, xz, simg2img, lzip and
// libmagic with its libraries). Official release archives from GitHub and vendors, and MSYS2 packages
// (their SHA-256 are from the signed repository database; repo.msys2.org keeps old versions). The
// result is `bin/` and `licenses/` beside unblob.exe; MANIFEST.md says what each part is.

const UNBLOB_ARTIFACTS: &[Artifact] = &[
    Artifact {
        name: "7zip",
        url: "https://github.com/ip7z/7zip/releases/download/26.05/7z2605-x64.msi",
        mirrors: &[],
        sha256: "3fe4ab99fa15629c652944309a2b2bc6e41fc933fc6b63f5df1ebcf3aea68263",
        size: 2_008_576,
        format: ArchiveFormat::Msi,
    },
    zip(
        "lz4",
        "https://github.com/lz4/lz4/releases/download/v1.11.1/lz4_win64_v1_11_1.zip",
        "60eb63e00f83fc9613f16cc05cb198f91b41acf903e9092e98b4a7de9ac9783b",
        336_455,
    ),
    zip(
        "zstd",
        "https://github.com/facebook/zstd/releases/download/v1.6.0/zstd-v1.6.0-win64.zip",
        "d1b4337932739f4dca65c9e98517d1dc6724d6f378dfff2ebb0ead81b9e6d4f2",
        1_560_495,
    ),
    zip(
        "upx",
        "https://github.com/upx/upx/releases/download/v5.3.1/upx-5.3.1-win64.zip",
        "9ff51d1646153b33e8c595b02a4f042fe76be6e7f0abcb752918373ac1f9af04",
        692_987,
    ),
    zip(
        "xz",
        "https://github.com/tukaani-project/xz/releases/download/v5.8.5/xz-5.8.5-windows.zip",
        "af1b1e7a2fab7bece9ea8d3d65e8d944de572db079253ed0ce356fa95b2e4264",
        1_103_678,
    ),
    // The Unarchiver's command line: the only official Windows build (1.8.1, 32-bit, 2013). The URL
    // is unversioned; the hash is of the copy pinned on 2022-11-03.
    zip("unar", "https://cdn.theunarchiver.com/downloads/unarWindows.zip", "61a6b299606282f72f51c278801eac11d3dccfac83e2d68bccce33539912e0dd", 5_108_614),
    // lzip 1.22: the newest official Windows build (nongnu.org on Savannah; no signature is
    // published for it). Savannah's own address redirects to a random mirror, and some of those
    // stop answering, so two fixed mirrors follow it.
    Artifact {
        name: "lzip",
        url: "https://download.savannah.gnu.org/releases/lzip/lzip-1.22-w64.zip",
        mirrors: &[
            "https://download-mirror.savannah.gnu.org/releases/lzip/lzip-1.22-w64.zip",
            "https://mirror.csclub.uwaterloo.ca/nongnu/lzip/lzip-1.22-w64.zip",
        ],
        sha256: "f151296c5389327ec800ee3ef8125549308b098c3c14e4d44c55f47b04ad6e63",
        size: 267_937,
        format: ArchiveFormat::Zip,
    },
    Artifact {
        name: "lzip-src",
        url: "https://download.savannah.gnu.org/releases/lzip/lzip-1.22.tar.gz",
        mirrors: &[
            "https://download-mirror.savannah.gnu.org/releases/lzip/lzip-1.22.tar.gz",
            "https://mirror.csclub.uwaterloo.ca/nongnu/lzip/lzip-1.22.tar.gz",
        ],
        sha256: "c3342d42e67139c165b8b128d033b5c96893a13ac5f25933190315214e87a948",
        size: 120_769,
        format: ArchiveFormat::TarGz,
    },
    msys(
        "file",
        "https://repo.msys2.org/mingw/mingw64/mingw-w64-x86_64-file-5.48-1-any.pkg.tar.zst",
        "844a8e6451f51aa9bfcbbdf92248b0e406891a51738ad2d8161835d7100d4f3f",
        519_255,
    ),
    msys(
        "libsystre",
        "https://repo.msys2.org/mingw/mingw64/mingw-w64-x86_64-libsystre-1.0.2-3-any.pkg.tar.zst",
        "ea20a54127fe2a606ef0f2bef62b1abef77710840b661b832a933b4020bfe316",
        8_655,
    ),
    msys(
        "libtre",
        "https://repo.msys2.org/mingw/mingw64/mingw-w64-x86_64-libtre-0.9.0-2-any.pkg.tar.zst",
        "c4051508d063258e1e02dd29615edb7d73c5c5f582ae42795fdd92e7ddce506b",
        83_058,
    ),
    msys(
        "gettext",
        "https://repo.msys2.org/mingw/mingw64/mingw-w64-x86_64-gettext-runtime-1.0-1-any.pkg.tar.zst",
        "be68d7f260633284b910c588c6d82ee304a81c8817a686d2cd9df83f872c27af",
        427_276,
    ),
    msys(
        "libiconv",
        "https://repo.msys2.org/mingw/mingw64/mingw-w64-x86_64-libiconv-1.19.1-1-any.pkg.tar.zst",
        "50e915aa36fdbe6c84acc8954e939275609ba051cdb4eeeff3884453c28efde0",
        742_982,
    ),
    msys(
        "android",
        "https://repo.msys2.org/mingw/ucrt64/mingw-w64-ucrt-x86_64-android-tools-37.0.0-2-any.pkg.tar.zst",
        "cba2e7ea759c7ac2bd537cad771c945d6a28b1cecd18098817c6178de7e039e0",
        2_288_531,
    ),
    msys(
        "libgcc",
        "https://repo.msys2.org/mingw/ucrt64/mingw-w64-ucrt-x86_64-libgcc-16.2.0-7-any.pkg.tar.zst",
        "bc0ae31c582e0847964b4c8c4b55bb2404a9b7ddce7ebf0b176b6693b76e0c62",
        77_135,
    ),
    msys(
        "libstdcxx",
        "https://repo.msys2.org/mingw/ucrt64/mingw-w64-ucrt-x86_64-libstdc++-16.2.0-7-any.pkg.tar.zst",
        "4dd4b216b0e92ffa160127dd50620372609e98cb219ff1c5dcb9b3fbfe153253",
        795_665,
    ),
    msys(
        "winpthread",
        "https://repo.msys2.org/mingw/ucrt64/mingw-w64-ucrt-x86_64-libwinpthread-14.0.0.r777.g38da246f8-2-any.pkg.tar.zst",
        "521ff237e112e56378d0a29457e88dabdccc1d8d1718d26cd813ab22e25ea875",
        39_344,
    ),
    msys(
        "zlib",
        "https://repo.msys2.org/mingw/ucrt64/mingw-w64-ucrt-x86_64-zlib-1.4-2-any.pkg.tar.zst",
        "172541cf5e2391a402f092104988699b0163129d22be1d6b4b201bfb84af6fcf",
        889_083,
    ),
    msys(
        "lzop",
        "https://repo.msys2.org/msys/x86_64/lzop-1.04-2-x86_64.pkg.tar.zst",
        "78451d6636f3aefda6f14eadf850a69fa71b71d68b22f808cf7778d5e2613495",
        69_113,
    ),
    msys(
        "lzo2",
        "https://repo.msys2.org/msys/x86_64/liblzo2-2.10-3-x86_64.pkg.tar.zst",
        "5881251a3b73ebf7a6b2491e092bafbd62a44925d538d69d0776903d26119794",
        64_601,
    ),
    msys(
        "msysrt",
        "https://repo.msys2.org/msys/x86_64/msys2-runtime-3.6.12-1-x86_64.pkg.tar.zst",
        "c0dbaa624e29be6d08cf5c65609dca6c749431109e4572bf446a3ca9b4c4fd7c",
        2_066_848,
    ),
];

const fn msys(name: &'static str, url: &'static str, sha256: &'static str, size: u64) -> Artifact {
    Artifact { name, url, mirrors: &[], sha256, size, format: ArchiveFormat::TarZst }
}

const UNBLOB_LICENCES: &[LicenceFile] = &[
    licence(
        "licenses/zstd/LICENSE",
        "https://raw.githubusercontent.com/facebook/zstd/v1.6.0/LICENSE",
        "7055266497633c9025b777c78eb7235af13922117480ed5c674677adc381c9d8",
    ),
    licence(
        "licenses/zstd/COPYING",
        "https://raw.githubusercontent.com/facebook/zstd/v1.6.0/COPYING",
        "f9c375a1be4a41f7b70301dd83c91cb89e41567478859b77eef375a52d782505",
    ),
    licence(
        "licenses/unar-xadmaster/LICENSE",
        "https://raw.githubusercontent.com/MacPaw/XADMaster/v1.10.8/LICENSE",
        "9b872a8a070b8ad329c4bd380fb1bf0000f564c75023ec8e1e6803f15364b9e9",
    ),
];

const UNBLOB_STEPS: &[Step] = &[
    scratch("7zip"),
    scratch("lz4"),
    scratch("zstd"),
    scratch("upx"),
    scratch("xz"),
    scratch("unar"),
    scratch("lzip"),
    scratch("lzip-src"),
    scratch("file"),
    scratch("libsystre"),
    scratch("libtre"),
    scratch("gettext"),
    scratch("libiconv"),
    scratch("android"),
    scratch("libgcc"),
    scratch("libstdcxx"),
    scratch("winpthread"),
    scratch("zlib"),
    scratch("lzop"),
    scratch("lzo2"),
    scratch("msysrt"),
    // 7-Zip: from the MSI's administrative extract.
    place("7zip", "Files/7-Zip/7z.exe", "bin/"),
    place("7zip", "Files/7-Zip/7z.dll", "bin/"),
    place("7zip", "Files/7-Zip/License.txt", "licenses/7-zip/"),
    place("lz4", "lz4.exe", "bin/"),
    place("lz4", "COPYING", "licenses/lz4/"),
    place("lz4", "LICENSE-lib", "licenses/lz4/"),
    place("zstd", "zstd-v1.6.0-win64/zstd.exe", "bin/"),
    place("upx", "upx-5.3.1-win64/upx.exe", "bin/"),
    place("upx", "upx-5.3.1-win64/COPYING", "licenses/upx/"),
    place("upx", "upx-5.3.1-win64/LICENSE", "licenses/upx/"),
    place("xz", "bin_x86-64/xz.exe", "bin/"),
    place("xz", "doc/COPYING.txt", "licenses/xz/"),
    place("xz", "doc/COPYING.0BSD.txt", "licenses/xz/"),
    place("xz", "doc/COPYING.MinGW-w64-runtime.txt", "licenses/xz/"),
    place("unar", "unar.exe", "bin/"),
    place("unar", "lsar.exe", "bin/"),
    place("unar", "Foundation.1.0.dll", "bin/"),
    place("lzip", "lzip-1.22-w64/bin/lzip.exe", "bin/"),
    place("lzip-src", "lzip-1.22/COPYING", "licenses/lzip/"),
    // libmagic and its dependency chain (mingw64): libmagic-1 -> libsystre-0 -> libtre-5 -> libintl-8 -> libiconv-2.
    place("file", "mingw64/bin/libmagic-1.dll", "bin/"),
    place("file", "mingw64/share/misc/magic.mgc", "bin/"),
    place("libsystre", "mingw64/bin/libsystre-0.dll", "bin/"),
    place("libtre", "mingw64/bin/libtre-5.dll", "bin/"),
    place("gettext", "mingw64/bin/libintl-8.dll", "bin/"),
    place("libiconv", "mingw64/bin/libiconv-2.dll", "bin/"),
    place("file", "mingw64/share/licenses/file/COPYING", "licenses/libmagic-file/"),
    place("libsystre", "mingw64/share/licenses/libsystre/LICENSE", "licenses/libsystre/"),
    place("libtre", "mingw64/share/licenses/libtre/LICENSE", "licenses/libtre/"),
    place("gettext", "mingw64/share/licenses/gettext-runtime/COPYING", "licenses/libintl-gettext-runtime/"),
    place("gettext", "mingw64/share/licenses/gettext-runtime/intl/COPYING.LIB", "licenses/libintl-gettext-runtime/"),
    place("libiconv", "mingw64/share/licenses/libiconv/COPYING", "licenses/libiconv/"),
    place("libiconv", "mingw64/share/licenses/libiconv/COPYING.LIB", "licenses/libiconv/"),
    // simg2img (the ucrt64 android-tools) and the runtime DLLs it and the others load.
    place("android", "ucrt64/bin/simg2img.exe", "bin/"),
    place("libgcc", "ucrt64/bin/libgcc_s_seh-1.dll", "bin/"),
    place("libstdcxx", "ucrt64/bin/libstdc++-6.dll", "bin/"),
    place("winpthread", "ucrt64/bin/libwinpthread-1.dll", "bin/"),
    place("zlib", "ucrt64/bin/zlib1.dll", "bin/"),
    place("android", "ucrt64/share/licenses/android-tools/LICENSE", "licenses/android-tools-simg2img/"),
    place("libgcc", "ucrt64/share/licenses/libgcc/COPYING.RUNTIME", "licenses/libgcc-libstdc++/"),
    place("libgcc", "ucrt64/share/licenses/libgcc/COPYING3", "licenses/libgcc-libstdc++/"),
    place("libstdcxx", "ucrt64/share/licenses/libstdc++/COPYING3", "licenses/libgcc-libstdc++/COPYING3.libstdc++"),
    place("winpthread", "ucrt64/share/licenses/libwinpthread/COPYING", "licenses/winpthreads/"),
    place("zlib", "ucrt64/share/licenses/zlib/LICENSE", "licenses/zlib/"),
    // lzop (the MSYS2 build: needs msys-2.0.dll and msys-lzo2-2.dll).
    place("lzop", "usr/bin/lzop.exe", "bin/"),
    place("lzo2", "usr/bin/msys-lzo2-2.dll", "bin/"),
    place("msysrt", "usr/bin/msys-2.0.dll", "bin/"),
    place("lzop", "usr/share/doc/lzop/COPYING", "licenses/lzop/"),
    place("lzop", "usr/share/doc/lzop/AUTHORS", "licenses/lzop/"),
    place("lzo2", "usr/share/doc/lzo/COPYING", "licenses/lzo2/"),
    place("msysrt", "usr/share/doc/Cygwin/COPYING", "licenses/msys2-runtime/"),
    place("msysrt", "usr/share/doc/Cygwin/CYGWIN_LICENSE", "licenses/msys2-runtime/"),
    Step::Text { to: "licenses/MANIFEST.md", text: include_str!("../../../packaging/windows/portable/unblob/extractors/MANIFEST.md") },
];
const UNBLOB_RUNS: &[RunCheck] = &[RunCheck { exe: "bin/zstd.exe", args: &["--version"], path: &[], env_dirs: &[], expect: "1.6.0" }];

/// Every recipe. Windows first: the portable package's pins. Pin-backed engines (adb, JADX,
/// Apktool, Vineflower, Rizin) are installable wherever the engine table has a pin for the host.
pub const RECIPES: &[Recipe] = &[
    Recipe { kind: Kind::Guided, licence_in_archive: &["LICENSE"], installed_bytes: 872 * MB, ..windows_any("ghidra", "12.2", "Apache-2.0") },
    Recipe {
        kind: Kind::Guided,
        // Temurin's `legal/` folder holds the licences.
        licence_in_archive: &["legal"],
        installed_bytes: 291 * MB,
        ..windows_any("java", "25.0.5.1", "GPL-2.0-only WITH Classpath-exception-2.0")
    },
    Recipe { terms: Some(ANDROID_TERMS), licence_in_archive: &["NOTICE.txt"], ..pinned("adb", "r37.0.1", "Android SDK License (Google)", 17 * MB) },
    Recipe { licence_in_archive: &["LICENSE"], ..pinned("jadx", "1.5.6", "Apache-2.0", 130 * MB) },
    Recipe {
        licences: &[licence(
            "LICENSE.md",
            "https://raw.githubusercontent.com/iBotPeaches/Apktool/v3.0.3/LICENSE.md",
            "c49c53fdc79e1143a1892eb7333b595eecdbe40623e72be325267db28cb72114",
        )],
        check: files(&["apktool.jar", "LICENSE.md"]),
        ..pinned("apktool", "3.0.3", "Apache-2.0", 16 * MB)
    },
    Recipe {
        licences: &[licence(
            "LICENSE.md",
            "https://raw.githubusercontent.com/Vineflower/vineflower/1.12.0/LICENSE.md",
            "cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30",
        )],
        check: files(&["vineflower.jar", "LICENSE.md"]),
        ..pinned("vineflower", "1.12.0", "Apache-2.0", 2 * MB)
    },
    // Rizin's static zip has a 55 MB copy of the engine in every rz-* helper plus link libraries;
    // the app runs only rizin.exe, so that and share/ are kept.
    Recipe {
        kind: Kind::Steps,
        os: Some("windows"),
        arch: Some("x86_64"),
        steps: &[Step::Unpack { artifact: "pin", into: Dest::Stage(""), strip: "", include: &[], exclude: &["lib", "include", "bin/rz-*"] }],
        licences: &[
            licence(
                "COPYING.LESSER",
                "https://raw.githubusercontent.com/rizinorg/rizin/v0.9.1/COPYING.LESSER",
                "da7eabb7bafdf7d3ae5e9f223aa5bdc1eece45ac569dc21b3b037520b4464768",
            ),
            // COPYING is the GPL-3.0 text the LGPL-3.0 builds on.
            licence(
                "COPYING",
                "https://raw.githubusercontent.com/rizinorg/rizin/v0.9.1/COPYING",
                "8ceb4b9ee5adedde47b31e975c1d90c73ad27b6b165a1dcd80c7c545eb65b903",
            ),
        ],
        check: files(&["bin/rizin.exe", "COPYING.LESSER", "COPYING"]),
        ..pinned("rizin", "0.9.1", "LGPL-3.0-only", 62 * MB)
    },
    Recipe {
        artifacts: TSHARK_ARTIFACTS,
        steps: TSHARK_STEPS,
        installed_bytes: 146 * MB,
        licence_in_archive: &["COPYING.txt"],
        check: Check { files: &["tshark.exe", "COPYING.txt"], runs: TSHARK_RUNS },
        ..windows("tshark", "5.0.0", "GPL-2.0-or-later")
    },
    Recipe {
        artifacts: YARA_ARTIFACTS,
        steps: &[unpack_all("yara")],
        licences: YARA_LICENCES,
        installed_bytes: 5 * MB,
        check: Check { files: &["yara64.exe", "COPYING"], runs: YARA_RUNS },
        ..windows("yara", "4.6.0", "BSD-3-Clause")
    },
    Recipe {
        artifacts: RTL433_ARTIFACTS,
        steps: &[unpack_all("rtl433")],
        licences: RTL433_LICENCES,
        installed_bytes: 5 * MB,
        check: files(&["rtl_433.exe", "COPYING"]),
        ..windows("rtl433", "25.12", "GPL-2.0-or-later")
    },
    Recipe {
        artifacts: MITMDUMP_ARTIFACTS,
        steps: MITMDUMP_STEPS,
        licences: MITMDUMP_LICENCES,
        installed_bytes: 28 * MB,
        check: files(&["mitmdump.exe", "LICENSE"]),
        ..windows("mitmdump", "12.3.1", "MIT")
    },
    Recipe {
        artifacts: MINGW_ARTIFACTS,
        steps: GDB_STEPS,
        licence_in_archive: &["licenses"],
        installed_bytes: 113 * MB,
        check: Check { files: &["bin/gdb.exe", "bin/gdborig.exe", "licenses", "build-info.txt"], runs: GDB_RUNS },
        ..windows("gdb", "17.2", "GPL-3.0-or-later")
    },
    Recipe {
        artifacts: MINGW_ARTIFACTS,
        steps: OBJDUMP_STEPS,
        licence_in_archive: &["licenses"],
        installed_bytes: 4 * MB,
        check: Check { files: &["bin/objdump.exe", "licenses", "build-info.txt"], runs: OBJDUMP_RUNS },
        ..windows("objdump", "2.47", "GPL-3.0-or-later")
    },
    Recipe {
        artifacts: UNBLOB_ARTIFACTS,
        steps: UNBLOB_STEPS,
        licences: UNBLOB_LICENCES,
        licence_in_archive: &["licenses"],
        installed_bytes: 39 * MB,
        needs: Some(Need::File("unblob.exe")),
        mode: Mode::Merge(&["bin", "licenses"]),
        check: Check {
            files: &[
                "bin/7z.exe",
                "bin/unar.exe",
                "bin/lzop.exe",
                "bin/magic.mgc",
                "licenses/MANIFEST.md",
                "licenses/zstd/LICENSE",
                "licenses/zstd/COPYING",
                "licenses/unar-xadmaster/LICENSE",
            ],
            runs: UNBLOB_RUNS,
        },
        ..windows("unblob", "extractors", "LGPL-2.1-or-later (7-Zip, unar), GPL (lz4, lzop, upx, lzip)")
    },
    Recipe {
        artifacts: ILSPY_ARTIFACTS,
        steps: ILSPY_STEPS,
        licences: ILSPY_LICENCES,
        installed_bytes: 22 * MB,
        needs: Some(Need::Dotnet(8)),
        check: Check { files: &["ilspycmd.exe", "LICENSE"], runs: ILSPY_RUNS },
        ..windows("ilspy", "11.2.0.10050", "MIT")
    },
];

/// A Windows recipe for Ghidra or Java: any architecture the engine table has a pin for.
const fn windows_any(engine: &'static str, version: &'static str, licence: &'static str) -> Recipe {
    Recipe { os: None, arch: None, ..windows(engine, version, licence) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn patterns_match_a_path_or_a_folder_above_it() {
        assert!(pattern_matches("opt", "opt/lib/python3.14/os.py"));
        assert!(pattern_matches("opt/lib/*.a", "opt/lib/libpython.a"));
        assert!(pattern_matches("Qt6*.dll", "Qt6Core.dll"));
        assert!(pattern_matches("bin/rz-*", "bin/rz-bin.exe"));
        assert!(!pattern_matches("opt", "optional/x"), "a folder name must match whole");
        assert!(!pattern_matches("bin/rz-*", "bin/rizin.exe"));
        assert!(!pattern_matches("lib", "share/lib2/x") && !pattern_matches("lib", "share/lib"), "only from the top");
    }

    #[test]
    fn every_recipe_names_a_known_engine_and_is_filled_in() {
        let mut seen = HashSet::new();
        for r in RECIPES {
            let engine = crate::engine(r.engine).unwrap_or_else(|| panic!("recipe for unknown engine {}", r.engine));
            assert!(seen.insert((r.engine, r.os, r.arch)), "{} has two recipes for one host", r.engine);
            assert!(!r.version.is_empty() && !r.licence.is_empty(), "{}", r.engine);
            assert!(r.installed_bytes > 0, "{} needs an installed size", r.engine);
            assert!(r.os.is_none_or(|o| ["linux", "macos", "windows"].contains(&o)), "{}", r.engine);
            // The engine table says how it is installed, and the recipe must agree.
            match (r.kind, engine.install) {
                (Kind::Guided, crate::Install::Guided { .. }) | (Kind::Pin, crate::Install::Pinned(_)) => {}
                (Kind::Steps, crate::Install::Managed | crate::Install::Pinned(_)) => {}
                (kind, install) => panic!("{}: recipe kind {kind:?} doesn't fit {install:?}", r.engine),
            }
        }
    }

    #[test]
    fn every_download_is_pinned_https_with_a_sha256_and_a_size() {
        for r in RECIPES {
            let mut names = HashSet::new();
            for a in r.artifacts {
                assert!(names.insert(a.name), "{}: two artifacts called {}", r.engine, a.name);
                assert_ne!(a.name, "pin", "{}: `pin` is the engine's table pin", r.engine);
                assert!(a.size > 0, "{}: {} has no size", r.engine, a.name);
                for url in std::iter::once(&a.url).chain(a.mirrors) {
                    assert!(url.starts_with("https://") && !url.contains("latest"), "{}: {url}", r.engine);
                    // A mirror is another address of the same file.
                    assert_eq!(url.rsplit('/').next(), a.url.rsplit('/').next(), "{}: mirror {url} is another file", r.engine);
                }
            }
            for l in r.licences {
                assert!(l.url.starts_with("https://raw.githubusercontent.com/"), "{}: {}", r.engine, l.url);
                assert!(!l.to.starts_with('/') && !l.to.contains(".."), "{}: {}", r.engine, l.to);
                assert!(
                    l.url.contains("/v") || l.url.contains("/25.12/") || l.url.contains("/1.12.0/"),
                    "{}: a licence comes from a pinned tag, not a branch: {}",
                    r.engine,
                    l.url
                );
            }
            for hash in r.artifacts.iter().map(|a| a.sha256).chain(r.licences.iter().map(|l| l.sha256)) {
                assert!(hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)), "{}: bad sha256 {hash}", r.engine);
            }
        }
    }

    #[test]
    fn steps_only_name_artifacts_the_recipe_has() {
        for r in RECIPES {
            let known = |name: &str| name == "pin" || r.artifacts.iter().any(|a| a.name == name);
            let mut unpacked_to_scratch = HashSet::new();
            for step in r.steps {
                match step {
                    Step::Unpack { artifact, into, .. } => {
                        assert!(known(artifact), "{}: unpacks {artifact}, which it doesn't download", r.engine);
                        if matches!(into, Dest::Scratch) {
                            unpacked_to_scratch.insert(*artifact);
                        }
                    }
                    Step::Place { artifact, .. } => {
                        assert!(unpacked_to_scratch.contains(artifact), "{}: places from {artifact} before unpacking it to scratch", r.engine)
                    }
                    Step::Prune(_) | Step::Text { .. } => {}
                }
            }
            // Everything downloaded is used.
            for a in r.artifacts {
                assert!(
                    r.steps.iter().any(|s| matches!(s, Step::Unpack { artifact, .. } if *artifact == a.name)),
                    "{}: {} is downloaded but never unpacked",
                    r.engine,
                    a.name
                );
            }
            if matches!(r.kind, Kind::Steps) {
                assert!(!r.steps.is_empty() && !r.check.files.is_empty(), "{} needs steps and a file check", r.engine);
            }
        }
    }

    /// The point of "install it for me": the person gets the licence text with the program.
    #[test]
    fn every_engine_keeps_its_licence_text_in_its_folder() {
        for r in RECIPES {
            assert!(!r.licences.is_empty() || !r.licence_in_archive.is_empty(), "{} has no licence text", r.engine);
        }
    }

    #[test]
    fn adb_needs_the_android_terms_and_nothing_else_does() {
        for r in RECIPES {
            assert_eq!(r.terms.is_some(), r.engine == "adb", "{}", r.engine);
        }
        let t = recipe_for("adb", "linux", "x86_64").and_then(|r| r.terms).unwrap();
        assert_eq!(t.url, "https://developer.android.com/studio/terms");
    }

    #[test]
    fn profiles_name_real_engines_and_cover_the_asked_for_groups() {
        for p in PROFILES {
            assert!(!p.engines.is_empty(), "{}", p.id);
            for e in p.engines {
                assert!(crate::engine(e).is_some(), "{}: unknown engine {e}", p.id);
            }
        }
        let engines = |id: &str| profile(id).map(|p| p.engines).unwrap_or_default();
        assert!(engines("essential").contains(&"objdump") && engines("essential").contains(&"rizin") && engines("essential").contains(&"yara"));
        assert!(engines("deep").contains(&"ghidra") && engines("deep").contains(&"java"));
        for id in ["java", "jadx", "apktool", "vineflower", "adb"] {
            assert!(engines("android").contains(&id));
        }
        assert_eq!(engines("firmware"), ["unblob"]);
        assert_eq!(engines("network"), ["tshark", "mitmdump"]);
        assert_eq!(engines("debug"), ["gdb"]);
        assert_eq!(profile("programs").map(|p| p.id), Some("deep"));
    }

    #[test]
    fn a_pin_backed_recipe_follows_the_engines_table_pins() {
        // adb has a pin on every desktop, so a recipe too; Rizin only for Windows x86-64.
        for os in ["linux", "macos", "windows"] {
            assert!(recipe_for("adb", os, "x86_64").is_some(), "adb on {os}");
        }
        assert!(recipe_for("rizin", "windows", "x86_64").is_some());
        assert!(recipe_for("rizin", "linux", "x86_64").is_none());
        assert!(recipe_for("adb", "freebsd", "x86_64").is_none(), "no pin, no install");
        assert!(recipe_for("gdb", "linux", "x86_64").is_none(), "gdb is Windows only here");
        assert!(recipe_for("gdb", "windows", "x86_64").is_some());
    }

    #[test]
    fn download_sizes_add_up_the_artifacts_and_the_pin() {
        let gdb = recipe_for("gdb", "windows", "x86_64").unwrap();
        assert_eq!(gdb.download_bytes("windows", "x86_64"), 107_890_935);
        let rizin = recipe_for("rizin", "windows", "x86_64").unwrap();
        assert_eq!(rizin.download_bytes("windows", "x86_64"), crate::engine("rizin").and_then(|e| e.pin_for("windows", "x86_64")).map(|p| p.size).unwrap());
        let unblob = recipe_for("unblob", "windows", "x86_64").unwrap();
        assert!(unblob.download_bytes("windows", "x86_64") > unblob.artifacts.len() as u64 * 1000);
    }

    #[test]
    fn the_savannah_downloads_have_the_two_fixed_mirrors() {
        let unblob = recipe_for("unblob", "windows", "x86_64").unwrap();
        for name in ["lzip", "lzip-src"] {
            let a = unblob.artifacts.iter().find(|a| a.name == name).unwrap();
            assert!(a.url.starts_with("https://download.savannah.gnu.org/releases/"));
            assert_eq!(a.mirrors.len(), 2, "{name}");
        }
    }
}
