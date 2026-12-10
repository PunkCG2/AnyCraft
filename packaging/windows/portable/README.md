# Portable Craft Anything for Windows

`build-portable.ps1` builds a folder you can copy to any Windows x64 PC (or zip). Releases use the **lite** package:
a small zip with Craft Anything and our own builds, plus `install-engines.ps1`, which downloads every third-party
engine from its own project's site, with pinned SHA-256 checks, into the folder. The script is a thin wrapper: the
installer is `craft-anything-cli engines install` (the same one the app's first-run screen and the MCP server use),
and every pin is in its engine table, `crates/engines/src/recipes.rs`.

```
craft-anything-<version>-windows-x64-portable-lite\
  craft-anything.exe, craft-anything-cli.exe, portable.txt, README, licences, OFL-*.txt
  THIRD-PARTY-NOTICES.md, ENGINES.txt
  install-engines.ps1                          wrapper around craft-anything-cli engines install
  CraftAnythingData\engines\                   binwalk, frida, unblob (our builds)
                                               + everything install-engines.ps1 adds
```

`portable.txt` makes the app keep its settings and engine store in `CraftAnythingData` beside the exe, and the app
looks in `CraftAnythingData\engines` before `PATH`. No absolute path is written, so the folder can be moved.

## For people using the zip

1. Unpack the zip anywhere (not under `Program Files`: the folder must be writable).
2. In PowerShell, from that folder: `.\install-engines.ps1`
   (add `-AcceptAndroidSdkTerms` for an unattended run).
3. At the end it runs `craft-anything-cli doctor` and lists the engines that are missing.

Useful parameters of `install-engines.ps1`:

- `-Only ghidra,jadx` installs just those ids; `-Skip tshark,rtl433` leaves those out.
  Ids: `java ghidra adb jadx apktool vineflower rizin tshark yara rtl433 mitmdump gdb objdump unblob ilspy`.
- `-Force` installs again even when the pinned version is already there (otherwise a re-run skips what is installed).
- `-AcceptAndroidSdkTerms` accepts Google's Android SDK terms for adb (see below).
- `-NoDoctor` skips the final check.
- It prints a table with one row per engine (installed, already installed, skipped, failed) and exits with 1 if any failed.

The installer can also be run on its own, and installs only what you need:

```
craft-anything-cli engines list                          every engine and profile, with download and disk sizes
craft-anything-cli engines install --profile essential   objdump, rizin, yara
craft-anything-cli engines install --profile android     java, jadx, apktool, vineflower, adb (asks about Google's terms)
craft-anything-cli engines install --engine tshark,gdb
craft-anything-cli engines install --all
```

Profiles: `essential` (objdump, rizin, yara), `deep` (Ghidra and its Java), `android` (Java, jadx, apktool, vineflower, adb),
`firmware` (unblob's extractors; Binwalk and unblob themselves ship in the folder), `network` (tshark, mitmdump),
`debug` (gdb), `all`. Progress is on stderr, the result as JSON on stdout. A downloaded file is checked against its
pinned SHA-256 before anything is unpacked; a download that breaks off is retried, continued where it stopped when the
server allows it, and fetched from a mirror where the recipe lists one (lzip's two Savannah mirrors).

What it installs, and from where (every row is in `crates/engines/src/recipes.rs`, with URL, SHA-256, size, licence and
check):

| Ids | How |
|---|---|
| `java` (Eclipse Temurin 25), `ghidra`, `adb`, `jadx`, `apktool`, `vineflower`, `rizin` | the pinned downloads of `crates/engines/src/table.rs` (rizin: only `rizin.exe` and `share`) |
| `tshark`, `yara`, `rtl433`, `mitmdump` | pinned downloads (tshark: Wireshark's signed MSI unpacked with `msiexec /a`, no GUI, nothing installed) |
| `gdb`, `objdump` | one pinned MinGW-w64 build from the mingw-builds project (GDB 17.2 with Python 3.14, binutils 2.47), a 7z read by Windows' `tar.exe`; only what they need is taken from the archive; gdb is run (with its Python) before it is put in place |
| `unblob` | 7-Zip, unar, lz4, zstd, lzop, upx, xz, simg2img, lzip and libmagic into `engines\unblob\bin` (see `unblob\extractors\MANIFEST.md`, kept as `engines\unblob\licenses\MANIFEST.md`). Skipped when `unblob.exe` isn't in the folder |
| `ilspy` | the pinned `ilspycmd` NuGet package, if `dotnet` with a .NET 8+ runtime is on the PC; otherwise it says how to install .NET and skips |

- **adb** is Google's Android SDK Platform-Tools, under Google's terms (https://developer.android.com/studio/terms).
  The installer never accepts them for you: it shows them and asks for an explicit yes at a terminal, or takes
  `--accept-terms` (`-AcceptAndroidSdkTerms` here). Without a yes, adb is skipped and nothing is downloaded for it.
- After each engine its licence text is in `engines\<id>\` (downloaded from the pinned tag of the upstream repository
  when the archive has none, hash checked). `engines\<id>\.craft-anything-pin` records which pin is installed.
- Each engine is built in a stage folder, checked, and only then swapped into place, so a failure or Ctrl-C never
  leaves half an engine. Leftover partial downloads sit in `engines\.install\dl` and are continued by the next run.
- Needs internet, `tar.exe` and `msiexec.exe` (both in Windows 10 and later). Nothing is installed system-wide,
  PATH and the registry are not touched.

## For maintainers: building the package

Prerequisites: Rust (rustup) with `x86_64-pc-windows-msvc` and the Visual Studio C++ build tools (MSVC); PowerShell 7
(`pwsh`); internet. For our own builds: uv (Frida, unblob), and for unblob also git and a one-time pyperscan wheel build
(needs vcpkg), see "unblob on Windows" below.

1. Build Frida: `pwsh packaging\windows\portable\frida\build-frida.ps1` (optional; left out with a warning if absent).
2. Build unblob: `pwsh packaging\windows\portable\unblob\build-unblob.ps1` (optional).
3. From the repository root:
   - Release: `pwsh packaging\windows\portable\build-portable.ps1 -Lite -Zip`
   - Internal or offline copy with every engine inside: `pwsh packaging\windows\portable\build-portable.ps1 -Zip`

Output goes to `dist\portable\` (ignored by git). Parameters: `-Lite`, `-SkipBuild` (reuse `target\`), `-BinDir` (folder with
the two exes), `-Zip`, `-OutRoot`, `-BinwalkRoot` (default `target\binwalk`; Binwalk 3 has no Windows release and is built
with `cargo install`, about 10 minutes the first time), `-UnblobDist`, `-FridaDist`; full mode only: `-JdkPath` and
`-GhidraPath` (copy an existing folder instead of downloading).

**Lite** (`-Lite`) contains Craft Anything, its licences and the fonts' OFL, our own builds (Binwalk, frozen Frida, the unblob
port without its third-party extractors), `install-engines.ps1`, `THIRD-PARTY-NOTICES.md` and `ENGINES.txt`.
No GPL or LGPL program from others, no Google adb, no Oracle JDK.

**Full** (no `-Lite`) is the lite folder with `install-engines.ps1 -Skip adb` run inside it, so it holds every engine for
offline use. adb is never bundled. Java is Eclipse Temurin unless you pass `-JdkPath`; a warning is printed if that JDK's
`release` file says Oracle. Do not publish a full folder: it distributes GPL and LGPL programs, so every source offer in
`THIRD-PARTY-NOTICES.md` applies to you.

Before any zip the script deletes `engines\ghidra-cache`, every `config.toml`, `projects` and `logs` folder and `*.log`
under `CraftAnythingData` (they can hold analysis data of someone's files), then checks that none is left and stops if
one is.

Changing a pin: the table in `crates/engines/src/table.rs` (java, ghidra, adb, jadx, apktool, vineflower, rizin) and the
recipes in `crates/engines/src/recipes.rs` (everything else, and each engine's licences, sizes and checks); a test checks
that every recipe is complete. `unblob\extractors\fetch-extractors.ps1` still builds the extractors for the unblob
build below and must be kept in step with the unblob recipe. Update `THIRD-PARTY-NOTICES.md` in the same change.

Not provided at all: a Chromium browser, Unity, Unreal, Godot (too big); the Wireshark GUI; LLDB (macOS only).

## unblob on Windows

unblob has no Windows support upstream. `unblob\` here builds a PyInstaller bundle (`unblob.exe` and its helpers) from the
upstream commit `f946074` plus `unblob\patches\unblob\0001-*.patch` (that patch is the source of our change, see
`THIRD-PARTY-NOTICES.md`). The engine table looks for `unblob.exe`. The extractor programs it calls are not part of the
bundle we ship; `craft-anything-cli engines install --engine unblob` (run by `install-engines.ps1`) puts them in `engines\unblob\bin`.

`unblob\build-unblob.ps1` does: clone (sparse checkout without `tests/integration/**/__output__`, whose names are
invalid on Windows) and patch, `uv venv` with Python 3.13, install the pyperscan wheel, editable unblob install
(maturin compiles its Rust part), `extractors\fetch-extractors.ps1` (pinned downloads, see
`extractors\MANIFEST.md`), then PyInstaller with `unblob.spec`.

Manual stage: pyperscan has no Windows wheel. Build it once with vcpkg and maturin by following
`unblob\pyperscan\BUILD-WINDOWS.md` (patch in `unblob\patches\pyperscan`); `build-unblob.ps1` stops with that
pointer if `unblob\wheels\` has no wheel. `unblob\test_pyperscan.py` and `unblob\mk_samples.py` are smoke-test helpers.

Works: archives through 7-Zip and unar, lz4, zstd, lzop, upx, xz, Android sparse images (simg2img), file type
detection (libmagic), JFFS2, UBI and UBIFS, ext2/3/4 through 7-Zip, standard SquashFS through 7-Zip, lzip through lzip 1.22.

Does not work: EROFS, partclone, vendor SquashFS variants (sasquatch), lzip error recovery (lziprecover),
symlinks unless Windows Developer Mode (or a privilege) allows them, and there is no sandbox. A fallback tool that
fails is reported as a warning, not skipped silently.
