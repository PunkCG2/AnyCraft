# Portable Craft Anything for Windows

`build-portable.ps1` builds a folder you can copy to any Windows x64 PC (or zip). It holds the app, the CLI and
the external engines the app can use, so nothing has to be installed.

```
craft-anything-<version>-windows-x64-portable\
  craft-anything.exe, craft-anything-cli.exe, portable.txt, licences, ENGINES.txt
  CraftAnythingData\engines\   jdk, ghidra, adb, jadx, apktool, vineflower, rizin,
                               objdump, gdb, rtl433, mitmdump, binwalk, unblob, ilspy
```

`portable.txt` makes the app keep its settings and engine store in `CraftAnythingData` beside the exe, and the app
looks in `CraftAnythingData\engines` before `PATH`. No absolute path is written, so the folder can be moved.

## Prerequisites

- Rust (rustup) with the `x86_64-pc-windows-msvc` target, and Visual Studio C++ build tools (MSVC).
- PowerShell 7 (`pwsh`) and internet access. Pinned downloads are checked against SHA-256.
- .NET SDK, for `ilspycmd` (skipped with a warning if `dotnet` is missing). The PC that runs the result needs a .NET 8+ runtime.
- MinGW-w64, for `objdump` and `gdb` (optional; default `C:\ProgramData\mingw64\mingw64`, skipped with a warning if absent).
- For unblob only: uv, git, and a one-time pyperscan wheel build (needs vcpkg), see below.

## Steps

1. Build unblob (optional, see "unblob on Windows"):
   `pwsh packaging\windows\portable\unblob\build-unblob.ps1`
2. Build the folder, from the repository root:
   `pwsh packaging\windows\portable\build-portable.ps1`

Output goes to `dist\portable\` (ignored by git). Useful parameters: `-SkipBuild` (reuse `target\`), `-Zip`,
`-OutRoot`, `-JdkPath` and `-GhidraPath` (copy an existing folder instead of downloading), `-MingwPath`,
`-BinwalkRoot` (default `target\binwalk`), `-UnblobDist`.
Binwalk 3 has no Windows release; it is built with `cargo install` (about 10 minutes the first time).

## Bundled and not bundled

Bundled: Java, Ghidra, adb, JADX, Apktool, Vineflower, Rizin (only `rizin.exe` and `share\`), objdump, GDB with its
Python, rtl_433, mitmdump, Binwalk 3, unblob, ilspycmd, `tshark` (unpacked from Wireshark's signed MSI with
`msiexec /a`, which installs nothing; the GUI and its Qt and media libraries are left out, about 146 MB)), YARA 4.6.0
(`yara64.exe`, BSD-3-Clause; no rules bundled), Frida 17 with frida-tools (frozen by
`frida\build-frida.ps1` into `frida\dist\frida`, about 217 MB, wxWindows Library Licence 3.1).

Not bundled: a Chromium browser, Unity, Unreal, Godot (too big); the Wireshark GUI; LLDB (macOS only).

## Licences

Read `ENGINES.txt` in the output; every engine keeps its own licence file in its folder.

- Java: prefer Eclipse Temurin (GPL-2.0 with Classpath Exception). The Oracle JDK has its own terms, check them before redistributing a folder that holds it.
- adb (Android SDK Platform-Tools): the Android SDK licence restricts redistribution. Use the folder yourself; do not publish it.
- GPL tools: objdump and GDB (GPL-3.0), rtl_433 (GPL-2.0), lzop, lz4 and upx programs inside unblob. Rizin is LGPL-3.0. If you give the folder to others, their source offers apply.
- Other pieces are Apache-2.0 or MIT (Ghidra, JADX, Apktool, Vineflower, mitmdump, Binwalk, unblob, ilspycmd).

## unblob on Windows

unblob has no Windows support upstream. `unblob\` here builds a PyInstaller bundle (`unblob.exe` and its helpers,
with the extractor tools next to it) from the upstream commit `f946074` plus
`unblob\patches\unblob\0001-*.patch`. The engine table looks for `unblob.exe`.

`unblob\build-unblob.ps1` does: clone (sparse checkout without `tests/integration/**/__output__`, whose names are
invalid on Windows) and patch, `uv venv` with Python 3.13, install the pyperscan wheel, editable unblob install
(maturin compiles its Rust part), `extractors\fetch-extractors.ps1` (pinned downloads, see
`extractors\MANIFEST.md`), then PyInstaller with `unblob.spec`.

Manual stage: pyperscan has no Windows wheel. Build it once with vcpkg and maturin by following
`unblob\pyperscan\BUILD-WINDOWS.md` (patch in `unblob\patches\pyperscan`); `build-unblob.ps1` stops with that
pointer if `unblob\wheels\` has no wheel. `unblob\test_pyperscan.py` and `unblob\mk_samples.py` are smoke-test helpers.
These stages were not run when this folder was assembled; only the scripts' syntax was checked.

Works: archives through 7-Zip and unar, lz4, zstd, lzop, upx, xz, Android sparse images (simg2img), file type
detection (libmagic), JFFS2, UBI and UBIFS, ext2/3/4 through 7-Zip, standard SquashFS through 7-Zip, lzip through lzip 1.22.

Does not work: EROFS, partclone, vendor SquashFS variants (sasquatch), lzip error recovery (lziprecover),
symlinks unless Windows Developer Mode (or a privilege) allows them, and there is no sandbox. A fallback tool that
fails is reported as a warning, not skipped silently.
