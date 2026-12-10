# Third-party notices

Craft Anything itself is MIT OR Apache-2.0 (`LICENSE-MIT`, `LICENSE-APACHE`, `NOTICE`). The fonts it embeds are
under the SIL Open Font License 1.1 (`OFL-*.txt` in this folder). The Rust crates it is built from keep their own
licences; the full list is in the source repository (`about.toml`, `ATTRIBUTION.md`).

This file lists every other program that is in this package or that `install-engines.ps1` puts in
`CraftAnythingData\engines`, with its version, licence, upstream address, and, for GPL and LGPL parts, where the
exact corresponding source is. This is a record of what the licences say, not legal advice.

How the package is split:

- **In the lite zip** (section 1): only our own builds. Where they contain copyleft parts, their source locations
  are given below.
- **Downloaded by `install-engines.ps1`** (section 2): each program comes from its own project's site with a
  pinned SHA-256. We do not redistribute those files, so the GPL, LGPL, Google and Oracle terms apply between you
  and the project you download from. Where the source is, is given anyway.
- A **full folder** (`build-portable.ps1` without `-Lite`) holds both. If you give a full folder to anyone, you
  distribute the section 2 programs and the source offers in the "Source" column apply to you. Never include adb.

Each engine's licence text is copied into `CraftAnythingData\engines\<id>\` by the installer (or ships there).

## 1. In the lite zip (our own builds)

| Component | Version | Licence | Upstream | Source of exactly this build |
|---|---|---|---|---|
| Binwalk 3 | 3.1.0 | MIT | https://github.com/ReFirmLabs/binwalk | `cargo install binwalk --version 3.1.0 --locked` from https://crates.io/crates/binwalk/3.1.0 (tag `v3.1.0` of the repository); built with a static C runtime. No change to the source. |
| Frida | 17.31.1 | wxWindows Library Licence 3.1 | https://github.com/frida/frida | Tag `17.31.1` of https://github.com/frida/frida and the `frida` 17.31.1 wheel/sdist on https://pypi.org/project/frida/17.31.1/. Unmodified. |
| frida-tools | 14.13.2 | wxWindows Library Licence 3.1 | https://github.com/frida/frida-tools | Tag `14.13.2` and https://pypi.org/project/frida-tools/14.13.2/. Unmodified. |
| unblob (Windows port) | 26.11.26, patched | MIT | https://github.com/onekey-sec/unblob | Upstream commit `f946074` plus the patch `packaging/windows/portable/unblob/patches/unblob/0001-feat-windows-run-unblob-on-Windows.patch` in this repository (https://github.com/PunkCG2/AnyCraft, branch `feature/windows-portable-engines`; the patch applies cleanly to `f946074`, `build-unblob.ps1` does it). |
| pyperscan | 0.4.0, patched | MIT OR Apache-2.0 | https://pypi.org/project/pyperscan/ | Patch `packaging/windows/portable/unblob/patches/pyperscan/0001-stable-abi-buffer.patch` in this repository; build steps in `unblob/pyperscan/BUILD-WINDOWS.md`. |

What is inside the frozen (PyInstaller) builds, besides the programs above:

- **CPython 3.13**: Python Software Foundation Licence 2.0 (https://docs.python.org/3/license.html), source at https://www.python.org/downloads/.
- **PyInstaller 6.22.3** bootloader (`frida.exe`, `unblob.exe` and the other launchers): GPL-2.0-or-later with a special exception that allows distributing the built programs under any terms (https://github.com/pyinstaller/pyinstaller/blob/v6.22.3/COPYING.txt; source: the same tag). The programs we freeze are not themselves GPL.
- **Frida build**: prompt_toolkit 3.0.53 (BSD-3-Clause), websockets 13.1 (BSD-3-Clause), colorama, Pygments (BSD), wcwidth (MIT), typing_extensions (PSF-2.0); all unmodified from PyPI at the versions pinned in `frida/build-frida.ps1`.
- **unblob build** (`_internal`): attrs (MIT), click (BSD-3-Clause), cryptography 50.0.2 (Apache-2.0 OR BSD-3-Clause), lark (MIT), lief 1.0.0 (Apache-2.0), lz4 4.4.5 (BSD-3-Clause), lzallright (MIT), pluggy (MIT), pydantic and pydantic-core (MIT), python-magic 0.4.27 (MIT), structlog (MIT OR Apache-2.0), zstandard 0.25.0 (BSD-3-Clause), setuptools (MIT). The launchers `jefferson.exe` (jefferson 0.4.8, MIT) and `ubireader_extract_*.exe` (ubi-reader, below) are frozen the same way.
- **ubi-reader 0.8.16 is GPL-3.0** and is inside `unblob\ubireader_extract_files.exe` and `ubireader_extract_images.exe` (and unblob loads it as a library). It is unmodified. Corresponding source: https://pypi.org/project/ubi-reader/0.8.16/ (sdist, https://github.com/jrspruitt/ubi_reader). Its licence text is in `engines\unblob\licenses\`.
- **Binwalk 3.1.0** is built from 106 crates (resolved with `cargo metadata --locked`): MIT, Apache-2.0, BSD, Zlib, Unlicense and 0BSD options, plus `dwrote` 0.11.1 and `colored` 2.1.0 (MPL-2.0, unmodified, source on https://crates.io/crates/dwrote/0.11.1 and https://crates.io/crates/colored/2.1.0) and `xxhash-rust` 0.8.12 (BSL-1.0). No GPL or LGPL crate.

Fonts: DM Sans, Figtree, Geist Mono, JetBrains Mono, Inter and Archivo are SIL OFL 1.1 (texts `OFL-*.txt`); Lucide icons are ISC (`ATTRIBUTION.md`).

## 2. Downloaded by `install-engines.ps1`

| Engine id | Component | Version | Licence | Upstream and download | Source (GPL/LGPL: exact corresponding source) |
|---|---|---|---|---|---|
| java | Eclipse Temurin JDK | 25.0.5.1+2 | GPL-2.0 with Classpath Exception | https://github.com/adoptium/temurin25-binaries/releases/tag/jdk-25.0.5.1%2B2 (licence and `legal\` in the JDK folder) | https://github.com/adoptium/jdk25u tag `jdk-25.0.5.1+2` |
| ghidra | Ghidra | 12.2 (20261016) | Apache-2.0 (its `GPL\` parts keep their own licences, in `GPL\` and `licenses\`) | https://github.com/NationalSecurityAgency/ghidra/releases/tag/Ghidra_12.2_build | https://github.com/NationalSecurityAgency/ghidra tag `Ghidra_12.2_build` |
| adb | Android SDK Platform-Tools | r37.0.1 | Android Software Development Kit License Agreement (Google), https://developer.android.com/studio/terms. Not redistributable by us; you accept the terms when you install it. | https://dl.google.com/android/repository/platform-tools_r37.0.1-win.zip | Google's licences in `NOTICE.txt` in its folder |
| jadx | JADX | 1.5.6 | Apache-2.0 | https://github.com/skylot/jadx/releases/tag/v1.5.6 | - |
| apktool | Apktool | 3.0.3 | Apache-2.0 (`LICENSE.md` fetched from tag `v3.0.3`) | https://github.com/iBotPeaches/Apktool/releases/tag/v3.0.3 | - |
| vineflower | Vineflower | 1.12.0 | Apache-2.0 (`LICENSE.md` fetched from tag `1.12.0`) | https://github.com/Vineflower/vineflower/releases/tag/1.12.0 | - |
| rizin | Rizin (static build) | 0.9.1 | LGPL-3.0 (`COPYING.LESSER`, and `COPYING` = GPL-3.0 it refers to; both fetched from tag `v0.9.1`) | https://github.com/rizinorg/rizin/releases/tag/v0.9.1 | https://github.com/rizinorg/rizin/archive/refs/tags/v0.9.1.tar.gz |
| gdb | GNU Debugger with Python 3.14.6 | 17.2 | GPL-3.0-or-later; Python: PSF-2.0 | mingw-builds `x86_64-16.2.0-release-posix-seh-ucrt-rt_v14-rev1.7z` (SHA-256 `26788998d615856a915e1eeacb0854fce87bc608fa9a0c16f96bcbfdcf3415c0`) from https://github.com/niXman/mingw-builds-binaries/releases/tag/16.2.0-rt_v14-rev1 | `gdb-17.2.tar.xz` from https://ftp.gnu.org/gnu/gdb/ with the patches the build lists in `engines\gdb\build-info.txt` (kept from the archive; it names every source tarball and patch, which live in https://github.com/niXman/mingw-builds). Python: https://www.python.org/ftp/python/3.14.6/ |
| objdump | GNU binutils objdump | 2.47 | GPL-3.0-or-later | same archive as gdb | `binutils-2.47.tar.xz` from https://ftp.gnu.org/gnu/binutils/ and the patches in `engines\objdump\build-info.txt` |
| (gdb, objdump) | MinGW-w64 runtime: libgcc, libstdc++, libwinpthread | GCC 16.2.0, winpthreads | GPL-3.0 with GCC Runtime Library Exception; winpthreads MIT/BSD | same archive | https://ftp.gnu.org/gnu/gcc/gcc-16.2.0/ ; https://github.com/mingw-w64/mingw-w64 |
| tshark | Wireshark (tshark and the command-line tools, no GUI) | 5.0.0 | GPL-2.0-or-later, with its bundled LGPL/BSD libraries (their licences are in `COPYING.txt` and the folder) | https://www.wireshark.org/download/win64/Wireshark-5.0.0-x64.msi (Authenticode-signed by the Wireshark Foundation; unpacked with `msiexec /a`, nothing is installed) | https://www.wireshark.org/download/src/all-versions/wireshark-5.0.0.tar.xz ; the libraries' sources are listed by the Wireshark project |
| yara | YARA | 4.6.0 | BSD-3-Clause (`COPYING` fetched from tag `v4.6.0`) | https://github.com/VirusTotal/yara/releases/tag/v4.6.0 | - |
| rtl433 | rtl_433 | 25.12 | GPL-2.0 (`COPYING` fetched from tag `25.12`) | https://github.com/merbanan/rtl_433/releases/tag/25.12 | https://github.com/merbanan/rtl_433/archive/refs/tags/25.12.tar.gz |
| mitmdump | mitmproxy (mitmdump) | 12.3.1 | MIT (`LICENSE` fetched from tag `v12.3.1`); the official build bundles Python (PSF-2.0), PyInstaller's bootloader (GPL-2.0+ with the distribution exception) and mitmproxy's Python dependencies | https://downloads.mitmproxy.org/12.3.1/mitmproxy-12.3.1-windows-x86_64.zip | https://github.com/mitmproxy/mitmproxy tag `v12.3.1` |
| ilspy | ilspycmd | 11.2.0.10050 | MIT (`LICENSE` fetched from tag `v11.2`); runs on your .NET runtime | https://api.nuget.org/v3-flatcontainer/ilspycmd.win-x64/11.2.0.10050/ilspycmd.win-x64.11.2.0.10050.nupkg (the program; `ilspycmd` is a pointer to it) | https://github.com/icsharpcode/ILSpy tag `v11.2` |
| unblob | extractors for unblob, see below | | | `craft-anything-cli engines install --engine unblob` (the pins are in `crates/engines/src/recipes.rs`), with every URL and SHA-256 in `engines\unblob\licenses\MANIFEST.md` | see below |

Extractors installed for unblob (`engines\unblob\bin`, licence texts in `engines\unblob\licenses\<tool>`; versions, URLs and SHA-256
are in `MANIFEST.md`):

| Program | Version | Licence | Source |
|---|---|---|---|
| 7-Zip (7z.exe, 7z.dll) | 26.05 | LGPL-2.1+ with the unRAR restriction (the unRAR code may not be used to recreate the RAR compressor), BSD parts | https://github.com/ip7z/7zip tag `26.05`, https://www.7-zip.org/ |
| unar, lsar (The Unarchiver CLI, 32-bit) | 1.8.1 | LGPL-2.1+ | https://github.com/MacPaw/XADMaster (the 2013 build; licence fetched from tag `v1.10.8`), https://theunarchiver.com/ |
| lz4 | 1.11.1 | GPL-2.0+ (programs), BSD-2-Clause (library) | https://github.com/lz4/lz4 tag `v1.11.1` |
| zstd | 1.6.0 | BSD-3-Clause or GPL-2.0 | https://github.com/facebook/zstd tag `v1.6.0` |
| UPX | 5.3.1 | GPL-2.0+ with the UPX exception | https://github.com/upx/upx tag `v5.3.1` |
| xz | 5.8.5 | 0BSD / GPL-2.0+ | https://github.com/tukaani-project/xz tag `v5.8.5` |
| lzip | 1.22 | GPL-2.0+ | https://download.savannah.gnu.org/releases/lzip/lzip-1.22.tar.gz (SHA-256 in `MANIFEST.md`) |
| lzop, liblzo2 | 1.04, 2.10 (MSYS2 builds) | GPL-2.0+ | MSYS2 source packages, https://repo.msys2.org/msys/sources/ (`lzop-1.04-2`, `lzo-2.10-3`), https://www.lzop.org/ |
| msys2-runtime (msys-2.0.dll) | 3.6.12 | LGPL-3.0+ with Cygwin linking exception | https://repo.msys2.org/msys/sources/ (`msys2-runtime-3.6.12-1`), https://github.com/msys2/msys2-runtime |
| simg2img (android-tools), zlib | 37.0.0, 1.4 (MSYS2) | Apache-2.0, Zlib | https://repo.msys2.org/mingw/sources/ |
| libmagic (file) and its libraries libsystre, libtre, libintl, libiconv | 5.48, 1.0.2, 0.9.0, 1.0, 1.19.1 (MSYS2) | BSD-2-Clause, BSD, LGPL-2.1+ | https://repo.msys2.org/mingw/sources/ ; https://github.com/file/file |
| libgcc, libstdc++, libwinpthread | 16.2.0 (MSYS2 ucrt64) | GPL-3.0 with GCC Runtime Library Exception; winpthreads MIT/BSD | https://repo.msys2.org/mingw/sources/ |

## How to get the source of a GPL or LGPL part we distribute

The parts we put in the zip ourselves are ubi-reader (GPL-3.0), Frida and frida-tools (wxWindows Library Licence), and
the PyInstaller bootloader (exception applies). Their source is at the addresses in section 1. If an address ever
stops working, write to the Craft Anything issue tracker and we will send the source for the version you have, for
three years from the release date.
