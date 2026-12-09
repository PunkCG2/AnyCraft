# unblob-win extractors manifest

Windows x64 builds of the external programs unblob calls. Rebuild everything with `fetch-extractors.ps1`
(downloads, verifies SHA-256, copies; a from-scratch run was compared byte for byte with this folder).
All files sit flat in `bin\`; licence texts in `licenses\<tool>\`. Total: about 38 MB bin + 0.4 MB licences.

Launcher must: put `bin\` on the child-process PATH (or call the exes by full path), call `os.add_dll_directory(bin)` for python-magic, and set env `MAGIC=<bin>\magic.mgc` BEFORE the Python process starts.

## Tools

Smoke test = `--version`/`-h` run on this machine, all passed ("ok"). Flag tests used unblob's exact argument shapes.

| unblob command | shipped file | version | source URL | archive SHA-256 | licence | smoke |
|---|---|---|---|---|---|---|
| `7z` | `7z.exe` + `7z.dll` (both required) | 7-Zip 26.05 x64 | https://github.com/ip7z/7zip/releases/download/26.05/7z2605-x64.msi (files taken with `msiexec /a`, same bytes as in `7z2605-x64.exe`) | `3fe4ab99fa15629c652944309a2b2bc6e41fc933fc6b63f5df1ebcf3aea68263` (GitHub digest) | LGPL-2.1+ (+ unRAR restriction, BSD-2 parts) | ok; `x -p -y f -o<dir>`, `x -y f -so` tested |
| `unar` | `unar.exe` + `Foundation.1.0.dll` | 1.8.1 (2013, **32-bit x86**) | https://cdn.theunarchiver.com/downloads/unarWindows.zip | `61a6b299606282f72f51c278801eac11d3dccfac83e2d68bccce33539912e0dd` (computed; vendor gives none; file dated 2022-11-03) | LGPL-2.1 (XADMaster) | ok; `-no-directory -p "" -o` tested |
| (`lsar`, not called by unblob) | `lsar.exe` | 1.8.1 | same zip | same | LGPL-2.1 | ok |
| `lz4` | `lz4.exe` | 1.11.1 | https://github.com/lz4/lz4/releases/download/v1.11.1/lz4_win64_v1_11_1.zip | `60eb63e00f83fc9613f16cc05cb198f91b41acf903e9092e98b4a7de9ac9783b` (GitHub digest) | GPL-2.0+ (programs), BSD-2 (lib) | ok; `--decompress` tested |
| `zstd` | `zstd.exe` | 1.6.0 | https://github.com/facebook/zstd/releases/download/v1.6.0/zstd-v1.6.0-win64.zip | `d1b4337932739f4dca65c9e98517d1dc6724d6f378dfff2ebb0ead81b9e6d4f2` (GitHub digest) | BSD-3 or GPL-2 | ok; `-d f -o out` tested |
| `upx` | `upx.exe` | 5.3.1 | https://github.com/upx/upx/releases/download/v5.3.1/upx-5.3.1-win64.zip | `9ff51d1646153b33e8c595b02a4f042fe76be6e7f0abcb752918373ac1f9af04` (GitHub digest) | GPL-2.0+ with UPX exception | ok |
| `xz` (unblob itself uses `7z` for xz; shipped on request) | `xz.exe` (static) | 5.8.5 | https://github.com/tukaani-project/xz/releases/download/v5.8.5/xz-5.8.5-windows.zip (`bin_x86-64\xz.exe`) | `af1b1e7a2fab7bece9ea8d3d65e8d944de572db079253ed0ce356fa95b2e4264` (GitHub digest) | 0BSD / GPL-2+ | ok |
| `lzop` | `lzop.exe` + `msys-2.0.dll` + `msys-lzo2-2.dll` | 1.04 (MSYS2 `lzop-1.04-2`, lzo 2.10, msys2-runtime 3.6.12) | https://repo.msys2.org/msys/x86_64/lzop-1.04-2-x86_64.pkg.tar.zst ; liblzo2-2.10-3 ; msys2-runtime-3.6.12-1 (same dir) | lzop `78451d6636f3aefda6f14eadf850a69fa71b71d68b22f808cf7778d5e2613495`; liblzo2 `5881251a3b73ebf7a6b2491e092bafbd62a44925d538d69d0776903d26119794`; msys2-runtime `c0dbaa624e29be6d08cf5c65609dca6c749431109e4572bf446a3ca9b4c4fd7c` (from signed MSYS2 repo db) | GPL-2+ (lzop, lzo), LGPL-3+ (runtime) | ok; `-d -f -f -N -p<dir>` tested |
| `simg2img` | `simg2img.exe` + `libgcc_s_seh-1.dll`, `libstdc++-6.dll`, `libwinpthread-1.dll`, `zlib1.dll` | android-tools 37.0.0-2 (MSYS2 ucrt64) | https://repo.msys2.org/mingw/ucrt64/mingw-w64-ucrt-x86_64-android-tools-37.0.0-2-any.pkg.tar.zst ; libgcc/libstdc++ 16.2.0-7 ; libwinpthread 14.0.0.r777-2 ; zlib 1.4-2 | android-tools `cba2e7ea759c7ac2bd537cad771c945d6a28b1cecd18098817c6178de7e039e0`; libgcc `bc0ae31c582e0847964b4c8c4b55bb2404a9b7ddce7ebf0b176b6693b76e0c62`; libstdc++ `4dd4b216b0e92ffa160127dd50620372609e98cb219ff1c5dcb9b3fbfe153253`; winpthread `521ff237e112e56378d0a29457e88dabdccc1d8d1718d26cd813ab22e25ea875`; zlib `172541cf5e2391a402f092104988699b0163129d22be1d6b4b201bfb84af6fcf` | Apache-2.0; GPL-3 + GCC runtime exception; MIT/BSD-3; Zlib | ok (usage text only; no sparse image tested) |
| `lzip` (Windows fallback for `lziprecover`, lzip handler) | `lzip.exe` (static) | 1.22 (w64) | https://download.savannah.gnu.org/releases/lzip/lzip-1.22-w64.zip ; licence text from https://download.savannah.gnu.org/releases/lzip/lzip-1.22.tar.gz | zip `f151296c5389327ec800ee3ef8125549308b098c3c14e4d44c55f47b04ad6e63`; tarball `c3342d42e67139c165b8b128d033b5c96893a13ac5f25933190315214e87a948`; `lzip.exe` `44785245c1d5086fa3bb654e8de2a7e41f892d78a46a3ccf22a16ad2d2502143` (all computed; savannah publishes no hashes and no .sig for this zip) | GPL-2.0+ | ok; `-d -c` output matches the lorem.txt.lz test oid |
| libmagic | `libmagic-1.dll`, `magic.mgc`, `libsystre-0.dll`, `libtre-5.dll`, `libintl-8.dll`, `libiconv-2.dll` | file/libmagic 5.48-1 (MSYS2 mingw64) | https://repo.msys2.org/mingw/mingw64/mingw-w64-x86_64-file-5.48-1-any.pkg.tar.zst ; libsystre 1.0.2-3 ; libtre 0.9.0-2 ; gettext-runtime 1.0-1 ; libiconv 1.19.1-1 (same dir) | file `844a8e6451f51aa9bfcbbdf92248b0e406891a51738ad2d8161835d7100d4f3f`; libsystre `ea20a54127fe2a606ef0f2bef62b1abef77710840b661b832a933b4020bfe316`; libtre `c4051508d063258e1e02dd29615edb7d73c5c5f582ae42795fdd92e7ddce506b`; gettext-runtime `be68d7f260633284b910c588c6d82ee304a81c8817a686d2cd9df83f872c27af`; libiconv `50e915aa36fdbe6c84acc8954e939275609ba051cdb4eeeff3884453c28efde0` | BSD-2 (file); BSD (tre); LGPL-2.1+ (libintl, libiconv) | loaded via ctypes, `magic_load` + `magic_file` on a zip returned "Zip archive data" |

Licence extras (no binary): zstd LICENSE/COPYING fetched from tag v1.6.0 (SHA in script); XADMaster LICENSE from MacPaw/XADMaster v1.10.8 (the 2013 unar build is older than that tag; same LGPL-2.1).

## python-magic loading

python-magic (>=0.4.27) tries `ctypes.util.find_library` (finds nothing on Windows here), then `ctypes.CDLL('libmagic-1.dll')` (bare name, in its Windows list: `magic1.dll`, `cygmagic-1.dll`, `libmagic-1.dll`, `msys-magic-1.dll`).
- A bare-name `CDLL` searches the default DLL dirs incl. dirs added with `os.add_dll_directory()`, but NOT PATH. Verified: `os.add_dll_directory(bin)` then `CDLL("libmagic-1.dll")` works and pulls libsystre/libtre/libintl/libiconv from the same folder.
- unblob calls `magic.Magic(keep_going=True)` with no magic file. libmagic then finds the database from env `MAGIC`, else a compiled-in `/mingw64/share/misc/magic.mgc` which does not exist here: without `MAGIC`, `magic_load` fails (-1). With `MAGIC=<bin>\magic.mgc` set in the real process environment at startup it loads (rc 0). Setting `os.environ["MAGIC"]` after Python started does NOT work (libmagic uses the msvcrt copy of the environment). Set it in the launcher (.cmd/.ps1/exe) before starting python, or patch unblob to pass `magic_file=`.

## Not shipped (research)

| tool | finding |
|---|---|
| `lziprecover` | Not in MSYS2 (only `lzip` 1.26, a different program) and no official Windows binary (source-only, GPL-3). The lzip handler uses the official `lzip` 1.22 w64 build instead (see Tools); it cannot do `-i` error-ignoring recovery. |
| `debugfs` (e2fsprogs) | No MSYS2/mingw package, no official Windows build. unblob uses onekey-sec's patched 1.47.0-3.ok2 (Debian packages); upstream 1.47.2+ has the fix. Would need a Cygwin/MSYS2 self-build or WSL. |
| `sasquatch` | onekey-sec release is Linux `.deb` only. Source builds from squashfs-tools; MSYS2 has `squashfs-tools 4.7.5` (stock, not sasquatch) in the msys repo. Needs own MSYS2 build of the sasquatch fork. |
| `partclone` (`partclone.restore`) | Not in MSYS2 or any official Windows source (Linux-only, needs block-device libs). |
| `fsck.erofs` (erofs-utils) | Not in MSYS2 mingw64/ucrt64/clang64/msys repos, no official Windows build. Would need own build (upstream is autotools, Linux oriented). |
| `ubireader_extract_files`, `jefferson` | Python packages (pip), not native; not requested here. |

## Notes

- 7-Zip 26.06 exists (newest) but 26.05 is pinned because unblob's `install-deps.sh` pins 26.05.
- `7z` name: ship `7z.exe` (full build; `7za` lacks iso/dmg/ntfs/fat/cramfs/arj/lzh/msi). `7z.exe` needs `7z.dll` beside it.
- unar 1.8.1 is the only official Windows build; it is 32-bit and 13 years old. Runs on x64 Windows.
- MSYS2 hashes come from the signed repo database; the `.sig` files were not checked.
- lzop: lzop.org only offers a 1.03 Windows build (2010, http); MSYS2 1.04 chosen. It depends on `msys-2.0.dll` (Cygwin-style runtime), so it must stay next to the exe.
