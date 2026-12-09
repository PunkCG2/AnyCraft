# Building the pyperscan wheel for Windows x64

pyperscan has no Windows wheel on PyPI and unblob needs it. This is the one stage `build-unblob.ps1` does not
run for you (it takes about 10 minutes for vcpkg and needs Visual Studio); run it once, then `build-unblob.ps1`
picks the wheel up from `wheels\`.

Result: `wheels\pyperscan-0.4.0-cp311-abi3-win_amd64.whl` (abi3, works on CPython 3.11 and later, including 3.13).
Hyperscan 5.4 (vcpkg) is statically linked into the `.pyd`; the only runtime dependency is the MSVC CRT.

Prerequisites: Visual Studio with the C++ tools (MSVC and a Windows SDK), rustup, git, uv.

All commands run in PowerShell from this folder's parent, `packaging\windows\portable\unblob`.

```powershell
# 1. Source, pinned (default feature set: links the system "hs", no vendored vectorscan), plus the patch
git clone https://github.com/vlaci/pyperscan pyperscan-build
git -C pyperscan-build checkout v0.4.0
git -C pyperscan-build apply --whitespace=nowarn ..\patches\pyperscan\0001-stable-abi-buffer.patch

# 2. Hyperscan with vcpkg (also builds boost, ragel and pcre; vcpkg downloads cmake and ninja itself)
git clone --depth 1 https://github.com/microsoft/vcpkg vcpkg
.\vcpkg\bootstrap-vcpkg.bat -disableMetrics
.\vcpkg\vcpkg.exe install hyperscan:x64-windows-static-md   # static libs, dynamic CRT (/MD), matches rustc

# 3. maturin and libclang (bindgen needs libclang.dll; the pip wheel ships one)
uv venv --python 3.13 venv-build
uv pip install --python venv-build\Scripts\python.exe maturin libclang

# 4. Build: finds vcvars64.bat with vswhere (or set VCVARS64), sets LIBCLANG_PATH, BINDGEN_EXTRA_CLANG_ARGS, LIB, RUSTFLAGS
cmd /c pyperscan\build-wheel.bat

# 5. Test
uv venv --python 3.13 venv-pyperscan-test
uv pip install --python venv-pyperscan-test\Scripts\python.exe wheels\pyperscan-0.4.0-cp311-abi3-win_amd64.whl
venv-pyperscan-test\Scripts\python.exe -I test_pyperscan.py
```

Gotchas:

- `BINDGEN_EXTRA_CLANG_ARGS` must use forward slashes (bindgen shlex-splits it; backslashes get eaten).
- Without the patch the link fails: `PyObject_AsReadBuffer` is not in the stable ABI (`python3.dll`). The patch uses
  `PyObject_GetBuffer(PyBUF_SIMPLE)` and an immediate `PyBuffer_Release` (same semantics as the old call).
- Hyperscan 5.4 needs a CPU with SSSE3 (vcpkg build, no Vectorscan or AVX512 fat runtime).
