@echo off
rem Builds the pyperscan wheel for Windows x64. See BUILD-WINDOWS.md in this folder.
rem Run it from anywhere. Work dir = the parent of this folder (packaging\windows\portable\unblob), which holds
rem   pyperscan-build\  patched pyperscan clone      vcpkg\        hyperscan (x64-windows-static-md)
rem   venv-build\       venv with maturin + libclang   wheels\      output
rem Optional: set VCVARS64 to the full path of vcvars64.bat; otherwise vswhere finds the newest Visual Studio.
setlocal
pushd "%~dp0.." || exit /b 1
set "V=%CD%"
popd
set "VF=%V:\=/%"

if not defined VCVARS64 (
  for /f "usebackq delims=" %%i in (`"%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do set "VCVARS64=%%i\VC\Auxiliary\Build\vcvars64.bat"
)
if not exist "%VCVARS64%" (
  echo vcvars64.bat not found: install Visual Studio with the C++ tools, or set VCVARS64.
  exit /b 1
)
call "%VCVARS64%" || exit /b 1

set "VCP=%V%\vcpkg\installed\x64-windows-static-md"
set "LIBCLANG_PATH=%V%\venv-build\Lib\site-packages\clang\native"
rem bindgen shlex-splits this: forward slashes only.
set "BINDGEN_EXTRA_CLANG_ARGS=-I%VF%/vcpkg/installed/x64-windows-static-md/include"
set "LIB=%VCP%\lib;%LIB%"
set "RUSTFLAGS=-L native=%VCP%\lib"
cd /d "%V%\pyperscan-build" || exit /b 1
"%V%\venv-build\Scripts\maturin.exe" build --release -o "%V%\wheels"
exit /b %errorlevel%
