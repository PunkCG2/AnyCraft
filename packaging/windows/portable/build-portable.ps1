<#
.SYNOPSIS
  Builds the portable Craft Anything for Windows x64: a small package (-Lite, for releases) or a full
  folder with the engines already installed (for internal and offline use).

.DESCRIPTION
  Output folder (default: <repo>\dist\portable\craft-anything-<version>-windows-x64-portable[-lite]):

  -Lite (the release package; its zip is a few hundred MB)
    craft-anything.exe, craft-anything-cli.exe, portable.txt, README, licences, fonts' OFL,
    THIRD-PARTY-NOTICES.md, ENGINES.txt, install-engines.ps1 and install-support\
    CraftAnythingData\engines\
      binwalk\    Binwalk 3 (our build from crates.io, MIT)
      frida\      frida, frida-ps, frida-ls-devices, frida-trace (our frozen build)
      unblob\     unblob Windows port (our build) WITHOUT its third-party extractors
    Everything else (Ghidra, Java, JADX, Apktool, Vineflower, Rizin, adb, GDB, objdump, tshark, YARA,
    rtl_433, mitmdump, ilspycmd, unblob's extractors) is downloaded by install-engines.ps1 from each
    project's own site with pinned SHA-256 checks. Nothing third-party that is GPL, LGPL, Oracle or
    Google-licensed ships in the zip.

  Without -Lite (internal / offline copy)
    The same folder, then install-engines.ps1 runs inside it (-Skip adb: adb is never bundled), so the
    folder holds every engine. Java is Eclipse Temurin unless you pass -JdkPath (a warning is printed
    if that JDK is Oracle's). Do not publish this folder without the source offers in
    THIRD-PARTY-NOTICES.md.

  The app looks in CraftAnythingData\engines before PATH (crates/engines/src/lib.rs, locate), and
  portable.txt beside the exe puts CraftAnythingData next to it (crates/engine/src/settings.rs).
  No absolute path is written anywhere, so the folder can be moved or copied to another PC.

  Before any zip the script removes engines\ghidra-cache, config.toml files, projects, logs and *.log
  under CraftAnythingData, then checks that none remain and stops if one does.

.EXAMPLE
  pwsh packaging\windows\portable\build-portable.ps1 -Lite -Zip
  pwsh packaging\windows\portable\build-portable.ps1 -Lite -SkipBuild -Zip
  pwsh packaging\windows\portable\build-portable.ps1 -Zip                    # full folder, offline use
  pwsh packaging\windows\portable\build-portable.ps1 -JdkPath C:\path\to\jdk -GhidraPath C:\path\to\ghidra
#>
param(
  # Repository root: this script lives in <repo>\packaging\windows\portable.
  [string] $Source     = (Resolve-Path (Join-Path $PSScriptRoot '..\..\..')).Path,
  [string] $OutRoot    = (Join-Path $Source 'dist\portable'),
  # Folder with craft-anything.exe and craft-anything-cli.exe (default: target\<triple>\release of -Source).
  [string] $BinDir     = '',
  # The release package: only Craft Anything and our own builds, plus the engine installer.
  [switch] $Lite,
  # Full mode only. Empty: the app downloads its pinned Temurin Java and Ghidra. A path: copy that folder.
  [string] $JdkPath    = '',
  [string] $GhidraPath = '',
  # cargo install --root for Binwalk 3 (built here if bin\binwalk.exe is missing).
  [string] $BinwalkRoot = (Join-Path $Source 'target\binwalk'),
  # Output of unblob\build-unblob.ps1 (a folder with unblob.exe); left out if absent.
  [string] $UnblobDist  = (Join-Path $PSScriptRoot 'unblob\dist\unblob'),
  # The frozen Frida tools (frida\build-frida.ps1 makes them).
  [string] $FridaDist   = (Join-Path $PSScriptRoot 'frida\dist\frida'),
  [switch] $SkipBuild,
  [switch] $Zip
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$Target = 'x86_64-pc-windows-msvc'

function Invoke-Native([string] $What, [scriptblock] $Block) {
  Write-Host "==> $What"
  & $Block
  if ($LASTEXITCODE -ne 0) { throw "$What failed with exit code $LASTEXITCODE" }
}

function Get-Pinned([string] $Url, [string] $Sha256, [string] $Dest) {
  Write-Host "    download $Url"
  Invoke-WebRequest -Uri $Url -OutFile $Dest -UseBasicParsing
  $got = (Get-FileHash -Algorithm SHA256 $Dest).Hash.ToLowerInvariant()
  if ($got -ne $Sha256) { Remove-Item $Dest -Force; throw "SHA-256 mismatch for $Url (got $got)" }
}

# Removes what a build or a test run leaves under CraftAnythingData that must never be packaged
# (a Ghidra project of someone's file, settings, projects, logs), then checks that none is left.
function Clear-PackageData([string] $Out) {
  $data = Join-Path $Out 'CraftAnythingData'
  if (-not (Test-Path $data)) { return }
  $eng = Join-Path $data 'engines'
  Get-ChildItem $data -Force | Where-Object { $_.Name -ne 'engines' } | Remove-Item -Recurse -Force
  Get-ChildItem $eng -Directory -Force -ErrorAction SilentlyContinue |
    Where-Object { $_.Name -like '*-cache' -or $_.Name -like '*download*' -or $_.Name -in 'projects', 'logs' } | Remove-Item -Recurse -Force
  Get-ChildItem $data -Recurse -Force -File -ErrorAction SilentlyContinue |
    Where-Object { $_.Name -eq 'config.toml' -or $_.Name -like '*.log' } | Remove-Item -Force
  $left = @()
  $left += Get-ChildItem $eng -Directory -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -like '*-cache' -or $_.Name -in 'projects', 'logs' }
  $left += Get-ChildItem $data -Recurse -Force -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -eq 'config.toml' -or $_.Name -like '*.log' }
  $left += Get-ChildItem $data -Force | Where-Object { $_.Name -ne 'engines' }
  if ($left.Count -gt 0) { throw ("package data not clean, refusing to package: " + (($left | ForEach-Object FullName) -join '; ')) }
}

# ---- version --------------------------------------------------------------------------------------
$Version = $null; $inPkg = $false
foreach ($line in Get-Content (Join-Path $Source 'Cargo.toml')) {
  if ($line -match '^\s*\[') { $inPkg = ($line.Trim() -eq '[workspace.package]'); continue }
  if ($inPkg -and $line -match '^\s*version\s*=\s*"([^"]+)"') { $Version = $Matches[1]; break }
}
if (-not $Version) { throw 'could not read the version from Cargo.toml' }

# ---- build (same flags as packaging/windows/package.ps1: static C runtime) ----------------------
if (-not $SkipBuild) {
  $env:CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS = '-C target-feature=+crt-static'
  Push-Location $Source
  try { Invoke-Native 'cargo build --release' { cargo build --release --locked -p craft-anything -p craft-anything-cli --target $Target } }
  finally { Pop-Location }
}
$Bin = if ($BinDir) { $BinDir } else { Join-Path $Source "target\$Target\release" }
foreach ($exe in 'craft-anything.exe', 'craft-anything-cli.exe') {
  if (-not (Test-Path (Join-Path $Bin $exe))) { throw "$exe not found in $Bin (build first, or drop -SkipBuild)" }
}

# ---- stage ----------------------------------------------------------------------------------------
$Suffix = if ($Lite) { '-lite' } else { '' }
$Out = Join-Path $OutRoot "craft-anything-$Version-windows-x64-portable$Suffix"
Write-Host "==> staging $Out"
if (Test-Path $Out) { Remove-Item -Recurse -Force $Out }
New-Item -ItemType Directory -Force -Path $Out | Out-Null
Copy-Item (Join-Path $Bin 'craft-anything.exe'), (Join-Path $Bin 'craft-anything-cli.exe') $Out
foreach ($f in 'README.md', 'README.es.md', 'LICENSE-MIT', 'LICENSE-APACHE', 'NOTICE') {
  $p = Join-Path $Source $f; if (Test-Path $p) { Copy-Item $p $Out }
}
Get-ChildItem (Join-Path $Source 'assets\fonts') -Filter 'OFL-*.txt' -ErrorAction SilentlyContinue | Copy-Item -Destination $Out
Copy-Item (Join-Path $Source 'packaging\windows\portable.txt') $Out

# The engine installer, its pinned extractor fetcher and the notices ship in both modes.
Copy-Item (Join-Path $PSScriptRoot 'install-engines.ps1'), (Join-Path $PSScriptRoot 'THIRD-PARTY-NOTICES.md') $Out
$sup = Join-Path $Out 'install-support'
New-Item -ItemType Directory -Force -Path $sup | Out-Null
Copy-Item (Join-Path $PSScriptRoot 'unblob\extractors\fetch-extractors.ps1'), (Join-Path $PSScriptRoot 'unblob\extractors\MANIFEST.md') $sup

$Engines = Join-Path $Out 'CraftAnythingData\engines'
New-Item -ItemType Directory -Force -Path $Engines | Out-Null
$Cli = Join-Path $Out 'craft-anything-cli.exe'

# ---- our own builds -------------------------------------------------------------------------------
# Frida (frida-tools frozen with PyInstaller, so the folder can move: pip's launchers hold an
# absolute python.exe path)
if (Test-Path (Join-Path $FridaDist 'frida.exe')) {
  Write-Host "==> Frida: copy $FridaDist"
  Copy-Item -Recurse $FridaDist (Join-Path $Engines 'frida')
  Invoke-Native 'frida --version' { & (Join-Path $Engines 'frida\frida.exe') --version }
} else {
  Write-Warning "Frida not bundled: $FridaDist\frida.exe is missing (run frida\build-frida.ps1)"
}

# binwalk 3 (Rust; no Windows release, built from crates.io)
$bw = Join-Path $BinwalkRoot 'bin\binwalk.exe'
if (-not (Test-Path $bw)) {
  $env:CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS = '-C target-feature=+crt-static'
  Invoke-Native 'cargo install binwalk 3.1.0' { cargo install binwalk --version 3.1.0 --locked --root $BinwalkRoot --target $Target }
}
New-Item -ItemType Directory -Force -Path (Join-Path $Engines 'binwalk') | Out-Null
Copy-Item $bw (Join-Path $Engines 'binwalk\binwalk.exe')
# Its licence (the crate has none in the .crate file we use; this is the pinned v3.1.0 tag)
Get-Pinned 'https://raw.githubusercontent.com/ReFirmLabs/binwalk/v3.1.0/LICENSE' '479efc8ae5488a8fa1c6718fe37713d0641f04d4069f37d4a09e727ed6febf3a' (Join-Path $Engines 'binwalk\LICENSE')

# unblob (Windows port, built by unblob\build-unblob.ps1 in this folder). The third-party extractors
# that build puts in bin\ and licenses\ are not copied: install-engines.ps1 fetches them.
if (Test-Path (Join-Path $UnblobDist 'unblob.exe')) {
  Write-Host "==> unblob: copy $UnblobDist (without bin\ and the extractors' licences)"
  $ub = Join-Path $Engines 'unblob'
  Copy-Item -Recurse $UnblobDist $ub
  Remove-Item -Recurse -Force (Join-Path $ub 'bin') -ErrorAction SilentlyContinue
  $ubLic = Join-Path $ub 'licenses'
  if (Test-Path $ubLic) {
    Get-ChildItem $ubLic | Where-Object { $_.Name -notlike 'unblob-*' } | Remove-Item -Recurse -Force
  }
} else {
  Write-Warning "unblob not built at '$UnblobDist': left out (run unblob\build-unblob.ps1 first)"
}

# ---- lite: ENGINES.txt, clean, done staging -------------------------------------------------------
if ($Lite) {
@"
Craft Anything (lite package)

In this folder (each keeps its licence in its folder; see THIRD-PARTY-NOTICES.md):
  binwalk     Binwalk 3 (MIT), built by us from crates.io
  frida       Frida and frida-tools (wxWindows Library Licence 3.1), frozen by us with their Python runtime
  unblob      unblob Windows port (MIT) with its Python libraries; its external extractors are not included

Not in this folder. Run install-engines.ps1 and each one is downloaded from its own project's site and
checked against a pinned SHA-256:
  java        Eclipse Temurin JDK 25 (GPL-2.0 with Classpath Exception)
  ghidra      Ghidra (Apache-2.0)
  adb         Android SDK Platform-Tools (Google's Android SDK terms; you are asked to accept them)
  jadx, apktool, vineflower     (Apache-2.0)
  rizin       Rizin (LGPL-3.0)
  gdb, objdump  GDB with Python and GNU binutils (GPL-3.0+), from the mingw-builds project
  tshark      Wireshark's tshark, without the GUI (GPL-2.0+)
  yara        YARA (BSD-3-Clause)
  rtl433      rtl_433 (GPL-2.0)
  mitmdump    mitmproxy's mitmdump (MIT)
  unblob      7-Zip, unar, lz4, zstd, lzop, upx, xz, simg2img, lzip, libmagic for unblob (see install-support\MANIFEST.md)
  ilspy       ilspycmd (MIT); needs a .NET 8+ runtime

Not provided at all: a Chromium browser, Unity, Unreal, Godot, the Wireshark GUI and LLDB (macOS only).
"@ | Set-Content (Join-Path $Out 'ENGINES.txt')
}

# ---- full: install every engine into the folder (never adb) --------------------------------------
if (-not $Lite) {
  $savedJavaHome = $env:JAVA_HOME
  $env:JAVA_HOME = $null
  try {
    if ($JdkPath) {
      Write-Host "==> Java: copy $JdkPath"
      $rel = Join-Path $JdkPath 'release'
      if ((Test-Path $rel) -and ((Get-Content $rel -Raw) -match 'Oracle')) {
        Write-Warning "$JdkPath is an Oracle JDK: its No-Fee Terms do not allow redistributing it with other products you charge for. Use Eclipse Temurin (omit -JdkPath) for anything you share."
      }
      $dst = Join-Path $Engines ('jdk\' + (Split-Path $JdkPath -Leaf))
      New-Item -ItemType Directory -Force -Path (Split-Path $dst) | Out-Null
      Copy-Item -Recurse $JdkPath $dst
    }
    if ($GhidraPath) {
      Write-Host "==> Ghidra: copy $GhidraPath"
      $dst = Join-Path $Engines ('ghidra\' + (Split-Path $GhidraPath -Leaf))
      New-Item -ItemType Directory -Force -Path (Split-Path $dst) | Out-Null
      Copy-Item -Recurse $GhidraPath $dst
    }
    & (Join-Path $Out 'install-engines.ps1') -Root $Out -Skip adb -NoDoctor
    if ($LASTEXITCODE -ne 0) { throw 'install-engines.ps1 reported a failure' }
@"
Engines in CraftAnythingData\engines (full internal/offline folder; each keeps its own licence inside its folder).
adb is never bundled. See THIRD-PARTY-NOTICES.md for versions, licences and where the source of each GPL/LGPL part is;
do not publish this folder without honouring those source offers. Run install-engines.ps1 -Only adb to add adb for yourself.
"@ | Set-Content (Join-Path $Out 'ENGINES.txt')
  } finally { $env:JAVA_HOME = $savedJavaHome }
  # Never ship adb, whatever put it there.
  if (Test-Path (Join-Path $Engines 'adb')) { Remove-Item -Recurse -Force (Join-Path $Engines 'adb') }
}

# ---- clean, check, zip ---------------------------------------------------------------------------
Clear-PackageData $Out
Write-Host '==> package data is clean (no ghidra-cache, config.toml, projects or logs)'

if ($Zip) {
  $z = "$Out.zip"
  Write-Host "==> zip $z"
  if (Test-Path $z) { Remove-Item $z -Force }
  Add-Type -AssemblyName System.IO.Compression.FileSystem
  [IO.Compression.ZipFile]::CreateFromDirectory($Out, $z, [IO.Compression.CompressionLevel]::Optimal, $true)
  Write-Host ("    zip size: {0:N0} MB" -f ((Get-Item $z).Length / 1MB))
}
$size = (Get-ChildItem $Out -Recurse -File -Force | Measure-Object Length -Sum).Sum / 1MB
Write-Host ("==> done: {0} ({1:N0} MB)" -f $Out, $size)
