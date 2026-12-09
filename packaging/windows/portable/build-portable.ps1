<#
.SYNOPSIS
  Builds a self-contained portable Craft Anything for Windows x64, with its external engines inside.

.DESCRIPTION
  Output folder (default: <repo>\dist\portable\craft-anything-<version>-windows-x64-portable):

    craft-anything.exe, craft-anything-cli.exe, portable.txt, licences
    CraftAnythingData\engines\
      jdk\<jdk>          Java (Ghidra, JADX, Apktool, Vineflower)   downloaded by the app, or copied from -JdkPath
      ghidra\<ghidra>    Ghidra (Deep mode)                          downloaded by the app, or copied from -GhidraPath
      adb, jadx, apktool, vineflower, rizin                          downloaded by the app (SHA-256 pinned)
      objdump\bin        GNU objdump                                 copied from -MingwPath
      gdb\               GDB with its Python                         copied from -MingwPath
      rtl433\            rtl_433                                     downloaded from GitHub (SHA-256 pinned)
      mitmdump\          mitmdump                                    downloaded from mitmproxy.org (SHA-256 pinned)
      tshark\            tshark (no GUI)                             unpacked from wireshark.org's MSI (SHA-256 pinned)
      yara\              YARA (yara64.exe, yarac64.exe)              downloaded from GitHub (SHA-256 pinned)
      frida\             frida, frida-ps, frida-ls-devices, frida-trace  copied from -FridaDist (frida\build-frida.ps1)
      binwalk\           Binwalk 3                                   built with cargo from crates.io
      ilspy\             ilspycmd (needs a .NET runtime on the PC)   dotnet tool install

  The app looks in CraftAnythingData\engines before PATH (crates/engines/src/lib.rs, locate), and
  portable.txt beside the exe puts CraftAnythingData next to it (crates/engine/src/settings.rs).
  Ghidra gets JAVA_HOME from engines\jdk at launch, so no absolute path is written anywhere and the
  folder can be moved or copied to another PC.

  Left out on purpose: browsers, Unity, Unreal, Godot (too big);
  LLDB (macOS only).

.EXAMPLE
  pwsh packaging\windows\portable\build-portable.ps1
  pwsh packaging\windows\portable\build-portable.ps1 -SkipBuild -Zip
  pwsh packaging\windows\portable\build-portable.ps1 -JdkPath C:\path\to\jdk -GhidraPath C:\path\to\ghidra   # copy instead of download
#>
param(
  # Repository root: this script lives in <repo>\packaging\windows\portable.
  [string] $Source     = (Resolve-Path (Join-Path $PSScriptRoot '..\..\..')).Path,
  [string] $OutRoot    = (Join-Path $Source 'dist\portable'),
  # Empty: the app downloads its pinned Java and Ghidra. A path: copy that folder instead.
  [string] $JdkPath    = '',
  [string] $GhidraPath = '',
  # MinGW-w64 root (the folder with bin\objdump.exe and bin\gdb.exe); objdump and gdb are skipped if absent.
  [string] $MingwPath  = 'C:\ProgramData\mingw64\mingw64',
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
$Bin = Join-Path $Source "target\$Target\release"
foreach ($exe in 'craft-anything.exe', 'craft-anything-cli.exe') {
  if (-not (Test-Path (Join-Path $Bin $exe))) { throw "$exe not found in $Bin (build first, or drop -SkipBuild)" }
}

# ---- stage ----------------------------------------------------------------------------------------
$Out = Join-Path $OutRoot "craft-anything-$Version-windows-x64-portable"
Write-Host "==> staging $Out"
if (Test-Path $Out) { Remove-Item -Recurse -Force $Out }
New-Item -ItemType Directory -Force -Path $Out | Out-Null
Copy-Item (Join-Path $Bin 'craft-anything.exe'), (Join-Path $Bin 'craft-anything-cli.exe') $Out
foreach ($f in 'README.md', 'README.es.md', 'LICENSE-MIT', 'LICENSE-APACHE', 'NOTICE') {
  $p = Join-Path $Source $f; if (Test-Path $p) { Copy-Item $p $Out }
}
Get-ChildItem (Join-Path $Source 'assets\fonts') -Filter 'OFL-*.txt' -ErrorAction SilentlyContinue | Copy-Item -Destination $Out
Copy-Item (Join-Path $Source 'packaging\windows\portable.txt') $Out

$Engines = Join-Path $Out 'CraftAnythingData\engines'
New-Item -ItemType Directory -Force -Path $Engines | Out-Null
$Cli = Join-Path $Out 'craft-anything-cli.exe'

# Run the staged CLI with no inherited Java, so nothing outside the folder is picked up or reused.
$savedJavaHome = $env:JAVA_HOME
$env:JAVA_HOME = $null

try {
  # ---- Java ---------------------------------------------------------------------------------------
  if ($JdkPath) {
    Write-Host "==> Java: copy $JdkPath"
    $dst = Join-Path $Engines ('jdk\' + (Split-Path $JdkPath -Leaf))
    New-Item -ItemType Directory -Force -Path (Split-Path $dst) | Out-Null
    Copy-Item -Recurse $JdkPath $dst
  } else {
    Invoke-Native 'engines-install java' { & $Cli engines-install --engine java }
  }

  # ---- Ghidra -------------------------------------------------------------------------------------
  if ($GhidraPath) {
    Write-Host "==> Ghidra: copy $GhidraPath"
    $dst = Join-Path $Engines ('ghidra\' + (Split-Path $GhidraPath -Leaf))
    New-Item -ItemType Directory -Force -Path (Split-Path $dst) | Out-Null
    Copy-Item -Recurse $GhidraPath $dst
  } else {
    Invoke-Native 'engines-install ghidra' { & $Cli engines-install --engine ghidra }
  }
  # A guided install writes an absolute JAVA_HOME_OVERRIDE; blank it so the app hands Ghidra the
  # Java in engines\jdk at launch, wherever the folder is.
  Get-ChildItem (Join-Path $Engines 'ghidra') -Recurse -Filter launch.properties -ErrorAction SilentlyContinue |
    Where-Object { $_.Directory.Name -eq 'support' } | ForEach-Object {
      (Get-Content $_.FullName) -replace '^\s*JAVA_HOME_OVERRIDE=.*$', 'JAVA_HOME_OVERRIDE=' | Set-Content $_.FullName
    }

  # ---- pinned engines, installed by the app itself (SHA-256 checked) -----------------------------
  foreach ($id in 'adb', 'jadx', 'apktool', 'vineflower', 'rizin') {
    Invoke-Native "engines-install $id" { & $Cli engines-install --engine $id }
  }
  # Rizin's static zip has a 55 MB copy of the engine in every rz-* helper plus link libraries;
  # the app runs only rizin.exe (crates/engine/src/tools/rizin_session_tools.rs), so keep that and share\.
  $rz = Join-Path $Engines 'rizin'
  Remove-Item -Recurse -Force (Join-Path $rz 'lib'), (Join-Path $rz 'include') -ErrorAction SilentlyContinue
  Get-ChildItem (Join-Path $rz 'bin') -File | Where-Object { $_.Name -ne 'rizin.exe' } | Remove-Item -Force

  # ---- objdump and gdb from MinGW-w64 -------------------------------------------------------------
  if ($MingwPath -and (Test-Path $MingwPath)) {
    $mb = Join-Path $MingwPath 'bin'
    Write-Host "==> objdump: copy from $mb"
    $ob = Join-Path $Engines 'objdump\bin'
    New-Item -ItemType Directory -Force -Path $ob | Out-Null
    Copy-Item (Join-Path $mb 'objdump.exe'), (Join-Path $mb 'libwinpthread-1.dll') $ob

    Write-Host "==> gdb: copy from $MingwPath (with its Python)"
    $g = Join-Path $Engines 'gdb'
    New-Item -ItemType Directory -Force -Path (Join-Path $g 'bin'), (Join-Path $g 'share') | Out-Null
    foreach ($f in 'gdb.exe', 'gdborig.exe', 'gdbserver.exe', 'gdb-add-index', 'libgcc_s_seh-1.dll', 'libstdc++-6.dll', 'libwinpthread-1.dll') {
      $p = Join-Path $mb $f; if (Test-Path $p) { Copy-Item $p (Join-Path $g 'bin') }
    }
    Copy-Item -Recurse (Join-Path $MingwPath 'share\gdb') (Join-Path $g 'share\gdb')
    Copy-Item -Recurse (Join-Path $MingwPath 'opt') (Join-Path $g 'opt')
  } else {
    Write-Warning "MinGW-w64 not found at '$MingwPath': objdump and gdb left out"
  }

  # ---- rtl_433 ------------------------------------------------------------------------------------
  Write-Host '==> rtl_433 25.12'
  $tmp = Join-Path ([IO.Path]::GetTempPath()) 'rtl_433-win-x64-25.12.zip'
  Get-Pinned 'https://github.com/merbanan/rtl_433/releases/download/25.12/rtl_433-win-x64-25.12.zip' `
    'ed42651d2a2a94f6419f7675955bd65449d8247e27822c65c363595b715b7de6' $tmp
  Expand-Archive -Force $tmp (Join-Path $Engines 'rtl433')
  Remove-Item $tmp -Force

  # ---- mitmdump (official PyInstaller build; mitmproxy publishes no checksum, this one was
  # pinned on first download, 2026-12-08) --------------------------------------------------------
  Write-Host '==> mitmdump 12.3.1'
  $tmp = Join-Path ([IO.Path]::GetTempPath()) 'mitmproxy-12.3.1-windows-x86_64.zip'
  Get-Pinned 'https://downloads.mitmproxy.org/12.3.1/mitmproxy-12.3.1-windows-x86_64.zip' `
    '336c03e7215876af329f57c44b1b738cfb22cd29dc7cd4c0714f15c7648af829' $tmp
  $mt = Join-Path $Engines 'mitmdump'
  New-Item -ItemType Directory -Force -Path $mt | Out-Null
  Add-Type -AssemblyName System.IO.Compression.FileSystem
  $za = [IO.Compression.ZipFile]::OpenRead($tmp)
  try { $za.Entries | Where-Object Name -eq 'mitmdump.exe' | ForEach-Object { [IO.Compression.ZipFileExtensions]::ExtractToFile($_, (Join-Path $mt 'mitmdump.exe'), $true) } }
  finally { $za.Dispose() }
  Remove-Item $tmp -Force

  # ---- tshark (official Wireshark MSI, unpacked with an administrative install: msiexec /a only
  # copies files, it installs nothing and needs no admin rights; the MSI is Authenticode-signed by the
  # Wireshark Foundation; pinned on first download, 2026-12-09). The GUI (Wireshark.exe, Qt and the
  # media libraries only it loads) is left out. -----------------------------------------------------
  Write-Host '==> tshark 5.0.0'
  $msi = Join-Path ([IO.Path]::GetTempPath()) 'Wireshark-5.0.0-x64.msi'
  Get-Pinned 'https://www.wireshark.org/download/win64/Wireshark-5.0.0-x64.msi' `
    '5902804c0ef0e2333546456e16390e5af2611783789148fc2b5d29136b1419c3' $msi
  $wsx = Join-Path ([IO.Path]::GetTempPath()) 'wireshark-msi-x'
  if (Test-Path $wsx) { Remove-Item -Recurse -Force $wsx }
  $p = Start-Process msiexec.exe -ArgumentList @('/a', "`"$msi`"", '/qn', "TARGETDIR=`"$wsx`"") -Wait -PassThru
  if ($p.ExitCode -ne 0) { throw "msiexec /a failed with exit code $($p.ExitCode)" }
  $ts = Join-Path $Engines 'tshark'
  if (Test-Path $ts) { Remove-Item -Recurse -Force $ts }
  Copy-Item -Recurse (Join-Path $wsx 'PFiles64\Wireshark') $ts
  $gui = @('Wireshark.exe', 'Qt6*.dll', 'libuiqt_plugin.dll', 'd3dcompiler_47.dll', 'dxcompiler.dll', 'dxil.dll',
    'opengl32sw.dll', 'WinSparkle.dll', 'avcodec-*.dll', 'avformat-*.dll', 'avutil-*.dll', 'swresample-*.dll',
    'swscale-*.dll', '*.html', 'iconengines', 'imageformats', 'platforms', 'styles', 'translations',
    'multimedia', 'networkinformation', 'tls', 'generic', "Wireshark User's Guide")
  foreach ($g in $gui) { Get-ChildItem -Path $ts -Filter $g -ErrorAction SilentlyContinue | Remove-Item -Recurse -Force }
  Remove-Item -Recurse -Force $wsx, $msi
  Invoke-Native 'tshark --version' { & (Join-Path $ts 'tshark.exe') --version | Select-Object -First 1 }

  # ---- YARA (official VirusTotal release; GitHub lists the asset's SHA-256, checked on first
  # download, 2026-12-09). The licence is fetched from the same tag. ------------------------------
  Write-Host '==> YARA 4.6.0'
  $tmp = Join-Path ([IO.Path]::GetTempPath()) 'yara-4.6.0-2443-win64.zip'
  Get-Pinned 'https://github.com/VirusTotal/yara/releases/download/v4.6.0/yara-4.6.0-2443-win64.zip' `
    '5e7124f173ed442458429ac0f79a4db2c024cc183c595737d477a7575d81e6dc' $tmp
  $yr = Join-Path $Engines 'yara'
  if (Test-Path $yr) { Remove-Item -Recurse -Force $yr }
  Expand-Archive -Force $tmp $yr
  Remove-Item $tmp -Force
  Invoke-WebRequest -Uri 'https://raw.githubusercontent.com/VirusTotal/yara/v4.6.0/COPYING' -OutFile (Join-Path $yr 'COPYING') -UseBasicParsing
  Invoke-Native 'yara --version' { & (Join-Path $yr 'yara64.exe') --version }

  # ---- Frida (frida-tools frozen with PyInstaller, so the folder can move: pip's launchers hold
  # an absolute python.exe path) ---------------------------------------------------------------------
  if (Test-Path (Join-Path $FridaDist 'frida.exe')) {
    Write-Host "==> Frida: copy $FridaDist"
    $fr = Join-Path $Engines 'frida'
    if (Test-Path $fr) { Remove-Item -Recurse -Force $fr }
    Copy-Item -Recurse $FridaDist $fr
    Invoke-Native 'frida --version' { & (Join-Path $fr 'frida.exe') --version }
  } else {
    Write-Warning "Frida not bundled: $FridaDist\frida.exe is missing (run frida\build-frida.ps1)"
  }

  # ---- binwalk 3 (Rust; no Windows release, built from crates.io) -------------------------------
  $bw = Join-Path $BinwalkRoot 'bin\binwalk.exe'
  if (-not (Test-Path $bw)) {
    $env:CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS = '-C target-feature=+crt-static'
    Invoke-Native 'cargo install binwalk 3.1.0' { cargo install binwalk --version 3.1.0 --locked --root $BinwalkRoot --target $Target }
  }
  New-Item -ItemType Directory -Force -Path (Join-Path $Engines 'binwalk') | Out-Null
  Copy-Item $bw (Join-Path $Engines 'binwalk\binwalk.exe')

  # ---- unblob (Windows port, built by unblob\build-unblob.ps1 in this folder) ----------
  if (Test-Path (Join-Path $UnblobDist 'unblob.exe')) {
    Write-Host "==> unblob: copy $UnblobDist"
    Copy-Item -Recurse $UnblobDist (Join-Path $Engines 'unblob')
  } else {
    Write-Warning "unblob not built at '$UnblobDist': left out (run unblob\build-unblob.ps1 first)"
  }

  # ---- ilspycmd -----------------------------------------------------------------------------------
  if (Get-Command dotnet -ErrorAction SilentlyContinue) {
    $il = Join-Path $Engines 'ilspy'
    $ilTmp = Join-Path ([IO.Path]::GetTempPath()) 'craft-ilspycmd'
    if (Test-Path $ilTmp) { Remove-Item -Recurse -Force $ilTmp }
    Invoke-Native 'dotnet tool install ilspycmd' { dotnet tool install ilspycmd --version 11.2.0.10050 --tool-path $ilTmp }
    # The tool path holds only a .cmd shim; the app looks for ilspycmd.exe, so take the real program
    # (a single-file win-x64 build) out of the tool store.
    $real = Get-ChildItem (Join-Path $ilTmp '.store') -Recurse -Filter ilspycmd.exe | Select-Object -First 1
    if (-not $real) { throw 'ilspycmd.exe not found in the dotnet tool store' }
    New-Item -ItemType Directory -Force -Path $il | Out-Null
    Copy-Item (Join-Path $real.Directory.FullName '*') $il
    Remove-Item -Recurse -Force $ilTmp
  } else {
    Write-Warning 'dotnet not found: ilspycmd left out'
  }
} finally {
  $env:JAVA_HOME = $savedJavaHome
}

# ---- drop anything but the engines the CLI wrote while installing (logs, config) ---------------
Get-ChildItem (Join-Path $Out 'CraftAnythingData') | Where-Object { $_.Name -ne 'engines' } | Remove-Item -Recurse -Force
Get-ChildItem $Engines -Directory | Where-Object { $_.Name -like '*-cache' -or $_.Name -like '*download*' } | Remove-Item -Recurse -Force

$jdkDir = Get-ChildItem (Join-Path $Engines 'jdk') -Directory -ErrorAction SilentlyContinue | Select-Object -First 1
$jdkName = if ($jdkDir) { $jdkDir.Name } else { 'Java' }
@"
Engines bundled in CraftAnythingData\engines (each keeps its own licence inside its folder):
  jdk         Java runtime ($jdkName)
  ghidra      Ghidra (Apache-2.0)
  adb         Android SDK Platform-Tools (Android SDK licence: personal use, do not redistribute)
  jadx        JADX (Apache-2.0)
  apktool     Apktool (Apache-2.0)
  vineflower  Vineflower (Apache-2.0)
  rizin       Rizin (LGPL-3.0)
  objdump     GNU binutils (GPL-3.0), from MinGW-w64
  gdb         GDB (GPL-3.0) with Python, from MinGW-w64
  rtl433      rtl_433 (GPL-2.0)
  mitmdump    mitmproxy's mitmdump (MIT)
  tshark      Wireshark's tshark and its command-line tools (GPL-2.0), without the GUI
  yara        YARA (BSD-3-Clause); no rules are bundled, scans use rule files you pass
  frida       Frida and frida-tools (wxWindows Library Licence 3.1), frozen with their Python runtime
  binwalk     Binwalk 3 (MIT); extraction of some formats still calls external unpackers (7z, unsquashfs...)
  ilspy       ilspycmd (MIT); needs a .NET 8+ runtime installed on the PC
  unblob      unblob Windows port (MIT) with 7-Zip, unar, lz4, zstd, lzop, upx, xz, simg2img, lzip and libmagic;
              ext2/3/4 and standard SquashFS go through 7-Zip; vendor SquashFS, partclone, EROFS and
              lzip recovery are not available on Windows

Not bundled: a Chromium browser, Unity, Unreal, Godot, the Wireshark GUI and LLDB (macOS only).
"@ | Set-Content (Join-Path $Out 'ENGINES.txt')

# ---- check: the staged CLI, with no JAVA_HOME and no MinGW on PATH -------------------------------
Write-Host '==> doctor (isolated)'
$savedPath = $env:PATH
try {
  $env:JAVA_HOME = $null
  $env:PATH = ($env:PATH -split ';' | Where-Object { $_ -and $_ -notmatch 'mingw|jdk|java|ghidra' }) -join ';'
  & $Cli --format text engines-list | Select-String -Pattern 'found:|id:'
} finally {
  $env:PATH = $savedPath; $env:JAVA_HOME = $savedJavaHome
  Get-ChildItem (Join-Path $Out 'CraftAnythingData') | Where-Object { $_.Name -ne 'engines' } | Remove-Item -Recurse -Force
}

if ($Zip) {
  $z = "$Out.zip"
  Write-Host "==> zip $z"
  if (Test-Path $z) { Remove-Item $z -Force }
  Compress-Archive -Path $Out -DestinationPath $z
}
$size = (Get-ChildItem $Out -Recurse -File | Measure-Object Length -Sum).Sum / 1MB
Write-Host ("==> done: {0} ({1:N0} MB)" -f $Out, $size)
