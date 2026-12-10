<#
.SYNOPSIS
  Installs the third-party engines Craft Anything can use into CraftAnythingData\engines.

.DESCRIPTION
  Run it from the unpacked Craft Anything folder (the one with craft-anything-cli.exe). Every engine is
  downloaded from its own upstream site and checked against a pinned SHA-256. Nothing comes from us.
  Each step is idempotent: an engine that is already there at the pinned version is skipped (-Force
  installs it again). After each engine, its licence text is copied into engines\<id>\.

  Engine ids:
    java ghidra adb jadx apktool vineflower rizin   installed by craft-anything-cli engines-install
    tshark yara rtl433 mitmdump                      pinned downloads (below)
    gdb objdump                                      pinned MinGW-w64 build (gdb with its Python, binutils)
    unblob                                           the external extractors unblob calls (7-Zip, unar, lz4, ...)
    ilspy                                            ilspycmd from NuGet (needs a .NET 8+ runtime)

  adb is Google's Android SDK Platform-Tools. It is only downloaded after you accept Google's terms
  (https://developer.android.com/studio/terms): answer yes when asked, or pass -AcceptAndroidSdkTerms.
  Without either, adb is skipped.

.EXAMPLE
  pwsh .\install-engines.ps1
  pwsh .\install-engines.ps1 -AcceptAndroidSdkTerms
  pwsh .\install-engines.ps1 -Only ghidra,jadx
  pwsh .\install-engines.ps1 -Skip tshark,rtl433
#>
param(
  # Install only these ids (comma separated).
  [string[]] $Only = @(),
  # Leave these ids out.
  [string[]] $Skip = @(),
  # You have read Google's Android SDK terms and accept them (needed for adb without a prompt).
  [switch] $AcceptAndroidSdkTerms,
  # Install again even when the pinned version is already there.
  [switch] $Force,
  # Do not run craft-anything-cli doctor at the end.
  [switch] $NoDoctor,
  # The unpacked Craft Anything folder.
  [string] $Root = $PSScriptRoot
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$AllIds = 'java', 'ghidra', 'adb', 'jadx', 'apktool', 'vineflower', 'rizin', 'tshark', 'yara', 'rtl433', 'mitmdump', 'gdb', 'objdump', 'unblob', 'ilspy'
$OnlyIds = @($Only | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim().ToLowerInvariant() } | Where-Object { $_ })
$SkipIds = @($Skip | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim().ToLowerInvariant() } | Where-Object { $_ })
foreach ($i in $OnlyIds + $SkipIds) { if ($AllIds -notcontains $i) { throw "unknown engine id '$i' (ids: $($AllIds -join ', '))" } }

$Root = (Resolve-Path $Root).Path
$Cli = Join-Path $Root 'craft-anything-cli.exe'
if (-not (Test-Path $Cli)) { throw "craft-anything-cli.exe not found in $Root (run this script from the unpacked Craft Anything folder)" }
if (-not (Test-Path (Join-Path $Root 'portable.txt'))) { throw "portable.txt not found in ${Root}: without it the CLI would install into %APPDATA% instead of CraftAnythingData" }
$Eng = Join-Path $Root 'CraftAnythingData\engines'
New-Item -ItemType Directory -Force -Path $Eng | Out-Null
$Support = Join-Path $Root 'install-support'
$Work = Join-Path ([IO.Path]::GetTempPath()) ('craft-anything-engines-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Force -Path $Work | Out-Null

$Summary = New-Object System.Collections.Generic.List[object]

# ---- helpers ---------------------------------------------------------------------------------------
function Test-Wanted([string] $Id) {
  if ($OnlyIds.Count -gt 0 -and $OnlyIds -notcontains $Id) { return $false }
  return ($SkipIds -notcontains $Id)
}

# Every download is pinned by SHA-256, so other copies of the same file are safe to use: a URL is
# tried twice with a timeout, then its mirrors. Savannah's own address redirects to a random
# mirror, and some of those stop answering, so its files also come from two fixed mirrors.
function Get-Candidates([string] $Url) {
  $list = @($Url)
  if ($Url -like 'https://download.savannah.gnu.org/releases/*') {
    $rest = $Url.Substring('https://download.savannah.gnu.org/releases/'.Length)
    $list += "https://download-mirror.savannah.gnu.org/releases/$rest"
    $list += "https://mirror.csclub.uwaterloo.ca/nongnu/$rest"
  }
  return $list
}

function Save-WithRetry([string] $Url, [string] $Dest) {
  $last = $null
  foreach ($u in (Get-Candidates $Url)) {
    for ($try = 1; $try -le 2; $try++) {
      try {
        Invoke-WebRequest -Uri $u -OutFile $Dest -UseBasicParsing -TimeoutSec 300
        return $u
      } catch {
        $last = $_
        Write-Host "    ($u failed, attempt ${try}: $($_.Exception.Message))"
      }
    }
  }
  throw $last
}

function Get-Pinned([string] $Url, [string] $Sha256, [string] $Dest) {
  Write-Host "    download $Url"
  $null = Save-WithRetry $Url $Dest
  $got = (Get-FileHash -Algorithm SHA256 $Dest).Hash.ToLowerInvariant()
  if ($got -ne $Sha256.ToLowerInvariant()) { Remove-Item $Dest -Force; throw "SHA-256 mismatch for $Url (expected $Sha256, got $got)" }
}

# A licence text from the pinned tag of the upstream repository (hash pinned too).
function Add-Licence([string] $Id, [string] $Name, [string] $Url, [string] $Sha256) {
  $dir = Join-Path $Eng $Id
  New-Item -ItemType Directory -Force -Path $dir | Out-Null
  Get-Pinned $Url $Sha256 (Join-Path $dir $Name)
}

# Copying thousands of small files with Copy-Item is very slow where a virus scanner watches; robocopy is not.
function Copy-Tree([string] $From, [string] $To) {
  New-Item -ItemType Directory -Force -Path $To | Out-Null
  & robocopy.exe $From $To /E /MT:16 /R:1 /W:1 /NFL /NDL /NJH /NJS /NP | Out-Null
  if ($LASTEXITCODE -ge 8) { throw "robocopy $From -> $To failed with exit code $LASTEXITCODE" }
  $global:LASTEXITCODE = 0
}

function Get-MarkerPath([string] $Id) { Join-Path (Join-Path $Eng $Id) '.craft-anything-pin' }
function Test-Marker([string] $Id, [string] $Pin) {
  $m = Get-MarkerPath $Id
  return ((Test-Path $m) -and ((Get-Content $m -Raw).Trim() -eq $Pin))
}
function Set-Marker([string] $Id, [string] $Pin) {
  New-Item -ItemType Directory -Force -Path (Join-Path $Eng $Id) | Out-Null
  Set-Content -Path (Get-MarkerPath $Id) -Value $Pin
}

function Invoke-Cli([string[]] $CliArgs) {
  $savedJava = $env:JAVA_HOME
  $env:JAVA_HOME = $null   # nothing outside the folder is picked up or reused
  try {
    $out = & $Cli --format text @CliArgs 2>&1 | ForEach-Object { $_.ToString() }
    if ($LASTEXITCODE -ne 0) { throw "craft-anything-cli $($CliArgs -join ' ') failed with exit code $LASTEXITCODE`n$($out -join "`n")" }
    return $out
  } finally { $env:JAVA_HOME = $savedJava }
}

function Add-Row([string] $Id, [string] $Status, [string] $Version, [string] $Note) {
  $Summary.Add([pscustomobject]@{ Engine = $Id; Status = $Status; Version = $Version; Note = $Note })
}

# Runs one engine step. The block returns @{ Status; Version; Note }; an exception becomes "FAILED".
function Invoke-Step([string] $Id, [scriptblock] $Block) {
  if (-not (Test-Wanted $Id)) {
    if ($SkipIds -contains $Id) { Add-Row $Id 'skipped' '' '-Skip' }
    return
  }
  Write-Host "==> $Id"
  try {
    $r = @(& $Block)[-1]   # the block's last output is its result; anything before it is noise
    Add-Row $Id $r.Status $r.Version $r.Note
  } catch {
    Write-Warning "$Id failed: $($_.Exception.Message)"
    Add-Row $Id 'FAILED' '' ($_.Exception.Message -split "`n")[0]
  }
}

function Test-Exe([string] $Pattern) { [bool](Get-ChildItem -Path $Pattern -ErrorAction SilentlyContinue | Select-Object -First 1) }

# ---- pinned data (SHA-256 of each file; licences from the same upstream tag) --------------------
$Lic = @{
  apktool    = @{ Name = 'LICENSE.md'; Url = 'https://raw.githubusercontent.com/iBotPeaches/Apktool/v3.0.3/LICENSE.md'; Sha = 'c49c53fdc79e1143a1892eb7333b595eecdbe40623e72be325267db28cb72114' }
  vineflower = @{ Name = 'LICENSE.md'; Url = 'https://raw.githubusercontent.com/Vineflower/vineflower/1.12.0/LICENSE.md'; Sha = 'cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30' }
  mitmdump   = @{ Name = 'LICENSE'; Url = 'https://raw.githubusercontent.com/mitmproxy/mitmproxy/v12.3.1/LICENSE'; Sha = 'cc4ab04ed7180af6c0ede7147f9ec2aa05212c088d7b3c8e38bbffe91c9c8f82' }
  rtl433     = @{ Name = 'COPYING'; Url = 'https://raw.githubusercontent.com/merbanan/rtl_433/25.12/COPYING'; Sha = 'ab15fd526bd8dd18a9e77ebc139656bf4d33e97fc7238cd11bf60e2b9b8666c6' }
  ilspy      = @{ Name = 'LICENSE'; Url = 'https://raw.githubusercontent.com/icsharpcode/ILSpy/v11.2/LICENSE'; Sha = '5527fe802347740da8ec2b510cffa4d22939c7f0773ae342a85a2e2b64e4a34b' }
  yara       = @{ Name = 'COPYING'; Url = 'https://raw.githubusercontent.com/VirusTotal/yara/v4.6.0/COPYING'; Sha = 'efdabc1c1f655528b8c3a59b03668d446746d87273fab76f8af800b6e8891bd2' }
}
# Rizin is LGPL-3.0: COPYING.LESSER is the licence, COPYING (GPL-3.0) is the text it builds on.
$RizinLic = @(
  @{ Name = 'COPYING.LESSER'; Url = 'https://raw.githubusercontent.com/rizinorg/rizin/v0.9.1/COPYING.LESSER'; Sha = 'da7eabb7bafdf7d3ae5e9f223aa5bdc1eece45ac569dc21b3b037520b4464768' },
  @{ Name = 'COPYING'; Url = 'https://raw.githubusercontent.com/rizinorg/rizin/v0.9.1/COPYING'; Sha = '8ceb4b9ee5adedde47b31e975c1d90c73ad27b6b165a1dcd80c7c545eb65b903' }
)

# ---- Java, Ghidra, adb, JADX, Apktool, Vineflower, Rizin: the app's own pinned installs ---------------
# The app has no separate Java install: Ghidra's setup brings Eclipse Temurin 25 into engines\jdk, which
# JADX, Apktool and Vineflower use too. So the ids `java` and `ghidra` run the same step.
$GhidraDone = $false
foreach ($stepId in 'ghidra', 'java') {
  Invoke-Step $stepId {
  if ($script:GhidraDone) { return @{ Status = 'with ghidra'; Version = (Get-ChildItem (Join-Path $Eng 'jdk') -Directory -ErrorAction SilentlyContinue | Select-Object -First 1).Name; Note = 'Eclipse Temurin (GPL-2.0 + Classpath Exception)' } }
  $script:GhidraDone = $true
  if (-not $Force -and (Test-Exe (Join-Path $Eng 'ghidra\*\support\analyzeHeadless.bat')) -and (Test-Exe (Join-Path $Eng 'jdk\*\bin\java.exe'))) { return @{ Status = 'already there'; Version = (Get-ChildItem (Join-Path $Eng 'ghidra') -Directory | Select-Object -First 1).Name; Note = 'with Java in engines\jdk' } }
  Invoke-Cli @('engines-install', '--engine', 'ghidra') | Out-Null
  # A guided install writes an absolute JAVA_HOME_OVERRIDE; blank it so the app hands Ghidra the
  # Java in engines\jdk at launch, wherever the folder is.
  Get-ChildItem (Join-Path $Eng 'ghidra') -Recurse -Filter launch.properties -ErrorAction SilentlyContinue |
    Where-Object { $_.Directory.Name -eq 'support' } | ForEach-Object {
      (Get-Content $_.FullName) -replace '^\s*JAVA_HOME_OVERRIDE=.*$', 'JAVA_HOME_OVERRIDE=' | Set-Content $_.FullName
    }
  @{ Status = 'installed'; Version = (Get-ChildItem (Join-Path $Eng 'ghidra') -Directory | Select-Object -First 1).Name; Note = 'Apache-2.0; licence is in the folder' }
  }
}

Invoke-Step 'adb' {
  if (-not $Force -and (Test-Path (Join-Path $Eng 'adb\adb.exe'))) { return @{ Status = 'already there'; Version = 'platform-tools'; Note = '' } }
  $accepted = $AcceptAndroidSdkTerms.IsPresent
  if (-not $accepted -and [Environment]::UserInteractive -and -not [Console]::IsInputRedirected) {
    Write-Host ''
    Write-Host "    adb is part of Google's Android SDK Platform-Tools. It is downloaded from dl.google.com"
    Write-Host '    and used under the Android Software Development Kit License Agreement:'
    Write-Host '        https://developer.android.com/studio/terms'
    Write-Host '    Craft Anything does not redistribute it.'
    $accepted = ((Read-Host '    Do you accept those terms and want adb installed? (yes/no)').Trim().ToLowerInvariant() -in @('yes', 'y'))
  }
  if (-not $accepted) {
    Write-Host "    skipped: adb needs you to accept Google's Android SDK terms (https://developer.android.com/studio/terms). Run again with -AcceptAndroidSdkTerms, or answer yes when asked."
    return @{ Status = 'skipped'; Version = ''; Note = "terms not accepted (-AcceptAndroidSdkTerms)" }
  }
  Invoke-Cli @('engines-install', '--engine', 'adb') | Out-Null
  @{ Status = 'installed'; Version = 'platform-tools r37.0.1'; Note = "Google's Android SDK terms; its NOTICE.txt is in the folder" }
}

Invoke-Step 'jadx' {
  if (-not $Force -and (Test-Path (Join-Path $Eng 'jadx\bin\jadx.bat'))) { return @{ Status = 'already there'; Version = '1.5.6'; Note = '' } }
  Invoke-Cli @('engines-install', '--engine', 'jadx') | Out-Null
  @{ Status = 'installed'; Version = '1.5.6'; Note = 'Apache-2.0; licence is in the folder' }
}

Invoke-Step 'apktool' {
  $l = $Lic.apktool
  if (-not $Force -and (Test-Path (Join-Path $Eng 'apktool\apktool.jar')) -and (Test-Path (Join-Path $Eng "apktool\$($l.Name)"))) { return @{ Status = 'already there'; Version = '3.0.3'; Note = '' } }
  if ($Force -or -not (Test-Path (Join-Path $Eng 'apktool\apktool.jar'))) { Invoke-Cli @('engines-install', '--engine', 'apktool') | Out-Null }
  Add-Licence 'apktool' $l.Name $l.Url $l.Sha
  @{ Status = 'installed'; Version = '3.0.3'; Note = 'Apache-2.0' }
}

Invoke-Step 'vineflower' {
  $l = $Lic.vineflower
  if (-not $Force -and (Test-Path (Join-Path $Eng 'vineflower\vineflower.jar')) -and (Test-Path (Join-Path $Eng "vineflower\$($l.Name)"))) { return @{ Status = 'already there'; Version = '1.12.0'; Note = '' } }
  if ($Force -or -not (Test-Path (Join-Path $Eng 'vineflower\vineflower.jar'))) { Invoke-Cli @('engines-install', '--engine', 'vineflower') | Out-Null }
  Add-Licence 'vineflower' $l.Name $l.Url $l.Sha
  @{ Status = 'installed'; Version = '1.12.0'; Note = 'Apache-2.0' }
}

Invoke-Step 'rizin' {
  $rz = Join-Path $Eng 'rizin'
  if (-not $Force -and (Test-Path (Join-Path $rz 'bin\rizin.exe')) -and (Test-Path (Join-Path $rz 'COPYING.LESSER'))) { return @{ Status = 'already there'; Version = '0.9.1'; Note = '' } }
  if ($Force -or -not (Test-Path (Join-Path $rz 'bin\rizin.exe'))) {
    Invoke-Cli @('engines-install', '--engine', 'rizin') | Out-Null
    # Rizin's static zip has a 55 MB copy of the engine in every rz-* helper plus link libraries;
    # the app runs only rizin.exe, so keep that and share\.
    Remove-Item -Recurse -Force (Join-Path $rz 'lib'), (Join-Path $rz 'include') -ErrorAction SilentlyContinue
    Get-ChildItem (Join-Path $rz 'bin') -File | Where-Object { $_.Name -ne 'rizin.exe' } | Remove-Item -Force
  }
  foreach ($l in $RizinLic) { Add-Licence 'rizin' $l.Name $l.Url $l.Sha }
  @{ Status = 'installed'; Version = '0.9.1'; Note = 'LGPL-3.0' }
}

# ---- tshark (official Wireshark MSI, unpacked with an administrative install: msiexec /a only copies
# files, installs nothing and needs no admin rights; the MSI is Authenticode-signed by the Wireshark
# Foundation). The GUI (Wireshark.exe, Qt and the media libraries only it loads) is left out. ---------
Invoke-Step 'tshark' {
  $pin = 'tshark 5.0.0 5902804c0ef0e2333546456e16390e5af2611783789148fc2b5d29136b1419c3'
  if (-not $Force -and (Test-Path (Join-Path $Eng 'tshark\tshark.exe')) -and (Test-Marker 'tshark' $pin)) { return @{ Status = 'already there'; Version = '5.0.0'; Note = '' } }
  $msi = Join-Path $Work 'Wireshark-5.0.0-x64.msi'
  Get-Pinned 'https://www.wireshark.org/download/win64/Wireshark-5.0.0-x64.msi' '5902804c0ef0e2333546456e16390e5af2611783789148fc2b5d29136b1419c3' $msi
  $wsx = Join-Path $Work 'wireshark-msi-x'
  $p = Start-Process msiexec.exe -ArgumentList @('/a', "`"$msi`"", '/qn', "TARGETDIR=`"$wsx`"") -Wait -PassThru
  if ($p.ExitCode -ne 0) { throw "msiexec /a failed with exit code $($p.ExitCode)" }
  $ts = Join-Path $Eng 'tshark'
  if (Test-Path $ts) { Remove-Item -Recurse -Force $ts }
  Copy-Tree (Join-Path $wsx 'PFiles64\Wireshark') $ts
  $gui = @('Wireshark.exe', 'Qt6*.dll', 'libuiqt_plugin.dll', 'd3dcompiler_47.dll', 'dxcompiler.dll', 'dxil.dll',
    'opengl32sw.dll', 'WinSparkle.dll', 'avcodec-*.dll', 'avformat-*.dll', 'avutil-*.dll', 'swresample-*.dll',
    'swscale-*.dll', '*.html', 'iconengines', 'imageformats', 'platforms', 'styles', 'translations',
    'multimedia', 'networkinformation', 'tls', 'generic', "Wireshark User's Guide")
  foreach ($g in $gui) { Get-ChildItem -Path $ts -Filter $g -ErrorAction SilentlyContinue | Remove-Item -Recurse -Force }
  Remove-Item -Recurse -Force $wsx, $msi
  $v = & (Join-Path $ts 'tshark.exe') --version | Select-Object -First 1
  if ($LASTEXITCODE -ne 0) { throw 'tshark --version failed' }
  Write-Host "    $v"
  Set-Marker 'tshark' $pin
  @{ Status = 'installed'; Version = '5.0.0'; Note = 'GPL-2.0+; COPYING.txt is in the folder' }
}

# ---- YARA (official VirusTotal release) ----------------------------------------------------------
Invoke-Step 'yara' {
  $pin = 'yara 4.6.0 5e7124f173ed442458429ac0f79a4db2c024cc183c595737d477a7575d81e6dc'
  $yr = Join-Path $Eng 'yara'
  if (-not $Force -and (Test-Path (Join-Path $yr 'yara64.exe')) -and (Test-Marker 'yara' $pin)) { return @{ Status = 'already there'; Version = '4.6.0'; Note = '' } }
  $zip = Join-Path $Work 'yara-4.6.0-2443-win64.zip'
  Get-Pinned 'https://github.com/VirusTotal/yara/releases/download/v4.6.0/yara-4.6.0-2443-win64.zip' '5e7124f173ed442458429ac0f79a4db2c024cc183c595737d477a7575d81e6dc' $zip
  if (Test-Path $yr) { Remove-Item -Recurse -Force $yr }
  Expand-Archive -Force $zip $yr
  $l = $Lic.yara
  Add-Licence 'yara' $l.Name $l.Url $l.Sha
  $v = & (Join-Path $yr 'yara64.exe') --version
  if ($LASTEXITCODE -ne 0) { throw 'yara --version failed' }
  Write-Host "    yara $v"
  Set-Marker 'yara' $pin
  @{ Status = 'installed'; Version = '4.6.0'; Note = 'BSD-3-Clause' }
}

# ---- rtl_433 ---------------------------------------------------------------------------------------
Invoke-Step 'rtl433' {
  $pin = 'rtl_433 25.12 ed42651d2a2a94f6419f7675955bd65449d8247e27822c65c363595b715b7de6'
  $rt = Join-Path $Eng 'rtl433'
  if (-not $Force -and (Test-Path (Join-Path $rt 'rtl_433.exe')) -and (Test-Marker 'rtl433' $pin)) { return @{ Status = 'already there'; Version = '25.12'; Note = '' } }
  $zip = Join-Path $Work 'rtl_433-win-x64-25.12.zip'
  Get-Pinned 'https://github.com/merbanan/rtl_433/releases/download/25.12/rtl_433-win-x64-25.12.zip' 'ed42651d2a2a94f6419f7675955bd65449d8247e27822c65c363595b715b7de6' $zip
  Expand-Archive -Force $zip $rt
  $l = $Lic.rtl433
  Add-Licence 'rtl433' $l.Name $l.Url $l.Sha
  Set-Marker 'rtl433' $pin
  @{ Status = 'installed'; Version = '25.12'; Note = 'GPL-2.0' }
}

# ---- mitmdump (official PyInstaller build; mitmproxy publishes no checksum, this one was pinned on
# first download, 2026-12-08) -----------------------------------------------------------------------
Invoke-Step 'mitmdump' {
  $pin = 'mitmdump 12.3.1 336c03e7215876af329f57c44b1b738cfb22cd29dc7cd4c0714f15c7648af829'
  $mt = Join-Path $Eng 'mitmdump'
  if (-not $Force -and (Test-Path (Join-Path $mt 'mitmdump.exe')) -and (Test-Marker 'mitmdump' $pin)) { return @{ Status = 'already there'; Version = '12.3.1'; Note = '' } }
  $zip = Join-Path $Work 'mitmproxy-12.3.1-windows-x86_64.zip'
  Get-Pinned 'https://downloads.mitmproxy.org/12.3.1/mitmproxy-12.3.1-windows-x86_64.zip' '336c03e7215876af329f57c44b1b738cfb22cd29dc7cd4c0714f15c7648af829' $zip
  New-Item -ItemType Directory -Force -Path $mt | Out-Null
  Add-Type -AssemblyName System.IO.Compression.FileSystem
  $za = [IO.Compression.ZipFile]::OpenRead($zip)
  try { $za.Entries | Where-Object Name -eq 'mitmdump.exe' | ForEach-Object { [IO.Compression.ZipFileExtensions]::ExtractToFile($_, (Join-Path $mt 'mitmdump.exe'), $true) } }
  finally { $za.Dispose() }
  if (-not (Test-Path (Join-Path $mt 'mitmdump.exe'))) { throw 'mitmdump.exe not found in the archive' }
  $l = $Lic.mitmdump
  Add-Licence 'mitmdump' $l.Name $l.Url $l.Sha
  Set-Marker 'mitmdump' $pin
  @{ Status = 'installed'; Version = '12.3.1'; Note = 'MIT (the build bundles Python and its libraries)' }
}

# ---- GDB (with its Python) and objdump: one pinned MinGW-w64 build from the mingw-builds project
# (github.com/niXman/mingw-builds-binaries release 16.2.0-rt_v14-rev1, x86_64 posix-seh-ucrt). Its
# build-info.txt lists the exact upstream source tarballs and patches of every part; we keep it next
# to the programs. Only what gdb and objdump need is taken from the 100 MB archive. ------------------
$MingwUrl = 'https://github.com/niXman/mingw-builds-binaries/releases/download/16.2.0-rt_v14-rev1/x86_64-16.2.0-release-posix-seh-ucrt-rt_v14-rev1.7z'
$MingwSha = '26788998d615856a915e1eeacb0854fce87bc608fa9a0c16f96bcbfdcf3415c0'
$MingwPin = "mingw-builds 16.2.0-rt_v14-rev1 gdb 17.2 binutils $MingwSha"

function Get-MingwTree {
  # Unpacked next to the engines, so that moving it into place is a rename, not a copy.
  $stage = Join-Path $Eng ('.stage-' + (Split-Path $Work -Leaf))
  $tree = Join-Path $stage 'mingw64'
  if (Test-Path (Join-Path $tree 'bin\gdborig.exe')) { return $tree }
  New-Item -ItemType Directory -Force -Path $stage | Out-Null
  $arc = Join-Path $Work 'mingw.7z'
  Get-Pinned $MingwUrl $MingwSha $arc
  $tar = Join-Path $env:SystemRoot 'System32\tar.exe'   # bsdtar reads 7z
  if (-not (Test-Path $tar)) { throw 'tar.exe (Windows 10 1803 or later) is needed to unpack the 7z archive' }
  Push-Location $stage
  try {
    # Python's headers, link libraries, Tcl/Tk, docs and test suites are not needed to run gdb.
    $skip = 'mingw64/opt/include', 'mingw64/opt/info', 'mingw64/opt/share/man', 'mingw64/opt/share/doc', 'mingw64/opt/lib/cmake', 'mingw64/opt/lib/pkgconfig',
      'mingw64/opt/lib/tcl8.6', 'mingw64/opt/lib/tk8.6', 'mingw64/opt/lib/tcl8', 'mingw64/opt/lib/itcl4.2.1', 'mingw64/opt/lib/dde1.4', 'mingw64/opt/lib/reg1.3',
      'mingw64/opt/lib/python3.14/test', 'mingw64/opt/lib/python3.14/idlelib', 'mingw64/opt/lib/python3.14/tkinter', 'mingw64/opt/lib/python3.14/turtledemo',
      'mingw64/opt/lib/python3.14/ensurepip', 'mingw64/opt/lib/*.a'
    $excl = @($skip | ForEach-Object { '--exclude'; $_ })
    & $tar @excl -xf $arc 'mingw64/bin/gdb.exe' 'mingw64/bin/gdborig.exe' 'mingw64/bin/gdbserver.exe' 'mingw64/bin/gdb-add-index' `
      'mingw64/bin/objdump.exe' 'mingw64/bin/libgcc_s_seh-1.dll' 'mingw64/bin/libstdc++-6.dll' 'mingw64/bin/libwinpthread-1.dll' `
      'mingw64/share/gdb' 'mingw64/opt' 'mingw64/licenses' 'mingw64/build-info.txt'
    if ($LASTEXITCODE -ne 0) { throw "tar failed with exit code $LASTEXITCODE" }
  } finally { Pop-Location }
  Remove-Item $arc -Force
  return $tree
}

Invoke-Step 'gdb' {
  $g = Join-Path $Eng 'gdb'
  if (-not $Force -and (Test-Path (Join-Path $g 'bin\gdborig.exe')) -and (Test-Marker 'gdb' $MingwPin)) { return @{ Status = 'already there'; Version = '17.2'; Note = '' } }
  $tree = Get-MingwTree
  if (Test-Path $g) { Remove-Item -Recurse -Force $g }
  New-Item -ItemType Directory -Force -Path (Join-Path $g 'bin'), (Join-Path $g 'share') | Out-Null
  foreach ($f in 'gdb.exe', 'gdborig.exe', 'gdbserver.exe', 'gdb-add-index', 'libgcc_s_seh-1.dll', 'libstdc++-6.dll', 'libwinpthread-1.dll') {
    Copy-Item (Join-Path $tree "bin\$f") (Join-Path $g 'bin')
  }
  Move-Item (Join-Path $tree 'share\gdb') (Join-Path $g 'share\gdb')
  Move-Item (Join-Path $tree 'opt') (Join-Path $g 'opt')
  # gdb needs Python's runtime, not its headers, link libraries, Tcl/Tk, docs and test suites.
  $opt = Join-Path $g 'opt'
  foreach ($d in 'include', 'info', 'share\man', 'share\doc', 'lib\cmake', 'lib\pkgconfig', 'lib\tcl8.6', 'lib\tk8.6', 'lib\tcl8', 'lib\itcl4.2.1', 'lib\dde1.4', 'lib\reg1.3',
    'lib\python3.14\test', 'lib\python3.14\idlelib', 'lib\python3.14\tkinter', 'lib\python3.14\turtledemo', 'lib\python3.14\ensurepip') {
    Remove-Item -Recurse -Force (Join-Path $opt $d) -ErrorAction SilentlyContinue
  }
  Get-ChildItem (Join-Path $opt 'lib') -File | Where-Object { $_.Name -like '*.a' } | Remove-Item -Force
  Get-ChildItem (Join-Path $opt 'bin') -File | Where-Object { $_.Name -like 'tcl*.dll' -or $_.Name -like 'tk*.dll' -or $_.Name -like 'idle*' -or $_.Name -like 'pydoc*' -or $_.Name -eq 'python3.14w.exe' } | Remove-Item -Force
  Copy-Item -Recurse (Join-Path $tree 'licenses') (Join-Path $g 'licenses')
  Copy-Item (Join-Path $tree 'build-info.txt') (Join-Path $g 'build-info.txt')
  # gdb.exe is a launcher; the app runs gdborig.exe with PYTHONHOME = opt and opt\bin first on PATH
  # (crates/engines/src/gdb.rs, direct_gdb). Check the same way: version, then Python inside gdb.
  $savedPath = $env:PATH; $savedHome = $env:PYTHONHOME
  try {
    $env:PYTHONHOME = $opt
    $env:PATH = (Join-Path $opt 'bin') + ';' + $savedPath
    $v = & (Join-Path $g 'bin\gdb.exe') --version | Select-Object -First 1
    if ($LASTEXITCODE -ne 0) { throw 'gdb --version failed' }
    Write-Host "    $v"
    $py = $null | & (Join-Path $g 'bin\gdborig.exe') -batch -nx -ex 'python print(6*7)' 2>&1 | Out-String
    if ($py.Trim() -ne '42') { throw "python inside gdb did not work: $py" }
    Write-Host '    python inside gdb: ok'
  } finally { $env:PATH = $savedPath; $env:PYTHONHOME = $savedHome }
  Set-Marker 'gdb' $MingwPin
  @{ Status = 'installed'; Version = '17.2'; Note = 'GPL-3.0+; Python (PSF) inside; sources: gdb\build-info.txt' }
}

Invoke-Step 'objdump' {
  $o = Join-Path $Eng 'objdump'
  if (-not $Force -and (Test-Path (Join-Path $o 'bin\objdump.exe')) -and (Test-Marker 'objdump' $MingwPin)) { return @{ Status = 'already there'; Version = '2.47'; Note = '' } }
  $tree = Get-MingwTree
  if (Test-Path $o) { Remove-Item -Recurse -Force $o }
  New-Item -ItemType Directory -Force -Path (Join-Path $o 'bin'), (Join-Path $o 'licenses') | Out-Null
  Copy-Item (Join-Path $tree 'bin\objdump.exe'), (Join-Path $tree 'bin\libwinpthread-1.dll') (Join-Path $o 'bin')
  foreach ($d in 'binutils', 'mingw-w64', 'winpthreads', 'gcc') { Copy-Item -Recurse (Join-Path $tree "licenses\$d") (Join-Path $o "licenses\$d") }
  Copy-Item (Join-Path $tree 'build-info.txt') (Join-Path $o 'build-info.txt')
  $v = & (Join-Path $o 'bin\objdump.exe') --version | Select-Object -First 1
  if ($LASTEXITCODE -ne 0) { throw 'objdump --version failed' }
  Write-Host "    $v"
  Set-Marker 'objdump' $MingwPin
  @{ Status = 'installed'; Version = ($v -replace '^.*\s', ''); Note = 'GPL-3.0+; sources: objdump\build-info.txt' }
}

# ---- unblob's external extractors (7-Zip, unar, lz4, zstd, lzop, upx, xz, simg2img, lzip, libmagic):
# the pinned downloads of install-support\fetch-extractors.ps1 (see its MANIFEST.md). -----------------
Invoke-Step 'unblob' {
  $ub = Join-Path $Eng 'unblob'
  if (-not (Test-Path (Join-Path $ub 'unblob.exe'))) { return @{ Status = 'skipped'; Version = ''; Note = 'unblob.exe is not in this package' } }
  $pin = 'unblob-extractors fetch-extractors.ps1 7zip-26.05 unar-1.8.1 lz4-1.11.1 zstd-1.6.0 upx-5.3.1 xz-5.8.5 lzip-1.22'
  if (-not $Force -and (Test-Path (Join-Path $ub 'bin\7z.exe')) -and (Test-Marker 'unblob' $pin)) { return @{ Status = 'already there'; Version = 'extractors'; Note = '' } }
  $script = Join-Path $Support 'fetch-extractors.ps1'
  if (-not (Test-Path $script)) { throw "$script is missing" }
  $stage = Join-Path $Work 'extractors'
  & $script -OutDir $stage | Out-Null
  if (-not (Test-Path (Join-Path $stage 'bin\7z.exe'))) { throw 'fetch-extractors.ps1 did not produce bin\7z.exe' }
  $ubBin = Join-Path $ub 'bin'
  if (Test-Path $ubBin) { Remove-Item -Recurse -Force $ubBin }
  Copy-Item -Recurse (Join-Path $stage 'bin') $ubBin
  $ubLic = Join-Path $ub 'licenses'
  New-Item -ItemType Directory -Force -Path $ubLic | Out-Null
  Copy-Item -Recurse -Force (Join-Path $stage 'licenses\*') $ubLic
  $manifest = Join-Path $Support 'MANIFEST.md'
  if (Test-Path $manifest) { Copy-Item -Force $manifest $ubLic }
  Set-Marker 'unblob' $pin
  @{ Status = 'installed'; Version = 'extractors'; Note = '7-Zip LGPL-2.1+unRAR, unar LGPL-2.1, lz4/lzop/upx/lzip GPL; sources: licenses\MANIFEST.md' }
}

# ---- ilspycmd (pinned NuGet package; needs a .NET 8+ runtime on the PC) --------------------------
Invoke-Step 'ilspy' {
  $pin = 'ilspycmd 11.2.0.10050 b67478eb22fedff149c37e7dd4512d716c5e1dbe7425a591ae8cf8eb773da158'
  $il = Join-Path $Eng 'ilspy'
  if (-not $Force -and (Test-Path (Join-Path $il 'ilspycmd.exe')) -and (Test-Marker 'ilspy' $pin)) { return @{ Status = 'already there'; Version = '11.2.0.10050'; Note = '' } }
  $dotnet = Get-Command dotnet -ErrorAction SilentlyContinue
  $hasRuntime = $false
  if ($dotnet) {
    $hasRuntime = [bool](& dotnet --list-runtimes 2>$null | Where-Object { $_ -match '^Microsoft\.NETCore\.App (\d+)\.' -and [int]$Matches[1] -ge 8 })
  }
  if (-not $hasRuntime) {
    Write-Host '    skipped: ilspycmd needs a .NET 8 or newer runtime (and dotnet on PATH). Install it from https://dotnet.microsoft.com/download'
    Write-Host '    (for example: winget install Microsoft.DotNet.Runtime.8), then run this script again with -Only ilspy.'
    return @{ Status = 'skipped'; Version = ''; Note = '.NET 8+ not found' }
  }
  # The `ilspycmd` NuGet package is only a pointer to the per-platform one; the win-x64 package holds the
  # program itself (ilspycmd.exe, a framework-dependent build), so take it from there: no dotnet tool
  # install, no SDK needed.
  $nupkg = Join-Path $Work 'ilspycmd.win-x64.nupkg'
  Get-Pinned 'https://api.nuget.org/v3-flatcontainer/ilspycmd.win-x64/11.2.0.10050/ilspycmd.win-x64.11.2.0.10050.nupkg' 'b67478eb22fedff149c37e7dd4512d716c5e1dbe7425a591ae8cf8eb773da158' $nupkg
  if (Test-Path $il) { Remove-Item -Recurse -Force $il }
  New-Item -ItemType Directory -Force -Path $il | Out-Null
  Add-Type -AssemblyName System.IO.Compression.FileSystem
  $za = [IO.Compression.ZipFile]::OpenRead($nupkg)
  try {
    $za.Entries | Where-Object { $_.FullName -like 'tools/any/win-x64/*' -and $_.Name } | ForEach-Object {
      [IO.Compression.ZipFileExtensions]::ExtractToFile($_, (Join-Path $il $_.Name), $true)
    }
  } finally { $za.Dispose() }
  if (-not (Test-Path (Join-Path $il 'ilspycmd.exe'))) { throw 'ilspycmd.exe not found in the package' }
  $v = & (Join-Path $il 'ilspycmd.exe') --version 2>&1 | Select-Object -First 1
  if ($LASTEXITCODE -ne 0) { throw "ilspycmd --version failed: $v" }
  Write-Host "    $v"
  $l = $Lic.ilspy
  Add-Licence 'ilspy' $l.Name $l.Url $l.Sha
  Set-Marker 'ilspy' $pin
  @{ Status = 'installed'; Version = '11.2.0.10050'; Note = 'MIT; runs on your .NET runtime' }
}

# ---- done -------------------------------------------------------------------------------------------
Remove-Item -Recurse -Force $Work -ErrorAction SilentlyContinue
Get-ChildItem $Eng -Directory -Force -Filter '.stage-*' -ErrorAction SilentlyContinue | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
Write-Host ''
Write-Host '==> summary'
$Summary | Format-Table -AutoSize | Out-String -Width 200 | Write-Host

if (-not $NoDoctor) {
  Write-Host '==> craft-anything-cli doctor (engines)'
  $savedJava = $env:JAVA_HOME
  $env:JAVA_HOME = $null
  try {
    $doc = & $Cli --format text doctor 2>&1 | ForEach-Object { $_.ToString() }
    $doc | Where-Object { $_ -match '^\[(ok|warn|info|error)\] engine:' } | ForEach-Object { Write-Host $_ }
    $missing = @($doc | Where-Object { $_ -match '^\[(warn|info|error)\] engine:' } | ForEach-Object { ($_ -replace '^\[\w+\] engine:([^:]+):.*$', '$1') })
    if ($missing.Count -gt 0) { Write-Host ("Missing engines: " + ($missing -join ', ')) } else { Write-Host 'No engine is missing.' }
  } finally { $env:JAVA_HOME = $savedJava }
}

if (@($Summary | Where-Object Status -eq 'FAILED').Count -gt 0) { exit 1 }
