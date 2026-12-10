<#
.SYNOPSIS
  Installs the third-party engines Craft Anything can use into CraftAnythingData\engines.

.DESCRIPTION
  A thin wrapper around `craft-anything-cli engines install`: the installer is part of the app, and
  every pin (URL, SHA-256, size, licence, how it is unpacked) is in its engine table
  (crates/engines/src/recipes.rs). Run this from the unpacked Craft Anything folder (the one with
  craft-anything-cli.exe). Every engine is downloaded from its own upstream site and checked against
  a pinned SHA-256; nothing comes from us. An engine that is already there at the pinned version is
  skipped (-Force installs it again), and each engine's licence text is kept in engines\<id>\.

  Engine ids:
    java ghidra adb jadx apktool vineflower rizin   Ghidra (with its Java), the Android tools, Rizin
    tshark yara rtl433 mitmdump                      Wireshark's tshark, YARA, rtl_433, mitmproxy
    gdb objdump                                      one pinned MinGW-w64 build (gdb with its Python, binutils)
    unblob                                           the external extractors unblob calls (7-Zip, unar, lz4, ...)
    ilspy                                            ilspycmd from NuGet (needs a .NET 8+ runtime)

  adb is Google's Android SDK Platform-Tools. It is only downloaded after you accept Google's terms
  (https://developer.android.com/studio/terms): answer yes when asked, or pass -AcceptAndroidSdkTerms.
  Without either, adb is skipped.

  The same installer is available on its own, by profile:
    craft-anything-cli engines install --profile essential    (objdump, rizin, yara)
    craft-anything-cli engines install --profile android      (java, jadx, apktool, vineflower, adb)
    craft-anything-cli engines list                           (every engine and profile, with sizes)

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

$AllIds = 'java', 'ghidra', 'adb', 'jadx', 'apktool', 'vineflower', 'rizin', 'tshark', 'yara', 'rtl433', 'mitmdump', 'gdb', 'objdump', 'unblob', 'ilspy'
$OnlyIds = @($Only | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim().ToLowerInvariant() } | Where-Object { $_ })
$SkipIds = @($Skip | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim().ToLowerInvariant() } | Where-Object { $_ })
foreach ($i in $OnlyIds + $SkipIds) { if ($AllIds -notcontains $i) { throw "unknown engine id '$i' (ids: $($AllIds -join ', '))" } }

$Root = (Resolve-Path $Root).Path
$Cli = Join-Path $Root 'craft-anything-cli.exe'
if (-not (Test-Path $Cli)) { throw "craft-anything-cli.exe not found in $Root (run this script from the unpacked Craft Anything folder)" }
if (-not (Test-Path (Join-Path $Root 'portable.txt'))) { throw "portable.txt not found in ${Root}: without it the CLI would install into %APPDATA% instead of CraftAnythingData" }
New-Item -ItemType Directory -Force -Path (Join-Path $Root 'CraftAnythingData\engines') | Out-Null

# Everything unless -Only or -Skip narrows it.
$install = @('engines', 'install')
if ($OnlyIds.Count -gt 0) {
  $install += @('--engine', (($OnlyIds | Where-Object { $SkipIds -notcontains $_ }) -join ','))
} else {
  # Engines this computer can't take (no recipe for it, or a prerequisite missing) are skipped,
  # not failed, as they are with --all alone.
  $install += '--all'
  if ($SkipIds.Count -gt 0) { $install += @('--skip', ($SkipIds -join ',')) }
}
if ($AcceptAndroidSdkTerms) { $install += '--accept-terms' }
if ($Force) { $install += '--force' }

$savedJava = $env:JAVA_HOME
$env:JAVA_HOME = $null   # nothing outside the folder is picked up or reused
$failed = $false
try {
  # Progress and questions go to the console (stderr); the result is JSON on stdout.
  $json = & $Cli @install | Out-String
  if ($LASTEXITCODE -ne 0) { $failed = $true }
  try {
    $report = $json | ConvertFrom-Json
    if ($report.results) {
      Write-Host ''
      Write-Host '==> summary'
      $report.results | ForEach-Object {
        [pscustomobject]@{ Engine = $_.engine; Status = $_.status; Version = $_.version; Note = if ($_.status -in 'installed', 'already_installed') { '' } else { $_.message } }
      } | Format-Table -AutoSize | Out-String -Width 200 | Write-Host
    } elseif ($report.error) {
      Write-Warning $report.error.message
    }
  } catch { Write-Host $json }

  if (-not $NoDoctor) {
    Write-Host '==> craft-anything-cli doctor (engines)'
    $doc = & $Cli --format text doctor 2>&1 | ForEach-Object { $_.ToString() }
    $doc | Where-Object { $_ -match '^\[(ok|warn|info|error)\] engine:' } | ForEach-Object { Write-Host $_ }
    $missing = @($doc | Where-Object { $_ -match '^\[(warn|info|error)\] engine:' } | ForEach-Object { ($_ -replace '^\[\w+\] engine:([^:]+):.*$', '$1') })
    if ($missing.Count -gt 0) { Write-Host ("Missing engines: " + ($missing -join ', ')) } else { Write-Host 'No engine is missing.' }
  }
} finally { $env:JAVA_HOME = $savedJava }

if ($failed) { exit 1 }
