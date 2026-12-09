<#
.SYNOPSIS
  Builds the Windows port of unblob into dist\unblob\ (PyInstaller onedir, self-contained).

.DESCRIPTION
  Stages, each skipped when its result already exists:
    1. source   clone onekey-sec/unblob at -UnblobRef into -UnblobSrc (sparse checkout without the
                tests\integration\**\__output__ folders, whose names are invalid on Windows) and apply
                patches\unblob\*.patch
    2. venv     uv venv (Python 3.13) in -Venv
    3. pyperscan  install the Windows wheel from -WheelDir. It is built once by hand, see
                pyperscan\BUILD-WINDOWS.md (needs Visual Studio and vcpkg; not automated on purpose)
    4. unblob   editable install of -UnblobSrc (maturin builds its Rust part, so rustup is needed),
                plus PyInstaller
    5. extractors  extractors\fetch-extractors.ps1 downloads the pinned Windows tools into extractors\bin
    6. freeze   PyInstaller with unblob.spec, then bin\ and licenses\ are copied next to unblob.exe

  Needs: git, uv, rustup (cargo), PowerShell 5.1+, internet.

.EXAMPLE
  pwsh packaging\windows\portable\unblob\build-unblob.ps1
  pwsh packaging\windows\portable\unblob\build-unblob.ps1 -UnblobSrc C:\src\unblob -SkipSource   # your own checkout
#>
param(
  # unblob source tree. Default: a pinned clone made here.
  [string] $UnblobSrc = (Join-Path $PSScriptRoot 'src'),
  [string] $UnblobRepo = 'https://github.com/onekey-sec/unblob',
  # The commit the patch in patches\unblob was made against.
  [string] $UnblobRef = 'f946074',
  [string] $Venv = (Join-Path $PSScriptRoot 'venv'),
  [string] $WheelDir = (Join-Path $PSScriptRoot 'wheels'),
  [string] $PythonVersion = '3.13',
  # Do not clone or patch: -UnblobSrc is already a patched tree.
  [switch] $SkipSource,
  # Do not run fetch-extractors.ps1 even if extractors\bin is missing.
  [switch] $SkipFetch,
  # Run fetch-extractors.ps1 again even if extractors\bin exists.
  [switch] $RefetchExtractors
)
$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$dist = Join-Path $root 'dist'
$out  = Join-Path $dist 'unblob'

function Invoke-Native([string] $What, [scriptblock] $Block) {
  Write-Host "==> $What"
  & $Block
  if ($LASTEXITCODE -ne 0) { throw "$What failed with exit code $LASTEXITCODE" }
}

# ---- 1. source ------------------------------------------------------------------------------------
if (-not $SkipSource) {
  if (-not (Test-Path (Join-Path $UnblobSrc 'pyproject.toml'))) {
    # LFS smudge off: the integration fixtures are not needed to build. autocrlf off: the patch is LF.
    $env:GIT_LFS_SKIP_SMUDGE = '1'
    Invoke-Native "git clone $UnblobRepo" { git -c core.autocrlf=false clone --no-checkout $UnblobRepo $UnblobSrc }
    Invoke-Native 'git sparse-checkout' {
      git -C $UnblobSrc sparse-checkout set --no-cone '/*' '!/tests/integration/**/__output__/'
    }
    Invoke-Native "git checkout $UnblobRef" { git -C $UnblobSrc -c core.autocrlf=false checkout --detach $UnblobRef }
    foreach ($patch in Get-ChildItem (Join-Path $root 'patches\unblob') -Filter '*.patch' | Sort-Object Name) {
      Invoke-Native "git apply $($patch.Name)" { git -C $UnblobSrc apply --whitespace=nowarn $patch.FullName }
    }
  } else {
    Write-Host "==> source: using existing $UnblobSrc"
  }
}
if (-not (Test-Path (Join-Path $UnblobSrc 'pyproject.toml'))) { throw "no unblob source in $UnblobSrc" }

# ---- 2. venv --------------------------------------------------------------------------------------
$py = Join-Path $Venv 'Scripts\python.exe'
if (-not (Test-Path $py)) {
  Invoke-Native "uv venv (Python $PythonVersion)" { uv venv --python $PythonVersion $Venv }
}

# ---- 3. pyperscan wheel (built by hand once) -------------------------------------------------------
$wheel = Get-ChildItem $WheelDir -Filter 'pyperscan-*-win_amd64.whl' -ErrorAction SilentlyContinue | Sort-Object Name | Select-Object -Last 1
if (-not $wheel) {
  throw "no pyperscan wheel in '$WheelDir'. Build it once as described in pyperscan\BUILD-WINDOWS.md (or pass -WheelDir)."
}
Invoke-Native "install $($wheel.Name)" { uv pip install --python $py $wheel.FullName }

# ---- 4. unblob and PyInstaller ---------------------------------------------------------------------
Invoke-Native 'install unblob (editable) and PyInstaller' { uv pip install --python $py -e $UnblobSrc pyinstaller }

# ---- 5. extractors --------------------------------------------------------------------------------
$extractors = Join-Path $root 'extractors'
if (-not $SkipFetch -and ($RefetchExtractors -or -not (Test-Path (Join-Path $extractors 'bin\7z.exe')))) {
  Invoke-Native 'fetch-extractors.ps1' { & (Join-Path $extractors 'fetch-extractors.ps1') -OutDir $extractors }
}
if (-not (Test-Path (Join-Path $extractors 'bin\7z.exe'))) { throw "extractors\bin is empty: run extractors\fetch-extractors.ps1" }

# ---- 6. freeze ------------------------------------------------------------------------------------
Remove-Item -Recurse -Force $out, (Join-Path $root 'build') -ErrorAction SilentlyContinue
Invoke-Native 'PyInstaller' {
  & $py -m PyInstaller --noconfirm --clean --distpath $dist --workpath (Join-Path $root 'build') (Join-Path $root 'unblob.spec')
}

# Extractors next to unblob.exe (unblob/_bundle.py looks for bin\ there)
Copy-Item -Recurse -Force (Join-Path $extractors 'bin') (Join-Path $out 'bin')

# Licences
$lic = Join-Path $out 'licenses'
New-Item -ItemType Directory -Force $lic | Out-Null
Copy-Item -Recurse -Force (Join-Path $extractors 'licenses\*') $lic
Copy-Item -Force (Join-Path $extractors 'MANIFEST.md') $lic
Copy-Item -Force (Join-Path $UnblobSrc 'LICENSE') (Join-Path $lic 'unblob-LICENSE')
$pyperscanSrc = Join-Path $root 'pyperscan-build'
foreach ($f in 'LICENSE-MIT', 'LICENSE-APACHE') {
  $p = Join-Path $pyperscanSrc $f
  if (Test-Path $p) {
    New-Item -ItemType Directory -Force (Join-Path $lic 'pyperscan') | Out-Null
    Copy-Item -Force $p (Join-Path $lic 'pyperscan')
  }
}
Write-Host "Built $out"
