<#
.SYNOPSIS
  Builds the Frida command-line tools Craft Anything runs into dist\frida\ (PyInstaller onedir).

.DESCRIPTION
  1. venv     uv venv (Python 3.13) in -Venv
  2. install  frida, frida-tools and PyInstaller at the pinned versions from PyPI
  3. freeze   PyInstaller with frida.spec: frida.exe, frida-ps.exe, frida-ls-devices.exe and
              frida-trace.exe sharing one runtime, then Frida's licence is copied beside them

  build-portable.ps1 copies dist\frida into CraftAnythingData\engines\frida (-FridaDist).
  Needs: uv, internet. Frida is under the wxWindows Library Licence 3.1; frida-tools likewise.

.EXAMPLE
  pwsh packaging\windows\portable\frida\build-frida.ps1
#>
param(
  [string] $Venv = (Join-Path $PSScriptRoot 'venv'),
  [string] $PythonVersion = '3.13',
  [string] $FridaVersion = '17.31.1',
  [string] $FridaToolsVersion = '14.13.2',
  [string] $PyInstallerVersion = '6.22.3'
)
$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$dist = Join-Path $root 'dist'

function Invoke-Native([string] $What, [scriptblock] $Block) {
  Write-Host "==> $What"
  & $Block
  if ($LASTEXITCODE -ne 0) { throw "$What failed with exit code $LASTEXITCODE" }
}

$python = Join-Path $Venv 'Scripts\python.exe'
if (-not (Test-Path $python)) {
  Invoke-Native "uv venv (Python $PythonVersion)" { uv venv --python $PythonVersion $Venv }
}
Invoke-Native 'install frida, frida-tools, PyInstaller' {
  uv pip install --python $python "frida==$FridaVersion" "frida-tools==$FridaToolsVersion" "pyinstaller==$PyInstallerVersion"
}
Invoke-Native 'PyInstaller frida.spec' {
  & $python -m PyInstaller --noconfirm --clean --distpath $dist --workpath (Join-Path $root 'build') (Join-Path $root 'frida.spec')
}
$out = Join-Path $dist 'frida'
$site = Join-Path $Venv 'Lib\site-packages'
foreach ($pkg in 'frida', 'frida_tools') {
  $lic = Get-ChildItem (Join-Path $site "$pkg-*.dist-info") -Recurse -Filter 'COPYING*' | Select-Object -First 1
  if ($lic) { Copy-Item $lic.FullName (Join-Path $out "LICENSE-$pkg.txt") -Force }
}
Invoke-Native 'frida --version' { & (Join-Path $out 'frida.exe') --version }
Write-Host "==> done: $out"
