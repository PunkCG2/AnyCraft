<#
Re-creates bin\ and licenses\ from scratch: downloads every pinned archive, verifies SHA-256,
unpacks into a temp dir, copies the needed files. Nothing is installed, PATH is not touched.
Usage:  powershell -ExecutionPolicy Bypass -File fetch-extractors.ps1 [-OutDir <dir>]
Needs: Windows 10+ (tar.exe, msiexec.exe), PowerShell 5.1+, internet.
7z.exe/7z.dll come from the official MSI via `msiexec /a` (administrative extract, no install).
MSYS2 *.pkg.tar.zst packages are unpacked with the verified official zstd.exe + Windows tar.exe.
#>
param([string]$OutDir = $PSScriptRoot)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$bin = Join-Path $OutDir 'bin'
$lic = Join-Path $OutDir 'licenses'
$work = Join-Path ([IO.Path]::GetTempPath()) ('unblob-extractors-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Force $bin, $lic, $work | Out-Null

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

function Get-Verified([string]$Url, [string]$Sha256, [string]$Name) {
    $dst = Join-Path $work $Name
    Write-Host "GET $Url"
    $null = Save-WithRetry $Url $dst
    $got = (Get-FileHash -Algorithm SHA256 $dst).Hash.ToLower()
    if ($got -ne $Sha256.ToLower()) { throw "SHA-256 mismatch for $Name`n expected $Sha256`n got      $got" }
    return $dst
}
function Expand-Zip([string]$Zip, [string]$Dir) { Expand-Archive -LiteralPath $Zip -DestinationPath $Dir -Force }
function Copy-Into([string]$Dest, [string[]]$Files) {
    New-Item -ItemType Directory -Force $Dest | Out-Null
    foreach ($f in $Files) { if (-not (Test-Path -LiteralPath $f)) { throw "missing $f" }; Copy-Item -LiteralPath $f -Destination $Dest -Force }
}

# ---------- official GitHub / vendor archives (SHA-256 = GitHub asset digest or computed on first download) ----------
$gh = 'https://github.com'
$zip7 = Get-Verified "$gh/ip7z/7zip/releases/download/26.05/7z2605-x64.msi" 3fe4ab99fa15629c652944309a2b2bc6e41fc933fc6b63f5df1ebcf3aea68263 '7z2605-x64.msi'
$lz4z = Get-Verified "$gh/lz4/lz4/releases/download/v1.11.1/lz4_win64_v1_11_1.zip" 60eb63e00f83fc9613f16cc05cb198f91b41acf903e9092e98b4a7de9ac9783b 'lz4.zip'
$zstz = Get-Verified "$gh/facebook/zstd/releases/download/v1.6.0/zstd-v1.6.0-win64.zip" d1b4337932739f4dca65c9e98517d1dc6724d6f378dfff2ebb0ead81b9e6d4f2 'zstd.zip'
$upxz = Get-Verified "$gh/upx/upx/releases/download/v5.3.1/upx-5.3.1-win64.zip" 9ff51d1646153b33e8c595b02a4f042fe76be6e7f0abcb752918373ac1f9af04 'upx.zip'
$xzz  = Get-Verified "$gh/tukaani-project/xz/releases/download/v5.8.5/xz-5.8.5-windows.zip" af1b1e7a2fab7bece9ea8d3d65e8d944de572db079253ed0ce356fa95b2e4264 'xz.zip'
# The Unarchiver CLI: only official Windows build (v1.8.1, 32-bit, 2013); URL is unversioned, hash pinned from 2022-11-03 copy.
$unarz = Get-Verified 'https://cdn.theunarchiver.com/downloads/unarWindows.zip' 61a6b299606282f72f51c278801eac11d3dccfac83e2d68bccce33539912e0dd 'unarWindows.zip'

# lzip 1.22: newest official Windows build (nongnu.org/savannah; no .sig is published for it). Used by the lzip handler in place of lziprecover.
$lzipz = Get-Verified 'https://download.savannah.gnu.org/releases/lzip/lzip-1.22-w64.zip' f151296c5389327ec800ee3ef8125549308b098c3c14e4d44c55f47b04ad6e63 'lzip-w64.zip'
$lzipsrc = Get-Verified 'https://download.savannah.gnu.org/releases/lzip/lzip-1.22.tar.gz' c3342d42e67139c165b8b128d033b5c96893a13ac5f25933190315214e87a948 'lzip-src.tar.gz'

# 7-Zip: administrative extract of the MSI (no install, no registry, no PATH)
$d7 = Join-Path $work '7z'
$p = Start-Process msiexec.exe -ArgumentList '/a', "`"$zip7`"", '/qn', "TARGETDIR=`"$d7`"" -Wait -PassThru
if ($p.ExitCode -ne 0) { throw "msiexec /a failed: $($p.ExitCode)" }
Copy-Into $bin @("$d7\Files\7-Zip\7z.exe", "$d7\Files\7-Zip\7z.dll")
Copy-Into "$lic\7-zip" @("$d7\Files\7-Zip\License.txt")

$d = Join-Path $work 'lz4';  Expand-Zip $lz4z $d
Copy-Into $bin @("$d\lz4.exe")
Copy-Into "$lic\lz4" @("$d\COPYING", "$d\LICENSE-lib")

$dz = Join-Path $work 'zstd'; Expand-Zip $zstz $dz
$zstdExe = "$dz\zstd-v1.6.0-win64\zstd.exe"
Copy-Into $bin @($zstdExe)
Get-Verified 'https://raw.githubusercontent.com/facebook/zstd/v1.6.0/LICENSE' 7055266497633c9025b777c78eb7235af13922117480ed5c674677adc381c9d8 'zstd-LICENSE' | ForEach-Object { Copy-Into "$lic\zstd" @($_) ; Move-Item "$lic\zstd\zstd-LICENSE" "$lic\zstd\LICENSE" -Force }
Get-Verified 'https://raw.githubusercontent.com/facebook/zstd/v1.6.0/COPYING' f9c375a1be4a41f7b70301dd83c91cb89e41567478859b77eef375a52d782505 'zstd-COPYING' | ForEach-Object { Copy-Into "$lic\zstd" @($_) ; Move-Item "$lic\zstd\zstd-COPYING" "$lic\zstd\COPYING" -Force }

$d = Join-Path $work 'upx';  Expand-Zip $upxz $d
Copy-Into $bin @("$d\upx-5.3.1-win64\upx.exe")
Copy-Into "$lic\upx" @("$d\upx-5.3.1-win64\COPYING", "$d\upx-5.3.1-win64\LICENSE")

$d = Join-Path $work 'xz';   Expand-Zip $xzz $d
Copy-Into $bin @("$d\bin_x86-64\xz.exe")
Copy-Into "$lic\xz" @("$d\doc\COPYING.txt", "$d\doc\COPYING.0BSD.txt", "$d\doc\COPYING.MinGW-w64-runtime.txt")

$d = Join-Path $work 'unar'; Expand-Zip $unarz $d
Copy-Into $bin @("$d\unar.exe", "$d\lsar.exe", "$d\Foundation.1.0.dll")
Get-Verified 'https://raw.githubusercontent.com/MacPaw/XADMaster/v1.10.8/LICENSE' 9b872a8a070b8ad329c4bd380fb1bf0000f564c75023ec8e1e6803f15364b9e9 'xad-LICENSE' | ForEach-Object { Copy-Into "$lic\unar-xadmaster" @($_); Move-Item "$lic\unar-xadmaster\xad-LICENSE" "$lic\unar-xadmaster\LICENSE" -Force }

$d = Join-Path $work 'lzip'; Expand-Zip $lzipz $d
Copy-Into $bin @("$d\lzip-1.22-w64\bin\lzip.exe")
$ds = Join-Path $work 'lzip-src'; New-Item -ItemType Directory -Force $ds | Out-Null
& tar.exe -xzf $lzipsrc -C $ds; if ($LASTEXITCODE) { throw 'tar failed for lzip source' }
Copy-Into "$lic\lzip" @("$ds\lzip-1.22\COPYING")

# ---------- MSYS2 packages (SHA-256 from the signed repo database; repo.msys2.org keeps old versions) ----------
$m64 = 'https://repo.msys2.org/mingw/mingw64'; $u64 = 'https://repo.msys2.org/mingw/ucrt64'; $msy = 'https://repo.msys2.org/msys/x86_64'
$pk = @(
  @{ n='file';      u="$m64/mingw-w64-x86_64-file-5.48-1-any.pkg.tar.zst";         s='844a8e6451f51aa9bfcbbdf92248b0e406891a51738ad2d8161835d7100d4f3f' },
  @{ n='libsystre'; u="$m64/mingw-w64-x86_64-libsystre-1.0.2-3-any.pkg.tar.zst";   s='ea20a54127fe2a606ef0f2bef62b1abef77710840b661b832a933b4020bfe316' },
  @{ n='libtre';    u="$m64/mingw-w64-x86_64-libtre-0.9.0-2-any.pkg.tar.zst";      s='c4051508d063258e1e02dd29615edb7d73c5c5f582ae42795fdd92e7ddce506b' },
  @{ n='gettext';   u="$m64/mingw-w64-x86_64-gettext-runtime-1.0-1-any.pkg.tar.zst"; s='be68d7f260633284b910c588c6d82ee304a81c8817a686d2cd9df83f872c27af' },
  @{ n='libiconv';  u="$m64/mingw-w64-x86_64-libiconv-1.19.1-1-any.pkg.tar.zst";   s='50e915aa36fdbe6c84acc8954e939275609ba051cdb4eeeff3884453c28efde0' },
  @{ n='android';   u="$u64/mingw-w64-ucrt-x86_64-android-tools-37.0.0-2-any.pkg.tar.zst"; s='cba2e7ea759c7ac2bd537cad771c945d6a28b1cecd18098817c6178de7e039e0' },
  @{ n='libgcc';    u="$u64/mingw-w64-ucrt-x86_64-libgcc-16.2.0-7-any.pkg.tar.zst"; s='bc0ae31c582e0847964b4c8c4b55bb2404a9b7ddce7ebf0b176b6693b76e0c62' },
  @{ n='libstdcxx'; u="$u64/mingw-w64-ucrt-x86_64-libstdc++-16.2.0-7-any.pkg.tar.zst"; s='4dd4b216b0e92ffa160127dd50620372609e98cb219ff1c5dcb9b3fbfe153253' },
  @{ n='winpthread';u="$u64/mingw-w64-ucrt-x86_64-libwinpthread-14.0.0.r777.g38da246f8-2-any.pkg.tar.zst"; s='521ff237e112e56378d0a29457e88dabdccc1d8d1718d26cd813ab22e25ea875' },
  @{ n='zlib';      u="$u64/mingw-w64-ucrt-x86_64-zlib-1.4-2-any.pkg.tar.zst";     s='172541cf5e2391a402f092104988699b0163129d22be1d6b4b201bfb84af6fcf' },
  @{ n='lzop';      u="$msy/lzop-1.04-2-x86_64.pkg.tar.zst";                       s='78451d6636f3aefda6f14eadf850a69fa71b71d68b22f808cf7778d5e2613495' },
  @{ n='lzo2';      u="$msy/liblzo2-2.10-3-x86_64.pkg.tar.zst";                    s='5881251a3b73ebf7a6b2491e092bafbd62a44925d538d69d0776903d26119794' },
  @{ n='msysrt';    u="$msy/msys2-runtime-3.6.12-1-x86_64.pkg.tar.zst";            s='c0dbaa624e29be6d08cf5c65609dca6c749431109e4572bf446a3ca9b4c4fd7c' }
)
$x = @{}
foreach ($e in $pk) {
    $f = Get-Verified $e.u $e.s ($e.n + '.pkg.tar.zst')
    $tar = Join-Path $work ($e.n + '.tar')
    & $zstdExe -d -q -f $f -o $tar; if ($LASTEXITCODE) { throw "zstd failed for $($e.n)" }
    $dir = Join-Path $work ('pkg-' + $e.n); New-Item -ItemType Directory -Force $dir | Out-Null
    & tar.exe -xf $tar -C $dir; if ($LASTEXITCODE) { throw "tar failed for $($e.n)" }
    $x[$e.n] = $dir
}
# libmagic + its dependency chain (mingw64): libmagic-1 -> libsystre-0 -> libtre-5 -> libintl-8 -> libiconv-2
Copy-Into $bin @("$($x.file)\mingw64\bin\libmagic-1.dll", "$($x.file)\mingw64\share\misc\magic.mgc",
  "$($x.libsystre)\mingw64\bin\libsystre-0.dll", "$($x.libtre)\mingw64\bin\libtre-5.dll",
  "$($x.gettext)\mingw64\bin\libintl-8.dll", "$($x.libiconv)\mingw64\bin\libiconv-2.dll")
Copy-Into "$lic\libmagic-file" @("$($x.file)\mingw64\share\licenses\file\COPYING")
Copy-Into "$lic\libsystre" @("$($x.libsystre)\mingw64\share\licenses\libsystre\LICENSE")
Copy-Into "$lic\libtre" @("$($x.libtre)\mingw64\share\licenses\libtre\LICENSE")
Copy-Into "$lic\libintl-gettext-runtime" @("$($x.gettext)\mingw64\share\licenses\gettext-runtime\COPYING", "$($x.gettext)\mingw64\share\licenses\gettext-runtime\intl\COPYING.LIB")
Copy-Into "$lic\libiconv" @("$($x.libiconv)\mingw64\share\licenses\libiconv\COPYING", "$($x.libiconv)\mingw64\share\licenses\libiconv\COPYING.LIB")
# simg2img (ucrt64 android-tools) + runtime DLLs
Copy-Into $bin @("$($x.android)\ucrt64\bin\simg2img.exe", "$($x.libgcc)\ucrt64\bin\libgcc_s_seh-1.dll",
  "$($x.libstdcxx)\ucrt64\bin\libstdc++-6.dll", "$($x.winpthread)\ucrt64\bin\libwinpthread-1.dll", "$($x.zlib)\ucrt64\bin\zlib1.dll")
Copy-Into "$lic\android-tools-simg2img" @("$($x.android)\ucrt64\share\licenses\android-tools\LICENSE")
Copy-Into "$lic\libgcc-libstdc++" @("$($x.libgcc)\ucrt64\share\licenses\libgcc\COPYING.RUNTIME", "$($x.libgcc)\ucrt64\share\licenses\libgcc\COPYING3")
Copy-Item "$($x.libstdcxx)\ucrt64\share\licenses\libstdc++\COPYING3" "$lic\libgcc-libstdc++\COPYING3.libstdc++" -Force
Copy-Into "$lic\winpthreads" @("$($x.winpthread)\ucrt64\share\licenses\libwinpthread\COPYING")
Copy-Into "$lic\zlib" @("$($x.zlib)\ucrt64\share\licenses\zlib\LICENSE")
# lzop (MSYS2 build: needs msys-2.0.dll + msys-lzo2-2.dll)
Copy-Into $bin @("$($x.lzop)\usr\bin\lzop.exe", "$($x.lzo2)\usr\bin\msys-lzo2-2.dll", "$($x.msysrt)\usr\bin\msys-2.0.dll")
Copy-Into "$lic\lzop" @("$($x.lzop)\usr\share\doc\lzop\COPYING", "$($x.lzop)\usr\share\doc\lzop\AUTHORS")
Copy-Into "$lic\lzo2" @("$($x.lzo2)\usr\share\doc\lzo\COPYING")
Copy-Into "$lic\msys2-runtime" @("$($x.msysrt)\usr\share\doc\Cygwin\COPYING", "$($x.msysrt)\usr\share\doc\Cygwin\CYGWIN_LICENSE")

Remove-Item -Recurse -Force $work
Write-Host "`nDone. Files in $bin :"
Get-ChildItem $bin | Sort-Object Name | ForEach-Object { '{0,-22} {1,10}  {2}' -f $_.Name, $_.Length, (Get-FileHash -Algorithm SHA256 $_.FullName).Hash.ToLower() }
