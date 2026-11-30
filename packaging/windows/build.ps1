[CmdletBinding()]
param(
    [ValidatePattern('^\d+\.\d+\.\d+(?:-[a-zA-Z0-9.]+)?$')]
    [string] $Version = '0.1.0-prototype1',
    [string] $OutputDirectory = 'dist/windows'
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$repo = git rev-parse --show-toplevel
if ($LASTEXITCODE -ne 0) { throw 'Run this script from the WireSift checkout.' }
$architecture = python -c "import platform, struct; print(platform.machine() if struct.calcsize('P') == 8 else '32-bit')"
if ($LASTEXITCODE -ne 0 -or $architecture -ne 'AMD64') { throw 'The Windows package requires native x64 Python.' }

$compiler = Join-Path ${env:ProgramFiles(x86)} 'Inno Setup 6\ISCC.exe'
if (-not (Test-Path -LiteralPath $compiler -PathType Leaf)) {
    $compiler = (Get-Command ISCC.exe -ErrorAction Stop).Source
}
Write-Host "Inno Setup compiler: $compiler"
(Get-Item -LiteralPath $compiler).VersionInfo.FileVersion | Write-Host

$output = New-Item -ItemType Directory -Force -Path $OutputDirectory
$work = Join-Path $repo 'build\windows-package'
$venv = Join-Path $work 'venv'
python -m venv $venv
if ($LASTEXITCODE -ne 0) { throw 'Creating the packaging environment failed.' }
$python = Join-Path $venv 'Scripts\python.exe'
& $python -m pip install --only-binary=:all: --require-hashes -r (Join-Path $PSScriptRoot 'requirements.txt')
if ($LASTEXITCODE -ne 0) { throw 'Installing the pinned freezer failed.' }

$dist = Join-Path $work 'frozen'
$payload = Join-Path $dist 'WireSift'
& $python -m PyInstaller --clean --noconfirm --onedir --windowed --noupx --name WireSift `
    --paths $repo --distpath $dist --workpath (Join-Path $work 'analysis') --specpath $work `
    (Join-Path $PSScriptRoot 'launch.py')
if ($LASTEXITCODE -ne 0) { throw 'Freezing WireSift failed.' }

$pythonLicense = & $python -c "from pathlib import Path; import sys; print(Path(sys.base_prefix) / 'LICENSE.txt')"
if ($LASTEXITCODE -ne 0) { throw 'Locating the CPython redistribution notice failed.' }
Copy-Item -LiteralPath $pythonLicense -Destination (Join-Path $payload 'PYTHON-LICENSE.txt')
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'NOTICES.txt') -Destination $payload

$licenseSource = Join-Path $PSScriptRoot 'licenses'
$licenseDestination = New-Item -ItemType Directory -Force -Path (Join-Path $payload 'licenses')
$licenseChecksums = Join-Path $licenseSource 'SHA256SUMS'
foreach ($line in Get-Content -LiteralPath $licenseChecksums) {
    $expected, $name = $line -split '  ', 2
    $license = Join-Path $licenseSource $name
    $actual = (Get-FileHash -LiteralPath $license -Algorithm SHA256).Hash
    if ($actual -ne $expected) { throw "Dependency license checksum mismatch for $name." }
    Copy-Item -LiteralPath $license -Destination $licenseDestination.FullName
}
Copy-Item -LiteralPath $licenseChecksums -Destination $licenseDestination.FullName

& $compiler '/Qp' "/O$($output.FullName)" "/DWireSiftVersion=$Version" "/DWireSiftPayload=$payload" `
    (Join-Path $PSScriptRoot 'WireSift.iss')
if ($LASTEXITCODE -ne 0) { throw 'Building WireSift Setup failed.' }

$installer = Join-Path $output.FullName "WireSift-Setup-$Version-windows-x64.exe"
if (-not (Test-Path -LiteralPath $installer -PathType Leaf)) { throw 'Installer is missing from the output directory.' }
$hash = (Get-FileHash -LiteralPath $installer -Algorithm SHA256).Hash.ToLowerInvariant()
"$hash  $([IO.Path]::GetFileName($installer))" | Set-Content -Encoding ascii (Join-Path $output.FullName 'SHA256SUMS')
Write-Host "Built $installer"
