[CmdletBinding()]
param(
    [ValidatePattern('^\d+\.\d+\.\d+(?:-[a-zA-Z0-9.]+)?$')]
    [string] $Version = '0.1.0-prototype1',
    [string] $OutputDirectory = 'dist/windows',
    [string] $SqlcipherWheel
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
$buildRoot = Join-Path $repo 'build\windows-package'
$work = Join-Path $buildRoot ([Guid]::NewGuid().ToString('N').Substring(0, 8))
$venv = Join-Path $work 'venv'
python -m venv $venv
if ($LASTEXITCODE -ne 0) { throw 'Creating the packaging environment failed.' }
$python = Join-Path $venv 'Scripts\python.exe'
& $python -m pip install --only-binary=:all: --require-hashes -r (Join-Path $PSScriptRoot 'requirements.txt')
if ($LASTEXITCODE -ne 0) { throw 'Installing the pinned freezer failed.' }

$extensionHash = $null
if ($SqlcipherWheel) {
    $wheel = Get-Item -LiteralPath $SqlcipherWheel
    $expectedWheel = 'sqlcipher3-0.6.5-cp313-cp313-win_amd64.whl'
    if ($wheel.Name -cne $expectedWheel) { throw "Expected the exact $expectedWheel wheel." }
    $wheelManifest = @(Get-Content -LiteralPath (Join-Path $wheel.DirectoryName 'SHA256SUMS'))
    if ($wheelManifest.Count -ne 1) { throw 'Expected one checksum line from the native builder.' }
    $entry = [Regex]::Match($wheelManifest[0], '^([0-9a-f]{64})  (.+)$')
    if (-not $entry.Success) { throw 'The native builder checksum line is invalid.' }
    $expectedHash = $entry.Groups[1].Value
    $manifestName = $entry.Groups[2].Value
    $wheelHash = (Get-FileHash -LiteralPath $wheel.FullName -Algorithm SHA256).Hash
    if ($manifestName -cne $expectedWheel -or $wheelHash -ne $expectedHash) {
        throw 'The Windows SQLCipher wheel does not match the native builder checksum.'
    }
    & $python -m pip install --no-deps --no-index $wheel.FullName
    if ($LASTEXITCODE -ne 0) { throw 'Installing the verified Windows SQLCipher wheel failed.' }
    Push-Location -LiteralPath $repo
    try {
        & $python -m wiresift --check-project-encryption
        if ($LASTEXITCODE -ne 0) { throw 'The source app failed its encrypted project check in the freezer environment.' }
    } finally {
        Pop-Location
    }
    $extension = & $python -c 'from sqlcipher3 import _sqlite3; print(_sqlite3.__file__)'
    if ($LASTEXITCODE -ne 0) { throw 'Locating the installed SQLCipher extension failed.' }
    $extensionHash = (Get-FileHash -LiteralPath $extension -Algorithm SHA256).Hash
}

$dist = Join-Path $work 'frozen'
$payload = Join-Path $dist 'WireSift'
$freezerArguments = @(
    '-m', 'PyInstaller', '--clean', '--noconfirm', '--onedir', '--windowed', '--noupx', '--name', 'WireSift',
    '--paths', $repo, '--distpath', $dist, '--workpath', (Join-Path $work 'analysis'), '--specpath', $work
)
if ($SqlcipherWheel) { $freezerArguments += @('--hidden-import', 'sqlcipher3._sqlite3') }
$freezerArguments += (Join-Path $PSScriptRoot 'launch.py')
& $python @freezerArguments
if ($LASTEXITCODE -ne 0) { throw 'Freezing WireSift failed.' }
if ($SqlcipherWheel) {
    $frozenExtensions = @(Get-ChildItem -LiteralPath $payload -Filter '_sqlite3*.pyd' -File -Recurse |
        Where-Object { $_.Directory.Name -ceq 'sqlcipher3' })
    if ($frozenExtensions.Count -ne 1) { throw 'Expected one SQLCipher extension in the frozen payload.' }
    $frozenHash = (Get-FileHash -LiteralPath $frozenExtensions[0].FullName -Algorithm SHA256).Hash
    if ($frozenHash -ne $extensionHash) { throw 'The frozen SQLCipher extension changed from the verified wheel.' }
    Write-Host "Verified the frozen SQLCipher extension: $($frozenExtensions[0].Name)"
}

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
