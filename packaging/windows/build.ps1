[CmdletBinding()]
param(
    [ValidatePattern('^\d+\.\d+\.\d+(?:-[a-zA-Z0-9.]+)?$')]
    [string] $Version = '0.1.0-prototype1',
    [string] $OutputDirectory = 'dist/windows',
    [string] $SqlcipherWheel,
    [switch] $HtmlWorkspace,
    [switch] $IncludeNativeCapture,
    [string] $NativeCaptureNotices,
    [string] $ChromiumArchive,
    [string] $ChromiumLicense,
    [string] $ChromiumCredits
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

if ($HtmlWorkspace) {
    if (-not $PSBoundParameters.ContainsKey('OutputDirectory')) { $OutputDirectory = 'dist/windows-html' }
}
$includeChromium = [bool]($ChromiumArchive -or $ChromiumLicense -or $ChromiumCredits)
if ($includeChromium -and (-not $HtmlWorkspace -or -not $IncludeNativeCapture -or
    -not $ChromiumArchive -or -not $ChromiumLicense -or -not $ChromiumCredits)) {
    throw 'Bundled Chromium requires -HtmlWorkspace, -IncludeNativeCapture and all three Chromium input files.'
}

$repo = git rev-parse --show-toplevel
if ($LASTEXITCODE -ne 0) { throw 'Run this script from the WireSift checkout.' }
$architecture = python -c "import platform, struct; print(platform.machine() if struct.calcsize('P') == 8 else '32-bit')"
if ($LASTEXITCODE -ne 0 -or $architecture -ne 'AMD64') { throw 'The Windows package requires native x64 Python.' }
if ($IncludeNativeCapture) {
    if (-not $NativeCaptureNotices -or -not (Test-Path -LiteralPath $NativeCaptureNotices -PathType Container)) {
        throw 'Pass the generated Rust notices directory with -NativeCaptureNotices.'
    }
    $captureNotices = (Resolve-Path -LiteralPath $NativeCaptureNotices).Path
    python (Join-Path $repo 'engine\collect_notices.py') $captureNotices --verify x86_64-pc-windows-msvc
    if ($LASTEXITCODE -ne 0) {
        throw 'The Rust dependency inventory does not match the Windows x64 build.'
    }
}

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
if ($IncludeNativeCapture) {
    # Both installers reuse Cargo artifacts built against the same caller Python.
    python (Join-Path $repo 'engine\build_extension.py')
    if ($LASTEXITCODE -ne 0) { throw 'Building the Rust capture extension failed.' }
    $nativeSource = Join-Path $repo 'wiresift\_native_capture.pyd'
    $nativeCaptureHash = (Get-FileHash -LiteralPath $nativeSource -Algorithm SHA256).Hash
    $pythonBase = & $python -c 'import sys; print(sys.base_prefix)'
    if ($LASTEXITCODE -ne 0) { throw 'Locating the Stable ABI Python DLL failed.' }
    $stablePythonDll = Join-Path $pythonBase 'python3.dll'
    if (-not (Test-Path -LiteralPath $stablePythonDll -PathType Leaf)) {
        throw 'The selected Python runtime does not include python3.dll.'
    }
    $stablePythonHash = (Get-FileHash -LiteralPath $stablePythonDll -Algorithm SHA256).Hash
}

$dist = Join-Path $work 'frozen'
$freezerArguments = @(
    '-m', 'PyInstaller', '--clean', '--noconfirm', '--distpath', $dist, '--workpath', (Join-Path $work 'analysis'),
    (Join-Path $PSScriptRoot 'WireSift.spec'), '--'
)
if ($SqlcipherWheel) { $freezerArguments += '--sqlcipher' }
if ($IncludeNativeCapture) { $freezerArguments += @('--stable-python-dll', $stablePythonDll) }
if ($HtmlWorkspace) { $freezerArguments += '--project-helper' }
& $python @freezerArguments
if ($LASTEXITCODE -ne 0) { throw 'Freezing WireSift failed.' }

$outputName = 'WireSift-Setup'
$noticePath = Join-Path $PSScriptRoot 'NOTICES.txt'
$payload = Join-Path $dist 'WireSift'
$pythonPayload = $payload
$launchers = @((Join-Path $payload 'WireSift.exe'), (Join-Path $payload 'WireSiftMCP.exe'))
if ($HtmlWorkspace) {
    $outputName = 'WireSift-HTML-Setup'
    $noticePath = Join-Path $PSScriptRoot 'html\NOTICES.txt'
    $projectHelper = Join-Path $dist 'WireSiftProject'
    $tkRuntime = @(Get-ChildItem -LiteralPath $projectHelper -Recurse | Where-Object {
        $_.Name -match '^(_tkinter\.pyd|tcl\d+.*\.dll|tk\d+.*\.dll|_tcl_data|_tk_data)$'
    })
    if ($tkRuntime.Count -ne 0) { throw 'The HTML preview unexpectedly contains Tk.' }
    $yamlExtensions = @(Get-ChildItem -LiteralPath $projectHelper -Filter '_yaml*.pyd' -File -Recurse |
        Where-Object { $_.Directory.Name -ceq 'yaml' })
    if ($yamlExtensions.Count -ne 1) { throw 'Expected one PyYAML extension in the frozen HTML project helper.' }
    $payload = Join-Path $work 'html-payload'
    $project = Join-Path $PSScriptRoot 'html\WireSiftHtml.csproj'
    $dotnetArtifacts = Join-Path $work 'dotnet'
    dotnet publish $project --configuration Release --output $payload --artifacts-path $dotnetArtifacts `
        "-p:Version=$Version"
    if ($LASTEXITCODE -ne 0) { throw 'Publishing the WireSift HTML host failed.' }
    $pythonPayload = Join-Path $payload 'Runtime'
    Copy-Item -LiteralPath $projectHelper -Destination $pythonPayload -Recurse
    if ($includeChromium) {
        $chromiumPackager = Join-Path $PSScriptRoot 'embed-chromium.py'
        & $python $chromiumPackager stage $ChromiumArchive $ChromiumLicense $ChromiumCredits $payload
        if ($LASTEXITCODE -ne 0) { throw 'Staging the pinned Windows Chromium payload failed.' }
        & $python $chromiumPackager verify $payload
        if ($LASTEXITCODE -ne 0) { throw 'Verifying the staged Windows Chromium payload failed.' }
    }
    $launchers = @((Join-Path $payload 'WireSiftHtml.exe'), (Join-Path $pythonPayload 'WireSiftProject.exe'))
}

$launcherProbe = @'
import sys
import pefile

for path, subsystem in zip(sys.argv[1:], (2, 3), strict=True):
    with pefile.PE(path, fast_load=True) as binary:
        if binary.FILE_HEADER.Machine != 0x8664 or binary.OPTIONAL_HEADER.Subsystem != subsystem:
            raise SystemExit("The frozen Windows launchers have unexpected architecture or subsystems.")
'@
& $python -c $launcherProbe @launchers
if ($LASTEXITCODE -ne 0) { throw 'Verifying the Windows GUI and console launchers failed.' }
if ($SqlcipherWheel) {
    $frozenExtensions = @(Get-ChildItem -LiteralPath $payload -Filter '_sqlite3*.pyd' -File -Recurse |
        Where-Object { $_.Directory.Name -ceq 'sqlcipher3' })
    if ($frozenExtensions.Count -ne 1) { throw 'Expected one SQLCipher extension in the frozen payload.' }
    $frozenHash = (Get-FileHash -LiteralPath $frozenExtensions[0].FullName -Algorithm SHA256).Hash
    if ($frozenHash -ne $extensionHash) { throw 'The frozen SQLCipher extension changed from the verified wheel.' }
    Write-Host "Verified the frozen SQLCipher extension: $($frozenExtensions[0].Name)"
}
$nativeExtensions = @(Get-ChildItem -LiteralPath $payload -Filter '_native_capture*.pyd' -File -Recurse)
if ($IncludeNativeCapture) {
    $expectedNative = Join-Path $pythonPayload '_internal\wiresift\_native_capture.pyd'
    if ($nativeExtensions.Count -ne 1 -or -not (Test-Path -LiteralPath $expectedNative -PathType Leaf)) {
        throw 'Expected one Stable ABI Rust capture extension in the frozen WireSift package.'
    }
    if ((Get-FileHash -LiteralPath $expectedNative -Algorithm SHA256).Hash -ne $nativeCaptureHash) {
        throw 'The frozen Rust capture extension differs from the native build.'
    }
    $embeddedDll = Join-Path $pythonPayload '_internal\python3.dll'
    if (-not (Test-Path -LiteralPath $embeddedDll -PathType Leaf)) {
        throw 'The frozen WireSift package is missing the Stable ABI Python DLL.'
    }
    if ((Get-FileHash -LiteralPath $embeddedDll -Algorithm SHA256).Hash -ne $stablePythonHash) {
        throw 'The frozen Stable ABI Python DLL differs from the verified runtime.'
    }
    $probe = @'
import sys
import pefile

binary = pefile.PE(sys.argv[1])
imports = {entry.dll.lower() for entry in binary.DIRECTORY_ENTRY_IMPORT}
python_imports = {name for name in imports if name.startswith(b"python")}
if binary.FILE_HEADER.Machine != 0x8664 or python_imports != {b"python3.dll"}:
    raise SystemExit("The Rust extension does not import the Windows x64 CPython Stable ABI.")
'@
    & $python -c $probe $expectedNative
    if ($LASTEXITCODE -ne 0) { throw 'Inspecting the frozen Rust capture extension failed.' }
    Write-Host 'Verified the frozen Rust capture extension and Stable ABI Python DLL.'
    if ($HtmlWorkspace) {
        $captureProbe = if ($SqlcipherWheel) { '--check-native-encrypted-capture' } else { '--check-native-capture' }
        & (Join-Path $pythonPayload 'WireSiftProject.exe') $captureProbe
        if ($LASTEXITCODE -ne 0) { throw 'The frozen HTML project helper failed its Rust capture check.' }
    }
} elseif ($nativeExtensions.Count -ne 0) {
    throw 'The Python-only package unexpectedly contains the Rust capture extension.'
}

$pythonLicense = & $python -c "from pathlib import Path; import sys; print(Path(sys.base_prefix) / 'LICENSE.txt')"
if ($LASTEXITCODE -ne 0) { throw 'Locating the CPython redistribution notice failed.' }
Copy-Item -LiteralPath $pythonLicense -Destination (Join-Path $payload 'PYTHON-LICENSE.txt')
Copy-Item -LiteralPath (Join-Path $repo 'LICENSE') -Destination (Join-Path $payload 'LICENSE.txt')
Copy-Item -LiteralPath $noticePath -Destination $payload

$licenseSource = Join-Path $PSScriptRoot 'licenses'
$licenseDestination = New-Item -ItemType Directory -Force -Path (Join-Path $payload 'licenses')
$licenseChecksums = Join-Path $licenseSource 'SHA256SUMS'
$licenseEntries = @(Get-Content -LiteralPath $licenseChecksums | Where-Object {
    -not $HtmlWorkspace -or $_ -notmatch '  (Tcl|Tk)-'
})
foreach ($line in $licenseEntries) {
    $expected, $name = $line -split '  ', 2
    $license = Join-Path $licenseSource $name
    $actual = (Get-FileHash -LiteralPath $license -Algorithm SHA256).Hash
    if ($actual -ne $expected) { throw "Dependency license checksum mismatch for $name." }
    Copy-Item -LiteralPath $license -Destination $licenseDestination.FullName
}
if ($HtmlWorkspace) {
    $yamlNotices = Join-Path $repo 'packaging\licenses'
    foreach ($name in @('PyYAML-6.0.4.txt', 'LibYAML-0.2.6.txt')) {
        $license = Join-Path $yamlNotices $name
        $hash = (Get-FileHash -LiteralPath $license -Algorithm SHA256).Hash.ToLowerInvariant()
        Copy-Item -LiteralPath $license -Destination $licenseDestination.FullName
        $licenseEntries += "$hash  $name"
    }
    $licenseEntries | Set-Content -Encoding ascii (Join-Path $licenseDestination.FullName 'SHA256SUMS')
} else {
    Copy-Item -LiteralPath $licenseChecksums -Destination $licenseDestination.FullName
}
if ($IncludeNativeCapture) {
    $installedNotices = Join-Path $licenseDestination.FullName 'RustCapture'
    Copy-Item -LiteralPath $captureNotices -Destination $installedNotices -Recurse
    if (-not (Test-Path -LiteralPath (Join-Path $installedNotices 'dependencies.json') -PathType Leaf)) {
        throw 'The frozen WireSift package is missing its Rust dependency inventory.'
    }
}

$installerArguments = @('/Qp', "/O$($output.FullName)", "/DWireSiftVersion=$Version", "/DWireSiftPayload=$payload")
if ($HtmlWorkspace) {
    $installerArguments += '/DWireSiftHtml=1'
    if ($IncludeNativeCapture) { $installerArguments += '/DWireSiftNativeCapture=1' }
}
& $compiler @installerArguments (Join-Path $PSScriptRoot 'WireSift.iss')
if ($LASTEXITCODE -ne 0) { throw 'Building WireSift Setup failed.' }

$installer = Join-Path $output.FullName "$outputName-$Version-windows-x64.exe"
if (-not (Test-Path -LiteralPath $installer -PathType Leaf)) { throw 'Installer is missing from the output directory.' }
$hash = (Get-FileHash -LiteralPath $installer -Algorithm SHA256).Hash.ToLowerInvariant()
"$hash  $([IO.Path]::GetFileName($installer))" | Set-Content -Encoding ascii (Join-Path $output.FullName 'SHA256SUMS')
Write-Host "Built $installer"
