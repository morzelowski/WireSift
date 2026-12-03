[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string] $Installer,
    [string] $LegacyInstaller,
    [string] $McpSdkPython,
    [switch] $RequireNativeCapture,
    [switch] $RequireChromium
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

function Install-Package([string] $Source, [string] $Destination) {
    $flags = @('/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART', '/SP-', '/LANG=en', ('/DIR="{0}"' -f $Destination))
    $setup = Start-Process -FilePath (Resolve-Path -LiteralPath $Source).Path `
        -ArgumentList $flags -Wait -PassThru
    if ($setup.ExitCode -ne 0) { throw "Installer exit code $($setup.ExitCode)." }
}

function Remove-Package([string] $Destination, [string] $RegistryKey) {
    $uninstaller = Join-Path $Destination 'unins000.exe'
    if (Test-Path -LiteralPath $uninstaller -PathType Leaf) {
        $uninstall = Start-Process -FilePath $uninstaller `
            -ArgumentList '/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART' -Wait -PassThru
        if ($uninstall.ExitCode -ne 0) { throw "Uninstaller exit code $($uninstall.ExitCode)." }
    }
    if (Test-Path -LiteralPath $RegistryKey) { throw 'Per-user uninstall registration was left behind.' }
}

$testRoot = Join-Path ([IO.Path]::GetTempPath()) ('wiresift-html-install-' + [Guid]::NewGuid().ToString('N'))
$destination = Join-Path $testRoot 'WireSift HTML Install'
$legacyDestination = Join-Path $testRoot 'WireSift Install'
$uninstallRoot = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall'
$htmlKey = Join-Path $uninstallRoot 'morzelowski.WireSift.Html_is1'
$legacyKey = Join-Path $uninstallRoot 'morzelowski.WireSift_is1'
if ((Test-Path -LiteralPath $htmlKey) -or ($LegacyInstaller -and (Test-Path -LiteralPath $legacyKey))) {
    throw 'Use an isolated Windows account for installer smoke tests.'
}

try {
    New-Item -ItemType Directory -Path $testRoot | Out-Null
    if ($LegacyInstaller) {
        Install-Package $LegacyInstaller $legacyDestination
        if (-not (Test-Path -LiteralPath $legacyKey)) { throw 'Legacy uninstall registration is missing.' }
        $legacyDesktop = Join-Path $legacyDestination 'WireSift.exe'
        $legacyMcp = Join-Path $legacyDestination 'WireSiftMCP.exe'
        $legacyDesktopHash = (Get-FileHash -LiteralPath $legacyDesktop).Hash
        $legacyMcpHash = (Get-FileHash -LiteralPath $legacyMcp).Hash
    }

    Install-Package $Installer $destination
    if (-not (Test-Path -LiteralPath $htmlKey)) { throw 'HTML preview uninstall registration is missing.' }
    $requiredFiles = @(
        'WireSiftHtml.exe', 'Runtime\WireSiftProject.exe', 'LICENSE.txt', 'NOTICES.txt', 'PYTHON-LICENSE.txt',
        'Assets\index.html', 'Assets\styles.css', 'Assets\app.js', 'Assets\locales.js', 'Assets\comparison.js',
        'Assets\decoder.js', 'Assets\traffic-statistics.js', 'Assets\variations.js',
        'licenses\DOTNET-LICENSE.txt', 'licenses\DOTNET-THIRD-PARTY-NOTICES.txt',
        'licenses\DOTNET-WINDOWS-DESKTOP-LICENSE.txt', 'licenses\WEBVIEW2-SDK-LICENSE.txt',
        'licenses\WEBVIEW2-SDK-NOTICE.txt'
    )
    foreach ($file in $requiredFiles) {
        if (-not (Test-Path -LiteralPath (Join-Path $destination $file) -PathType Leaf)) {
            throw "Installed HTML preview file is missing: $file"
        }
    }
    $launcher = Join-Path $destination 'WireSiftHtml.exe'
    $mcpLauncher = Join-Path $destination 'Runtime\WireSiftProject.exe'
    $workspaceSmokeArguments = @('--launcher', $launcher, '--native-accept')
    $chromium = Join-Path $destination 'Chromium'
    $hasChromium = $RequireChromium -or (Test-Path -LiteralPath $chromium)
    if ($hasChromium) {
        python (Join-Path $PSScriptRoot 'embed-chromium.py') verify $destination
        if ($LASTEXITCODE -ne 0) { throw 'The installed Chromium payload failed verification.' }
    }
    if ($RequireNativeCapture -or $RequireChromium) { $workspaceSmokeArguments += '--capture' }
    python -m tests.windows_html_smoke @workspaceSmokeArguments
    if ($LASTEXITCODE -ne 0) { throw 'The installed Windows HTML workspace smoke failed.' }
    if ($hasChromium) {
        python -m tests.windows_chromium_ca_smoke --install-dir $destination
        if ($LASTEXITCODE -ne 0) { throw 'The installed Windows Chromium CA smoke failed.' }
    }
    if ($McpSdkPython) {
        & $McpSdkPython -m tests.mcp_windows_html_installed_smoke --launcher $mcpLauncher
        if ($LASTEXITCODE -ne 0) { throw 'The installed Windows HTML MCP consent smoke failed.' }
    }

    Remove-Package $destination $htmlKey
    if ((Test-Path -LiteralPath $launcher) -or (Test-Path -LiteralPath $mcpLauncher) -or
        (Test-Path -LiteralPath $chromium) -or (Test-Path -LiteralPath (Join-Path $destination 'licenses\Chromium'))) {
        throw 'An HTML preview launcher or Chromium payload remained after uninstall.'
    }
    if ($LegacyInstaller -and (
        -not (Test-Path -LiteralPath $legacyKey) -or
        (Get-FileHash -LiteralPath $legacyDesktop).Hash -ne $legacyDesktopHash -or
        (Get-FileHash -LiteralPath $legacyMcp).Hash -ne $legacyMcpHash
    )) { throw 'The HTML preview installer affected the legacy desktop or MCP launcher.' }
    Write-Host 'Installed and removed the separate Windows HTML workspace.'
} finally {
    try {
        Remove-Package $destination $htmlKey
    } finally {
        if ($LegacyInstaller) { Remove-Package $legacyDestination $legacyKey }
        if (Test-Path -LiteralPath $testRoot) { Remove-Item -LiteralPath $testRoot -Recurse -Force }
    }
}
