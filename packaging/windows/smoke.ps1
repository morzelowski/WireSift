[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string] $Installer,
    [switch] $RequireEncryptedProjects,
    [switch] $RequireNativeCapture,
    [string] $McpSdkPython
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

function Test-McpDiscovery([string] $Launcher, [string] $WorkingDirectory) {
    $start = [Diagnostics.ProcessStartInfo]::new()
    $start.FileName = $Launcher
    $start.Arguments = '--mcp-stdio'
    $start.WorkingDirectory = $WorkingDirectory
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.RedirectStandardInput = $true
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    $utf8 = [Text.UTF8Encoding]::new($false)
    $start.StandardInputEncoding = $utf8
    $start.StandardOutputEncoding = $utf8
    $start.StandardErrorEncoding = $utf8
    $request = @{
        jsonrpc = '2.0'
        id = 'windows-package-discovery'
        method = 'server/discover'
        params = @{
            _meta = @{
                'io.modelcontextprotocol/protocolVersion' = '2026-07-28'
                'io.modelcontextprotocol/clientCapabilities' = @{}
            }
        }
    }
    $child = [Diagnostics.Process]::Start($start)
    try {
        $stderr = $child.StandardError.ReadToEndAsync()
        $line = $child.StandardOutput.ReadLineAsync()
        $child.StandardInput.NewLine = "`n"
        $child.StandardInput.WriteLine(($request | ConvertTo-Json -Compress -Depth 6))
        $child.StandardInput.Flush()
        if (-not $line.Wait(15000) -or $null -eq $line.Result) { throw 'The installed MCP discovery timed out or returned no reply.' }
        $reply = $line.Result | ConvertFrom-Json
        if ($reply.jsonrpc -cne '2.0' -or $reply.id -cne $request.id -or
            $reply.result.resultType -cne 'complete' -or '2026-07-28' -cnotin $reply.result.supportedVersions -or
            $null -eq $reply.result.capabilities.PSObject.Properties['tools']) {
            throw 'The installed MCP launcher returned an invalid discovery reply.'
        }
        $child.StandardInput.Close()
        $tail = $child.StandardOutput.ReadToEndAsync()
        if (-not $child.WaitForExit(10000) -or $child.ExitCode -ne 0) {
            throw 'The installed MCP launcher did not stop cleanly at EOF.'
        }
        if (-not $tail.Wait(5000) -or $tail.Result.Length -ne 0 -or -not $stderr.Wait(5000)) {
            throw 'The installed MCP launcher left open streams or unexpected output.'
        }
        Write-Host 'The installed WireSiftMCP.exe answered MCP discovery and exited on EOF.'
    } finally {
        if (-not $child.HasExited) {
            $child.Kill()
            $null = $child.WaitForExit(5000)
        }
        $child.Dispose()
    }
}

$installerPath = (Resolve-Path -LiteralPath $Installer).Path
$testRoot = Join-Path ([IO.Path]::GetTempPath()) ("wiresift-installer-test-" + [Guid]::NewGuid().ToString('N'))
$destination = Join-Path $testRoot 'WireSift Install'
$launcher = Join-Path $destination 'WireSift.exe'
$mcpLauncher = Join-Path $destination 'WireSiftMCP.exe'
$uninstaller = Join-Path $destination 'unins000.exe'
$projectLicense = Join-Path $PSScriptRoot '..\..\LICENSE'
$installedLicense = Join-Path $destination 'LICENSE.txt'
$nativeModule = Join-Path $destination '_internal\wiresift\_native_capture.pyd'
$nativeNotices = Join-Path $destination 'licenses\RustCapture'
$uninstallKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\morzelowski.WireSift_is1'
if (Test-Path -LiteralPath $uninstallKey) { throw 'Use an isolated Windows account for installer smoke tests.' }
if ($McpSdkPython) { $McpSdkPython = (Resolve-Path -LiteralPath $McpSdkPython).Path }
$flags = @('/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART')
$process = $null
$runtimeCheck = $null
$localAppData = $env:LOCALAPPDATA
$pythonHome = [Environment]::GetEnvironmentVariable('PYTHONHOME')
$pythonPath = [Environment]::GetEnvironmentVariable('PYTHONPATH')

try {
    New-Item -ItemType Directory -Path $testRoot | Out-Null
    $setupArguments = $flags + @('/SP-', '/LANG=en', ('/DIR="{0}"' -f $destination))
    $setup = Start-Process -FilePath $installerPath -ArgumentList $setupArguments -Wait -PassThru
    if ($setup.ExitCode -ne 0) { throw "Installer exit code $($setup.ExitCode)." }
    if (-not (Test-Path -LiteralPath $launcher -PathType Leaf)) { throw 'Installed launcher is missing.' }
    if (-not (Test-Path -LiteralPath $mcpLauncher -PathType Leaf)) { throw 'Installed MCP launcher is missing.' }
    if (-not (Test-Path -LiteralPath $uninstaller -PathType Leaf)) { throw 'Installed uninstaller is missing.' }
    if (-not (Test-Path -LiteralPath $uninstallKey)) { throw 'Per-user uninstall registration is missing.' }
    if (-not (Test-Path -LiteralPath $installedLicense -PathType Leaf) -or
        (Get-FileHash -LiteralPath $installedLicense -Algorithm SHA256).Hash -ne
        (Get-FileHash -LiteralPath $projectLicense -Algorithm SHA256).Hash) {
        throw 'The installed WireSift license differs from the checkout LICENSE.'
    }
    if ($RequireNativeCapture -and (
        -not (Test-Path -LiteralPath $nativeModule -PathType Leaf) -or
        -not (Test-Path -LiteralPath (Join-Path $nativeNotices 'dependencies.json') -PathType Leaf)
    )) { throw 'The installed Rust module or dependency inventory is missing.' }

    $env:LOCALAPPDATA = Join-Path $testRoot 'Profile'
    try {
        $env:PYTHONHOME = $null
        $env:PYTHONPATH = $null
        Test-McpDiscovery $mcpLauncher $testRoot
        if ($McpSdkPython) {
            & $McpSdkPython -m tests.mcp_windows_installed_smoke --launcher $mcpLauncher
            if ($LASTEXITCODE -ne 0) { throw 'The installed Windows MCP consent smoke failed.' }
            $offlineArguments = @('-m', 'tests.installed_windows_compare_smoke', '--launcher', ('"{0}"' -f $launcher))
            $runtimeCheck = Start-Process -FilePath $McpSdkPython -ArgumentList $offlineArguments -NoNewWindow -PassThru
            if (-not $runtimeCheck.WaitForExit(60000)) {
                $runtimeCheck.Kill($true)
                throw 'The installed Windows comparison and Base64 smoke timed out.'
            }
            if ($runtimeCheck.ExitCode -ne 0) { throw 'The installed Windows comparison and Base64 smoke failed.' }
        }
        $checks = @(
            if ($RequireEncryptedProjects) { '--check-project-encryption' }
            if ($RequireNativeCapture) { '--check-native-capture' }
            if ($RequireEncryptedProjects -and $RequireNativeCapture) { '--check-native-encrypted-capture' }
        )
        foreach ($check in $checks) {
            $runtimeCheck = Start-Process -FilePath $launcher -ArgumentList $check -WorkingDirectory $testRoot -PassThru
            if (-not $runtimeCheck.WaitForExit(30000)) { throw "The installed $check probe timed out." }
            if ($runtimeCheck.ExitCode -ne 0) {
                throw "The installed $check probe failed with exit code $($runtimeCheck.ExitCode)."
            }
            Write-Host "The installed WireSift.exe completed $check."
        }
        $process = Start-Process -FilePath $launcher -WorkingDirectory $testRoot -PassThru
        $deadline = [DateTime]::UtcNow.AddSeconds(20)
        $visible = $false
        while (-not $process.HasExited -and [DateTime]::UtcNow -lt $deadline) {
            $process.Refresh()
            if ($process.MainWindowHandle -ne [IntPtr]::Zero -and $process.MainWindowTitle -eq 'WireSift') {
                $visible = $true
                break
            }
            Start-Sleep -Milliseconds 100
        }
        if (-not $visible) { throw 'The installed launcher did not show the WireSift desktop window.' }
        if (-not $process.CloseMainWindow() -or -not $process.WaitForExit(10000)) {
            throw 'The installed desktop did not close normally.'
        }
        if ($process.ExitCode -ne 0) { throw "Desktop exit code $($process.ExitCode)." }
    } finally {
        $env:LOCALAPPDATA = $localAppData
        $env:PYTHONHOME = $pythonHome
        $env:PYTHONPATH = $pythonPath
    }

    $remove = Start-Process -FilePath $uninstaller -ArgumentList $flags -Wait -PassThru
    if ($remove.ExitCode -ne 0) { throw "Uninstaller exit code $($remove.ExitCode)." }
    if (Test-Path -LiteralPath $launcher) { throw 'The launcher remains after uninstall.' }
    if (Test-Path -LiteralPath $mcpLauncher) { throw 'The MCP launcher remains after uninstall.' }
    if (Test-Path -LiteralPath $installedLicense) { throw 'The WireSift license remains after uninstall.' }
    if (Test-Path -LiteralPath $uninstallKey) { throw 'The per-user registration remains after uninstall.' }
    if ((Test-Path -LiteralPath $nativeModule) -or (Test-Path -LiteralPath $nativeNotices)) {
        throw 'Rust capture files remain after uninstall.'
    }
    Write-Host 'Installed per user, launched and closed the installed WireSift.exe, and uninstalled it.'
} finally {
    if ($null -ne $runtimeCheck -and -not $runtimeCheck.HasExited) {
        Stop-Process -Id $runtimeCheck.Id -Force -ErrorAction SilentlyContinue
    }
    if ($null -ne $process -and -not $process.HasExited) {
        Stop-Process -Id $process.Id -Force -ErrorAction SilentlyContinue
    }
    if (Test-Path -LiteralPath $uninstaller) {
        Start-Process -FilePath $uninstaller -ArgumentList $flags -Wait -ErrorAction SilentlyContinue
    }
    if (Test-Path -LiteralPath $testRoot) {
        Remove-Item -LiteralPath $testRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}
