[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string] $Installer,
    [switch] $RequireEncryptedProjects,
    [switch] $RequireNativeCapture
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$installerPath = (Resolve-Path -LiteralPath $Installer).Path
$testRoot = Join-Path ([IO.Path]::GetTempPath()) ("wiresift-installer-test-" + [Guid]::NewGuid().ToString('N'))
$destination = Join-Path $testRoot 'WireSift Install'
$launcher = Join-Path $destination 'WireSift.exe'
$uninstaller = Join-Path $destination 'unins000.exe'
$projectLicense = Join-Path $PSScriptRoot '..\..\LICENSE'
$installedLicense = Join-Path $destination 'LICENSE.txt'
$nativeModule = Join-Path $destination '_internal\wiresift\_native_capture.pyd'
$nativeNotices = Join-Path $destination 'licenses\RustCapture'
$uninstallKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\morzelowski.WireSift_is1'
if (Test-Path -LiteralPath $uninstallKey) { throw 'Use an isolated Windows account for installer smoke tests.' }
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
