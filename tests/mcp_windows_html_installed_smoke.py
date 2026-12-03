"""Verify Windows HTML MCP using only its owned WinForms windows and synthetic files."""

import argparse
import asyncio
from base64 import b64encode
import ctypes
from ctypes import wintypes
from importlib.metadata import version
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import patch

from mcp import ClientSession, StdioServerParameters, types
from mcp.client import stdio
from mcp.shared.exceptions import MCPError

from tests.mcp_sdk_smoke import CLIENT, PASSPHRASE, SDK_VERSION, TOOL, create_fixture, discover, result_page
from tests.mcp_windows_installed_smoke import InstalledWindows, MESSAGES_EN, WM_GETTEXT, wait_for
from tests.windows_html_smoke import DesktopWindows


_BM_CLICK = 0x00F5
_FILE_NAME_INPUT = r"""
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class SmokePickerWindows {
    [DllImport("user32.dll")] public static extern IntPtr GetWindow(IntPtr window, uint command);
    [DllImport("user32.dll")] public static extern bool IsChild(IntPtr parent, IntPtr window);
}
'@
$picker = [IntPtr][long]$env:WIRESIFT_SMOKE_PICKER
$approval = [IntPtr][long]$env:WIRESIFT_SMOKE_PICKER_OWNER
$ownerId = [int]$env:WIRESIFT_SMOKE_PICKER_PID
$window = [System.Windows.Automation.AutomationElement]::FromHandle($picker)
$walker = [System.Windows.Automation.TreeWalker]::RawViewWalker
function Test-OwnedPicker {
    [SmokePickerWindows]::GetWindow($picker, 4) -eq $approval -and  # GW_OWNER
        $window.Current.ProcessId -eq $ownerId -and $window.Current.ClassName -eq '#32770'
}
function Test-FilenameLabel([string]$name) {
    ($name -replace '&', '').Trim().TrimEnd(':').TrimEnd() -eq 'File name'
}
function Test-FilenameEdit($candidate) {
    $edit = $candidate.Current
    if ($edit.ControlType -ne [System.Windows.Automation.ControlType]::Edit -or
        $edit.ProcessId -ne $ownerId -or -not $edit.IsEnabled -or $edit.IsOffscreen) { return $false }
    # The common dialog exposes the filename by its label and/or its dedicated control IDs.
    $isFilename = $edit.AutomationId -eq '1152'  # edt1
    $element = $candidate
    for ($depth = 0; $depth -lt 32 -and $null -ne $element; $depth++) {
        $state = $element.Current
        if ($state.ProcessId -ne $ownerId) { return $false }
        if ($element.Equals($window)) { return $isFilename }
        $handle = [IntPtr]$state.NativeWindowHandle
        if ($handle -ne [IntPtr]::Zero -and $handle -ne $picker -and
            -not [SmokePickerWindows]::IsChild($picker, $handle)) { return $false }
        if ($depth -eq 0 -or $state.ControlType -eq [System.Windows.Automation.ControlType]::ComboBox) {
            $label = $state.LabeledBy
            $isFilename = $isFilename -or (Test-FilenameLabel $state.Name) -or
                ($null -ne $label -and $label.Current.ProcessId -eq $ownerId -and
                    (Test-FilenameLabel $label.Current.Name))
        }
        $isFilename = $isFilename -or $state.AutomationId -in ('FileNameControlHost', '1148')  # cmb13
        $element = $walker.GetParent($element)
    }
    return $false
}
$condition = [System.Windows.Automation.PropertyCondition]::new(
    [System.Windows.Automation.AutomationElement]::ControlTypeProperty,
    [System.Windows.Automation.ControlType]::Edit)
$deadline = [Diagnostics.Stopwatch]::StartNew()
do {
    if (-not (Test-OwnedPicker)) { throw 'The chooser does not belong to the bundled approval peer.' }
    $edits = $window.FindAll([System.Windows.Automation.TreeScope]::Descendants, $condition)
    $filenameEdits = @($edits | Where-Object { Test-FilenameEdit $_ })
    if ($filenameEdits.Count -eq 1) { break }
    Start-Sleep -Milliseconds 50
} while ($deadline.Elapsed.TotalSeconds -lt 5)
if ($filenameEdits.Count -ne 1) {
    # Keep the failure useful without logging editable values or arbitrary file names.
    $controls = @($edits | Select-Object -First 10 | ForEach-Object {
        $state = $_.Current
        $parent = $walker.GetParent($_)
        $id = ([string]$state.AutomationId -replace '[^A-Za-z0-9_-]', '?')
        $id = $id.Substring(0, [Math]::Min(40, $id.Length))
        $parentId = if ($null -eq $parent) { '' } else { $parent.Current.AutomationId }
        $parentId = ([string]$parentId -replace '[^A-Za-z0-9_-]', '?')
        $parentId = $parentId.Substring(0, [Math]::Min(40, $parentId.Length))
        "id=$id;parent=$parentId;enabled=$($state.IsEnabled);offscreen=$($state.IsOffscreen);fileLabel=$(Test-FilenameLabel $state.Name)"
    }) -join ' | '
    throw "The owned chooser has $($filenameEdits.Count) identifiable filename fields ($($edits.Count) edit controls): $controls"
}
$edit = $filenameEdits[0]
$value = $edit.GetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern)
if ($value.Current.IsReadOnly -or -not (Test-OwnedPicker) -or -not (Test-FilenameEdit $edit)) {
    throw 'The owned filename field changed before selection.'
}
$value.SetValue($env:WIRESIFT_SMOKE_PROJECT)
if ($value.Current.Value -cne $env:WIRESIFT_SMOKE_PROJECT) {
    throw 'The filename field does not match the disposable project.'
}
"""


class _ProcessEntry(ctypes.Structure):
    _fields_ = [
        ("size", wintypes.DWORD), ("usage", wintypes.DWORD), ("pid", wintypes.DWORD),
        ("heap", ctypes.c_size_t), ("module", wintypes.DWORD), ("threads", wintypes.DWORD),
        ("parent", wintypes.DWORD), ("priority", wintypes.LONG), ("flags", wintypes.DWORD),
        ("name", wintypes.WCHAR * 260),
    ]


def _approval_pid(console_pid: int, expected: Path) -> int | None:
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
    kernel.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    for read in (kernel.Process32FirstW, kernel.Process32NextW):
        read.argtypes = [wintypes.HANDLE, ctypes.POINTER(_ProcessEntry)]
        read.restype = wintypes.BOOL
    kernel.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel.OpenProcess.restype = wintypes.HANDLE
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel.QueryFullProcessImageNameW.argtypes = [
        wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD),
    ]
    snapshot = kernel.CreateToolhelp32Snapshot(2, 0)
    if snapshot == ctypes.c_void_p(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        entry = _ProcessEntry(size=ctypes.sizeof(_ProcessEntry))
        found = kernel.Process32FirstW(snapshot, ctypes.byref(entry))
        while found:
            if entry.parent == console_pid and entry.name.casefold() == expected.name.casefold():
                handle = kernel.OpenProcess(0x1000, False, entry.pid)
                if handle:
                    try:
                        image = ctypes.create_unicode_buffer(32768)
                        length = wintypes.DWORD(len(image))
                        if (kernel.QueryFullProcessImageNameW(handle, 0, image, ctypes.byref(length))
                                and os.path.normcase(image.value) == os.path.normcase(str(expected))):
                            return entry.pid
                    finally:
                        kernel.CloseHandle(handle)
            found = kernel.Process32NextW(snapshot, ctypes.byref(entry))
    finally:
        kernel.CloseHandle(snapshot)
    return None


def _button(desktop: InstalledWindows, owner: int, name: str) -> int | None:
    matches = []
    for child in desktop._visible_windows(owner):
        if not desktop._class_name(child).upper().startswith("WINDOWSFORMS10.BUTTON."):
            continue
        caption = ctypes.create_unicode_buffer(256)
        desktop._text(child, WM_GETTEXT, len(caption), caption)
        if caption.value == name and desktop.user.IsWindowEnabled(child):
            matches.append(child)
    assert len(matches) <= 1, "Multiple enabled controls match the synthetic consent step"
    return matches[0] if matches else None


def _shows_project(desktop: InstalledWindows, owner: int, name: str) -> bool:
    label = ctypes.create_unicode_buffer(256)
    for child in desktop._visible_windows(owner):
        desktop._text(child, WM_GETTEXT, len(label), label)
        if label.value == name:
            return True
    return False


def _set_picker_filename(pid: int, owner: int, picker: int, fixture: Path) -> None:
    powershell = Path(os.environ["SystemRoot"]) / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe"
    command = b64encode(_FILE_NAME_INPUT.encode("utf-16-le")).decode("ascii")
    result = subprocess.run(
        [powershell, "-NoProfile", "-NonInteractive", "-MTA", "-EncodedCommand", command],
        env={**os.environ, "WIRESIFT_SMOKE_PICKER": str(picker), "WIRESIFT_SMOKE_PICKER_PID": str(pid),
             "WIRESIFT_SMOKE_PICKER_OWNER": str(owner), "WIRESIFT_SMOKE_PROJECT": str(fixture)},
        stdin=subprocess.DEVNULL, capture_output=True, timeout=12, text=True, errors="replace",
        creationflags=subprocess.CREATE_NO_WINDOW,
    )
    assert result.returncode == 0, f"Could not select the synthetic project in the native chooser. {result.stderr}"


async def _approve(console, gui: Path, fixture: Path, passphrase: str | None, pending) -> InstalledWindows:
    pid = await wait_for(lambda: _approval_pid(console.pid, gui), "the installed native approval peer")
    desktop = InstalledWindows(SimpleNamespace(pid=pid, returncode=None))
    title = MESSAGES_EN["mcp_approval_title"]
    approval = await wait_for(lambda: desktop.window(title, None), "WinForms approval")
    assert _button(desktop, approval, MESSAGES_EN["mcp_allow"]) is None
    assert not pending.done(), "The client received data before consent"
    desktop.user.SetForegroundWindow(approval)
    choose = await wait_for(lambda: _button(desktop, approval, MESSAGES_EN["mcp_choose_project"]), "Choose Project")
    desktop.post(choose, _BM_CLICK)
    windows = DesktopWindows()
    process = SimpleNamespace(pid=pid, returncode=None, poll=lambda: console.returncode)
    picker = await wait_for(lambda: windows._find(pid, approval, prompt=False), "owned native file picker")
    assert desktop.window(MESSAGES_EN["project_open"], "#32770") == picker
    # The same owned common-dialog control IDs already work in the installed MCP
    # smoke for the classic desktop. The UIA route covers shell dialog variants.
    try:
        desktop.select_project(picker, fixture)
    except AssertionError as error:
        if str(error) != "Could not identify one native filename edit control":
            raise
        await asyncio.to_thread(_set_picker_filename, pid, approval, picker, fixture)
        windows.accept_picker(process, approval, picker)
    allow = await wait_for(lambda: _button(desktop, approval, MESSAGES_EN["mcp_allow"]), "explicit Allow")
    assert _shows_project(desktop, approval, fixture.name), "Consent does not name the synthetic selection"
    assert not pending.done(), "Selecting a file granted access without approval"
    desktop.user.SetForegroundWindow(approval)
    desktop.post(allow, _BM_CLICK)
    if passphrase is not None:
        unlock = await wait_for(lambda: desktop.window(MESSAGES_EN["encrypted_unlock"], None), "native unlock")
        windows.unlock(process, unlock, passphrase)
    return desktop


async def _verify(launcher: Path, directory: Path, password: str | None) -> None:
    suffix = ".wiresift" if password is None else ".wiresiftx"
    fixture = directory / f"Synthetic project {directory.name}{suffix}"
    create_fixture(fixture, password)
    original = fixture.read_bytes()
    preference = directory / "profile" / "WireSift" / "preferences.json"
    preference.parent.mkdir(parents=True)
    preference.write_text('{"language":"en"}\n', encoding="utf-8")
    original_files = set(directory.iterdir())
    gui = launcher.parents[1] / "WireSiftHtml.exe"
    # This internal GUI mode must reject a caller outside the bundled console.
    unauthenticated = subprocess.run(
        [gui, "--mcp-native-approval"], input=b'{}\n', capture_output=True, timeout=5,
    )
    assert unauthenticated.returncode == 1 and not unauthenticated.stdout
    parameters = StdioServerParameters(
        command=str(launcher), args=["--mcp-stdio"], cwd=directory,
        env={"LOCALAPPDATA": str(preference.parents[1])},
    )
    start_server = stdio._create_platform_compatible_process
    console = None

    async def record_server(*args, **kwargs):
        nonlocal console
        assert console is None
        console = await start_server(*args, **kwargs)
        return console

    with patch.object(stdio, "_create_platform_compatible_process", record_server):
        async with stdio.stdio_client(parameters) as (read, write):
            async with ClientSession(read, write, read_timeout_seconds=45, client_info=CLIENT) as session:
                await discover(session)
                denied = await session.call_tool(TOOL, {"project": str(fixture)})
                assert denied.is_error and denied.structured_content is None
                assert _approval_pid(console.pid, gui) is None
                async with asyncio.TaskGroup() as task:
                    pending = task.create_task(session.call_tool(TOOL, {"limit": 1}))
                    desktop = await _approve(console, gui, fixture, password, pending)
                latest = result_page(pending.result())
                (record,) = latest["rows"]
                assert record["method"] == "POST" and record["status"] == 204
                scope, cursor = latest["scope"], latest["next_before_id"]
                assert cursor == record["id"]
                denied_scope = await session.call_tool(TOOL, {"before_id": cursor})
                assert denied_scope.is_error and denied_scope.structured_content is None
                before = result_page(await session.call_tool(TOOL, {"scope": scope, "before_id": cursor}))
                assert before["rows"][0]["method"] == "GET" and before["next_before_id"] is None

                sharing = await wait_for(lambda: desktop.window(MESSAGES_EN["mcp_sharing_title"], None), "visible sharing")
                stop = await wait_for(lambda: _button(desktop, sharing, MESSAGES_EN["mcp_stop_sharing"]), "Stop Sharing")
                desktop.user.SetForegroundWindow(sharing)
                desktop.post(stop, _BM_CLICK)
                assert await asyncio.wait_for(console.wait(), 8) == 0
                try:
                    await session.call_tool(TOOL, {"scope": scope})
                except MCPError as error:
                    assert error.code == types.CONNECTION_CLOSED
                else:
                    raise AssertionError("The revoked session remained authorized")
    assert fixture.read_bytes() == original and set(directory.iterdir()) == original_files


async def _run(launcher: Path) -> None:
    for password in (None, PASSPHRASE):
        with TemporaryDirectory(prefix="wiresift-windows-html-mcp-") as directory:
            await _verify(launcher, Path(directory), password)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--launcher", type=Path, required=True)
    options = parser.parse_args()
    if sys.platform != "win32" or os.environ.get("GITHUB_ACTIONS") != "true" or os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted":
        parser.error("The installed GUI smoke requires a GitHub-hosted Windows desktop")
    if version("mcp") != SDK_VERSION:
        parser.error(f"Install the official MCP SDK {SDK_VERSION} in the test environment")
    launcher = options.launcher.resolve(strict=True)
    if launcher.name.casefold() != "wiresiftproject.exe" or launcher.parent.name.casefold() != "runtime":
        parser.error("Pass the installed HTML Runtime/WireSiftProject.exe")
    asyncio.run(_run(launcher))
    print(f"Official MCP SDK {SDK_VERSION} verified installed Windows HTML consent, scoped redaction and revocation.")


if __name__ == "__main__":
    main()
