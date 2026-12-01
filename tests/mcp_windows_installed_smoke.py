"""Verify installed MCP consent on a disposable GitHub-hosted Windows desktop."""

import argparse
import asyncio
import ctypes
from ctypes import wintypes
from importlib.metadata import version
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from unittest.mock import patch

from mcp import ClientSession, StdioServerParameters, types
from mcp.client import stdio
from mcp.shared.exceptions import MCPError

from tests.mcp_sdk_smoke import CLIENT, SDK_VERSION, TOOL, create_fixture, discover, result_page
from wiresift.l10n import MESSAGES


WINDOW_TIMEOUT = 8
MESSAGES_EN = MESSAGES["en"]
GA_ROOT = 2
VK_TAB, VK_SPACE = 0x09, 0x20
WM_SETTEXT, WM_GETTEXT, WM_CLOSE = 0x000C, 0x000D, 0x0010
WM_KEYDOWN, WM_KEYUP, WM_COMMAND = 0x0100, 0x0101, 0x0111
IDOK, FILENAME_COMBO, FILENAME_EDIT = 1, 0x047C, 0x0480


class GuiThreadInfo(ctypes.Structure):
    _fields_ = [
        ("size", wintypes.DWORD), ("flags", wintypes.DWORD),
        ("active", wintypes.HWND), ("focus", wintypes.HWND), ("capture", wintypes.HWND),
        ("menu_owner", wintypes.HWND), ("move_size", wintypes.HWND), ("caret", wintypes.HWND),
        ("caret_rect", wintypes.RECT),
    ]


class InstalledWindows:
    def __init__(self, process) -> None:
        self.process = process
        self.user = ctypes.WinDLL("user32", use_last_error=True)
        self.enumerate_callback = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
        hwnd, uint, boolean = wintypes.HWND, wintypes.UINT, wintypes.BOOL
        self.user.EnumWindows.argtypes = self.enumerate_callback, wintypes.LPARAM
        self.user.EnumChildWindows.argtypes = hwnd, self.enumerate_callback, wintypes.LPARAM
        self.user.GetWindowThreadProcessId.argtypes = hwnd, ctypes.POINTER(wintypes.DWORD)
        self.user.GetWindowThreadProcessId.restype = wintypes.DWORD
        for name in ("GetClassNameW", "GetWindowTextW"):
            getattr(self.user, name).argtypes = hwnd, wintypes.LPWSTR, ctypes.c_int
        for name in ("GetParent", "GetDlgItem", "GetAncestor"):
            function = getattr(self.user, name)
            function.argtypes = (hwnd,) if name == "GetParent" else (hwnd, uint)
            function.restype = hwnd
        for name in ("IsWindowVisible", "IsWindowEnabled", "SetForegroundWindow"):
            function = getattr(self.user, name)
            function.argtypes, function.restype = (hwnd,), boolean
        self.user.GetDlgCtrlID.argtypes = (hwnd,)
        self.user.GetGUIThreadInfo.argtypes = wintypes.DWORD, ctypes.POINTER(GuiThreadInfo)
        self.user.MapVirtualKeyW.argtypes = uint, uint
        self.user.PostMessageW.argtypes = hwnd, uint, wintypes.WPARAM, wintypes.LPARAM
        self.user.SendMessageTimeoutW.argtypes = (
            hwnd, uint, wintypes.WPARAM, wintypes.LPARAM, uint, uint, ctypes.POINTER(ctypes.c_size_t),
        )
        self.user.SendMessageTimeoutW.restype = ctypes.c_ssize_t

    def thread(self, handle: int | None) -> int:
        if not handle or self.process.returncode is not None:
            return 0
        process_id = wintypes.DWORD()
        thread = self.user.GetWindowThreadProcessId(handle, ctypes.byref(process_id))
        return thread if process_id.value == self.process.pid else 0

    def _visible_windows(self, parent: int | None = None):
        found = []

        @self.enumerate_callback
        def append_window(handle, _data):
            if self.thread(handle) and self.user.IsWindowVisible(handle):
                found.append(handle)
            return True

        if parent is None:
            self.user.EnumWindows(append_window, 0)
        elif self.thread(parent):
            self.user.EnumChildWindows(parent, append_window, 0)
        return found

    def _class_name(self, handle: int) -> str:
        buffer = ctypes.create_unicode_buffer(256)
        self.user.GetClassNameW(handle, buffer, len(buffer))
        return buffer.value

    def window(self, title: str, class_name: str = "TkTopLevel") -> int | None:
        found = []
        for handle in self._visible_windows():
            buffer = ctypes.create_unicode_buffer(256)
            self.user.GetWindowTextW(handle, buffer, len(buffer))
            if buffer.value == title and self._class_name(handle) == class_name:
                found.append(handle)
        assert len(found) <= 1, f"More than one installed window matched {title}"
        return found[0] if found else None

    def focus(self, top_level: int) -> int | None:
        thread = self.thread(top_level)
        if thread:
            information = GuiThreadInfo(size=ctypes.sizeof(GuiThreadInfo))
            if self.user.GetGUIThreadInfo(thread, ctypes.byref(information)):
                focus = information.focus
                if self.thread(focus) == thread and self.user.GetAncestor(focus, GA_ROOT) == top_level:
                    return focus
        return None

    def post(self, handle: int, message: int, wparam: int = 0, lparam: int = 0) -> None:
        assert self.thread(handle), "Refusing to send a message outside the installed MCP process"
        if not self.user.PostMessageW(handle, message, wparam, lparam):
            raise ctypes.WinError(ctypes.get_last_error())

    def key(self, focus: int, virtual_key: int) -> None:
        scan_code = self.user.MapVirtualKeyW(virtual_key, 0)
        lparam = 1 | (scan_code << 16)
        self.post(focus, WM_KEYDOWN, virtual_key, lparam)
        self.post(focus, WM_KEYUP, virtual_key, lparam | (3 << 30))

    def _text(self, edit: int, message: int, capacity: int, buffer) -> int:
        assert self.thread(edit), "Refusing to send text outside the installed MCP process"
        result = ctypes.c_size_t()
        address = ctypes.cast(buffer, ctypes.c_void_p).value
        if not self.user.SendMessageTimeoutW(edit, message, capacity, address, 0x22, 2000, ctypes.byref(result)):
            raise OSError("The test file dialog did not process its filename field")
        return result.value

    def select_project(self, dialog: int, fixture: Path) -> None:
        def filename_control(handle: int) -> bool:
            if self._class_name(handle) != "Edit":
                return False
            while handle and handle != dialog:
                if self.user.GetDlgCtrlID(handle) in (FILENAME_COMBO, FILENAME_EDIT):
                    return True
                handle = self.user.GetParent(handle)
            return False

        candidates = [child for child in self._visible_windows(dialog) if filename_control(child)]
        assert len(candidates) == 1, "Could not identify one native filename edit control"
        (edit,) = candidates
        expected = ctypes.create_unicode_buffer(str(fixture))
        assert self._text(edit, WM_SETTEXT, 0, expected)
        observed = ctypes.create_unicode_buffer(len(expected))
        self._text(edit, WM_GETTEXT, len(observed), observed)
        assert observed.value == str(fixture), "The selected path differs from the disposable project"
        button = self.user.GetDlgItem(dialog, IDOK)
        assert self.thread(button) and self.user.IsWindowEnabled(button) and self._class_name(button) == "Button"
        self.post(dialog, WM_COMMAND, IDOK, button)


async def wait_for(probe, description: str):
    deadline = asyncio.get_running_loop().time() + WINDOW_TIMEOUT
    while True:
        result = probe()
        if result:
            return result
        if asyncio.get_running_loop().time() >= deadline:
            raise AssertionError(f"Timed out waiting for {description}")
        await asyncio.sleep(0.05)


async def verify_installed(launcher: Path, directory: Path) -> None:
    fixture = directory / "selected project.wiresift"
    create_fixture(fixture, None)
    original = fixture.read_bytes()
    profiles = directory / "profile"
    preferences = profiles / "WireSift" / "preferences.json"
    preferences.parent.mkdir(parents=True)
    preferences.write_text('{"language":"en"}\n', encoding="utf-8")
    parameters = StdioServerParameters(
        command=str(launcher), args=["--mcp-stdio"], cwd=directory,
        env={"LOCALAPPDATA": str(profiles)},
    )

    # Record the process returned by the real, pinned SDK spawn, without changing its transport.
    start_server = stdio._create_platform_compatible_process
    process = None

    async def record_server(*args, **kwargs):
        nonlocal process
        assert process is None
        process = await start_server(*args, **kwargs)
        return process

    with patch.object(stdio, "_create_platform_compatible_process", record_server):
        async with stdio.stdio_client(parameters) as (read, write):
            async with ClientSession(read, write, read_timeout_seconds=45, client_info=CLIENT) as session:
                desktop = InstalledWindows(process)
                await discover(session)
                approval_title = MESSAGES_EN["mcp_approval_title"]
                denied = await session.call_tool(TOOL, {"project": str(directory / "unselected.wiresift")})
                assert denied.is_error and desktop.window(approval_title) is None
                async with asyncio.TaskGroup() as approval_work:
                    pending = approval_work.create_task(session.call_tool(TOOL, {"limit": 1}))
                    approval = await wait_for(lambda: desktop.window(approval_title), "the installed consent window")
                    assert not pending.done(), "The tool replied before local consent"
                    desktop.user.SetForegroundWindow(approval)
                    browse = await wait_for(lambda: desktop.focus(approval), "the consent window's Browse focus")
                    desktop.key(browse, VK_SPACE)
                    title = MESSAGES_EN["project_open"]
                    dialog = await wait_for(lambda: desktop.window(title, "#32770"), "the native file picker")
                    desktop.select_project(dialog, fixture)
                    await wait_for(lambda: desktop.window(title, "#32770") is None, "the picker to close")
                    assert not pending.done(), "Selecting a project granted consent without approval"
                    await wait_for(lambda: desktop.focus(approval) == browse, "Browse focus to return")
                    desktop.key(browse, VK_TAB)
                    deny = await wait_for(
                        lambda: (focus := desktop.focus(approval)) and focus != browse and focus,
                        "the consent window's Deny focus",
                    )
                    desktop.key(deny, VK_TAB)
                    allow = await wait_for(
                        lambda: (focus := desktop.focus(approval)) and focus not in (browse, deny) and focus,
                        "the consent window's Approve focus",
                    )
                    desktop.key(allow, VK_SPACE)

                first = result_page(pending.result())
                (latest,) = first["rows"]
                assert latest["method"] == "POST" and latest["status"] == 204
                assert first["next_before_id"] == latest["id"]
                scope = first["scope"]
                assert isinstance(scope, str) and len(scope) == 24
                without_scope = await session.call_tool(TOOL, {"before_id": latest["id"]})
                assert without_scope.is_error and without_scope.structured_content is None
                older = result_page(await session.call_tool(TOOL, {"scope": scope, "before_id": latest["id"]}))
                (oldest,) = older["rows"]
                assert oldest["method"] == "GET" and oldest["status"] == 201 and older["next_before_id"] is None

                sharing = await wait_for(
                    lambda: desktop.window(MESSAGES_EN["mcp_sharing_title"]), "the installed sharing window",
                )
                desktop.post(sharing, WM_CLOSE)
                assert await asyncio.wait_for(process.wait(), WINDOW_TIMEOUT) == 0
                try:
                    await session.call_tool(TOOL, {"scope": scope})
                except MCPError as error:
                    assert error.code == types.CONNECTION_CLOSED
                else:
                    raise AssertionError("The installed MCP process continued serving after revocation")
    assert fixture.read_bytes() == original


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--launcher", type=Path, required=True)
    options = parser.parse_args()
    if sys.platform != "win32" or os.environ.get("GITHUB_ACTIONS") != "true" or os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted":
        parser.error("The installed GUI smoke requires a GitHub-hosted Windows desktop")
    if version("mcp") != SDK_VERSION:
        parser.error(f"Install the official MCP SDK {SDK_VERSION} in the test environment")
    launcher = options.launcher.resolve(strict=True)
    if launcher.name.casefold() != "wiresiftmcp.exe":
        parser.error("Pass the installed WireSiftMCP.exe")
    with TemporaryDirectory(prefix="wiresift-windows-mcp-installed-") as temporary:
        asyncio.run(verify_installed(launcher, Path(temporary)))
    print(f"Official MCP SDK {SDK_VERSION} verified installed Windows consent, scoped redaction and revocation.")


if __name__ == "__main__":
    main()
