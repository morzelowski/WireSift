"""Drive saved HTTP comparison on a disposable installed Windows desktop."""

import argparse
import asyncio
import ctypes
from ctypes import wintypes
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

from tests.installed_linux_compare_smoke import write_fixture
from tests.mcp_windows_installed_smoke import InstalledWindows, MESSAGES_EN, WINDOW_TIMEOUT, wait_for


VK_TAB, VK_RETURN, VK_SHIFT, VK_CONTROL, VK_ESCAPE = 0x09, 0x0D, 0x10, 0x11, 0x1B
INPUT_KEYBOARD, KEYEVENTF_KEYUP = 1, 0x0002
CF_UNICODETEXT = 13
CLIPBOARD_BYTE_LIMIT = 4096


class KeyboardInput(ctypes.Structure):
    _fields_ = [
        ("virtual_key", wintypes.WORD), ("scan_code", wintypes.WORD), ("flags", wintypes.DWORD),
        ("time", wintypes.DWORD), ("extra_info", ctypes.c_size_t),
    ]


class MouseInput(ctypes.Structure):
    _fields_ = [
        ("x", wintypes.LONG), ("y", wintypes.LONG), ("data", wintypes.DWORD),
        ("flags", wintypes.DWORD), ("time", wintypes.DWORD), ("extra_info", ctypes.c_size_t),
    ]


class HardwareInput(ctypes.Structure):
    _fields_ = [("message", wintypes.DWORD), ("parameter_low", wintypes.WORD), ("parameter_high", wintypes.WORD)]


class InputData(ctypes.Union):
    _fields_ = [("keyboard", KeyboardInput), ("mouse", MouseInput), ("hardware", HardwareInput)]


class Input(ctypes.Structure):
    _fields_ = [("kind", wintypes.DWORD), ("data", InputData)]

    @classmethod
    def key(cls, code: int, flags: int = 0):
        return cls(INPUT_KEYBOARD, InputData(keyboard=KeyboardInput(code, 0, flags, 0, 0)))


class CompareDesktop(InstalledWindows):
    def __init__(self, process) -> None:
        super().__init__(process)
        for name in ("GetForegroundWindow", "GetClipboardOwner"):
            function = getattr(self.user, name)
            function.argtypes, function.restype = (), wintypes.HWND
        self.user.SendInput.argtypes = wintypes.UINT, ctypes.POINTER(Input), ctypes.c_int
        self.user.SendInput.restype = wintypes.UINT
        self.user.OpenClipboard.argtypes, self.user.OpenClipboard.restype = (wintypes.HWND,), wintypes.BOOL
        self.user.GetClipboardData.argtypes, self.user.GetClipboardData.restype = (wintypes.UINT,), wintypes.HANDLE
        self.user.CloseClipboard.argtypes, self.user.CloseClipboard.restype = (), wintypes.BOOL

        self.kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        for name, result in (("GlobalSize", ctypes.c_size_t), ("GlobalLock", ctypes.c_void_p),
                             ("GlobalUnlock", wintypes.BOOL)):
            function = getattr(self.kernel, name)
            function.argtypes, function.restype = (wintypes.HGLOBAL,), result

    def keyboard_ready(self, window: int) -> bool:
        return bool(self.thread(self.user.GetForegroundWindow()) and self.focus(window))

    def visible_focus(self, window: int) -> int | None:
        handle = self.focus(window)
        if (handle and handle != window and self.thread(self.user.GetForegroundWindow())
                and self.user.IsWindowVisible(handle) and self.user.IsWindowEnabled(handle)):
            return handle
        return None

    def keys(self, window: int, *chords: tuple[int, ...]) -> None:
        assert self.keyboard_ready(window), "Refusing to send input outside the installed WireSift window"
        events = []
        for chord in chords:
            events.extend(Input.key(code) for code in chord)
            events.extend(Input.key(code, KEYEVENTF_KEYUP) for code in reversed(chord))
        buffer = (Input * len(events))(*events)
        sent = self.user.SendInput(len(events), buffer, ctypes.sizeof(Input))
        if sent != len(events):
            raise OSError(f"Windows accepted {sent} of {len(events)} keyboard events (error {ctypes.get_last_error()}).")

    def copied_text(self) -> str | None:
        if not self.user.OpenClipboard(None):
            return None
        try:
            # Keep ownership verification and the bounded read in the same open clipboard.
            if not self.thread(self.user.GetClipboardOwner()):
                return None
            data = self.user.GetClipboardData(CF_UNICODETEXT)
            if not data:
                return None
            size = self.kernel.GlobalSize(data)
            if not 2 <= size <= CLIPBOARD_BYTE_LIMIT:
                return None
            address = self.kernel.GlobalLock(data)
            if not address:
                return None
            try:
                raw = ctypes.string_at(address, size - size % 2)
            finally:
                self.kernel.GlobalUnlock(data)
        finally:
            self.user.CloseClipboard()
        for offset in range(0, len(raw), 2):
            if raw[offset:offset + 2] == b"\x00\x00":
                try:
                    return raw[:offset].decode("utf-16-le")
                except UnicodeDecodeError:
                    return None
        return None


async def exercise_comparison(desktop: CompareDesktop) -> None:
    window = await wait_for(lambda: desktop.window("WireSift"), "the installed WireSift window")
    desktop.user.SetForegroundWindow(window)
    await wait_for(lambda: desktop.keyboard_ready(window), "installed history keyboard input")

    def find(query: str, action: str) -> None:
        text = [(ord(letter),) for letter in query.upper()]
        desktop.keys(window, (VK_CONTROL, ord("F")), *text, (VK_RETURN,), (VK_CONTROL, VK_SHIFT, ord(action)))

    find("before", "B")
    find("after", "D")
    comparison_title = MESSAGES_EN["compare_title"]
    comparison = await wait_for(lambda: desktop.window(comparison_title), "the installed comparison window")
    notebook = await wait_for(lambda: desktop.visible_focus(comparison), "comparison notebook keyboard input")
    print(f"Comparison opened with focus at 0x{notebook:x}.", flush=True)
    copy_text = (VK_CONTROL, ord("A")), (VK_CONTROL, ord("C"))
    focused = notebook

    async def wait_for_comparison(probe, description: str):
        try:
            return await wait_for(probe, description)
        except AssertionError:
            current = desktop.focus(comparison)
            details = "none" if current is None else (
                f"0x{current:x} {desktop._class_name(current)} "
                f"visible={bool(desktop.user.IsWindowVisible(current))} "
                f"enabled={bool(desktop.user.IsWindowEnabled(current))}"
            )
            previous_visible = bool(desktop.thread(focused) and desktop.user.IsWindowVisible(focused))
            print(
                f"{description}: focus={details}, notebook=0x{notebook:x}, "
                f"previous=0x{focused:x}, previous_visible={previous_visible}.",
                flush=True,
            )
            raise

    def preview_matches(summary: str, body: str) -> bool:
        copied = (desktop.copied_text() or "").splitlines()
        return summary in copied and body in copied

    for direction in ("request", "response"):
        if direction == "response":
            desktop.keys(comparison, (VK_CONTROL, VK_TAB))
            await wait_for_comparison(
                lambda: desktop.visible_focus(comparison) == notebook and (
                    not desktop.thread(focused) or not desktop.user.IsWindowVisible(focused)
                ),
                "the response notebook focus and the outgoing request preview to hide",
            )
            focused = notebook
            print("Response notebook focus verified after Ctrl+Tab.", flush=True)
        for variant, status in (("before", 200), ("after", 201)):
            summary = (f"POST http://127.0.0.1/compare-{variant}" if direction == "request"
                       else f"{MESSAGES_EN['status']} {status}")
            body = f"Synthetic {variant} {direction}"
            desktop.keys(comparison, (VK_TAB,))
            focused = await wait_for_comparison(
                lambda: handle if (handle := desktop.visible_focus(comparison)) not in (None, focused, notebook)
                else None,
                f"keyboard focus on the {variant} {direction} preview",
            )
            desktop.keys(comparison, *copy_text)
            await wait_for_comparison(lambda: preview_matches(summary, body), f"the visible {variant} {direction} preview")
            print(f"Verified the {variant} {direction} preview at 0x{focused:x}.", flush=True)

    desktop.keys(comparison, (VK_ESCAPE,))
    await wait_for(lambda: desktop.window(comparison_title) is None, "comparison to close by Escape")
    await wait_for(lambda: desktop.keyboard_ready(window), "keyboard input to return to history")
    desktop.keys(window, (VK_RETURN,))
    inspector_title = MESSAGES_EN["inspect_exchange"]
    inspector = await wait_for(lambda: desktop.window(inspector_title), "the focused history row to open its inspector")
    await wait_for(lambda: desktop.keyboard_ready(inspector), "inspector keyboard input")
    desktop.keys(inspector, (VK_TAB,), *copy_text)
    await wait_for(lambda: desktop.copied_text() == "POST http://127.0.0.1/compare-after", "the selected exchange summary")
    desktop.keys(inspector, (VK_ESCAPE,))
    await wait_for(lambda: desktop.window(inspector_title) is None, "inspector to close by Escape")
    await wait_for(lambda: desktop.keyboard_ready(window), "keyboard input to return to the desktop")
    desktop.keys(window, (VK_CONTROL, ord("W")))


def verify_installed(launcher: Path, directory: Path) -> None:
    fixture = directory / "Synthetic comparison.wiresift"
    write_fixture(fixture)
    original = fixture.read_bytes()
    profile = directory / "profile"
    preferences = profile / "WireSift" / "preferences.json"
    preferences.parent.mkdir(parents=True)
    preferences.write_text('{"language":"en"}\n', encoding="utf-8")
    environment = {key: value for key, value in os.environ.items() if key not in {"PYTHONHOME", "PYTHONPATH"}}
    environment["LOCALAPPDATA"] = str(profile)

    with subprocess.Popen([launcher, fixture], cwd=directory, env=environment) as process:
        try:
            asyncio.run(asyncio.wait_for(exercise_comparison(CompareDesktop(process)), timeout=30))
            assert process.wait(timeout=WINDOW_TIMEOUT) == 0
        finally:
            if process.poll() is None:
                process.terminate()
                process.wait(timeout=WINDOW_TIMEOUT)
    assert fixture.read_bytes() == original


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--launcher", type=Path, required=True)
    options = parser.parse_args()
    if sys.platform != "win32" or os.environ.get("GITHUB_ACTIONS") != "true" or os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted":
        parser.error("The installed GUI smoke requires a GitHub-hosted Windows desktop")
    launcher = options.launcher.resolve(strict=True)
    if launcher.name.casefold() != "wiresift.exe":
        parser.error("Pass the installed WireSift.exe")
    with TemporaryDirectory(prefix="wiresift-compare-install-") as temporary:
        verify_installed(launcher, Path(temporary))
    print("The installed Windows desktop compared both exchanges, returned focus, and closed without changing the project.")


if __name__ == "__main__":
    main()
