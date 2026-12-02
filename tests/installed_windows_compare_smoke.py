"""Drive saved HTTP tools on a disposable installed Windows desktop."""

import argparse
import asyncio
from collections.abc import Callable
from contextlib import closing
import ctypes
from ctypes import wintypes
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

from tests.installed_linux_compare_smoke import write_fixture
from tests.mcp_windows_installed_smoke import InstalledWindows, MESSAGES_EN, WINDOW_TIMEOUT, wait_for
from wiresift.model import Exchange
from wiresift.project import Project


VK_TAB, VK_RETURN, VK_SHIFT, VK_CONTROL, VK_ESCAPE = 0x09, 0x0D, 0x10, 0x11, 0x1B
VK_SPACE = 0x20
INPUT_KEYBOARD, KEYEVENTF_KEYUP = 1, 0x0002
CF_UNICODETEXT = 13
CLIPBOARD_BYTE_LIMIT = 4096
CLIPBOARD_COPY_TIMEOUT = 0.6
PREVIEW_TAB_LIMIT = 8
COPY_TEXT = (VK_CONTROL, ord("A")), (VK_CONTROL, ord("C"))
BASE64_URL = "http://127.0.0.1/encoded"
BASE64_PAYLOAD = b"V2lyZVNpZnQgaW5zdGFsbGVkIEJhc2U2NA=="
BASE64_DECODED = "WireSift installed Base64"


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
        self.user.GetClipboardSequenceNumber.argtypes = ()
        self.user.GetClipboardSequenceNumber.restype = wintypes.DWORD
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

    def copied_text(self, *, after_sequence: int | None = None) -> str | None:
        if not self.user.OpenClipboard(None):
            return None
        try:
            # Keep ownership verification and the bounded read in the same open clipboard.
            if not self.thread(self.user.GetClipboardOwner()):
                return None
            data = self.user.GetClipboardData(CF_UNICODETEXT)
            if not data:
                return None
            # Clipboard sequence changes may be deferred until the data is rendered.
            if after_sequence is not None and self.clipboard_sequence() == after_sequence:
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

    def clipboard_sequence(self) -> int:
        return self.user.GetClipboardSequenceNumber()


def find_exchange(desktop: CompareDesktop, window: int, query: str, *actions: tuple[int, ...]) -> None:
    text = [(ord(letter),) for letter in query.upper()]
    desktop.keys(window, (VK_CONTROL, ord("F")), *text, (VK_RETURN,), *actions)


async def verify_tabbed_copy(
    desktop: CompareDesktop, window: int, matches: Callable[[str], bool], description: str, *,
    tab: tuple[int, ...] = (VK_TAB,),
) -> None:
    # Tk can move its logical focus while retaining the same Windows focus HWND.
    fresh_copies = 0
    for move in range(1, PREVIEW_TAB_LIMIT + 1):
        desktop.keys(window, tab)
        await wait_for(lambda: desktop.keyboard_ready(window), "the installed window to retain keyboard focus")
        previous_sequence = desktop.clipboard_sequence()
        desktop.keys(window, *COPY_TEXT)

        try:
            copied = await asyncio.wait_for(
                wait_for(
                    lambda: desktop.copied_text(after_sequence=previous_sequence),
                    "a fresh copy from the installed window",
                ),
                CLIPBOARD_COPY_TIMEOUT,
            )
        except TimeoutError:
            continue
        fresh_copies += 1
        if matches(copied):
            print(f"Verified the {description} after {move} Tab move(s).", flush=True)
            return
    raise AssertionError(
        f"Missing the {description} after {PREVIEW_TAB_LIMIT} Tab moves "
        f"and {fresh_copies} fresh copies from the installed process."
    )


async def exercise_comparison(desktop: CompareDesktop, window: int) -> None:
    find_exchange(desktop, window, "before", (VK_CONTROL, VK_SHIFT, ord("B")))
    find_exchange(desktop, window, "after", (VK_CONTROL, VK_SHIFT, ord("D")))
    comparison_title = MESSAGES_EN["compare_title"]
    comparison = await wait_for(lambda: desktop.window(comparison_title), "the installed comparison window")
    await wait_for(lambda: desktop.keyboard_ready(comparison), "comparison notebook keyboard input")
    print("Comparison window received keyboard focus.", flush=True)

    for direction in ("request", "response"):
        if direction == "response":
            desktop.keys(comparison, (VK_CONTROL, VK_TAB))
            print("Sent Ctrl+Tab to switch to response previews.", flush=True)
        for variant, status in (("before", 200), ("after", 201)):
            summary = (f"POST http://127.0.0.1/compare-{variant}" if direction == "request"
                       else f"{MESSAGES_EN['status']} {status}")
            body = f"Synthetic {variant} {direction}"
            await verify_tabbed_copy(
                desktop, comparison, lambda copied: {summary, body}.issubset(copied.splitlines()),
                f"{variant} {direction} preview",
            )

    desktop.keys(comparison, (VK_ESCAPE,))
    await wait_for(lambda: desktop.window(comparison_title) is None, "comparison to close by Escape")
    await wait_for(lambda: desktop.keyboard_ready(window), "keyboard input to return to history")
    await verify_selected_history(desktop, window, "POST http://127.0.0.1/compare-after")


async def open_selected_inspector(desktop: CompareDesktop, window: int) -> int:
    desktop.keys(window, (VK_RETURN,))
    inspector = await wait_for(
        lambda: desktop.window(MESSAGES_EN["inspect_exchange"]), "the focused history row to open its inspector",
    )
    await wait_for(lambda: desktop.keyboard_ready(inspector), "inspector keyboard input")
    return inspector


async def close_inspector(desktop: CompareDesktop, window: int, inspector: int) -> None:
    desktop.keys(inspector, (VK_ESCAPE,))
    await wait_for(lambda: desktop.window(MESSAGES_EN["inspect_exchange"]) is None, "inspector to close by Escape")
    await wait_for(lambda: desktop.keyboard_ready(window), "keyboard input to return to the desktop")


async def verify_selected_history(desktop: CompareDesktop, window: int, summary: str) -> None:
    inspector = await open_selected_inspector(desktop, window)
    desktop.keys(inspector, (VK_TAB,), *COPY_TEXT)
    await wait_for(lambda: desktop.copied_text() == summary, "the selected exchange summary")
    await close_inspector(desktop, window, inspector)


async def exercise_base64(desktop: CompareDesktop, window: int, fixture_name: str, exchange_id: int) -> None:
    find_exchange(desktop, window, "encoded")
    inspector = await open_selected_inspector(desktop, window)
    desktop.keys(inspector, (VK_CONTROL, VK_TAB))
    await verify_tabbed_copy(
        desktop, inspector, lambda copied: copied == f"{MESSAGES_EN['status']} 200", "Base64 response summary",
    )
    # Reversing from the response summary reaches the notebook, Close, and Base64 in that order.
    reverse_tab = (VK_SHIFT, VK_TAB)
    desktop.keys(inspector, reverse_tab, reverse_tab, reverse_tab, (VK_SPACE,))
    title = MESSAGES_EN["base64_title"]
    transform = await wait_for(lambda: desktop.window(title), "the installed Base64 transform")
    await wait_for(lambda: desktop.keyboard_ready(transform), "Base64 keyboard input")
    source = MESSAGES_EN["base64_source"].format(
        id=str(exchange_id), direction=MESSAGES_EN["response"], project=fixture_name,
    )
    await verify_tabbed_copy(
        desktop, transform, lambda copied: copied == source, "Base64 response source", tab=reverse_tab,
    )
    await verify_tabbed_copy(
        desktop, transform, lambda copied: copied.splitlines() == [BASE64_PAYLOAD.decode("ascii")],
        "literal Base64 recorded response",
    )
    # Start at the verified body preview and recheck window ownership on every key gesture.
    desktop.keys(transform, (VK_TAB,))  # Encode
    desktop.keys(transform, (VK_TAB,))  # Decode
    desktop.keys(transform, (VK_SPACE,))
    await verify_tabbed_copy(
        desktop, transform, lambda copied: copied.splitlines() == [BASE64_DECODED], "literal Base64 decoded response",
    )

    desktop.keys(transform, (VK_ESCAPE,))
    await wait_for(lambda: desktop.window(title) is None, "Base64 to close by Escape")
    await wait_for(lambda: desktop.keyboard_ready(inspector), "keyboard input to return to the inspector")
    desktop.keys(inspector, (VK_SPACE,))
    transform = await wait_for(lambda: desktop.window(title), "the restored Base64 button to reopen the transform")
    await wait_for(lambda: desktop.keyboard_ready(transform), "reopened Base64 keyboard input")
    desktop.keys(transform, (VK_ESCAPE,))
    await wait_for(lambda: desktop.window(title) is None, "the reopened Base64 transform to close")
    await wait_for(lambda: desktop.keyboard_ready(inspector), "keyboard input to return to the inspector")
    await close_inspector(desktop, window, inspector)
    await verify_selected_history(desktop, window, f"POST {BASE64_URL}")
    print("The installed Base64 transform restored both inspector and history focus.", flush=True)


async def exercise_installed_tools(desktop: CompareDesktop, fixture_name: str, exchange_id: int) -> None:
    window = await wait_for(lambda: desktop.window("WireSift"), "the installed WireSift window")
    desktop.user.SetForegroundWindow(window)
    await wait_for(lambda: desktop.keyboard_ready(window), "installed history keyboard input")
    await exercise_comparison(desktop, window)
    await exercise_base64(desktop, window, fixture_name, exchange_id)
    desktop.keys(window, (VK_CONTROL, ord("W")))


def add_base64_fixture(fixture: Path) -> int:
    with closing(Project(fixture, create=False)) as project:
        return project.append(Exchange(
            3, 0, "POST", BASE64_URL, 200, (), (),
            b"", BASE64_PAYLOAD, 0, len(BASE64_PAYLOAD),
        ))


def verify_installed(launcher: Path, directory: Path) -> None:
    fixture = directory / "Synthetic comparison.wiresift"
    write_fixture(fixture)
    exchange_id = add_base64_fixture(fixture)
    original = fixture.read_bytes()
    profile = directory / "profile"
    preferences = profile / "WireSift" / "preferences.json"
    preferences.parent.mkdir(parents=True)
    preferences.write_text('{"language":"en"}\n', encoding="utf-8")
    environment = {key: value for key, value in os.environ.items() if key not in {"PYTHONHOME", "PYTHONPATH"}}
    environment["LOCALAPPDATA"] = str(profile)

    with subprocess.Popen([launcher, fixture], cwd=directory, env=environment) as process:
        try:
            exercise = exercise_installed_tools(CompareDesktop(process), fixture.name, exchange_id)
            asyncio.run(asyncio.wait_for(exercise, timeout=45))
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
    print("The installed Windows desktop compared two exchanges, decoded a response, and closed with the project unchanged.")


if __name__ == "__main__":
    main()
