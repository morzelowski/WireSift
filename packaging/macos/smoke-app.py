"""Check that the bundled executable owns a normal on-screen window on macOS."""

import ctypes as c
from pathlib import Path
import subprocess
import sys
import time


frameworks = "/System/Library/Frameworks"
core = c.CDLL(f"{frameworks}/CoreFoundation.framework/CoreFoundation")
graphics = c.CDLL(f"{frameworks}/CoreGraphics.framework/CoreGraphics")


def signature(function, result, *arguments):
    function.restype = result
    function.argtypes = arguments
    return function


pointer = c.c_void_p
array_count = signature(core.CFArrayGetCount, c.c_long, pointer)
array_value = signature(core.CFArrayGetValueAtIndex, pointer, pointer, c.c_long)
dictionary_value = signature(core.CFDictionaryGetValue, pointer, pointer, pointer)
number_value = signature(core.CFNumberGetValue, c.c_bool, pointer, c.c_long, pointer)
release = signature(core.CFRelease, None, pointer)
list_windows = signature(graphics.CGWindowListCopyWindowInfo, pointer, c.c_uint32, c.c_uint32)
owner_pid = pointer.in_dll(graphics, "kCGWindowOwnerPID")
window_layer = pointer.in_dll(graphics, "kCGWindowLayer")


def read_int(window, key):
    value = dictionary_value(window, key)
    number = c.c_int32()
    if value and number_value(value, 3, c.byref(number)):
        return number.value
    return None


def owns_window(pid):
    # kCGWindowListOptionOnScreenOnly and kCGWindowListExcludeDesktopElements.
    windows = list_windows(1 | 16, 0)
    if not windows:
        raise RuntimeError("The runner has no accessible macOS GUI session.")
    try:
        for index in range(array_count(windows)):
            window = array_value(windows, index)
            if read_int(window, owner_pid) == pid and read_int(window, window_layer) == 0:
                return True
        return False
    finally:
        release(windows)


def main(app):
    executable = app / "Contents" / "MacOS" / "WireSift"
    process = subprocess.Popen([executable], stdin=subprocess.DEVNULL, cwd=app.parent)
    try:
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            if process.poll() is not None:
                raise RuntimeError(f"{app} exited with code {process.returncode} before showing a window.")
            if owns_window(process.pid):
                print(f"Verified native WireSift window from {app}")
                return
            time.sleep(0.1)
        raise TimeoutError(f"{app} did not show a window within 15 seconds.")
    finally:
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=3)


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve())
