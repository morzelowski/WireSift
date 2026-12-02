"""Use the packaged WinForms consent window for read-only MCP."""

import ctypes
import os
from pathlib import Path
import stat
import sys

from .mcp_consent_pipe import run_stdio


_FILE_ID_INFO = 18


class _FileIdentity(ctypes.Structure):
    _fields_ = (
        ("volume", ctypes.c_uint64),
        ("file_low", ctypes.c_uint64),
        ("file_high", ctypes.c_uint64),
    )


def _identify_project(path):
    # The WinForms picker normalizes the open handle to a local DOS path.
    # Its original handle stays open through approval, so the file ID cannot
    # be reused while the helper verifies this path before and after SQLite.
    if str(path).startswith("\\\\"):
        raise OSError("A local project file is required")
    from ctypes import wintypes
    import msvcrt

    read_identity = ctypes.WinDLL("kernel32", use_last_error=True).GetFileInformationByHandleEx
    read_identity.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
    read_identity.restype = wintypes.BOOL
    identity = _FileIdentity()
    with path.open("rb") as project:
        if not stat.S_ISREG(os.fstat(project.fileno()).st_mode):
            raise OSError("A regular project file is required")
        handle = msvcrt.get_osfhandle(project.fileno())
        if not read_identity(handle, _FILE_ID_INFO, ctypes.byref(identity), ctypes.sizeof(identity)):
            raise ctypes.WinError(ctypes.get_last_error())
    if not identity.file_low and not identity.file_high:
        raise OSError("The project file does not have a supported file ID")
    return [str(identity.volume), f"{identity.file_low:016x}{identity.file_high:016x}"]


def main() -> None:
    if os.name != "nt" or sys.argv[1:] != ["--mcp-stdio"] or not getattr(sys, "frozen", False):
        raise SystemExit(2)
    executable = Path(sys.executable).absolute()
    if executable.name.casefold() != "wiresiftproject.exe" or executable.parent.name.casefold() != "runtime":
        raise SystemExit(2)
    launcher = executable.parents[1] / "WireSiftHtml.exe"
    raise SystemExit(run_stdio((str(launcher), "--mcp-native-approval"), _identify_project))
