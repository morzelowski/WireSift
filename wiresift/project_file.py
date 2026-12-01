"""Publish a sealed project from a private file on the same filesystem."""

import errno
import os
from contextlib import suppress
from pathlib import Path


class ProjectPublishDurabilityError(OSError):
    """The project was published, but its directory sync failed."""


def require_unused_project_path(path: Path) -> None:
    for suffix in ("", "-journal", "-wal", "-shm"):
        try:
            path.with_name(path.name + suffix).lstat()
        except FileNotFoundError:
            continue
        raise FileExistsError(errno.EEXIST, "The project destination is already in use", path)


def publish_project(source: Path, destination: Path) -> None:
    """Publish without replacing an existing file, directory, or symbolic link."""
    if os.name == "nt":
        # A write-through move on the same volume fails if the destination already exists.
        import ctypes
        from ctypes import wintypes

        move = ctypes.WinDLL("kernel32", use_last_error=True).MoveFileExW
        move.argtypes = (wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD)
        move.restype = wintypes.BOOL
        movefile_write_through = 0x8
        if not move(str(source), str(destination), movefile_write_through):
            raise ctypes.WinError(ctypes.get_last_error())
        return

    directory = os.open(destination.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.link(source, destination.name, dst_dir_fd=directory)
        try:
            os.fsync(directory)
        except OSError:
            raise ProjectPublishDurabilityError("Could not confirm durability of the published project") from None
    finally:
        # Preserve the result of the explicit directory sync.
        with suppress(OSError):
            os.close(directory)
