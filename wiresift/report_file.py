"""Publish a small report from a private file in the destination directory."""

import os
from pathlib import Path
from tempfile import NamedTemporaryFile


def write_report(destination: Path, contents: str, *, replace_existing: bool = False) -> None:
    stream = NamedTemporaryFile(
        mode="w", encoding="utf-8", newline="\n", dir=destination.parent, prefix=".wiresift-report-", delete=False,
    )
    temporary = Path(stream.name)
    try:
        with stream:
            stream.write(contents)
            stream.flush()
            os.fsync(stream.fileno())
        if replace_existing:
            temporary.replace(destination)
        elif os.name == "nt":
            # Windows rename fails when the destination already exists.
            temporary.rename(destination)
        else:
            os.link(temporary, destination)
    finally:
        temporary.unlink(missing_ok=True)
