"""Publish a small report from a private file in the destination directory."""

import os
from pathlib import Path
from tempfile import NamedTemporaryFile


class ReportPublicationUnconfirmed(OSError):
    """The report was published before its staging entry could be removed."""


def write_report(destination: Path, contents: str, *, replace_existing: bool = False) -> None:
    stream = NamedTemporaryFile(
        mode="w", encoding="utf-8", newline="\n", dir=destination.parent, prefix=".wiresift-report-", delete=False,
    )
    temporary = Path(stream.name)
    published = False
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
        published = True
    finally:
        try:
            temporary.unlink(missing_ok=True)
        except OSError as error:
            if published:
                raise ReportPublicationUnconfirmed("The temporary report entry could not be removed") from error
            raise
