"""Write and reopen a synthetic encrypted copy across operating systems."""

import argparse
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory

from wiresift.model import Annotation, Exchange
from wiresift.project import Project
from wiresift.project_copy import create_encrypted_copy


PASSPHRASE = "WireSift disposable portability fixture — ż"
BODY = b"WireSift synthetic portable response"
EXCHANGE = Exchange(0, 0, "GET", "http://127.0.0.1/portable", 200, (), (), b"", BODY, 0, len(BODY))
ANNOTATION = Annotation("Synthetic portable note — Łódź • ação", True)


def write(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(prefix="wiresift-portability-source-") as temporary:
        source = Path(temporary) / "fixture.wiresift"
        with closing(Project(source)) as project:
            row = project.append(EXCHANGE)
            project.save_annotation(row, ANNOTATION)
        create_encrypted_copy(source, path, source_password=None, destination_password=PASSPHRASE)


def read(path: Path) -> None:
    assert BODY not in path.read_bytes(), "The portable artifact exposed the synthetic body"
    with closing(Project(path, create=False, password=PASSPHRASE)) as project:
        (row,) = project.history("portable", bookmarked_only=True)
        assert project.get(row.id) == EXCHANGE
        assert project.annotation(row.id) == ANNOTATION
    print("The encrypted copy reopened with the same exchange, Unicode note and bookmark.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("write", "read"))
    parser.add_argument("path", type=Path)
    args = parser.parse_args()
    if args.action == "write":
        write(args.path)
    read(args.path)
