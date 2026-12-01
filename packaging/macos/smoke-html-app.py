"""Verify the packaged AppKit and WKWebView workspace using a disposable project."""

import plistlib
from contextlib import closing
from dataclasses import replace
from pathlib import Path
from secrets import token_urlsafe
import subprocess
import sys
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from wiresift.model import Exchange
from wiresift.project import Project


def launch(app: Path, project: Path, error: str | None = None, *, passphrase: str | None = None) -> None:
    with (app / "Contents/Info.plist").open("rb") as stream:
        name = plistlib.load(stream)["CFBundleExecutable"]
    launcher = app / "Contents/MacOS" / name
    arguments = [launcher, "--self-test", project]
    if error is not None:
        arguments.extend(("--expect-error", error))
    if passphrase is not None:
        arguments.append("--passphrase-stdin")
    subprocess.run(arguments, input=None if passphrase is None else passphrase.encode("utf-8"),
                   cwd=launcher.parent, check=True, timeout=32)


def main(app: Path) -> None:
    with TemporaryDirectory(prefix="wiresift-html-smoke-") as temporary:
        folder = Path(temporary).resolve()
        response = b'{"fixture":"inventory"}'
        fixture = Exchange(
            1, 2, "GET", "http://127.0.0.1/inventory?synthetic-query-marker=1", 200, (("Accept", "application/json"),),
            (("Content-Type", "application/json"),), b"", response, 0, len(response),
        )
        alternate = b'{"fixture":"alternate"}'
        selection = replace(fixture, url="https://assets.test/catalog", response_preview=alternate,
                            response_bytes=len(alternate))
        # The encrypted fixture verifies exact Unicode and whitespace using a disposable secret.
        passphrase = f" żółć {token_urlsafe(24)}  "
        for suffix, password in ((".wiresift", None), (".wiresiftx", passphrase)):
            path = folder / f"Inventory review żółć{suffix}"
            with closing(Project(path, password=password)) as project:
                project.append(selection)
                project.append(fixture)
            before = path.read_bytes()
            if password is not None and (before.startswith(b"SQLite format 3\0") or response in before):
                raise RuntimeError("The encrypted fixture contains plaintext project data")
            original = set(folder.iterdir())
            if password is not None:
                launch(app, path, "unlock_failed", passphrase=password.strip())
            launch(app, path, passphrase=password)
            if path.read_bytes() != before or set(folder.iterdir()) != original:
                raise RuntimeError("The HTML workspace changed the synthetic project")

            with closing(Project(path, create=False, password=password)) as writer:
                writer.append(fixture)
                active = {item.name: item.read_bytes() for item in folder.iterdir()}
                launch(app, path, "project_busy", passphrase=password)
                if {item.name: item.read_bytes() for item in folder.iterdir()} != active:
                    raise RuntimeError("The HTML workspace changed files for the active project")

        missing = folder / "unavailable.wiresift"
        launch(app, missing, "unsupported_project")
        if missing.exists():
            raise RuntimeError("The HTML workspace created a missing project")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("Usage: python3 smoke-html-app.py WIRESIFT_APP")
    main(Path(sys.argv[1]).resolve())
