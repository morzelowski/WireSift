"""Verify the packaged AppKit and WKWebView workspace using a disposable project."""

import plistlib
from contextlib import closing
from dataclasses import replace
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from wiresift.model import Exchange
from wiresift.project import Project


def launch(app: Path, project: Path, error: str | None = None) -> None:
    with (app / "Contents/Info.plist").open("rb") as stream:
        name = plistlib.load(stream)["CFBundleExecutable"]
    launcher = app / "Contents/MacOS" / name
    arguments = [launcher, "--self-test", project]
    if error is not None:
        arguments.extend(("--expect-error", error))
    subprocess.run(arguments, cwd=launcher.parent, check=True, timeout=32)


def main(app: Path) -> None:
    with TemporaryDirectory(prefix="wiresift-html-smoke-") as temporary:
        path = Path(temporary).resolve() / "Inventory review żółć.wiresift"
        response = b'{"fixture":"inventory"}'
        fixture = Exchange(
            1, 2, "GET", "http://127.0.0.1/inventory?synthetic-query-marker=1", 200, (("Accept", "application/json"),),
            (("Content-Type", "application/json"),), b"", response, 0, len(response),
        )
        with closing(Project(path)) as project:
            alternate = b'{"fixture":"alternate"}'
            project.append(replace(fixture, url="https://assets.test/catalog", response_preview=alternate,
                                   response_bytes=len(alternate)))
            project.append(fixture)
        before = path.read_bytes()
        original = set(path.parent.iterdir())
        launch(app, path)
        if path.read_bytes() != before or set(path.parent.iterdir()) != original:
            raise RuntimeError("The HTML workspace changed the synthetic project")

        with closing(Project(path, create=False)) as writer:
            writer.append(fixture)
            active = {item.name: item.read_bytes() for item in path.parent.iterdir()}
            launch(app, path, "project_busy")
            if {item.name: item.read_bytes() for item in path.parent.iterdir()} != active:
                raise RuntimeError("The HTML workspace changed files for the active project")

        missing = path.with_name("unavailable.wiresift")
        launch(app, missing, "unsupported_project")
        if missing.exists():
            raise RuntimeError("The HTML workspace created a missing project")

        protected = path.with_suffix(".wiresiftx")
        protected.write_bytes(b"Synthetic encrypted-format selection")
        launch(app, protected, "encrypted_project")
        if protected.read_bytes() != b"Synthetic encrypted-format selection":
            raise RuntimeError("The HTML workspace changed an unsupported selection")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("Usage: python3 smoke-html-app.py WIRESIFT_APP")
    main(Path(sys.argv[1]).resolve())
