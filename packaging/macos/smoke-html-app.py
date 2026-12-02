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
from wiresift.model import Annotation, Exchange
from wiresift.project import Project


def launch(
    app: Path, project: Path, error: str | None = None, *, passphrase: str | None = None, mode: str = "--self-test",
) -> None:
    with (app / "Contents/Info.plist").open("rb") as stream:
        name = plistlib.load(stream)["CFBundleExecutable"]
    launcher = app / "Contents/MacOS" / name
    arguments = [launcher, mode, project]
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
        note = Annotation("  Synthetic note żółć 🧪\n<review> & details  ", True)
        for suffix, password in ((".wiresift", None), (".wiresiftx", passphrase)):
            path = folder / f"Inventory review żółć{suffix}"
            with closing(Project(path, password=password)) as project:
                project.append(selection)
                annotated_id = project.append(fixture)
            before = path.read_bytes()
            if password is not None and (before.startswith(b"SQLite format 3\0") or response in before):
                raise RuntimeError("The encrypted fixture contains plaintext project data")
            original = set(folder.iterdir())
            if password is not None:
                launch(app, path, "unlock_failed", passphrase=password.strip())
            launch(app, path, passphrase=password)
            if path.read_bytes() != before or set(folder.iterdir()) != original:
                raise RuntimeError("The HTML workspace changed the synthetic project")

            launch(app, path, passphrase=password, mode="--self-test-annotation")
            with closing(Project(path, create=False, read_only=True, password=password)) as project:
                if project.annotation(annotated_id) != note or not project.history("")[0].bookmarked:
                    raise RuntimeError("The saved annotation did not survive re-open")
            encrypted_data = path.read_bytes() if password is not None else b""
            if set(folder.iterdir()) != original or note.note.encode("utf-8") in encrypted_data:
                raise RuntimeError("Annotation save left unexpected files or plaintext")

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

        created = folder / "New inventory żółć.wiresift"
        previous_files = set(folder.iterdir())
        launch(app, created, mode="--self-test-create")
        files_after_create = set(folder.iterdir())
        new_files = files_after_create - previous_files
        # macOS can return a decomposed spelling of the name in directory listings.
        if not (previous_files <= files_after_create and len(new_files) == 1 and new_files.pop().samefile(created)):
            raise RuntimeError("Project creation left unexpected files")
        before = created.read_bytes()
        launch(app, created, "project_exists", mode="--self-test-create")
        if created.read_bytes() != before or set(folder.iterdir()) != files_after_create:
            raise RuntimeError("A duplicate name changed the existing project")

        with closing(Project(created, create=False)) as writer:
            if writer.history(""):
                raise RuntimeError("The newly created project history is not empty")
            writer.append(selection)
            writer.append(fixture)
        launch(app, created)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("Usage: python3 smoke-html-app.py WIRESIFT_APP")
    main(Path(sys.argv[1]).resolve())
