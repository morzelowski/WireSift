"""Stage or verify the pinned portable Chromium payload for the Windows installer."""

import argparse
import hashlib
import json
from pathlib import Path
import shutil
import stat
import struct
from tempfile import TemporaryDirectory
from zipfile import ZipFile


VERSION = "158.0.8127.88-1.1"
ARCHIVE_ROOT = f"ungoogled-chromium_{VERSION}_windows_x64"
ARCHIVE_SHA256 = "655e039901f3efe9e8b6308397ab9f528ae86617bce844125626d24b82494633"
NOTICE_HASHES = {
    "LICENSE.txt": "368cca1106be99d39ecd32a38d8305585d802a475effb66380b91ffc9bcf709b",
    "Credits.html": "35063fb29298aecfbbf6ce3f063aee06561831cb7be8c96fb42ee09cfc89ab97",
}
NOTICES = Path("licenses", "Chromium")
MANIFEST = NOTICES / "Payload.json"


def sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def verify_pe_x64(path):
    """Check the DOS header, PE signature and architecture of packaged native code."""
    with path.open("rb") as stream:
        header = stream.read(64)
        if len(header) != 64 or not header.startswith(b"MZ"):
            raise ValueError(f"Invalid PE executable: {path.name}")
        stream.seek(struct.unpack_from("<I", header, 60)[0])
        header = stream.read(6)
        if header != b"PE\0\0\x64\x86":
            raise ValueError(f"Expected a Windows x64 executable: {path.name}")


def extract_browser(archive, destination):
    seen = set()
    with ZipFile(archive) as source:
        for entry in source.infolist():
            components = entry.filename.rstrip("/").split("/")
            if (components[0] != ARCHIVE_ROOT or any(part in ("", ".", "..") for part in components)
                    or "\\" in entry.filename or ":" in entry.filename
                    or stat.S_ISLNK(entry.external_attr >> 16)):
                raise ValueError("The Chromium archive has an unexpected layout.")
            if entry.is_dir():
                continue
            relative = "/".join(components[1:])
            if not relative or relative.casefold() in seen:
                raise ValueError("The Chromium archive contains duplicate or misplaced files.")
            seen.add(relative.casefold())
            target = destination.joinpath(*components[1:])
            target.parent.mkdir(parents=True, exist_ok=True)
            with source.open(entry) as stream, target.open("xb") as output:
                shutil.copyfileobj(stream, output)
    for executable in ("chrome.exe", "chrome.dll", "chrome_elf.dll"):
        verify_pe_x64(destination / executable)
    for resource in ("resources.pak", "icudtl.dat", "locales/en-US.pak"):
        if (destination / resource).stat().st_size == 0:
            raise ValueError(f"Missing Chromium resource: {resource}")


def describe(root):
    files = {}
    for folder in (root / "Chromium", root / NOTICES):
        if not folder.is_dir() or folder.is_symlink() or folder.is_junction():
            raise ValueError("The Chromium payload directory is missing or redirected.")
        for path in sorted(folder.rglob("*")):
            if path.is_symlink() or path.is_junction():
                raise ValueError("The Chromium payload contains a redirected path.")
            if path.is_file() and path != root / MANIFEST:
                files[path.relative_to(root).as_posix()] = sha256(path)
    for notice, expected in NOTICE_HASHES.items():
        if files.get((NOTICES / notice).as_posix()) != expected:
            raise ValueError(f"The Chromium {notice} does not match the pinned build.")
    return {"version": VERSION, "archiveSha256": ARCHIVE_SHA256, "files": files}


def stage(archive, license_path, credits_path, destination):
    notices = {"LICENSE.txt": license_path, "Credits.html": credits_path}
    browser = destination / "Chromium"
    notice_folder = destination / NOTICES
    if any(path.exists() or path.is_symlink() for path in (browser, notice_folder)):
        raise ValueError("The output already contains a Chromium payload or its notices.")
    with TemporaryDirectory(prefix="chromium-stage-", dir=destination) as folder:
        temporary = Path(folder)
        candidate = temporary / "browser.zip"
        shutil.copyfile(archive, candidate)
        if sha256(candidate) != ARCHIVE_SHA256:
            raise ValueError("The Chromium archive does not match the pinned publisher SHA-256.")
        (temporary / NOTICES).mkdir(parents=True)
        for name, path in notices.items():
            candidate_notice = temporary / NOTICES / name
            shutil.copyfile(path, candidate_notice)
            if sha256(candidate_notice) != NOTICE_HASHES[name]:
                raise ValueError(f"The Chromium {name} does not match the pinned build.")
        extract_browser(candidate, temporary / "Chromium")
        (temporary / MANIFEST).write_text(json.dumps(describe(temporary), indent=2) + "\n", encoding="utf-8")
        notice_folder.parent.mkdir(parents=True, exist_ok=True)
        (temporary / NOTICES).rename(notice_folder)
        (temporary / "Chromium").rename(browser)


def verify(destination):
    with (destination / MANIFEST).open(encoding="utf-8") as stream:
        expected = json.load(stream)
    if expected != describe(destination):
        raise ValueError("The installed Chromium files differ from the verified payload.")
    verify_pe_x64(destination / "Chromium" / "chrome.exe")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_subparsers(dest="action", required=True)
    prepare = actions.add_parser("stage")
    for name in ("archive", "license", "credits", "destination"):
        prepare.add_argument(name, type=Path)
    actions.add_parser("verify").add_argument("destination", type=Path)
    arguments = parser.parse_args()
    try:
        if arguments.action == "stage":
            stage(arguments.archive, arguments.license, arguments.credits, arguments.destination)
        else:
            verify(arguments.destination)
    except (OSError, ValueError) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
