"""Stage a checksum-pinned Chromium archive into the Linux Debian package."""

import argparse
import hashlib
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import sys
import tarfile
from tempfile import TemporaryDirectory
from typing import BinaryIO
import zipfile


_MAX_FILES = 50_000
_MAX_BYTES = 2 * 1024**3
_ELF_ARCH = {62: "amd64", 183: "arm64"}


def archive_path(root: Path, name: str) -> Path:
    components = PurePosixPath(name)
    if components.is_absolute() or ".." in components.parts or "\\" in name:
        raise ValueError(f"Chromium archive contains an unsafe path: {name!r}")
    return root.joinpath(*components.parts)


def extract_archive(archive: BinaryIO, root: Path) -> None:
    if zipfile.is_zipfile(archive):
        archive.seek(0)
        with zipfile.ZipFile(archive) as source:
            entries = source.infolist()
            if len(entries) > _MAX_FILES or sum(entry.file_size for entry in entries) > _MAX_BYTES:
                raise ValueError("Chromium archive exceeds the extraction bounds.")
            for entry in entries:
                path = archive_path(root, entry.filename)
                mode = entry.external_attr >> 16
                if stat.S_IFMT(mode) not in (0, stat.S_IFREG, stat.S_IFDIR):
                    raise ValueError("Chromium archive entries must be regular files or directories.")
                if entry.is_dir():
                    path.mkdir(parents=True, exist_ok=True)
                    continue
                path.parent.mkdir(parents=True, exist_ok=True)
                with source.open(entry) as stored, path.open("xb") as output:
                    shutil.copyfileobj(stored, output)
                path.chmod(0o755 if mode & 0o111 else 0o644)
        return

    archive.seek(0)
    with tarfile.open(fileobj=archive, mode="r|*") as source:
        total_size = 0
        for count, entry in enumerate(source, 1):
            total_size += entry.size
            if count > _MAX_FILES or total_size > _MAX_BYTES:
                raise ValueError("Chromium archive exceeds the extraction bounds.")
            path = archive_path(root, entry.name)
            if entry.isdir():
                path.mkdir(parents=True, exist_ok=True)
            elif entry.isfile():
                path.parent.mkdir(parents=True, exist_ok=True)
                with source.extractfile(entry) as stored, path.open("xb") as output:
                    shutil.copyfileobj(stored, output)
                path.chmod(0o755 if entry.mode & 0o111 else 0o644)
            else:
                raise ValueError("Chromium archive entries must be regular files or directories.")


def chromium_root(root: Path) -> tuple[Path, Path, str]:
    candidates = [
        binary for name in ("chrome", "chromium") for binary in root.rglob(name)
        if (binary.is_file() and (binary.parent / "resources.pak").is_file()
            and (binary.parent / "icudtl.dat").is_file() and (binary.parent / "locales").is_dir())
    ]
    if len(candidates) != 1:
        raise ValueError("Expected one Chromium payload with its executable, resource files and locales.")
    binary = candidates[0]
    with binary.open("rb") as source:
        header = source.read(20)
    platform = _ELF_ARCH.get(int.from_bytes(header[18:20], "little")) if header[:6] == b"\x7fELF\x02\x01" else None
    if platform is None:
        raise ValueError("The Chromium payload must use an amd64 or arm64 Linux ELF executable.")
    return binary.parent, binary, platform


def embed(archive: Path, expected_digest: str, license_file: Path, credits: Path, destination: Path) -> str:
    if not re.fullmatch(r"[0-9a-f]{64}", expected_digest):
        raise ValueError("Supply the publisher's lowercase SHA-256 digest for the Chromium archive.")
    license_content = license_file.read_bytes()
    credit_content = credits.read_bytes()
    if (not license_content or len(credit_content) < 4096
            or b"this is sample credits page" in credit_content.lower()):
        raise ValueError("Supply the Chromium license and full third-party credits from that build.")

    with TemporaryDirectory(prefix="wiresift-chromium-") as temporary, archive.open("rb") as verified:
        if hashlib.file_digest(verified, "sha256").hexdigest() != expected_digest:
            raise ValueError("The Chromium archive does not match the supplied SHA-256 digest.")
        root = Path(temporary)
        verified.seek(0)
        extract_archive(verified, root)
        payload, binary, platform = chromium_root(root)
        if binary.name != "chrome":
            binary.rename(payload / "chrome")
        (payload / "chrome").chmod(0o755)
        (payload / "chromedriver").unlink(missing_ok=True)
        shutil.copytree(payload, destination / "usr/lib/wiresift-html/chromium")
        (destination / "usr/lib/wiresift-html/chromium").chmod(0o755)

    notices = destination / "usr/share/doc/wiresift-html/chromium"
    notices.mkdir(parents=True, exist_ok=True)
    (notices / "LICENSE.txt").write_bytes(license_content)
    (notices / "Credits.html").write_bytes(credit_content)
    (notices / "Build.txt").write_text(f"Source archive SHA-256: {expected_digest}\n", encoding="ascii")
    return platform


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("sha256")
    parser.add_argument("license", type=Path)
    parser.add_argument("credits", type=Path)
    parser.add_argument("destination", type=Path)
    arguments = parser.parse_args()
    try:
        print(embed(arguments.archive, arguments.sha256, arguments.license, arguments.credits, arguments.destination))
    except (OSError, ValueError, tarfile.TarError, zipfile.BadZipFile) as error:
        sys.exit(f"Could not embed Chromium: {error}")


if __name__ == "__main__":
    main()
