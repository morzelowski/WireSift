#!/usr/bin/env python3
"""Prepare pinned Chromium payloads and notices for the desktop packagers."""

import argparse
from contextlib import contextmanager
from dataclasses import dataclass
import hashlib
from pathlib import Path
import shutil
import struct
import subprocess
import tarfile
from tempfile import TemporaryDirectory
from urllib.request import urlopen
import zipfile


@dataclass(frozen=True)
class Target:
    repository: str
    release: str
    archive: str
    sha256: str
    source: str
    credits_id: int
    credits_sha256: str

    @property
    def release_url(self) -> str:
        return f"https://github.com/ungoogled-software/{self.repository}/releases"

    @property
    def archive_url(self) -> str:
        return f"{self.release_url}/download/{self.release}/{self.archive}"


TARGETS = {
    "macos-arm64": Target(
        "ungoogled-chromium-macos", "157.0.8103.78-1.1", "ungoogled-chromium_157.0.8103.78-1.1_arm64-macos.dmg",
        "bdfe0ee51e47b7ff49c94778c6d9adb08a626dfbd6089570bbbb455410f1a41a", "4b3d0dabb8250b6f152d2d85d79e7706e309d087",
        41071, "611fceda8bbd49332a4b471faeb0a7605fbcad05bb76bcb1d118efed0a4adde6",
    ),
    "windows-x64": Target(
        "ungoogled-chromium-windows", "158.0.8127.88-1.1", "ungoogled-chromium_158.0.8127.88-1.1_windows_x64.zip",
        "655e039901f3efe9e8b6308397ab9f528ae86617bce844125626d24b82494633", "158.0.8127.88",
        41091, "35063fb29298aecfbbf6ce3f063aee06561831cb7be8c96fb42ee09cfc89ab97",
    ),
    "linux-amd64": Target(
        "ungoogled-chromium-portablelinux", "158.0.8127.88-1", "ungoogled-chromium-158.0.8127.88-1-x86_64_linux.tar.xz",
        "96e14c5b5d89fb64730b7d1a42f5df7c9c1f5f863661a97c5db3a84c6d1c4dc6", "158.0.8127.88",
        41091, "ed292374512f3222b94110232ecb793ca0fb2efb4928168783781626fbabc80b",
    ),
}
LICENSE_SHA256 = "368cca1106be99d39ecd32a38d8305585d802a475effb66380b91ffc9bcf709b"
ARCHIVE_LIMIT = 512 * 1024 * 1024
RESOURCE_LIMIT = 64 * 1024 * 1024


def copy_input(source, destination: Path, limit: int, expected: str) -> None:
    checksum = hashlib.sha256()
    total = 0
    with destination.open("xb") as output:
        while chunk := source.read(1024 * 1024):
            total += len(chunk)
            if total > limit:
                raise ValueError(f"{destination.name} exceeds its download limit.")
            checksum.update(chunk)
            output.write(chunk)
    if checksum.hexdigest() != expected:
        raise ValueError(f"{destination.name} does not match the pinned SHA-256.")


def fetch(url: str, supplied: Path | None, destination: Path, limit: int, expected: str) -> None:
    with supplied.open("rb") if supplied else urlopen(url, timeout=60) as source:
        copy_input(source, destination, limit, expected)


@contextmanager
def mounted_disk(image: Path, mount: Path):
    mount.mkdir()
    subprocess.run(["hdiutil", "attach", "-readonly", "-nobrowse", "-mountpoint", mount, image], check=True)
    try:
        yield mount
    finally:
        subprocess.run(["hdiutil", "detach", mount], check=True)


def resources(target: Target, archive: Path, output: Path, scratch: Path) -> bytes:
    if archive.suffix == ".dmg":
        framework = "Contents/Frameworks/Chromium Framework.framework/Resources/resources.pak"
        with mounted_disk(archive, scratch / "mount") as mount:
            [app] = mount.glob("*.app")
            subprocess.run(["ditto", app, output / "Chromium.app"], check=True)
            with (app / framework).open("rb") as packed:
                return packed.read(RESOURCE_LIMIT + 1)
    member = target.archive.removesuffix(".zip").removesuffix(".tar.xz") + "/resources.pak"
    if archive.suffix == ".zip":
        with zipfile.ZipFile(archive) as source, source.open(member) as packed:
            return packed.read(RESOURCE_LIMIT + 1)
    with tarfile.open(archive, mode="r:xz") as source:
        packed = source.extractfile(member)
        if packed is None:
            raise ValueError("The Chromium archive does not contain its resource pack.")
        with packed:
            return packed.read(RESOURCE_LIMIT + 1)


def credits_from_pack(data: bytes, target: Target) -> bytes:
    # Chromium DataPack v5 has a 12-byte header and an index of uint16 IDs and uint32 offsets.
    version, _, count, _ = struct.unpack_from("<IBxxxHH", data)
    if version != 5 or len(data) > RESOURCE_LIMIT or 12 + (count + 1) * 6 > len(data):
        raise ValueError("Invalid Chromium resource pack.")
    for index in range(count):
        resource, start = struct.unpack_from("<HI", data, 12 + index * 6)
        if resource == target.credits_id:
            _, end = struct.unpack_from("<HI", data, 12 + (index + 1) * 6)
            if not (12 + (count + 1) * 6 <= start < end <= len(data)):
                raise ValueError("Invalid Chromium credits offsets.")
            compressed = data[start:end]
            break
    else:
        raise ValueError("Missing Chromium credits in the resource pack.")
    if not compressed.startswith(b"\x1e\x9b") or not 1 <= int.from_bytes(compressed[2:8], "little") <= 12 * 1024 * 1024:
        raise ValueError("Invalid Chromium Brotli resource header.")
    try:
        import brotli
    except ImportError as error:
        raise ValueError("Install the Brotli build dependency to read Chromium's notices.") from error
    credits = brotli.decompress(compressed[8:])
    if hashlib.sha256(credits).hexdigest() != target.credits_sha256:
        raise ValueError("The extracted Chromium notices do not match the pinned payload.")
    return credits


def prepare(target: Target, output: Path, local_archive: Path | None, local_license: Path | None) -> None:
    with TemporaryDirectory(prefix="wiresift-chromium-") as temporary:
        scratch = Path(temporary)
        archive = scratch / target.archive
        fetch(target.archive_url, local_archive, archive, ARCHIVE_LIMIT, target.sha256)
        license_file = scratch / "LICENSE.txt"
        license_url = f"https://raw.githubusercontent.com/chromium/chromium/{target.source}/LICENSE"
        fetch(license_url, local_license, license_file, 64 * 1024, LICENSE_SHA256)
        output.mkdir(parents=True, exist_ok=False)
        credits = credits_from_pack(resources(target, archive, output, scratch), target)
        (output / "Credits.html").write_bytes(credits)
        shutil.copyfile(license_file, output / license_file.name)
        if archive.suffix != ".dmg":
            shutil.copyfile(archive, output / target.archive)
        (output / "SHA256.txt").write_text(f"{target.sha256}\n", encoding="ascii")
        (output / "Provenance.txt").write_text(
            f"Release: {target.release_url}/tag/{target.release}\n"
            f"Archive: {target.archive}\nSHA-256: {target.sha256}\n"
            f"Chromium source: {target.source}\nCredits SHA-256: {target.credits_sha256}\n", encoding="utf-8",
        )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", choices=TARGETS)
    parser.add_argument("output", type=Path)
    parser.add_argument("--archive", type=Path, help="Use a downloaded copy of the exact pinned archive")
    parser.add_argument("--license", type=Path, help="Use a downloaded copy of the exact pinned license")
    args = parser.parse_args()
    try:
        prepare(TARGETS[args.target], args.output, args.archive, args.license)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        parser.exit(1, f"Chromium preparation failed: {error}\n")
