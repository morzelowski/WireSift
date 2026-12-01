"""Build and inspect a Windows x64 SQLCipher wheel from digest-pinned source."""

import argparse
import hashlib
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import sysconfig
import tarfile
import tempfile
from urllib.request import urlopen
import venv


ROOT = Path(__file__).resolve().parent
OPENSSL_STEM = "openssl-3.5.9"
BINDING_STEM = "sqlcipher3-0.6.5"
OPENSSL_URL = f"https://github.com/openssl/openssl/releases/download/{OPENSSL_STEM}/{OPENSSL_STEM}.tar.gz"
OPENSSL_HASH = "603f5602e2eef00d77fbd429d34dcd5822bb301757a1bc9cdb24c670f1eb859a"
BINDING_URL = (
    "https://files.pythonhosted.org/packages/8b/89/"
    "6f67a4ea4e837f32b837808665c03b9caca82b3df699c870676b362d6df5/sqlcipher3-0.6.5.tar.gz"
)
BINDING_HASH = "368a77f1bc8f6a5b88a7b0774bcf681dc8127511948727a359223629efd9d634"


def run(*command, cwd=None, env=None) -> None:
    subprocess.run(command, cwd=cwd, env=env, check=True)


def sha256(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def unpack_source(work: Path, stem: str, url: str, expected_hash: str) -> Path:
    archive = work / f"{stem}.tar.gz"
    with urlopen(url, timeout=60) as response, archive.open("wb") as output:
        shutil.copyfileobj(response, output)
    if sha256(archive) != expected_hash:
        raise ValueError(f"Source checksum mismatch for {stem}")
    with tarfile.open(archive, "r:gz") as source:
        source.extractall(work, filter="data")
    return work / stem


def build_openssl(work: Path) -> Path:
    openssl = unpack_source(work, OPENSSL_STEM, OPENSSL_URL, OPENSSL_HASH)
    prefix = work / "openssl-static"
    run(
        "perl", "Configure", "VC-WIN64A", f"--prefix={prefix}", "--libdir=lib",
        "no-shared", "no-module", "no-dso", "no-apps", "no-tests", "no-asm", "no-makedepend", cwd=openssl,
    )
    run("nmake", "build_libs", cwd=openssl)
    run("nmake", "install_dev", cwd=openssl)
    return prefix


def build_cipher(work: Path, openssl: Path) -> tuple[Path, Path, Path]:
    source = unpack_source(work, BINDING_STEM, BINDING_URL, BINDING_HASH)
    manifest = source / "pyproject.toml"
    text = manifest.read_text(encoding="utf-8")
    conan = '    "conan>=2.0",\n'
    if text.count(conan) != 1:
        raise ValueError("The binding build requirements did not match the pinned source")
    manifest.write_text(text.replace(conan, ""), encoding="utf-8")
    shutil.copyfile(ROOT / "setup_native.py", source / "setup.py")

    environment = work / "wheel-builder"
    venv.EnvBuilder(with_pip=True).create(environment)
    python = environment / "Scripts" / "python.exe"
    run(python, "-m", "pip", "install", "--only-binary=:all:", "--require-hashes", "-r", ROOT / "requirements.txt")
    wheels = work / "wheels"
    build_env = {**os.environ, "WIRESIFT_STATIC_OPENSSL": str(openssl), "DISTUTILS_USE_SDK": "1"}
    run(python, "-m", "pip", "wheel", "--no-index", "--no-deps", "--no-build-isolation", "-w", wheels, ".",
        cwd=source, env=build_env)
    (wheel,) = wheels.glob(f"{BINDING_STEM}-cp*-win_amd64.whl")
    check = work / "check"
    run(python, "-m", "pip", "install", "--no-index", "--no-deps", "--target", check, wheel)
    return wheel, check, python


def verify_runtime(python: Path, check: Path, repo: Path):
    (extension,) = (check / "sqlcipher3").glob("_sqlite3*.pyd")
    exports = subprocess.check_output(("dumpbin", "/exports", extension), text=True, errors="replace")
    imports = subprocess.check_output(("dumpbin", "/dependents", extension), text=True, errors="replace")
    print(exports)
    print(imports)
    if "PyInit__sqlite3" not in exports or re.search(r"\b(?:sqlite3_|OPENSSL_|EVP_)[A-Za-z0-9_]+", exports):
        raise ValueError("The native extension exports unexpected SQLite or OpenSSL symbols")
    if re.search(r"(?im)^\s*(?:sqlite3|sqlcipher|libcrypto[^.\r\n]*|libssl[^.\r\n]*)\.dll\s*$", imports):
        raise ValueError("The SQLCipher extension imports a separate SQLite or OpenSSL library")
    run(
        python, "-c",
        "from wiresift.project_cipher import require_sqlcipher; "
        "module = require_sqlcipher(); print(module.__file__); "
        "probe = module.connect(':memory:'); "
        "assert not hasattr(probe, 'enable_load_extension'); probe.close()",
        cwd=repo, env={**os.environ, "PYTHONPATH": str(check)},
    )
    run(python, "-m", "unittest", "tests.test_project_encryption", "-v",
        cwd=repo, env={**os.environ, "PYTHONPATH": str(check)})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, default=Path.cwd())
    parser.add_argument("--output", type=Path, default=Path("dist/windows-sqlcipher"))
    args = parser.parse_args()
    if sysconfig.get_platform() != "win-amd64":
        parser.error("This prototype builds with native x64 Windows Python")
    for tool in ("cl", "nmake", "dumpbin", "perl"):
        if shutil.which(tool) is None:
            parser.error(f"{tool} is unavailable. Use an x64 Visual Studio developer shell with native Perl")
    repo = args.repo.resolve(strict=True)
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="wiresift-sqlcipher-") as temporary:
        work = Path(temporary)
        openssl = build_openssl(work)
        wheel, check, python = build_cipher(work, openssl)
        verify_runtime(python, check, repo)
        shutil.copyfile(wheel, output / wheel.name)
        (output / "SHA256SUMS").write_text(f"{sha256(wheel)}  {wheel.name}\n", encoding="ascii")
    print(f"Built and checked {output / wheel.name}")


if __name__ == "__main__":
    main()
