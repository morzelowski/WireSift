"""Collect notices for the locked native capture build on this host."""

import argparse
import hashlib
import json
import shutil
import subprocess
from pathlib import Path


ENGINE = Path(__file__).resolve().parent
NOTICE_PREFIXES = ("license", "licence", "copying", "copyright", "notice")
ASN1_IMPL_COMMIT = "a20e5f7319c896737ad0f2557037817b91ad854f"
ASN1_IMPL_NOTICE_DIGESTS = {
    "LICENSE-APACHE": "a60eea817514531668d7e00765731449fe14d059d3249e0bc93b36de45f759f2",
    "LICENSE-MIT": "a5c61b93b6ee1d104af9920cf020ff3c7efe818e31fe562c72261847a728f513",
}


def command(*args: str) -> str:
    return subprocess.check_output(args, cwd=ENGINE, encoding="utf-8").strip()


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def crate_notices(package: dict) -> tuple[Path, list[Path]]:
    root = Path(package["manifest_path"]).parent
    files = {
        candidate for candidate in root.rglob("*")
        if candidate.name.lower().startswith(NOTICE_PREFIXES) and candidate.is_file() and not candidate.is_symlink()
    }
    if package.get("license_file"):
        declared = (root / package["license_file"]).resolve()
        if not declared.is_relative_to(root.resolve()) or not declared.is_file():
            raise SystemExit(f"Invalid Cargo license_file for {package['name']} {package['version']}.")
        files.add(declared)
    if not files and (package["name"], package["version"]) == ("asn1-rs-impl", "0.2.0"):
        provenance = json.loads((root / ".cargo_vcs_info.json").read_text(encoding="utf-8"))
        if provenance["git"]["sha1"] != ASN1_IMPL_COMMIT:
            raise SystemExit("The locked asn1-rs-impl source revision changed.")
        root = ENGINE / "licenses" / "asn1-rs-impl-0.2.0"
        for filename, expected in ASN1_IMPL_NOTICE_DIGESTS.items():
            path = root / filename
            if not path.is_file() or digest(path) != expected:
                raise SystemExit(f"The pinned asn1-rs-impl notice is missing or changed: {filename}.")
            files.add(path)
    if not files:
        raise SystemExit(f"Missing license notices for {package['name']} {package['version']}.")
    return root, sorted(files)


def collect(output: Path) -> None:
    output.mkdir(parents=True, exist_ok=True)
    if any(output.iterdir()):
        raise SystemExit("Choose an empty directory for native capture notices.")

    compiler = command("rustc", "-vV")
    host = next(line.removeprefix("host: ") for line in compiler.splitlines() if line.startswith("host: "))
    metadata = json.loads(command(
        "cargo", "metadata", "--format-version", "1", "--locked", "--features", "python", "--filter-platform", host,
    ))
    resolved = {node["id"] for node in metadata["resolve"]["nodes"]}
    packages = sorted(
        (package for package in metadata["packages"] if package["source"] and package["id"] in resolved),
        key=lambda package: (package["name"], package["version"]),
    )
    inventory = []
    for package in packages:
        name, version = package["name"], package["version"]
        root, files = crate_notices(package)
        notices = []
        for path in files:
            target = output / "licenses" / f"{name}-{version}" / path.relative_to(root)
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(path, target)
            notices.append({"path": target.relative_to(output).as_posix(), "sha256": digest(target)})
        inventory.append({
            "name": name, "version": version, "license": package["license"],
            "source": package["source"], "repository": package["repository"], "notices": notices,
        })

    sysroot = Path(command("rustc", "--print", "sysroot")) / "share" / "doc" / "rust"
    toolchain = output / "rust-toolchain"
    toolchain.mkdir()
    shutil.copyfile(sysroot / "COPYRIGHT-library.html", toolchain / "COPYRIGHT-library.html")
    shutil.copytree(sysroot / "licenses", toolchain / "licenses")
    (output / "dependencies.json").write_text(json.dumps({
        "target": host, "compiler": compiler.splitlines()[0], "cargo_lock_sha256": digest(ENGINE / "Cargo.lock"),
        "packages": inventory,
    }, indent=2) + "\n", encoding="utf-8")
    (output / "THIRD-PARTY-NOTICES.txt").write_text(
        "The WireSift Rust capture module uses the pinned Rust standard library and Cargo dependencies.\n"
        "The resolved build dependency inventory and notice hashes are listed in dependencies.json.\n"
        "See licenses/ for crate notices and rust-toolchain/COPYRIGHT-library.html for the standard library.\n"
        f"asn1-rs-impl 0.2.0 license source: https://github.com/rusticata/asn1-rs/tree/{ASN1_IMPL_COMMIT}\n",
        encoding="utf-8",
    )


def verify(output: Path, target: str) -> None:
    inventory = json.loads((output / "dependencies.json").read_text(encoding="utf-8"))
    if inventory["target"] != target or inventory["cargo_lock_sha256"] != digest(ENGINE / "Cargo.lock"):
        raise SystemExit(f"The Rust dependency inventory does not match the {target} build.")
    for path in ("THIRD-PARTY-NOTICES.txt", "rust-toolchain/COPYRIGHT-library.html"):
        if not (output / path).is_file() or not (output / path).stat().st_size:
            raise SystemExit(f"Missing Rust notice: {path}.")
    if not inventory["packages"] or not (output / "rust-toolchain" / "licenses").is_dir():
        raise SystemExit("The Rust dependency inventory or toolchain notices are incomplete.")
    output = output.resolve()
    for package in inventory["packages"]:
        for notice in package["notices"]:
            path = (output / notice["path"]).resolve()
            if not path.is_relative_to(output) or not path.is_file() or digest(path) != notice["sha256"]:
                raise SystemExit(f"The Rust notice is missing or changed: {notice['path']}.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Collect or verify locked native capture notices.")
    parser.add_argument("output", type=Path)
    parser.add_argument("--verify", metavar="TARGET", help="verify an existing inventory for the Rust target")
    args = parser.parse_args()
    if args.verify:
        verify(args.output, args.verify)
    else:
        collect(args.output)
