"""Build and install the optional native capture module in this source checkout."""

import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path


ENGINE = Path(__file__).resolve().parent
MODULE = "_native_capture"
EXTENSIONS = {
    "darwin": (".dylib", ".abi3.so"),
    "linux": (".so", ".abi3.so"),
    "win32": (".dll", ".pyd"),
}


def build_library(suffix: str) -> Path:
    is_macos = sys.platform == "darwin"
    command = [
        "cargo", "rustc" if is_macos else "build", "--lib", "--locked", "--release",
        "--features", "python", "--message-format=json-render-diagnostics",
    ]
    if is_macos:
        # Resolve the Python symbols from the host interpreter when it imports the extension.
        command.extend(("--", "-C", "link-arg=-undefined", "-C", "link-arg=dynamic_lookup"))
    result = subprocess.run(
        command, cwd=ENGINE, stdout=subprocess.PIPE, encoding="utf-8",
        env={**os.environ, "PYO3_BUILD_EXTENSION_MODULE": "1", "PYO3_PYTHON": sys.executable},
    )
    if result.returncode:
        raise SystemExit(result.returncode)

    libraries = set()
    for line in result.stdout.splitlines():
        message = json.loads(line)
        if message["reason"] != "compiler-artifact":
            continue
        target = message["target"]
        if target["name"] == MODULE and "cdylib" in target["crate_types"]:
            libraries.update(Path(filename) for filename in message["filenames"] if filename.endswith(suffix))
    if len(libraries) != 1:
        raise SystemExit(f"Expected exactly one Cargo library for {MODULE}, found {len(libraries)}.")
    return libraries.pop()


def main() -> None:
    if sys.platform not in EXTENSIONS:
        raise SystemExit("The native capture module supports macOS, Linux and Windows.")
    library_suffix, module_suffix = EXTENSIONS[sys.platform]
    library = build_library(library_suffix)
    destination = ENGINE.parent / "wiresift" / f"{MODULE}{module_suffix}"
    # Stage in an ignored directory before replacing an existing module atomically.
    staging = ENGINE / "target"
    staging.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=staging) as directory:
        installed = Path(directory) / destination.name
        shutil.copyfile(library, installed)
        installed.replace(destination)
    print(f"Installed {destination.relative_to(ENGINE.parent)}")


if __name__ == "__main__":
    main()
