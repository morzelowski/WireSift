"""Run WireSift's native desktop interface."""

from __future__ import annotations

import argparse
import sys
import tkinter as tk
from pathlib import Path

from .ui import WireSiftApp
from .project import PROJECT_ERRORS
from .runtime_check import verify_project_encryption


def main() -> None:
    parser = argparse.ArgumentParser(description="Open the WireSift desktop capture workspace.")
    parser.add_argument("project", metavar="PROJECT", nargs="?", type=Path, help="existing WireSift project")
    parser.add_argument("--http-engine", choices=("python", "rust"), default="python", help="select the HTTP capture engine")
    parser.add_argument(
        "--check-project-encryption", action="store_true", help="verify encrypted storage using a disposable project",
    )
    args = parser.parse_args()
    if args.check_project_encryption:
        if args.project is not None:
            parser.error("--check-project-encryption uses a disposable project")
        try:
            verify_project_encryption()
        except (*PROJECT_ERRORS, RuntimeError):
            if sys.stderr is not None:
                print("The encrypted project runtime check failed.", file=sys.stderr)
            raise SystemExit(1) from None
        if sys.stdout is not None:
            print("The encrypted project runtime check passed.")
        return
    root = tk.Tk(className="WireSift")
    WireSiftApp(root, args.project, http_engine=args.http_engine)
    root.mainloop()


if __name__ == "__main__":
    main()
