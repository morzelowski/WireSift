"""Run WireSift's native desktop interface."""

from __future__ import annotations

import argparse
import sys
import tkinter as tk
from http.client import HTTPException
from pathlib import Path

from .native_proxy import NativeProxyUnavailable
from .ui import WireSiftApp
from .project import PROJECT_ERRORS
from .runtime_check import verify_native_capture, verify_project_encryption


def main() -> None:
    parser = argparse.ArgumentParser(description="Open the WireSift desktop capture workspace.")
    parser.add_argument("project", metavar="PROJECT", nargs="?", type=Path, help="existing WireSift project")
    parser.add_argument("--http-engine", choices=("python", "rust"), default="python", help="select the HTTP capture engine")
    checks = parser.add_mutually_exclusive_group()
    checks.add_argument(
        "--check-project-encryption", action="store_true", help="verify encrypted storage using a disposable project",
    )
    checks.add_argument(
        "--check-native-capture", action="store_true", help="verify Rust HTTP capture using a disposable loopback origin",
    )
    checks.add_argument("--mcp-stdio", action="store_true", help="serve the local read-only MCP tool over stdio")
    args = parser.parse_args()
    if args.mcp_stdio:
        if args.project is not None:
            parser.error("--mcp-stdio selects the project through the desktop approval window")
        from .mcp_app import run_stdio

        raise SystemExit(run_stdio())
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
    if args.check_native_capture:
        if args.project is not None:
            parser.error("--check-native-capture uses a disposable project")
        try:
            verify_native_capture()
        except NativeProxyUnavailable:
            if sys.stderr is not None:
                print("The optional native capture engine is unavailable.", file=sys.stderr)
            raise SystemExit(1) from None
        except (*PROJECT_ERRORS, HTTPException, RuntimeError):
            if sys.stderr is not None:
                print("The native HTTP capture check failed.", file=sys.stderr)
            raise SystemExit(1) from None
        if sys.stdout is not None:
            print("The native HTTP capture check passed.")
        return
    root = tk.Tk(className="WireSift")
    WireSiftApp(root, args.project, http_engine=args.http_engine)
    root.mainloop()


if __name__ == "__main__":
    main()
