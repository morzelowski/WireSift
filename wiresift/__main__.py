"""Run WireSift's native desktop interface."""

from __future__ import annotations

import argparse
import tkinter as tk
from pathlib import Path

from .ui import WireSiftApp


def main() -> None:
    parser = argparse.ArgumentParser(description="Open the WireSift desktop capture workspace.")
    parser.add_argument("project", metavar="PROJECT", nargs="?", type=Path, help="existing WireSift project")
    args = parser.parse_args()
    root = tk.Tk(className="WireSift")
    WireSiftApp(root, args.project)
    root.mainloop()


if __name__ == "__main__":
    main()
