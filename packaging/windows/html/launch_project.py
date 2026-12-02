"""Start the project bridge or read-only MCP in the Windows HTML console helper."""

import sys

from wiresift.desktop_project import main as project_main
from wiresift.windows_mcp import main as mcp_main


if __name__ == "__main__":
    if sys.argv[1:] == ["--mcp-stdio"]:
        mcp_main()
    project_main()
