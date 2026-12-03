"""Start a project operation, local capture, or read-only MCP in the Windows HTML helper."""

import sys

from wiresift.desktop_capture import main as capture_main
from wiresift.desktop_project import main as project_main
from wiresift.runtime_check import verify_native_capture
from wiresift.windows_mcp import main as mcp_main


def main() -> None:
    arguments = sys.argv[1:]
    if arguments == ["--mcp-stdio"]:
        mcp_main()
    elif arguments == ["--desktop-capture"]:
        del sys.argv[1]
        capture_main()
    elif arguments in (["--check-native-capture"], ["--check-native-encrypted-capture"]):
        from wiresift._native_capture import Listener

        if (not callable(getattr(Listener, "from_desktop_proxy", None))
                or getattr(Listener, "SUPPORTS_NETWORK_SETTINGS", False) is not True
                or getattr(Listener, "SUPPORTS_TLS_INSPECTION", False) is not True):
            raise SystemExit("The HTML workspace requires network settings and HTTPS inspection in the Rust runtime.")
        verify_native_capture(encrypted=arguments == ["--check-native-encrypted-capture"])
    else:
        project_main()


if __name__ == "__main__":
    main()
