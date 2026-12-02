"""Verify the AppKit consent lifecycle with the official SDK and synthetic data."""

import asyncio
from importlib.metadata import version
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

from mcp import types
from mcp.shared.exceptions import MCPError

from tests.mcp_sdk_smoke import PASSPHRASE, SDK_VERSION, TOOL, connect, create_fixture, discover, result_page


async def verify(executable: Path, workspace: Path, *, action: str, encrypted: bool = False) -> None:
    workspace.mkdir()
    fixture = workspace / ("Synthetic żółć.wiresiftx" if encrypted else "Synthetic żółć.wiresift")
    create_fixture(fixture, PASSPHRASE if encrypted else None)
    original = fixture.read_bytes()
    original_files = set(workspace.glob(f"{fixture.name}*"))
    events = workspace / "appkit-events"
    arguments = ["-m", "tests.mcp_macos_appkit_smoke", "--server", str(executable), str(fixture), action]

    def ui_events() -> list[str]:
        return events.read_text().splitlines() if events.exists() else []

    async with connect(sys.executable, arguments) as session:
        await discover(session)
        for request in ({"scope": "unapproved"}, {"path": str(fixture)}):
            rejected = await session.call_tool(TOOL, request)
            assert isinstance(rejected, types.CallToolResult) and rejected.is_error and rejected.structured_content is None
        assert not ui_events()

        result = await session.call_tool(TOOL, {"limit": 1})
        if action == "deny":
            assert isinstance(result, types.CallToolResult) and result.is_error and result.structured_content is None
            assert ui_events() == ["deny"], ui_events()
        else:
            assert isinstance(result, types.CallToolResult) and not result.is_error, ui_events()
            first = result_page(result)
            scope = first["scope"]
            (newest,) = first["rows"]
            assert newest["method"] == "POST" and first["next_before_id"] == newest["id"]
            second = result_page(await session.call_tool(TOOL, {
                "scope": scope, "before_id": first["next_before_id"], "limit": 1,
            }))
            assert second["rows"][0]["method"] == "GET" and second["next_before_id"] is None
            (workspace / "stop-sharing").touch()
            async with asyncio.timeout(5):
                while True:
                    await asyncio.sleep(0.15)
                    try:
                        await session.list_tools()
                    except MCPError as error:
                        assert error.code == types.CONNECTION_CLOSED
                        break
            expected = ["choose", "selected", "allow", *(["unlock"] if encrypted else [])]
            expected.append("close" if action == "close" else "stop")
            assert ui_events() == expected, ui_events()
    assert fixture.read_bytes() == original
    assert set(workspace.glob(f"{fixture.name}*")) == original_files


async def smoke() -> None:
    root = Path(__file__).resolve().parents[1]
    with TemporaryDirectory(prefix="wiresift-appkit-mcp-") as directory:
        workspace = Path(directory)
        executable = workspace / "appkit-consent-smoke"
        subprocess.run([
            "/usr/bin/swiftc", "-parse-as-library", "-o", str(executable),
            str(root / "packaging/macos/html-mcp.swift"), str(root / "tests/mcp_macos_appkit_smoke.swift"),
        ], check=True, timeout=60)
        await verify(executable, workspace / "deny", action="deny")
        await verify(executable, workspace / "plain", action="allow")
        await verify(executable, workspace / "encrypted", action="close", encrypted=True)
    print(f"Official MCP SDK {SDK_VERSION} verified AppKit denial, plaintext and encrypted approval, "
          "redacted pagination, Stop Sharing, and window closure with a synthetic file picker result.")


if __name__ == "__main__":
    if sys.argv[1:2] == ["--server"]:
        from wiresift.desktop_mcp import run_stdio

        raise SystemExit(run_stdio(tuple(sys.argv[2:])))
    if sys.platform != "darwin" or version("mcp") != SDK_VERSION:
        raise SystemExit(f"Use a macOS graphical session and install the official MCP SDK {SDK_VERSION}.")
    asyncio.run(smoke())
