"""Exercise the local WireSift MCP endpoint with the official Python SDK."""

import argparse
import asyncio
from contextlib import asynccontextmanager, closing, suppress
from importlib.metadata import version
import json
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from unittest.mock import patch

from mcp import ClientSession, StdioServerParameters, types
from mcp.client.stdio import stdio_client
from mcp.shared.exceptions import MCPError


SDK_VERSION = "2.3.0"
PROTOCOL_VERSION = "2026-07-28"
TOOL = "search_http_history"
READ_TIMEOUT = 10
CLIENT = types.Implementation(name="WireSift SDK smoke client", version=SDK_VERSION)
PRIVATE_MARKER = "wiresift-synthetic-withheld-marker"
PASSPHRASE = "WireSift disposable SDK smoke passphrase żółć"
ROW_KEYS = {"id", "method", "status", "duration_ns", "request_bytes", "response_bytes"}


def create_fixture(path: Path, password: str | None) -> None:
    from wiresift.model import Annotation, Exchange
    from wiresift.project import Project

    body = PRIVATE_MARKER.encode()
    with closing(Project(path, password=password)) as project:
        for method, status in (("GET", 201), ("POST", 204)):
            identifier = project.append(Exchange(
                1, 2, method, f"http://127.0.0.1/{PRIVATE_MARKER}?token={PRIVATE_MARKER}", status,
                (("Authorization", PRIVATE_MARKER),), (("Set-Cookie", PRIVATE_MARKER),),
                body, body, len(body), len(body),
            ))
            project.save_annotation(identifier, Annotation(PRIVATE_MARKER, True))


def run_ui_server(mode: str, fixture: Path) -> None:
    from wiresift.__main__ import main as wiresift_main
    from wiresift.mcp_ui import McpApproval

    events_path = fixture.parent / "ui-events"
    original_approve = McpApproval.approve
    prompt_count = 0

    def record(event: str) -> None:
        with events_path.open("a", encoding="utf-8") as events:
            events.write(event + "\n")

    def choose_synthetic_project(**_options) -> str:
        record("selected")
        return str(fixture)

    def approve_with_driver(approval: McpApproval, client_name: str | None):
        nonlocal prompt_count
        root = approval._root
        prompt_count += 1
        wait_for_cancellation = mode != "deny" and prompt_count == 1
        record("prompt")

        def watch_for_stop() -> None:
            sharing = root.children.get("mcp_sharing")
            if sharing is not None and sharing.winfo_viewable() and (fixture.parent / "revoke").exists():
                sharing.children["stop"].invoke()
                record("stopped")
                return
            root.after(25, watch_for_stop)

        def enter_passphrase() -> None:
            approval = root.children["mcp_approval"]
            password = approval.children.get("project_passphrase")
            if password is None or not password.winfo_viewable():
                root.after(25, enter_passphrase)
                return
            if wait_for_cancellation:
                record("pending")
                return
            password.children["passphrase"].insert(0, PASSPHRASE)
            password.children["submit"].invoke()
            record("unlocked")

        def drive_consent() -> None:
            approval = root.children.get("mcp_approval")
            if approval is None or not approval.winfo_viewable():
                root.after(25, drive_consent)
                return
            assert approval.children["client"].cget("text") == CLIENT.name
            assert approval.children["approve"].instate(("disabled",))
            if mode == "deny":
                approval.children["deny"].invoke()
                record("denied")
                return
            if wait_for_cancellation and mode != "encrypted":
                record("pending")
                return
            approval.children["browse"].invoke()
            assert approval.children["project"].get() == str(fixture)
            if mode == "encrypted":
                root.after(25, enter_passphrase)
            approval.children["approve"].invoke()
            if wait_for_cancellation:
                return
            record("approved")
            root.after(25, watch_for_stop)

        root.after(25, drive_consent)
        return original_approve(approval, client_name)

    sys.argv[1:] = ["--mcp-stdio"]
    # Schedule test input around the real dialog and replace only its native file picker.
    with (
        patch.object(McpApproval, "approve", approve_with_driver),
        patch("wiresift.mcp_ui.filedialog.askopenfilename", side_effect=choose_synthetic_project),
    ):
        try:
            wiresift_main()
        except SystemExit as error:
            if mode == "eof" and error.code == 0:
                record("exited")
            raise


@asynccontextmanager
async def connect(command: str, arguments: list[str], *, cwd: Path | None = None):
    inherited = ("DISPLAY", "XAUTHORITY", "WAYLAND_DISPLAY", "XDG_RUNTIME_DIR")
    environment = {key: os.environ[key] for key in inherited if key in os.environ}
    if cwd is None and (python_path := os.environ.get("PYTHONPATH")):
        environment["PYTHONPATH"] = python_path
    environment["PYTHONDONTWRITEBYTECODE"] = "1"
    server = StdioServerParameters(command=command, args=arguments, env=environment, cwd=cwd)
    async with stdio_client(server) as (read, write):
        async with ClientSession(read, write, read_timeout_seconds=READ_TIMEOUT, client_info=CLIENT) as session:
            yield session


async def discover(session: ClientSession) -> None:
    discovery = await session.discover()
    assert PROTOCOL_VERSION in discovery.supported_versions and discovery.capabilities.tools is not None
    assert discovery.ttl_ms == 0 and discovery.cache_scope == "private"
    await list_history_tool(session)


async def list_history_tool(session: ClientSession) -> None:
    listing = await session.list_tools()
    assert listing.ttl_ms == 0 and listing.cache_scope == "private"
    (tool,) = listing.tools
    assert tool.name == TOOL and tool.annotations is not None and tool.annotations.read_only_hint is True


def read_events(directory: Path) -> list[str]:
    path = directory / "ui-events"
    return path.read_text(encoding="utf-8").splitlines() if path.exists() else []


async def wait_for_event(directory: Path, event: str) -> None:
    async def wait() -> None:
        while event not in read_events(directory):
            await asyncio.sleep(0.025)

    await asyncio.wait_for(wait(), timeout=READ_TIMEOUT)


async def verify_denial(session: ClientSession, directory: Path) -> None:
    try:
        await session.call_tool("unknown_smoke_tool", {})
    except MCPError as error:
        assert error.code == types.INVALID_PARAMS
    else:
        raise AssertionError("Unknown tool was accepted")
    invalid = await session.call_tool(TOOL, {"limit": 0})
    assert isinstance(invalid, types.CallToolResult) and invalid.is_error and not read_events(directory)
    for _ in range(2):
        denied = await session.call_tool(TOOL, {})
        assert isinstance(denied, types.CallToolResult) and denied.is_error and denied.structured_content is None
    assert read_events(directory) == ["prompt", "denied"]


def result_page(result: object) -> dict:
    assert isinstance(result, types.CallToolResult) and not result.is_error
    data = result.structured_content
    assert isinstance(data, dict) and set(data) == {"scope", "rows", "next_before_id"}
    assert all(set(row) == ROW_KEYS for row in data["rows"])
    (text,) = result.content
    assert isinstance(text, types.TextContent) and json.loads(text.text) == data
    assert PRIVATE_MARKER not in result.model_dump_json()
    return data


async def verify_approval(session: ClientSession, directory: Path, mode: str) -> None:
    waiting = asyncio.create_task(session.call_tool(TOOL, {}))
    try:
        await wait_for_event(directory, "pending")
    finally:
        waiting.cancel()
        with suppress(asyncio.CancelledError):
            await waiting
    assert waiting.cancelled(), "An unfinished consent request returned before cancellation"
    await list_history_tool(session)
    cancelled_events = ["prompt", "selected", "pending"] if mode == "encrypted" else ["prompt", "pending"]
    assert read_events(directory) == cancelled_events

    first = result_page(await session.call_tool(TOOL, {"limit": 1}))
    (newest,) = first["rows"]
    assert newest["method"] == "POST" and newest["status"] == 204
    scope = first["scope"]
    assert isinstance(scope, str) and len(scope) == 24 and first["next_before_id"] == newest["id"]

    wrong_scope = ("B" if scope[0] == "A" else "A") + scope[1:]
    for arguments in ({"before_id": newest["id"]}, {"scope": wrong_scope}):
        denied = await session.call_tool(TOOL, arguments)
        assert isinstance(denied, types.CallToolResult) and denied.is_error and denied.structured_content is None

    page = result_page(await session.call_tool(TOOL, {"scope": scope, "before_id": newest["id"], "limit": 1}))
    (oldest,) = page["rows"]
    assert oldest["id"] < newest["id"] and oldest["method"] == "GET" and oldest["status"] == 201
    assert page["scope"] == scope and page["next_before_id"] is None

    (directory / "revoke").touch()
    await wait_for_event(directory, "stopped")
    try:
        await session.call_tool(TOOL, {"scope": scope})
    except MCPError as error:
        assert error.code == types.CONNECTION_CLOSED
    else:
        raise AssertionError("The revoked MCP session accepted a call")
    expected = [*cancelled_events, "prompt", "selected"]
    if mode == "encrypted":
        expected.append("unlocked")
    assert read_events(directory) == [*expected, "approved", "stopped"]


async def verify_source(mode: str) -> None:
    with TemporaryDirectory(prefix="wiresift-mcp-sdk-") as temporary:
        directory = Path(temporary)
        password = PASSPHRASE if mode == "encrypted" else None
        fixture = directory / ("synthetic.wiresiftx" if password else "synthetic.wiresift")
        create_fixture(fixture, password)
        original = fixture.read_bytes()
        arguments = ["-m", "tests.mcp_sdk_smoke", "--ui-server", mode, str(fixture)]
        pending = None
        async with connect(sys.executable, arguments) as session:
            await discover(session)
            assert not read_events(directory)
            if mode == "deny":
                await verify_denial(session, directory)
            elif mode == "eof":
                pending = asyncio.create_task(session.call_tool(TOOL, {}))
                await wait_for_event(directory, "pending")
            else:
                await verify_approval(session, directory, mode)
        if pending is not None:
            try:
                await asyncio.wait_for(pending, timeout=READ_TIMEOUT)
            except MCPError as error:
                assert error.code == types.CONNECTION_CLOSED
            else:
                raise AssertionError("A pending approval returned a response on EOF")
            assert read_events(directory) == ["prompt", "pending", "exited"]
        assert fixture.read_bytes() == original


async def run(launcher: Path | None, encrypted: bool) -> None:
    if launcher is not None:
        with TemporaryDirectory(prefix="wiresift-mcp-sdk-launcher-") as temporary:
            async with connect(str(launcher), ["--mcp-stdio"], cwd=Path(temporary)) as session:
                await discover(session)
        print(f"Official MCP SDK {SDK_VERSION} discovered the installed WireSift read-only history tool.")
        return

    await verify_source("deny")
    await verify_source("allow")
    await verify_source("eof")
    if encrypted:
        await verify_source("encrypted")
    print(f"Official MCP SDK {SDK_VERSION} verified consent, cancellation, EOF, redacted pagination and revocation.")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--launcher", type=Path, help="absolute installed WireSift launcher for discovery only")
    modes.add_argument("--encrypted", action="store_true", help="also open an encrypted fixture with SQLCipher")
    parser.add_argument("--ui-server", nargs=2, metavar=("MODE", "PROJECT"), help=argparse.SUPPRESS)
    options = parser.parse_args()
    if options.ui_server:
        mode, fixture = options.ui_server
        run_ui_server(mode, Path(fixture))
        return
    if version("mcp") != SDK_VERSION:
        parser.error(f"install the official MCP SDK {SDK_VERSION}")
    if options.launcher is not None and (not options.launcher.is_absolute() or not options.launcher.is_file()):
        parser.error("--launcher must be an existing absolute executable path")
    asyncio.run(run(options.launcher, options.encrypted))


if __name__ == "__main__":
    main()
