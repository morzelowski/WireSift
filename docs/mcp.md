# Connect a local MCP client

WireSift implements MCP revision `2026-07-28` over standard input and output. Choose a client that supports this revision and configure its local server command and arguments. [MCP stdio specification](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/stdio)

| Installation | Command | Arguments |
| --- | --- | --- |
| macOS | `/Applications/WireSift.app/Contents/MacOS/WireSift` | `--mcp-stdio` |
| Apple Silicon HTML preview | `/Applications/WireSift HTML.app/Contents/MacOS/WireSift` | `--mcp-stdio` |
| Ubuntu or Debian | `/usr/bin/wiresift` | `--mcp-stdio` |
| Ubuntu or Debian HTML preview | `/usr/bin/wiresift-html` | `--mcp-stdio` |
| Windows | `WireSiftMCP.exe` in the installed WireSift folder, normally under `%LOCALAPPDATA%\Programs\WireSift` | `--mcp-stdio` |
| Windows HTML preview | `Runtime\WireSiftProject.exe` in the installed WireSift HTML folder, normally under `%LOCALAPPDATA%\Programs\WireSift HTML` | `--mcp-stdio` |
| Source checkout | A Python 3.12 or later executable that includes Tk, with the checkout as the working directory | `-m wiresift --mcp-stdio` |

1. Connect the client from your graphical desktop session. The client can discover `search_http_history` before you authorize project access.
2. Ask the client to search your HTTP history. In WireSift, select a `.wiresift` or `.wiresiftx` project and choose **Allow Read-Only Access**. Enter any project passphrase in the WireSift dialog. The displayed client name is self-reported.
3. Keep the sharing window open while the client needs access. Select **Stop sharing** or close that window to end access. Disconnecting the client ends the same approval.

## Tool contract

`search_http_history` accepts optional `method`, `status`, `limit`, and `before_id`. The first successful call returns a `scope` tied to the approved project and client process. Include `scope` on later calls. For pagination, pass the previous result's `next_before_id` as `before_id`. A null cursor marks the final page. Approve access again for a new client process or project.

The result contains the exchange ID, standard HTTP method, status, duration, and request and response sizes. The filters operate on this same metadata. WireSift shares up to 25 rows per request from the 10,000 most recent ID positions at approval, with a query deadline and an eight-call-per-second limit. The project reader uses SQLite or the supported SQLCipher runtime in read-only mode. The established capture writer can share committed WAL rows with the reader. A running HTML capture can hold an exclusive project lock. Stop that capture and wait for it to settle before selecting its project for MCP.

## Verify client interoperability

Use the official MCP Python SDK in a separate test environment. The full source smoke drives the real Tk consent window and substitutes the file picker result with a disposable project. Run it from a graphical session or prefix the command with `xvfb-run -a` on Linux. Add `--encrypted` when the test environment contains the supported SQLCipher runtime. [Python SDK 2.3.0](https://github.com/modelcontextprotocol/python-sdk/releases/tag/v2.3.0)

```sh
mcp_test=$(mktemp -d)
python3 -m venv "$mcp_test"
"$mcp_test/bin/python" -m pip install 'mcp==2.3.0'
"$mcp_test/bin/python" -m tests.mcp_sdk_smoke
```

To verify discovery from an installed build, pass `--launcher` followed by the absolute path to the command in the platform table. The Windows package smoke uses the official SDK and drives the native file chooser from each installed console launcher. Installed evidence for the HTML launcher is pending.

On macOS, run `python -m tests.mcp_macos_appkit_smoke` from a graphical session with the official SDK and the supported SQLCipher runtime. A separate executable runs the production AppKit consent windows and their controls with a disposable project substituted for the native file picker's selection. The SDK verifies denial, approved reading, and revocation without changing either project fixture.

## Development verification

- The Apple Silicon HTML development image `0.1.11` passed installed SDK 2.3.0 discovery from the mounted image and an installed copy. The installed AppKit peer displayed the consent window and returned no history while approval was pending. A client-supplied path or unapproved scope returned no data. Cancellation and EOF closed the native peer. A separate SDK test exercised the production AppKit controls with a synthetic file picker result, including plaintext and encrypted approval, redaction, pagination, Stop Sharing and window closure. Full approval using the installed system picker awaits a manual run. [Apple Silicon package](../packaging/macos/README.md#html-desktop-preview)
- The Linux HTML development package `0.1.11~linuxmcp3` passed installed GTK consent with SDK 2.3.0 on Ubuntu 24.04 and Debian 13. It verified discovery without desktop access, denied and cancelled requests, rejected a replaced file before approval, and checked scoped redaction, pagination and revocation for both project formats. Closed projects remained byte-identical with no sidecars and reopened through the installed HTML backend. For a live WAL read, close sharing before the last writer to let SQLite clean up the project's sidecars. [Linux launcher](distribution.md#html-workspace-on-linux)
- Ubuntu 24.04 and Debian 13 ran the matching base, Rust, and SQLCipher packages from `00d4e8c` in disposable network-disabled amd64 environments. The official SDK verified native denial and approval, scoped redaction and pagination, EOF, and revocation as an unprivileged user. On both distributions, the installed app rejected an incorrect passphrase, opened a synthetic encrypted project with the correct passphrase, and left both project types byte-identical. [Ubuntu archive](https://github.com/morzelowski/WireSift/actions/runs/46640246208/artifacts/15484946471) · [Debian archive](https://github.com/morzelowski/WireSift/actions/runs/46640246208/artifacts/15485521309)
- The checksum-verified Apple Silicon DMG from `00d4e8c` passed installed SDK discovery, native file selection, approval, pagination, and redaction for synthetic plaintext and encrypted projects. The SDK observed each session close after explicit revocation. Both project files stayed byte-identical. [macOS artifact](https://github.com/morzelowski/WireSift/actions/runs/46640246419/artifacts/15484338684)
- The Windows package smoke at `00d4e8c` verified discovery and exit on EOF and confirmed that uninstall removed the console launcher. The official SDK exercised the native file chooser, separate approval, scoped and redacted results, pagination, and revocation without changing the synthetic project. [Windows installer job](https://github.com/morzelowski/WireSift/actions/runs/46640246419/job/142617205519) · [Installer](https://github.com/morzelowski/WireSift/actions/runs/46640246419/artifacts/15486202652)
- The official SDK source workflow at `00d4e8c` passed on Ubuntu, macOS, and Windows. [SDK checks](https://github.com/morzelowski/WireSift/actions/runs/46640246228)
