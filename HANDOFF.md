# WireSift handoff

## Current checkpoint

Branch [work/http-capture](https://github.com/morzelowski/WireSift/tree/work/http-capture) contains the verified HTTP and TCP relay capture-to-reopen slices. The prototype uses Python 3.12 or newer, Tk and SQLite. Rust and Qt remain release candidates pending comparative evidence.

- Create or open a project, start capture for a configured loopback origin, and send an HTTP request with a local client. Inspect the request and response, then close, reopen and search.
- Select **TCP Relay**, configure a loopback endpoint, start the relay and connect a TCP client. Inspect the outcome, forwarded bytes, bounded previews and FIN observations in both directions. Search connections after reopening the same project.
- HTTP and relay history share a versioned SQLite project. A bounded background queue commits transactions and the UI surfaces skips and failures. Each history has paged reads. Select an HTTP exchange to save a note and bookmark. The bookmark filter lets a second user find the same exchange after reopening. The interface offers English, Polish, German, French, and Brazilian Portuguese and remembers the selection.

## Reproduce

- Run `python3 -m wiresift` from the repository root. See [README.md](README.md) for a manual synthetic exchange.
- Run `python3 -m unittest discover -s tests -v`.
- On a graphical desktop run `python3 -m tests.gui_smoke` and `python3 -m tests.gui_relay_smoke`. On headless Linux prefix the commands with `xvfb-run -a`. Prefer the distribution's Tk 8.6 for the tested Linux rendering.

## Verification

- Debian 13 x86-64, Python 3.12.14 and 3.13.5, SQLite 3.53.1 and 3.46.1. The HTTP desktop smoke verified a synthetic POST 201, both bodies, close, reopen and search in independent Tk processes. The relay smoke verified a response after client FIN, both directions and FINs, and searching in a new process. Native file chooser selections are scripted. The distro Tk 8.6.16 displayed Polish labels in a mapped window. The available Tk 9.0.4 X11 runtime showed incorrect glyphs in some Polish labels.
- Stored engine fixtures cover HTTP bounded streaming, IPv4 and IPv6 local relay, half-close, overload, migration, transaction rollback, process exit during an uncommitted write and a simulated SQLITE_FULL. A real project from the preceding HTTP desktop build was reopened and migrated in the new GUI.
- The [first CI run](https://github.com/morzelowski/WireSift/actions/runs/46532437828) passed Linux unit, Linux Tk and macOS unit jobs. Windows compilation succeeded and one test failed because it required elapsed time to be positive even when clock resolution yielded zero. The timing fix was pushed in `28b0dab`. After fixing two test fixture portability issues, the [native/virtual desktop CI](https://github.com/morzelowski/WireSift/actions/runs/46534359614) passed the HTTP and TCP relay flows on Ubuntu 24.04, macOS 15 Aqua and Windows Server 2025, and component checks across all three. The QA smoke passed locally on Linux with two captured exchanges, a Unicode note, persisted language and bookmark-only navigation after restart.

## Limits and next task

One capture mode can run at a time. Both listeners bind to IPv4 loopback in the desktop app. Local origins or relay destinations may also use IPv6. HTTP stores forwarded headers and bounded body previews with Content-Length request framing. Relay records byte stream observations, so retransmissions and packet gaps require passive capture or import. Passive capture, HTTP and WebSocket to TCP correlation, TLS and project sharing remain open.

The authorized bootstrap commit was placed on the previously empty `main`. Work increments are fast-forwarded on the working branch via GitHub. Start the next increment from the verified branch head.

The Debian prototype build and extracted launcher were verified locally on Debian 13. The package CI runs install, launch, removal, and uploads the unsigned prototype with its checksum. [A verified package artifact](https://github.com/morzelowski/WireSift/actions/runs/46534359614/artifacts/15431319286) is available from the earlier relay checkpoint. See [distribution.md](docs/distribution.md).

The [first benchmark](docs/benchmark-results.md) persisted every measured response at 250 requests/s in three short trials. Under the 32-client workload, the proxy delivered 42.8–54.4% of direct response throughput and the project missed 7,159 of 13,390 successful responses. The harness separates client errors from missing successful responses. Burp performance, long-run memory, and release thresholds remain open.

The HTTP writer now groups up to 32 immediately available exchanges and commits each group atomically. The UI distinguishes listener admission drops from queue drops. The smoke suites and rollback tests pass locally. Next, rerun the same fixed benchmark and verify whether the batching reduces missing history rows while preserving responsiveness.
