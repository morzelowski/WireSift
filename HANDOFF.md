# WireSift handoff

## Current checkpoint

Branch [work/http-capture](https://github.com/morzelowski/WireSift/tree/work/http-capture) contains the verified HTTP and TCP relay capture-to-reopen slices. The prototype uses Python 3.12 or newer, Tk and SQLite. Rust and Qt remain release candidates pending comparative evidence.

- Create or open a project, start capture for a configured loopback origin, and send an HTTP request with a local client. Inspect the request and response, then close, reopen and search.
- Enter an HTTPS URL for a loopback origin to authenticate it from the HTTP workspace. Select an optional public CA PEM for a private origin. The client talks HTTP to the listener. The origin leg uses TLS, and the UI counts TLS failures.
- Select **TCP Relay**, configure a loopback endpoint, start the relay and connect a TCP client. Inspect the outcome, forwarded bytes, bounded previews and FIN observations in both directions. Search connections after reopening the same project.
- HTTP and relay history share a versioned SQLite project. A bounded background queue commits transactions and the UI surfaces skips and failures. Each history has paged reads. Select an HTTP exchange to save a note and bookmark. The bookmark filter lets a second user find the same exchange after reopening. The interface offers English, Polish, German, French, and Brazilian Portuguese and remembers the selection.

## Reproduce

- Run `python3 -m wiresift` from the repository root. See [README.md](README.md) for a manual synthetic exchange.
- Run `python3 -m unittest discover -s tests -v`.
- On a graphical desktop run `python3 -m tests.gui_smoke`, `python3 -m tests.gui_relay_smoke`, `python3 -m tests.gui_annotation_smoke`, and `python3 -m tests.gui_https_smoke`. The latter needs OpenSSL. On headless Linux prefix the commands with `xvfb-run -a`. Prefer the distribution's Tk 8.6 for the tested Linux rendering.

## Verification

- Debian 13 x86-64, Python 3.12.14 and 3.13.5, SQLite 3.53.1 and 3.46.1. The HTTP desktop smoke verified a synthetic POST 201, both bodies, close, reopen and search in independent Tk processes. The relay smoke verified a response after client FIN, both directions and FINs, and searching in a new process. Native file chooser selections are scripted. The distro Tk 8.6.16 displayed Polish labels in a mapped window. The available Tk 9.0.4 X11 runtime showed incorrect glyphs in some Polish labels.
- Local Linux TLS tests passed unknown/wrong CA, hostname mismatch, IP SAN success, key-log suppression and bounded stop while handshaking. The [TLS origin GUI and unit checks](https://github.com/morzelowski/WireSift/actions/runs/46538715424) passed on Linux, macOS and Windows. A separate Linux Tk test verified opaque TLS relay: the client retained endpoint certificate validation, the project stored encrypted prefixes and both FINs, and a fresh process found the relay record.
- Stored engine fixtures cover HTTP bounded streaming, IPv4 and IPv6 local relay, half-close, overload, migration, transaction rollback, process exit during an uncommitted write and a simulated SQLITE_FULL. A real project from the preceding HTTP desktop build was reopened and migrated in the new GUI.
- The [first CI run](https://github.com/morzelowski/WireSift/actions/runs/46532437828) passed Linux unit, Linux Tk and macOS unit jobs. Windows compilation succeeded and one test failed because it required elapsed time to be positive even when clock resolution yielded zero. The timing fix was pushed in `28b0dab`. After fixing two test fixture portability issues, the [native/virtual desktop CI](https://github.com/morzelowski/WireSift/actions/runs/46534359614) passed the HTTP and TCP relay flows on Ubuntu 24.04, macOS 15 Aqua and Windows Server 2025, and component checks across all three. The [batched writer CI](https://github.com/morzelowski/WireSift/actions/runs/46535325049) also passed the QA flow on all three systems with two exchanges, a Unicode note, locale switching and bookmark-only navigation after restart. See [verification.md](docs/verification.md).

## Limits and next task

One capture mode can run at a time. Both listeners bind to IPv4 loopback in the desktop app. Local origins or relay destinations may also use IPv6. HTTP stores forwarded headers and bounded body previews with Content-Length request framing. Relay records byte stream observations, so retransmissions and packet gaps require passive capture or import. Passive capture, WebSocket, HTTP/2, CONNECT, HTTPS protocol provenance and project sharing remain open. Verified origin TLS and encrypted project storage are separate features. Projects currently store data in ordinary SQLite.

The authorized bootstrap commit was placed on the previously empty `main`. Work increments are fast-forwarded on the working branch via GitHub. Start the next increment from the verified branch head.

The application and installers were verified at `26047d0`. The [component and desktop CI](https://github.com/morzelowski/WireSift/actions/runs/46536623404) passed on all three hosted systems. The [Debian prototype](https://github.com/morzelowski/WireSift/actions/runs/46536623404/artifacts/15433513184) passed install, upgrade, window launch, and removal. The [Apple Silicon DMG](https://github.com/morzelowski/WireSift/actions/runs/46536623136/artifacts/15434087546) passed image and ad-hoc signature checks and opened from the mount and a temporary installed copy. The [Windows x64 installer](https://github.com/morzelowski/WireSift/actions/runs/46536623136/artifacts/15434062284) passed per-user installation, opening and closing the installed app, and removal. Each archive contains SHA-256 checksums. See [distribution.md](docs/distribution.md) for the build steps and test scope.

The [first benchmark](docs/benchmark-results.md) persisted every measured response at 250 requests/s in three short trials. Under the 32-client workload, the proxy delivered 42.8–54.4% of direct response throughput and the project missed 7,159 of 13,390 successful responses. The harness separates client errors from missing successful responses. Burp performance, long-run memory, and release thresholds remain open.

Support diagnostics now store bounded event codes and aggregate counts separately from projects. The Linux smoke provoked a TLS failure, found the same capture session in Support, exported a warning-only report, and reopened the diagnostic store in a fresh process. See the [diagnostic GUI test](tests/gui_diagnostics_smoke.py).

The HTTP writer now commits up to 32 queued exchanges atomically, and its UI has separate listener and queue drop counters. The [matched recheck](docs/benchmark-results.md#batched-writer-recheck) persisted all 11,988 successful responses at 32 clients. It still recorded 22,420 client errors and only 28.1–54.0% of direct throughput. The hard-load acceptance target remains open.

The [fixed HTTP pool run](docs/benchmark-results.md#bounded-listener-worker-pool) reduced saturated client errors to 837 and raised throughput to 74.7–84.2% of direct, while 8,230 successful responses missed the overloaded writer queue. Next, isolate writer batch and checkpoint costs with full durability. Also integrate per-client launch with child-only routing, verified TLS details and an optional encrypted project backend. CONNECT, WebSocket Upgrade, passive capture/PCAPNG and correlation remain protocol and workflow milestones. A Burp Pro installation, signing identities, instrumented desktop accessibility, and multi-hour lab time remain release inputs. See [TLS and release acceptance](docs/tls-release.md) for security and platform fixtures.
