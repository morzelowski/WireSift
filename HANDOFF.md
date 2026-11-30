# WireSift handoff

## Current checkpoint

Branch `work/http-capture` begins with the HTTP capture-to-reopen slice. WireSift runs in Tk with Python 3.12 and SQLite, using only the standard library. The prototype is a basis for measuring the workflows and runtime, with the release stack still open.

Create a project, start the proxy for a configured loopback HTTP origin, send a request from a configured client, inspect the request and response in history, then close, reopen and search. Successful exchanges are saved automatically. History pages contain at most 200 rows. A bounded background queue commits SQLite rows and reports skips and failures. The English and Polish interface follows the system language on first launch and stores manual changes.

## Reproduce the checkpoint

- Run `python3 -m wiresift` from the repository root. See [README.md](README.md) for a manual synthetic exchange.
- Run `python3 -m unittest discover -s tests -v` for storage, proxy, and localization checks.
- Run `python3 -m tests.gui_smoke` with a graphical display or `xvfb-run -a python3 -m tests.gui_smoke` on headless Linux.

## Verification

- Linux Debian 13 x86-64, Python 3.12.14, Tcl/Tk 9.0.4 with Xvfb, SQLite 3.53.1. The desktop smoke uses two independent processes, a real localhost client and origin, and native Tk widgets. It observed a synthetic POST with a 201 response, matched both bodies in the inspector, closed through the window callback, reopened through the app, and verified a negative and a matching query. File chooser selections are scripted. SQLite checks cover rollback and concurrent connections. Proxy checks cover streaming and bounded binary previews.
- macOS and Windows have planned unit-test jobs. Runtime, installation, and accessibility verification are pending.

## Limits and next task

The HTTP slice supports one configured IPv4 or IPv6 loopback origin through an IPv4 listener. Request bodies use Content-Length. Stored previews retain at most 16 KiB per body. CONNECT, WebSocket Upgrade, TLS decoding, and HTTP/2 are pending. Keep runtime platform and installation claims separate.

The GitHub repository was empty with `main` configured on initial inspection. The work branch is local at this checkpoint. Unix transport authentication was unavailable during the initial read attempt.

Next, add a separate TCP relay view and persist directional traffic into the existing project. Verify both directions, TCP half-close, and reopen in a fresh desktop process before starting passive capture.
