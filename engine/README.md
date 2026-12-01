# Rust HTTP capture

WireSift can run its HTTP listener in Rust and Tokio. The current development default is the Python listener. Both use the same local-only route, desktop views, background project writer, and SQLite schema. Choose the Rust listener explicitly after compiling the native extension.

From the repository root with CPython 3.12 or newer, a native C toolchain, and rustup installed. The interpreter and build tools must use the same CPU architecture.

```sh
python3 engine/build_extension.py
python3 -m wiresift --http-engine rust
```

On Windows, run the same commands with `python` from a developer shell configured for the MSVC toolchain. The build uses the pinned toolchain and lockfile, then installs the extension into the source checkout for the selected interpreter architecture. The prototype installer workflows still ship the Python default.

In the desktop, open or create a project, choose an HTTP or HTTPS loopback origin, and start capture. The Rust listener authenticates HTTPS origins using system trust and any public CA PEM selected in the desktop. It sends HTTP/1.1 to the configured origin and records one bounded preview per direction. The project can be reopened and searched from either engine.

## Runtime boundaries

- Rust owns listener admission, HTTP framing, upstream TLS, and the lifetime of each connection. At most 16 connections work concurrently and another 16 can wait for admission. Headers, previews, I/O idle time, and total connection time are bounded.
- The native extension runs in the desktop process. The Tokio listener sends completed exchanges to a bounded in-memory queue without waiting for Python. The Python adapter hands them to the shared project writer. Status counters account for rejected connections and records dropped before writing. Stop cancels open sockets and drains completed records before the project writer closes.
- Project credentials, annotations, localization, and project migrations stay with the existing desktop and storage layers. TCP relay stays on its current implementation. This slice covers verified upstream TLS and configured-origin HTTP/1.1 capture.

## Verification

```sh
cd engine
cargo fmt --check
cargo test --locked --features python
cargo clippy --locked --all-targets --features python -- -D warnings
cd ..
python3 -m unittest tests.test_native_capture -v
WIRESIFT_TEST_HTTP_ENGINE=rust python3 -m tests.gui_smoke
WIRESIFT_TEST_HTTP_ENGINE=rust python3 -m tests.gui_https_smoke
```

The focused tests exercise the normal project writer and compare a Rust capture with a later Python capture in the same project. The desktop smokes exercise the app's capture and inspection controls and reopen the saved data in a new process. Native package and encrypted-project parity are release checks before changing the default engine.

The lockfile is the dependency inventory for this increment. The direct runtime dependencies are Tokio (MIT), httparse and tokio-rustls (MIT or Apache-2.0), rustls-native-certs (Apache-2.0, ISC, or MIT), ring (Apache-2.0 and ISC), and x509-parser (MIT or Apache-2.0). The optional PyO3 adapter uses MIT or Apache-2.0. Collect the applicable notices from the full locked dependency graph before distributing the native extension.
