# macOS Apple Silicon prototype

Build on `macos-15` with `actions/setup-python@v5` configured for CPython `3.13.17` and `architecture: arm64`. GitHub lists this runner as arm64 and publishes a matching Python runner build. The wheel lock pins PyInstaller and every build dependency on this platform. The script records the commit, OS, Python and wheel versions, and the bundled module and native library inventory. Build inputs can be repeated on the same runner image. DMG byte identity across builds remains unmeasured. [GitHub-hosted runners](https://docs.github.com/en/actions/reference/runners/github-hosted-runners) · [Python runner builds](https://github.com/actions/python-versions/blob/main/versions-manifest.json) · [PyInstaller 6.22.3](https://pypi.org/project/pyinstaller/6.22.3/)

From the checkout root in a graphical macOS session, run the following commands.

```bash
notices=$(mktemp -d "${TMPDIR:-/tmp}/wiresift-notices.XXXXXXXX")
wheel_dir=$(mktemp -d "${TMPDIR:-/tmp}/wiresift-wheel.XXXXXXXX")
python3 packaging/macos/prepare-notices.py "$notices"
bash packaging/macos/build-sqlcipher-wheel.sh "$wheel_dir" "$notices"
wheel=$(find "$wheel_dir" -type f -name 'sqlcipher3-*.whl')
test -f "$wheel" && WIRESIFT_SQLCIPHER_WHEEL="$wheel" bash packaging/macos/build-dmg.sh . 0.1.0 dist "$notices"
WIRESIFT_VERIFY_SQLCIPHER=1 bash packaging/macos/smoke-dmg.sh dist/WireSift-0.1.0-prototype-macos-arm64.dmg
```

The wheel build uses the macOS SDK selected by `xcrun`, verifies the standard headers before building, and checks the wrapper, OpenSSL, and SQLCipher notice against pinned SHA-256 digests. The mounted and copied bundle probes create, inspect, and reopen disposable encrypted projects.

The build produces a read-only DMG with `WireSift.app` and a Finder shortcut to Applications. The app has an ad-hoc signature, a numeric bundle version and an arm64 executable. It uses the PyInstaller placeholder icon. The smoke checks the disk image, verifies the mounted app signature and finds a normal on-screen window owned by the launched bundle. It copies the app to a temporary user-writable `Applications` directory, detaches the disk image, and repeats signature and window verification on the installed copy. Launches have a 15-second deadline. Cleanup removes only the isolated test copy. [PyInstaller Mac app bundle guide](https://pyinstaller.org/en/stable/usage.html#building-macos-app-bundles) · [PyInstaller macOS signing notes](https://pyinstaller.org/en/stable/feature-notes.html#macos-binary-code-signing) · [Apple window metadata API](https://developer.apple.com/documentation/coregraphics/cgwindowlistcopywindowinfo(_:_:))

## Notices and distribution

- PyInstaller's GPL exception permits generated applications to use the source owner's chosen licensing terms. The dependency terms still apply. The project keeps PyInstaller and its build dependencies in a separate build environment. [PyInstaller license and exception](https://pyinstaller.org/en/stable/license.html)
- The bundle contains the exact upstream CPython license and Tcl/Tk notices collected by `prepare-notices.py`. Tcl and Tk each publish `license.terms` for their tagged source release. The generator also records the SQLite dedication and includes the exact OpenSSL 3 license when the build runtime uses that library. The bundle preserves the copyright of WireSift's respective authors. [CPython license](https://docs.python.org/3.13/license.html) · [Tcl/Tk license](https://www.tcl-lang.org/software/tcltk/license.html) · [OpenSSL license](https://openssl-library.org/source/license/) · [SQLite public-domain dedication](https://sqlite.org/copyright.html)
- Review `macos-library-links.txt`, `macos-bundle-contents.txt` and `macos-python-contents.txt` against the notices before commercial distribution. Review any redistributable libraries added by the runner's Python build and any packaged third-party Python modules. Capture the precise runner image and the digest from `macos-SHA256SUMS` with the test results.
- Developer ID Application signing, hardened runtime, notarization and stapling require the owner's signing and Apple notary credentials. Exercise Gatekeeper on a separately downloaded artifact before a public release. The prototype smoke uses a locally built artifact and directly launches each bundle's executable. [Apple distribution packaging](https://developer.apple.com/documentation/xcode/packaging-mac-software-for-distribution) · [Apple notarization requirements](https://developer.apple.com/documentation/security/notarizing-macos-software-before-distribution)

## HTML desktop preview

Build the HTML preview on Apple Silicon with macOS 13 or later, Xcode Command Line Tools, CPython, the locked build wheels and the Rust toolchain pinned in `engine/rust-toolchain.toml`. Use the SQLCipher wheel and notices generated in the commands above. The preview reads closed `.wiresift` and `.wiresiftx` projects in the current format. Close any other WireSift window using the project before opening it in the preview. Choose an encrypted project in the system file picker, then enter its existing passphrase in the native unlock sheet. The sheet accepts up to 1024 UTF-8 bytes and preserves leading and trailing spaces. Passphrases stay in the native selection and travel through the project helper’s private stdin. The HTML renderer receives the requested history or message data.

Choose **New project…** from the project menu and save with an unused name to create an empty `.wiresift` file. The project is selected after the complete file has been published. Choose **Target → Site map** to browse the origins and paths recorded on a bounded page. Returning to **Proxy** restores its own search and selection. In **Details → Note and bookmark**, edit the selected exchange and choose **Save**. If the save encounters a changed project or cannot be confirmed, the preview keeps that draft available to copy before reopening.

Open **Proxy → Proxy settings** to choose a loopback address and port. Port `0` lets the operating system choose a free port. Return to HTTP history and select **Start capture**. Configure a local HTTP client to use the displayed address. Its HTTP request chooses the loopback destination. In **Proxy**, search and inspect committed exchanges while the listener runs. New entries appear automatically at the top; older rows remain steady while you inspect them, and scrolling back to the top catches up. **Stop** closes the Rust listener and settles the project with its current history context. A connection in progress can be canceled at Stop. The separate capture workspace provides the other capture modes and editing for older projects.

Configure a local MCP client to run the HTML app's executable with `--mcp-stdio`. The first request for history opens a native consent window. Choose the project, review the client and confirm read-only access. The sharing window stays visible until you close it or choose **Stop sharing**. [MCP configuration and verification](../../docs/mcp.md)

```bash
python3 engine/collect_notices.py "$notices/RustCapture"
WIRESIFT_SQLCIPHER_WHEEL="$wheel" bash packaging/macos/build-html-app.sh . 0.1.7 dist/html "$notices"
python3 packaging/macos/smoke-app.py 'dist/html/WireSift HTML.app'
python3 -m venv "$wheel_dir/html-smoke"
"$wheel_dir/html-smoke/bin/python" -m pip install --no-index --no-deps "$wheel"
"$wheel_dir/html-smoke/bin/python" packaging/macos/smoke-html-app.py 'dist/html/WireSift HTML.app' --capture
```

The app bundles the approved SQLCipher runtime and the arm64 Rust capture module with their dependency notices. The build verifies the Rust module's stable Python ABI and the deep ad-hoc signature, checks the helper's private pipe entry point and verifies that the bundle excludes Tk. By default it provides a separate DMG and SHA-256 manifest. Set `WIRESIFT_APP_ONLY=1` to produce only the verified `.app` and build-runtime report for a local preview.

### Optional Chromium payload

Choose a specific Apple Silicon Chromium build and verify the publisher's download before extracting it. Set `WIRESIFT_CHROMIUM_APP` to the extracted `Chromium.app`, `WIRESIFT_CHROMIUM_LICENSE` to the upstream `LICENSE` from the exact source revision and `WIRESIFT_CHROMIUM_CREDITS` to the complete third-party credits HTML for that build. You can save the browser's real `chrome://credits` page as HTML. Some snapshots include a placeholder credits page. Leave the three variables unset for a development build without the browser. The build makes no Chromium downloads.

```bash
WIRESIFT_CHROMIUM_APP="$chromium_app" WIRESIFT_CHROMIUM_LICENSE="$chromium_license" \
  WIRESIFT_CHROMIUM_CREDITS="$chromium_credits" \
  WIRESIFT_SQLCIPHER_WHEEL="$wheel" bash packaging/macos/build-html-app.sh . 0.1.7 dist/html-browser "$notices"
```

The build copies the complete browser bundle into `Contents/Helpers/Chromium.app`. It records the version, source revision and signing method beside the preserved license and credits in `Contents/Resources/ThirdPartyNotices/Chromium`. A valid input seal stays intact. For snapshots with linker signatures and unsealed bundle resources, the build verifies the existing executable signatures before sealing locally from the helper apps up. It preserves signing flags and entitlements. The final strict verification checks both the nested browser and WireSift. Developer ID signing and notarization remain separate distribution steps.
