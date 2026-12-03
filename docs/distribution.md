# Prototype packages and distribution

## Chromium in the HTML workspace

Prepare the pinned browser payload on the target build system. The preparation tool verifies the upstream archive's SHA-256 and extracts the full credits from that exact browser. The browser binaries and generated notices stay in the build output.

```sh
python3 -m pip install --only-binary=:all: --no-deps 'Brotli==1.2.0'
python3 packaging/prepare-chromium.py macos-arm64 dist/chromium-macos
```

Use `linux-amd64` or `windows-x64` for the other native targets. Add `--archive` and `--license` to use already downloaded copies verified against the same pins.

- macOS passes the prepared `Chromium.app`, `LICENSE.txt` and `Credits.html` through `WIRESIFT_CHROMIUM_APP`, `WIRESIFT_CHROMIUM_LICENSE` and `WIRESIFT_CHROMIUM_CREDITS` to `packaging/macos/build-html-app.sh`. Set `WIRESIFT_APP_ONLY=1` for a local `.app` build without a DMG. [macOS build](../packaging/macos/README.md#optional-chromium-payload)
- Linux passes the prepared tar archive, the digest in `SHA256.txt`, `LICENSE.txt` and `Credits.html` through `WIRESIFT_CHROMIUM_ARCHIVE`, `WIRESIFT_CHROMIUM_SHA256`, `WIRESIFT_CHROMIUM_LICENSE` and `WIRESIFT_CHROMIUM_CREDITS` to `packaging/linux/build-deb.sh VERSION OUTPUT --html`. The package uses Chromium's standard user-namespace sandbox.
- Windows passes the prepared ZIP, `LICENSE.txt` and `Credits.html` through `-ChromiumArchive`, `-ChromiumLicense` and `-ChromiumCredits` to `packaging/windows/build.ps1 -HtmlWorkspace -IncludeNativeCapture`. The prototype workflow supplies the pinned inputs and checks the installed payload.

Open **Proxy → Open browser** while a listener is running. The browser derives its proxy from the selected listener and closes when capture stops or WireSift closes. Each platform uses an isolated application-owned profile and automatically provisions trust in WireSift’s public local CA for HTTPS inspection. A provisioning failure blocks launch and reports an error. Chromium keeps normal certificate verification: during inspection, WireSift verifies the upstream certificate and the browser verifies WireSift’s per-site certificate; with inspection OFF, the browser verifies the origin through the opaque tunnel. External browsers need the exported public WireSift CA for HTTPS inspection and retain their own certificate policy. The 0.1.51 Apple Silicon app built from `d9419b1` verified public HTTPS history and public CA export under the superseded certificate-bypass policy. Its Chromium payload was re-signed ad hoc locally and the app was not notarized. A local 0.1.52 candidate `.app` passed native **Open browser** to public Google HTTPS with a secure Chromium connection and `GET /` status 200 in history; the public CA export dialog also worked. Pinned Linux Chromium 158 passed a local positive and negative certificate-control check. The Windows installed-package workflow now includes positive and negative synthetic HTTPS checks for pinned Chromium 158 and the frozen CA helper, but the exact-commit run has not passed yet. The combined native **Open browser** to public HTTPS history flow remains unverified on Windows.

## Development builds with MCP and the WireSift license

These artifacts were verified at [`00d4e8c`](https://github.com/morzelowski/WireSift/commit/00d4e8caf0f1783551986035d98f9d8f8a5fa253). Each includes the project license and the platform's local MCP launcher. The Linux archives contain the base, Rust, and SQLCipher packages plus SHA-256 checksums. The macOS image is ad-hoc signed. The Windows development installer is unsigned.

| Platform | Download |
| --- | --- |
| Ubuntu 24.04 x64 | [Base, Rust and SQLCipher](https://github.com/morzelowski/WireSift/actions/runs/46640246208/artifacts/15484946471) |
| Debian 13 x64 | [Base, Rust and SQLCipher](https://github.com/morzelowski/WireSift/actions/runs/46640246208/artifacts/15485521309) |
| macOS 15 Apple Silicon | [DMG](https://github.com/morzelowski/WireSift/actions/runs/46640246419/artifacts/15484338684) |
| Windows Server 2025 x64 | [Setup executable](https://github.com/morzelowski/WireSift/actions/runs/46640246419/artifacts/15486202652) |

The Windows portability job reopened a synthetic encrypted project created on macOS and verified its exchange, Unicode note, and bookmark. [Portability job](https://github.com/morzelowski/WireSift/actions/runs/46640246419/job/142623659975) · [MCP verification](mcp.md#development-verification)

## Development builds with optional Rust capture

These artifacts come from [`a14d5fd`](https://github.com/morzelowski/WireSift/commit/a14d5fd924a4eaae13eea08e2fd58beaed9ce329). The default launcher uses Python. The [engine guide](../engine/README.md#installed-development-builds) shows how to select Rust and run the installed capture check.

| Platform | Download | What the job verified |
| --- | --- | --- |
| Ubuntu 24.04 x64 | [Base and Rust add-on](https://github.com/morzelowski/WireSift/actions/runs/46618229237/artifacts/15472160276) | Installed the base app, added the native engine, captured and reopened a synthetic exchange, removed the add-on, launched the default desktop, and purged the base. [Job](https://github.com/morzelowski/WireSift/actions/runs/46618229237/job/142540806909) |
| Debian 13 x64 | [Base and Rust add-on](https://github.com/morzelowski/WireSift/actions/runs/46618229237/artifacts/15470974221) | Repeated the install, capture, reopen, launch and purge checks with the Debian runtime. Both Linux downloads include the base package, add-on, and SHA-256 checksums. [Job](https://github.com/morzelowski/WireSift/actions/runs/46618229237/job/142540807536) |
| macOS 15 Apple Silicon | [Ad-hoc signed DMG](https://github.com/morzelowski/WireSift/actions/runs/46618229638/artifacts/15471502334) | Mounted the image, checked encryption and Rust capture, launched Tk, detached the image, and repeated both checks and launch from a temporary installed copy. [Job](https://github.com/morzelowski/WireSift/actions/runs/46618229638/job/142540807859) |
| Windows Server 2025 x64 | [Unsigned Setup executable](https://github.com/morzelowski/WireSift/actions/runs/46618229638/artifacts/15471479123) | Installed per user, checked encryption and Rust capture, launched the normal desktop, and uninstalled the native engine with its notices. [Job](https://github.com/morzelowski/WireSift/actions/runs/46618229638/job/142540808729) |

The Linux links above include the Rust add-on. The encrypted Linux runtime is a separate package listed below. The macOS and Windows builds verify encryption and Rust capture with two independent probes. The packaged Rust probe uses a temporary plaintext project. The hosted portability job reopened a macOS encrypted copy on Windows using the verified SQLCipher runtime. [Portability job](https://github.com/morzelowski/WireSift/actions/runs/46618229638/job/142548795158)

## Installed encrypted Rust capture

Run the installed launcher with `--check-native-encrypted-capture` when both native runtimes are installed. The probe forwards a synthetic response through Rust, writes it using the normal project writer, and reopens the encrypted project. Both standalone probes are also available. [Runtime checks](../engine/README.md#installed-development-builds)

- Apple Silicon macOS with CPython 3.12.10 built and verified the development image at `d627140`. The mounted and copied apps passed all three probes, displayed their own Tk window, and closed. The DMG checksum passed.
- Ubuntu 24.04 with CPython 3.12.3 and Debian 13 with CPython 3.13.5 passed the installed package script at `4f1659e` in disposable emulated amd64 containers. Each ran the app package from that source tree with previously published, checksum-verified Rust and SQLCipher add-ons. The script reopened a project after upgrading the encryption add-on, ran the combined probe as `nobody`, and purged the three packages.
- Hosted development builds at `a58e74b` passed the combined probe on Ubuntu, Debian, macOS and Windows. The two Linux archives each contain the matched base, Rust and SQLCipher DEBs and their SHA-256 checksums. A separate Windows job reopened the encrypted copy from macOS. [Ubuntu archive](https://github.com/morzelowski/WireSift/actions/runs/46634085270/artifacts/15480382480) · [Debian archive](https://github.com/morzelowski/WireSift/actions/runs/46634085270/artifacts/15479978074) · [macOS DMG](https://github.com/morzelowski/WireSift/actions/runs/46634085230/artifacts/15481915436) · [Windows setup](https://github.com/morzelowski/WireSift/actions/runs/46634085230/artifacts/15481462994) · [Portability job](https://github.com/morzelowski/WireSift/actions/runs/46634085230/job/142600735572)

## Encrypted development builds

The builds below come from `b7eccaa`. Linux uses an ABI-specific add-on alongside the base package. The Debian archive contains both verified packages and their SHA-256 checksums. All four builds are development artifacts.

| Platform | Download | What the job verified |
| --- | --- | --- |
| Ubuntu 24.04 x64 | [Base and CPython 3.12 add-on](https://github.com/morzelowski/WireSift/actions/runs/46611022580/artifacts/15469036065) | Installed launcher, replacement of the add-on with the same SQLCipher binary, project reopen and purge. The Tk source run checked encrypted copy and backup. [Job](https://github.com/morzelowski/WireSift/actions/runs/46611022580/job/142515986692) |
| Debian 13 x64 | [Base and CPython 3.13 add-on](https://github.com/morzelowski/WireSift/actions/runs/46611022580/artifacts/15467872218) | The same checks with Debian's Python and Tcl/Tk. [Job](https://github.com/morzelowski/WireSift/actions/runs/46611022580/job/142515987112) |
| macOS 15 Apple Silicon | [Ad-hoc signed DMG](https://github.com/morzelowski/WireSift/actions/runs/46611022607/artifacts/15469115568) | Verified encrypted capture, copy and reopen from source, then checked encryption and window launch from the mounted image and a temporary installed copy. [Job](https://github.com/morzelowski/WireSift/actions/runs/46611022607/job/142515986966) |
| Windows Server 2025 x64 | [Unsigned Setup executable](https://github.com/morzelowski/WireSift/actions/runs/46611022607/artifacts/15469351858) | Verified encrypted capture, copy and reopen from source, then installed, checked encryption and window launch, and uninstalled. [Job](https://github.com/morzelowski/WireSift/actions/runs/46611022607/job/142515987277) |

## Earlier prototype builds

These packages were built from `26047d0`. Each archive contains the installer or image and its SHA-256 checksum.

| Platform | Prototype download | Hosted verification |
| --- | --- | --- |
| Debian-format Linux | [Versioned .deb](https://github.com/morzelowski/WireSift/actions/runs/46536623404/artifacts/15433513184) | [Install an older prototype, upgrade, launch under Xvfb, remove](https://github.com/morzelowski/WireSift/actions/runs/46536623404/job/142264136545) |
| macOS 15 Apple Silicon | [Ad-hoc signed arm64 .dmg](https://github.com/morzelowski/WireSift/actions/runs/46536623136/artifacts/15434087546) | [Verify image and ad-hoc signature, mount, launch, copy, launch installed copy, remove](https://github.com/morzelowski/WireSift/actions/runs/46536623136/job/142264135125) |
| Windows Server 2025 x64 | [Unsigned x64 Setup .exe](https://github.com/morzelowski/WireSift/actions/runs/46536623136/artifacts/15434062284) | [Silently install per user, open and close the installed window, uninstall, check registration](https://github.com/morzelowski/WireSift/actions/runs/46536623136/job/142264135484) |

## Linux

WireSift's Debian-format prototype uses the distribution's Python, Tcl/Tk, and SQLite. The package includes a desktop menu entry and a CLI launcher. The runtime dependencies are listed in the [package notices](../packaging/linux/copyright).

Build from a clean checkout with GNU core utilities, Git and dpkg. Use the same Git commit, maintainer string and dpkg version to compare reproducibility.

```sh
WIRESIFT_DEB_MAINTAINER='WireSift prototype <maintainers@wiresift.invalid>' \
  packaging/linux/build-deb.sh '0.1.0~prototype1' dist
(cd dist && sha256sum *.deb > SHA256SUMS)
```

Install on a disposable Debian 13 or Ubuntu 24.04 desktop and run `wiresift`.

```sh
sudo apt install ./dist/wiresift_0.1.0~prototype1_all.deb
wiresift
sudo apt remove wiresift
```

CI builds twice and compares the output. It tests a real package version upgrade from the earlier relay checkpoint, then launches and removes the updated package. A commercial channel needs signed repository metadata, clean distro installations with the intended runtimes and permission checks.

### HTML workspace on Linux

The `wiresift-html` development package opens the bundled workspace in a GTK window using the distribution's WebKitGTK 4.1 API. Install `wiresift-html-native-capture` to enable the Rust listener and `wiresift-encryption-runtime` to use encrypted projects. The base preview also works for editing and browsing closed projects without the Rust companion. [Ubuntu package](https://packages.ubuntu.com/noble/gir1.2-webkit2-4.1) · [WebKitGTK API](https://webkitgtk.org/reference/webkit2gtk/stable/signal.UserContentManager.script-message-with-reply-received.html) · [Encryption runtime](encryption.md)

Open or create a project from the project menu, then open **Proxy → Proxy settings** to select a loopback address and port. Leave the port at `0` to let the operating system choose one. Return to HTTP history, start capture and point a local diagnostic client at the displayed address. Its HTTP request chooses the loopback destination. WireSift displays saved, skipped, and failed counts during capture. The Proxy table adds new committed exchanges automatically while you view its newest rows. While you inspect older rows, it keeps your place and loads arrivals when you scroll back to the top. Search and message inspection stay available. Stop capture to close the listener and settle the project with its current filter and selection. An in-progress connection can be canceled at Stop.

Build the HTML package from a Git checkout with the same tools as the existing Linux package.

```sh
WIRESIFT_DEB_MAINTAINER='WireSift prototype <maintainers@wiresift.invalid>' \
  packaging/linux/build-deb.sh 0.1.6 dist --html
python3 engine/build_extension.py
python3 engine/collect_notices.py build/html-rust-notices
WIRESIFT_DEB_MAINTAINER='WireSift prototype <maintainers@wiresift.invalid>' \
  packaging/linux/build-native-deb.sh wiresift/_native_capture.abi3.so \
  build/html-rust-notices 0.1.6 0.1.6 dist --html
```

Build the companion from the approved release wheel for the target system Python. One output directory per distribution keeps the ABI-specific packages distinct.

```sh
python3 -m venv build/encryption-venv
WIRESIFT_DEB_MAINTAINER='WireSift prototype <maintainers@wiresift.invalid>' \
  bash packaging/encryption/build-encryption-deb.sh build/encryption-venv/bin/python \
  /path/to/verified-release 0.1.5 0.1.5 dist
sudo apt install ./dist/wiresift-html_0.1.6_all.deb ./dist/wiresift-html-native-capture_0.1.6_amd64.deb \
  ./dist/wiresift-encryption-runtime_0.1.5_amd64.deb
wiresift-html
```

To repeat the installed workspace smoke, run this from a graphical session with the three packages installed and the project source available.

```sh
PYTHONPATH=/usr/lib/wiresift-html:/usr/lib/wiresift:"$PWD" \
  /usr/bin/python3 -P -m tests.linux_html_smoke --capture
```

## macOS

Follow the [Apple Silicon builder](../packaging/macos/README.md) with CPython 3.13.17 on a graphical macOS session. CI verified a mounted app and a temporary installed copy. Developer ID signing, notarization, Gatekeeper validation with a downloaded artifact, Intel macOS, and upgrades remain pending.

## Windows

Use x64 CPython 3.13.17 and Inno Setup 6.7.1. From the repository root in PowerShell, run the following.

```powershell
./packaging/windows/build.ps1
./packaging/windows/smoke.ps1 -Installer dist/windows/WireSift-Setup-0.1.0-prototype1-windows-x64.exe
```

The prototype is a per-user installer with five language options. Verification used the default English installer in silent mode and a native Windows Server 2025 window. Authenticode signing, upgrades and clean consumer Windows desktop testing remain open.

### HTML workspace on Windows

Install the per-user **WireSift HTML** x64 development preview alongside the established desktop. The preview uses WinForms and Microsoft Edge WebView2 Evergreen Runtime. The installer includes the x64 .NET runtime and the project helper. Offline installation assumes the Evergreen Runtime is already present. The read-only MCP launcher asks for native project selection and approval. [Microsoft WebView2 Runtime](https://developer.microsoft.com/en-us/microsoft-edge/webview2/) · [MCP configuration](mcp.md)

The Rust capture build exposes **Proxy settings** for a loopback HTTP listener. Open or create a current-format project, choose a loopback address and port, then select **Start capture** in Proxy. Send authorized local HTTP traffic to the displayed address. Search or inspect the committed exchanges while the listener runs. Stop closes the listener and settles the project. Encrypted projects use the packaged SQLCipher runtime.

Use the .NET 10.0.404 SDK and the pinned Rust toolchain alongside the existing Windows build prerequisites. The native build below includes the checksummed SQLCipher wheel and the notices for the captured Rust dependency graph. A project-only build uses `-HtmlWorkspace` with the SQLCipher wheel. [Build the SQLCipher wheel](encryption.md) · [Rust toolchain](../engine/README.md)

```powershell
python engine/collect_notices.py dist/windows-rust-notices
./packaging/windows/build.ps1 -HtmlWorkspace -Version 0.1.6 -IncludeNativeCapture `
  -NativeCaptureNotices dist/windows-rust-notices `
  -SqlcipherWheel dist/windows-sqlcipher/sqlcipher3-0.6.5-cp313-cp313-win_amd64.whl
```

Open `dist/windows-html/WireSift-HTML-Setup-0.1.6-windows-x64.exe` and select **WireSift HTML** in the Start menu. To exercise installation, project operations, live capture and removal, use an isolated graphical Windows account and the same SQLCipher runtime in the testing Python. Pass the pinned MCP SDK test environment through `-McpSdkPython` to include the SDK consent check.

```powershell
./packaging/windows/smoke-html.ps1 -Installer dist/windows-html/WireSift-HTML-Setup-0.1.6-windows-x64.exe `
  -RequireNativeCapture -LegacyInstaller dist/windows/WireSift-Setup-0.1.0-prototype1-windows-x64.exe
```

See the [license inventory](licenses.md), [platform verification report](verification.md) and [feature matrix](feature-matrix.md).
