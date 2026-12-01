# Prototype packages and distribution

## Encrypted development builds

The Linux builds use an ABI-specific add-on alongside the base package. The macOS, Windows, and Ubuntu builds below come from `349295b`. The Debian archive comes from `5603be3` and contains both verified packages and their SHA-256 checksums. All four builds are development artifacts.

| Platform | Download | What the job verified |
| --- | --- | --- |
| Ubuntu 24.04 x64 | [Base and CPython 3.12 add-on](https://github.com/morzelowski/WireSift/actions/runs/46604443878/artifacts/15464614604) | Installed launcher, replacement of the add-on with the same SQLCipher binary, project reopen and purge. [Job](https://github.com/morzelowski/WireSift/actions/runs/46604443878/job/142493544632) |
| Debian 13 x64 | [Base and CPython 3.13 add-on](https://github.com/morzelowski/WireSift/actions/runs/46606351164/artifacts/15465544551) | The same checks with Debian's Python and Tcl/Tk. [Job](https://github.com/morzelowski/WireSift/actions/runs/46606351164/job/142500002322) |
| macOS 15 Apple Silicon | [Ad-hoc signed DMG](https://github.com/morzelowski/WireSift/actions/runs/46604443769/artifacts/15465421734) | Verified native encrypted capture and reopen from source, then checked encryption and window launch from the mounted image and a temporary installed copy. [Job](https://github.com/morzelowski/WireSift/actions/runs/46604443769/job/142493546053) |
| Windows Server 2025 x64 | [Unsigned Setup executable](https://github.com/morzelowski/WireSift/actions/runs/46604443769/artifacts/15464934677) | Verified native encrypted capture and reopen from source, then installed, checked encryption and window launch, and uninstalled. [Job](https://github.com/morzelowski/WireSift/actions/runs/46604443769/job/142493545634) |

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

## macOS

Follow the [Apple Silicon builder](../packaging/macos/README.md) with CPython 3.13.17 on a graphical macOS session. CI verified a mounted app and a temporary installed copy. Developer ID signing, notarization, Gatekeeper validation with a downloaded artifact, Intel macOS, and upgrades remain pending.

## Windows

Use x64 CPython 3.13.17 and Inno Setup 6.7.1. From the repository root in PowerShell, run the following.

```powershell
./packaging/windows/build.ps1
./packaging/windows/smoke.ps1 -Installer dist/windows/WireSift-Setup-0.1.0-prototype1-windows-x64.exe
```

The prototype is a per-user installer with five language options. Verification used the default English installer in silent mode and a native Windows Server 2025 window. Authenticode signing, upgrades and clean consumer Windows desktop testing remain open.

See the [license inventory](licenses.md), [platform verification report](verification.md) and [feature matrix](feature-matrix.md).
