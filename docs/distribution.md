# Building the Linux prototype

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

CI builds twice and compares the output, tests package installation and launch under Xvfb, removes the package, and attaches the .deb and checksum. [Verified Debian prototype](https://github.com/morzelowski/WireSift/actions/runs/46535325049/artifacts/15434565451). The checksum lets the user compare downloaded bytes with the CI artifact. A release channel needs a trusted signing identity and signed repository metadata. Verify a real version upgrade, clean installation with the intended runtime, user permissions, and removal on each supported distribution.

macOS and Windows package builds, signing, notarization, installation, upgrades, and removal remain pending. See [the feature matrix](feature-matrix.md) for platform evidence.
