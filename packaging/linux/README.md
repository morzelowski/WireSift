# Linux HTML desktop package

Run the Debian builder from the source checkout. A browserless HTML package remains available for development. To include Chromium, supply a verified Linux Chromium archive and the license and complete `chrome://credits` HTML from that exact build.

```sh
WIRESIFT_DEB_MAINTAINER="$maintainer" \
WIRESIFT_CHROMIUM_ARCHIVE="$archive" \
WIRESIFT_CHROMIUM_SHA256="$publisher_sha256" \
WIRESIFT_CHROMIUM_LICENSE="$license" \
WIRESIFT_CHROMIUM_CREDITS="$credits" \
  sh packaging/linux/build-deb.sh "$version" "$output" --html
```

The build checks the archive's publisher hash and derives the Debian architecture from its Linux ELF executable. The package installs the Chromium runtime under `/usr/lib/wiresift-html/chromium` and its notices under `/usr/share/doc/wiresift-html/chromium`. A pinned Chromium build can come from the [ungoogled Chromium Linux release](https://github.com/ungoogled-software/ungoogled-chromium-portablelinux/releases). Keep the release and its published digest with the build records.

The packaged Chromium uses its user-namespace sandbox and requires host support for unprivileged user namespaces. Start WireSift as a regular desktop user, start capture, then choose **Open browser** in Proxy. The browser uses a disposable Guest profile and a running same-device listener. The launcher reports a failure when the sandbox cannot start.
