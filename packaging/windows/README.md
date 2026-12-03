# Windows HTML workspace browser

The Windows x64 HTML installer can bundle the pinned portable Chromium payload alongside native capture. The installer uses the folder `Chromium` inside the application directory. Builds can omit the browser to keep the smaller development installer.

Supply the x64 ZIP, the upstream Chromium `LICENSE` from version `158.0.8127.88`, and the complete HTML credits from that exact browser. The packaging helper verifies all three SHA-256 values before staging. The publisher archive is listed under [ungoogled-chromium 158.0.8127.88-1.1](https://github.com/ungoogled-software/ungoogled-chromium-windows/releases/tag/158.0.8127.88-1.1). The build uses the files you provide locally.

```powershell
.\packaging\windows\build.ps1 -HtmlWorkspace -IncludeNativeCapture `
  -NativeCaptureNotices $rustNotices -SqlcipherWheel $wheel `
  -ChromiumArchive $archive -ChromiumLicense $license -ChromiumCredits $credits
.\packaging\windows\smoke-html.ps1 -Installer $installer -RequireNativeCapture -RequireChromium
```

The smoke verifies every installed browser file, the original license and credits, and removal on uninstall. With native capture running, the window test opens Chromium through the normal **Open browser** action. The capture-close scenario opens the browser and closes the window during capture.

The app opens Chromium in an isolated incognito window with the selected running listener as its proxy. A dedicated profile lives under the current user's local application data. Bundled Chromium launches with `--ignore-certificate-errors`; it requires no CA import. WireSift validates upstream TLS when HTTPS inspection is ON. With inspection OFF, the bundled browser still ignores certificate errors and WireSift relays opaque TLS, so the remote certificate is not validated in this path. External browsers need WireSift's exported public CA for HTTPS inspection. Installed Windows verification of the new HTTPS launch path is pending. The app checks for managed policies that override the dedicated profile or proxy. The Chromium sandbox and Windows profile encryption apply. WireSift closes its Chromium process group when capture stops or the window closes.
