# WireSift

WireSift is a native desktop workspace for capturing and inspecting authorized diagnostic traffic. The first prototype records HTTP/1.1 exchanges with a local service in a searchable, persistent project.

## Run from source

Install Python 3.12 with Tcl/Tk support. On Linux, install the distribution's matching Tk package and use an active graphical session. On macOS and Windows, choose a Python distribution that includes Tk. Check the runtime with `python3 -m tkinter` (or `py -3.12 -m tkinter` on Windows).

From the repository root:

```sh
python3 -m wiresift
```

Open an existing project directly with `python3 -m wiresift path/to/project.wiresift`.

## HTML desktop preview

The Apple Silicon, Linux and Windows x64 previews open current `.wiresift` and `.wiresiftx` projects from the project menu next to WireSift. Choose **New project…** there to create an empty plain project. Enter encrypted project passphrases in the native unlock dialog. Use **Proxy** to search HTTP history and **Target → Site map** to browse observed origins and paths. Open **Details** beside the response to save a note and bookmark for the selected exchange. On Apple Silicon and Linux, **Proxy settings** configures the Rust local HTTP listener. Choose **Start capture** in Proxy to view committed exchanges as they arrive. Search and inspect the exchanges while the listener runs. Linux uses the Rust companion package. The separate capture workspace provides the other capture modes. [Apple Silicon package](packaging/macos/README.md#html-desktop-preview) · [Linux package](docs/distribution.md#html-workspace-on-linux) · [Windows package](docs/distribution.md#html-workspace-on-windows)

Open **Settings → Appearance** to change the theme from either workspace. Use Escape or the back button to return to the same selection and filter. **Proxy settings** goes straight to the listener editor on hosts with local capture.

To compare two saved exchanges, select a row in **HTTP history** and choose **Set baseline**. Select the second row, using search or paging as needed, and choose **Compare**. Switch between requests and responses, or between Raw and Hex, in the side-by-side view. Notices identify clipped or missing data. Press Escape or choose **Back to history** to return to the same selection.

## Capture a synthetic exchange

1. On a local test machine, run `python3 -m http.server 8000 --bind 127.0.0.1 --directory tests`.
2. Open WireSift, select **New Project**, and choose a new `.wiresift` file.
3. Open **Proxy → HTTP history** and select **Start Capture**. A new listener takes its destination from the local HTTP request. If you have a saved fixed route, open **Proxy Settings** and clear **Fixed destination** for this example.
4. Use the displayed loopback port in the next command. Replace `PORT` with that number.

   ```sh
   curl --noproxy "" --proxy http://127.0.0.1:PORT http://127.0.0.1:8000/test_l10n.py
   ```

5. Select the exchange to read the request and response. Close WireSift, restart it, then use **Open Project** and search for `test_l10n.py`.

Use **View → Find in History**, `⌘F` on macOS, or `Ctrl+F` on Windows and Linux to focus search in the active HTTP or TCP view. Press `Enter` to inspect a matching row, then use the arrow keys to browse. `Esc` clears the query while the search field has focus.

Open **Settings → Proxy** in the main window to manage up to eight HTTP listeners. Choose a listen IP and a port for each listener. The default IP is `127.0.0.1`. With **Fixed destination** cleared, the listener obtains the address of a loopback HTTP service from each request. Enable **Fixed destination** to keep a listener on one configured local HTTP or HTTPS service. Port `0` chooses an available port at startup. Use different numbers for fixed ports. The table shows each actual listener address after startup. The primary listener serves the client-launch action. Start and stop apply to the listener group, and all exchanges are saved in the current project.

Right-click an HTTP history row, or Control-click it on macOS, to inspect it, edit its note or bookmark, compare exchanges, preview redacted evidence, or find related TCP traffic. With the history table focused, use `Shift+F10` to open the same menu for the selected row.

Choose **Dark Violet**, **Light Violet**, or **Graphite** under **View → Appearance** to change the workspace and inspector together. Dark Violet is the default. WireSift remembers the theme you choose for later launches.

In **Proxy → HTTP history**, choose a row to see its request and response below the full-width table. The **HTTP Details** pane beside the messages shows the selected exchange's method, status, and recorded headers. Body size also appears in each message preview. Choose **Request** or **Response** in the pane to browse headers. Select a header to read its displayed value. Use the **HTTP Details** checkbox to hide or reopen the pane.

Use **Pretty**, **Raw**, or **Hex** in either message panel. Pretty indents complete JSON within the preview limits, Raw shows the recorded summary, headers and body as text, and Hex shows the captured body bytes with offsets. Each direction has its own format. Detaching a panel carries its format with it.

In **HTTP history** and **TCP Relay**, drag the divider below the history to give the table or previews more space. Drag a vertical divider to adjust the preview or details widths. To resize with the keyboard, Tab to a divider and press the arrow keys along its axis. WireSift remembers the proportions across launches. Use **View → Reset Traffic Layout** to restore the default proportions and dock any separate previews.

Choose **Detach** in a traffic preview to give that direction its own resizable window. The preview follows the selected row in its HTTP or TCP tab. Use **Show** in the original slot or **View → Open Preview in Separate Window** to bring it forward. Choose **Dock Back**, press `Esc`, or close the separate window to return it to its original slot.

WireSift restores previews left detached when it closed, with their last normal size. Opening a different project keeps the arrangement and clears the previous preview content. Saved positions are reused within confirmed work areas on Windows and the primary screen on macOS. The desktop places other windows. **View → Reset Traffic Layout** also recovers previews after a display change.

HTTP history shows the exchange number, host, method, path, status, response body size, duration, time and bookmark. Search by method, URL or status. Combine the text search with a status class and bookmarks. Select **5xx** to show server error responses for the current search.

Choose **Target → Site map** to browse the recorded origins and paths in a resizable tree on the left. Expand a resource and select an exchange to show its messages on the right. Resource names omit query strings and fragments. The selected exchange still opens with its recorded request and response. Use **Older** and **Newer** to change pages, or **Refresh** to read the current page again. In a narrow Target window, **HTTP Details** switches the right pane between the messages and their details. Returning to **HTTP history** restores its filter, page and selection.

Choose **Filters…** beside the HTTP status selector to name and save the current search text, status class and **Bookmarks only** setting. Select a saved filter and choose **Apply**, or press `Enter` in the list. Removing a saved filter leaves the current results in place. Saved filters belong to the project and are included in its encrypted copies.

While you inspect a selected HTTP exchange or TCP connection, WireSift saves new records and keeps the current page visible. Choose **Show New Entries** to load the latest matching results.

Select an HTTP exchange and press `Enter` in the history table, or choose **View → Inspect HTTP Exchange…**. Switch between the request and response with `Ctrl+Tab`. Each tab shows recorded headers and a body preview in Text or Hex. The preview reports missing or truncated data. Drag the divider to adjust the headers and body. With the divider focused, use the Up and Down arrow keys to resize. `Esc` closes the inspector and returns focus to history.

To compare two saved exchanges in one project, select the baseline and choose **View → Set HTTP Comparison Baseline** or press `Ctrl+Shift+B` (`⌘⇧B` on macOS). Select the second exchange and choose **View → Compare with Exchange #…** or press `Ctrl+Shift+D` (`⌘⇧D` on macOS). The Request and Response tabs show the two exchanges side by side with their IDs. The comparison works offline, labels missing or truncated previews, and reports when the available evidence is insufficient to determine a match.

For an exchange with saved client socket information, choose **View → Find Client TCP in Packet Captures…**. Select an archive from the same clock and choose **Find Opening SYN**. A single match opens the candidate frame. When several frames match, choose one to inspect. **Back to HTTP** restores the originating history view. To start from a capture, select an opening SYN and choose **Find HTTP Exchanges…**. The reconstruction window has a **Timeline** tab for archived frames and the candidate exchange’s recorded timing. [Packet capture guide](docs/packets.md#find-client-tcp-from-http-history)

In the HTTP inspector, select Request or Response and choose **Base64…** to encode or decode its complete stored body. The window shows the source exchange, original body and result. Use Text or Hex to inspect the result. The decoder accepts standard Base64 with its required padding. Operations stay local to the inspector.

The HTTP view records forwarded headers and bounded body previews. A project may contain sensitive local traffic. Store it in a private location and copy it only after closing the application.

## Connect a local AI client

WireSift exposes redacted HTTP history to a local MCP client after you choose a project and approve access in the desktop window. The standalone HTML workspace includes the same read-only tool with native consent. Installed verification of the Windows HTML launcher is pending. Follow the [MCP configuration and verification guide](docs/mcp.md) for your operating system.

## Store an encrypted project

In a build with the supported SQLCipher runtime, choose **Project → New Encrypted Project**, use the `.wiresiftx` suffix, and set a passphrase. Capture, search, note, bookmark and reopen work inside the encrypted project. Keep the passphrase in a private place and use **Open Project** to unlock the file. Close the project before copying it. The application stores the project and its transactional data as authenticated ciphertext.

Existing `.wiresift` projects continue to open in their original SQLite format. The [encryption guide](docs/encryption.md) describes the runtime check, development verification and backup boundary.

With a project open, choose **Project → Create Encrypted Copy** and set a passphrase for the new `.wiresiftx` file. Use the same command to back up an encrypted project. The snapshot includes committed exchanges and preserves the source project. To recover it on another system with a compatible SQLCipher runtime, transfer the new file and select **Open Project** with the copy's passphrase.

## Capture from a chosen program

Start capture, then select **Launch client**. Choose **Program**, browse to the executable and enter any arguments with one argument per line. The selected client must support HTTP proxy settings from its environment. This launch uses the displayed proxy address.

Choose **New Chromium window** to launch a Chromium-family executable with a separate temporary profile. The window opens at the configured fixed HTTP destination if one is set. Otherwise enter a local HTTP URL in the new window. On macOS, the browser executable is in the app bundle's `Contents/MacOS` directory. Close the diagnostic browser while WireSift is open to allow the app to remove the temporary profile. The launcher shows which executable started. The project still records traffic that reached the local listener, with process and window attribution tracked separately.

### Configure FoxyProxy for a local HTTP service

In **Settings → Proxy**, choose a loopback listener IP and a port. Use `127.0.0.1` or `::1` and keep **Fixed destination** cleared. The browser-to-listener protocol is HTTP/1.1. A fixed route can use a specific IP assigned to another interface, which makes the listener reachable on that interface.

Start capture, select the running listener and choose **Copy Proxy Address**. In FoxyProxy, choose the **HTTP** proxy type and enter the listener's IP and copied port in separate fields. For example, on the default listener use host `127.0.0.1`. With an automatic listener, check the port after each start. To keep the address stable, stop capture and set a free fixed port in WireSift.

Use a separate browser profile and a FoxyProxy include pattern for each local HTTP service, such as `http://127.0.0.1:8000/*`. Select **Proxy by Patterns** from the FoxyProxy toolbar. Firefox normally bypasses loopback URLs. In the test profile, remove the selected host from **No proxy for** and FoxyProxy's **Global Exclude** if present. Set `network.proxy.allow_hijacking_localhost` to `true` in that test profile. Then open the service's own HTTP URL. A row in WireSift confirms that the request went through the listener. [FoxyProxy help](https://foxyproxy.github.io/browser-extension/src/content/help.html#global-exclude) · [Firefox loopback configuration](https://learn.microsoft.com/en-us/microsoft-cloud/dev/dev-proxy/how-to/intercept-localhost-requests#mozilla-firefox)

Request-selected routing covers loopback HTTP. Browser HTTPS sends an HTTP CONNECT request, which the listener rejects. Use [the local HTTPS origin workflow](#inspect-a-local-https-origin) to inspect a configured TLS service.

## Inspect a local HTTPS origin

Enable **Fixed destination** and enter the address of a loopback service you operate, such as `https://localhost:8443`. WireSift checks the origin's certificate chain and the hostname or IP in that address. For a service using a private CA, select its public PEM CA certificate with **Choose CA certificate**. The choice applies to the current workspace session. Select **Use runtime roots only** to remove it.

The WireSift listener still accepts HTTP/1.1 and defaults to loopback. Configure your test client to send requests to this listener with the chosen HTTPS origin authority. Here is an origin-form request for a default listener on port `PORT`:

```sh
curl -H 'Host: localhost:8443' http://127.0.0.1:PORT/health
```

TLS protects the WireSift-to-origin leg. The local client leg uses plaintext and the project stores the captured message previews. Certificate verification failures appear in the capture status and do not create an exchange. Select a saved HTTPS row and open **TLS details** to inspect the negotiated version and cipher, certificate SHA-256 fingerprint, and expiry (UTC). The certificate or key file is never stored in the project. The client should use a URL host matching the certificate's subject alternative name. Present a DNS SAN for `localhost` or the matching IP SAN for a numeric address.

Browser HTTPS forward-proxy CONNECT and HTTP/2 are separate workflows. Run `python3 -m tests.gui_https_smoke` with a graphical session and an OpenSSL executable to verify wrong CA, hostname mismatch and reopen. The tests generate and delete ephemeral service keys.

## Verify

```sh
python3 -m unittest discover -s tests -v
python3 -m tests.gui_smoke
```

The desktop smoke needs a graphical display. On headless Linux with Xvfb installed, run `xvfb-run -a python3 -m tests.gui_smoke`.

The current verification and the next task are in [HANDOFF.md](HANDOFF.md).

Developers can build and select the optional [Rust HTTP capture engine](engine/README.md) from the source checkout.

## Inspect a TCP relay connection

1. Start a TCP service on loopback. Use a disposable service with synthetic traffic during verification.
2. Select **TCP Relay** and enter its endpoint, for example `127.0.0.1:8001` or `[::1]:8001`.
3. Select **Start Capture** and connect the client to the displayed WireSift address.
4. After the connection ends, select it to inspect each direction, the transferred byte count and whether EOF was observed. Search by endpoint or outcome after reopening the project.

The relay forwards byte streams from one configured loopback destination. It retains up to 16 KiB per direction and needs no packet capture privileges. An HTTPS client can connect to the TCP relay with its own configured certificate verification and the origin's expected identity. In that case the TCP view shows encrypted traffic bytes and TCP closure. The TLS verification and any HTTP response belong to the client and origin. Run `python3 -m tests.gui_tls_relay_smoke` for the opaque TLS fixture. Run `python3 -m tests.gui_relay_smoke` for the synthetic half-close and reopen exercise.

## Prototype installers

The branch CI publishes Debian-format Linux, macOS Apple Silicon, and Windows x64 prototypes. See the [downloads and package guide](docs/distribution.md) for commands, dependencies, and verification.

## License

WireSift is free for private, noncommercial use and for business use by businesses with up to 10 people, including B2B workers. For business use above that threshold or other permissions, email [dev.orzelowski@gmail.com](mailto:dev.orzelowski@gmail.com). [WireSift Free Use License 1.0](LICENSE)

## Mark an exchange for follow-up

Select an HTTP exchange, open **Note and Bookmark**, enter context, check **Bookmark**, and save. Use **Bookmarks only** after reopening the project to go directly to bookmarked exchanges. The file contains captured message previews and notes. Inspect what is in the project before sharing it under your organization's data handling rules.

The **Language** menu offers English, Polish, German, French, and Brazilian Portuguese. The interface remembers the selected locale across projects and launches.


## Export reviewed exchange evidence

Select a saved HTTP exchange and choose **View → Preview Exchange Evidence** or press `Ctrl+Shift+E` (`⌘⇧E` on macOS). The preview shows the exact JSON for export. It includes a recognized method, status, duration in whole milliseconds, and recorded request and response body sizes. Missing or unsupported values appear as `null`. You can add a short note for this report, which starts blank and stays separate from the project annotation.

Choose **Save Evidence…** and enter a new JSON filename. The file is unencrypted and contains only the previewed fields. The original URL, headers, bodies and project notes stay in the project. WireSift preserves existing output files and returns focus to the selected exchange when you close the preview.

## Prepare a diagnostic report

Open **Support → Diagnostics**. The report preview shows the local operational event log with UTC time, event, module, severity, opaque session ID and count. Select a severity, refresh the view, and use **Export visible rows** to save JSON containing the filtered events and stable event codes. The diagnostic store is separate from project history and retains the most recent 1,024 events within a 1 MiB database. WireSift never adds captured URLs, payloads, headers, certificate paths or process arguments to these events.

## Import a packet capture

Open **Project → Packet captures**, select **Import capture**, and choose a PCAP or PCAPNG file. Inspect saved packet metadata by frame and timestamp. Select a TCP row and use **Find source endpoint** to see either direction for that endpoint within the same source. The details show TCP flags, sequence and acknowledgment numbers, and captured body length when it can be decoded. Capture-reported loss and truncation are shown separately.

Use **Show TCP pair** on a decoded TCP row to filter both exact endpoints, including ports, within its import, section and interface. The view shows observations for the displayed page. Use **Clear TCP pair** or press Escape to return to the previous packet view. [Packet metadata and observation scope](docs/packets.md)

With the current Rust capture module available, select a decoded TCP row and choose **Reconstruct stream…** or press Return. Select the original PCAP or PCAPNG file. WireSift verifies the source, then shows ranges for each direction and lets you open a frame that supplied observed evidence. [Archived TCP reconstruction](docs/packets.md#archived-tcp-reconstruction)

Packet metadata is saved in the project. WireSift retains the source basename and file hash, along with packet and interface metadata. The original file is needed for payload analysis. The importer accepts files up to 1 GiB along with bounded interface, block and packet counts. Stop any running capture before importing. [Packet formats and limits](docs/packets.md)
