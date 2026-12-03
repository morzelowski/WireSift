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

The Apple Silicon, Linux and Windows x64 previews open current `.wiresift` and `.wiresiftx` projects from the project menu next to WireSift. Choose **New project…** there to create an empty plain project. Enter encrypted project passphrases in the native unlock dialog. Use **Proxy** to search HTTP history and **Target → Site map** to browse observed origins and paths. In builds with Rust capture, **Proxy settings** configures local HTTP listeners. Choose **Start capture** to view committed exchanges as they arrive. Search and inspect the exchanges while capture runs. Linux uses the Rust companion package. The separate capture workspace provides the other capture modes. [Apple Silicon package](packaging/macos/README.md#html-desktop-preview) · [Linux package](docs/distribution.md#html-workspace-on-linux) · [Windows package](docs/distribution.md#html-workspace-on-windows)

Choose **Open temporary project** in the project menu to start without a file picker. If you switch to a disk project, the same command returns to your temporary project during this session. WireSift stores its data in a private temporary directory and asks before discarding it on exit. Use **Create encrypted copy…** to keep the project for another session. An unexpected exit can leave the temporary file on disk.

In **HTTP history** or **Target → Site map**, select an exchange and open **Details → Inspector** beside the message previews. Expand the groups to read request attributes, query parameters, URL-encoded form fields, cookies and ordered headers. Encoded fields can show their recorded form. Each response cookie keeps its own attributes, even when several share a name. The pane identifies incomplete recordings and offers **Notes** for the selected exchange's note and bookmark.

In **Target → Site map**, select a host, directory or path and choose **Analyze branch**. To analyze several branches together, choose **Select branches**, then click each branch or press **Space** on it. Use **Analyze selection** to analyze up to eight marked branches. Overlapping branches count each saved exchange once, and URLs on different origins stay distinct.

The report counts observed URLs with parameters, without parameters and with incomplete data. It separates query-string names from URL-encoded form names. Select a parameter to see recorded examples, then open an example to inspect its request and response. Analysis checks up to 1,000 of the newest saved exchanges, honors **In scope only** and reports when its lists are limited.

Choose **Preview report** in the analysis panel to export the selected branches. Select **HTML** for a standalone document or **JSON** for structured data, inspect the preview, and choose **Save as…**. The export includes paths, coverage, parameter names and sample paths. If the project changes before saving, prepare a fresh preview.

Open **Search** to find literal text in saved HTTP headers, body previews or exchange notes. Choose a field, match case or limit the search to project scope as needed. Select a result to inspect its request and response. Use **Search older** to continue through the project. WireSift flags exchanges with incomplete search coverage. Stop active capture before using this workspace.

Open **Settings → Appearance** to change the theme, editor text size and table row spacing. In **Proxy → HTTP history**, use **Columns** to choose which metadata to show. The exchange number and path stay visible. Drag a panel divider or focus it and use the arrow keys to resize its panes. Double-click a divider to restore its original position, or choose **Reset panel sizes** in Appearance. WireSift saves these choices for the current desktop user across projects and launches.

Use Escape or the back button to return from Settings to the same selection and filter. **Proxy settings** goes straight to the listener editor on hosts with local capture.

In **Proxy settings**, the initial listener is `127.0.0.1:8080`. Open a project to configure up to eight IPv4 or IPv6 loopback listeners. Use distinct fixed ports or enter `0` for an automatically assigned port. **Save listeners** keeps the settings in the project. **Start capture** saves any changes before binding the group and displaying its actual endpoints. **Stop capture** releases the group.

Select **Start capture when this project opens** and save to start its listeners automatically on reopen. New projects and older projects without saved listener settings start manually. Project copies retain the saved listener group and the automatic start setting.

Open **Command palette** from the title bar or press **Ctrl+K** on Windows and Linux or **⌘K** on macOS. **Ctrl+Shift+P** and **⌘⇧P** also work. Type a command or category, choose a result with the arrow keys, and press Enter. The palette offers available project, workspace, settings and selected-exchange actions. It puts recent commands first during the session. Press Escape to return to the previous control.

To compare two saved exchanges, select a row in **HTTP history** and choose **Set baseline**. Select the second row, using search or paging as needed, and choose **Compare**. Switch between requests and responses, or between Raw and Hex, in the side-by-side view. Notices identify clipped or missing data. Press Escape or choose **Back to history** to return to the same selection.

To compare saved resource maps, open **Target → Compare site maps** and choose **Set baseline**. Open the second project or let the current project record more data, then stop capture and choose **Compare current project**. WireSift groups saved exchanges by origin, path and HTTP method, then compares their observed response status codes. Filter the results and select a row to inspect the most recent matching exchange in the current project. The baseline stays available until you clear it or quit.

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

HTTP history shows the exchange number, host, method, path, status, response body size, duration, time and bookmark. Search by method, URL or status. In the HTML desktop app, open **Filters…** to combine text search with a status class and **Bookmarks only**. Select **5xx** to show server error responses for the current search. Click **Filters on** to view the full history and **Filters off** to restore your criteria.

The **Source** column identifies exchanges captured by Proxy and records imported from HAR. In **Filters… → Source**, select either source or show both. The filter also works while capture is running. Select a HAR entry to see its archive name and entry number in the Inspector.

Choose **Target → Site map** to browse the recorded origins and paths in a resizable tree on the left. Expand a resource and select an exchange to show its messages on the right. Resource names omit query strings and fragments. The selected exchange still opens with its recorded request and response. Use **Older** and **Newer** to change pages, or **Refresh** to read the current page again. In a narrow Target window, **HTTP Details** switches the right pane between the messages and their details. Returning to **HTTP history** restores its filter, page and selection.

In the HTML desktop app, open **Target → Scope** to add include and exclude rules, then choose **Save scope**. A prefix can specify an HTTP or HTTPS scheme, a port, a path and whether to include subdomains. A rule with no scheme applies to both schemes. Exclude rules take precedence. Choose **In scope only** independently in **Site map** and **HTTP history**. This filter uses the saved rules and preserves the recorded exchanges.

Open **Target → API definition** to compare a local OpenAPI 3.x or Swagger 2.0 definition with saved HTTP exchanges. Choose a JSON or YAML file and select an observed HTTP or HTTPS origin. For a service deployed under a different base path, enter that path and choose **Compare again**. An empty origin shows the declared routes by themselves.

The comparison distinguishes declared, observed, matched and ambiguous routes. Select an exchange number to inspect its recorded request and response. Results use a bounded, newest-first sample of up to 1,000 project records and report skipped data. The matcher supports literal paths and single-segment path parameters. External references, server overrides and unsupported patterns remain outside the comparison.

Open **Target → Passive review** and choose **Run review** to check the newest 200 saved responses for selected cookie and response-header observations. **In scope only** applies saved scope rules before sampling. The view reports checked responses, skipped records and whether older entries fall outside the sample. Select an observation for a suggested correction or choose **View saved exchange** to inspect the recorded messages. **Activity → Recent** shows progress while the review runs.

The review reads recorded headers from the project, including eligible HAR imports. It checks for cookies missing `Secure` under HTTPS, `SameSite=None` cookies missing `Secure`, missing HSTS for eligible HTTPS sites and missing `X-Content-Type-Options` for certain document and script responses. It skips records without usable headers or with partial HAR response headers. These observations refer to the sample and the review sends no requests.

Choose **Preview report** to include the visible observations or just the selected one. The JSON shows the checks, exchange IDs, counts, sources and sample coverage. It excludes URLs, cookie names and values, header values and bodies. **Save JSON…** saves the exact preview to a new file without overwriting an existing file.

In **HTTP history → Filters…**, name and save the current search text, status class and **Bookmarks only** setting. Choose a saved filter and select **Apply**. **Source** and **In scope only** are set independently. Removing a saved filter leaves the current results in place. Stop capture to save or remove a filter. Both desktop apps use the same project presets, including in encrypted copies.

While you inspect a selected HTTP exchange or TCP connection, WireSift saves new records and keeps the current page visible. Choose **Show New Entries** to load the latest matching results.

Select an HTTP exchange and press `Enter` in the history table, or choose **View → Inspect HTTP Exchange…**. Switch between the request and response with `Ctrl+Tab`. Each tab shows recorded headers and a body preview in Text or Hex. The preview reports missing or truncated data. Drag the divider to adjust the headers and body. With the divider focused, use the Up and Down arrow keys to resize. `Esc` closes the inspector and returns focus to history.

To compare two saved exchanges in one project, select the baseline and choose **View → Set HTTP Comparison Baseline** or press `Ctrl+Shift+B` (`⌘⇧B` on macOS). Select the second exchange and choose **View → Compare with Exchange #…** or press `Ctrl+Shift+D` (`⌘⇧D` on macOS). The Request and Response tabs show the two exchanges side by side with their IDs. The comparison works offline, labels missing or truncated previews, and reports when the available evidence is insufficient to determine a match.

In the HTML desktop app, use **Set baseline** on the first HTTP history row and **Compare** on the second. **Words** highlights changes in the recorded message text. **Body bytes** highlights changes in the exact saved body bytes. **Sync scrolling** moves both panes together. The comparison labels missing previews and large changes that are shown as a single block.

For an exchange with saved client socket information, choose **View → Find Client TCP in Packet Captures…**. Select an archive from the same clock and choose **Find Opening SYN**. A single match opens the candidate frame. When several frames match, choose one to inspect. **Back to HTTP** restores the originating history view. To start from a capture, select an opening SYN and choose **Find HTTP Exchanges…**. The reconstruction window has a **Timeline** tab for archived frames and the candidate exchange’s recorded timing. [Packet capture guide](docs/packets.md#find-client-tcp-from-http-history)

In the HTML desktop app, open **Decoder** directly or choose **Decode body** from a recorded request or response. The source notice shows how much of a saved body is available, including incomplete HAR content. Choose URL encoding, Base64, Base64url, Hex, HTML entities, Binary, Octal or GZIP. Binary and Octal represent each byte with fixed-width digits. HTML entities work on UTF-8. Base64url produces unpadded output and reads canonical padded and unpadded input. [Base64url format](https://www.rfc-editor.org/rfc/rfc4648.html#section-5)

GZIP encodes to Hex bytes. To reverse it, choose **Use as input**, then choose **Decode** and **Apply**. The app bounds decompressed output and shows bytes in Hex when a text field would change them. GZIP requires a desktop web view with compression stream support.

Turn on **Selection only**, select part of the input and choose **Apply**. Hex selection requires whole bytes. **Use as input** passes the result to the next operation. **Step history** keeps the last 20 successful transformations in the current window. Select a step to restore its input, selection, operation and result. **Clear step history** keeps the current editor contents. Opening a different project clears the history and any working data taken from the previous project.

In the classic HTTP inspector, select Request or Response and choose **Base64…** to encode or decode its complete stored body. Use Text or Hex to inspect the result. This decoder accepts standard Base64 with its required padding.

The HTTP view records forwarded headers and bounded body previews. A project may contain sensitive local traffic. Store it in a private location and copy it only after closing the application.

## Save Workbench drafts

In the HTML desktop app, select a recorded HTTP exchange and choose **Open in Workbench** in its Request panel. The draft opens with the recorded target and one editable HTTP request message: request line, headers, an empty line and body. Edit it in **Raw** or **Hex**, check the target service separately, then choose **Send** for an explicit HTTP or verified HTTPS request. You can send while Proxy capture is running; the response remains in the current Workbench session until you save it. The response pane shows the message, size and timing; use per-tab history to inspect or restore an earlier sent request. A changed target requires confirmation for each send because the copied message may contain sensitive data. This source workflow currently sends HTTP/1.1 with a bounded 4 KiB request body.

Choose **Duplicate draft** to create an editable variant with its own name and an empty response history. Send the variant from Workbench when you are ready. Under **Compare with**, choose the original exchange, the baseline pinned in HTTP history, or another open draft. **Compare** opens the two requests side by side. Switch to **Response** to review any selected saved outcomes with their status, timing when available, and the request they came from. **Words** highlights changes in the displayed message. **Body bytes** compares the stored bytes and identifies incomplete data. **Back to Workbench** returns to the same draft.

Choose **Save Workbench** to store the named tabs, current drafts, and response history in the open project. If capture is running, stop it before saving. Open that project and select **Workbench** to restore the saved session. Opening a project, browsing history, and restoring a draft do not send requests. Workbench data in `.wiresiftx` is stored under the same encryption as the rest of the project.

Open **Variants** in the main tool row to browse saved variants in the current project. Select a row to compare it with its original exchange or open it in Workbench to edit and send it. Returning from either action restores the selected row.

## Compare saved messages and pasted data

Open **Comparer** from the main tool row. For each side, paste up to 4,096 bytes of **UTF-8 text** or **Hex bytes**, or choose a saved request or response from the current HTTP history page. In the Proxy or Site map message inspector, **Compare…** fills an explicitly chosen side with the inspected request or response.

**Compare** opens the side-by-side result. **Words** compares displayed text and **Body bytes** compares exact available bytes. **Headers** isolates the recorded header fields in their original order, including repeated fields. **Metrics** shows sizes and recorded response statuses and timings where available. **Swap sides** reverses the results and their deltas. **Back to inputs** keeps the two original source choices available for editing. The window clears the inputs and selections when another project opens.

## Analyze saved HTTP statistics

Open **Statistics** in the main tool row with capture stopped. Choose an HTTP history source, optionally apply the project scope, and select **Analyze sample**. Statistics summarizes the newest 500 matching exchanges at most. It shows status counts, duration and response body size distributions, and the p50 and p95 of available measurements. Missing measurements appear separately from zero. The analysis reads the selected project without sending requests or writing results to it.

## Organize recorded exchanges

In the HTML desktop app, select an exchange in HTTP history or the Site map and choose **Add to Organizer**. Create a named collection, then move or copy an Inbox item to it. Each item has its own note and review status.

Choose **Save Organizer** to keep the collections and read-only request and response previews in the project. Reopen **Organizer** to inspect the saved previews. Copies of the same exchange share a snapshot and keep their own notes and status. Data in an encrypted project remains encrypted.

## Connect a local AI client

WireSift exposes redacted HTTP history to a local MCP client after you choose a project and approve access in the desktop window. The standalone HTML workspace includes the same read-only tool with native consent. Installed verification of the Windows HTML launcher is pending. Follow the [MCP configuration and verification guide](docs/mcp.md) for your operating system.

## Store an encrypted project

In a build with the supported SQLCipher runtime, choose **Project → New Encrypted Project**, use the `.wiresiftx` suffix, and set a passphrase. Capture, search, note, bookmark and reopen work inside the encrypted project. Keep the passphrase in a private place and use **Open Project** to unlock the file. Close the project before copying it. The application stores the project and its transactional data as authenticated ciphertext.

Existing `.wiresift` projects continue to open in their original SQLite format. The [encryption guide](docs/encryption.md) describes the runtime check, development verification and backup boundary.

With a project open, choose **Project → Create encrypted copy…**, select a new `.wiresiftx` file and enter the copy's passphrase twice. In the HTML desktop app, stop capture before starting the copy. The same command backs up an existing encrypted project. The snapshot contains committed project data. To recover it on another system with a compatible SQLCipher runtime, transfer the new file and select **Open project…** with the copy's passphrase.

## Capture from a chosen program

In an HTML build with bundled Chromium and the current Rust runtime, start capture, select **Open browser** in Proxy, and enter a public website or local service address. If several listeners are running, choose one first. A `0.0.0.0` listener is reached through `127.0.0.1`. Stopping capture or closing WireSift closes the browser.

New projects enable HTTPS inspection by default. The listener records supported HTTP/1.1 messages from inspected HTTPS tunnels. With inspection off, Chromium can open HTTPS sites, but their encrypted requests do not appear in HTTP history; the Proxy browser control explains this state. HTTP/2 inside inspected tunnels is not yet supported.

The bundled Chromium uses an isolated, application-owned profile and automatically configures trust in WireSift’s public local CA before opening an inspecting session. Chromium verifies website certificates normally; WireSift also verifies the upstream certificate while inspecting HTTPS. If automatic trust setup fails, **Open browser** reports an error instead of opening with weakened certificate checks. With inspection OFF, WireSift relays an opaque tunnel and Chromium verifies the remote certificate; encrypted requests are absent from HTTP history. The macOS browser uses a mock Keychain in its isolated profile to avoid a Safe Storage prompt. External browsers can use **Settings → Network → Export CA certificate** and trust the exported public certificate according to their own policy. The local 0.1.51 app built from `d9419b1` and its certificate-bypass behavior are historical development evidence, superseded by this browser policy. A local 0.1.52 candidate `.app` completed native **Open browser** to public Google HTTPS, showed a secure connection in Chromium and saved `GET /` status 200 in WireSift history. The macOS public CA export also produced a 611-byte PEM. Pinned Linux Chromium 158 passed a local positive and negative certificate-control check; installed Windows HTTPS verification remains open.

In the classic desktop app, start capture, then select **Launch client**. Choose **Program**, browse to the executable and enter any arguments with one argument per line. The selected client must support HTTP proxy settings from its environment. This launch uses the displayed proxy address.

In the classic app, **New Chromium window** opens an installed Chromium-family browser with a separate temporary profile. For an installed macOS browser, select its executable under that browser's `Contents/MacOS` directory. The window opens at the configured fixed HTTP destination if one is set. Otherwise enter a local HTTP URL in the new window. Close the diagnostic browser while WireSift is open to allow the app to remove the temporary profile. The feature matrix tracks the HTML browser integration on each platform.

### Configure FoxyProxy

In the HTML desktop app, open **Proxy settings** and choose a listener address and port. Use `127.0.0.1` or `::1`, select `0.0.0.0` to bind all IPv4 interfaces, or enter a numeric IP assigned to this computer. The HTML listener accepts clients on this computer. For a wildcard listener, use `127.0.0.1` and the bound port as the proxy address in your local browser.

Start capture, select the running listener and choose **Copy Proxy Address**. In FoxyProxy, choose the **HTTP** proxy type and enter the listener's IP and copied port in separate fields. For example, on the default listener use host `127.0.0.1`. With an automatic listener, check the port after each start. To keep the address stable, stop capture and set a free fixed port in WireSift.

Use a separate browser profile and a FoxyProxy include pattern for each local HTTP service, such as `http://127.0.0.1:8000/*`. Select **Proxy by Patterns** from the FoxyProxy toolbar. Firefox normally bypasses loopback URLs. In the test profile, remove the selected host from **No proxy for** and FoxyProxy's **Global Exclude** if present. Set `network.proxy.allow_hijacking_localhost` to `true` in that test profile. Then open the service's own HTTP URL. A row in WireSift confirms that the request went through the listener. [FoxyProxy help](https://foxyproxy.github.io/browser-extension/src/content/help.html#global-exclude) · [Firefox loopback configuration](https://learn.microsoft.com/en-us/microsoft-cloud/dev/dev-proxy/how-to/intercept-localhost-requests#mozilla-firefox)

For other authorized sites, include the desired host in FoxyProxy and keep the **HTTP** proxy type for both HTTP and HTTPS URLs. The listener accepts valid destination ports, including local and private services. For HTTPS, Firefox establishes a `CONNECT` tunnel through the same listener. WireSift resolves destination names using the configured DNS preference. In **Proxy settings → DNS**, you can add up to 16 project-specific hostname overrides, enable or disable each one, and save the changes before starting capture. An override changes the connection address for the matching hostname while the HTTP Host header and HTTPS certificate name stay tied to the requested hostname. The saved overrides also apply to Workbench requests. Names without an enabled override use the system resolver. Enable **HTTPS inspection** in Proxy settings and trust the local CA in that browser to record supported HTTP/1.1 requests from a tunnel. [Inspect a configured HTTPS origin in the classic desktop](#inspect-a-local-https-origin)

## Inspect a local HTTPS origin

Enable **Fixed destination** and enter the address of a loopback service you operate, such as `https://localhost:8443`. WireSift checks the origin's certificate chain and the hostname or IP in that address. For a service using a private CA, select its public PEM CA certificate with **Choose CA certificate**. The choice applies to the current workspace session. Select **Use runtime roots only** to remove it.

The WireSift listener still accepts HTTP/1.1 and defaults to loopback. Configure your test client to send requests to this listener with the chosen HTTPS origin authority. Here is an origin-form request for a default listener on port `PORT`:

```sh
curl -H 'Host: localhost:8443' http://127.0.0.1:PORT/health
```

TLS protects the WireSift-to-origin leg. The local client leg uses plaintext and the project stores the captured message previews. Certificate verification failures appear in the capture status and do not create an exchange. Select a saved HTTPS row and open **TLS details** to inspect the negotiated version and cipher, certificate SHA-256 fingerprint, and expiry (UTC). The certificate or key file is never stored in the project. The client should use a URL host matching the certificate's subject alternative name. Present a DNS SAN for `localhost` or the matching IP SAN for a numeric address.

Run `python3 -m tests.gui_https_smoke` with a graphical session and an OpenSSL executable to verify wrong CA, hostname mismatch and reopen. The tests generate and delete ephemeral service keys. Public HTTPS tunnels preserve the HTTP protocol the browser and the server negotiate inside TLS.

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

In the HTML desktop app, stop capture, select an exchange in **HTTP history** or **Target → Site map**, and choose **Export…** beside the response. Review the exact output as **HAR 1.2 (Chromium)** or **JSON summary**, then choose **Save as…**. The report retains the recognized method, status, sizes and available timing. HAR uses a placeholder address and records the measured total duration, with unknown phase timings marked unavailable. The captured address, headers, bodies and project notes stay in the project. WireSift saves a new file without overwriting an existing one.

In the Tk desktop app, select a saved HTTP exchange and choose **View → Preview Exchange Evidence** or press `Ctrl+Shift+E` (`⌘⇧E` on macOS). The preview shows the exact JSON for export. It includes a recognized method, status, duration in whole milliseconds, and recorded request and response body sizes. Missing or unsupported values appear as `null`. You can add a short note for this report, which starts blank and stays separate from the project annotation.

Choose **Save Evidence…** and enter a new JSON filename. The file is unencrypted and contains only the previewed fields. The original URL, headers, bodies and project notes stay in the project. WireSift preserves existing output files and returns focus to the selected exchange when you close the preview.

## Import a HAR archive

Open a project, stop capture, and choose **Import HAR…** in **HTTP history**. Review the file, select the entries to keep, and choose **Import selected**. The preview reports skipped entries and identifies incomplete requests and responses. WireSift accepts HAR 1.2 files up to 16 MiB, reviews the first 200 archive positions, and retains up to 16 KiB per body.

The saved exchanges appear in HTTP history and the Site map with a **HAR** badge. The Inspector shows the archive filename and entry number. Raw and Hex reflect the stored archive representation, which can include content already decoded by a browser. Missing parts remain marked incomplete. Importing the same entry from the same file contents reports it as already present.

## Prepare a diagnostic report

In the HTML desktop app, open **Activity → Recent** to check local HTTP capture counters and the latest HAR import. The import can finish while you view its progress. Use **Activity → Diagnostics** to search, filter and refresh the operational log. Select an entry to see its meaning, suggested checks when available, exact recorded UTC time, total count and recent entries from the same capture session. Diagnostics is available before opening a project.

In the classic desktop app, use **Support → Diagnostics → Export visible rows** to save the filtered report as JSON. Both apps use the same local diagnostic store, separate from project history. It keeps up to 1,024 events within 1 MiB and excludes captured URLs, payloads, headers, certificate paths and process arguments.

## Import a packet capture

Open **Project → Packet captures**, select **Import capture**, and choose a PCAP or PCAPNG file. Inspect saved packet metadata by frame and timestamp. Select a TCP row and use **Find source endpoint** to see either direction for that endpoint within the same source. The details show TCP flags, sequence and acknowledgment numbers, and captured body length when it can be decoded. Capture-reported loss and truncation are shown separately.

Use **Show TCP pair** on a decoded TCP row to filter both exact endpoints, including ports, within its import, section and interface. The view shows observations for the displayed page. Use **Clear TCP pair** or press Escape to return to the previous packet view. [Packet metadata and observation scope](docs/packets.md)

With the current Rust capture module available, select a decoded TCP row and choose **Reconstruct stream…** or press Return. Select the original PCAP or PCAPNG file. WireSift verifies the source, then shows ranges for each direction and lets you open a frame that supplied observed evidence. [Archived TCP reconstruction](docs/packets.md#archived-tcp-reconstruction)

Packet metadata is saved in the project. WireSift retains the source basename and file hash, along with packet and interface metadata. The original file is needed for payload analysis. The importer accepts files up to 1 GiB along with bounded interface, block and packet counts. Stop any running capture before importing. [Packet formats and limits](docs/packets.md)
