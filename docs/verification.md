# Prototype verification

The capture-to-reopen checks drive mapped Tk windows in two independent Python processes. Each recorded project, client and service uses disposable synthetic data on loopback. Native file chooser selections are scripted. This verifies the app's buttons, views, storage and search in the running toolkit. Human-operated file dialogs, screen readers and physical network interfaces have separate acceptance criteria.

## Platform evidence

The component suite and all three desktop flows passed at the [installer checkpoint](https://github.com/morzelowski/WireSift/actions/runs/46536623404). Package verification opens the compiled or installed app window. The desktop exercises separately drive the functional capture flows from source on each host.

| System | Component tests | Running desktop | Prototype installation |
| --- | --- | --- | --- |
| Linux | Ubuntu 24.04 CI and Debian 13 local tests | Tk under Xvfb verified HTTP, relay, and QA note and bookmark flows | Installed an earlier version, upgraded, opened the new version and removed it. [Package job](https://github.com/morzelowski/WireSift/actions/runs/46536623404/job/142264136545) |
| macOS | macOS 15 arm64 CI | Aqua Tk verified all three flows | Mounted the signed-for-local-testing image, launched from it and from a temporary copied installation, then removed that copy. [Package job](https://github.com/morzelowski/WireSift/actions/runs/46536623136/job/142264135125) |
| Windows | Windows Server 2025 x64 CI. The POSIX permissions test was skipped | Native Windows Tk verified all three flows | Installed per user, opened and closed the installed window, then uninstalled and checked removal. [Package job](https://github.com/morzelowski/WireSift/actions/runs/46536623136/job/142264135484) |

The project component tests cover rollback, concurrent reads and writes, migrations from v1 and v2, process exit before commit, and a simulated SQLite full condition. A real filesystem exhaustion test and a crash from inside the GUI still need verification. See the [project tests](../tests/test_project.py).

## Workflow exercises

| Role | Exercise observed in WireSift | Acceptance still to verify |
| --- | --- | --- |
| Developer | Captured a synthetic API POST and its 201 response, inspected both bodies, then found the exact exchange again by searching after restart. [HTTP smoke](../tests/gui_smoke.py) | Error-first navigation, WebSocket sequence, and comparison before and after a fix |
| QA | Captured two separate exchanges, bookmarked the relevant one, attached an original Unicode note, switched locale, and found the same exchange via Bookmarks only in a fresh process. [QA smoke](../tests/gui_annotation_smoke.py) | Sharing a selected subset with a reviewed redaction preview and observing a developer receive it |
| Network engineer | Observed a client FIN followed by a response in the other direction, inspected both FIN labels and byte previews, and searched for the saved connection after reopen. [Relay smoke](../tests/gui_relay_smoke.py) | Import or passive live capture, retransmission and gap analysis, and application-to-TCP navigation |
| Authorized assessor | Capture history, search, Unicode notes and bookmarks were exercised by the shared fixtures. | Project scope, side-by-side comparison and export of reviewed, redacted evidence in one continuous exercise |

These runs are scripted observations. The [research](research.md) records public workflow evidence, hypotheses and the method for trials with representative participants. Participant trials and timed, keyboard-only and screen-reader workflows remain open.

The HTTP evidence exercise reopens the bookmarked exchange in a second desktop process, previews its allowed metadata, and enters a separate Unicode note for the report. It checks JSON preview-to-file equality, cancellation, existing-file protection and focus return. Component tests exercise plaintext and SQLCipher projects with synthetic secrets in URLs, headers, bodies, certificate metadata and annotations. The tests verify the exact exported fields and compare project bytes after closing the reader. [Desktop smoke](../tests/gui_annotation_smoke.py) · [Report tests](../tests/test_http_evidence.py)

The checksum-verified Ubuntu development DEB at `7fec465` passed the same export through its actual Tk save dialog, including cancellation, a Unicode filename, and a second save attempt against an existing file. The installed `/usr/bin/wiresift` process ran as an unprivileged user on private Xvfb in an isolated Ubuntu 24.04 x86_64 container with external networking disabled. Both the project bytes and an existing report remained unchanged. After installing the DEB, run `timeout --kill-after=5s 30s xvfb-run -a /usr/bin/python3 -m tests.installed_linux_evidence_smoke` from the checkout. The development package SHA-256 was `b50c7a1401934024bc47f57a5281c324ccbcaba63a01b30adaa231d92dc41f6d`. [Installed smoke](../tests/installed_linux_evidence_smoke.py) · [DEB and checksums](https://github.com/morzelowski/WireSift/actions/runs/46681670379/artifacts/15505024495)

The package job repeated the installed Linux flow with `Ctrl+Shift+E` at `6044cd8`. A temporary copy of the ad-hoc signed Apple Silicon app at that commit opened the preview with `⌘⇧E`, saved a new report through the native save dialog, and returned to the same exchange. The saved JSON contained the expected fields and Unicode note and the project hash remained unchanged after exit. The macOS exercise checked a successful new save. [Linux package job](https://github.com/morzelowski/WireSift/actions/runs/46685491838/job/142778190531) · [macOS build evidence](../HANDOFF.md#current-checkpoint)

The TCP reconstruction exercise imports a synthetic PCAPNG, closes and reopens the project, rejects a different source, and reconstructs the original in both directions. It verifies observed bytes, a truncated range, a separate unobserved range, and differing copies with two frame references. It follows a witness to an older page, restores the original search and selection, and checks that the project bytes are unchanged. The native source exercise passed locally on Apple Silicon. Application-to-stream correlation has a separate acceptance trial. [Desktop smoke](../tests/gui_tcp_stream_smoke.py) · [Native reconstruction tests](../tests/test_native_tcp_stream.py)

### Installed archived TCP reconstruction

Exact `8d2b681` Ubuntu 24.04.5 amd64 development packages ran as an unprivileged user on private Xvfb in a network-disabled Linux container on an Apple Silicon host. The archive SHA-256 was `0c0b2ca23bc3c727bd599860b9dbf070cdc82d782cf0bd03f4cc4ef488a4d386`, and the base, Rust, and SQLCipher DEBs matched their published checksums. The process launched `/usr/bin/wiresift` and used the installed Rust add-on. [Ubuntu artifact and manifest](https://github.com/morzelowski/WireSift/actions/runs/46695517837/artifacts/15513253063) · [Package job](https://github.com/morzelowski/WireSift/actions/runs/46695517837/job/142814291258)

In separate ordinary and encrypted projects, the file chooser rejected a modified PCAPNG and reconstructed the verified original. The result showed `61 62` and `6f 6b` in opposite directions, a truncated range, a gap and a conflict linked to two frames. Choosing a witness brought frame 4 into view from a later page and returned keyboard focus to the packet list. Returning to the latest page and clearing the TCP pair restored frame 111 and the original filter. Both source captures matched their original bytes after reconstruction. Both project files were byte-identical after normal exit.

To repeat, install the three verified development packages on disposable Ubuntu 24.04. Generate the synthetic project and its sibling PCAPNG from the exact source checkout on a graphical desktop or under Xvfb.

```sh
scratch=$(mktemp -d)
python3 -m tests.gui_tcp_stream_smoke record "$scratch/synthetic-tcp.wiresift"
/usr/bin/wiresift "$scratch/synthetic-tcp.wiresift"
```

Create an encrypted copy from the Project menu to repeat on SQLCipher. Use **Packet Captures → Reconstruct stream…** with the original and a deliberately shortened copy. Compare SHA-256 before opening and after normal exit. Installed macOS and Windows reconstruction and application-to-stream correlation still have separate acceptance checks.

## Archived client TCP candidates

The [desktop smoke](../tests/gui_http_tcp_smoke.py) records HTTP from a real loopback socket and checks its independently observed endpoints and accept time from the committed project. It uses synthetic PCAPNG imports to test duplicate opening observations, explicit frame selection, a single candidate in the correct section and interface, and no match for a different client socket. The final return restores the original HTTP search, selected exchange and focus after a different search. A French window at its minimum size keeps the candidate picker and its actions visible.

Apple Silicon Aqua tests exercised both HTTP engines. With the Rust extension, the smoke verifies the original capture and opens the stored payload range, then closes the reconstruction when returning to HTTP. Ubuntu X11 also exercised the Python engine and showed the reconstruction capability message without an add-on. The test uses synthetic archives generated from local observation metadata, with a matching clock. In-app interface capture, correlating the upstream leg, WebSocket links and a shared timeline have separate acceptance criteria. [Storage migration tests](../tests/test_project.py) · [Encrypted reopen tests](../tests/test_project_encryption.py) · [Packet lookup tests](../tests/test_packet_archive.py)

The [reverse desktop smoke](../tests/gui_tcp_http_smoke.py) starts in Packet Captures and opens the stored HTTP request and response after selecting an opening SYN. It verifies a single candidate, an explicit choice between two IDs, a missing match, and disabled lookup for a SYN with ACK. The chooser displays only IDs and times. Packet selection, filters, source page and keyboard focus survive the return. When a new import finishes in either modal window, the held packet stays in place and the source pager offers the new import. The toolbar fits the minimum desktop size with all five locales. The reverse smoke passed with Python and Rust HTTP capture on Ubuntu X11 and Apple Silicon Aqua.

Separate Ubuntu 24.04 runs covered both engines using real IPv4 traffic in an isolated loopback namespace. The Rust trial used the unchanged native extension from the [verified Ubuntu development bundle](https://github.com/morzelowski/WireSift/actions/runs/46710364481/artifacts/15523150712). Each archive held 14 frames from only the two synthetic ports, including a complete handshake and both HTTP bodies. Kernel receive timestamps were saved as PCAPNG nanoseconds. The SYN preceded the persisted accept time by 766 µs for Python and 1,446 µs for Rust. WireSift identified frame 1 in the forward direction, opened the actual saved request and response from that frame, and restored the frame and HTTP row with keyboard focus on return. The captured files remained byte-identical and stayed outside the repository.

### Shared archived TCP and HTTP timeline

The [HTTP-to-TCP desktop smoke](../tests/gui_http_tcp_smoke.py) uses a real saved HTTP exchange and a verified synthetic PCAPNG and passed with both engines on Apple Silicon Aqua and Ubuntu X11. It checks capture order before choosing a common clock, chronological order afterward, exact positive and negative nanosecond offsets, the recorded HTTP duration, both TCP directions, UTC column width, and keyboard return to the frame with focus. Selecting another frame replaces a stale reconstruction window and clears the HTTP association. Altering the cached opening time while leaving the source capture byte-identical suppresses HTTP timing and shows why. A projection test permits only socket and timing fields when validating the current saved record. Selecting a different HTTP candidate for the same SYN updates the timeline while the original history return stays in place. A separate Aqua layout probe fit the controls at 630×405 in all five locales with long IPv6 endpoints, an exact 19-digit exchange ID and an untimed frame.

Separate Ubuntu 24.04 trials used 14 actual IPv4 frames each from isolated same-host loopback traffic. Both the HTTP-history and Packet Captures entry points reached the same candidate timeline on both engines. In these runs the persisted accept time appeared 816 µs after the real SYN for Python and 1,211.458 µs after it for Rust. These are individual observations. The tests used an unchanged native extension from the [verified Ubuntu development bundle](https://github.com/morzelowski/WireSift/actions/runs/46710364481/artifacts/15523150712), with the newer application source and a private kernel capture namespace. No captured files were added to the repository.

## Friction observed and changes

The main HTTP and TCP Relay workspaces use the same keyboard and mouse divider behavior as the separate HTTP inspector. The desktop smokes move both workspace dividers, exercise their size bounds and tab traversal, and check that the selected record and preview text survive while new local synthetic traffic is recorded. Installed assistive-technology checks cover a separate acceptance criterion. [HTTP smoke](../tests/gui_smoke.py) · [TCP relay smoke](../tests/gui_relay_smoke.py)

The desktop smoke changes the four traffic dividers through keyboard and native drag events, restores their proportions in a new process, and checks that resizing the window keeps the preferred proportions for later. The View menu reset preserves the live HTTP selection and restores both tabs after another restart. Settings tests cover corrupt input, independent language and theme settings, interrupted replacement, and concurrent writers. [Desktop smoke](../tests/gui_smoke.py) · [Preferences tests](../tests/test_l10n.py)

The same desktop smokes exercise native detached previews. The HTTP trial keeps a selected preview open through new traffic, switches records, clears the preview for an empty search and reattaches with keyboard focus. The TCP trial opens both directions through the workspace and checks the reset recovery path. Installed screen-reader operation and recovery after removing a display have separate acceptance checks. [HTTP smoke](../tests/gui_smoke.py) · [TCP relay smoke](../tests/gui_relay_smoke.py)

The initial history pane filled most of the window, placing the body of a small response below the fold. The app now starts with more vertical space for the request and response panes and keeps the sash adjustable. Polish text rendered correctly in the distro Tk 8.6 window. Some glyphs displayed incorrectly in the available Tk 9.0.4 X11 runtime, so the Debian package and Linux GUI CI use distro Tk. The bookmark scenario verifies selection through language switches and restart. The archived client TCP workflow now navigates by a recorded socket and candidate opening frame.


The restart trial leaves HTTP and TCP previews detached at different sizes and hides one before quitting. A fresh desktop process verifies both directions and their last normal sizes before opening a project. It checks empty content before selection, preserved window identity across project replacement, and dock/reset behavior on the next launch. The geometry tests cover out-of-work-area and missing-monitor placements without moving real displays. Settings tests also exercise stale shutdowns after a newer detach or reset. [Desktop smoke](../tests/gui_smoke.py) · [Geometry tests](../tests/test_preview_geometry.py) · [Settings tests](../tests/test_l10n.py)

On Apple Silicon Aqua, the source smoke exercised the native Quit hook and restored two overlapping previews to their recorded positions. A separate local fixture supplied an out-of-screen position and verified that the affected preview opened at a visible location with its requested size. On Windows, the native smoke passed the two recorded placements and handled a preview hidden before exit. X11 source tests verify the saved sizes with the window manager choosing placement. Physical display removal and installed assistive-technology trials remain open. [Windows source job](https://github.com/morzelowski/WireSift/actions/runs/46705869825/job/142851710440) · [Ubuntu source job](https://github.com/morzelowski/WireSift/actions/runs/46705869825/job/142851709977)

The Aqua restart smoke checks saved previews. A focused regression then arms observation after two detached previews are already mapped and exercises actual Tk focus changes. It moves focus to each restored sibling in turn, checks that the original workspace entry regains it, and checks that an explicit preview activation keeps focus after the observation period. An input event arriving before a pending correction cancels the observation while keeping its normal widget behavior. Dock also releases the temporary bindings. The timer bounds observation to 250 ms after the final map. Focus corrections respond to window events. [Desktop smoke](../tests/gui_smoke.py) · [Aqua source job](https://github.com/morzelowski/WireSift/actions/runs/46718848990/job/142898368974)

### Integrated HTTP workspace and listener settings

On Apple Silicon Aqua, the workspace smoke used a synthetic project in two separate launches. It used Tab and Space to switch between traffic and settings, checked all five locales at 720 pixels, and inspected duplicate request and response headers. A filter without matches cleared the details. Keyboard resizing, hiding and showing the details, and reopening the application preserved the expected selection or divider position. The compact panel stayed usable with a long stored method containing escaped control characters. [Workspace smoke](../tests/gui_http_workspace_smoke.py)

The listener smoke edited two loopback routes through Settings, rejected an external origin, and sent one synthetic request through each live address. Both exchanges reached the same project. With one stop operation forced to fail, capture kept the unresolved listener attached, disabled client launch, and exposed a successful Stop retry. A fresh launch recovered the two saved routes. These checks passed with Python and Rust on Apple Silicon Aqua. [Listener smoke](../tests/gui_proxy_settings_smoke.py)

Both source smokes also passed on Ubuntu X11 and native Windows with Python and Rust from commit `9e69519`. The same commit passed the bundled Rust and SQLCipher checks on Apple Silicon. [Ubuntu Rust](https://github.com/morzelowski/WireSift/actions/runs/46743109371/job/142985330479) · [Windows Rust](https://github.com/morzelowski/WireSift/actions/runs/46743109371/job/142985329761)

### Request-selected browser routing and the resource map

The settings smoke saves a listener using its IP and port, sends requests to two synthetic HTTP services through that listener, and checks both project records. It then verifies an explicitly fixed route, a second listener, an IPv6 listen address when available, copying the bound endpoint, restart, and recovery after an interrupted stop. The source GUI passed on Apple Silicon with Python and Rust. [Listener smoke](../tests/gui_proxy_settings_smoke.py)

Firefox 160.0.1 used one disposable profile with a manually configured proxy and sent requests to both synthetic origins on Apple Silicon. Both exchanges were recovered from the project. This trial used the browser's own proxy settings. Verification of the FoxyProxy extension remains separate. [Browser setup](../README.md#configure-foxyproxy-for-a-local-http-service)

The map smoke exercised keyboard selection and exact message preview, malformed or omitted rows, pagination and read failure, all five locales at the minimum desktop size, project replacement, and return to the original search and selection. The resource store tests covered a WAL snapshot during a schema change, bounded reads, and read-only access to an encrypted project. [Map smoke](../tests/gui_http_resource_map_smoke.py) · [Resource tests](../tests/test_resource_map.py)

The native runtime probe checks one fixed request with an origin-form target and two requests that select their absolute HTTP targets. Both sessions use one synthetic project. The probe reopens the project and checks all three responses. The encrypted variant also verifies SQLCipher and passphrase rejection. [Runtime probe](../wiresift/runtime_check.py)

On Aqua, the approved Proxy layout placed the table above the full lower group, applied the fresh 43 percent history split, and preserved stored ratios and detached previews. At 720 × 520, the smoke used all five locales and moved the vertical separator to its lower-pane minimum. The smoke verified the omitted request notice, then switched to the recorded response and checked that its header and value were reachable. Settings and Resources retained their keyboard entry points. The client launch smoke sent a request through the proxy. [Workspace smoke](../tests/gui_http_workspace_smoke.py) · [Capture and reopen smoke](../tests/gui_smoke.py)

### Native desktop layout from the approved preview

The three native palettes use the approved canvas, surfaces, accent, text and navigation colors. The recorded history displays number, host, method, path, status, response body size, duration, time and bookmark. The capture and reopen smoke checks the actual values and a bounded projection from a reopened project with a bare query separator, an overlong address and a malformed legacy row. [Capture and reopen smoke](../tests/gui_smoke.py)

The native Target view keeps its resizable resource tree beside the selected exchange. At 720 × 520 the Details control switches the right pane between the messages and the headers to keep both accessible. The test visits all five locales and checks the map selection and keyboard focus through workspace and details changes. [Target smoke](../tests/gui_http_resource_map_smoke.py)

Pretty, Raw and Hex are available independently in Request and Response. The smoke checks real binary body bytes, incomplete bodies, JSON token preservation, keyboard selection and detached panes. The Python and Rust selectors use the same project inspection path. [Message modes smoke](../tests/gui_message_modes_smoke.py)

### Resource browsing in the packaged HTML workspace

The macOS HTML development build exercises its own origin and path tree, matching exchanges and the shared message panels. The built-in smoke opens a disposable project through the bridge, searches its Proxy history, chooses a different origin in Target, checks the selected response, and returns to the original search and exchange. Other smoke cases cover a busy project, a missing project and encrypted project reads. [Packaged workspace smoke](../packaging/macos/smoke-html-app.py)

The resource response contains observations from a bounded scan page. It omits URL credentials, query strings and fragments and returns exact grouping keys for retained origins and paths. The unit test forces the 512 KiB transport limit, counts dropped observations and uses the returned cursor to reach the next scan page. It also checks the unchanged directory and rejects a replaced selected project. [Bridge regression tests](../tests/test_desktop_project.py)

### Encrypted projects in the packaged HTML workspace

The package smoke uses a disposable randomly generated passphrase with Unicode and leading and trailing spaces. The native test entry receives those bytes on stdin. The test rejects a trimmed passphrase, unlocks with the original passphrase, and exercises Proxy search, Target and the message preview. It also checks refusal to open projects with an active writer and verifies the bytes and directory contents after each read-only flow. [Package smoke](../packaging/macos/smoke-html-app.py)

The bridge tests cover the same project stamp checks for plain and encrypted files. SQLCipher bounds the history and message projections before oversized fields are returned. The native sheet and helper use the same passphrase limit. [Bridge regression tests](../tests/test_desktop_project.py)

### Creating a project in the packaged HTML workspace

In the Apple Silicon 0.1.3 app, activate **New project…**, choose a folder and save with an unused name. The normal system save panel created a Unicode `.wiresift` name, selected the project and focused the empty history's search field. Canceling a second save preserved the project. The normal **Open project…** flow also opened a disposable `.wiresiftx` project after entry in the secure sheet.

The DMG and its installed copy independently passed the bridge smoke. Its test entry supplies the destination without opening the save panel. It activates the New project button, checks the empty history and resource view, verifies that a duplicate name preserves the file and directory, then writes a fixture using the ordinary project writer and reopens it in HTML. The storage tests distinguish early failure from an error after publication, check the settled project stamp after temporary cleanup and cover a destination claimed just before the no-replace publish. [Package smoke](../packaging/macos/smoke-html-app.py) · [Storage tests](../tests/test_desktop_project.py)

### Saving notes in the packaged HTML workspace

In Apple Silicon build 0.1.4, **Details → Note and bookmark** edits the selected recorded exchange. The normal system picker and secure passphrase field opened a disposable encrypted project. The installed window saved a Unicode note and bookmark. The history marker updated immediately and both values reappeared after reopening. The normal project reader confirmed the exact values, the project remained encrypted, and its directory contained only the project file.

The package smoke runs the Save control in the actual WebKit window for plaintext and encrypted fixtures from both a mounted DMG and an installed copy. It checks immediate readback, preserved selection, and persistence through the ordinary reader. Source tests cover an active writer, a replaced destination, invalid notes, a changed schema, and the maximum escaped annotation and encryption input. The Linux tests use the same helper and storage code. [Package smoke](../packaging/macos/smoke-html-app.py) · [Storage tests](../tests/test_desktop_project.py)

### Installed HTML workspace on Linux

Ubuntu 24.04 and Debian 13 x64 installed the HTML and matching encryption packages from `d2aae0a` with APT in isolated containers. Ubuntu used CPython 3.12 and WebKitGTK 2.52.6. Debian used CPython 3.13 and WebKitGTK 2.54.3. Tk and the existing desktop package were absent. The installed `/usr/bin/wiresift-html` launcher displayed a native window under Xvfb. The ordinary UI smoke exercised the installed package as an unprivileged user without network access. The GTK dialogs created an empty project, canceled project changes, opened plaintext and rejected an incorrect encrypted passphrase while preserving the previous project. Opening with the correct passphrase gave access to the saved exchange. Both formats accepted a note and bookmark that persisted after opening the project again. The test checked the database directly and verified that encrypted observations remained encrypted. APT then removed the HTML launcher and its encryption runtime. [Build and install](distribution.md#html-workspace-on-linux) · [GUI smoke](../tests/linux_html_smoke.py)

The source WebKitGTK probe verified the bundled resources and the blocked external navigation, subframes, unexpected custom resources and connections. The Xvfb run used software rendering. Assistive-technology and real-display coverage remain open on Linux.

### Rust HTTP capture in the installed Linux HTML workspace

The 0.1.6 HTML preview and its separate Rust companion passed on Ubuntu 24.04 and Debian 13 x64 with the matching 0.1.5 SQLCipher companion. The isolated Xvfb tests ran as an unprivileged user without external network access or the Tk package. They opened both project formats through the native picker, sent requests to two synthetic loopback services through one listener, and checked saved counts, history, and message bodies after stopping. The same filter and selected exchange survived the refresh. Reopening confirmed that the data persisted, and closing an active window settled accepted records and released its listener. [Installed smoke](../tests/linux_html_smoke.py) · [Package instructions](distribution.md#html-workspace-on-linux)

The source tests exercise invalid listener addresses, a replaced project, wrong passphrases, and failure to open the writer before binding. That development build showed the last loaded page until a confirmed stop. [Capture tests](../tests/test_desktop_capture.py)

### Rust HTTP capture in the Apple Silicon HTML bundle

Apple Silicon macOS 27.0.1 opened the 0.1.7 HTML workspace from the read-only DMG mount and a separate installed copy after detaching the image. Both passed deep signature verification, the normal Aqua window check and 11 project bridge cases. Each WebKit capture check opened the integrated **Proxy settings**, verified the listener controls, and returned to the same history filter and selected exchange. One Rust listener recorded exchanges from two synthetic loopback services in each project format. The reopened files contained the expected URLs, headers and bodies. An ordinary window close released the listener and preserved an accepted record. The encrypted projects contained no plaintext fixture and both formats settled without sidecars. [Installed smoke](../packaging/macos/smoke-html-app.py) · [Package instructions](../packaging/macos/README.md#html-desktop-preview)

The shared workspace also passed its GTK smoke at 720 px with all five locales and combined splitter extremes. The project menu restored focus on Escape, and the Details control stayed visible in the Response panel. [GTK smoke](../tests/linux_html_smoke.py)

### Live HTTP history in the HTML workspace

Proxy shows committed exchanges while the local capture listener is running. Search, paging and the request and response inspectors use the same history and message contracts as the closed project. The table keeps the current filter and selection on incoming updates. **Show latest entries** appears if the user is on an older page, has scrolled down, or the next refresh would displace the selected row. Stop settles the project and keeps the selected exchange available for annotation when the filter stays the same. A filter entered just before Stop applies to the settled project.

The helper reads through the existing writer connection in both project formats. Requests and control replies remain bounded at 8 KiB. Live history and message replies can use up to 512 KiB. Read deadlines and write pressure can defer a query while capture continues. Proxy keeps the new term alongside an explanation that the previous results remain visible. Retry or stop capture to apply the term. The helper validates the approved project identity before and after the read. The capture scope and project format remain unchanged. [Helper tests](../tests/test_desktop_capture.py) · [Linux bridge tests](../tests/test_linux_capture_bridge.py)

Ubuntu 24.04 x64 ran the WebKitGTK workspace from the application runtime layout with the existing Rust and SQLCipher companion packages, unprivileged under Xvfb without external network access. The window exercised live filtering, retained keyboard focus on an existing row as another appeared, showed the request and response for the newest exchange before Stop, and kept the selected exchange after Stop. The smoke checks real loopback traffic, both project formats, a message over the former 8 KiB reply limit, and listener release on window close. [GTK smoke](../tests/linux_html_smoke.py)

The Apple Silicon macOS 27.0.1 development bundle 0.1.12 passed deep ad-hoc signature verification and the packaged WKWebView smoke. It displayed and filtered committed rows from both project formats, inspected each captured request and response before Stop, kept the filter and selected row after settlement, and released the listener on window close. A separate Swift transport check passed a larger than 8 KiB preview from the live SQLite and SQLCipher helpers and orderly close during an abandoned maximum-size response. [Bundle smoke](../packaging/macos/smoke-html-app.py)

### Categorized Proxy settings in the HTML workspace

Proxy settings uses a category rail, a listener table and a same-window address and port editor. The listener row distinguishes the configured port from the address bound at runtime. Appearance selects the same theme as the toolbar control. The editor remains readable during capture. Returning to HTTP history preserves the filter and selected exchange.

The Ubuntu 24.04 source smoke exercised the new controls at the minimum window width in all five locales, rejected an invalid port with focus on the field, synchronized the theme, and verified the bound endpoint and disabled editor while the Rust listener kept recording. It ran the bundled renderer in WebKitGTK with real local fixtures and both project formats. [GTK smoke](../tests/linux_html_smoke.py)

Apple Silicon macOS 27.0.1 opened the 0.1.8 app from the read-only DMG and a separate installed copy. WKWebView exercised category navigation, the theme selection state, the editor disclosure and history return. Both copies also passed the 11 project bridge cases and local HTTP recording into plain and encrypted projects, including listener release after closing the window. [Installed smoke](../packaging/macos/smoke-html-app.py)

### Offline comparison in the HTML workspace

HTTP history pins a baseline by exchange ID. Search and paging remain available while selecting the second exchange. The comparison reads both records through the existing desktop bridge and presents bounded Raw and Hex previews of each request or response. It labels incomplete headers, body data and request targets, including two distinct long URLs with identical visible prefixes. Escape or **Back to history** restores the filter, page, scroll position and selected row.

Apple Silicon macOS 27.0.1 opened the 0.1.9 app from the read-only disk image and a separate installed copy. WKWebView compared two records in each project format, switched directions and checked Hex, then returned focus to the selected history row. The smoke verified unchanged project bytes and directory contents. Both copies also passed Rust capture in plain and encrypted projects. A direct probe of the bundled project helper confirmed the incomplete flag for identical displayed prefixes in both formats. [Installed smoke](../packaging/macos/smoke-html-app.py)

Ubuntu 24.04 and Debian 13 x64 installed the 0.1.9 HTML DEB with the verified 0.1.6 Rust and 0.1.5 SQLCipher companions. WebKitGTK ran unprivileged under Xvfb without external network access. The smoke compared records on different history pages, marked equal clipped previews incomplete in Raw and Hex, and checked all five locales at 720 px. Settings and comparison returned to the same history context and left each project file byte-identical. Both systems also passed local capture, project reopen and package removal. [Installed smoke](../tests/linux_html_smoke.py)

The Windows x64 installer at `d8606c0` exercised the WebView2 comparison, returned to the filtered history and removed the separate HTML application after the test. [Installed Windows job](https://github.com/morzelowski/WireSift/actions/runs/46885952962/job/143477048270) · [Windows smoke](../tests/windows_html_smoke.py)

### Global Settings in the HTML workspace

**Settings** opens in the main window from Proxy and Target. Escape and the back button restore the underlying filter, selection and focus. Opening settings during a comparison keeps the pinned baseline so the same pair can be reopened. **Proxy settings** still opens the listener editor directly on hosts with local capture. Appearance is available through the global route on every host.

The 0.1.10 Apple Silicon development image passed from a read-only mount and a separate installed copy on macOS 27.0.1. The native WKWebView smoke opened Settings from Target and comparison, restored the selected resource and exchange, and confirmed the comparison action remained available. The existing active capture and encrypted project checks passed in both copies. [Installed smoke](../packaging/macos/smoke-html-app.py)

Ubuntu 24.04 and Debian 13 x64 installed the 0.1.10 DEB with the same verified Rust and SQLCipher companions. WebKitGTK verified Settings from filtered Target, a paginated comparison and active capture. It restored selection, filters, scroll position and keyboard focus, including the Stop button during capture. Both systems passed plain and encrypted project checks, local capture and package removal. [Linux smoke](../tests/linux_html_smoke.py)

The Windows x64 installer at `4a4befb` passed the new installed WebView2 check for Appearance, theme application and return to the same filtered exchange on the host without HTML capture. The installer reported development version 0.1.5. [Installed Windows job](https://github.com/morzelowski/WireSift/actions/runs/46887160393/job/143481221306) · [Windows smoke](../tests/windows_html_smoke.py)

APT upgraded the HTML package from 0.1.9 to 0.1.10 on Ubuntu 24.04 and Debian 13 while keeping the Rust and SQLCipher companions. Both project formats reopened in the native chooser before and after the upgrade. Exchanges, notes and bookmarks persisted, and project bytes matched after removal.

### Installed preview restoration

The Ubuntu development DEB from `192bcf4` ran `/usr/bin/wiresift` as an unprivileged user on private Xvfb in a network-disabled Ubuntu 24.04.5 amd64 container. The package SHA-256 `d1af4097c3dfcf19b04906eb0bd2e9829c61b36a1235298ebfb808773c8a2a40` matched the manifest. The later `cf564a8` commit changes only the source GUI test. [Ubuntu artifact and manifest](https://github.com/morzelowski/WireSift/actions/runs/46705488583/artifacts/15519395325) · [Package job](https://github.com/morzelowski/WireSift/actions/runs/46705488583/job/142850342469)

The first process used Detach for both HTTP directions, set sizes of 520×330 and 580×374, and saved both on normal close. The second process restored those sizes before user interaction. Selecting the stored exchange populated both windows. Dock Back removed just the request and returned its text and focus to the workspace. View Reset docked the response and cleared the saved layout. A third process started docked. All three exits returned status zero and the synthetic SQLite project bytes were identical after each. This trial covered stored HTTP records and restored window dimensions under Xvfb.

### Installed detached HTTP previews

The exact `b0d7595` base DEB ran `/usr/bin/wiresift` as an unprivileged user on private Xvfb in a network-disabled Ubuntu 24.04.5 amd64 container. The DEB SHA-256 `84b9c5e9101fe16f19b198f0592ea27ccec1f8c69d4058df919f1f15e4b7f32d` matched the published manifest. [Ubuntu artifact and manifest](https://github.com/morzelowski/WireSift/actions/runs/46701477936/artifacts/15516211975) · [Package job](https://github.com/morzelowski/WireSift/actions/runs/46701477936/job/142835899986)

The request opened through **Detach**, followed two selected records and returned the current text and focus through **Dock Back**. The response opened through **View → Open Preview in Separate Window → Response** and followed the same records in reverse order. **Show** brought it back into focus, and Escape returned its current text and focus to the workspace. Redocking preserved the selected record. The installed process exited normally and the synthetic SQLite project bytes were identical after exit. This trial covered stored HTTP records. The live capture, TCP and reset checks ran in the source smokes.

## HTTPS and opaque TLS

The [HTTPS origin checkpoint](https://github.com/morzelowski/WireSift/actions/runs/46538715424) passed verified local HTTPS capture, certificate failure feedback and reopen on all three hosted systems. The unit fixtures also checked wrong CA, DNS and IP identity, and suppression of inherited TLS key logging.

The separate [opaque relay smoke](../tests/gui_tls_relay_smoke.py) passed locally on Linux in three consecutive runs. The client verified the actual origin's certificate and rejected a different expected identity. The relay saved both ciphertext directions and observed TCP FINs after the endpoint TLS shutdown, and the reopened project had no HTTP rows for this traffic. The TCP relay observes socket EOF. The client and origin establish TLS closure.
