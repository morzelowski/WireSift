# Prototype verification

## Seamless HTTP history and complete messages

### History without page controls

Proxy HTTP history fetches 50 matching rows at a time with bounded forward and reverse keyset cursors. The desktop keeps at most four pages (200 rows) rendered, retains the selected exchange, and lets the reader reach older or newer rows by scrolling. A local bundled Chromium probe traversed 305 synthetic records in both directions while keeping at most 200 DOM rows. Project and bridge regressions cover cursor ordering, active capture, the Resources view, and saved history filters. Installed scrolling through a large history on Linux and Windows remains open.

### Complete captured HTTP messages

Schema v10 stores complete decoded HTTP entity bodies from new Rust and retained Python captures as 64 KiB fragments inside the ordinary SQLite or encrypted SQLCipher project. The desktop reads exact recorded request and response heads and arbitrary 32 KiB body slices. Raw and Hex views stream up to eight fragments at once, including reverse scrolling; Pretty retains JSON formatting for a complete small message. A bundled Chromium probe traversed a 300 KB one-line body to its end and back without adding a line break at a fragment boundary. A focused regression covers a UTF-8 character split across fragments and independent Proxy and Target reads. Source tests cover v1–v9 migration, encryption, live reads, and chunk consistency. The Rust library tests, Clippy, Swift typecheck, and Linux bridge tests passed locally. The exact-commit 0.1.48 Apple Silicon app passed ordinary and encrypted WKWebView project and capture smoke. All six branch workflows passed before promotion to `main`, including [CI](https://github.com/morzelowski/WireSift/actions/runs/47105445360) and [package smoke](https://github.com/morzelowski/WireSift/actions/runs/47105445404). The installed Windows HTML smoke asserted full 9 KiB request and response bodies. Installed Linux HTML interaction remains open.

The stored body is the decoded HTTP entity payload. Chunked transfer framing is removed, with a visible notice when its header was recorded. Older captures and HAR imports retain their existing prefixes and are marked incomplete when the source lacks bytes; the viewer cannot reconstruct missing data. Workbench and Variants currently accept only a 4096-byte captured replay draft, so a larger message needs an explicitly complete replacement before sending.

### Bounded Variants execution

Variants accepts marked positions in an editable request message, four payload assignment modes, an exact request preview, and an authorized sequential run of at most 100 requests at four per second with a 120-second deadline. Pause, explicit cancellation, cross-target confirmation, and result inspection operate through the existing Workbench replay route. Switching views keeps the run active and exposes its status. Focused Node smokes cover CRLF and Host preservation, cancellation before dispatch, focus while results arrive, and marker visibility. Results currently live only in the session; project reopen, large bodies, and installed native GUI interaction remain open.

The capture-to-reopen checks drive mapped Tk windows in two independent Python processes. Each recorded project, client and service uses disposable synthetic data on loopback. Native file chooser selections are scripted. This verifies the app's buttons, views, storage and search in the running toolkit. Human-operated file dialogs, screen readers and physical network interfaces have separate acceptance criteria.

## DNS overrides and Proxy workflow navigation (0.1.49)

The source increment adds up to 16 enabled per-project hostname-to-IP overrides for the Rust proxy and Python Workbench replay. The connection uses the configured address while preserving the original HTTP Host and TLS name. The five-locale HTML settings edit and save the same project rules. A Linux bridge regression saves and reloads a valid maximum-size settings document. The DNS source branch passed 117 focused Python tests, a Rust DNS routing test, formatting, Clippy and the Workbench JavaScript smoke. Preferred IP order is implemented but still needs installed verification; clearing a DNS cache remains separate work.

The combined GUI places HTTP history and Proxy settings in one subordinate row, keeps Settings visible when the other tabs scroll, adds settings search, and shows request, response and Inspector in Workbench. Intercept, WebSockets history and Match and replace remain visibly disabled because their normal flows are unfinished. Parsed Inspector fields can be reached in 64-field steps while keeping no more than 128 rows per group in the DOM. Workbench Raw and Hex editors remain available, while the complete captured message viewer is in HTTP history; Workbench replay still limits captured bodies to 4096 bytes and response headers to 100. Seven JavaScript smokes and 13 locale tests passed after integration. Independent GUI and workflow reviewers cleared the source increment. All six exact-commit branch workflows passed before `aa474b1` reached `main`: [CI](https://github.com/morzelowski/WireSift/actions/runs/47111278902), [Rust](https://github.com/morzelowski/WireSift/actions/runs/47111279074), [native packages](https://github.com/morzelowski/WireSift/actions/runs/47111279058), [MCP](https://github.com/morzelowski/WireSift/actions/runs/47111279124), [encrypted Linux](https://github.com/morzelowski/WireSift/actions/runs/47111279396) and [Rust Linux packages](https://github.com/morzelowski/WireSift/actions/runs/47111279403). The exact-commit Apple Silicon app passed deep strict code-signature verification, the bundled Chromium version check, and plain/encrypted project plus HTTP capture smoke. A live local macOS synthetic project saved a DNS override. Main-triggered CI reruns were in progress at this checkpoint; installed Windows and Linux GUI checks for this increment remain open.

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

### Structured HTTP inspection

The shared HTML Inspector was exercised in offline Chromium on macOS with the real project helper. Disposable ordinary and SQLCipher projects covered repeated query and URL-encoded form fields, empty and bare values, malformed percent encoding, duplicate headers, and same-name response cookies with independent attributes. The checks opened the same evidence in HTTP history and Site map, switched between Inspector and Notes, resized the panel by keyboard and returned to Raw and Hex.

The Inspector reports clipped request targets and form bodies separately, identifies omitted headers, preserves group expansion between exchanges, and reports the HTTP version as unavailable for the current format. The inspection runs issued no outbound requests and left the project files byte for byte identical. [Project helper tests](../tests/test_desktop_project.py)

The Apple Silicon 0.1.18 development bundle exercised the selected query group in WKWebView and retained the active History row. Its packaged smoke also opened Notes and saved a Unicode annotation in both project formats. [macOS package smoke](../packaging/macos/smoke-html-app.py)

The 0.1.19 package verified the live message read after the native bridge was updated to accept bounded Inspector fields. Both project formats showed the live HTTP exchange and stopped capture cleanly. [macOS package smoke](../packaging/macos/smoke-html-app.py)

### Redacted HTTP export

The HTML renderer used the real selected-project helper to preview and save an exchange from HTTP history and Site map in ordinary and SQLCipher projects. Synthetic addresses, query strings, headers, bodies and annotations were absent from the exports. The two formats saved the exact preview after validating its digest. Cancel left no file. An existing output was preserved and a stale project stamp prevented publication. The selected project remained byte for byte identical. [Export tests](../tests/test_http_evidence.py)

The standard Network panel in Chrome 158 imported the generated HAR from both project formats. It showed the recorded method, status and aggregate duration. The Chromium profile places the measured aggregate in the entry time and marks individual phases unavailable. The historical draft expects nonnegative send, wait and receive phases and an aggregate equal to their sum. Validators enforcing that draft can reject the Chromium profile. [Chromium HAR importer](https://github.com/ChromeDevTools/devtools-frontend/blob/main/front_end/models/har/Importer.ts) · [Historical HAR draft](https://w3c.github.io/web-performance/specs/HAR/Overview.html)

The Apple Silicon WKWebView probe exercised cancellation in the native save sheet and publication to test-supplied paths. It rejected a path sent by the renderer, retained selection and focus, and compared the saved bytes against the exact HAR and JSON previews in both project formats. The Linux bridge used a simulated GTK selection and the real helper. The Windows host cross-build and the portable bridge contract check passed. The native Linux and Windows chooser flows remain to be exercised.

### Importing HTTP observations from HAR

Offline Chromium exercised the HTML History flow with the actual project helper and simulated file selection. An ordinary project and a SQLCipher project both imported only the selected entry, retained source and completeness after reopening, refreshed the Site map, and counted a repeated entry as a duplicate. The workflow recovered from an invalid archive and refused a changed archive or project. An independent storage check rolled back a batch after a second row failed, preserving the original project and leaving no sidecars. [Import tests](../tests/test_har_import.py)

The archive digest and entry number identify repeat imports. The native bridge provides the selected file privately. Imported Raw and Hex represent archive content, including browser-decoded response text where provided. Missing bodies and unsupported representations remain marked incomplete. History suppresses an unknown duration and evidence exports use unknown sizes for incomplete imported sides. The runs observed zero network requests.

The Apple Silicon WKWebView probe exercised cancellation in the native open panel and used a test-supplied path for the positive selection. It imported one selected entry in each project format, checked its Inspector provenance, and confirmed that retrying added no duplicate.

### Comparing a local API definition

The shared HTML view and actual project helper compared local JSON and YAML definitions with saved observations in ordinary and SQLCipher projects. Fixtures covered selected origin and deployment path, literal and templated routes, ambiguity, declaration-only mode, and opening a representative exchange. Cancelling preserved the prior view. A changed definition stopped reuse until it was selected again. The project and definition bytes remained identical, and the renderer emitted no outbound requests. [OpenAPI checks](../tests/test_openapi_inventory.py)

The comparison reads up to five resource pages, newest first, and reports omitted observations and operations. It caps the displayed results at 384 rows. Its bounded YAML reader rejects aliases, merge keys and application tags before constructing values. The Linux package declares its system YAML dependency. macOS and Windows package builds pin the YAML runtime and carry its notices. [OpenAPI paths](https://spec.openapis.org/oas/v3.1.1.html#path-templating-matching)

The Apple Silicon WKWebView probe exercised cancellation in the native open panel and used test-supplied paths for positive selections. It compared YAML in an ordinary project and JSON in an encrypted project, opened a recorded exchange and verified reuse in declaration-only mode.

### Filtering HTTP history and saving presets

The HTML renderer used the actual project helper to apply a legacy preset behind 225 newer exchanges in ordinary and SQLCipher projects. Text, HTTP status class, bookmark and scope filters combined before pagination. Bypassing restored the full history and kept the criteria for the next use. The History and Site map scopes operated independently. Unicode preset names survived reopening, and removing a preset preserved captured exchanges. [History filter bridge tests](../tests/test_history_filter_bridge.py)

A separate renderer run used the actual committed writer read in both project formats. Matching arrivals appeared without displacing the selected exchange. Stopping capture while a status, bookmark, bypass or scope change was in progress applied the new criteria to the first settled page. During capture, stored presets were available for reading and applying.

The Apple Silicon 0.1.22 WKWebView probe exercised apply, bypass, restore, save, removal and keyboard focus in both project formats. The reopened files contained the new preset and their original exchanges.

The Linux bridge and Windows portable bridge exercised preset reads and writes with the actual helper. The local WinForms Release cross-build passed. Native GTK and WebView2 checks for this workflow remain open.

### Filtering HTTP history by source

HTTP history marks Proxy and HAR records in the same paged table. The source selector combines with search, status, bookmarks and scope. Bypassing the view filter keeps the selected source. Saved presets retain their existing fields. Workbench results remain in draft history and operational events use the separate diagnostics store.

In ordinary and SQLCipher projects, the HTML renderer with the actual project helper found a HAR import behind 225 newer Proxy entries, opened its archive details and preserved independent Site map scope. The source control fit at 720 × 520 in each of the five locales. While a committed writer added a Proxy entry, the HAR-only view kept its selected row, keyboard focus and inspector. The capture count advanced without a new-entries prompt. Selecting Proxy made the new entry visible. Only the new exchange changed project content. The renderer sent no network requests. [Filter bridge tests](../tests/test_history_filter_bridge.py)

A local Apple Silicon WKWebView probe exercised both sources, rejection of invalid options, filter bypass and restore, and the HAR Inspector in ordinary and encrypted projects. The GTK and standalone Windows bridge checks used the actual closed-project helper in both formats. The WinForms Release cross-build passed. Native GTK and WebView2 window checks remain open for this workflow.

### Activity and operational diagnostics

The HTML Activity workspace has a Recent view for capture counters and HAR import outcomes, and a Diagnostics view for the bounded operational log. Diagnostics searches event descriptions, codes and session IDs, filters by severity and opens the selected event beside the table. The GTK, Swift and WinForms bridges called the actual diagnostics helper against a private temporary store without passing a project path, stamp or passphrase. The WinForms Release cross-build passed.

Chromium used the actual helpers in ordinary and encrypted projects. It verified a global diagnostics read before opening a project, exact large counts, filter and refresh failure recovery, keyboard resizing and focus restoration. All five languages fit at 720 × 520. During a committed writer session the Recent counters advanced without redrawing hidden History. A pending HAR import finished while Activity was open. A separate stale-revision trial retained the import error in Recent after clearing the selected project. The renderer sent no HTTP requests.

The Apple Silicon WKWebView probe exercised global diagnostics, severity, event details and return to a filtered and selected History row in both project formats. It used the real diagnostics helper with a temporary store. Native GTK and WebView2 window verification remains open for Activity.

The Rust desktop capture helper recorded typed lifecycle and bind failure events during local synthetic tests. The diagnostics reader preserved the database bytes and returned an empty log when the store was absent. The native Tk export and reopening smoke passed on Apple Silicon. [Diagnostics tests](../tests/test_diagnostics.py) · [Capture helper tests](../tests/test_desktop_capture.py)

In 0.1.42, selecting an event shows its meaning, exact recorded UTC timestamp, reported count, suggested troubleshooting where available and up to six other entries in the same capture session. Start and stop appear separately when they are present in the loaded log. The HTTP proxy failure count includes policy rejections and actual request or connection failures. Chromium opened the real diagnostic helper at 720 × 480 in all five locales and verified event selection, scrolling, exact large counts, session isolation and unchanged log bytes.

### Passive review of saved HTTP responses

Passive review version 1 reads response metadata through the approved closed-project helper. It samples up to 200 newest eligible records after scope filtering. It skips records with missing or unusable headers and partial HAR responses. Results include check codes, exchange IDs, occurrence counts and provenance. The list excludes URLs, cookie names and values, header values and bodies. Opening the saved exchange is a separate action. [Rule and bridge tests](../tests/test_passive_review.py)

Chromium used the actual helper in ordinary and encrypted projects with socket access denied. It verified all four checks, scoped and capped coverage, HAR provenance and aggregation, and the absence of private values in review results. At 720 × 520 the results, details and keyboard divider worked in all five locales. The review completed while Activity was open, and the renderer recovered from a failed read. Project and archive bytes remained unchanged.

The Apple Silicon WKWebView probe exercised bounded result validation, check filtering and the explicit request and response preview in both project formats. Closing the preview cleared the displayed messages and returned keyboard focus. The GTK and WinForms helper bridge checks passed. Native GTK and WebView2 window checks remain open for this workflow.

### Exporting a passive review report

The report includes review version, scope and sample coverage, and the visible findings or one selected observation. The helper validates the approved project revision, recomputes the document and verifies its digest before writing. The destination comes from the native save dialog. It uses the same no-overwrite publication as redacted exchange evidence. [Passive review tests](../tests/test_passive_review.py)

Chromium used the actual helper in both project formats. Its save simulation compared the file bytes with the exact displayed preview, preserved it after cancellation, protected an existing destination, and refused publication after an external project change. Closing a pending preview prevented its old response from replacing a newer filtered view. A valid digest on a document with an unexpected field did not enable Save. All five translations fit at 720 × 520. No test issued HTTP requests or changed an input project during publication.

The Apple Silicon WKWebView probe exercised cancellation in the native save sheet and publication to test-supplied destinations. Both project formats saved bytes identical to the preview. The Linux and standalone Windows bridge checks passed against the actual stamped helper. Native GTK and WebView2 window checks remain open for this workflow.

### Decoder selection and step history

The HTML Decoder transforms only the selected UTF-8 text or whole Hex bytes when selection mode is on. The source input stays available. **Use as input** chains the result. The session history retains up to 20 successful steps and restores the exact input, format, codec, direction, selection and result. Opening a different project removes the history and working data linked to the prior project.

In Chromium, the actual project helper supplied captured and HAR request and response data in ordinary and encrypted projects. Fixtures covered exact binary handoff, empty messages, numerically clipped bodies and an incomplete archive without a dependable total. Separate cases verified invalid input, Unicode and Hex boundaries, keyboard history navigation, preview and output limits, and all five locales at 720 × 520. Synthetic projects remained byte-identical with no sidecars, and the renderer issued no HTTP requests.

The Apple Silicon WKWebView probe transformed only a Unicode selection, chained the Base64url result, restored a saved step and cleared its history while retaining the current result. The ordinary project supplied a captured binary preview, and the encrypted project supplied a partial HAR binary preview. Both reported the known retained and total byte counts. Native GTK and WebView2 checks for the updated workflow remain open.

### Additional Decoder formats

The HTML Decoder offers HTML entities, Binary, Octal and GZIP from the same keyboard-operable format selector. HTML escapes reserved characters in UTF-8 and decodes semicolon-terminated HTML character references in one pass. Unknown named references remain literal. Binary and Octal preserve each byte. GZIP uses the local desktop web view's compression streams, shows compressed bytes in Hex and caps decompression at 64 KiB. Edits and view changes invalidate in-progress results. Web views without compression streams display an availability message for GZIP.

Chromium verified carriage returns survive HTML encoding and result reuse from Hex input. It checked reserved and Unicode HTML references, compressed text and binary round trips, malformed GZIP, checksum errors, output bounds and recovery after cancellation. A delayed operation could not overwrite a later result or add a step after its inputs changed. The previous request and response handoff and history flow passed with ordinary and encrypted projects. Node verified all 256 byte values and interoperability with zlib. The eight formats fit at 720 × 480 in all five locales and three themes. The probes sent no HTTP requests.

The Apple Silicon 0.1.32 development bundle passed the disk project creation smoke. A separate WKWebView probe loaded the packaged Decoder asset, preserved CRLF through HTML encoding and reuse, round-tripped octal bytes and GZIP Unicode text, and restored a binary selection from history. The Windows x64 cross-build included the new asset. The Debian package passed byte-for-byte asset checks after unpacking, and native WebKitGTK exercised the four codecs using the packaged UI offline. The offline Debian image lacked `python3-yaml` for full package configuration. Native WebView2 interaction remains open.

### Creating an encrypted copy in the HTML workspace

The Project menu asks for a new filename and destination passphrase through native controls. The helper uses the selected source's approved revision. It takes the existing SQLCipher snapshot route, checks the staged copy before publication and refuses an existing path. The source remains selected after a successful copy or cancellation. The HTML operation uses a closed source and preserves its bytes and settled state. [Copy tests](../tests/test_project_copy.py)

Chromium used the actual helper in ordinary and encrypted projects. A copy reopened with the destination passphrase and retained its recorded exchange, custom history filter, bookmark and note. An existing destination stayed unchanged. A source change prevented publication and cleared the outdated selection. Success and cancellation preserved the selected exchange and search. A held copy blocked repeated copy, capture and project changes. The copy command fit at 720 × 520 in all five locales. The helper and renderer sent no HTTP requests.

An Apple Silicon WKWebView probe exercised cancellation in the native save sheet and publication to test-supplied paths. It entered mismatched values in the native passphrase confirmation controls and then entered matching values. Copies from both project formats reopened with the expected destination passphrase and kept their recorded exchange, annotation and bookmark. The source bytes remained unchanged and neither project left WAL or SHM files.

The GTK bridge ran the actual copy helper for both project formats. It reopened copies with a Unicode passphrase, rejected an existing destination and preserved the original bytes. The WinForms Release cross-build passed. Native GTK and WebView2 dialog checks remain open for this workflow.

### Temporary projects in the HTML workspace

The Project menu opens a temporary project without a file picker. It uses the regular project store inside a private per-session directory. The host can reopen it after switching to a disk project. To retain it on exit, create an encrypted copy from the Project menu. On confirmed exit the host drains project work and capture before attempting to remove the temporary project and its SQLite files. A cleanup failure displays a localized message. An unexpected exit can leave the temporary file on disk.

Chromium used the project helper to open a temporary store, resume its history after switching away, preserve the current disk selection and filter after an unsuccessful switch, and keep project switching disabled during capture. The localized project label and command fit at 720 × 520 in all five locales.

The Apple Silicon WKWebView probe saved a scope rule in a temporary project, switched to a disk project and retrieved the rule after returning. Cancel preserved the project and kept the window open. The next confirmation removed the temporary file and its directory. A controlled SQLite companion removal failure displayed the warning in the language selected immediately before closing. The signed development bundle also passed the ordinary disk creation self-test.

The GTK bridge used the installed-style helper contract to create and resume a temporary project with a saved exchange. It also checked a rejected renderer path, a failed allocation and localized discard confirmation. The Windows x64 cross-build passed. A standalone .NET transport probe created a project with the real helper, saved a filter and verified it after a disk switch. Installed GTK and WebView2 window checks remain open for this workflow. [GTK bridge tests](../tests/test_linux_capture_bridge.py)

### Command palette in the HTML workspace

The title bar opens a keyboard-operable command search. Ctrl+K and Cmd+K open the same dialog, with Ctrl/Cmd+Shift+P as an alternate shortcut. The palette matches localized command names and categories, shows available actions, and puts up to six recently used commands first during the session. Closing the palette restores focus to the previous control. Commands use the existing project, workspace, settings and selected-exchange actions.

Chromium used a synthetic SQLite project through the existing helper to open a project, search commands, open Appearance, inspect an exchange and focus its note editor. It checked the combobox and selected option, arrow keys and Enter, no-match feedback, all five locales at 720 × 480 and layout in all three themes. Closing the palette returned focus to the same item in the open Project menu. During simulated capture, the history command kept the filter and focused the existing search field. The closed project remained byte-identical and no HTTP requests were sent.

The ad-hoc-signed Apple Silicon development bundle passed the disk project creation smoke. A separate WKWebView probe exercised both shortcut handlers with synthetic key events, project selection through the native host, focus in the note editor and Appearance, in-session command ranking and Polish search without diacritics. Native GTK and WebView2 shortcut delivery and installed assistive-technology trials remain open.

### Comparing saved site maps

The Target workspace can keep one baseline in memory while another project is open. It compares the sets of response status codes observed for each origin, path and HTTP method. Both sides use the existing closed-project reader and load up to the 2,000 most recent stored observations. A partial snapshot marks uncertain differences as unconfirmed. A reported addition or removal describes the saved observations. Select a result to see each side's count, statuses and most recent exchange reference. The current project opens that exchange inline and reports incomplete previews.

Chromium used the project helper to compare ordinary and encrypted synthetic projects. It verified complete and incomplete inputs, grouping by method, all five classifications, filtering and pagination, inline inspection and focus restoration. An actual 2,001-observation fixture reached the cap and left the unmatched baseline result unconfirmed. A source change between pages invalidated the current comparison and preserved the baseline. The read-only comparison preserved input bytes and sent no HTTP requests. All five locales and three themes fit at 720 × 480.

The Apple Silicon 0.1.31 development bundle passed the disk project creation smoke. A separate WKWebView probe used the packaged helper to compare an encrypted baseline with an ordinary project, inspect the candidate's saved response and restore focus. The probe supplied the second picker path as a fixture. Both source files remained byte-identical. Native GTK and WebView2 window checks remain open for the comparison.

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

Proxy shows committed exchanges while the local capture listener is running. Search, scrolling and the request and response inspectors use the same history and message contracts as the closed project. The table refreshes the newest rows automatically and keeps the current filter and selected message. Scrolling through older rows holds the viewport steady; returning to the top loads arrivals without a separate refresh control. Stop settles the project and keeps the selected exchange available for annotation when the filter stays the same. A filter entered just before Stop applies to the settled project.

The helper reads through the existing writer connection in both project formats. Requests and control replies remain bounded at 8 KiB. Live history and message replies can use up to 512 KiB. Read deadlines and write pressure can defer a query while capture continues. Proxy keeps the new term alongside an explanation that the previous results remain visible. Retry or stop capture to apply the term. The helper validates the approved project identity before and after the read. The capture scope and project format remain unchanged. [Helper tests](../tests/test_desktop_capture.py) · [Linux bridge tests](../tests/test_linux_capture_bridge.py)

Ubuntu 24.04 x64 ran the WebKitGTK workspace from the application runtime layout with the existing Rust and SQLCipher companion packages, unprivileged under Xvfb without external network access. The window exercised live filtering, retained keyboard focus on an existing row as another appeared, showed the request and response for the newest exchange before Stop, and kept the selected exchange after Stop. The smoke checks real loopback traffic, both project formats, a message over the former 8 KiB reply limit, and listener release on window close. [GTK smoke](../tests/linux_html_smoke.py)

The Apple Silicon macOS 27.0.1 development bundle 0.1.12 passed deep ad-hoc signature verification and the packaged WKWebView smoke. It displayed and filtered committed rows from both project formats, inspected each captured request and response before Stop, kept the filter and selected row after settlement, and released the listener on window close. A separate Swift transport check passed a larger than 8 KiB preview from the live SQLite and SQLCipher helpers and orderly close during an abandoned maximum-size response. [Bundle smoke](../packaging/macos/smoke-html-app.py)

### Windows HTML capture development candidate

The Windows x64 HTML 0.1.6 build adds the same loopback listener and live history through WebView2 when the installed package contains the native capture module. The build checks the packaged extension, its Stable ABI Python DLL and the helper's native capture probe. The GUI smoke exercises the normal app with both project formats, retains the selected exchange through Stop, verifies an inspector reply larger than 8 KiB and confirms listener release after Stop and window close. The ordinary project-only build keeps the closed-project workspace.

The integrated WinForms host cross-published as a Windows x64 GUI executable with warnings treated as errors using the pinned .NET SDK. The same C# transport exercised the HTML helper's capture entry point on macOS with the Rust listener, SQLite and SQLCipher in disposable projects. It verified live history, a response preview larger than 8 KiB, a confirmed Stop and normal reopen without sidecars. Hosted installation and WebView2 capture verification remain pending for 0.1.6. [Installer smoke](../tests/windows_html_smoke.py) · [Build and install](distribution.md#html-workspace-on-windows)

### Categorized Proxy settings in the HTML workspace

Proxy settings uses a category rail, a listener table and a same-window address and port editor. The listener row distinguishes the configured port from the address bound at runtime. Appearance selects the same theme as the toolbar control. The editor remains readable during capture. Returning to HTTP history preserves the filter and selected exchange.

The Ubuntu 24.04 source smoke exercised the new controls at the minimum window width in all five locales, rejected an invalid port with focus on the field, synchronized the theme, and verified the bound endpoint and disabled editor while the Rust listener kept recording. It ran the bundled renderer in WebKitGTK with real local fixtures and both project formats. [GTK smoke](../tests/linux_html_smoke.py)

Apple Silicon macOS 27.0.1 opened the 0.1.8 app from the read-only DMG and a separate installed copy. WKWebView exercised category navigation, the theme selection state, the editor disclosure and history return. Both copies also passed the 11 project bridge cases and local HTTP recording into plain and encrypted projects, including listener release after closing the window. [Installed smoke](../packaging/macos/smoke-html-app.py)

### Grouped HTTP listeners in Proxy settings

The 0.1.33 HTML workspace starts at `127.0.0.1:8080` and supports up to eight IPv4 or IPv6 loopback listeners. Port zero requests an available port. The settings table shows the configured and resolved endpoints. Start and Stop operate on the whole group with one project writer. If a later bind fails, the helper releases listeners already opened and discards records received before startup completed. This build kept configuration for the app session.

Chromium verified duplicate port errors, the eight-listener limit, a visible focused editor at 720 × 480, the same-window Start and Stop controls and the existing single-listener bridge shape. The renderer rejected a reordered status result and restored normal operation after a confirmed Stop. The bridge tests exercised invalid request groups and invalid or changed bound endpoints.

The Apple Silicon 0.1.33 development bundle passed the original native single-listener smoke. A separate WKWebView probe configured one IPv4 and one IPv6 loopback listener through the same settings, captured one exchange through each, and verified live history, Stop, project reopen and both listener addresses in the saved exchange metadata. It exercised ordinary and encrypted projects and confirmed release of both sockets.

Unprivileged WebKitGTK used the unpacked Debian package and its capture companion offline. Two local clients used different listener endpoints, both exchanges appeared in the same project and Stop released both endpoints. The offline test exercised the package payload from its normal paths. Full package configuration remains open. The Windows x64 cross-build passed. A standalone C# host check exercised the same helper with two local Rust listeners, a confirmed Stop and a settled project reopen. Native WebView2 verification remains open.

### Saving listeners in a project

The HTML settings store an ordered listener group in the selected project. Existing projects without listener settings use the default fixed port 8080 with automatic capture off. Save writes the settings through the closed-project stamp. Start waits for that write when changes are pending. With automatic start selected, reopening a project restores its saved listeners and starts capture when pending history work settles. An encrypted copy carries these settings, including the automatic start choice. Invalid settings leave capture disabled and display an error and retry control.

Chromium used the project helper with ordinary and encrypted fixtures. It verified settings isolation, Save before Start, recovery after a failed save, automatic capture after reload, and rejection of an invalid bind address. A held settings read and active search verified that automatic capture waits for the query and retains the filter. With eight configured rows at 720 × 480, a failed save scrolled the feedback into view. Focused helper and GTK bridge tests covered the stamp, legacy default, size and validation checks, and preservation in an encrypted copy.

The Apple Silicon 0.1.34 development bundle passed the original native disk creation smoke. A separate WKWebView probe saved the settings in one process, reopened the same project in a new process and verified automatic startup and Stop from Settings. The probe covered IPv4 and IPv6 in ordinary and encrypted projects and confirmed release of both ports. The unpacked Debian package ran in WebKitGTK offline. A fresh process reopened the configured project, started both real loopback listeners, recorded a synthetic HTTP exchange through each, and released both on Stop. An unrelated project retained its defaults. The Windows x64 cross-build and the C# transport passed saved settings round trips in ordinary and encrypted projects. Native WebView2 verification remains open.

The 0.1.42 listener editor supports the IPv4 wildcard and explicit numeric IPv4 and IPv6 addresses. The project keeps the existing versioned listener format and loopback defaults. The Rust listener admits clients on the same device before parsing requests and keeps request-selected routing local. It records the actual accepted destination for a wildcard connection and refuses a request routed to its own IPv4 wildcard port. The classic request-selected listener API retains its loopback bind contract.

The frozen Apple Silicon helper bound `0.0.0.0`, `::1` and an IPv4 address assigned to the host. Each case recorded one synthetic local exchange and released the port. Chromium exercised saving and restoring wildcard and custom choices, address errors, keyboard focus and bracketed IPv6 status. The native Swift and WinForms address parsers passed bracket, literal and port checks. The Windows x64 cross-build passed. Installed WebView2 and GTK interaction with the new interface addresses remain open.

### Launching the bundled browser on macOS

Build 0.1.43 contains ungoogled Chromium 157.0.8103.78 for Apple Silicon. The staged app kept its Developer ID seal, the exact upstream license and complete credits from the browser resource pack. The mounted input matched the publisher's SHA-256. [Chromium release](https://github.com/ungoogled-software/ungoogled-chromium-macos/releases/tag/157.0.8103.78-1.1)

A signed WKWebView probe clicked **Open browser** in normal Proxy, loaded a synthetic localhost page and reopened the stored exchange. Stopping capture and closing WireSift each terminated the Chromium process and removed its temporary profile. The macOS launch uses Guest mode and disables Chromium's Safe Storage key provider for that process. The guest probe recorded local pages without a Keychain lookup. The browser's own sandbox remained enabled.

The installed Debian amd64 package launched Chromium 158.0.8127.88 from GTK Proxy and recorded a synthetic HTTP exchange. Stop removed its temporary Guest profile. The test used the native HTML capture companion and a container that allowed Chromium's user namespaces. The Windows x64 cross-build and the staging check against the pinned Windows archive passed. The Windows package workflow checks installed launch and shutdown on a native runner. [Linux Chromium release](https://github.com/ungoogled-software/ungoogled-chromium-portablelinux/releases/tag/158.0.8127.88-1) · [Windows Chromium release](https://github.com/ungoogled-software/ungoogled-chromium-windows/releases/tag/158.0.8127.88-1.1)

The following CA-profile checks describe the pre-change 0.1.50 implementation. At that checkpoint, the macOS and Windows source hosts retained an application-owned Chromium profile per local CA fingerprint and used an incognito window for browsing. Before an inspecting capture locks the project, they copy the public CA certificate into that profile. Before browser launch on macOS, the frozen helper provisions the public CA in Chromium's profile certificate database only for the verified bundled 157 build and schema version 1. It uses a transaction for existing profiles, exclusive publication for a new database, and exact trust/fingerprint readback. A mismatch falls back to Chromium's certificate manager and the public file path. Windows retains manual import until its bundled 158 build is verified. A user acknowledgment alone does not establish trust on the next launch. [Chromium database and schema](https://chromium.googlesource.com/chromium/src/+/refs/tags/135.0.7044.0/components/server_certificate_database/server_certificate_database.cc) · [Trust metadata](https://chromium.googlesource.com/chromium/src/+/refs/tags/135.0.7044.0/components/server_certificate_database/server_certificate_database.proto)

That pre-change disposable macOS probe showed bundled Chromium 157 reject a synthetic localhost HTTPS response in an untrusted profile, then accept the same response in both a newly provisioned and an updated, closed profile, including incognito mode. The frozen-helper command and bundled browser executable passed together against a fresh private profile. Swift source typechecking passed.

Before the browser-policy change, the Apple Silicon 0.1.50 package built from `574487c` passed deep strict signature verification and the native WKWebView smoke, including project open/create, annotation, local HTTP capture in ordinary and encrypted projects, and listener release after closing the window. In a separate disposable project, the packaged capture runtime started with HTTPS inspection enabled, accepted `GET https://www.google.com/` over its normal HTTP proxy using the app's public CA, returned HTTP 200, and saved the full HTTPS URL and response in project history after Stop and reopen. A second disposable check invoked the packaged CA provisioning helper, then ran bundled Chromium 157 headlessly in incognito using the app's normal profile, proxy and Keychain flags. It loaded the public page without a certificate bypass and the reopened project contained a GET 200 record with response headers and a nonempty body. This verified that earlier packaged engine and browser-to-history path; it does not verify the later browser-policy change. At that checkpoint, the native **Open browser** click path and installed Windows/Linux HTTPS runs remained open.

The following 0.1.51 results are historical evidence for a development build. That certificate-bypass policy has been superseded by automatic profile trust and normal Chromium certificate verification; these results do not validate the current browser policy.

At exact code commit `d9419b1`, the 0.1.51 source launched bundled Chromium with `--ignore-certificate-errors` on macOS, Windows and Linux, without local CA import. WireSift verified the upstream certificate when HTTPS inspection was ON. With inspection OFF, that browser bypassed certificate errors while WireSift relayed opaque TLS, leaving the remote certificate unvalidated in that path. External browsers still needed the exported public CA for HTTPS inspection. Installed Linux and Windows verification of that historical policy was pending.

A local Apple Silicon 0.1.51 app built from `d9419b1` passed `codesign --verify --deep --strict` and `packaging/macos/smoke-html-app.py --capture` in ordinary and encrypted projects with local HTTP capture. A source export check produced a 611-byte public PEM containing no private key. In the actual native UI, **Settings → Network → Export CA certificate** opened the system save dialog, wrote a 611-byte PEM and reported “Public CA certificate exported.”

In the actual native UI, **Proxy → Start capture → Open browser** launched bundled Chromium 157 without importing a CA. It navigated to public Google HTTPS, and UI history displayed a `GET /` with status 200. The project reported 44 saved exchanges with 17 failures alongside; **Stop** worked. A separate check used the packaged Chromium headlessly through the app proxy and reopened the project to confirm `GET https://www.google.com/` status 200 with 85,104 response bytes. The local browser payload came from the pinned Chromium 157 DMG and was re-signed ad hoc; this app is not a notarized release. Installed Linux and Windows HTTPS checks remain open.

### Automatic Chromium CA trust candidate

The successor source removes Chromium's certificate-error bypass. For inspecting sessions, the native hosts prepare the public local CA before capture, then launch Chromium only after profile trust is verified. Public CA export for external browsers remains available. On macOS, `python3 -m unittest tests.test_browser_ca_profile` covers the pinned 157 helper, including a 0755 application directory, an existing empty SQLite journal, an active database lock and user distrust. A local headless pinned Chromium 157 check loaded a synthetic HTTPS page with the automatically provisioned profile and rejected the same page in a fresh untrusted profile with `ERR_CERT_AUTHORITY_INVALID`. A local 0.1.52 candidate `.app` built with `WIRESIFT_APP_ONLY=1` passed deep strict signature verification and the frozen CA helper check. In the native UI, **Proxy → Start capture → Open browser** opened Chromium with automatic CA trust. Public Google HTTPS showed “Connection is secure” in Chromium; WireSift history showed `GET /` status 200 and saved 44 exchanges. The session also reported 17 failed connections, whose causes were not established in this check. **Stop** closed Chromium. **Settings → Network → Export CA certificate** wrote a 611-byte public PEM containing no private key. This candidate used a pinned Chromium 157 payload re-signed ad hoc locally and is not notarized; the final build must be repeated from the exact committed source.

The exact-commit `4599115` app then exposed a repeat-launch defect: after **Stop**, Chromium left an orphaned `SingletonLock` symlink and the next **Open browser** reported `browser_ca_unavailable`. The follow-up helper accepts an owned, same-host POSIX lock only when its PID is confirmed absent. It leaves the symlink for Chromium to clear and still rejects active or ambiguous locks. Thirteen focused tests cover these states. In a rebuilt local candidate using the same temporary project and CA profile, **Stop → Start capture → Open browser** succeeded. The bundled Chromium 157 loaded public Google HTTPS with a secure connection; WireSift history showed `GET /` status 200, with 43 saved and 17 failed connections in that session. The causes of those failed connections were not established. Promotion requires a fresh exact-commit build and CI check. The initial browser launch also activates the managed Chromium PID so an unrelated browser window does not hide it; this foreground behavior awaits a native check.

On Linux, `python3 -m unittest tests.test_linux_browser tests.test_linux_capture_bridge` passed 49 tests with three platform-specific skips on macOS. A local Debian amd64 container ran the pinned Chromium 158 build through an HTTP CONNECT proxy: an untrusted profile failed with `ERR_CERT_AUTHORITY_INVALID`; after automatic import into its disposable NSS database, the same synthetic HTTPS marker loaded, with two proxy tunnels observed.

On Windows, the source has a pinned 158 profile database helper test. The installed package smoke now invokes the frozen helper to provision a synthetic CA, then runs the installed Chromium 158 through a local CONNECT proxy to a synthetic HTTPS origin. It checks both an untrusted profile that must not reach the origin and a provisioned profile that must load the expected page. The existing native WebView2 self-test clicks **Open browser** during capture, but opens `about:blank`; it verifies local HTTP capture and history separately. The new installed certificate smoke and the C# build have not yet passed on a Windows runner for the exact candidate commit. The combined native **Open browser** → public HTTPS → WireSift history flow remains unverified on Windows.

The macOS 0.1.44 packaged engine rejected a browser-style `CONNECT google.com:443` with HTTP 405 and a plain HTTP proxy request for the domain with HTTP 400. The same listener forwarded a synthetic request to a loopback service, returned HTTP 201 and saved the response. The project reopened with that exchange after the listener stopped. These results confirm the current local HTTP routing behavior.

### Public websites through the HTTP listener

In the installed 0.1.46 build, the Proxy listener accepted public HTTP forwarding on port 80 and end-to-end HTTPS tunnels on port 443. That version rejected private and special-use destinations. The selected browser performed certificate validation inside the tunnel. A tunnel created no HTTP history record, while forwarded plaintext HTTP used the existing capture and project writer. [HTTP CONNECT](https://www.rfc-editor.org/rfc/rfc9110.html#section-9.3.6)

The newer source runtime accepts authorized HTTP and CONNECT destinations on valid nonzero ports, including loopback and private addresses. It still rejects invalid, multicast and self-listener routes. It resolves DNS with the configured preference before direct or upstream connections. A Rust integration fixture forwards HTTP to a loopback service on an ephemeral port while other tunnels are open; the source suite also checks private and nonstandard authorities and inspects two HTTPS requests through a port 9443 tunnel. These expanded routes are not yet verified in an installed package on all three systems.

The Apple Silicon 0.1.46 package established `CONNECT 200` for `https://google.com/` and verified the origin certificate. Its bundled Chromium loaded `https://www.google.com/` in an isolated profile. On the same installed listener, `http://www.google.com/` returned HTTP 200 and a synthetic local service returned HTTP 201. Only the two plaintext HTTP exchanges remained after Stop and reopen. A separate source-runtime probe observed HTTP/2 through the same end-to-end tunnel. The Rust suite also exercised buffered tunnels and half-close, private and mixed DNS addresses, invalid ports and authorities, and self-forwarding rejection without contacting external services. Installed Linux and Windows verification for the new routing remains open.

On 3 December 2026, the installed Apple Silicon development app showed an error page for `https://www.onet.pl/` with 136 saved and 101 failed proxy connections. A local saturation probe confirmed the 32-tunnel cap rejected the next CONNECT with HTTP 503; a source-runtime probe identified 100 further failures as TLS peers closing before sending any HTTP request, which were counted as HTTP 400 responses. The candidate raises the bounded cap to 128, waits up to two seconds for a tunnel slot, and treats abrupt TLS EOF with zero HTTP header bytes as an idle close. Partial headers still fail. A host-only probe also identified a client-side handshake abort for third-party `comcluster.cxense.com`; this narrow cancellation no longer reports an origin certificate failure, while other TLS errors remain visible. A disposable CA/profile with bundled Chromium loaded `https://www.onet.pl/` through the final candidate Rust extension, saving 348 exchanges with zero network failures and zero TLS failures; the page did not show its error message. Public-site totals vary by session. The focused Rust parser, tunnel admission and inspected CONNECT regressions passed. The apex `https://onet.pl/` redirect path, installed app and other-platform verification of this candidate remain open.

### Searching saved HTTP messages

The HTML workspace searches literal text in request headers, request body previews, response headers, response body previews and exchange notes. It can match case or apply the saved project scope. Results identify matching fields and open the stored request and response inline. Users can resize the results and message areas and adjust the width of each message pane. Search uses the read-only project helper while capture is stopped.

Each helper call checks at most 200 stored exchange IDs and returns at most 50 matches. The workspace follows up to five consecutive pages per user action, then offers **Search older** while the project has older entries. It reports incomplete coverage where selected fields are unavailable or only partly recorded.

The focused helper and GTK bridge tests exercised field selection, case matching, scope, sparse and dense pagination, partial previews, malformed replies and read-only access. Chromium opened a synthetic project through the same stamped helper. It found an older note after a page of 1,000 nonmatches, displayed the matching note and recorded messages, and restored keyboard focus on closing the detail pane. The Windows x64 cross-build passed. Its C# bridge used the real helper with ordinary and encrypted projects and preserved both project files byte for byte. Native WebView2 verification remains open.

Chromium also checked the Search layout at 720 × 480 in all five locales and three themes. Both separators resized their panes from the keyboard. With a long note and a partial preview notice, scrolling kept the recorded messages reachable.

The Apple Silicon 0.1.35 development bundle passed the native project creation smoke. A separate signed WKWebView test copy used the frozen helper with ordinary and encrypted projects. It continued past 200 nonmatches, opened the older record, and verified the note, both message previews and return focus. Both project files remained byte-identical.

### Analyzing a recorded resource branch

**Analyze branch** opens an inline report from Site map for the selected host, directory or path. The helper samples the newest 1,000 saved exchanges in one project snapshot and applies the branch and active project-scope filter. It groups observed URLs by normalized path within the selected origin. Counts distinguish paths with detected parameters, paths with no parameters in complete supported data, and paths with incomplete data. The lists show up to 100 representative URLs and up to 64 parameter names. Query strings and URL-encoded forms appear as separate locations. Each parameter links to up to five recorded examples. The report includes parameter names only. The existing message inspector displays the saved exchange when the user opens a witness.

The helper and GTK tests covered exact and directory selection, scope, repeated URLs, partial previews, capped results with a sample from every represented category, stale project stamps, and ordinary and encrypted projects without changes to either file. Chromium verified the controls, witness details, scope, focus return and pointer and keyboard resizing at 720 × 480 in all five locales using the real project helper. The Windows x64 cross-build and standalone transport passed with ordinary and SQLCipher projects. Native WebView2 verification is pending.

The Apple Silicon 0.1.37 development app passed the bundled WKWebView smoke. A separate signed copy with the same renderer assets and frozen helper verified directory selection, parameter and URL lists, recorded message previews, and Escape focus return with ordinary and encrypted projects. The files and directory contents remained unchanged.

### Exporting a resource analysis report

The analysis panel previews the exact HTML or JSON file for the selected branch and project-scope setting. Both formats include coverage, path lists and parameter names with sample paths. Recorded message contents, parameter values and internal exchange IDs are omitted. The standalone HTML report escapes recorded text, embeds its styles and restricts loading of external content.

The save flow uses the native file chooser. Preview approval binds the project revision, exact branch and scope, format, and digest. During publication the helper reads the approved project again and verifies the regenerated report. The writer reserves the destination without replacing an existing file. Cancellation leaves the preview available.

Chromium used the project helper to prepare both formats and exercise cancellation, digest mismatch, destination collisions, and focus restoration. The files matched the previews byte for byte. Opening the exported HTML in a separate page rendered escaped fixture text without external requests. The five localized UI layouts fit at 720 × 480. The exported HTML headings are in English.

The helper regression tests reject old approval after an annotation changes the project revision and when a different raw branch produces identical HTML. GTK tests verify report transport and reject unapproved saves before the destination chooser.

The Apple Silicon 0.1.38 bundle passed the bundled stock smoke. A separate signed WKWebView probe supplied approved and cancelled test destinations to the native host. Ordinary and encrypted projects saved both formats exactly, rejected mismatched digests and branches, and remained byte-identical. The Windows x64 cross-build and the C# transport with the real project helper passed both project formats, approval and no-overwrite checks. Native WebView2 chooser verification remains pending.

### Analyzing multiple recorded resource branches

Site map can mark up to eight hosts, directories or paths for a single analysis. A project change clears the marks. The reader samples the newest 1,000 stored exchanges once, matches the union of the branches and applies the saved scope when selected. Overlap contributes an exchange once. Counts and witness links distinguish the same path on different origins.

An HTML export lists the selected branches and identifies origins in URL details and examples. A multi-branch JSON report uses version 2 with the full selection and origin-qualified paths. Single-branch reporting retains version 1. Save approval binds the branch list, its order, the scope and project revision to the reviewed document.

Chromium used the project helper to verify mouse and keyboard marking, removal, the eight-branch limit, overlap, distinct origins, scope, stored message navigation and matching report bytes. The mark controls fit at 720 × 480 in all five locales.

The helper and GTK tests cover exact descriptor shape, overlapping branches, report compatibility and origin-qualified display limits. The Windows x64 cross-build and the real-helper C# probe verified both project formats, HTML and JSON export, branch order and the combined path limit. Installed WebView2 verification remains open.

The packaged Apple Silicon 0.1.39 WKWebView smoke verified the two-origin summary and report requests on ordinary and encrypted projects. It also checked that a receipt from the original selection cannot be used after the branch order changes.

A separate signed WKWebView probe exercised the packaged interface from Site map through branch marking, a recorded message and report export. It verified that the two origins and overlapping path remained marked upon returning to Site map. The probe supplied a test save destination and compared the saved file with the real preview.

### Offline comparison in the HTML workspace

HTTP history pins a baseline by exchange ID. Search and paging remain available while selecting the second exchange. The comparison reads both records through the existing desktop bridge and presents bounded Raw and Hex previews of each request or response. It labels incomplete headers, body data and request targets, including two distinct long URLs with identical visible prefixes. Escape or **Back to history** restores the filter, page, scroll position and selected row.

Apple Silicon macOS 27.0.1 opened the 0.1.9 app from the read-only disk image and a separate installed copy. WKWebView compared two records in each project format, switched directions and checked Hex, then returned focus to the selected history row. The smoke verified unchanged project bytes and directory contents. Both copies also passed Rust capture in plain and encrypted projects. A direct probe of the bundled project helper confirmed the incomplete flag for identical displayed prefixes in both formats. [Installed smoke](../packaging/macos/smoke-html-app.py)

Ubuntu 24.04 and Debian 13 x64 installed the 0.1.9 HTML DEB with the verified 0.1.6 Rust and 0.1.5 SQLCipher companions. WebKitGTK ran unprivileged under Xvfb without external network access. The smoke compared records on different history pages, marked equal clipped previews incomplete in Raw and Hex, and checked all five locales at 720 px. Settings and comparison returned to the same history context and left each project file byte-identical. Both systems also passed local capture, project reopen and package removal. [Installed smoke](../tests/linux_html_smoke.py)

The Windows x64 installer at `d8606c0` exercised the WebView2 comparison, returned to the filtered history and removed the separate HTML application after the test. [Installed Windows job](https://github.com/morzelowski/WireSift/actions/runs/46885952962/job/143477048270) · [Windows smoke](../tests/windows_html_smoke.py)

### Comparing Workbench drafts offline

**Duplicate draft** copies the editable request and preserves the ID of the original exchange. Variants remain offline and start with empty response history. The Workbench session stores the variants alongside existing drafts using the same project format. Comparison accepts the original exchange, the pinned HTTP history baseline or another draft. It uses current draft fields for the request and the selected saved result for the response. The response pane identifies the older request that produced a saved result and shows status and elapsed time when available.

The shared viewer compares displayed words and exact body bytes. When only one response is available, the viewer shows that response in the selected mode and reports the missing outcome. The Workbench remains the active workspace, and closing the comparison restores the draft and keyboard focus.

Chromium used the stamped project helper with ordinary SQLite and encrypted SQLCipher fixtures. It compared two drafts, selected an older saved result, checked exact request and response bytes, and verified the available response when the other was missing. A named variant survived Save and reopen. The HTTP history baseline still worked in both workspaces. At 720 × 480, keyboard navigation through the draft picker and comparison returned focus to the picker. The comparison issued no replay or network requests and preserved each project file outside explicit Save.

The Apple Silicon 0.1.40 bundle passed the native project smoke. A separate signed WKWebView probe used the bundled renderer and frozen helper to duplicate, edit, compare, save and reopen both project formats. It also checked focus restoration and the available response body when the draft had no saved response. The independent review and focused Workbench snapshot tests passed.

### Dedicated Variants and Comparer tools

Variants opens from the global tool row. Its matrix uses the current project's Workbench variants and shows the original exchange ID, method, path and available body size. A selected row opens the original exchange and variant side by side or opens the variant in Workbench. Keyboard navigation follows the selected row even when the table scrolls. Returning from the comparison or using **Back to variants** from Workbench restores that row.

Comparer accepts two local UTF-8 or hexadecimal inputs without a project. It highlights word changes in text and exact byte changes in mixed or binary inputs. The editor identifies malformed hex and oversized inputs, preserves the fields when returning from results and clears them when a different project opens. It handles up to 4,096 bytes per pasted input. Saved exchanges can also be compared directly from HTTP history.

Chromium used the real project helper for ordinary and SQLCipher projects. At 720 × 480 all ten global tools were reachable from the keyboard in all five locales. The tests covered matrix scrolling, read-only original exchange comparison, Workbench return, project switching, blocked variant Send, Unicode boundaries, exact binary comparison and recovery from invalid input. The comparison produced no network requests and preserved each project file.

The Apple Silicon bundle passed the native project smoke. The independent Chromium review also exercised direct Proxy and Target navigation after opening a variant in Workbench.

### Saved messages and metrics in Comparer

Each side can select a request or response from the current HTTP history page or accept pasted input. The message inspector can place its selected request or response into either slot. Choosing both sides of one exchange uses one stamped read. Results retain the source ID and direction, display recorded status and elapsed time where available, and distinguish incomplete previews from complete bodies. The Headers view compares recorded fields in their original order and preserves repeated fields. Metrics show available bytes and comparable size and duration deltas. Swapping the result sides reverses those deltas without changing the configured inputs.

Chromium used the real project helper and ordinary and SQLCipher fixtures at 720 × 480. It verified the inspector shortcut, per-side source selection, repeated headers, mixed inputs, shared exchange reads, metric focus, language labels, unavailable records, and clearing on project change. Existing pasted and Workbench comparisons passed. The probes sent no HTTP requests and left the project bytes unchanged. The Apple Silicon 0.1.44 bundle passed the native project smoke, including its ordinary and encrypted project checks.

### Statistics for saved HTTP exchanges

**Statistics** reads up to ten stamped history pages for a sample of at most 500 entries. Source and project scope apply before paging. Counts and shares use the selected sample, and p50 and p95 use nearest rank over available values. A captured zero is a measurement. A missing duration or incomplete imported response size appears separately. The response columns summarize recorded duration and body size.

Chromium used the project helper for ordinary and SQLCipher projects. A fixture with more than 500 exchanges verified the page cap, counts, percentiles, selection by source and scope, and cancellation before a delayed response returned. Changing projects reset the sample and filters. Native GTK/WebKit from the Debian amd64 package verified both project formats, including an incomplete HAR entry and a recorded zero. The Apple Silicon 0.1.45 WKWebView smoke opened Statistics, verified the HTTP status share, and restored the selected history record in both project formats. These analysis checks made no network requests and preserved the project files. The Windows x64 cross-publish included the new renderer asset. Installed WebView2 interaction is pending.

### Global Settings in the HTML workspace

**Settings** opens in the main window from Proxy and Target. Escape and the back button restore the underlying filter, selection and focus. Opening settings during a comparison keeps the pinned baseline so the same pair can be reopened. **Proxy settings** still opens the listener editor directly on hosts with local capture. Appearance is available through the global route on every host.

The 0.1.10 Apple Silicon development image passed from a read-only mount and a separate installed copy on macOS 27.0.1. The native WKWebView smoke opened Settings from Target and comparison, restored the selected resource and exchange, and confirmed the comparison action remained available. The existing active capture and encrypted project checks passed in both copies. [Installed smoke](../packaging/macos/smoke-html-app.py)

Ubuntu 24.04 and Debian 13 x64 installed the 0.1.10 DEB with the same verified Rust and SQLCipher companions. WebKitGTK verified Settings from filtered Target, a paginated comparison and active capture. It restored selection, filters, scroll position and keyboard focus, including the Stop button during capture. Both systems passed plain and encrypted project checks, local capture and package removal. [Linux smoke](../tests/linux_html_smoke.py)

The Windows x64 installer at `4a4befb` passed the new installed WebView2 check for Appearance, theme application and return to the same filtered exchange on the host without HTML capture. The installer reported development version 0.1.5. [Installed Windows job](https://github.com/morzelowski/WireSift/actions/runs/46887160393/job/143481221306) · [Windows smoke](../tests/windows_html_smoke.py)

APT upgraded the HTML package from 0.1.9 to 0.1.10 on Ubuntu 24.04 and Debian 13 while keeping the Rust and SQLCipher companions. Both project formats reopened in the native chooser before and after the upgrade. Exchanges, notes and bookmarks persisted, and project bytes matched after removal.

### Display preferences in the HTML workspace

**Appearance** controls the editor text size and table row spacing. **Columns** in Proxy history controls which metadata columns are visible. Panel dividers support pointer dragging, the arrow keys, Home and End. Double-clicking a divider resets its position. The three reset controls restore their respective settings. The native hosts persist these preferences locally for the desktop user outside their private WebView stores and project files.

Chromium used a stamped project to verify the compact toolbar, open Filters and Columns menus, pointer and keyboard resizing, reading sizes and stable history selection at 720 × 480. The checks covered five locales and three themes. A separate renderer test verified save failure feedback, recovery, resetting more than eight customized panel sizes through a serialized bridge, and reopening a fresh renderer with saved values.

Separate WKWebView launches from an isolated signed Apple Silicon test copy restored the theme, editor size, row spacing and history divider. Unprivileged WebKitGTK processes from an unpacked Debian DEB saved and reopened layout, theme, locale, font size, density and hidden columns, then reset the panel size. The Windows x64 cross-build and standalone preference bridge verified validation, atomic writes and rereading in a new store instance. Native WebView2 restart verification is pending.

### Installed preview restoration

The Ubuntu development DEB from `192bcf4` ran `/usr/bin/wiresift` as an unprivileged user on private Xvfb in a network-disabled Ubuntu 24.04.5 amd64 container. The package SHA-256 `d1af4097c3dfcf19b04906eb0bd2e9829c61b36a1235298ebfb808773c8a2a40` matched the manifest. The later `cf564a8` commit changes only the source GUI test. [Ubuntu artifact and manifest](https://github.com/morzelowski/WireSift/actions/runs/46705488583/artifacts/15519395325) · [Package job](https://github.com/morzelowski/WireSift/actions/runs/46705488583/job/142850342469)

The first process used Detach for both HTTP directions, set sizes of 520×330 and 580×374, and saved both on normal close. The second process restored those sizes before user interaction. Selecting the stored exchange populated both windows. Dock Back removed just the request and returned its text and focus to the workspace. View Reset docked the response and cleared the saved layout. A third process started docked. All three exits returned status zero and the synthetic SQLite project bytes were identical after each. This trial covered stored HTTP records and restored window dimensions under Xvfb.

### Installed detached HTTP previews

The exact `b0d7595` base DEB ran `/usr/bin/wiresift` as an unprivileged user on private Xvfb in a network-disabled Ubuntu 24.04.5 amd64 container. The DEB SHA-256 `84b9c5e9101fe16f19b198f0592ea27ccec1f8c69d4058df919f1f15e4b7f32d` matched the published manifest. [Ubuntu artifact and manifest](https://github.com/morzelowski/WireSift/actions/runs/46701477936/artifacts/15516211975) · [Package job](https://github.com/morzelowski/WireSift/actions/runs/46701477936/job/142835899986)

The request opened through **Detach**, followed two selected records and returned the current text and focus through **Dock Back**. The response opened through **View → Open Preview in Separate Window → Response** and followed the same records in reverse order. **Show** brought it back into focus, and Escape returned its current text and focus to the workspace. Redocking preserved the selected record. The installed process exited normally and the synthetic SQLite project bytes were identical after exit. This trial covered stored HTTP records. The live capture, TCP and reset checks ran in the source smokes.

## HTTPS and opaque TLS

The [HTTPS origin checkpoint](https://github.com/morzelowski/WireSift/actions/runs/46538715424) passed verified local HTTPS capture, certificate failure feedback and reopen on all three hosted systems. The unit fixtures also checked wrong CA, DNS and IP identity, and suppression of inherited TLS key logging.

The separate [opaque relay smoke](../tests/gui_tls_relay_smoke.py) passed locally on Linux in three consecutive runs. The client verified the actual origin's certificate and rejected a different expected identity. The relay saved both ciphertext directions and observed TCP FINs after the endpoint TLS shutdown, and the reopened project had no HTTP rows for this traffic. The TCP relay observes socket EOF. The client and origin establish TLS closure.
