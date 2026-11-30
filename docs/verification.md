# Prototype verification

The capture-to-reopen checks drive mapped Tk windows in two independent Python processes. Each recorded project, client and service uses disposable synthetic data on loopback. Native file chooser selections are scripted. This verifies the app's buttons, views, storage and search in the running toolkit. Human-operated file dialogs, screen readers and physical network interfaces have separate acceptance criteria.

## Platform evidence

The component suite and all three desktop flows ran against the [batched writer checkpoint](https://github.com/morzelowski/WireSift/actions/runs/46535325049).

| System | Component tests | Running desktop | Prototype installation |
| --- | --- | --- | --- |
| Linux | Ubuntu 24.04 CI and Debian 13 local tests | Tk under Xvfb verified HTTP, relay, and QA note and bookmark flows | Debian package installed, opened in a mapped window and removed in Ubuntu CI. [Package job](https://github.com/morzelowski/WireSift/actions/runs/46535325049/job/142259607068) |
| macOS | macOS 15 arm64 CI | Aqua Tk verified all three flows | Pending |
| Windows | Windows Server 2025 x64 CI. The POSIX permissions test was skipped | Native Windows Tk verified all three flows | Pending |

The project component tests cover rollback, concurrent reads and writes, migrations from v1 and v2, process exit before commit, and a simulated SQLite full condition. A real filesystem exhaustion test and a crash from inside the GUI still need verification. See the [project tests](../tests/test_project.py).

## Workflow exercises

| Role | Exercise observed in WireSift | Acceptance still to verify |
| --- | --- | --- |
| Developer | Captured a synthetic API POST and its 201 response, inspected both bodies, then found the exact exchange again by searching after restart. [HTTP smoke](../tests/gui_smoke.py) | Error-first navigation, WebSocket sequence, and comparison before and after a fix |
| QA | Captured two separate exchanges, bookmarked the relevant one, attached an original Unicode note, switched locale, and found the same exchange via Bookmarks only in a fresh process. [QA smoke](../tests/gui_annotation_smoke.py) | Sharing a selected subset with a reviewed redaction preview and observing a developer receive it |
| Network engineer | Observed a client FIN followed by a response in the other direction, inspected both FIN labels and byte previews, and searched for the saved connection after reopen. [Relay smoke](../tests/gui_relay_smoke.py) | Import or passive live capture, retransmission and gap analysis, and application-to-TCP navigation |
| Authorized assessor | Capture history, search, Unicode notes and bookmarks were exercised by the shared fixtures. | Project scope, side-by-side comparison and export of reviewed, redacted evidence in one continuous exercise |

These runs are scripted observations. The [research](research.md) records public workflow evidence, hypotheses and the method for trials with representative participants. Participant trials and timed, keyboard-only and screen-reader workflows remain open.

## Friction observed and changes

The initial history pane filled most of the window, placing the body of a small response below the fold. The app now starts with more vertical space for the request and response panes and keeps the sash adjustable. Polish text rendered correctly in the distro Tk 8.6 window. Some glyphs displayed incorrectly in the available Tk 9.0.4 X11 runtime, so the Debian package and Linux GUI CI use distro Tk. The bookmark scenario verifies selection through language switches and restart. Search and transport selection of an identical application message await explicit connection links.
