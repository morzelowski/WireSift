# WireSift 0.1.0 prototype

This checkpoint implements a native desktop workflow for a configured loopback HTTP/1.1 origin and a separate bidirectional TCP relay. Exchanges and completed connections can be inspected, stored in a project and found after restarting. HTTP annotation and bookmark lookup allow a QA handoff within the saved project. The app offers English, Polish, German, French, and Brazilian Portuguese.

The current project format is SQLite schema 6. Opening an older project upgrades it in a transaction that preserves its history. The schema 5 migration adds an index for finding both directions of an observed TCP endpoint pair. An upgraded project requires a build that supports schema 6. The encrypted development packages also support `.wiresiftx` projects with SQLCipher. Changes are saved automatically. Keep project files private and close the app before copying them. See the [encryption guide](encryption.md) for supported operations and backup limits.

HTTP capture and the relay each display bounded body or stream previews. The relay records application-facing socket byte observations, endpoints and EOF by direction. This checkpoint has one active capture mode per workspace. See the [feature matrix](feature-matrix.md) for protocol, passive capture, redaction and analysis scope.

The HTTP workspace can preview and save a redacted JSON report for one selected exchange. The report includes selected metadata and an optional separate note. Original URLs, headers, bodies and project annotations remain in the project. Open the preview with `Ctrl+Shift+E` or `⌘⇧E` on macOS. [Report verification](verification.md#workflow-exercises)

An archived TCP frame can open a bounded reconstruction after the original capture has been verified. The native module shows each direction separately with observed bytes, missing observations, truncation and conflicting copies. Source frames link back to the packet browser. [Archived TCP reconstruction](packets.md#archived-tcp-reconstruction)

The [verification report](verification.md) links the app and packaging checks. The [distribution guide](distribution.md) links the Debian, macOS arm64 and Windows x64 prototype installers. Commercial signing and updates have separate acceptance criteria. The [license inventory](licenses.md) lists runtime and build dependencies. The [benchmark report](benchmark-results.md) tracks normal-load latency, short memory sampling and the sustained throughput targets.
