# WireSift engineering and review

## Architecture

- Organize code around the product's capture, protocol, project storage, analysis, and desktop responsibilities. Keep dependencies directional and introduce a module or process boundary when it has a concrete responsibility in the shipping flow.
- Ship vertical changes through the normal desktop flow. Reuse the existing project writer, format, and UI when they satisfy the contract. Keep Rust/Tokio migration slices small, and keep the equivalent Python path available until the replacement passes functional, project compatibility, lifecycle, and installed-package checks on supported platforms.
- Treat bounded resource use, observable failure, recoverable project writes, and reliable start and stop behavior as architecture requirements. Preserve authorization and the loopback defaults for local capture.
- Keep user-facing text in the application's five locale catalogs and support the same five languages in installer text controlled by WireSift. Preserve English in repository documentation, pull requests, CI labels, and commit messages.

## Commercial release gate

- WireSift must ship a built-in Model Context Protocol (MCP) server for AI clients on every supported desktop platform. Treat MCP integration as a required release feature. Start with read-only access. The user selects an authorized project and approves the local client. Bound search and redact sensitive data from returned evidence. Reuse the product's project and analysis mechanisms, document the tool contract, and verify interoperability with an actual MCP client from each installed build.

## Before promoting a change to `main`

1. Assign an independent quality reviewer when subagents are available. Otherwise, make a distinct review pass against the proposed commit. Report actionable findings with code locations, impact, and a proposed fix. The primary agent resolves blockers and verifies the fixes before promotion.
2. Check the actual product entry point, dependency use, readability, and maintainability. Verify existing callers, older project formats, packaging, and the handoff before removing code. Keep unrelated cleanup in a small separate commit.
3. Check that tracked changes omit caches, logs, traffic captures, private projects, credentials, and build outputs. Keep explicit provenance or a stated purpose for synthetic fixtures, published benchmark results, and required notices.
4. Inspect the worktree and exact commit contents. Run `git diff --check` on the change and run the relevant tests, formatter, and lint. Document platform-specific evidence and check CI for the exact commit promoted to `main`.
