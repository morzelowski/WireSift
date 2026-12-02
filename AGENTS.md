# WireSift engineering and review

## Architecture

- Organize code around the product's capture, protocol, project storage, analysis, and desktop responsibilities. Keep dependencies directional and introduce a module or process boundary when it has a concrete responsibility in the shipping flow.
- Ship vertical changes through the normal desktop flow. Reuse the existing project writer, format, and UI when they satisfy the contract. Keep Rust/Tokio migration slices small, and keep the equivalent Python path available until the replacement passes functional, project compatibility, lifecycle, and installed-package checks on supported platforms.
- Treat bounded resource use, observable failure, recoverable project writes, and reliable start and stop behavior as architecture requirements. Preserve authorization and the loopback defaults for local capture.
- Keep user-facing text in the application's five locale catalogs and support the same five languages in installer text controlled by WireSift. Preserve English in repository documentation, pull requests, CI labels, and commit messages.

## Product research and desktop UX

- Assign a product researcher to compare documented diagnostic workflows across multiple tools and check their equivalents against the running application and tests. Maintain [the feature matrix](docs/feature-matrix.md) with user-facing outcomes, acceptance criteria, release priorities, and platform evidence. A survey result can identify a gap. Runtime evidence determines feature status.
- Before adding a user-facing workflow, check the relevant official reference documentation for the entry point, controls, normal behavior, and failures. Compare those details with the approved WireSift layout and verify the resulting workflow in the running app.
- Assign a dedicated GUI architect to guide workspace navigation, visual design, panel behavior, keyboard operation, and accessibility. Prototype substantial toolkit and interaction changes with existing project data and use the findings to review desktop changes. Keep this role separate from the independent quality reviewer.
- Assign a separate workflow compatibility reviewer to compare visual hierarchy, tool placement, panel behavior and interaction cost against the approved desktop layout and actual fixtures. Review functionality alongside the layout and record gaps and acceptance tests in the feature matrix.
- Use the approved WireSift `dist/gui-preview/WireSift-GUI.html`, when available, and the [approved desktop layout](docs/research.md#approved-desktop-layout) for navigation, tool placement, panel behavior, settings and keyboard flows. Use WireSift’s visual design, icons and assets. The GUI architect and workflow reviewer compare each changed workspace with that preview before promotion.
- Render the desktop interface from bundled HTML, CSS and JavaScript inside a system window. Expose a small typed bridge to local product operations. Keep the existing desktop implementation available until its replacement passes workflow, format compatibility, accessibility and installed-package checks.
- Keep routine work in one main window. Use top-level workspaces, subordinate tabs, resizable side panels, and inline editors for everyday jobs. Keep the HTTP history table with its request and response inspectors. Put proxy listeners, traffic sources, and related options in an integrated settings workspace, with listener editing next to the table. Preserve selections, filters, and focus across views. Offer separate windows when the user explicitly detaches a panel.
- Use a dark violet theme by default. Keep a light violet theme and a graphite theme available in Appearance, with visible keyboard focus and readable text, selection, and status colors in each theme.
- Use WireSift’s name in the app, repository documentation, and public release material. Describe reference tools through their workflows and capabilities.
- Track each corresponding diagnostic workflow in the feature matrix with its entry point, result, release priority, and verification from the running app. Include a Chromium browser with supported installers and support selection of foreground and background processes that are already running. Show the available traffic-attribution evidence and permission state for a selected process.

## Commercial release gate

- WireSift must ship a built-in Model Context Protocol (MCP) server for AI clients on every supported desktop platform. Treat MCP integration as a required release feature. Start with read-only access. The user selects an authorized project and approves the local client. Bound search and redact sensitive data from returned evidence. Reuse the product's project and analysis mechanisms, document the tool contract, and verify interoperability with an actual MCP client from each installed build.

## Before promoting a change to `main`

1. Use available subagents to develop and verify independent work in parallel. Give each agent a clear deliverable and ownership of its files or checkout, and coordinate shared contracts before integrating the changes.
2. Schedule independent quality review when a coherent increment is ready and before it goes to `main`. Group related small edits into one review. When subagents are unavailable, make a distinct review pass against the proposed commit. Report actionable findings with code locations, impact, and a proposed fix. The primary agent resolves blockers and verifies the fixes before promotion.
3. Check the actual product entry point, dependency use, readability, and maintainability. Verify existing callers, older project formats, packaging, and the handoff before removing code. Keep unrelated cleanup in a small separate commit.
4. Check that tracked changes omit caches, logs, traffic captures, private projects, credentials, and build outputs. Keep explicit provenance or a stated purpose for synthetic fixtures, published benchmark results, and required notices.
5. Inspect the worktree and exact commit contents. Run `git diff --check` on the change and run the relevant tests, formatter, and lint. Document platform-specific evidence and check CI for the exact commit promoted to `main`.
