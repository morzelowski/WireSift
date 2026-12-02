import AppKit

// This executable is compiled for the smoke test only. The native file picker
// result is substituted with a disposable fixture, and AppKit receives clicks
// on its own modal controls from this process without desktop event injection.
@MainActor
private final class ConsentDriver {
    private let fixture: URL
    private let labels: [String: String]
    private let action: String
    private let encrypted: Bool
    private var selected = false
    private var step = 0

    init(fixture: URL, labels: [String: String], action: String) {
        self.fixture = fixture
        self.labels = labels
        self.action = action
        self.encrypted = fixture.pathExtension == "wiresiftx"
    }

    func selectProject(_ panel: NSOpenPanel) -> URL {
        precondition(step == 1 && !selected, "Unexpected project picker")
        precondition(panel.allowedContentTypes.count == 2, "Unexpected project picker types")
        selected = true
        record("selected")
        return fixture
    }

    func drive() {
        guard let window = NSApp.modalWindow, window.isVisible, let content = window.contentView else { return }
        let screens = NSScreen.screens
        precondition(screens.contains { $0.frame.intersects(window.frame) }, "Consent modal is off screen")
        if step == 0,
           let choose = button("mcp_choose_project", in: content), let denyButton = button("mcp_deny", in: content) {
            precondition(!selected && window.defaultButtonCell === denyButton.cell,
                         "Deny must be the initial default")
            step += 1
            record(action == "deny" ? "deny" : "choose")
            (action == "deny" ? denyButton : choose).performClick(nil)
        } else if step == 1, selected, let allow = button("mcp_allow", in: content) {
            precondition(window.defaultButtonCell !== allow.cell && allow.keyEquivalent.isEmpty,
                         "Allow must require a deliberate action")
            step += 1
            record("allow")
            allow.performClick(nil)
        } else if step == 2, encrypted, let unlock = button("encrypted_unlock_action", in: content),
                  let field = descendants(of: content).compactMap({ $0 as? NSSecureTextField }).first {
            field.stringValue = "WireSift disposable SDK smoke passphrase żółć"
            step += 1
            record("unlock")
            unlock.performClick(nil)
        } else if step == (encrypted ? 3 : 2), let stop = button("mcp_stop_sharing", in: content) {
            let signal = fixture.deletingLastPathComponent().appendingPathComponent("stop-sharing")
            guard FileManager.default.fileExists(atPath: signal.path) else { return }
            step += 1
            if action == "close" {
                precondition(window.standardWindowButton(.closeButton)?.isEnabled == true)
                record("close")
                window.performClose(nil)
            } else {
                record("stop")
                stop.performClick(nil)
            }
        }
    }

    private func button(_ key: String, in view: NSView) -> NSButton? {
        descendants(of: view).compactMap { $0 as? NSButton }.first { $0.title == labels[key] }
    }

    private func descendants(of view: NSView) -> [NSView] {
        [view] + view.subviews.flatMap(descendants(of:))
    }

    private func record(_ event: String) {
        let path = fixture.deletingLastPathComponent().appendingPathComponent("appkit-events")
        let data = Data((event + "\n").utf8)
        if let file = try? FileHandle(forWritingTo: path) {
            defer { try? file.close() }
            _ = try? file.seekToEnd()
            try? file.write(contentsOf: data)
        } else {
            try? data.write(to: path, options: .atomic)
        }
    }
}

@main
private struct AppKitConsentSmoke {
    @MainActor static func main() {
        guard CommandLine.arguments.count == 3,
              ["deny", "allow", "close"].contains(CommandLine.arguments[2]),
              let context = readApprovalFrame(),
              let client = context["client"] as? String, let labels = context["labels"] as? [String: String]
        else { exit(EXIT_FAILURE) }
        let fixture = URL(fileURLWithPath: CommandLine.arguments[1])
        let driver = ConsentDriver(fixture: fixture, labels: labels, action: CommandLine.arguments[2])
        let timer = Timer(timeInterval: 0.05, repeats: true) { _ in
            MainActor.assumeIsolated { driver.drive() }
        }
        RunLoop.main.add(timer, forMode: .modalPanel)
        runMCPConsent(client: client, labels: labels, chooseProject: driver.selectProject)
    }
}
