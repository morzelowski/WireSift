import AppKit
import Darwin
import UniformTypeIdentifiers

func htmlRuntime(bundle: URL) -> URL {
    bundle.appendingPathComponent("Contents/Helpers/WireSiftRuntime.app/Contents/MacOS/WireSift")
}

func launchHTMLMCP(runtime: URL) -> Never {
    let path = runtime.path
    for key in ProcessInfo.processInfo.environment.keys
        where key.hasPrefix("DYLD_") || key.hasPrefix("PYTHON") || key.hasPrefix("_PYI_") {
        unsetenv(key)
    }
    guard chdir(runtime.deletingLastPathComponent().path) == 0 else { exit(EXIT_FAILURE) }
    var arguments = [strdup(path), strdup("--mcp-stdio"), nil]
    _ = arguments.withUnsafeMutableBufferPointer { execv(path, $0.baseAddress!) }
    exit(EXIT_FAILURE)
}

private let privateFrameLimit = 16_384
let passphraseLimit = 1024

func validPassphrase(_ value: String) -> Bool {
    !value.isEmpty && value.utf8.count <= passphraseLimit && !value.utf8.contains(0)
}

func readApprovalFrame() -> [String: Any]? {
    var data = Data()
    while data.count < privateFrameLimit {
        var byte: UInt8 = 0
        let count = read(STDIN_FILENO, &byte, 1)
        if count == -1 && errno == EINTR { continue }
        guard count == 1 else { return nil }
        if byte == 10 {
            return (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
        }
        data.append(byte)
    }
    return nil
}

private func writeApprovalFrame(_ value: [String: Any]) -> Bool {
    guard var data = try? JSONSerialization.data(withJSONObject: value),
          data.count < privateFrameLimit else { return false }
    data.append(10)
    do {
        try FileHandle.standardOutput.write(contentsOf: data)
        return true
    } catch {
        return false
    }
}

private func isBundledRuntime(_ parent: pid_t, runtime: URL) -> Bool {
    var path = [CChar](repeating: 0, count: Int(MAXPATHLEN) * 4)
    guard parent > 1, proc_pidpath(parent, &path, UInt32(path.count)) > 0 else { return false }
    let parentPath = path.withUnsafeBufferPointer { String(cString: $0.baseAddress!) }
    return URL(fileURLWithPath: parentPath).resolvingSymlinksInPath() == runtime.resolvingSymlinksInPath()
}

@MainActor
private final class SharingWindowDelegate: NSObject, NSWindowDelegate {
    func windowShouldClose(_ sender: NSWindow) -> Bool {
        try? FileHandle.standardOutput.close()
        NSApp.abortModal()
        return true
    }
}

@MainActor
private final class ConsentApplication: NSObject, NSApplicationDelegate {
    private let presentConsent: @MainActor () -> Void

    init(presentConsent: @escaping @MainActor () -> Void) {
        self.presentConsent = presentConsent
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        // Start after AppKit has finished launching this independently spawned app.
        DispatchQueue.main.async {
            if #available(macOS 14.0, *) { NSApp.activate() } else { NSApp.activate(ignoringOtherApps: true) }
            self.presentConsent()
            NSApp.terminate(nil)
        }
    }
}

@MainActor
func runHTMLMCPApproval(runtime: URL) {
    let parent = getppid()
    guard isBundledRuntime(parent, runtime: runtime),
          let context = readApprovalFrame(), let client = context["client"] as? String,
          let labels = context["labels"] as? [String: String] else { exit(EXIT_FAILURE) }
    signal(SIGPIPE, SIG_IGN)
    let parentTimer = Timer(timeInterval: 0.1, repeats: true) { _ in
        if getppid() != parent { exit(EXIT_FAILURE) }
    }
    RunLoop.main.add(parentTimer, forMode: .common)
    RunLoop.main.add(parentTimer, forMode: .modalPanel)
    defer { parentTimer.invalidate() }
    runMCPConsent(client: client, labels: labels) { picker in
        picker.runModal() == .OK ? picker.url : nil
    }
}

@MainActor
func runMCPConsent(client: String, labels: [String: String], chooseProject: @escaping @MainActor (NSOpenPanel) -> URL?) {
    let app = NSApplication.shared
    let delegate = ConsentApplication {
        presentMCPConsent(client: client, labels: labels, chooseProject: chooseProject)
    }
    app.delegate = delegate
    app.setActivationPolicy(.accessory)
    withExtendedLifetime(delegate) { app.run() }
}

@MainActor
private func presentMCPConsent(client: String, labels: [String: String], chooseProject: (NSOpenPanel) -> URL?) {
    func label(_ key: String) -> String { labels[key] ?? "" }
    let clientLabel = label("mcp_client_reported") + "\n" + client
    let consent = NSAlert()
    consent.messageText = label("mcp_approval_title")
    consent.informativeText = [label("mcp_approval_scope"), clientLabel].joined(separator: "\n\n")
    consent.addButton(withTitle: label("mcp_deny")).keyEquivalent = "\r"
    consent.addButton(withTitle: label("mcp_choose_project")).keyEquivalent = ""
    guard consent.runModal() == .alertSecondButtonReturn else { return }

    let picker = NSOpenPanel()
    picker.title = label("project_open")
    picker.allowedContentTypes = ["wiresift", "wiresiftx"].compactMap { UTType(filenameExtension: $0) }
    guard let picked = chooseProject(picker), picked.isFileURL else { return }
    let project = picked.resolvingSymlinksInPath()
    guard ["wiresift", "wiresiftx"].contains(project.pathExtension.lowercased()) else { return }
    let descriptor = open(project.path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK)
    guard descriptor >= 0 else { return }
    defer { close(descriptor) }
    var file = stat()
    guard fstat(descriptor, &file) == 0, file.st_mode & mode_t(S_IFMT) == mode_t(S_IFREG) else { return }

    let displayName = project.lastPathComponent.unicodeScalars.map { scalar in
        switch scalar.properties.generalCategory {
        case .control, .format, .lineSeparator, .paragraphSeparator:
            return "\\u{\(String(scalar.value, radix: 16))}"
        default:
            return String(scalar)
        }
    }.joined()
    let projectLabel = label("mcp_shared_project").replacingOccurrences(of: "{name}", with: displayName)
    let approval = NSAlert()
    approval.messageText = label("mcp_approval_title")
    approval.informativeText = [label("mcp_approval_scope"), clientLabel, projectLabel].joined(separator: "\n\n")
    approval.addButton(withTitle: label("mcp_deny")).keyEquivalent = "\r"
    approval.addButton(withTitle: label("mcp_allow")).keyEquivalent = ""
    guard approval.runModal() == .alertSecondButtonReturn else { return }

    var selection: [String: Any] = ["path": project.path, "identity": [String(file.st_dev), String(file.st_ino)]]
    if project.pathExtension.lowercased() == "wiresiftx" {
        let unlock = NSAlert()
        unlock.messageText = label("encrypted_unlock")
        unlock.addButton(withTitle: label("encrypted_unlock_action"))
        unlock.addButton(withTitle: label("mcp_deny")).keyEquivalent = "\u{1b}"
        let field = NSSecureTextField(frame: NSRect(x: 0, y: 0, width: 270, height: 24))
        field.placeholderString = label("encrypted_password")
        field.setAccessibilityLabel(label("encrypted_password"))
        unlock.accessoryView = field
        unlock.window.initialFirstResponder = field
        let answer = unlock.runModal()
        unlock.window.endEditing(for: field)
        let passphrase = field.stringValue
        field.stringValue = ""
        if let editor = unlock.window.fieldEditor(false, for: field) as? NSTextView {
            editor.string = ""
            editor.undoManager?.removeAllActions()
        }
        guard answer == .alertFirstButtonReturn, validPassphrase(passphrase) else { return }
        selection["password"] = passphrase
    }
    let sent = writeApprovalFrame(selection)
    selection.removeAll()
    guard sent, let reply = readApprovalFrame() else { return }
    if let key = reply["error"] as? String {
        let alert = NSAlert()
        alert.messageText = label("mcp_approval_title")
        alert.informativeText = label(key)
        alert.addButton(withTitle: label("mcp_deny")).keyEquivalent = "\u{1b}"
        alert.runModal()
        return
    }
    guard reply["approved"] as? Bool == true else { return }

    let sharing = NSAlert()
    sharing.messageText = label("mcp_sharing_title")
    sharing.informativeText = [label("mcp_sharing_status"), clientLabel, projectLabel].joined(separator: "\n\n")
    sharing.addButton(withTitle: label("mcp_stop_sharing")).keyEquivalent = "\u{1b}"
    let sharingDelegate = SharingWindowDelegate()
    sharing.window.delegate = sharingDelegate
    sharing.window.styleMask.insert(.closable)
    sharing.window.level = .floating
    sharing.window.center()
    let ready = Timer(timeInterval: 0, repeats: false) { _ in
        MainActor.assumeIsolated {
            guard NSApp.modalWindow === sharing.window, sharing.window.isVisible,
                  writeApprovalFrame(["sharing": true]) else { NSApp.abortModal(); return }
        }
    }
    RunLoop.main.add(ready, forMode: .modalPanel)
    withExtendedLifetime(sharingDelegate) { _ = sharing.runModal() }
    ready.invalidate()
    try? FileHandle.standardOutput.close()
}
