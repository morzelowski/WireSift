import AppKit
import CoreFoundation
import Darwin
import UniformTypeIdentifiers
import WebKit

private let pageURL = URL(string: "wiresift://desktop/index.html")!
private let responseLimit = 512 * 1024
private let commandLimit = 8192
private let annotationCommandLimit = 32 * 1024
private let noteLimit = 4096
private let backendErrors: Set<String> = [
    "unsupported_project", "invalid_request", "project_read_failed", "not_found", "project_busy", "project_changed",
    "unlock_failed", "encryption_unavailable", "project_exists", "project_create_failed", "project_created_unavailable",
    "annotation_save_failed", "annotation_save_unconfirmed",
]

private func failure(_ code: String) -> [String: Any] {
    ["ok": false, "error": code]
}

private struct Request: Sendable {
    enum Action: String, Sendable {
        case open, create, history, resources, message, annotate, captureStart, captureStatus, captureStop

        var selectsProject: Bool { self == .open || self == .create }

        var captureAction: DesktopCaptureProcess.Action? { .init(rawValue: rawValue) }
    }

    let action: Action
    var query: String?
    var before: String?
    var id: String?
    var locale: String?
    var note: String?
    var bookmarked: Bool?
    var bindHost: String?
    var port: Int?

    init?(_ body: Any) {
        guard let fields = body as? [String: Any],
              let name = fields["action"] as? String, let action = Action(rawValue: name) else { return nil }
        self.action = action
        let keys = Set(fields.keys)
        switch action {
        case .open, .create:
            guard keys.isSubset(of: ["action", "locale"]) else { return nil }
            if let value = fields["locale"] {
                guard let locale = value as? String, ["en", "pl", "de", "fr", "pt-BR"].contains(locale) else { return nil }
                self.locale = locale
            }
        case .history, .resources:
            let allowed: Set<String> = action == .history ? ["action", "query", "before"] : ["action", "before"]
            guard keys.isSubset(of: allowed) else { return nil }
            if let value = fields["query"] {
                guard let query = value as? String, query.unicodeScalars.count <= 256, !query.contains("\0") else { return nil }
                self.query = query
            }
            if let value = fields["before"], !(value is NSNull) {
                guard let before = Self.identifier(value) else { return nil }
                self.before = before
            }
        case .message:
            guard keys == ["action", "id"], let id = Self.identifier(fields["id"]) else { return nil }
            self.id = id
        case .annotate:
            guard keys == ["action", "id", "note", "bookmarked"], let id = Self.identifier(fields["id"]),
                  let note = fields["note"] as? String, note.utf8.count <= noteLimit * 4,
                  note.unicodeScalars.count <= noteLimit, !note.utf8.contains(0),
                  let flag = fields["bookmarked"] as? NSNumber, CFGetTypeID(flag) == CFBooleanGetTypeID() else { return nil }
            self.id = id
            self.note = note
            self.bookmarked = flag.boolValue
        case .captureStart:
            guard keys == ["action", "bindHost", "port"], let host = fields["bindHost"] as? String,
                  ["127.0.0.1", "::1"].contains(host), let numericPort = fields["port"] as? NSNumber,
                  CFGetTypeID(numericPort) != CFBooleanGetTypeID(),
                  (0...65535).contains(numericPort.doubleValue),
                  numericPort.doubleValue == Double(numericPort.intValue) else { return nil }
            self.bindHost = host
            self.port = numericPort.intValue
        case .captureStatus, .captureStop:
            guard keys == ["action"] else { return nil }
        }
    }

    private static func identifier(_ value: Any?) -> String? {
        guard let value = value as? String, value.utf8.count <= 19,
              let number = Int64(value), number > 0, String(number) == value else { return nil }
        return value
    }

    func commandData(passphrase: String?) throws -> Data {
        var fields: [String: Any] = ["action": action.rawValue]
        if let query { fields["query"] = query }
        if let before { fields["before"] = before }
        if let id { fields["id"] = id }
        if let note { fields["note"] = note }
        if let bookmarked { fields["bookmarked"] = bookmarked }
        if let passphrase { fields["_passphrase"] = passphrase }
        return try JSONSerialization.data(withJSONObject: fields, options: [.withoutEscapingSlashes])
    }
}

private final class ProjectCommand: @unchecked Sendable {
    private let process = Process()
    private let lock = NSLock()
    private var cancelled = false
    private let input = Pipe()
    private let output = Pipe()
    private let request: Request
    private var passphrase: String?

    init(runtime: URL, project: URL, stamp: String?, request: Request, passphrase: String?) {
        self.request = request
        self.passphrase = passphrase
        process.executableURL = runtime
        let option: String
        switch request.action {
        case .create: option = "--desktop-project-create"
        case .annotate: option = "--desktop-project-annotate"
        default: option = "--desktop-project-read"
        }
        process.arguments = [option, project.path] + (stamp.map { [$0] } ?? [])
        process.currentDirectoryURL = runtime.deletingLastPathComponent()
        process.environment = ProcessInfo.processInfo.environment.filter { key, _ in
            !key.hasPrefix("PYTHON") && !key.hasPrefix("DYLD_") && !key.hasPrefix("_PYI_")
        }
        process.standardInput = input
        process.standardOutput = output
        process.standardError = FileHandle.nullDevice
    }

    func cancel() {
        lock.withLock {
            cancelled = true
            if process.isRunning { kill(process.processIdentifier, SIGKILL) }
        }
    }

    func run() -> Data? {
        let deadline = DispatchTime.now() + .seconds(8)
        let writer = input.fileHandleForWriting
        let reader = output.fileHandleForReading
        defer {
            passphrase = nil
            try? writer.close()
            try? reader.close()
        }
        do {
            let started = try lock.withLock {
                guard !cancelled else { return false }
                try process.run()
                return true
            }
            guard started else { return nil }
            defer {
                if process.isRunning { cancel() }
                process.waitUntilExit()
            }
            guard try writeCommand(to: writer, deadline: deadline) else { return nil }
            try writer.close()
            guard let data = readResponse(reader, deadline: deadline) else { return nil }
            while process.isRunning {
                guard DispatchTime.now() < deadline else { return nil }
                Thread.sleep(forTimeInterval: 0.01)
            }
            return process.terminationReason == .exit && process.terminationStatus == 0 ? data : nil
        } catch {
            return nil
        }
    }

    private func waitForIO(_ fd: Int32, event: Int16, deadline: DispatchTime) -> Bool {
        var descriptor = pollfd(fd: fd, events: event, revents: 0)
        while true {
            let now = DispatchTime.now().uptimeNanoseconds
            let end = deadline.uptimeNanoseconds
            guard now < end else { return false }
            let milliseconds = Int32((end - now + 999_999) / 1_000_000)
            let ready = poll(&descriptor, 1, milliseconds)
            if ready < 0 && errno == EINTR { continue }
            return ready > 0
        }
    }

    private func writeCommand(to writer: FileHandle, deadline: DispatchTime) throws -> Bool {
        var command = try request.commandData(passphrase: passphrase)
        passphrase = nil
        defer { command.resetBytes(in: command.startIndex..<command.endIndex) }
        let fd = writer.fileDescriptor
        let flags = fcntl(fd, F_GETFL)
        let limit = request.action == .annotate ? annotationCommandLimit : commandLimit
        guard command.count <= limit, flags >= 0, fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0 else { return false }
        return command.withUnsafeBytes { bytes in
            guard let start = bytes.baseAddress else { return false }
            var written = 0
            while written < bytes.count {
                guard waitForIO(fd, event: Int16(POLLOUT), deadline: deadline) else { return false }
                let count = write(fd, start.advanced(by: written), bytes.count - written)
                if count < 0 && (errno == EINTR || errno == EAGAIN) { continue }
                guard count > 0 else { return false }
                written += count
            }
            return true
        }
    }

    private func readResponse(_ reader: FileHandle, deadline: DispatchTime) -> Data? {
        var result = Data()
        var buffer = [UInt8](repeating: 0, count: 8192)
        let fd = reader.fileDescriptor
        while waitForIO(fd, event: Int16(POLLIN), deadline: deadline) {
            let count = read(fd, &buffer, min(buffer.count, responseLimit + 1 - result.count))
            if count == 0 { return result }
            if count < 0 && errno == EINTR { continue }
            guard count > 0, result.count + count <= responseLimit else { return nil }
            result.append(contentsOf: buffer.prefix(count))
        }
        return nil
    }
}

@MainActor
private final class DesktopResources: NSObject, WKURLSchemeHandler {
    private static let types = [
        "/index.html": "text/html", "/styles.css": "text/css",
        "/app.js": "text/javascript", "/locales.js": "text/javascript",
    ]
    private static let policy = """
        default-src 'none'; script-src wiresift:; style-src 'unsafe-inline' wiresift:;
        img-src data: wiresift:; font-src wiresift:; connect-src 'none'; frame-src 'none';
        object-src 'none'; base-uri 'none'; form-action 'none'
        """.replacingOccurrences(of: "\n", with: " ")

    private let root: URL

    init(root: URL) {
        self.root = root.resolvingSymlinksInPath()
    }

    func webView(_ webView: WKWebView, start task: WKURLSchemeTask) {
        guard let url = task.request.url, url.scheme == "wiresift", url.host == "desktop",
              url.port == nil, url.user == nil, url.password == nil, url.query == nil, url.fragment == nil,
              task.request.httpMethod == "GET", let mime = Self.types[url.path],
              url.absoluteString == "wiresift://desktop" + url.path else {
            task.didFailWithError(URLError(.unsupportedURL))
            return
        }
        let asset = root.appendingPathComponent(String(url.path.dropFirst())).resolvingSymlinksInPath()
        guard asset.deletingLastPathComponent() == root,
              let data = try? Data(contentsOf: asset, options: .mappedIfSafe),
              let response = HTTPURLResponse(url: url, statusCode: 200, httpVersion: nil, headerFields: [
                "Content-Type": "\(mime); charset=UTF-8",
                "Content-Security-Policy": Self.policy,
                "X-Content-Type-Options": "nosniff",
              ]) else {
            task.didFailWithError(URLError(.fileDoesNotExist))
            return
        }
        task.didReceive(response)
        task.didReceive(data)
        task.didFinish()
    }

    func webView(_ webView: WKWebView, stop task: WKURLSchemeTask) {}
}

private struct SelectedProject {
    let url: URL
    let stamp: String
    let passphrase: String?
}

private struct SelfTest {
    let action: Request.Action
    let project: URL
    let expectedError: String?
    let verifyAnnotation: Bool
    let captureClosing: Bool?
    var passphrase: String?
}

private func readTestPassphrase() -> String? {
    let input = FileHandle.standardInput
    guard isatty(input.fileDescriptor) == 0 else { return nil }
    var data = Data()
    defer { data.resetBytes(in: data.startIndex..<data.endIndex) }
    do {
        while data.count <= passphraseLimit {
            guard let chunk = try input.read(upToCount: passphraseLimit + 1 - data.count), !chunk.isEmpty else {
                guard let value = String(data: data, encoding: .utf8), validPassphrase(value) else { return nil }
                return value
            }
            data.append(chunk)
        }
    } catch {}
    return nil
}

private func isCaptureSmokeFixture(_ project: URL) -> Bool {
    let folder = project.deletingLastPathComponent().resolvingSymlinksInPath()
    let temporary = FileManager.default.temporaryDirectory.resolvingSymlinksInPath()
    guard folder.deletingLastPathComponent().path == temporary.path,
          folder.lastPathComponent.hasPrefix("wiresift-html-smoke-"),
          ["wiresift", "wiresiftx"].contains(project.pathExtension.lowercased()),
          let properties = try? project.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey]) else { return false }
    return properties.isRegularFile == true && properties.isSymbolicLink == false
}

private func localized<T>(_ translations: [String: T], preferred language: String?) -> T {
    if let language, let value = translations[language == "pt-BR" ? "pt" : language] { return value }
    let preferred = Locale.preferredLanguages.lazy.compactMap { tag in
        tag.lowercased().split(whereSeparator: { $0 == "-" || $0 == "_" }).first
    }
    return preferred.lazy.compactMap { translations[String($0)] }.first ?? translations["en"]!
}

private struct UnlockLabels {
    let title: String
    let instructions: String
    let passphrase: String
    let unlock: String
    let cancel: String

    static func forLanguage(_ language: String?) -> UnlockLabels {
        let translations = [
            "en": UnlockLabels(title: "Unlock encrypted project", instructions: "Enter the project passphrase.",
                               passphrase: "Project passphrase", unlock: "Unlock", cancel: "Cancel"),
            "pl": UnlockLabels(title: "Odblokuj zaszyfrowany projekt", instructions: "Wprowadź hasło projektu.",
                               passphrase: "Hasło projektu", unlock: "Odblokuj", cancel: "Anuluj"),
            "de": UnlockLabels(title: "Verschlüsseltes Projekt entsperren", instructions: "Geben Sie die Passphrase des Projekts ein.",
                               passphrase: "Projektpassphrase", unlock: "Entsperren", cancel: "Abbrechen"),
            "fr": UnlockLabels(title: "Déverrouiller le projet chiffré", instructions: "Saisissez la phrase secrète du projet.",
                               passphrase: "Phrase secrète du projet", unlock: "Déverrouiller", cancel: "Annuler"),
            "pt": UnlockLabels(title: "Desbloquear projeto criptografado", instructions: "Digite a senha do projeto.",
                               passphrase: "Senha do projeto", unlock: "Desbloquear", cancel: "Cancelar"),
        ]
        return localized(translations, preferred: language)
    }
}

@MainActor
private final class DesktopApplication: NSObject, NSApplicationDelegate, WKNavigationDelegate, WKScriptMessageHandlerWithReply {
    private let bundle = Bundle.main.bundleURL
    private var selfTest: SelfTest?
    private var window: NSWindow!
    private var webView: WKWebView!
    private var project: SelectedProject?
    private var command: ProjectCommand?
    private var picking = false
    private var capture: DesktopCaptureProcess?
    private var captureBusy = false
    private var captureStatus = DesktopCaptureStatus.idle
    private var terminating = false
    private var recoveringRenderer = false
    private var rendererGeneration = 0
    private var testStarted = false
    private var testSelectionUsed = false
    private var testResultAfterClosing: Bool?
    private var runtime: URL {
        htmlRuntime(bundle: bundle)
    }

    init(selfTest: SelfTest?) {
        self.selfTest = selfTest
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        let resources = bundle.appendingPathComponent("Contents/Resources/Desktop", isDirectory: true)
        let configuration = WKWebViewConfiguration()
        configuration.websiteDataStore = .nonPersistent()
        configuration.setURLSchemeHandler(DesktopResources(root: resources), forURLScheme: "wiresift")
        configuration.userContentController.addScriptMessageHandler(self, contentWorld: .page, name: "wiresift")
        configuration.userContentController.addUserScript(WKUserScript(
            source: """
                if (window === window.top && location.href === "wiresift://desktop/index.html") {
                    window.wiresiftCapabilities = Object.freeze({capture: true});
                }
                """, injectionTime: .atDocumentStart, forMainFrameOnly: true))
        webView = WKWebView(frame: .zero, configuration: configuration)
        webView.navigationDelegate = self

        let visible = NSScreen.main?.visibleFrame.size ?? NSSize(width: 1280, height: 840)
        let size = NSSize(width: min(1240, visible.width - 24), height: min(800, visible.height - 50))
        window = NSWindow(contentRect: NSRect(origin: .zero, size: size),
                          styleMask: [.titled, .closable, .miniaturizable, .resizable],
                          backing: .buffered, defer: false)
        window.title = "WireSift"
        window.isReleasedWhenClosed = false
        window.minSize = NSSize(width: 720, height: 480)
        window.contentView = webView
        window.center()
        window.makeKeyAndOrderFront(nil)
        let menu = NSMenu()
        let appMenuItem = NSMenuItem()
        appMenuItem.submenu = NSMenu()
        appMenuItem.submenu?.addItem(withTitle: "Quit WireSift", action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q")
        menu.addItem(appMenuItem)
        NSApp.mainMenu = menu
        if #available(macOS 14, *) { NSApp.activate() } else { NSApp.activate(ignoringOtherApps: true) }
        webView.load(URLRequest(url: pageURL))

        if selfTest != nil {
            DispatchQueue.main.asyncAfter(deadline: .now() + .seconds(28)) { [weak self] in
                self?.finishTest(false)
            }
        }
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { true }

    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        if terminating { return .terminateLater }
        guard let capture else {
            if let result = testResultAfterClosing {
                reportTest(result)
                if !result { exit(EXIT_FAILURE) }
            }
            return .terminateNow
        }
        terminating = true
        project = nil
        Task {
            let ended = await capture.close()
            self.capture = nil
            if let result = testResultAfterClosing {
                let success = result && ended.orderly && !ended.alive
                reportTest(success)
                if !success {
                    sender.reply(toApplicationShouldTerminate: false)
                    exit(EXIT_FAILURE)
                }
            }
            sender.reply(toApplicationShouldTerminate: true)
        }
        return .terminateLater
    }

    func applicationWillTerminate(_ notification: Notification) {
        command?.cancel()
        project = nil
        selfTest?.passphrase = nil
        webView.configuration.userContentController.removeScriptMessageHandler(forName: "wiresift", contentWorld: .page)
    }

    func webView(_ webView: WKWebView, decidePolicyFor action: WKNavigationAction) async -> WKNavigationActionPolicy {
        let allowed = action.targetFrame?.isMainFrame == true && action.request.url == pageURL
        return allowed ? .allow : .cancel
    }

    func webView(_ webView: WKWebView, didFailProvisionalNavigation navigation: WKNavigation!, withError error: any Error) {
        if selfTest != nil { finishTest(false) }
    }

    func webViewWebContentProcessDidTerminate(_ webView: WKWebView) {
        guard !terminating, !recoveringRenderer else { return }
        if selfTest != nil {
            finishTest(false)
            return
        }
        recoveringRenderer = true
        rendererGeneration += 1
        project = nil
        captureStatus = .idle
        command?.cancel()
        if let sheet = window.attachedSheet { window.endSheet(sheet, returnCode: .cancel) }
        Task {
            if let capture {
                let ended = await capture.close()
                if !ended.alive { self.capture = nil }
            }
            guard !terminating else { return }
            recoveringRenderer = false
            webView.load(URLRequest(url: pageURL))
        }
    }

    func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
        guard let selfTest, !testStarted else { return }
        testStarted = true
        if let closing = selfTest.captureClosing {
            CaptureSmoke.run(webView: webView, closeWindow: { [weak self] in
                guard let self else { return }
                self.testResultAfterClosing = self.captureStatus.state == "running" && self.capture != nil
                self.window.performClose(nil)
            }, finish: { [weak self] in self?.finishTest($0) }, closing: closing)
            return
        }
        webView.callAsyncJavaScript("""
            const bridge = window.webkit.messageHandlers.wiresift;
            const noProject = await bridge.postMessage({action: 'history'});
            if (noProject.ok || noProject.error !== 'no_project') return false;
            const noAnnotationProject = await bridge.postMessage({action: 'annotate', id: '1', note: '', bookmarked: false});
            if (noAnnotationProject.error !== 'no_project') return false;
            for (const invalidRequest of [{action: 'open', query: 'unexpected'},
                                          {action: 'open', _passphrase: 'unexpected'},
                                          {action: 'open', locale: 'unexpected'},
                                          {action: 'create', path: '/unexpected.wiresift'},
                                          {action: 'create', _passphrase: 'unexpected'},
                                          {action: 'create', locale: 'unexpected'},
                                          {action: 'annotate', id: '1', note: '', bookmarked: 1},
                                          {action: 'annotate', id: '1', note: ''.padEnd(4097, 'a'), bookmarked: false},
                                          {action: 'annotate', id: '1', note: '\\u0000', bookmarked: false},
                                          {action: 'annotate', id: '1', note: '', bookmarked: false, _passphrase: 'unexpected'},
                                          {action: 'resources', query: 'unexpected'},
                                          {action: 'resources', before: '01'}]) {
                const invalid = await bridge.postMessage(invalidRequest);
                if (invalid.ok || invalid.error !== 'invalid_request') return false;
            }
            if (expectedError) {
                const opened = await bridge.postMessage({action: testAction});
                const history = await bridge.postMessage({action: 'history'});
                return !opened.ok && opened.error === expectedError && !('_passphrase' in opened) &&
                       history.error === 'no_project' && !('_passphrase' in history);
            }
            const find = (selector) => document.querySelector(selector);
            const projectMenu = find('#project-menu');
            find('#project-menu-toggle')?.click();
            if (!projectMenu?.open) return false;
            const waitFor = async (test) => {
                const until = performance.now() + 7000;
                do {
                    if (test()) return true;
                    await new Promise(resolve => setTimeout(resolve, 25));
                } while (performance.now() < until);
                return false;
            };
            if (testAction === 'create') {
                const create = find('#new-project');
                const status = find('#status-indicator');
                if (!create || create.disabled || !status) return false;
                create.click();
                if (!await waitFor(() => !create.disabled && status.dataset.state === 'open' &&
                                         find('#project-name')?.textContent === testFilename &&
                                         !find('#history-empty')?.hidden && !find('#search')?.disabled)) return false;
                const history = await bridge.postMessage({action: 'history'});
                const resources = await bridge.postMessage({action: 'resources'});
                return history.ok && history.project === testFilename && Array.isArray(history.rows) &&
                       !history.rows.length && !history.nextBefore && !('_projectStamp' in history) &&
                       resources.ok && Array.isArray(resources.rows) && !resources.rows.length &&
                       !find('#history-rows tr');
            }
            const open = find('#open-project');
            const response = find('#response-message');
            const hex = find('[data-side="response"] [data-mode="hex"]');
            if (!open || !response || !hex) return false;
            open.click();
            if (!await waitFor(() => find('#history-rows tr'))) return false;
            if (hex.disabled) find('#history-rows tr').click();
            if (!await waitFor(() => !hex.disabled && response.textContent.trim())) return false;
            const history = await bridge.postMessage({action: 'history', query: '', before: null});
            const id = history.rows?.[0]?.id;
            if (!history.ok || '_passphrase' in history || typeof id !== 'string') return false;
            const message = await bridge.postMessage({action: 'message', id});
            if (!message.ok || '_passphrase' in message || !message.response?.hex) return false;
            if (verifyAnnotation) {
                const editor = find('#annotation-editor');
                const note = find('#annotation-note');
                const bookmark = find('#annotation-bookmarked');
                const save = find('#annotation-save');
                if (!editor || !note || !bookmark || !save || message.annotation?.note !== '') return false;
                editor.open = true;
                const text = '  Synthetic note żółć 🧪\\n<review> & details  ';
                note.value = text;
                note.dispatchEvent(new Event('input', {bubbles: true}));
                bookmark.click();
                if (save.disabled) return false;
                save.click();
                if (!await waitFor(() => save.disabled && !note.readOnly)) return false;
                const saved = await bridge.postMessage({action: 'message', id});
                const updated = await bridge.postMessage({action: 'history'});
                if (!saved.ok || '_passphrase' in saved || '_projectStamp' in saved ||
                    saved.annotation?.note !== text || saved.annotation?.bookmarked !== true ||
                    !updated.ok || updated.rows?.find(row => row.id === id)?.bookmarked !== true ||
                    find('#history-rows tr[data-selected="true"]')?.dataset.rowId !== id) return false;
            }
            hex.click();
            if (!await waitFor(() => hex.getAttribute('aria-pressed') === 'true' &&
                                    response.textContent === message.response.hex)) return false;
            const resources = await bridge.postMessage({action: 'resources', before: null});
            if (!resources.ok || '_projectStamp' in resources || '_passphrase' in resources ||
                !Array.isArray(resources.rows)) return false;
            const observed = resources.rows.find(row => row.id === id);
            if (!observed || observed.path !== '/inventory' || observed.origin !== 'http://127.0.0.1') return false;
            if (JSON.stringify(resources).includes('synthetic-query-marker')) return false;
            const alternate = resources.rows.find(row => row.origin === 'https://assets.test' && row.path === '/catalog');
            const proxy = find('#workspace-proxy');
            const target = find('#workspace-target');
            const search = find('#search');
            const settings = find('#workspace-settings');
            const settingsBack = find('#settings-back');
            const settingsPanel = find('#proxy-settings-panel');
            const rows = () => [...document.querySelectorAll('#history-rows tr[data-row-id]')];
            const only = rowId => rows().length === 1 && rows()[0].dataset.rowId === rowId;
            if (![alternate, proxy, target, search, settings, settingsBack, settingsPanel].every(Boolean)) return false;
            search.value = 'synthetic-query-marker';
            search.dispatchEvent(new Event('input', { bubbles: true }));
            if (!await waitFor(() => only(id))) return false;
            target.click();
            const origin = () => [...document.querySelectorAll('#resource-tree button[data-resource-kind="origin"]')]
                .find(button => button.dataset.resourceLabel === 'https://assets.test');
            if (!await waitFor(origin)) return false;
            origin().click();
            if (!await waitFor(() => only(alternate.id) && !hex.disabled)) return false;
            const pretty = find('[data-side="response"] [data-mode="pretty"]');
            if (!pretty) return false;
            pretty.click();
            if (!await waitFor(() => response.textContent.includes('alternate'))) return false;
            origin().focus();
            settings.click();
            if (settingsPanel.hidden || settingsBack.hidden || find('#settings-appearance').hidden ||
                settings.getAttribute('aria-current') !== 'page' || document.activeElement?.id !== 'settings-theme') return false;
            settingsBack.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
            if (!settingsPanel.hidden || !only(alternate.id) || target.getAttribute('aria-current') !== 'page' ||
                document.activeElement !== origin()) return false;
            proxy.click();
            if (!await waitFor(() => search.value === 'synthetic-query-marker' && only(id) &&
                                     rows()[0].dataset.selected === 'true')) return false;
            if (verifyAnnotation) return true;

            const pin = find('#compare-set-baseline');
            const compare = find('#compare-open');
            const back = find('#compare-back');
            const baseline = find('#baseline-message');
            const selected = find('#selected-message');
            if (![pin, compare, back, baseline, selected].every(Boolean) ||
                !await waitFor(() => !pin.disabled)) return false;
            pin.click();
            search.value = '/catalog';
            search.dispatchEvent(new Event('input', { bubbles: true }));
            if (!await waitFor(() => only(alternate.id) && !compare.disabled)) return false;
            const selectedRow = rows()[0].querySelector('.row-button');
            selectedRow.focus();
            compare.click();
            if (!await waitFor(() => !find('#comparison-pair').hidden &&
                                     baseline.textContent.includes('/inventory?synthetic-query-marker=1') &&
                                     selected.textContent.includes('/catalog')) || document.activeElement !== back) return false;
            find('[data-comparison-side="response"]').click();
            if (!baseline.textContent.includes('inventory') || !selected.textContent.includes('alternate')) return false;
            find('[data-comparison-mode="hex"]').click();
            if (baseline.textContent !== message.response.hex) return false;
            settings.click();
            if (settingsPanel.hidden || !find('#comparison-panel').hidden) return false;
            settingsBack.click();
            return settingsPanel.hidden && search.value === '/catalog' && only(alternate.id) && !compare.disabled &&
                   rows()[0].dataset.selected === 'true' && document.activeElement === selectedRow;
            """, arguments: ["expectedError": selfTest.expectedError ?? "", "testAction": selfTest.action.rawValue,
                             "testFilename": selfTest.project.lastPathComponent, "verifyAnnotation": selfTest.verifyAnnotation],
                in: nil, in: .page) { [weak self] result in
                guard let self else { return }
                self.finishTest((try? result.get()) as? Bool == true)
            }
    }

    func userContentController(_ controller: WKUserContentController, didReceive message: WKScriptMessage) async -> (Any?, String?) {
        guard message.webView === webView, message.frameInfo.isMainFrame,
              message.frameInfo.request.url == pageURL, let request = Request(message.body) else {
            return (failure("invalid_request"), nil)
        }
        guard !terminating, !recoveringRenderer, command == nil, !picking, !captureBusy else { return (failure("busy"), nil) }
        if let action = request.action.captureAction, !action.readsProject || capture != nil {
            return (await handleCapture(request, action: action), nil)
        }
        if let owned = capture, project == nil, request.action.selectsProject {
            captureBusy = true
            let generation = rendererGeneration
            let ended = await owned.close()
            captureBusy = false
            guard !terminating, generation == rendererGeneration, !ended.alive else {
                return (failure("capture_unconfirmed"), nil)
            }
            capture = nil
        }
        if capture != nil { return (failure(project == nil ? "capture_unconfirmed" : "project_busy"), nil) }
        if request.action.selectsProject {
            if let selfTest, request.action == selfTest.action, !testSelectionUsed {
                testSelectionUsed = true
                self.selfTest?.passphrase = nil
                return (await respond(to: request, project: selfTest.project, passphrase: selfTest.passphrase), nil)
            }
            let response = request.action == .open ? await open(request) : await create(request)
            return (response, nil)
        }
        guard let project else { return (failure("no_project"), nil) }
        return (await respond(to: request, project: project.url, stamp: project.stamp, passphrase: project.passphrase), nil)
    }

    private func handleCapture(_ request: Request, action: DesktopCaptureProcess.Action) async -> [String: Any] {
        captureBusy = true
        defer { captureBusy = false }
        let currentProject = project
        let child: DesktopCaptureProcess
        var bootstrap: DesktopCaptureProcess.Bootstrap?
        if action == .captureStart {
            guard capture == nil else { return failure(currentProject == nil ? "capture_unconfirmed" : "project_busy") }
            guard let currentProject else { return failure("no_project") }
            guard let bindHost = request.bindHost, let port = request.port else { return failure("invalid_request") }
            bootstrap = DesktopCaptureProcess.Bootstrap(bindHost: bindHost, port: port,
                                                        _projectPath: currentProject.url.path, _projectStamp: currentProject.stamp,
                                                        _passphrase: currentProject.passphrase)
            child = DesktopCaptureProcess(runtime: runtime, bindHost: bindHost)
            capture = child
        } else if let owned = capture {
            child = owned
        } else {
            guard currentProject != nil else { return failure("no_project") }
            return ["ok": true, "capture": captureStatus.bridgeFields]
        }
        guard let currentProject else {
            let ended = await child.close()
            if !ended.alive { capture = nil }
            return failure("capture_unconfirmed")
        }
        let read: Data?
        if action.readsProject {
            guard captureStatus.state == "running" else { return failure("capture_unconfirmed") }
            guard let data = try? request.commandData(passphrase: nil) else { return failure("invalid_request") }
            read = data
        } else {
            read = nil
        }
        let generation = rendererGeneration
        let result = await child.exchange(action, bootstrap: bootstrap, read: read)
        guard !terminating, generation == rendererGeneration else { return failure("capture_unconfirmed") }
        switch result {
        case let .running(status):
            captureStatus = status
        case let .stopped(status, stamp):
            capture = nil
            captureStatus = status
            project = SelectedProject(url: currentProject.url, stamp: stamp, passphrase: currentProject.passphrase)
        case let .projectRead(data):
            guard let reply = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] else {
                return failure("project_read_failed")
            }
            let expected: Set<String> = action == .history ? ["ok", "project", "rows", "nextBefore"]
                : ["ok", "id", "method", "url", "status", "request", "response", "annotation"]
            guard Set(reply.keys) == expected, action != .message || (reply["id"] as? String) == request.id else {
                return failure("project_read_failed")
            }
            return reply
        case let .failure(error, alive):
            if !alive { capture = nil }
            if error == "project_changed" || error == "capture_unconfirmed" {
                project = nil
                captureStatus = .idle
            }
            return failure(error)
        }
        return ["ok": true, "capture": captureStatus.bridgeFields]
    }

    private func open(_ request: Request) async -> [String: Any] {
        picking = true
        defer { picking = false }
        let generation = rendererGeneration
        let panel = NSOpenPanel()
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = false
        panel.allowedContentTypes = ["wiresift", "wiresiftx"].compactMap { UTType(filenameExtension: $0) }
        let answer = await withCheckedContinuation { continuation in
            panel.beginSheetModal(for: window) { response in
                continuation.resume(returning: response)
            }
        }
        guard !terminating, generation == rendererGeneration else { return failure("project_read_failed") }
        guard answer == .OK, let url = panel.url else { return ["ok": true, "cancelled": true] }
        guard url.isFileURL else { return failure("unsupported_project") }
        let projectURL = url.standardizedFileURL
        switch projectURL.pathExtension.lowercased() {
        case "wiresift":
            return await respond(to: request, project: projectURL)
        case "wiresiftx":
            guard let passphrase = await requestPassphrase(locale: request.locale) else { return ["ok": true, "cancelled": true] }
            guard !terminating, generation == rendererGeneration else { return failure("project_read_failed") }
            guard validPassphrase(passphrase) else { return failure("unlock_failed") }
            return await respond(to: request, project: projectURL, passphrase: passphrase)
        default:
            return failure("unsupported_project")
        }
    }

    private func create(_ request: Request) async -> [String: Any] {
        picking = true
        defer { picking = false }
        let generation = rendererGeneration
        let labels = localized([
            "en": ("New project", "Create"),
            "pl": ("Nowy projekt", "Utwórz"),
            "de": ("Neues Projekt", "Erstellen"),
            "fr": ("Nouveau projet", "Créer"),
            "pt": ("Novo projeto", "Criar"),
        ], preferred: request.locale)
        guard let type = UTType(filenameExtension: "wiresift") else { return failure("project_create_failed") }
        let panel = NSSavePanel()
        panel.title = labels.0
        panel.prompt = labels.1
        panel.allowedContentTypes = [type]
        panel.canCreateDirectories = true
        panel.nameFieldStringValue = "WireSift"
        panel.isExtensionHidden = false
        let answer = await withCheckedContinuation { continuation in
            panel.beginSheetModal(for: window) { response in
                continuation.resume(returning: response)
            }
        }
        guard !terminating, generation == rendererGeneration else { return failure("project_create_failed") }
        guard answer == .OK, let url = panel.url else { return ["ok": true, "cancelled": true] }
        guard url.isFileURL, url.pathExtension.lowercased() == "wiresift" else { return failure("unsupported_project") }
        return await respond(to: request, project: url.standardizedFileURL)
    }

    private func requestPassphrase(locale: String?) async -> String? {
        let labels = UnlockLabels.forLanguage(locale)
        let alert = NSAlert()
        alert.messageText = labels.title
        alert.informativeText = labels.instructions
        alert.addButton(withTitle: labels.unlock)
        alert.addButton(withTitle: labels.cancel).keyEquivalent = "\u{1b}"
        let field = NSSecureTextField(frame: NSRect(x: 0, y: 0, width: 270, height: 24))
        field.placeholderString = labels.passphrase
        field.setAccessibilityLabel(labels.passphrase)
        alert.accessoryView = field
        alert.window.initialFirstResponder = field
        let answer = await withCheckedContinuation { continuation in
            alert.beginSheetModal(for: window) { response in
                continuation.resume(returning: response)
            }
        }
        alert.window.endEditing(for: field)
        let passphrase = answer == .alertFirstButtonReturn ? field.stringValue : nil
        field.stringValue = ""
        if let editor = alert.window.fieldEditor(false, for: field) as? NSTextView {
            editor.string = ""
            editor.undoManager?.removeAllActions()
        }
        return passphrase
    }

    private func respond(to request: Request, project url: URL, stamp: String? = nil, passphrase: String? = nil) async -> [String: Any] {
        let generation = rendererGeneration
        let job = ProjectCommand(runtime: runtime, project: url, stamp: stamp, request: request, passphrase: passphrase)
        command = job
        let raw = await withCheckedContinuation { continuation in
            DispatchQueue.global(qos: .userInitiated).async {
                continuation.resume(returning: job.run())
            }
        }
        command = nil
        guard !terminating, generation == rendererGeneration else { return failure("project_read_failed") }
        let annotating = request.action == .annotate
        let defaultError: String
        switch request.action {
        case .create: defaultError = "project_create_failed"
        case .annotate: defaultError = "annotation_save_unconfirmed"
        default: defaultError = "project_read_failed"
        }
        guard let raw, var result = (try? JSONSerialization.jsonObject(with: raw)) as? [String: Any],
              let success = result["ok"] as? Bool else {
            if annotating { project = nil }
            return failure(defaultError)
        }
        guard success else {
            let received = result["error"] as? String ?? ""
            let code = backendErrors.contains(received) ? received : defaultError
            if !request.action.selectsProject && (code == "project_changed" || code == "annotation_save_unconfirmed") {
                project = nil
            }
            return failure(code)
        }
        let approvedStamp = result.removeValue(forKey: "_projectStamp") as? String
        result.removeValue(forKey: "_passphrase")
        if request.action.selectsProject || annotating {
            guard let approvedStamp, !approvedStamp.isEmpty, approvedStamp.utf8.count <= 160,
                  !annotating || (result["id"] as? String == request.id && result["annotation"] is [String: Any]) else {
                if annotating { project = nil }
                return failure(defaultError)
            }
            project = SelectedProject(url: url, stamp: approvedStamp, passphrase: passphrase)
            if request.action.selectsProject { captureStatus = .idle }
        }
        return result
    }

    private func reportTest(_ success: Bool) {
        let message = success ? "The native WKWebView project bridge check passed.\n"
                              : "The native WKWebView project bridge check failed.\n"
        (success ? FileHandle.standardOutput : FileHandle.standardError).write(Data(message.utf8))
    }

    private func finishTest(_ success: Bool) {
        guard !terminating else { return }
        command?.cancel()
        if capture != nil {
            testResultAfterClosing = success
            NSApp.terminate(nil)
            return
        }
        reportTest(success)
        exit(success ? EXIT_SUCCESS : EXIT_FAILURE)
    }
}

@MainActor
private func launchDesktop() {
    var arguments = Array(CommandLine.arguments.dropFirst())
    if arguments == ["--mcp-stdio"] {
        launchHTMLMCP(runtime: htmlRuntime(bundle: Bundle.main.bundleURL))
    }
    if arguments == ["--mcp-native-approval"] {
        runHTMLMCPApproval(runtime: htmlRuntime(bundle: Bundle.main.bundleURL))
        return
    }
    let captureTestFlags = ["--self-test-capture", "--self-test-capture-close"]
    let passphraseFromStdin = (["--self-test", "--self-test-annotation"] + captureTestFlags).contains(arguments.first ?? "")
        && arguments.last == "--passphrase-stdin"
    if passphraseFromStdin { arguments.removeLast() }
    var selfTest: SelfTest?
    if arguments.isEmpty {
        selfTest = nil
    } else if (arguments.count == 2 || arguments.count == 4),
              (["--self-test", "--self-test-create", "--self-test-annotation"] + captureTestFlags).contains(arguments[0]),
              arguments[1].hasPrefix("/"),
              arguments.count == 2 || (!captureTestFlags.contains(arguments[0]) &&
                arguments[2] == "--expect-error" && backendErrors.contains(arguments[3])) {
        let project = URL(fileURLWithPath: arguments[1]).standardizedFileURL
        if captureTestFlags.contains(arguments[0]) && !isCaptureSmokeFixture(project) {
            FileHandle.standardError.write(Data("Invalid capture self-test fixture.\n".utf8))
            exit(EXIT_FAILURE)
        }
        let passphrase = passphraseFromStdin && project.pathExtension.lowercased() == "wiresiftx" ? readTestPassphrase() : nil
        if passphraseFromStdin && passphrase == nil {
            FileHandle.standardError.write(Data("Invalid self-test input.\n".utf8))
            exit(EXIT_FAILURE)
        }
        let action: Request.Action = arguments[0] == "--self-test-create" ? .create : .open
        selfTest = SelfTest(action: action, project: project, expectedError: arguments.count == 4 ? arguments[3] : nil,
                            verifyAnnotation: arguments[0] == "--self-test-annotation",
                            captureClosing: captureTestFlags.contains(arguments[0]) ? arguments[0] == "--self-test-capture-close" : nil,
                            passphrase: passphrase)
    } else {
        FileHandle.standardError.write(Data("Usage: WireSift [--self-test MODE-SPECIFIC OPTIONS]\n".utf8))
        exit(EXIT_FAILURE)
    }

    signal(SIGPIPE, SIG_IGN)
    let app = NSApplication.shared
    let delegate = DesktopApplication(selfTest: selfTest)
    selfTest = nil
    app.delegate = delegate
    app.setActivationPolicy(.regular)
    withExtendedLifetime(delegate) { app.run() }
}

@main
private struct WireSiftDesktopMain {
    @MainActor static func main() { launchDesktop() }
}
