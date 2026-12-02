import AppKit
import Darwin
import Foundation

@MainActor
final class DesktopBrowser {
    enum OpenError: Error {
        case listenerInUse
    }

    private struct Session {
        let id: UUID
        let process: Process
        let profile: URL
        let proxy: String
        var ready = false
        var stopping = false

        var running: Bool { ready && !stopping && process.isRunning }
    }

    private let bundle: URL
    private var session: Session?

    init(bundle: URL) {
        self.bundle = bundle
    }

    var hasSession: Bool { session != nil }
    var isAvailable: Bool { executable != nil }

    func isRunning(on proxy: String) -> Bool {
        guard let session else { return false }
        return session.running && session.proxy == proxy
    }

    private var executable: URL? {
        let root = bundle.resolvingSymlinksInPath().standardizedFileURL
        let executable = root.appendingPathComponent("Contents/Helpers/Chromium.app/Contents/MacOS/Chromium")
        guard executable.resolvingSymlinksInPath().path == executable.path,
              (try? executable.resourceValues(forKeys: [.isRegularFileKey]).isRegularFile) == true,
              FileManager.default.isExecutableFile(atPath: executable.path) else { return nil }
        return executable
    }

    static func proxyAddress(for status: DesktopCaptureStatus, listenerIndex: Int) -> String? {
        let addresses = status.addresses ?? [status.address]
        guard status.state == "running", addresses.indices.contains(listenerIndex),
              !addresses[listenerIndex].isEmpty else { return nil }
        // The capture bridge already verified the numeric host and bound port.
        let address = addresses[listenerIndex]
        let wildcard = "0.0.0.0:"
        return address.hasPrefix(wildcard) ? "127.0.0.1:" + address.dropFirst(wildcard.count) : address
    }

    func open(proxy: String) async throws {
        if let session {
            guard session.running else { throw POSIXError(.EBUSY) }
            guard session.proxy == proxy else { throw OpenError.listenerInUse }
            if let application = NSRunningApplication(processIdentifier: session.process.processIdentifier) {
                if #available(macOS 14, *) { application.activate() }
                else { application.activate(options: .activateIgnoringOtherApps) }
            }
            return
        }
        guard let executable else { throw POSIXError(.ENOENT) }
        let profile = try Self.makeProfile()
        let id = UUID()
        let process = Process()
        process.executableURL = executable
        process.currentDirectoryURL = executable.deletingLastPathComponent()
        process.arguments = [
            "--user-data-dir=\(profile.path)",
            "--guest",
            // Guest browsing keeps site data in memory. Skip the browser-wide macOS key provider as well.
            "--disable-features=UseKeychainKeyProvider",
            "--proxy-server=http://\(proxy)",
            "--proxy-bypass-list=<-loopback>",
            "--disable-background-networking",
            "--no-first-run",
            "--no-default-browser-check",
            "--new-window",
            "about:blank",
        ]
        process.standardInput = FileHandle.nullDevice
        process.standardOutput = FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice
        process.terminationHandler = { [weak self] _ in
            Task { @MainActor in await self?.reap(id) }
        }
        session = Session(id: id, process: process, profile: profile, proxy: proxy)
        do {
            try process.run()
        } catch {
            session = nil
            try? FileManager.default.removeItem(at: profile)
            throw error
        }
        do {
            try await Task.sleep(for: .milliseconds(150))
        } catch {
            if session?.id == id { stop() }
            throw error
        }
        guard let session, session.id == id, !session.stopping, session.process.isRunning else {
            throw POSIXError(.EIO)
        }
        self.session?.ready = true
    }

    func stop() {
        guard let active = session, !active.stopping else { return }
        session?.stopping = true
        guard active.process.isRunning else { return }
        let application = NSRunningApplication(processIdentifier: active.process.processIdentifier)
        active.process.terminate()
        Task { [weak self] in
            try? await Task.sleep(for: .seconds(2))
            guard self?.session?.id == active.id, active.process.isRunning else { return }
            if let application, !application.isTerminated { application.forceTerminate() }
            else { active.process.interrupt() }
        }
    }

    func close() async {
        stop()
        let clock = ContinuousClock()
        let deadline = clock.now + .seconds(6)
        while hasSession && clock.now < deadline {
            try? await Task.sleep(for: .milliseconds(50))
        }
    }

    private func reap(_ id: UUID) async {
        guard let active = session, active.id == id else { return }
        // Chromium's helper processes can release profile files after the browser exits.
        let clock = ContinuousClock()
        let deadline = clock.now + .seconds(4)
        var absentSince: ContinuousClock.Instant?
        repeat {
            try? await Task.sleep(for: .milliseconds(250))
            do {
                try FileManager.default.removeItem(at: active.profile)
                absentSince = clock.now
            } catch let error as CocoaError where error.code == .fileNoSuchFile {
                if let absentSince, absentSince.duration(to: clock.now) >= .seconds(1) { break }
                absentSince = absentSince ?? clock.now
            } catch {
                absentSince = nil
            }
        } while clock.now < deadline
        session = nil
    }

    private static func makeProfile() throws -> URL {
        let location = FileManager.default.temporaryDirectory.appendingPathComponent("wiresift-browser.XXXXXXXX")
        var path = location.path.utf8CString
        let created = path.withUnsafeMutableBufferPointer { buffer in
            buffer.baseAddress.flatMap { mkdtemp($0) }.map { String(cString: $0) }
        }
        guard let created else { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
        return URL(fileURLWithPath: created, isDirectory: true)
    }
}
