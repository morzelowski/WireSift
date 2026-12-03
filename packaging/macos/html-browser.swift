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
        try Task.checkCancellation()
        let id = UUID()
        let process = Process()
        process.executableURL = executable
        process.currentDirectoryURL = executable.deletingLastPathComponent()
        process.arguments = [
            "--user-data-dir=\(profile.path)",
            "--incognito",
            "--ignore-certificate-errors",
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
        session = Session(id: id, process: process, proxy: proxy)
        do {
            try process.run()
        } catch {
            session = nil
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
        guard session?.id == id else { return }
        session = nil
    }

    private static func makeProfile() throws -> URL {
        guard let support = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first else {
            throw POSIXError(.ENOENT)
        }
        var supportInfo = stat()
        if lstat(support.path, &supportInfo) != 0 {
            guard errno == ENOENT else { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
            try FileManager.default.createDirectory(at: support, withIntermediateDirectories: true,
                                                    attributes: [.posixPermissions: 0o700])
        }
        guard lstat(support.path, &supportInfo) == 0, (supportInfo.st_mode & S_IFMT) == S_IFDIR,
              supportInfo.st_uid == geteuid(), (supportInfo.st_mode & 0o022) == 0 else {
            throw POSIXError(.EACCES)
        }
        let owner = support.appendingPathComponent("WireSift", isDirectory: true)
        let root = owner.appendingPathComponent("Chromium", isDirectory: true)
        let profile = root.appendingPathComponent("profile", isDirectory: true)
        for directory in [owner, root, profile] {
            var info = stat()
            if lstat(directory.path, &info) != 0 {
                guard errno == ENOENT else { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
                try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false,
                                                        attributes: [.posixPermissions: 0o700])
            }
            guard lstat(directory.path, &info) == 0, (info.st_mode & S_IFMT) == S_IFDIR,
                  info.st_uid == geteuid(),
                  (info.st_mode & (directory == owner ? 0o022 : 0o077)) == 0 else {
                throw POSIXError(.EACCES)
            }
        }
        return profile
    }
}
