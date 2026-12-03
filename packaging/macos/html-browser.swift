import AppKit
import CryptoKit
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
        let caFingerprint: String?
        let caSetupRequired: Bool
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

    func prepareCAExport(fingerprint: String) throws -> URL {
        let destination = try Self.makeProfile(caFingerprint: fingerprint).appendingPathComponent("WireSift-CA.pem")
        if FileManager.default.fileExists(atPath: destination.path) {
            try FileManager.default.removeItem(at: destination)
        }
        return destination
    }

    func caImportPath(fingerprint: String) throws -> String {
        let path = try Self.makeProfile(caFingerprint: fingerprint).appendingPathComponent("WireSift-CA.pem")
        var info = stat()
        let begin = "-----BEGIN CERTIFICATE-----"
        guard lstat(path.path, &info) == 0 else {
            throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
        }
        guard (info.st_mode & S_IFMT) == S_IFREG, info.st_uid == geteuid(),
              (1...16_384).contains(info.st_size),
              let data = try? Data(contentsOf: path), let pem = String(data: data, encoding: .ascii),
              pem.hasPrefix(begin),
              let end = pem.range(of: "-----END CERTIFICATE-----"),
              pem[end.upperBound...].trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw POSIXError(.EINVAL)
        }
        let start = pem.index(pem.startIndex, offsetBy: begin.count)
        guard start < end.lowerBound,
              let der = Data(base64Encoded: String(pem[start..<end.lowerBound].filter { !$0.isWhitespace })),
              SHA256.hash(data: der).map({ String(format: "%02x", $0) }).joined() == fingerprint else {
            throw POSIXError(.EINVAL)
        }
        return path.path
    }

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

    func open(proxy: String, caFingerprint: String?) async throws -> Bool {
        if let session {
            guard session.running else { throw POSIXError(.EBUSY) }
            guard session.proxy == proxy, session.caFingerprint == caFingerprint else {
                throw OpenError.listenerInUse
            }
            if let application = NSRunningApplication(processIdentifier: session.process.processIdentifier) {
                if #available(macOS 14, *) { application.activate() }
                else { application.activate(options: .activateIgnoringOtherApps) }
            }
            return session.caSetupRequired && !Self.caAcknowledged(session.caFingerprint, in: session.profile)
        }
        guard let executable else { throw POSIXError(.ENOENT) }
        let profile = try Self.makeProfile(caFingerprint: caFingerprint)
        let caTrusted = if let caFingerprint {
            await trustCA(profile: profile, fingerprint: caFingerprint)
        } else { false }
        try Task.checkCancellation()
        // A prior acknowledgment is only a user assertion; recheck real profile trust on every launch.
        let caSetupRequired = caFingerprint != nil && !caTrusted
        let id = UUID()
        let process = Process()
        process.executableURL = executable
        process.currentDirectoryURL = executable.deletingLastPathComponent()
        process.arguments = [
            "--user-data-dir=\(profile.path)",
            "--incognito",
            // The dedicated profile retains certificate settings; browsing runs in an incognito window.
            "--disable-features=UseKeychainKeyProvider",
            "--proxy-server=http://\(proxy)",
            "--proxy-bypass-list=<-loopback>",
            "--disable-background-networking",
            "--no-first-run",
            "--no-default-browser-check",
            "--new-window",
            caSetupRequired ? "chrome://certificate-manager/localcerts/usercerts" : "about:blank",
        ]
        process.standardInput = FileHandle.nullDevice
        process.standardOutput = FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice
        process.terminationHandler = { [weak self] _ in
            Task { @MainActor in await self?.reap(id) }
        }
        session = Session(id: id, process: process, profile: profile, proxy: proxy,
                          caFingerprint: caFingerprint, caSetupRequired: caSetupRequired)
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
        return caSetupRequired
    }

    func acknowledgeCA(_ fingerprint: String) -> Bool {
        guard let session, session.running,
              session.caFingerprint == fingerprint, session.caSetupRequired else { return false }
        // This records a user's import confirmation, not a certificate-verification override.
        let marker = session.profile.appendingPathComponent("wiresift-ca-confirmed.sha256")
        do {
            try Data(fingerprint.utf8).write(to: marker, options: .atomic)
            try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: marker.path)
            return true
        } catch { return false }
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

    private func trustCA(profile: URL, fingerprint: String) async -> Bool {
        let browserBundle = bundle.appendingPathComponent("Contents/Helpers/Chromium.app", isDirectory: true)
        guard let version = Bundle(url: browserBundle)?.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String,
              version == "157.0.8103.78" else { return false }
        let child = Process()
        child.executableURL = htmlRuntime(bundle: bundle)
        child.arguments = ["--desktop-browser-ca-trust", profile.path,
                           profile.appendingPathComponent("WireSift-CA.pem").path, fingerprint, version]
        child.currentDirectoryURL = child.executableURL?.deletingLastPathComponent()
        child.environment = ProcessInfo.processInfo.environment.filter { key, _ in
            !key.hasPrefix("PYTHON") && !key.hasPrefix("DYLD_") && !key.hasPrefix("_PYI_")
        }
        child.standardInput = FileHandle.nullDevice
        child.standardError = FileHandle.nullDevice
        let output = Pipe()
        child.standardOutput = output
        do { try child.run() } catch { return false }
        let clock = ContinuousClock()
        let deadline = clock.now + .seconds(8)
        while child.isRunning && clock.now < deadline && !Task.isCancelled {
            try? await Task.sleep(for: .milliseconds(25))
        }
        if child.isRunning { kill(child.processIdentifier, SIGKILL) }
        child.waitUntilExit()
        guard !Task.isCancelled, child.terminationReason == .exit, child.terminationStatus == 0 else { return false }
        return output.fileHandleForReading.readDataToEndOfFile() == Data(fingerprint.utf8)
    }

    private static func makeProfile(caFingerprint: String?) throws -> URL {
        if let caFingerprint, caFingerprint.count != 64 || !caFingerprint.utf8.allSatisfy({
            (0x30...0x39).contains($0) || (0x61...0x66).contains($0)
        }) { throw POSIXError(.EINVAL) }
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
        let profile = root.appendingPathComponent(caFingerprint.map { "ca-" + $0 } ?? "plain", isDirectory: true)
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

    private static func caAcknowledged(_ fingerprint: String?, in profile: URL) -> Bool {
        guard let fingerprint else { return false }
        let marker = profile.appendingPathComponent("wiresift-ca-confirmed.sha256")
        guard let data = try? Data(contentsOf: marker), data.count == 64,
              let saved = String(data: data, encoding: .ascii) else { return false }
        return saved == fingerprint
    }
}
