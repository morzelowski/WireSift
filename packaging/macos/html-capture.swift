import CoreFoundation
import Darwin
import Foundation

private enum CaptureIPAddress: Hashable, Sendable {
    case ipv4(UInt32)
    case ipv6([UInt8])

    private static let literalBytes = Set("0123456789abcdefABCDEF.:".utf8)

    init?(_ host: String) {
        guard !host.isEmpty, host.utf8.count <= 45, host.utf8.allSatisfy(Self.literalBytes.contains) else { return nil }
        var ipv4 = in_addr()
        if inet_pton(AF_INET, host, &ipv4) == 1 {
            let address = UInt32(bigEndian: ipv4.s_addr)
            guard Self.canonicalIPv4(host[...]), address != UInt32.max, address >> 28 != 0xe else { return nil }
            self = .ipv4(address)
            return
        }
        if host.contains("."), let tail = host.split(separator: ":").last, !Self.canonicalIPv4(tail) { return nil }
        var ipv6 = in6_addr()
        guard inet_pton(AF_INET6, host, &ipv6) == 1 else { return nil }
        let address = withUnsafeBytes(of: ipv6) { Array($0) }
        let mapped = address.prefix(10).allSatisfy { $0 == 0 } && address[10] == 0xff && address[11] == 0xff
        guard address[0] != 0xff, !mapped, address.contains(where: { $0 != 0 }) else { return nil }
        self = .ipv6(address)
    }

    private static func canonicalIPv4(_ text: Substring) -> Bool {
        let octets = text.split(separator: ".", omittingEmptySubsequences: false)
        return octets.count == 4 && octets.allSatisfy { part in
            guard let octet = UInt8(part) else { return false }
            return String(octet) == part
        }
    }

    var usesBrackets: Bool {
        if case .ipv6 = self { return true }
        return false
    }
}

fileprivate struct DesktopCaptureEndpoint: Hashable {
    fileprivate let host: CaptureIPAddress
    fileprivate let port: UInt16
}

struct DesktopCaptureListener: Encodable, Sendable {
    let bindHost: String
    let port: Int
    private let ipAddress: CaptureIPAddress

    private enum CodingKeys: String, CodingKey { case bindHost, port }

    init?(bindHost: Any?, port: Any?) {
        guard let host = bindHost as? String, let ipAddress = CaptureIPAddress(host),
              let number = port as? NSNumber, CFGetTypeID(number) != CFBooleanGetTypeID(),
              (0...65535).contains(number.doubleValue), number.doubleValue == Double(number.intValue) else { return nil }
        self.bindHost = host
        self.port = number.intValue
        self.ipAddress = ipAddress
    }

    fileprivate func endpoint(_ address: String) -> DesktopCaptureEndpoint? {
        guard address.utf8.count <= 53, let separator = address.lastIndex(of: ":") else { return nil }
        var host = address[..<separator]
        if ipAddress.usesBrackets {
            guard host.first == "[", host.last == "]" else { return nil }
            host = host.dropFirst().dropLast()
        }
        let segment = address[address.index(after: separator)...]
        guard CaptureIPAddress(String(host)) == ipAddress,
              let boundPort = UInt16(segment), boundPort > 0, String(boundPort) == segment,
              port == 0 || port == Int(boundPort) else { return nil }
        return DesktopCaptureEndpoint(host: ipAddress, port: boundPort)
    }
}

struct DesktopCaptureStatus: Sendable {
    let state: String
    let address: String
    let addresses: [String]?
    let saved: Int
    let skipped: Int
    let failed: Int
    let writerFailed: Bool
    let diagnosticDrops: Int

    static let idle = Self(state: "stopped", address: "", addresses: nil, saved: 0, skipped: 0, failed: 0,
                           writerFailed: false, diagnosticDrops: 0)

    var bridgeFields: [String: Any] {
        var fields: [String: Any] = ["state": state, "address": address, "saved": saved, "skipped": skipped,
                                     "failed": failed, "writerFailed": writerFailed, "diagnosticDrops": diagnosticDrops]
        if let addresses { fields["addresses"] = addresses }
        return fields
    }

    func isValid(for listeners: [DesktopCaptureListener], running: Bool) -> Bool {
        let safeCount = 0...9_007_199_254_740_991
        guard safeCount.contains(saved), safeCount.contains(skipped), safeCount.contains(failed),
              safeCount.contains(diagnosticDrops),
              let first = listeners.first else { return false }
        if listeners.count == 1 {
            return addresses == nil && ((!running && address.isEmpty) || first.endpoint(address) != nil)
        }
        guard let addresses, addresses.first == address, addresses.count == listeners.count else { return false }
        let endpoints = zip(listeners, addresses).compactMap { $0.endpoint($1) }
        return Set(endpoints).count == listeners.count
    }
}

extension DesktopCaptureStatus: Decodable {
    private enum CodingKeys: String, CodingKey {
        case state, address, addresses, saved, skipped, failed, writerFailed, diagnosticDrops
    }

    init(from decoder: Decoder) throws {
        let fields = try decoder.container(keyedBy: CodingKeys.self)
        state = try fields.decode(String.self, forKey: .state)
        address = try fields.decode(String.self, forKey: .address)
        addresses = fields.contains(.addresses) ? try fields.decode([String].self, forKey: .addresses) : nil
        saved = try fields.decode(Int.self, forKey: .saved)
        skipped = try fields.decode(Int.self, forKey: .skipped)
        failed = try fields.decode(Int.self, forKey: .failed)
        writerFailed = try fields.decode(Bool.self, forKey: .writerFailed)
        diagnosticDrops = try fields.decode(Int.self, forKey: .diagnosticDrops)
    }
}

// The serial worker owns the subprocess and pipes. Only the close request flag
// is shared with the main thread, so a pending frame can yield to orderly EOF.
final class DesktopCaptureProcess: @unchecked Sendable {
    enum Action: String, Sendable {
        case captureStart, captureStatus, captureStop, history, message, messageHead, messageChunk, resources, workbenchLoad, replayPrepare, diagnostics

        var readsProject: Bool {
            self == .history || self == .message || self == .messageHead || self == .messageChunk
                || self == .resources || self == .workbenchLoad || self == .replayPrepare || self == .diagnostics
        }
    }

    struct Bootstrap: Encodable, Sendable {
        let action = Action.captureStart.rawValue
        let bindHost: String
        let port: Int
        let additionalListeners: [DesktopCaptureListener]?
        let _projectPath: String
        let _projectStamp: String
        let _passphrase: String?
    }

    enum Result: Sendable {
        case running(DesktopCaptureStatus)
        case stopped(DesktopCaptureStatus, stamp: String)
        case projectRead(Data)
        case startFailed(String, stamp: String)
        case failure(String, alive: Bool)
    }

    struct Closure: Sendable {
        let orderly: Bool
        let alive: Bool
    }

    private struct Reply: Decodable {
        let ok: Bool
        let capture: DesktopCaptureStatus?
        let _projectStamp: String?
        let error: String?
    }

    private static let frameLimit = 8192
    private static let historyCommandLimit = 32 * 1024
    private static let projectReplyLimit = 512 * 1024
    private static let workspaceReplyLimit = 9 * 1024 * 1024
    private static let readErrors: Set<String> = [
        "busy", "invalid_request", "not_found", "project_read_failed", "invalid_scope", "scope_load_failed",
        "workbench_load_failed", "listener_settings_load_failed", "diagnostics_unavailable",
    ]
    private static let startupErrors: Set<String> = [
        "capture_unavailable", "capture_start_failed", "project_busy", "project_changed",
        "unlock_failed", "encryption_unavailable", "invalid_request",
    ]

    private let runtime: URL
    private let listeners: [DesktopCaptureListener]
    private let queue = DispatchQueue(label: "WireSift.DesktopCapture", qos: .userInitiated)
    private let lock = NSLock()
    private var closing = false
    private var process: Process?
    private var writer: FileHandle?
    private var reader: FileHandle?
    private var completion: Closure?
    private var boundAddresses: [String]?

    init(runtime: URL, listeners: [DesktopCaptureListener]) {
        self.runtime = runtime
        self.listeners = listeners
    }

    func exchange(_ action: Action, bootstrap: Bootstrap? = nil, read: Data? = nil) async -> Result {
        await withCheckedContinuation { continuation in
            queue.async { continuation.resume(returning: self.exchangeFrame(action, bootstrap: bootstrap, read: read)) }
        }
    }

    func close() async -> Closure {
        lock.withLock { closing = true }
        return await withCheckedContinuation { continuation in
            queue.async { continuation.resume(returning: self.finish()) }
        }
    }

    private var isClosing: Bool { lock.withLock { closing } }

    private func start() throws {
        let input = Pipe()
        let output = Pipe()
        let child = Process()
        child.executableURL = runtime
        child.arguments = ["--desktop-capture"]
        child.currentDirectoryURL = runtime.deletingLastPathComponent()
        child.environment = ProcessInfo.processInfo.environment.filter { key, _ in
            !key.hasPrefix("PYTHON") && !key.hasPrefix("DYLD_") && !key.hasPrefix("_PYI_")
        }
        child.standardInput = input
        child.standardOutput = output
        child.standardError = FileHandle.nullDevice
        let inputWriter = input.fileHandleForWriting
        let outputReader = output.fileHandleForReading
        for handle in [inputWriter, outputReader] {
            let fd = handle.fileDescriptor
            let flags = fcntl(fd, F_GETFL)
            guard flags >= 0, fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0 else {
                throw POSIXError(.EIO)
            }
        }
        guard fcntl(inputWriter.fileDescriptor, F_SETNOSIGPIPE, 1) == 0 else { throw POSIXError(.EIO) }
        try child.run()
        process = child
        writer = inputWriter
        reader = outputReader
    }

    private func exchangeFrame(_ action: Action, bootstrap: Bootstrap?, read: Data?) -> Result {
        guard !isClosing else { return uncertain() }
        let deadline = DispatchTime.now() + .seconds(8)
        do {
            let encoder = JSONEncoder()
            encoder.outputFormatting = .withoutEscapingSlashes
            var frame: Data
            if action.readsProject {
                guard let read else { return .failure("invalid_request", alive: process?.isRunning == true) }
                frame = read
            } else if let bootstrap {
                frame = try encoder.encode(bootstrap)
            } else {
                frame = try encoder.encode(["action": action.rawValue])
            }
            frame.append(10)
            defer { frame.resetBytes(in: frame.startIndex..<frame.endIndex) }
            guard frame.count <= (action == .history ? Self.historyCommandLimit : Self.frameLimit) else {
                return .failure("invalid_request", alive: process?.isRunning == true)
            }
            if action == .captureStart {
                guard bootstrap != nil, process == nil else { return uncertain() }
                try start()
            }
            let replyLimit = action == .workbenchLoad ? Self.workspaceReplyLimit
                : action.readsProject ? Self.projectReplyLimit : Self.frameLimit
            guard process?.isRunning == true, let writer, let reader,
                  writeFrame(frame, fd: writer.fileDescriptor, deadline: deadline),
                  let data = readFrame(fd: reader.fileDescriptor, limit: replyLimit, deadline: deadline),
                  let reply = try? JSONDecoder().decode(Reply.self, from: data) else { return uncertain() }
            if action.readsProject {
                guard !isClosing else { return uncertain() }
                if reply.ok, process?.isRunning == true { return .projectRead(data) }
                if !reply.ok, let error = reply.error {
                    if error == "project_changed" {
                        return .failure(error, alive: finish().alive)
                    }
                    if Self.readErrors.contains(error), process?.isRunning == true {
                        return .failure(error, alive: true)
                    }
                }
                return uncertain()
            }
            if !reply.ok {
                if action == .captureStop, reply.error == "capture_stop_failed", process?.isRunning == true {
                    return .failure("capture_stop_failed", alive: true)
                }
                if action == .captureStart, let error = reply.error, Self.startupErrors.contains(error) {
                    let ended = finish()
                    if ended.orderly {
                        if error == "capture_start_failed", let stamp = reply._projectStamp,
                           !stamp.isEmpty, stamp.utf8.count <= 160 {
                            return .startFailed(error, stamp: stamp)
                        }
                        return .failure(error, alive: false)
                    }
                    return .failure("capture_unconfirmed", alive: ended.alive)
                }
                return uncertain()
            }
            let running = action != .captureStop
            guard let status = reply.capture, status.state == (running ? "running" : "stopped"),
                  status.isValid(for: listeners, running: running),
                  boundAddresses == nil || boundAddresses == status.addresses else { return uncertain() }
            if running, process?.isRunning == true {
                boundAddresses = status.addresses
                return .running(status)
            }
            guard !running, let stamp = reply._projectStamp, !stamp.isEmpty, stamp.utf8.count <= 160 else {
                return uncertain()
            }
            let ended = finish()
            return ended.orderly ? .stopped(status, stamp: stamp) : .failure("capture_unconfirmed", alive: ended.alive)
        } catch {
            if action == .captureStart && process == nil {
                return .failure("capture_start_failed", alive: false)
            }
            return uncertain()
        }
    }

    private func uncertain() -> Result {
        let ended = finish()
        return .failure("capture_unconfirmed", alive: ended.alive)
    }

    private func finish() -> Closure {
        guard let process else { return completion ?? Closure(orderly: true, alive: false) }
        let draining = writer != nil
        try? writer?.close()
        writer = nil
        waitForExit(process, until: .now() + .seconds(draining ? 5 : 0))
        let orderly = !process.isRunning && process.terminationReason == .exit && process.terminationStatus == 0
        if process.isRunning {
            kill(process.processIdentifier, SIGKILL)
            waitForExit(process, until: .now() + .seconds(1))
        }
        try? reader?.close()
        reader = nil
        let result = Closure(orderly: orderly, alive: process.isRunning)
        if !result.alive {
            self.process = nil
            completion = result
        }
        return result
    }

    private func waitForExit(_ process: Process, until deadline: DispatchTime) {
        // A live reply can be larger than the pipe. Let the child finish sending
        // it, see stdin close and checkpoint its accepted writes.
        var discarded = [UInt8](repeating: 0, count: Self.frameLimit)
        while process.isRunning && DispatchTime.now() < deadline {
            if let reader, read(reader.fileDescriptor, &discarded, Self.frameLimit) > 0 { continue }
            Thread.sleep(forTimeInterval: 0.01)
        }
    }

    private func ready(_ fd: Int32, event: Int16, deadline: DispatchTime) -> Bool {
        var descriptor = pollfd(fd: fd, events: event, revents: 0)
        while !isClosing {
            let now = DispatchTime.now().uptimeNanoseconds
            let end = deadline.uptimeNanoseconds
            guard now < end else { return false }
            let milliseconds = Int32(min(100, (end - now + 999_999) / 1_000_000))
            let result = poll(&descriptor, 1, milliseconds)
            if result > 0 { return true }
            if result < 0 && errno != EINTR { return false }
        }
        return false
    }

    private func writeFrame(_ frame: Data, fd: Int32, deadline: DispatchTime) -> Bool {
        frame.withUnsafeBytes { bytes in
            guard let start = bytes.baseAddress else { return false }
            var sent = 0
            while sent < bytes.count && ready(fd, event: Int16(POLLOUT), deadline: deadline) {
                let count = write(fd, start.advanced(by: sent), bytes.count - sent)
                if count < 0 && (errno == EINTR || errno == EAGAIN) { continue }
                guard count > 0 else { return false }
                sent += count
            }
            return sent == bytes.count
        }
    }

    private func readFrame(fd: Int32, limit: Int, deadline: DispatchTime) -> Data? {
        var frame = Data()
        var buffer = [UInt8](repeating: 0, count: 1024)
        while frame.count < limit && ready(fd, event: Int16(POLLIN), deadline: deadline) {
            let count = read(fd, &buffer, min(buffer.count, limit - frame.count))
            if count < 0 && (errno == EINTR || errno == EAGAIN) { continue }
            guard count > 0 else { return nil }
            let chunk = buffer.prefix(count)
            frame.append(contentsOf: chunk)
            if let delimiter = chunk.firstIndex(of: 10) {
                return delimiter == count - 1 ? frame : nil
            }
        }
        return nil
    }
}
