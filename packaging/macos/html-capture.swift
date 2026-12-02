import Darwin
import Foundation

struct DesktopCaptureStatus: Decodable, Sendable {
    let state: String
    let address: String
    let saved: Int
    let skipped: Int
    let failed: Int
    let writerFailed: Bool

    static let idle = Self(state: "stopped", address: "", saved: 0, skipped: 0, failed: 0, writerFailed: false)

    var bridgeFields: [String: Any] {
        ["state": state, "address": address, "saved": saved, "skipped": skipped,
         "failed": failed, "writerFailed": writerFailed]
    }

    func isValid(for bindHost: String, running: Bool) -> Bool {
        let safeCount = 0...9_007_199_254_740_991
        guard safeCount.contains(saved), safeCount.contains(skipped), safeCount.contains(failed),
              address.utf8.count <= 32 else { return false }
        if !running && address.isEmpty { return true }
        let prefix = bindHost == "::1" ? "[::1]:" : "127.0.0.1:"
        guard address.hasPrefix(prefix) else { return false }
        let port = address.dropFirst(prefix.count)
        return UInt16(port).map { $0 > 0 && String($0) == port } ?? false
    }
}

// The serial worker owns the subprocess and pipes. Only the close request flag
// is shared with the main thread, so a pending frame can yield to orderly EOF.
final class DesktopCaptureProcess: @unchecked Sendable {
    enum Action: String, Sendable {
        case captureStart, captureStatus, captureStop, history, message

        var readsProject: Bool { self == .history || self == .message }
    }

    struct Bootstrap: Encodable, Sendable {
        let action = Action.captureStart.rawValue
        let bindHost: String
        let port: Int
        let _projectPath: String
        let _projectStamp: String
        let _passphrase: String?
    }

    enum Result: Sendable {
        case running(DesktopCaptureStatus)
        case stopped(DesktopCaptureStatus, stamp: String)
        case projectRead(Data)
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
    private static let projectReplyLimit = 512 * 1024
    private static let readErrors: Set<String> = ["busy", "invalid_request", "not_found", "project_read_failed"]
    private static let startupErrors: Set<String> = [
        "capture_unavailable", "capture_start_failed", "project_busy", "project_changed",
        "unlock_failed", "encryption_unavailable", "invalid_request",
    ]

    private let runtime: URL
    private let bindHost: String
    private let queue = DispatchQueue(label: "WireSift.DesktopCapture", qos: .userInitiated)
    private let lock = NSLock()
    private var closing = false
    private var process: Process?
    private var writer: FileHandle?
    private var reader: FileHandle?
    private var completion: Closure?

    init(runtime: URL, bindHost: String) {
        self.runtime = runtime
        self.bindHost = bindHost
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
            guard frame.count <= Self.frameLimit else {
                return .failure("invalid_request", alive: process?.isRunning == true)
            }
            if action == .captureStart {
                guard bootstrap != nil, process == nil else { return uncertain() }
                try start()
            }
            let replyLimit = action.readsProject ? Self.projectReplyLimit : Self.frameLimit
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
                    if ended.orderly { return .failure(error, alive: false) }
                    return .failure("capture_unconfirmed", alive: ended.alive)
                }
                return uncertain()
            }
            let running = action != .captureStop
            guard let status = reply.capture, status.state == (running ? "running" : "stopped"),
                  status.isValid(for: bindHost, running: running) else { return uncertain() }
            if running, process?.isRunning == true {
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
