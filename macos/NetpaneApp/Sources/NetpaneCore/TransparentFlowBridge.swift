import Darwin
import Foundation
import os

public enum TransparentFlowPolicy {
    public static let exemptedSigningIDs: Set<String> = [
        AppGroupStorage.hostAppBundleID,
        AppGroupStorage.defaultProxyExtensionBundleID,
    ]

    public static func isLoopbackOrLinkLocal(_ host: String) -> Bool {
        var normalized = host.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if normalized.hasPrefix("[") && normalized.hasSuffix("]") {
            normalized = String(normalized.dropFirst().dropLast())
        }
        if let pct = normalized.firstIndex(of: "%") {
            normalized = String(normalized[..<pct])
        }
        if normalized.hasSuffix(".") {
            normalized = String(normalized.dropLast())
        }
        if normalized.isEmpty {
            return true
        }
        if normalized == "localhost" || normalized.hasSuffix(".localhost") {
            return true
        }
        if normalized == "::1" || normalized == "0.0.0.0" || normalized == "::" {
            return true
        }
        if normalized.hasPrefix("127.") || normalized.hasPrefix("169.254.") || normalized.hasPrefix("fe80:") {
            return true
        }
        if normalized.hasPrefix("::ffff:127.") || normalized.hasPrefix("::ffff:169.254.") {
            return true
        }
        return false
    }

    public static func shouldIntercept(
        sourceSigningID: String,
        targetHost: String,
        targetPort: UInt16,
        activeUpstream: (host: String, port: UInt16)? = nil,
        soloSigningID: String? = nil
    ) -> Bool {
        if targetPort == 0 {
            return false
        }
        if exemptedSigningIDs.contains(sourceSigningID) {
            return false
        }
        if isLoopbackOrLinkLocal(targetHost) {
            return false
        }
        if let activeUpstream {
            let normTarget = targetHost.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            let normUpstream = activeUpstream.host.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            if !normUpstream.isEmpty && normTarget == normUpstream && targetPort == activeUpstream.port {
                return false
            }
        }
        if let soloSigningID, !soloSigningID.isEmpty, sourceSigningID != soloSigningID {
            return false
        }
        return true
    }

    /// Zero-syscall sandbox-safe PID extraction from `NEFlowMetaData.sourceAppAuditToken`.
    public static func extractPID(from auditTokenData: Data?) -> UInt32 {
        guard let data = auditTokenData, data.count == MemoryLayout<audit_token_t>.size else {
            return 0
        }
        var token = audit_token_t()
        _ = withUnsafeMutableBytes(of: &token) { dst in
            data.copyBytes(to: dst)
        }
        let pid = audit_token_to_pid(token)
        return pid > 0 ? UInt32(pid) : 0
    }
}

/// Protocol abstracting `NEAppProxyTCPFlow` I/O so `SocketPairBridgePump` is unit-testable without a kernel tunnel.
public protocol FlowIO: AnyObject, Sendable {
    func readData(completionHandler: @escaping @Sendable (Data?, Error?) -> Void)
    func write(_ data: Data, withCompletionHandler completionHandler: @escaping @Sendable (Error?) -> Void)
    func closeReadWithError(_ error: Error?)
    func closeWriteWithError(_ error: Error?)
}

/// Zero-leak bidirectional `AF_UNIX` `SOCK_STREAM` socketpair bridge with strict backpressure
/// and libdispatch-safe `resume()`-before-`cancel()` teardown.
public final class SocketPairBridgePump: @unchecked Sendable {
    private static let socketBufferBytes: Int32 = 65_536
    private static let readChunkSize: Int = 32_768

    private struct State {
        var swiftFD: Int32 = -1
        var fdClosed: Bool = false
        var remainingCancelHandlers: Int = 0
        var readSource: (any DispatchSourceRead)?
        var writeSource: (any DispatchSourceWrite)?
        var isReadSuspended: Bool = false
        var isWriteSuspended: Bool = true
        var pendingWriteBuffer: Data = Data()
        var pendingWriteOffset: Int = 0
        var clientReadClosed: Bool = false
        var rustReadClosed: Bool = false
        var tornDown: Bool = false
    }

    public let id: UUID
    private let flow: any FlowIO
    private let queue: DispatchQueue
    private let lock = OSAllocatedUnfairLock(initialState: State())
    private let onFinish: @Sendable (UUID) -> Void

    public init(id: UUID = UUID(), flow: any FlowIO, onFinish: @escaping @Sendable (UUID) -> Void) {
        self.id = id
        self.flow = flow
        self.queue = DispatchQueue(label: "dev.hino.netpane.flow.\(id.uuidString)")
        self.onFinish = onFinish
    }

    /// Creates an anonymous `AF_UNIX` socketpair, invokes `handoffEngineFD(engineFD)` (which takes
    /// ownership of `engineFD` iff it returns `0`), and begins bidirectional pumping.
    public func start(handoffEngineFD: (Int32) -> Int32) -> Bool {
        var fds: [Int32] = [-1, -1]
        guard Darwin.socketpair(AF_UNIX, SOCK_STREAM, 0, &fds) == 0 else {
            return false
        }
        let swiftFD = fds[0]
        let engineFD = fds[1]

        Self.configureSocket(swiftFD)
        Self.configureSocket(engineFD)

        let rc = handoffEngineFD(engineFD)
        if rc != 0 {
            Darwin.close(engineFD)
            Darwin.close(swiftFD)
            return false
        }

        let readSource = DispatchSource.makeReadSource(fileDescriptor: swiftFD, queue: queue)
        let writeSource = DispatchSource.makeWriteSource(fileDescriptor: swiftFD, queue: queue)

        lock.withLock { st in
            st.swiftFD = swiftFD
            st.remainingCancelHandlers = 2
            st.readSource = readSource
            st.writeSource = writeSource
            st.isReadSuspended = false
            st.isWriteSuspended = true
        }

        readSource.setEventHandler { [weak self] in
            self?.handleRustReadable()
        }
        writeSource.setEventHandler { [weak self] in
            self?.handleSwiftWritable()
        }

        let cancelDone: @Sendable () -> Void = { [weak self] in
            guard let self else { return }
            let shouldClose = self.lock.withLock { st -> Bool in
                st.remainingCancelHandlers -= 1
                return st.remainingCancelHandlers == 0
            }
            if shouldClose {
                self.closeSwiftFDIfNeeded()
            }
        }
        readSource.setCancelHandler(handler: cancelDone)
        writeSource.setCancelHandler(handler: cancelDone)

        readSource.resume()
        scheduleNextClientRead()
        return true
    }

    public func cancel(error: Error? = nil) {
        teardown(error: error)
    }

    private func scheduleNextClientRead() {
        let shouldStop = lock.withLock { $0.tornDown || $0.clientReadClosed }
        if shouldStop { return }

        flow.readData { [weak self] data, error in
            guard let self else { return }
            self.queue.async {
                if let error {
                    self.teardown(error: error)
                    return
                }
                guard let data, !data.isEmpty else {
                    let fd = self.lock.withLock { st -> Int32 in
                        st.clientReadClosed = true
                        return st.fdClosed ? -1 : st.swiftFD
                    }
                    if fd >= 0 {
                        Darwin.shutdown(fd, SHUT_WR)
                    }
                    self.checkIfBothClosed()
                    return
                }
                self.lock.withLock { st in
                    st.pendingWriteBuffer = data
                    st.pendingWriteOffset = 0
                }
                self.drainPendingClientData()
            }
        }
    }

    private func drainPendingClientData() {
        let result = lock.withLock { st -> (finishedChunk: Bool, fatalError: Error?) in
            guard !st.tornDown, !st.fdClosed, st.swiftFD >= 0 else { return (false, nil) }
            var needWriteSource = false
            var fatalErr: Error?
            while st.pendingWriteOffset < st.pendingWriteBuffer.count {
                let remaining = st.pendingWriteBuffer.count - st.pendingWriteOffset
                let written = st.pendingWriteBuffer.withUnsafeBytes { rawBuf -> Int in
                    guard let base = rawBuf.baseAddress else { return 0 }
                    return Darwin.write(st.swiftFD, base.advanced(by: st.pendingWriteOffset), remaining)
                }
                if written > 0 {
                    st.pendingWriteOffset += written
                } else if written < 0 && (errno == EAGAIN || errno == EWOULDBLOCK) {
                    needWriteSource = true
                    break
                } else {
                    fatalErr = POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
                    break
                }
            }
            var finished = false
            if fatalErr == nil && st.pendingWriteOffset >= st.pendingWriteBuffer.count {
                st.pendingWriteBuffer.removeAll(keepingCapacity: false)
                st.pendingWriteOffset = 0
                finished = true
            }
            if needWriteSource && st.isWriteSuspended {
                st.isWriteSuspended = false
                st.writeSource?.resume()
            }
            return (finished, fatalErr)
        }

        if let fatalError = result.fatalError {
            teardown(error: fatalError)
            return
        }
        if result.finishedChunk {
            scheduleNextClientRead()
        }
    }

    private func handleSwiftWritable() {
        let result = lock.withLock { st -> (finishedChunk: Bool, fatalError: Error?) in
            guard !st.tornDown, !st.fdClosed, st.swiftFD >= 0 else { return (false, nil) }
            var fatalErr: Error?
            while st.pendingWriteOffset < st.pendingWriteBuffer.count {
                let remaining = st.pendingWriteBuffer.count - st.pendingWriteOffset
                let written = st.pendingWriteBuffer.withUnsafeBytes { rawBuf -> Int in
                    guard let base = rawBuf.baseAddress else { return 0 }
                    return Darwin.write(st.swiftFD, base.advanced(by: st.pendingWriteOffset), remaining)
                }
                if written > 0 {
                    st.pendingWriteOffset += written
                } else if written < 0 && (errno == EAGAIN || errno == EWOULDBLOCK) {
                    return (false, nil)
                } else {
                    fatalErr = POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
                    break
                }
            }
            var finished = false
            if fatalErr == nil && st.pendingWriteOffset >= st.pendingWriteBuffer.count {
                st.pendingWriteBuffer.removeAll(keepingCapacity: false)
                st.pendingWriteOffset = 0
                if !st.isWriteSuspended {
                    st.isWriteSuspended = true
                    st.writeSource?.suspend()
                }
                finished = true
            }
            return (finished, fatalErr)
        }

        if let fatalError = result.fatalError {
            teardown(error: fatalError)
            return
        }
        if result.finishedChunk {
            scheduleNextClientRead()
        }
    }

    private func handleRustReadable() {
        let fd = lock.withLock { st -> Int32 in
            guard !st.tornDown, !st.fdClosed, !st.rustReadClosed, st.swiftFD >= 0 else {
                return -1
            }
            if !st.isReadSuspended {
                st.isReadSuspended = true
                st.readSource?.suspend()
            }
            return st.swiftFD
        }
        guard fd >= 0 else { return }

        var buffer = [UInt8](repeating: 0, count: Self.readChunkSize)
        let n = Darwin.read(fd, &buffer, buffer.count)
        if n > 0 {
            let chunk = Data(bytes: buffer, count: n)
            flow.write(chunk) { [weak self] err in
                guard let self else { return }
                self.queue.async {
                    if let err {
                        self.teardown(error: err)
                        return
                    }
                    self.resumeReadSourceIfActive()
                }
            }
        } else if n == 0 {
            lock.withLock { $0.rustReadClosed = true }
            flow.closeWriteWithError(nil)
            checkIfBothClosed()
        } else if errno == EAGAIN || errno == EWOULDBLOCK {
            resumeReadSourceIfActive()
        } else {
            teardown(error: POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO))
        }
    }

    private func resumeReadSourceIfActive() {
        lock.withLock { st in
            guard !st.tornDown, !st.rustReadClosed, st.isReadSuspended else { return }
            st.isReadSuspended = false
            st.readSource?.resume()
        }
    }

    private func checkIfBothClosed() {
        let done = lock.withLock { $0.clientReadClosed && $0.rustReadClosed }
        if done {
            teardown(error: nil)
        }
    }

    private func teardown(error: Error?) {
        let (readSrc, writeSrc, shouldFinish) = lock.withLock { st -> ((any DispatchSourceRead)?, (any DispatchSourceWrite)?, Bool) in
            if st.tornDown {
                return (nil, nil, false)
            }
            st.tornDown = true
            let r = st.readSource
            let w = st.writeSource
            st.readSource = nil
            st.writeSource = nil
            // CRITICAL libdispatch invariant: always resume suspended DispatchSources before cancel().
            if st.isReadSuspended {
                st.isReadSuspended = false
                r?.resume()
            }
            if st.isWriteSuspended {
                st.isWriteSuspended = false
                w?.resume()
            }
            return (r, w, true)
        }
        guard shouldFinish else { return }
        writeSrc?.cancel()
        readSrc?.cancel()
        if readSrc == nil && writeSrc == nil {
            closeSwiftFDIfNeeded()
        }
        flow.closeReadWithError(error)
        flow.closeWriteWithError(error)
        onFinish(id)
    }

    private func closeSwiftFDIfNeeded() {
        let fdToClose = lock.withLock { st -> Int32 in
            if st.fdClosed || st.swiftFD < 0 {
                return -1
            }
            st.fdClosed = true
            let fd = st.swiftFD
            st.swiftFD = -1
            return fd
        }
        if fdToClose >= 0 {
            Darwin.close(fdToClose)
        }
    }

    private static func configureSocket(_ fd: Int32) {
        let flags = Darwin.fcntl(fd, F_GETFL, 0)
        if flags >= 0 {
            _ = Darwin.fcntl(fd, F_SETFL, flags | O_NONBLOCK)
        }
        var one: Int32 = 1
        _ = Darwin.setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
        var bufSize: Int32 = socketBufferBytes
        _ = Darwin.setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &bufSize, socklen_t(MemoryLayout<Int32>.size))
        _ = Darwin.setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &bufSize, socklen_t(MemoryLayout<Int32>.size))
    }
}
