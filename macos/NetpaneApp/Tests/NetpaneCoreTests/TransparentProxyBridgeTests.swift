import CryptoKit
import Darwin
import Foundation
import NetpaneCore
import os
import XCTest

private final class MockFlowIO: FlowIO, @unchecked Sendable {
    private let lock = OSAllocatedUnfairLock(initialState: (
        pendingChunks: [Data](),
        receivedFromRust: Data(),
        readClosed: false,
        writeClosed: false
    ))
    let writeClosedExpectation: XCTestExpectation?
    let readClosedExpectation: XCTestExpectation?

    init(
        outboundChunks: [Data],
        readClosedExpectation: XCTestExpectation? = nil,
        writeClosedExpectation: XCTestExpectation? = nil
    ) {
        self.readClosedExpectation = readClosedExpectation
        self.writeClosedExpectation = writeClosedExpectation
        lock.withLock { $0.pendingChunks = outboundChunks }
    }

    var receivedData: Data {
        lock.withLock { $0.receivedFromRust }
    }

    func readData(completionHandler: @escaping @Sendable (Data?, Error?) -> Void) {
        let next = lock.withLock { st -> Data? in
            if st.pendingChunks.isEmpty { return nil }
            return st.pendingChunks.removeFirst()
        }
        DispatchQueue.global().async {
            completionHandler(next, nil)
        }
    }

    func write(_ data: Data, withCompletionHandler completionHandler: @escaping @Sendable (Error?) -> Void) {
        lock.withLock { $0.receivedFromRust.append(data) }
        DispatchQueue.global().async {
            completionHandler(nil)
        }
    }

    func closeReadWithError(_ error: Error?) {
        let shouldFulfill = lock.withLock { st -> Bool in
            if st.readClosed { return false }
            st.readClosed = true
            return true
        }
        if shouldFulfill { readClosedExpectation?.fulfill() }
    }

    func closeWriteWithError(_ error: Error?) {
        let shouldFulfill = lock.withLock { st -> Bool in
            if st.writeClosed { return false }
            st.writeClosed = true
            return true
        }
        if shouldFulfill { writeClosedExpectation?.fulfill() }
    }
}

final class TransparentProxyBridgeTests: XCTestCase {
    func testLoopPreventionAndSoloAppPolicy() {
        XCTAssertFalse(TransparentFlowPolicy.shouldIntercept(
            sourceSigningID: "dev.hino.netpane.proxy-extension",
            targetHost: "example.com",
            targetPort: 443
        ))
        XCTAssertFalse(TransparentFlowPolicy.shouldIntercept(
            sourceSigningID: "dev.hino.netpane",
            targetHost: "example.com",
            targetPort: 443
        ))
        for loopback in ["127.0.0.1", "127.0.0.2", "::1", "localhost", "api.localhost", "169.254.1.1", "fe80::1"] {
            XCTAssertFalse(TransparentFlowPolicy.shouldIntercept(
                sourceSigningID: "com.apple.Safari",
                targetHost: loopback,
                targetPort: 443
            ), "Expected bypass for \(loopback)")
        }
        XCTAssertFalse(TransparentFlowPolicy.shouldIntercept(
            sourceSigningID: "com.apple.Safari",
            targetHost: "proxy.corp.test",
            targetPort: 1080,
            activeUpstream: (host: "proxy.corp.test", port: 1080)
        ))
        XCTAssertFalse(TransparentFlowPolicy.shouldIntercept(
            sourceSigningID: "com.apple.Safari",
            targetHost: "example.com",
            targetPort: 443,
            soloSigningID: "com.example.Target"
        ))
        XCTAssertTrue(TransparentFlowPolicy.shouldIntercept(
            sourceSigningID: "com.example.Target",
            targetHost: "example.com",
            targetPort: 443,
            soloSigningID: "com.example.Target"
        ))
    }

    func testBidirectionalMultiMegabyteSocketPairIntegrity() throws {
        // Build 2 MiB of deterministic payload split into 64 KiB chunks.
        let chunkSize = 65_536
        let totalChunks = 32
        var chunks: [Data] = []
        var fullPayload = Data()
        for i in 0..<totalChunks {
            let byte = UInt8((i * 17 + 3) & 0xFF)
            let chunk = Data(repeating: byte, count: chunkSize)
            chunks.append(chunk)
            fullPayload.append(chunk)
        }
        let expectedDigest = SHA256.hash(data: fullPayload)

        let finishExp = expectation(description: "bridge finishes cleanly")
        let writeCloseExp = expectation(description: "rust EOF propagates closeWrite")
        let flow = MockFlowIO(outboundChunks: chunks, writeClosedExpectation: writeCloseExp)
        let pump = SocketPairBridgePump(flow: flow) { _ in
            finishExp.fulfill()
        }

        let echoDone = expectation(description: "echo peer finished")
        let started = pump.start { engineFD in
            // Echo everything read on engineFD straight back and shut down on client EOF.
            DispatchQueue.global(qos: .userInitiated).async {
                let flags = Darwin.fcntl(engineFD, F_GETFL, 0)
                if flags >= 0 {
                    _ = Darwin.fcntl(engineFD, F_SETFL, flags & ~O_NONBLOCK)
                }
                var buf = [UInt8](repeating: 0, count: 32_768)
                while true {
                    let n = Darwin.read(engineFD, &buf, buf.count)
                    if n > 0 {
                        var offset = 0
                        while offset < n {
                            let written = buf.withUnsafeBytes { raw in
                                Darwin.write(engineFD, raw.baseAddress!.advanced(by: offset), n - offset)
                            }
                            if written <= 0 { break }
                            offset += written
                        }
                    } else if n == 0 {
                        break
                    } else if errno == EINTR {
                        continue
                    } else {
                        break
                    }
                }
                Darwin.close(engineFD)
                echoDone.fulfill()
            }
            return 0
        }
        XCTAssertTrue(started)

        wait(for: [echoDone, writeCloseExp, finishExp], timeout: 10.0)
        XCTAssertEqual(flow.receivedData.count, fullPayload.count)
        XCTAssertEqual(SHA256.hash(data: flow.receivedData), expectedDigest)
    }

    func testCancelWithSuspendedDispatchSourceDoesNotCrash() {
        let finishExp = expectation(description: "cancelled bridge finishes")
        let flow = MockFlowIO(outboundChunks: [])
        let pump = SocketPairBridgePump(flow: flow) { _ in
            finishExp.fulfill()
        }
        var peerFD: Int32 = -1
        let started = pump.start { fd in
            peerFD = fd
            return 0
        }
        XCTAssertTrue(started)
        pump.cancel(error: nil)
        wait(for: [finishExp], timeout: 5.0)
        // Idempotent second cancel must be safe.
        pump.cancel(error: nil)
        if peerFD >= 0 {
            Darwin.close(peerFD)
        }
    }

    func testTeardownWhileWriteSourceBackpressuredClosesSafely() {
        // Queue a 4 MiB payload while the peer never reads, forcing AF_UNIX EAGAIN
        // so writeSource is actively armed when cancel() runs.
        let largeChunk = Data(repeating: 0xAB, count: 4 * 1024 * 1024)
        let finishExp = expectation(description: "backpressured bridge tears down cleanly")
        let flow = MockFlowIO(outboundChunks: [largeChunk])
        let pump = SocketPairBridgePump(flow: flow) { _ in
            finishExp.fulfill()
        }

        var peerFD: Int32 = -1
        let started = pump.start { fd in
            peerFD = fd
            return 0
        }
        XCTAssertTrue(started)

        // Allow client->socket write loop to saturate SO_SNDBUF and resume writeSource.
        let waitQueue = DispatchQueue(label: "test.backpressure.wait")
        let armedExp = expectation(description: "wait briefly for backpressure")
        waitQueue.asyncAfter(deadline: .now() + 0.05) {
            armedExp.fulfill()
        }
        wait(for: [armedExp], timeout: 2.0)

        pump.cancel(error: nil)
        wait(for: [finishExp], timeout: 5.0)
        pump.cancel(error: nil)

        // Give libdispatch async cancel handlers time to execute both decrements cleanly.
        let settleExp = expectation(description: "cancel handlers settle")
        waitQueue.asyncAfter(deadline: .now() + 0.05) {
            settleExp.fulfill()
        }
        wait(for: [settleExp], timeout: 2.0)

        if peerFD >= 0 {
            Darwin.close(peerFD)
        }
    }
}
