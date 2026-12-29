import Foundation
import NetpaneCore
import Security
import XCTest

final class RootCATrustVerifierTests: XCTestCase {
    func testEphemeralCertTrustEvaluation() throws {
        let runtimeDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("netpane-catrust-test-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: runtimeDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: runtimeDir) }

        let engine = NetpaneEngineClient()
        XCTAssertTrue(engine.start(
            listenPort: 0,
            runtimeDir: runtimeDir.path,
            caDir: runtimeDir.appendingPathComponent("ca").path,
            sslProxyingEnabled: false,
            loadPersistedRules: false
        ))
        defer { engine.stop() }

        let dto = try XCTUnwrap(engine.generateEphemeralVerifyCert(host: "verify.netpane.local"))
        let leafDER = try XCTUnwrap(Data(base64Encoded: dto.leaf_der_base64))
        let rootDER = try XCTUnwrap(Data(base64Encoded: dto.root_ca_der_base64))
        let rootCert = try XCTUnwrap(SecCertificateCreateWithData(nil, rootDER as CFData))

        // Untrusted when no anchor is supplied.
        let untrusted = RootCATrustVerifier.evaluate(
            leafDER: leafDER,
            rootCADER: rootDER,
            host: "verify.netpane.local",
            customAnchors: []
        )
        XCTAssertFalse(untrusted.trusted)

        // Trusted when local Root CA is anchored.
        let trusted = RootCATrustVerifier.evaluate(
            leafDER: leafDER,
            rootCADER: rootDER,
            host: "verify.netpane.local",
            customAnchors: [rootCert]
        )
        XCTAssertTrue(trusted.trusted, "Expected trust success, got: \(trusted.detail)")

        // Hostname mismatch must fail even when Root CA is anchored.
        let wrongHost = RootCATrustVerifier.evaluate(
            leafDER: leafDER,
            rootCADER: rootDER,
            host: "wrong.example.test",
            customAnchors: [rootCert]
        )
        XCTAssertFalse(wrongHost.trusted)

        // Malformed DER fails cleanly without crashing.
        let malformed = RootCATrustVerifier.evaluate(
            leafDER: Data([0x01, 0x02, 0x03]),
            rootCADER: Data([0x04, 0x05]),
            host: "verify.netpane.local",
            customAnchors: []
        )
        XCTAssertFalse(malformed.trusted)
    }
}
