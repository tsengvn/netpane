import Foundation
import NetpaneCore
import XCTest

final class MASBundleComplianceTests: XCTestCase {
    private var appRootURL: URL {
        // Tests/NetpaneCoreTests/MASBundleComplianceTests.swift -> macos/NetpaneApp
        URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
    }

    func testCaCertStatusDecodesRealRustFFIJSON() throws {
        let runtimeDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("netpane-cert-decode-\(UUID().uuidString)", isDirectory: true)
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

        let status = try XCTUnwrap(engine.certStatus(), "CaCertStatusDTO failed to decode Rust cert_status JSON")
        XCTAssertTrue(status.exists)
        XCTAssertEqual(status.subject_cn, "Netpane Root CA")
        XCTAssertEqual(status.common_name, "Netpane Root CA")
        XCTAssertEqual(status.fingerprint_sha256.count, 64)
        XCTAssertFalse(status.cert_pem_path.isEmpty)
        XCTAssertFalse(status.cert_der_path.isEmpty)
    }

    func testMASDistributionDefaultsSslProxyingOff() {
        XCTAssertFalse(NetpaneDistributionMode.mas.defaultSslProxyingEnabled)
        XCTAssertTrue(NetpaneDistributionMode.direct.defaultSslProxyingEnabled)
    }

    func testTerminalEnvHelperIncludesAllProxyAndEscapesQuotes() {
        let snippet = TerminalEnvHelper.shellExportSnippet(
            port: 9090,
            caPemPath: "/tmp/O'Brien dir/ca.pem",
            includeCAEnv: true
        )
        XCTAssertTrue(snippet.contains("export ALL_PROXY='http://127.0.0.1:9090'"))
        XCTAssertTrue(snippet.contains("export HTTP_PROXY='http://127.0.0.1:9090'"))
        XCTAssertTrue(snippet.contains("export HTTPS_PROXY='http://127.0.0.1:9090'"))
        XCTAssertTrue(snippet.contains("export NO_PROXY='localhost,127.0.0.1,::1'"))
        XCTAssertTrue(snippet.contains("'/tmp/O'\\''Brien dir/ca.pem'"))
    }

    func testEntitlementsInfoPlistAndPrivacyManifestsComplyWithTN3134() throws {
        let masEnt = try loadPlist(appRootURL.appendingPathComponent("Entitlements/NetpaneMAS.entitlements"))
        let extEnt = try loadPlist(appRootURL.appendingPathComponent("Entitlements/NetpaneProxyExtension.entitlements"))
        let extInfo = try loadPlist(appRootURL.appendingPathComponent("Sources/NetpaneProxyExtension/Info.plist"))
        let appPrivacy = try loadPlist(appRootURL.appendingPathComponent("Resources/Privacy/App/PrivacyInfo.xcprivacy"))
        let extPrivacy = try loadPlist(appRootURL.appendingPathComponent("Resources/Privacy/Extension/PrivacyInfo.xcprivacy"))

        for (name, plist) in [("NetpaneMAS", masEnt), ("NetpaneProxyExtension", extEnt)] {
            XCTAssertEqual(plist["com.apple.security.app-sandbox"] as? Bool, true, "\(name) must enable App Sandbox")
            let ne = plist["com.apple.developer.networking.networkextension"] as? [String]
            XCTAssertEqual(ne, ["app-proxy-provider"], "\(name) must use app-proxy-provider (TN3134)")
            XCTAssertFalse(ne?.contains("app-proxy-provider-systemextension") ?? false)
            XCTAssertEqual(
                plist["com.apple.security.application-groups"] as? [String],
                ["$(TeamIdentifierPrefix)dev.hino.netpane"],
                "\(name) must declare TeamIdentifierPrefix App Group"
            )
        }

        let nsExt = try XCTUnwrap(extInfo["NSExtension"] as? [String: Any])
        XCTAssertEqual(nsExt["NSExtensionPointIdentifier"] as? String, "com.apple.networkextension.app-proxy")

        for (name, privacy) in [("App", appPrivacy), ("Extension", extPrivacy)] {
            XCTAssertEqual(privacy["NSPrivacyTracking"] as? Bool, false, "\(name) PrivacyInfo must not track")
            let collected = privacy["NSPrivacyCollectedDataTypes"] as? [Any]
            XCTAssertEqual(collected?.count, 0, "\(name) PrivacyInfo must collect zero data")
        }
    }

    func testMASArchiveStructureWhenConfigured() throws {
        guard let archivePath = ProcessInfo.processInfo.environment["NETPANE_MAS_ARCHIVE_PATH"],
              !archivePath.isEmpty else {
            return
        }
        let archiveURL = URL(fileURLWithPath: archivePath, isDirectory: true)
        let appURL = archiveURL.appendingPathComponent("Products/Applications/Netpane.app", isDirectory: true)
        let appexURL = appURL.appendingPathComponent("Contents/PlugIns/NetpaneProxyExtension.appex", isDirectory: true)
        let fm = FileManager.default

        XCTAssertTrue(fm.fileExists(atPath: appURL.appendingPathComponent("Contents/MacOS/Netpane").path))
        XCTAssertTrue(fm.fileExists(atPath: appexURL.appendingPathComponent("Contents/MacOS/NetpaneProxyExtension").path))
        XCTAssertTrue(fm.fileExists(atPath: appURL.appendingPathComponent("Contents/Resources/PrivacyInfo.xcprivacy").path))
        XCTAssertTrue(fm.fileExists(atPath: appexURL.appendingPathComponent("Contents/Resources/PrivacyInfo.xcprivacy").path))
    }

    private func loadPlist(_ url: URL) throws -> [String: Any] {
        let data = try Data(contentsOf: url)
        let obj = try PropertyListSerialization.propertyList(from: data, format: nil)
        return try XCTUnwrap(obj as? [String: Any], "Invalid plist at \(url.path)")
    }
}
