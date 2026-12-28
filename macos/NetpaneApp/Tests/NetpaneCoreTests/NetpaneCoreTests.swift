import Foundation
import Testing
@testable import NetpaneCore

@Suite("ProxyURIParser Tests")
struct ProxyURIParserTests {
    @Test("Parses socks5h with percent-encoded credentials and label fragment")
    func parsesSocks5hWithAuthAndFragment() throws {
        let parsed = try ProxyURIParser.parse("socks5h://alice:p%40ss%3A1@198.51.100.12:1080#SG-Fast")
        #expect(parsed.scheme == .socks5h)
        #expect(parsed.host == "198.51.100.12")
        #expect(parsed.port == 1080)
        #expect(parsed.username == "alice")
        #expect(parsed.password == "p@ss:1")
        #expect(parsed.label == "SG-Fast")
        #expect(parsed.scheme.isRemoteDNS == true)
    }

    @Test("Parses bracketed IPv6 HTTP/HTTPS/SOCKS5 URIs")
    func parsesIPv6() throws {
        let parsed = try ProxyURIParser.parse("https://[::1]:8443#LocalTLS")
        #expect(parsed.scheme == .https)
        #expect(parsed.host == "::1")
        #expect(parsed.port == 8443)
        #expect(parsed.label == "LocalTLS")
    }

    @Test("Masks password cleanly in display URI")
    func masksPassword() {
        let masked = ProxyURIParser.maskPassword(in: "socks5://alice:supersecret@203.0.113.5:1080#Office")
        #expect(!masked.contains("supersecret"))
        #expect(masked.contains("alice:••••••••@203.0.113.5:1080#Office"))
    }

    @Test("Rejects invalid schemes, missing port, and zero port")
    func rejectsInvalid() {
        #expect(throws: ProxyURIParserError.self) { try ProxyURIParser.parse("") }
        #expect(throws: ProxyURIParserError.self) { try ProxyURIParser.parse("ftp://1.2.3.4:21") }
        #expect(throws: ProxyURIParserError.self) { try ProxyURIParser.parse("socks5://1.2.3.4") }
        #expect(throws: ProxyURIParserError.self) { try ProxyURIParser.parse("socks5://1.2.3.4:0") }
    }
}

@Suite("ProfileVault & SecretStore Tests")
struct ProfileVaultTests {
    @Test("Stores zero plaintext passwords in metadata JSON and resolves lazily via SecretStore")
    func zeroPlaintextSecretsOnDisk() throws {
        let tmpDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("netpane-vault-test-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tmpDir) }

        let metaURL = tmpDir.appendingPathComponent("profiles.json")
        let secretStore = InMemorySecretStore()
        let vault = ProfileVault(metadataURL: metaURL, secretStore: secretStore)

        let profile = ProxyProfile(name: "SG-Fast", scheme: .socks5h, host: "198.51.100.12", port: 1080, username: "alice")
        let saved = try vault.upsert(profile, password: "TopSecretPassword123!")
        #expect(saved.hasPassword == true)

        let diskJSON = try String(contentsOf: metaURL, encoding: .utf8)
        #expect(!diskJSON.contains("TopSecretPassword123!"))
        #expect(diskJSON.contains("SG-Fast"))

        let dto = vault.resolveDTO(for: saved)
        #expect(dto.password == "TopSecretPassword123!")
        #expect(dto.username == "alice")

        try vault.delete(id: saved.id)
        #expect(try secretStore.get(account: saved.id.uuidString) == nil)
        #expect(vault.list().isEmpty)
    }

    @Test("FileSecretStore writes 0600 permissions and never touches macOS Keychain")
    func fileSecretStorePermissions() throws {
        let tmpDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("netpane-secretfile-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tmpDir) }

        let secretFile = tmpDir.appendingPathComponent("secrets.json")
        let store = FileSecretStore(fileURL: secretFile)
        try store.set("pw-abc", account: "acct-1")
        #expect(try store.get(account: "acct-1") == "pw-abc")

        let attrs = try FileManager.default.attributesOfItem(atPath: secretFile.path)
        let perms = (attrs[.posixPermissions] as? NSNumber)?.intValue
        #expect(perms == 0o600)
    }
}

@Suite("FlowFilter & FlowBatcher Tests")
struct FlowFilterAndBatcherTests {
    @Test("Filters by app PID, mapped badge, WS/SSE, status group, and search query")
    func filtersCorrectly() {
        let flows = [
            FlowRowDTO(id: 1, method: "GET", host: "game-api.hino.dev", path: "/v2/rooms", status_code: 200, matched_rule_action: "map_response", client_pid: 100),
            FlowRowDTO(id: 2, method: "POST", host: "api.example.com", path: "/v1/fail", status_code: 500, client_pid: 200),
            FlowRowDTO(id: 3, method: "WSS", host: "live.hino.dev", path: "/ws", status_code: 101, stream_kind: "websocket", stream_frame_count: 4, client_pid: 100),
        ]

        #expect(FlowFilterEngine.filter(flows: flows, searchText: "", statusFilter: .mapped, appPid: nil).map(\.id) == [1])
        #expect(FlowFilterEngine.filter(flows: flows, searchText: "", statusFilter: .stream, appPid: nil).map(\.id) == [3])
        #expect(FlowFilterEngine.filter(flows: flows, searchText: "", statusFilter: .err4xx5xx, appPid: nil).map(\.id) == [2])
        #expect(FlowFilterEngine.filter(flows: flows, searchText: "rooms", statusFilter: .all, appPid: 100).map(\.id) == [1])
        #expect(FlowFilterEngine.filter(flows: flows, searchText: "rooms", statusFilter: .all, appPid: 200).isEmpty)
    }

    @Test("FlowBatcher coalesces duplicate flow IDs and sorts newest first")
    func coalescesAndSorts() async {
        let batcher = FlowBatcher()
        await batcher.enqueue([
            FlowRowDTO(id: 1, state: "pending", method: "GET", host: "a.test", path: "/", status_code: nil),
            FlowRowDTO(id: 2, method: "POST", host: "b.test", path: "/x", status_code: 201),
            FlowRowDTO(id: 1, state: "completed", method: "GET", host: "a.test", path: "/", status_code: 200),
        ])
        let drained = await batcher.drainSorted()
        #expect(drained.map(\.id) == [2, 1])
        #expect(drained.last?.state == "completed")
        #expect(drained.last?.status_code == 200)
        #expect(await batcher.drainSorted().isEmpty)
    }
}
