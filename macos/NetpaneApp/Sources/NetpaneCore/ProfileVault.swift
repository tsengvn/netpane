import Foundation

/// Persists non-secret `ProxyProfile` metadata in JSON (`0600`) while delegating passwords
/// exclusively to `SecretStore` (lazy reads — never reads all Keychain items eagerly on launch).
public final class ProfileVault: @unchecked Sendable {
    private let lock = NSLock()
    private let metadataURL: URL
    private let secretStore: any SecretStore
    private var profiles: [ProxyProfile] = []

    public init(metadataURL: URL, secretStore: any SecretStore) {
        self.metadataURL = metadataURL
        self.secretStore = secretStore
        self.profiles = (try? Self.loadProfiles(from: metadataURL)) ?? []
    }

    public static func defaultMetadataURL() -> URL {
        if let runtimeDir = ProcessInfo.processInfo.environment["NETPANE_RUNTIME_DIR"], !runtimeDir.isEmpty {
            return URL(fileURLWithPath: runtimeDir, isDirectory: true).appendingPathComponent("profiles.json")
        }
        let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/Application Support", isDirectory: true)
        return appSupport.appendingPathComponent("Netpane/profiles.json")
    }

    public func list() -> [ProxyProfile] {
        lock.lock()
        defer { lock.unlock() }
        return profiles
    }

    @discardableResult
    public func upsert(_ profile: ProxyProfile, password: String?) throws -> ProxyProfile {
        lock.lock()
        defer { lock.unlock() }
        var updated = profile
        if let password {
            if password.isEmpty {
                try secretStore.delete(account: updated.id.uuidString)
                updated.hasPassword = false
            } else {
                try secretStore.set(password, account: updated.id.uuidString)
                updated.hasPassword = true
            }
        }
        if let idx = profiles.firstIndex(where: { $0.id == updated.id }) {
            profiles[idx] = updated
        } else {
            profiles.append(updated)
        }
        try saveLocked()
        return updated
    }

    public func delete(id: UUID) throws {
        lock.lock()
        defer { lock.unlock() }
        profiles.removeAll { $0.id == id }
        try? secretStore.delete(account: id.uuidString)
        try saveLocked()
    }

    public func updateProbeResult(id: UUID, result: ProbeResultDTO) throws {
        lock.lock()
        defer { lock.unlock() }
        guard let idx = profiles.firstIndex(where: { $0.id == id }) else { return }
        profiles[idx].lastTestedAt = Date()
        if result.ok {
            profiles[idx].lastLatencyMs = result.total_ms
            profiles[idx].lastTlsVersion = result.tls_version
            profiles[idx].exitIP = result.exit_ip
            profiles[idx].countryCode = result.country
            profiles[idx].org = result.org
        }
        try saveLocked()
    }

    /// Lazy credential resolution for a single profile when activating, testing, or editing.
    public func resolveDTO(for profile: ProxyProfile) -> UpstreamProxyDTO {
        let secret = profile.hasPassword ? (try? secretStore.get(account: profile.id.uuidString)) : nil
        return UpstreamProxyDTO(
            scheme: profile.scheme,
            host: profile.host,
            port: profile.port,
            username: profile.username,
            password: secret
        )
    }

    public func password(for id: UUID) -> String? {
        try? secretStore.get(account: id.uuidString)
    }

    private func saveLocked() throws {
        let dir = metadataURL.deletingLastPathComponent()
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        encoder.dateEncodingStrategy = .iso8601
        let data = try encoder.encode(profiles)
        try data.write(to: metadataURL, options: [.atomic])
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: metadataURL.path)
    }

    private static func loadProfiles(from url: URL) throws -> [ProxyProfile] {
        guard FileManager.default.fileExists(atPath: url.path) else { return [] }
        let data = try Data(contentsOf: url)
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        return try decoder.decode([ProxyProfile].self, from: data)
    }
}
