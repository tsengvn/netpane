import Foundation
import Security

/// Injectable credential storage so production uses macOS Keychain while automated tests and
/// live UI verification runs use `FileSecretStore` or `InMemorySecretStore` (zero ACL popups).
public protocol SecretStore: Sendable {
    func get(account: String) throws -> String?
    func set(_ secret: String, account: String) throws
    func delete(account: String) throws
}

public enum SecretStoreError: Error, LocalizedError {
    case osStatus(OSStatus)
    case encodingError
    case ioError(String)

    public var errorDescription: String? {
        switch self {
        case .osStatus(let status):
            return "Keychain error (OSStatus \(status))"
        case .encodingError:
            return "Failed to encode credential as UTF-8"
        case .ioError(let msg):
            return "Secret store I/O error: \(msg)"
        }
    }
}

public enum SecretStoreFactory {
    public static let envMockFile = "NETPANE_SECRET_STORE_MOCK_FILE"

    /// Automatically chooses:
    /// 1. `FileSecretStore` (`0600`) when `NETPANE_SECRET_STORE_MOCK_FILE` is set
    /// 2. `InMemorySecretStore` when running inside XCTest (`XCTestConfigurationFilePath`)
    /// 3. `KeychainSecretStore` in normal production runs
    public static func makeDefault() -> any SecretStore {
        let env = ProcessInfo.processInfo.environment
        if let mockPath = env[envMockFile], !mockPath.isEmpty {
            return FileSecretStore(fileURL: URL(fileURLWithPath: mockPath))
        }
        if env["XCTestConfigurationFilePath"] != nil {
            return InMemorySecretStore()
        }
        return KeychainSecretStore()
    }
}

public final class InMemorySecretStore: SecretStore, @unchecked Sendable {
    private let lock = NSLock()
    private var storage: [String: String] = [:]

    public init() {}

    public func get(account: String) throws -> String? {
        lock.lock()
        defer { lock.unlock() }
        return storage[account]
    }

    public func set(_ secret: String, account: String) throws {
        lock.lock()
        defer { lock.unlock() }
        storage[account] = secret
    }

    public func delete(account: String) throws {
        lock.lock()
        defer { lock.unlock() }
        storage.removeValue(forKey: account)
    }
}

/// Test/verification-only `0600` JSON secret store (never triggers Keychain ACL prompts).
public final class FileSecretStore: SecretStore, @unchecked Sendable {
    private let lock = NSLock()
    private let fileURL: URL

    public init(fileURL: URL) {
        self.fileURL = fileURL
    }

    public func get(account: String) throws -> String? {
        lock.lock()
        defer { lock.unlock() }
        return try loadLocked()[account]
    }

    public func set(_ secret: String, account: String) throws {
        lock.lock()
        defer { lock.unlock() }
        var map = (try? loadLocked()) ?? [:]
        map[account] = secret
        try saveLocked(map)
    }

    public func delete(account: String) throws {
        lock.lock()
        defer { lock.unlock() }
        var map = (try? loadLocked()) ?? [:]
        map.removeValue(forKey: account)
        try saveLocked(map)
    }

    private func loadLocked() throws -> [String: String] {
        guard FileManager.default.fileExists(atPath: fileURL.path) else {
            return [:]
        }
        let data = try Data(contentsOf: fileURL)
        return try JSONDecoder().decode([String: String].self, from: data)
    }

    private func saveLocked(_ map: [String: String]) throws {
        let dir = fileURL.deletingLastPathComponent()
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let data = try JSONEncoder().encode(map)
        try data.write(to: fileURL, options: [.atomic])
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: fileURL.path)
    }
}

/// Production macOS Keychain secret store (legacy login keychain without missing-entitlement failures).
public final class KeychainSecretStore: SecretStore, Sendable {
    public static let defaultService = "dev.netpane.macos.proxies"
    private let service: String

    public init(service: String = KeychainSecretStore.defaultService) {
        self.service = service
    }

    public func get(account: String) throws -> String? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecItemNotFound {
            return nil
        }
        guard status == errSecSuccess else {
            throw SecretStoreError.osStatus(status)
        }
        guard let data = item as? Data else {
            return nil
        }
        return String(data: data, encoding: .utf8)
    }

    public func set(_ secret: String, account: String) throws {
        guard let data = secret.data(using: .utf8) else {
            throw SecretStoreError.encodingError
        }
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
        let attributes: [String: Any] = [
            kSecValueData as String: data,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlock,
        ]
        let updateStatus = SecItemUpdate(query as CFDictionary, attributes as CFDictionary)
        if updateStatus == errSecSuccess {
            return
        }
        if updateStatus != errSecItemNotFound {
            throw SecretStoreError.osStatus(updateStatus)
        }
        var addQuery = query
        addQuery[kSecValueData as String] = data
        addQuery[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlock
        let addStatus = SecItemAdd(addQuery as CFDictionary, nil)
        guard addStatus == errSecSuccess else {
            throw SecretStoreError.osStatus(addStatus)
        }
    }

    public func delete(account: String) throws {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
        let status = SecItemDelete(query as CFDictionary)
        if status != errSecSuccess && status != errSecItemNotFound {
            throw SecretStoreError.osStatus(status)
        }
    }
}
