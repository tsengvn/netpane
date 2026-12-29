import Foundation

/// Resolves the shared macOS App Group container (`$(TeamIdentifierPrefix)dev.hino.netpane`)
/// with a clean fallback to `NETPANE_RUNTIME_DIR` or `~/Library/Application Support/Netpane`
/// for unsigned SwiftPM / XCTest / screenshot runs.
public enum AppGroupStorage {
    public static let appGroupInfoPlistKey = "NetpaneAppGroupIdentifier"
    public static let proxyExtensionInfoPlistKey = "NetpaneProxyExtensionBundleIdentifier"
    public static let defaultProxyExtensionBundleID = "dev.hino.netpane.proxy-extension"
    public static let hostAppBundleID = "dev.hino.netpane"

    public static var groupIdentifier: String? {
        guard let raw = Bundle.main.object(forInfoDictionaryKey: appGroupInfoPlistKey) as? String else {
            return nil
        }
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, !trimmed.contains("$(") else {
            return nil
        }
        return trimmed
    }

    public static var proxyExtensionBundleID: String {
        if let raw = Bundle.main.object(forInfoDictionaryKey: proxyExtensionInfoPlistKey) as? String {
            let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            if !trimmed.isEmpty, !trimmed.contains("$(") {
                return trimmed
            }
        }
        return defaultProxyExtensionBundleID
    }

    public static func containerURL(
        explicitOverride: URL? = nil,
        fileManager: FileManager = .default
    ) -> URL {
        if let explicitOverride {
            return explicitOverride
        }
        if let groupID = groupIdentifier,
           let groupURL = fileManager.containerURL(forSecurityApplicationGroupIdentifier: groupID) {
            return groupURL
        }
        if let envDir = ProcessInfo.processInfo.environment["NETPANE_RUNTIME_DIR"], !envDir.isEmpty {
            return URL(fileURLWithPath: envDir, isDirectory: true)
        }
        let appSupport = fileManager.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? fileManager.temporaryDirectory
        return appSupport.appendingPathComponent("Netpane", isDirectory: true)
    }

    public static func ensureSubdirectory(
        _ name: String,
        root: URL? = nil,
        fileManager: FileManager = .default
    ) -> URL {
        let dir = containerURL(explicitOverride: root, fileManager: fileManager)
            .appendingPathComponent(name, isDirectory: true)
        try? fileManager.createDirectory(
            at: dir,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
        )
        return dir
    }

    public static func caDirectory(root: URL? = nil, fileManager: FileManager = .default) -> URL {
        ensureSubdirectory("ca", root: root, fileManager: fileManager)
    }

    public static func mapLocalStagedDirectory(root: URL? = nil, fileManager: FileManager = .default) -> URL {
        ensureSubdirectory("map_local_staged", root: root, fileManager: fileManager)
    }

    public static func ipcDirectory(root: URL? = nil, fileManager: FileManager = .default) -> URL {
        ensureSubdirectory("ipc", root: root, fileManager: fileManager)
    }

    public static func mapLocalBookmarksURL(root: URL? = nil, fileManager: FileManager = .default) -> URL {
        let base = containerURL(explicitOverride: root, fileManager: fileManager)
        try? fileManager.createDirectory(
            at: base,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
        )
        return base.appendingPathComponent("map_local_bookmarks.json")
    }

    public static func rulesURL(root: URL? = nil, fileManager: FileManager = .default) -> URL {
        containerURL(explicitOverride: root, fileManager: fileManager).appendingPathComponent("rules.json")
    }
}
