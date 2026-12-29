import Foundation

public struct MapLocalBookmarkRecord: Codable, Equatable, Sendable {
    public var ruleID: String
    public var originalPath: String
    public var bookmarkDataBase64: String
    public var stagedRelativePath: String
    public var updatedAt: Date

    public init(
        ruleID: String,
        originalPath: String,
        bookmarkDataBase64: String,
        stagedRelativePath: String,
        updatedAt: Date = Date()
    ) {
        self.ruleID = ruleID
        self.originalPath = originalPath
        self.bookmarkDataBase64 = bookmarkDataBase64
        self.stagedRelativePath = stagedRelativePath
        self.updatedAt = updatedAt
    }
}

public enum SecurityScopedBookmarkError: Error, LocalizedError, Equatable, Sendable {
    case fileTooLarge(bytes: Int64, maxBytes: Int64)
    case accessDenied
    case invalidBookmark
    case notFound(ruleID: String)
    case ioFailed(String)

    public var errorDescription: String? {
        switch self {
        case .fileTooLarge(let bytes, let maxBytes):
            return "Selected file (\(bytes) bytes) exceeds the \(maxBytes / (1024 * 1024)) MiB Map Local limit."
        case .accessDenied:
            return "macOS denied security-scoped access to the selected file."
        case .invalidBookmark:
            return "Stored security-scoped bookmark data is invalid."
        case .notFound(let ruleID):
            return "No bookmark record found for rule '\(ruleID)'."
        case .ioFailed(let detail):
            return "Map Local staging failed: \(detail)"
        }
    }
}

/// Manages App-Scoped Security-Scoped Bookmarks inside the Host App and stages atomic
/// copies into `<AppGroup>/map_local_staged/<ruleID>/<filename>` so `NetpaneProxyExtension.appex`
/// can serve Map Local responses inside its own sandbox.
public final class SecurityScopedBookmarkStore: @unchecked Sendable {
    public static let maxMapLocalFileBytes: Int64 = 64 * 1024 * 1024

    private let rootURL: URL
    private let fileManager: FileManager
    private let lock = NSLock()
    private let encoder: JSONEncoder
    private let decoder: JSONDecoder

    public init(rootURL: URL? = nil, fileManager: FileManager = .default) {
        self.rootURL = AppGroupStorage.containerURL(explicitOverride: rootURL, fileManager: fileManager)
        self.fileManager = fileManager
        let enc = JSONEncoder()
        enc.dateEncodingStrategy = .iso8601
        enc.outputFormatting = [.sortedKeys]
        self.encoder = enc
        let dec = JSONDecoder()
        dec.dateDecodingStrategy = .iso8601
        self.decoder = dec
    }

    public func stagedFileURL(for record: MapLocalBookmarkRecord) -> URL {
        rootURL.appendingPathComponent(record.stagedRelativePath)
    }

    public func allRecords() -> [String: MapLocalBookmarkRecord] {
        lock.lock()
        defer { lock.unlock() }
        return loadRecordsUnlocked()
    }

    public func record(forRuleID ruleID: String) -> MapLocalBookmarkRecord? {
        lock.lock()
        defer { lock.unlock() }
        return loadRecordsUnlocked()[ruleID]
    }

    @discardableResult
    public func registerFile(url: URL, forRuleID ruleID: String) throws -> MapLocalBookmarkRecord {
        let didAccess = url.startAccessingSecurityScopedResource()
        defer {
            if didAccess {
                url.stopAccessingSecurityScopedResource()
            }
        }

        let bookmarkData: Data
        do {
            bookmarkData = try url.bookmarkData(
                options: .withSecurityScope,
                includingResourceValuesForKeys: nil,
                relativeTo: nil
            )
        } catch {
            throw SecurityScopedBookmarkError.ioFailed(error.localizedDescription)
        }

        let stagedRel = try stageFileAtomically(sourceURL: url, ruleID: ruleID)
        let record = MapLocalBookmarkRecord(
            ruleID: ruleID,
            originalPath: url.path,
            bookmarkDataBase64: bookmarkData.base64EncodedString(),
            stagedRelativePath: stagedRel,
            updatedAt: Date()
        )

        lock.lock()
        defer { lock.unlock() }
        var map = loadRecordsUnlocked()
        map[ruleID] = record
        try saveRecordsUnlocked(map)
        return record
    }

    @discardableResult
    public func resolveAndSync(ruleID: String) throws -> MapLocalBookmarkRecord {
        lock.lock()
        guard let existing = loadRecordsUnlocked()[ruleID] else {
            lock.unlock()
            throw SecurityScopedBookmarkError.notFound(ruleID: ruleID)
        }
        lock.unlock()

        guard let rawData = Data(base64Encoded: existing.bookmarkDataBase64) else {
            throw SecurityScopedBookmarkError.invalidBookmark
        }

        var isStale = false
        let resolvedURL: URL
        do {
            resolvedURL = try URL(
                resolvingBookmarkData: rawData,
                options: .withSecurityScope,
                relativeTo: nil,
                bookmarkDataIsStale: &isStale
            )
        } catch {
            throw SecurityScopedBookmarkError.invalidBookmark
        }

        let started = resolvedURL.startAccessingSecurityScopedResource()
        defer {
            if started {
                resolvedURL.stopAccessingSecurityScopedResource()
            }
        }

        // Inside unsigned tests / temporary URLs not minted from NSOpenPanel,
        // `startAccessingSecurityScopedResource()` may return false even when readable.
        if !started && !fileManager.isReadableFile(atPath: resolvedURL.path) {
            throw SecurityScopedBookmarkError.accessDenied
        }

        var updatedBookmarkBase64 = existing.bookmarkDataBase64
        if isStale {
            let freshData = try resolvedURL.bookmarkData(
                options: .withSecurityScope,
                includingResourceValuesForKeys: nil,
                relativeTo: nil
            )
            updatedBookmarkBase64 = freshData.base64EncodedString()
        }

        let stagedRel = try stageFileAtomically(sourceURL: resolvedURL, ruleID: ruleID)
        let refreshed = MapLocalBookmarkRecord(
            ruleID: ruleID,
            originalPath: resolvedURL.path,
            bookmarkDataBase64: updatedBookmarkBase64,
            stagedRelativePath: stagedRel,
            updatedAt: Date()
        )

        lock.lock()
        defer { lock.unlock() }
        var map = loadRecordsUnlocked()
        map[ruleID] = refreshed
        try saveRecordsUnlocked(map)
        return refreshed
    }

    public func deleteRule(ruleID: String) {
        let safeID = sanitizePathComponent(ruleID)
        let ruleDir = AppGroupStorage.mapLocalStagedDirectory(root: rootURL, fileManager: fileManager)
            .appendingPathComponent(safeID, isDirectory: true)
        try? fileManager.removeItem(at: ruleDir)

        lock.lock()
        defer { lock.unlock() }
        var map = loadRecordsUnlocked()
        if map.removeValue(forKey: ruleID) != nil {
            try? saveRecordsUnlocked(map)
        }
    }

    private func stageFileAtomically(sourceURL: URL, ruleID: String) throws -> String {
        let attrs: [FileAttributeKey: Any]
        do {
            attrs = try fileManager.attributesOfItem(atPath: sourceURL.path)
        } catch {
            throw SecurityScopedBookmarkError.ioFailed(error.localizedDescription)
        }
        let size = (attrs[.size] as? NSNumber)?.int64Value ?? 0
        if size > Self.maxMapLocalFileBytes {
            throw SecurityScopedBookmarkError.fileTooLarge(bytes: size, maxBytes: Self.maxMapLocalFileBytes)
        }

        let safeID = sanitizePathComponent(ruleID)
        let rawName = sourceURL.lastPathComponent.isEmpty ? "payload.bin" : sourceURL.lastPathComponent
        let safeName = sanitizePathComponent(rawName)
        let ruleDir = AppGroupStorage.mapLocalStagedDirectory(root: rootURL, fileManager: fileManager)
            .appendingPathComponent(safeID, isDirectory: true)
        do {
            try fileManager.createDirectory(
                at: ruleDir,
                withIntermediateDirectories: true,
                attributes: [.posixPermissions: 0o700]
            )
            let destURL = ruleDir.appendingPathComponent(safeName)
            let bytes = try Data(contentsOf: sourceURL, options: [.mappedIfSafe])
            try bytes.write(to: destURL, options: .atomic)
            try fileManager.setAttributes([.posixPermissions: 0o600], ofItemAtPath: destURL.path)
            return "map_local_staged/\(safeID)/\(safeName)"
        } catch let err as SecurityScopedBookmarkError {
            throw err
        } catch {
            throw SecurityScopedBookmarkError.ioFailed(error.localizedDescription)
        }
    }

    private func loadRecordsUnlocked() -> [String: MapLocalBookmarkRecord] {
        let url = AppGroupStorage.mapLocalBookmarksURL(root: rootURL, fileManager: fileManager)
        guard let data = try? Data(contentsOf: url),
              let map = try? decoder.decode([String: MapLocalBookmarkRecord].self, from: data) else {
            return [:]
        }
        return map
    }

    private func saveRecordsUnlocked(_ map: [String: MapLocalBookmarkRecord]) throws {
        let url = AppGroupStorage.mapLocalBookmarksURL(root: rootURL, fileManager: fileManager)
        do {
            let data = try encoder.encode(map)
            try data.write(to: url, options: .atomic)
            try fileManager.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
        } catch {
            throw SecurityScopedBookmarkError.ioFailed(error.localizedDescription)
        }
    }

    private func sanitizePathComponent(_ raw: String) -> String {
        let allowed = CharacterSet.alphanumerics.union(CharacterSet(charactersIn: "._-"))
        let cleaned = raw.unicodeScalars.map { allowed.contains($0) ? Character($0) : "_" }
        let s = String(cleaned).trimmingCharacters(in: CharacterSet(charactersIn: "."))
        return s.isEmpty ? "item" : s
    }
}
