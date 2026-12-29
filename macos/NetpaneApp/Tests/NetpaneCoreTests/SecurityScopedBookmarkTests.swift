import Foundation
import NetpaneCore
import XCTest

final class SecurityScopedBookmarkTests: XCTestCase {
    private var tempRoot: URL!
    private var sourceDir: URL!

    override func setUpWithError() throws {
        let base = FileManager.default.temporaryDirectory
            .appendingPathComponent("netpane-bookmark-tests-\(UUID().uuidString)", isDirectory: true)
        tempRoot = base.appendingPathComponent("app-group", isDirectory: true)
        sourceDir = base.appendingPathComponent("user-files", isDirectory: true)
        try FileManager.default.createDirectory(at: tempRoot, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: sourceDir, withIntermediateDirectories: true)
    }

    override func tearDownWithError() throws {
        if let parent = tempRoot?.deletingLastPathComponent() {
            try? FileManager.default.removeItem(at: parent)
        }
    }

    func testRegisterResolveSyncAndDelete() throws {
        let store = SecurityScopedBookmarkStore(rootURL: tempRoot)
        let sourceFile = sourceDir.appendingPathComponent("mock-config.json")
        let initial = Data(#"{"version":1,"ok":true}"#.utf8)
        try initial.write(to: sourceFile, options: .atomic)

        let record = try store.registerFile(url: sourceFile, forRuleID: "rule-cfg-1")
        XCTAssertTrue(record.stagedRelativePath.hasSuffix("/mock-config.json"))
        let stagedURL = store.stagedFileURL(for: record)
        XCTAssertEqual(try Data(contentsOf: stagedURL), initial)

        // Mutate source file and confirm resolveAndSync refreshes staged copy.
        let updated = Data(#"{"version":2,"ok":true}"#.utf8)
        try updated.write(to: sourceFile, options: .atomic)
        let synced = try store.resolveAndSync(ruleID: "rule-cfg-1")
        XCTAssertEqual(try Data(contentsOf: store.stagedFileURL(for: synced)), updated)

        // Deleting rule cleans up bookmark record and staged directory.
        store.deleteRule(ruleID: "rule-cfg-1")
        XCTAssertNil(store.record(forRuleID: "rule-cfg-1"))
        XCTAssertFalse(FileManager.default.fileExists(atPath: stagedURL.path))
    }

    func testRejectsOversizedFileAbove64MiB() throws {
        let store = SecurityScopedBookmarkStore(rootURL: tempRoot)
        let bigFile = sourceDir.appendingPathComponent("too-big.bin")
        FileManager.default.createFile(atPath: bigFile.path, contents: nil)
        let handle = try FileHandle(forWritingTo: bigFile)
        try handle.truncate(atOffset: UInt64(SecurityScopedBookmarkStore.maxMapLocalFileBytes) + 1)
        try handle.close()

        XCTAssertThrowsError(try store.registerFile(url: bigFile, forRuleID: "rule-big")) { error in
            guard case SecurityScopedBookmarkError.fileTooLarge = error else {
                XCTFail("Expected fileTooLarge error, got \(error)")
                return
            }
        }
    }
}
