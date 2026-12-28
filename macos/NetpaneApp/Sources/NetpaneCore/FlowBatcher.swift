import Foundation

/// Coalesces high-frequency flow updates into 30-50ms batches before crossing to `@MainActor`
/// so 1,000+ req/s capture bursts never flood SwiftUI/AppKit layout.
public actor FlowBatcher {
    private var pendingByID: [UInt64: FlowRowDTO] = [:]
    private let maxCapacity: Int

    public init(maxCapacity: Int = 10_000) {
        self.maxCapacity = maxCapacity
    }

    public func enqueue(_ rows: [FlowRowDTO]) {
        for row in rows {
            pendingByID[row.id] = row
        }
    }

    public func drainSorted() -> [FlowRowDTO] {
        guard !pendingByID.isEmpty else { return [] }
        let drained = pendingByID.values.sorted { $0.id > $1.id }
        pendingByID.removeAll(keepingCapacity: true)
        return drained
    }

    public func merge(existing: [FlowRowDTO], updates: [FlowRowDTO]) -> [FlowRowDTO] {
        guard !updates.isEmpty else { return existing }
        var map: [UInt64: FlowRowDTO] = Dictionary(uniqueKeysWithValues: existing.map { ($0.id, $0) })
        for row in updates {
            map[row.id] = row
        }
        let sorted = map.values.sorted { $0.id > $1.id }
        if sorted.count > maxCapacity {
            return Array(sorted.prefix(maxCapacity))
        }
        return sorted
    }
}
