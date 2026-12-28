import AppKit
import NetpaneCore
import SwiftUI

/// High-frequency virtualized AppKit `NSTableView` strictly on a SOLID opaque surface (#0D1322)
/// matching `hybrid-02-split-studio.png` and `macos-app-design` (zero glass on data tables!).
struct FlowTableView: NSViewRepresentable {
    let flows: [FlowRowDTO]
    @Binding var selectedFlowID: UInt64?
    var onSelect: (UInt64) -> Void

    func makeCoordinator() -> Coordinator {
        Coordinator(self)
    }

    func makeNSView(context: Context) -> NSScrollView {
        let scroll = NSScrollView()
        scroll.hasVerticalScroller = true
        scroll.hasHorizontalScroller = false
        scroll.autohidesScrollers = true
        scroll.drawsBackground = true
        scroll.backgroundColor = NSColor(calibratedRed: 0.051, green: 0.075, blue: 0.133, alpha: 1.0) // #0D1322

        let table = NSTableView()
        table.style = .plain
        table.backgroundColor = NSColor(calibratedRed: 0.051, green: 0.075, blue: 0.133, alpha: 1.0)
        table.usesAlternatingRowBackgroundColors = false
        table.rowHeight = 36
        table.intercellSpacing = NSSize(width: 8, height: 0)
        table.selectionHighlightStyle = .regular
        table.allowsEmptySelection = true
        table.columnAutoresizingStyle = .lastColumnOnlyAutoresizingStyle
        table.headerView = nil
        table.delegate = context.coordinator
        table.dataSource = context.coordinator
        table.setAccessibilityLabel("Captured Network Flows")

        let methodCol = NSTableColumn(identifier: NSUserInterfaceItemIdentifier("method"))
        methodCol.width = 56
        methodCol.minWidth = 52
        methodCol.maxWidth = 64

        let statusCol = NSTableColumn(identifier: NSUserInterfaceItemIdentifier("status"))
        statusCol.width = 72
        statusCol.minWidth = 66
        statusCol.maxWidth = 84

        let endpointCol = NSTableColumn(identifier: NSUserInterfaceItemIdentifier("endpoint"))
        endpointCol.width = 360
        endpointCol.minWidth = 180
        endpointCol.resizingMask = .autoresizingMask

        let timeCol = NSTableColumn(identifier: NSUserInterfaceItemIdentifier("time"))
        timeCol.width = 68
        timeCol.minWidth = 58
        timeCol.maxWidth = 88

        table.addTableColumn(methodCol)
        table.addTableColumn(statusCol)
        table.addTableColumn(endpointCol)
        table.addTableColumn(timeCol)

        scroll.documentView = table
        context.coordinator.tableView = table
        return scroll
    }

    func updateNSView(_ scroll: NSScrollView, context: Context) {
        context.coordinator.parent = self
        guard let table = context.coordinator.tableView else { return }
        if context.coordinator.flows != flows {
            context.coordinator.flows = flows
            table.reloadData()
        }

        if let selID = selectedFlowID,
           let rowIdx = flows.firstIndex(where: { $0.id == selID }) {
            if table.selectedRow != rowIdx {
                context.coordinator.suppressSelectionCallback = true
                table.selectRowIndexes(IndexSet(integer: rowIdx), byExtendingSelection: false)
                context.coordinator.suppressSelectionCallback = false
            }
        } else if table.selectedRow != -1 {
            context.coordinator.suppressSelectionCallback = true
            table.deselectAll(nil)
            context.coordinator.suppressSelectionCallback = false
        }
    }

    @MainActor
    final class Coordinator: NSObject, NSTableViewDataSource, NSTableViewDelegate {
        var parent: FlowTableView
        var flows: [FlowRowDTO] = []
        weak var tableView: NSTableView?
        var suppressSelectionCallback = false

        init(_ parent: FlowTableView) {
            self.parent = parent
            self.flows = parent.flows
        }

        func numberOfRows(in tableView: NSTableView) -> Int {
            flows.count
        }

        func tableView(_ tableView: NSTableView, rowViewForRow row: Int) -> NSTableRowView? {
            let rv = FlowRowView()
            rv.isSelectedRow = row < flows.count && flows[row].id == parent.selectedFlowID
            return rv
        }

        func tableView(_ tableView: NSTableView, viewFor tableColumn: NSTableColumn?, row: Int) -> NSView? {
            guard row < flows.count, let colID = tableColumn?.identifier.rawValue else { return nil }
            let flow = flows[row]

            switch colID {
            case "method":
                let label = NSTextField(labelWithString: flow.displayMethod)
                label.font = NSFont.monospacedSystemFont(ofSize: 11, weight: .bold)
                switch flow.displayMethod {
                case "GET": label.textColor = NSColor(calibratedRed: 0.431, green: 0.906, blue: 0.718, alpha: 1.0)
                case "POST", "PUT", "PATCH": label.textColor = NSColor(calibratedRed: 0.576, green: 0.773, blue: 0.992, alpha: 1.0)
                case "WSS", "SSE": label.textColor = NSColor(calibratedRed: 0.867, green: 0.839, blue: 0.996, alpha: 1.0)
                case "DELETE": label.textColor = NSColor(calibratedRed: 0.988, green: 0.647, blue: 0.647, alpha: 1.0)
                default: label.textColor = .lightGray
                }
                return wrapCentered(label)

            case "status":
                return makeStatusPill(for: flow)

            case "endpoint":
                let attr = NSMutableAttributedString()
                let hostAttrs: [NSAttributedString.Key: Any] = [
                    .font: NSFont.systemFont(ofSize: 12.5, weight: .semibold),
                    .foregroundColor: NSColor(calibratedRed: 0.945, green: 0.961, blue: 0.976, alpha: 1.0),
                ]
                let pathAttrs: [NSAttributedString.Key: Any] = [
                    .font: NSFont.monospacedSystemFont(ofSize: 11.5, weight: .regular),
                    .foregroundColor: NSColor(calibratedRed: 0.62, green: 0.69, blue: 0.79, alpha: 1.0),
                ]
                attr.append(NSAttributedString(string: flow.host, attributes: hostAttrs))
                let suffix: String
                if flow.stream_kind == "websocket" && flow.stream_frame_count > 0 {
                    suffix = "\(flow.path) (\(flow.stream_frame_count) frames)"
                } else {
                    suffix = flow.path
                }
                attr.append(NSAttributedString(string: suffix, attributes: pathAttrs))
                let label = NSTextField(labelWithAttributedString: attr)
                label.lineBreakMode = .byTruncatingTail
                label.setAccessibilityLabel("\(flow.displayMethod) \(flow.status_code ?? 0) \(flow.host)\(flow.path)")
                return wrapCentered(label)

            case "time":
                let label = NSTextField(labelWithString: flow.displayTime)
                label.font = NSFont.monospacedDigitSystemFont(ofSize: 11.5, weight: flow.displayTime == "LIVE" ? .semibold : .regular)
                label.alignment = .right
                label.textColor = flow.displayTime == "LIVE"
                    ? NSColor(calibratedRed: 0.867, green: 0.839, blue: 0.996, alpha: 1.0)
                    : NSColor(calibratedRed: 0.580, green: 0.639, blue: 0.722, alpha: 1.0)
                return wrapCentered(label)

            default:
                return nil
            }
        }

        func tableViewSelectionDidChange(_ notification: Notification) {
            guard !suppressSelectionCallback, let table = tableView else { return }
            let row = table.selectedRow
            if row >= 0 && row < flows.count {
                let id = flows[row].id
                parent.selectedFlowID = id
                parent.onSelect(id)
            }
        }

        private func wrapCentered(_ view: NSView) -> NSView {
            let container = NSView()
            view.translatesAutoresizingMaskIntoConstraints = false
            container.addSubview(view)
            NSLayoutConstraint.activate([
                view.leadingAnchor.constraint(equalTo: container.leadingAnchor, constant: 4),
                view.trailingAnchor.constraint(equalTo: container.trailingAnchor, constant: -4),
                view.centerYAnchor.constraint(equalTo: container.centerYAnchor),
            ])
            return container
        }

        private func makeStatusPill(for flow: FlowRowDTO) -> NSView {
            let code = flow.status_code ?? 0
            let text: String
            let fg: NSColor
            let bg: NSColor?
            let border: NSColor?

            if flow.isMapped {
                text = "⇄ \(code)"
                fg = NSColor(calibratedRed: 0.992, green: 0.902, blue: 0.541, alpha: 1.0)
                bg = NSColor(calibratedRed: 0.961, green: 0.620, blue: 0.043, alpha: 0.22)
                border = NSColor(calibratedRed: 0.961, green: 0.620, blue: 0.043, alpha: 0.55)
            } else if flow.isStream || code == 101 {
                text = "⚡ \(code == 0 ? 101 : code)"
                fg = NSColor(calibratedRed: 0.867, green: 0.839, blue: 0.996, alpha: 1.0)
                bg = nil
                border = nil
            } else if code >= 400 {
                text = "✗ \(code)"
                fg = NSColor(calibratedRed: 0.988, green: 0.647, blue: 0.647, alpha: 1.0)
                bg = NSColor(calibratedRed: 0.937, green: 0.267, blue: 0.267, alpha: 0.16)
                border = NSColor(calibratedRed: 0.937, green: 0.267, blue: 0.267, alpha: 0.45)
            } else if code > 0 {
                text = "✓ \(code)"
                fg = NSColor(calibratedRed: 0.431, green: 0.906, blue: 0.718, alpha: 1.0)
                bg = nil
                border = nil
            } else {
                text = "…"
                fg = .lightGray
                bg = nil
                border = nil
            }

            let container = NSView()
            let pill = NSView()
            pill.wantsLayer = true
            pill.layer?.cornerRadius = 5
            pill.layer?.backgroundColor = (bg ?? .clear).cgColor
            if let border {
                pill.layer?.borderWidth = 1
                pill.layer?.borderColor = border.cgColor
            }
            pill.translatesAutoresizingMaskIntoConstraints = false

            let label = NSTextField(labelWithString: text)
            label.font = NSFont.monospacedDigitSystemFont(ofSize: 11, weight: .bold)
            label.textColor = fg
            label.translatesAutoresizingMaskIntoConstraints = false

            pill.addSubview(label)
            container.addSubview(pill)
            NSLayoutConstraint.activate([
                pill.leadingAnchor.constraint(equalTo: container.leadingAnchor, constant: 2),
                pill.centerYAnchor.constraint(equalTo: container.centerYAnchor),
                label.leadingAnchor.constraint(equalTo: pill.leadingAnchor, constant: 6),
                label.trailingAnchor.constraint(equalTo: pill.trailingAnchor, constant: -6),
                label.topAnchor.constraint(equalTo: pill.topAnchor, constant: 2),
                label.bottomAnchor.constraint(equalTo: pill.bottomAnchor, constant: -2),
            ])
            return container
        }
    }

    final class FlowRowView: NSTableRowView {
        var isSelectedRow = false

        override func drawSelection(in dirtyRect: NSRect) {
            let color = NSColor(calibratedRed: 0.145, green: 0.30, blue: 0.62, alpha: 0.42)
            color.setFill()
            let path = NSBezierPath(rect: bounds)
            path.fill()
        }

        override func drawBackground(in dirtyRect: NSRect) {
            NSColor(calibratedRed: 0.051, green: 0.075, blue: 0.133, alpha: 1.0).setFill()
            bounds.fill()
            // Subtle horizontal hairline divider
            NSColor(white: 1.0, alpha: 0.06).setFill()
            NSRect(x: 0, y: bounds.height - 1, width: bounds.width, height: 1).fill()
        }
    }
}
