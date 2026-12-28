import AppKit
import SwiftUI

/// Native AppKit `NSTextView` monospaced JSON/body editor with:
/// - Full native `UndoManager` (`⌘Z` / `⇧⌘Z`) and standard `⌘C`/`⌘V`/`⌘A`
/// - Disabled smart quotes, smart dashes, autocorrect, and text replacement (zero JSON corruption!)
/// - Guarded `updateNSView` so SwiftUI state refreshes never wipe cursor or undo stack
struct MapResponseCodeEditor: NSViewRepresentable {
    @Binding var text: String
    var isEditable: Bool = true
    var accessibilityTitle: String = "Response body JSON editor"

    func makeCoordinator() -> Coordinator {
        Coordinator(self)
    }

    func makeNSView(context: Context) -> NSScrollView {
        let scroll = NSScrollView()
        scroll.hasVerticalScroller = true
        scroll.hasHorizontalScroller = false
        scroll.autohidesScrollers = true
        scroll.drawsBackground = true
        scroll.backgroundColor = NSColor(calibratedRed: 0.031, green: 0.047, blue: 0.086, alpha: 1.0) // #080C16
        scroll.borderType = .noBorder

        let textView = NSTextView()
        textView.delegate = context.coordinator
        textView.isEditable = isEditable
        textView.isSelectable = true
        textView.isRichText = false
        textView.allowsUndo = true
        textView.usesFindBar = true
        textView.isAutomaticQuoteSubstitutionEnabled = false
        textView.isAutomaticDashSubstitutionEnabled = false
        textView.isAutomaticTextReplacementEnabled = false
        textView.isAutomaticSpellingCorrectionEnabled = false
        textView.isContinuousSpellCheckingEnabled = false
        textView.isGrammarCheckingEnabled = false
        textView.isAutomaticLinkDetectionEnabled = false
        textView.backgroundColor = NSColor(calibratedRed: 0.031, green: 0.047, blue: 0.086, alpha: 1.0)
        textView.insertionPointColor = NSColor(calibratedRed: 0.45, green: 0.78, blue: 1.0, alpha: 1.0)
        textView.textColor = NSColor(calibratedRed: 0.90, green: 0.95, blue: 1.0, alpha: 1.0)
        textView.font = NSFont.monospacedSystemFont(ofSize: 11.5, weight: .regular)
        textView.textContainerInset = NSSize(width: 10, height: 10)
        textView.minSize = NSSize(width: 0, height: 180)
        textView.isVerticallyResizable = true
        textView.isHorizontallyResizable = false
        textView.autoresizingMask = [.width]
        textView.textContainer?.widthTracksTextView = true
        textView.setAccessibilityLabel(accessibilityTitle)
        textView.string = text

        scroll.documentView = textView
        context.coordinator.textView = textView
        return scroll
    }

    func updateNSView(_ scroll: NSScrollView, context: Context) {
        context.coordinator.parent = self
        guard let textView = context.coordinator.textView else { return }
        textView.isEditable = isEditable
        // CRITICAL (P0-5): Only update `string` when externally changed so UndoManager & cursor survive!
        if textView.string != text {
            let selected = textView.selectedRanges
            textView.string = text
            let maxLen = (text as NSString).length
            let clamped = selected.compactMap { val -> NSValue? in
                let r = val.rangeValue
                guard r.location <= maxLen else { return nil }
                return NSValue(range: NSRange(location: r.location, length: min(r.length, maxLen - r.location)))
            }
            if !clamped.isEmpty {
                textView.selectedRanges = clamped
            }
        }
    }

    @MainActor
    final class Coordinator: NSObject, NSTextViewDelegate {
        var parent: MapResponseCodeEditor
        weak var textView: NSTextView?

        init(_ parent: MapResponseCodeEditor) {
            self.parent = parent
        }

        func textDidChange(_ notification: Notification) {
            guard let tv = textView else { return }
            if parent.text != tv.string {
                parent.text = tv.string
            }
        }
    }
}
