import AppKit
import SwiftUI

enum NetpaneTheme {
    // Strictly solid content surfaces (ZERO Liquid Glass on flow tables, inspectors, or editors!)
    static let contentSurface = Color(nsColor: NSColor(calibratedRed: 0.051, green: 0.075, blue: 0.133, alpha: 1.0)) // #0D1322
    static let contentHeader = Color(nsColor: NSColor(calibratedRed: 0.067, green: 0.094, blue: 0.161, alpha: 1.0))  // #111829
    static let inspectorSurface = Color(nsColor: NSColor(calibratedRed: 0.067, green: 0.094, blue: 0.161, alpha: 1.0)) // #111829
    static let editorSurface = Color(nsColor: NSColor(calibratedRed: 0.031, green: 0.047, blue: 0.086, alpha: 1.0))    // #080C16

    static let solidChromeFallback = Color(nsColor: NSColor(calibratedRed: 0.102, green: 0.133, blue: 0.212, alpha: 1.0)) // #1A2236
    static let cardFill = Color.white.opacity(0.055)
    static let cardBorder = Color.white.opacity(0.11)
    static let subtleDivider = Color.white.opacity(0.08)

    static let sapphire = Color(nsColor: NSColor(calibratedRed: 0.145, green: 0.388, blue: 0.922, alpha: 1.0))      // #2563EB
    static let sapphireBright = Color(nsColor: NSColor(calibratedRed: 0.231, green: 0.510, blue: 0.965, alpha: 1.0)) // #3B82F6
    static let emerald = Color(nsColor: NSColor(calibratedRed: 0.063, green: 0.725, blue: 0.506, alpha: 1.0))       // #10B981
    static let emeraldText = Color(nsColor: NSColor(calibratedRed: 0.431, green: 0.906, blue: 0.718, alpha: 1.0))   // #6EE7B7
    static let amber = Color(nsColor: NSColor(calibratedRed: 0.961, green: 0.620, blue: 0.043, alpha: 1.0))         // #F59E0B
    static let amberText = Color(nsColor: NSColor(calibratedRed: 0.992, green: 0.902, blue: 0.541, alpha: 1.0))     // #FDE68A
    static let violet = Color(nsColor: NSColor(calibratedRed: 0.545, green: 0.361, blue: 0.965, alpha: 1.0))        // #8B5CF6
    static let violetText = Color(nsColor: NSColor(calibratedRed: 0.867, green: 0.839, blue: 0.996, alpha: 1.0))    // #DDD6FE
    static let crimson = Color(nsColor: NSColor(calibratedRed: 0.937, green: 0.267, blue: 0.267, alpha: 1.0))       // #EF4444
    static let crimsonText = Color(nsColor: NSColor(calibratedRed: 0.988, green: 0.647, blue: 0.647, alpha: 1.0))   // #FCA5A5

    static let textPrimary = Color(nsColor: NSColor(calibratedRed: 0.945, green: 0.961, blue: 0.976, alpha: 1.0))
    static let textSecondary = Color(nsColor: NSColor(calibratedRed: 0.580, green: 0.639, blue: 0.722, alpha: 1.0))
    static let textMuted = Color(nsColor: NSColor(calibratedRed: 0.392, green: 0.455, blue: 0.545, alpha: 1.0))
}

/// Liquid Glass chrome backing ONLY for navigation/toolbar/sidebar/popover layers.
/// Automatically degrades to a high-contrast opaque fill when Reduce Transparency is enabled.
struct GlassChromeBackground: NSViewRepresentable {
    var material: NSVisualEffectView.Material = .hudWindow
    var blendingMode: NSVisualEffectView.BlendingMode = .behindWindow
    var tintColor: NSColor = NSColor(calibratedRed: 0.08, green: 0.12, blue: 0.22, alpha: 0.62)

    func makeNSView(context: Context) -> NSVisualEffectView {
        let view = NSVisualEffectView()
        view.material = material
        view.blendingMode = blendingMode
        view.state = .active
        view.appearance = NSAppearance(named: .darkAqua)
        view.wantsLayer = true
        applyAccessibility(to: view)
        return view
    }

    func updateNSView(_ view: NSVisualEffectView, context: Context) {
        view.material = material
        view.blendingMode = blendingMode
        applyAccessibility(to: view)
    }

    private func applyAccessibility(to view: NSVisualEffectView) {
        if NSWorkspace.shared.accessibilityDisplayShouldReduceTransparency {
            view.state = .inactive
            view.layer?.backgroundColor = NSColor(calibratedRed: 0.102, green: 0.133, blue: 0.212, alpha: 1.0).cgColor
        } else {
            view.state = .active
            view.layer?.backgroundColor = tintColor.cgColor
        }
    }
}

enum NetpaneAssets {
    static func badgeImage() -> NSImage? {
        if let url = Bundle.main.url(forResource: "NetpaneBadge", withExtension: "png"),
           let img = NSImage(contentsOf: url) {
            return img
        }
        let fallback = URL(fileURLWithPath: "Resources/NetpaneBadge.png")
        return NSImage(contentsOf: fallback)
    }

    static func menuBarPrismImage() -> NSImage? {
        if let url = Bundle.main.url(forResource: "MenuBarPrism", withExtension: "png"),
           let img = NSImage(contentsOf: url) {
            img.isTemplate = true
            img.size = NSSize(width: 18, height: 18)
            return img
        }
        let fallback = NSImage(systemSymbolName: "prism", accessibilityDescription: "Netpane")
        fallback?.isTemplate = true
        return fallback
    }
}

/// High-contrast emerald pill switch that stays visibly active even in unfocused popovers/sheets.
struct NetpaneSwitch: View {
    @Binding var isOn: Bool
    var label: String
    var compact: Bool = false

    var body: some View {
        let w: CGFloat = compact ? 30 : 38
        let h: CGFloat = compact ? 17 : 22
        let knob: CGFloat = compact ? 13 : 18
        Button {
            if NSWorkspace.shared.accessibilityDisplayShouldReduceMotion {
                isOn.toggle()
            } else {
                withAnimation(.easeInOut(duration: 0.14)) {
                    isOn.toggle()
                }
            }
        } label: {
            ZStack(alignment: isOn ? .trailing : .leading) {
                Capsule()
                    .fill(isOn ? NetpaneTheme.emerald : Color.white.opacity(0.20))
                    .frame(width: w, height: h)
                Circle()
                    .fill(Color.white)
                    .frame(width: knob, height: knob)
                    .shadow(color: Color.black.opacity(0.25), radius: 1, y: 1)
                    .padding(2)
            }
        }
        .buttonStyle(.plain)
        .accessibilityLabel(label)
        .accessibilityValue(isOn ? "On" : "Off")
        .accessibilityAddTraits(.isButton)
    }
}
