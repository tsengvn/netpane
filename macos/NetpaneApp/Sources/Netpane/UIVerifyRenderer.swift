#if DEBUG || NETPANE_UI_VERIFY
import AppKit
import Foundation
import NetpaneCore
import SwiftUI

@MainActor
enum UIVerifyRenderer {
    static func run(outputDir: String) -> Int32 {
        let app = NSApplication.shared
        app.setActivationPolicy(.prohibited)
        app.appearance = NSAppearance(named: .darkAqua)

        let outURL = URL(fileURLWithPath: outputDir, isDirectory: true)
        do {
            try FileManager.default.createDirectory(at: outURL, withIntermediateDirectories: true)
        } catch {
            fputs("Failed to create screenshot directory: \(error)\n", stderr)
            return 1
        }

        let tmpVaultDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("netpane-uiverify-\(UUID().uuidString)", isDirectory: true)
        let vault = ProfileVault(
            metadataURL: tmpVaultDir.appendingPathComponent("profiles.json"),
            secretStore: InMemorySecretStore()
        )
        let state = AppState(vault: vault)
        state.seedForUIVerification()
        let coordinator = WindowCoordinator()

        let popover = MenuBarPopoverView(state: state, windowCoordinator: coordinator, onQuit: {})
        render(view: popover, size: NSSize(width: 424, height: 534), to: outURL.appendingPathComponent("01_menubar_popover.png"))

        let studio = SplitStudioView(state: state, windowCoordinator: coordinator)
        render(view: studio, size: NSSize(width: 1240, height: 690), to: outURL.appendingPathComponent("02_split_studio.png"))

        let addSheet = AddProxySheetView(state: state, prefillDemo: true)
        render(view: addSheet, size: NSSize(width: 600, height: 472), to: outURL.appendingPathComponent("03_add_test_proxy_sheet.png"))

        let settings = SettingsView(state: state, windowCoordinator: coordinator)
        render(view: settings, size: NSSize(width: 520, height: 480), to: outURL.appendingPathComponent("04_settings_window.png"))

        let masState = AppState(vault: vault, distributionMode: .mas)
        masState.seedForUIVerification(masUntrustedCA: true)
        let masTrustSheet = SettingsView(
            state: masState,
            windowCoordinator: coordinator,
            initialTab: 1,
            distributionMode: .mas
        )
        render(view: masTrustSheet, size: NSSize(width: 520, height: 480), to: outURL.appendingPathComponent("05_mas_ca_trust_sheet.png"))

        try? FileManager.default.removeItem(at: tmpVaultDir)
        print("Rendered 5 Retina 2x UI verification screenshots to \(outURL.path)")
        return 0
    }

    private static func render<V: View>(view: V, size: NSSize, to url: URL) {
        let hosting = NSHostingView(rootView: view)
        hosting.appearance = NSAppearance(named: .darkAqua)
        hosting.frame = NSRect(origin: .zero, size: size)

        let window = NSWindow(
            contentRect: NSRect(origin: .zero, size: size),
            styleMask: [.borderless],
            backing: .buffered,
            defer: false
        )
        window.appearance = NSAppearance(named: .darkAqua)
        window.backgroundColor = NSColor(calibratedRed: 0.04, green: 0.06, blue: 0.12, alpha: 1.0)
        window.contentView = hosting
        window.displayIfNeeded()
        hosting.layoutSubtreeIfNeeded()

        // Pump run loop briefly so NSTableView/NSTextView NSViewRepresentables finish populating.
        RunLoop.main.run(until: Date().addingTimeInterval(0.08))
        window.displayIfNeeded()
        hosting.layoutSubtreeIfNeeded()

        let scale: CGFloat = 2.0
        let pixelW = Int(size.width * scale)
        let pixelH = Int(size.height * scale)

        guard let rep = NSBitmapImageRep(
            bitmapDataPlanes: nil,
            pixelsWide: pixelW,
            pixelsHigh: pixelH,
            bitsPerSample: 8,
            samplesPerPixel: 4,
            hasAlpha: true,
            isPlanar: false,
            colorSpaceName: .calibratedRGB,
            bytesPerRow: 0,
            bitsPerPixel: 0
        ) else {
            fputs("Failed to allocate bitmap for \(url.lastPathComponent)\n", stderr)
            return
        }
        rep.size = size
        hosting.cacheDisplay(in: hosting.bounds, to: rep)

        guard let png = rep.representation(using: .png, properties: [:]) else {
            fputs("Failed to encode PNG for \(url.lastPathComponent)\n", stderr)
            return
        }
        do {
            try png.write(to: url, options: .atomic)
            print("  ✓ \(url.lastPathComponent) (\(pixelW)x\(pixelH))")
        } catch {
            fputs("Failed to write \(url.lastPathComponent): \(error)\n", stderr)
        }
    }
}
#endif
