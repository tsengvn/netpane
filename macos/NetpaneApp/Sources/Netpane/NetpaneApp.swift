import AppKit
import NetpaneCore
import SwiftUI

@MainActor
final class NetpaneAppDelegate: NSObject, NSApplicationDelegate {
    var onTerminate: (() -> Void)?

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        false
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApp.setActivationPolicy(.accessory)
        NSApp.appearance = NSAppearance(named: .darkAqua)
    }

    func applicationWillTerminate(_ notification: Notification) {
        onTerminate?()
    }
}

struct NetpaneApp: App {
    @NSApplicationDelegateAdaptor(NetpaneAppDelegate.self) private var appDelegate
    @StateObject private var state = AppState()
    @StateObject private var windowCoordinator = WindowCoordinator()
    @Environment(\.openWindow) private var openWindow
    @Environment(\.openSettings) private var openSettings

    init() {
        // Boot happens in .task / menu bar appearance so SwiftUI environment is ready.
    }

    var body: some Scene {
        MenuBarExtra {
            MenuBarPopoverView(
                state: state,
                windowCoordinator: windowCoordinator,
                onQuit: {
                    state.shutdown()
                    NSApp.terminate(nil)
                }
            )
            .onAppear {
                wireLifecycleIfNeeded()
            }
        } label: {
            menuBarLabel
                .onAppear {
                    wireLifecycleIfNeeded()
                }
        }
        .menuBarExtraStyle(.window)

        Window("Netpane Studio", id: "split-studio") {
            SplitStudioView(state: state, windowCoordinator: windowCoordinator)
                .onAppear {
                    wireLifecycleIfNeeded()
                }
        }
        .windowStyle(.titleBar)
        .defaultSize(width: 1180, height: 700)
        .commands {
            NetpaneCommands(state: state, windowCoordinator: windowCoordinator)
        }

        Settings {
            SettingsView(state: state, windowCoordinator: windowCoordinator)
        }
    }

    @ViewBuilder
    private var menuBarLabel: some View {
        HStack(spacing: 5) {
            if let prism = NetpaneAssets.menuBarPrismImage() {
                Image(nsImage: prism)
                    .renderingMode(.template)
            } else {
                Image(systemName: "prism")
            }
            if let active = state.activeProfile {
                let lat = state.showLatencyInMenuBar ? active.lastLatencyMs.map { " · \($0)ms" } ?? "" : ""
                let mockBadge = state.mapRulesEnabled && state.activeMapRuleCount > 0 ? " · ⇄\(state.activeMapRuleCount)" : ""
                Text("\(active.name)\(lat)\(mockBadge)")
                    .font(.system(size: 12, weight: .semibold))
            } else if state.mapRulesEnabled && state.activeMapRuleCount > 0 {
                Text("⇄\(state.activeMapRuleCount)")
                    .font(.system(size: 12, weight: .semibold))
            }
            if state.appRadarEnabled && state.showSpeedInMenuBar {
                Text("↑ \(state.totalUploadRateText) · ↓ \(state.totalDownloadRateText)")
                    .font(.system(size: 11, design: .monospaced))
            }
        }
    }

    private func wireLifecycleIfNeeded() {
        windowCoordinator.register(
            openStudio: {
                openWindow(id: "split-studio")
            },
            openSettings: {
                openSettings()
            }
        )
        state.onOpenSettingsRequested = { [weak windowCoordinator] _ in
            windowCoordinator?.openSettingsWindow()
        }
        appDelegate.onTerminate = { [weak state] in
            state?.shutdown()
        }
        if state.proxyPort == 9090 && state.totalFlowCount == 0 && state.statusError == nil {
            let envPort = ProcessInfo.processInfo.environment["NETPANE_PORT"].flatMap(UInt16.init) ?? 9090
            state.bootEngine(listenPort: envPort, startPolling: true)
        }
    }
}

/// Full Mac Citizen menu bar commands.
/// CRITICAL (P0-5): NEVER replace `.undoRedo`, `.pasteboard`, or `.textEditing`!
struct NetpaneCommands: Commands {
    @ObservedObject var state: AppState
    @ObservedObject var windowCoordinator: WindowCoordinator

    var body: some Commands {
        CommandGroup(replacing: .newItem) {
            Button("New Proxy Profile…") {
                state.showAddProxySheet = true
            }
            .keyboardShortcut("n", modifiers: .command)

            Button("Paste Proxy URI…") {
                state.showAddProxySheet = true
            }
            .keyboardShortcut("v", modifiers: [.command, .shift])

            Divider()

            Button("Export HAR…") {
                state.exportHARWithSavePanel()
            }
        }

        CommandGroup(after: .textEditing) {
            Button("Find / Filter Flows…") {
                state.searchFieldFocusNonce += 1
            }
            .keyboardShortcut("f", modifiers: .command)
        }

        CommandMenu("Capture") {
            Button(state.capturePaused ? "Resume Capture" : "Pause Capture") {
                state.toggleCapturePaused()
            }
            .keyboardShortcut("r", modifiers: .command)

            Button("Clear Flows") {
                state.clearFlows()
            }
            .keyboardShortcut("k", modifiers: .command)

            Divider()

            Toggle("HTTPS MITM Sniff", isOn: Binding(
                get: { state.sslProxyingEnabled },
                set: { _ in state.toggleSslProxying() }
            ))
        }

        CommandMenu("Proxy") {
            Toggle("System Proxy Enabled", isOn: Binding(
                get: { state.systemProxyEnabled },
                set: { state.toggleSystemProxy($0) }
            ))

            Button("Test Active Proxy") {
                if let active = state.activeProfile {
                    state.testProfile(active)
                }
            }
            .keyboardShortcut("t", modifiers: .command)
            .disabled(state.activeProfile == nil)

            Divider()

            Button("Direct Connection (No Upstream)") {
                state.deactivateProxyToDirect()
            }

            Button("Copy Terminal Proxy Env") {
                state.copyTerminalProxyEnv()
            }
            .keyboardShortcut("e", modifiers: [.shift, .command])

            ForEach(Array(state.profiles.prefix(9).enumerated()), id: \.element.id) { index, profile in
                Button(profile.name) {
                    state.activateProfile(profile)
                }
                .keyboardShortcut(KeyEquivalent(Character("\(index + 1)")), modifiers: [.option, .command])
            }
        }

        CommandMenu("Rules") {
            Button("Map Response from Flow") {
                state.createMapResponseFromSelectedFlow()
            }
            .keyboardShortcut("m", modifiers: .command)

            Button("Save Current Rule") {
                state.saveCurrentMapRule()
            }
            .keyboardShortcut("s", modifiers: .command)

            Divider()

            Toggle("Master Map Rules Enabled", isOn: Binding(
                get: { state.mapRulesEnabled },
                set: { _ in state.toggleMapRulesEnabled() }
            ))
        }

        CommandMenu("View") {
            Button("Open Split Studio") {
                windowCoordinator.openSplitStudio(appState: state)
            }
            .keyboardShortcut("n", modifiers: [.shift, .command])

            Toggle("Show App Radar", isOn: Binding(
                get: { state.appRadarEnabled },
                set: { state.toggleAppRadar($0) }
            ))
        }
    }
}
