import NetpaneCore
import ServiceManagement
import SwiftUI

/// Native 3-Tab Settings Window (`⌘,`): General, TLS & Root CA, App Radar.
struct SettingsView: View {
    @ObservedObject var state: AppState
    @ObservedObject var windowCoordinator: WindowCoordinator
    @State private var launchAtLogin: Bool = SMAppService.mainApp.status == .enabled
    @State private var loginHint: String?

    @State private var selectedTab: Int = 0

    var body: some View {
        VStack(spacing: 12) {
            Picker("", selection: $selectedTab) {
                Label("General", systemImage: "gearshape").tag(0)
                Label("TLS & Root CA", systemImage: "lock.shield").tag(1)
                Label("App Radar", systemImage: "waveform.path.ecg").tag(2)
            }
            .labelsHidden()
            .pickerStyle(.segmented)
            .padding(.horizontal, 18)
            .padding(.top, 14)

            Divider()
                .background(NetpaneTheme.subtleDivider)

            Group {
                switch selectedTab {
                case 0: generalTab
                case 1: tlsTab
                default: appRadarTab
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .top)
        }
        .frame(width: 520, height: 440)
        .background(NetpaneTheme.inspectorSurface)
        .background(WindowAccessor { win in
            windowCoordinator.registerWindow(win)
        })
        .preferredColorScheme(.dark)
    }

    private var generalTab: some View {
        Form {
            Section("Proxy Listener") {
                LabeledContent("Local HTTP/HTTPS Port") {
                    Text(":\(String(state.proxyPort))")
                        .font(.system(.body, design: .monospaced))
                        .foregroundStyle(NetpaneTheme.emeraldText)
                }
                LabeledContent("Watchdog Status") {
                    Text(state.watchdogActive ? "Active (crash-safe rollback)" : "Standby")
                        .foregroundStyle(state.watchdogActive ? NetpaneTheme.emeraldText : NetpaneTheme.textSecondary)
                }
            }

            Section("Menu Bar Display") {
                HStack {
                    Text("Show active profile latency (ms)")
                    Spacer()
                    NetpaneSwitch(isOn: $state.showLatencyInMenuBar, label: "Show active profile latency", compact: true)
                }
                HStack {
                    Text("Show live ↑/↓ speed when App Radar is enabled")
                    Spacer()
                    NetpaneSwitch(isOn: $state.showSpeedInMenuBar, label: "Show live speed in menu bar", compact: true)
                }
            }

            Section("Startup") {
                HStack {
                    Text("Launch at Login")
                    Spacer()
                    NetpaneSwitch(isOn: Binding(
                        get: { launchAtLogin },
                        set: { enabled in
                            do {
                                if enabled {
                                    try SMAppService.mainApp.register()
                                } else {
                                    try SMAppService.mainApp.unregister()
                                }
                                launchAtLogin = SMAppService.mainApp.status == .enabled
                                loginHint = nil
                            } catch {
                                launchAtLogin = SMAppService.mainApp.status == .enabled
                                loginHint = "Move Netpane.app to /Applications to enable Launch at Login."
                            }
                        }
                    ), label: "Launch at Login", compact: true)
                }
                if let hint = loginHint {
                    Text(hint)
                        .font(.caption)
                        .foregroundStyle(NetpaneTheme.amberText)
                }
            }
        }
        .formStyle(.grouped)
        .scrollContentBackground(.hidden)
    }

    private var tlsTab: some View {
        Form {
            Section("Root Certificate Authority") {
                if let ca = state.certStatus {
                    LabeledContent("Common Name", value: ca.common_name)
                    LabeledContent("Keychain Trust") {
                        Text(ca.trusted ? "Trusted ✓" : "Not Trusted")
                            .fontWeight(.semibold)
                            .foregroundStyle(ca.trusted ? NetpaneTheme.emeraldText : NetpaneTheme.amberText)
                    }
                    LabeledContent("SHA-256") {
                        Text(ca.fingerprint_sha256.prefix(24) + "…")
                            .font(.system(.caption, design: .monospaced))
                            .textSelection(.enabled)
                    }
                }
                HStack {
                    Button("Trust Root CA in Keychain") {
                        state.installRootCA()
                    }
                    Button("Refresh Status") {
                        state.refreshCertStatus()
                    }
                }
                if let msg = state.menuBarStatusMessage {
                    Text(msg)
                        .font(.caption)
                        .foregroundStyle(NetpaneTheme.textSecondary)
                }
            }

            Section("Interception") {
                Toggle("HTTPS MITM Interception", isOn: Binding(
                    get: { state.sslProxyingEnabled },
                    set: { _ in state.toggleSslProxying() }
                ))
                Toggle("Honor built-in OS certificate-pinned bypass list", isOn: Binding(
                    get: { state.honorSystemBypass },
                    set: { state.setHonorSystemBypass($0) }
                ))
            }
        }
        .formStyle(.grouped)
        .scrollContentBackground(.hidden)
    }

    private var appRadarTab: some View {
        Form {
            Section("Per-App Network Monitor (Optional)") {
                Toggle("Enable App Radar (accept-time PID attribution)", isOn: Binding(
                    get: { state.appRadarEnabled },
                    set: { state.toggleAppRadar($0) }
                ))
                Text("When turned OFF, Netpane performs zero libproc syscalls, runs zero background timers, and adds 0% CPU overhead.")
                    .font(.caption)
                    .foregroundStyle(NetpaneTheme.textSecondary)
            }
        }
        .formStyle(.grouped)
        .scrollContentBackground(.hidden)
    }
}
