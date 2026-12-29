import AppKit
import NetpaneCore
import ServiceManagement
import SwiftUI

/// Native 3-Tab Settings Window (`⌘,`): General, TLS & Root CA, App Radar.
struct SettingsView: View {
    @ObservedObject var state: AppState
    @ObservedObject var windowCoordinator: WindowCoordinator
    var distributionModeOverride: NetpaneDistributionMode? = nil

    @State private var launchAtLogin: Bool = SMAppService.mainApp.status == .enabled
    @State private var loginHint: String?
    @State private var selectedTab: Int
    @State private var copiedFingerprint: Bool = false

    init(
        state: AppState,
        windowCoordinator: WindowCoordinator,
        initialTab: Int = 0,
        distributionMode: NetpaneDistributionMode? = nil
    ) {
        self.state = state
        self.windowCoordinator = windowCoordinator
        self.distributionModeOverride = distributionMode
        self._selectedTab = State(initialValue: initialTab)
    }

    private var effectiveMode: NetpaneDistributionMode {
        distributionModeOverride ?? state.distributionMode
    }

    private var windowHeight: CGFloat {
        480
    }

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
                case 1: effectiveMode == .mas ? AnyView(masTlsTab) : AnyView(directTlsTab)
                default: appRadarTab
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .top)
        }
        .frame(width: 520, height: windowHeight)
        .background(NetpaneTheme.inspectorSurface)
        .background(WindowAccessor { win in
            windowCoordinator.registerWindow(win)
        })
        .onAppear {
            if let req = state.requestedSettingsTab {
                selectedTab = req
                state.requestedSettingsTab = nil
            }
        }
        .onChange(of: state.requestedSettingsTab) { _, next in
            if let next {
                selectedTab = next
                state.requestedSettingsTab = nil
            }
        }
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
                LabeledContent("Capture Backend") {
                    if effectiveMode == .mas {
                        Text(state.systemProxyEnabled ? "App Proxy Extension (Active)" : "Sandboxed Proxy Ready")
                            .foregroundStyle(state.systemProxyEnabled ? NetpaneTheme.emeraldText : NetpaneTheme.textSecondary)
                    } else {
                        Text(state.watchdogActive ? "Active (crash-safe rollback)" : "Standby")
                            .foregroundStyle(state.watchdogActive ? NetpaneTheme.emeraldText : NetpaneTheme.textSecondary)
                    }
                }
                HStack {
                    Button {
                        state.copyTerminalProxyEnv()
                    } label: {
                        Label("Copy Terminal Proxy Env", systemImage: "terminal")
                    }
                    .accessibilityLabel("Copy Terminal Proxy Env")
                    Spacer()
                    Text("⇧⌘E")
                        .font(.system(size: 11, design: .monospaced))
                        .foregroundStyle(NetpaneTheme.textMuted)
                }
                if let banner = state.copiedTerminalEnvBanner {
                    Text(banner)
                        .font(.caption)
                        .foregroundStyle(NetpaneTheme.emeraldText)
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

    private var directTlsTab: some View {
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

    private var masTlsTab: some View {
        let ca = state.certStatus
        let trusted = ca?.trusted_in_os ?? false
        let fp = ca?.fingerprint_sha256 ?? ""
        let truncatedFP: String = fp.count > 20
            ? "\(fp.prefix(12))…\(fp.suffix(7))"
            : fp

        return VStack(alignment: .leading, spacing: 11) {
            if let note = state.caGuidanceAmberNote {
                HStack(spacing: 7) {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .font(.system(size: 11.5))
                        .foregroundStyle(NetpaneTheme.amberText)
                    Text(note)
                        .font(.system(size: 11, weight: .medium))
                        .foregroundStyle(NetpaneTheme.amberText)
                }
                .padding(.horizontal, 11)
                .padding(.vertical, 7)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(RoundedRectangle(cornerRadius: 8, style: .continuous).fill(NetpaneTheme.amber.opacity(0.14)))
                .overlay(RoundedRectangle(cornerRadius: 8, style: .continuous).strokeBorder(NetpaneTheme.amber.opacity(0.45), lineWidth: 1))
            }

            // Section 1 — Local Root Certificate Card
            VStack(alignment: .leading, spacing: 8) {
                HStack(spacing: 8) {
                    Image(systemName: "lock.shield.fill")
                        .font(.system(size: 15, weight: .semibold))
                        .foregroundStyle(trusted ? NetpaneTheme.emerald : NetpaneTheme.sapphireBright)
                    Text(ca?.subject_cn ?? "Netpane Root CA")
                        .font(.system(size: 13, weight: .bold))
                        .foregroundStyle(NetpaneTheme.textPrimary)
                    Spacer()
                    Text(trusted ? "✓ Root CA Trusted in Keychain" : "Not Trusted")
                        .font(.system(size: 11, weight: .bold))
                        .foregroundStyle(trusted ? NetpaneTheme.emeraldText : NetpaneTheme.amberText)
                        .padding(.horizontal, 10)
                        .padding(.vertical, 3)
                        .background(Capsule().fill((trusted ? NetpaneTheme.emerald : NetpaneTheme.amber).opacity(trusted ? 0.20 : 0.18)))
                        .overlay(Capsule().strokeBorder((trusted ? NetpaneTheme.emerald : NetpaneTheme.amber).opacity(trusted ? 0.60 : 0.55), lineWidth: 1))
                }

                HStack(spacing: 8) {
                    Text("SHA-256")
                        .font(.system(size: 11, weight: .medium))
                        .foregroundStyle(NetpaneTheme.textSecondary)
                    Text(truncatedFP.isEmpty ? "Generating…" : truncatedFP)
                        .font(.system(size: 11, design: .monospaced))
                        .foregroundStyle(NetpaneTheme.textPrimary)
                        .textSelection(.enabled)
                    Button {
                        guard !fp.isEmpty else { return }
                        NSPasteboard.general.clearContents()
                        NSPasteboard.general.setString(fp, forType: .string)
                        copiedFingerprint = true
                        DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) {
                            copiedFingerprint = false
                        }
                    } label: {
                        Image(systemName: copiedFingerprint ? "checkmark" : "doc.on.doc")
                            .font(.system(size: 11))
                            .foregroundStyle(copiedFingerprint ? NetpaneTheme.emeraldText : NetpaneTheme.textSecondary)
                    }
                    .buttonStyle(.plain)
                    .help("Copy full SHA-256 fingerprint")
                    .accessibilityLabel("Copy Root CA SHA-256 fingerprint")
                    Spacer()
                }

                Text("Generated locally inside your App Sandbox container. Never leaves this Mac.")
                    .font(.system(size: 11))
                    .foregroundStyle(NetpaneTheme.textSecondary)
            }
            .padding(12)
            .background(RoundedRectangle(cornerRadius: 10, style: .continuous).fill(NetpaneTheme.cardFill))
            .overlay(RoundedRectangle(cornerRadius: 10, style: .continuous).strokeBorder(NetpaneTheme.cardBorder, lineWidth: 1))

            // Section 2 — Guided 2-Step Keychain Trust Card
            VStack(alignment: .leading, spacing: 10) {
                Text("HOW TO ENABLE HTTPS DECRYPTION")
                    .font(.system(size: 10, weight: .bold))
                    .foregroundStyle(NetpaneTheme.textSecondary)
                    .tracking(0.5)

                guidedStepRow(
                    number: "1",
                    title: "Double-click Netpane-Local-Root-CA.cer in Keychain Access",
                    subtitle: "Adds Netpane Root CA to your login keychain."
                )

                guidedStepRow(
                    number: "2",
                    title: "Expand Trust and set Secure Sockets Layer (SSL) to Always Trust",
                    subtitle: "Confirm with Touch ID or your Mac password, then verify below."
                )

                HStack(spacing: 10) {
                    Button {
                        state.exportAndOpenRootCA()
                    } label: {
                        HStack(spacing: 6) {
                            Image(systemName: "arrow.up.doc")
                                .font(.system(size: 12, weight: .semibold))
                            Text("Export & Open Root CA…")
                                .font(.system(size: 12, weight: .bold))
                        }
                        .foregroundStyle(.white)
                        .padding(.horizontal, 14)
                        .padding(.vertical, 7)
                        .background(Capsule().fill(NetpaneTheme.sapphire))
                    }
                    .buttonStyle(.plain)
                    .accessibilityLabel("Export and Open Root CA")

                    Button {
                        state.verifyRootCATrustStatus()
                    } label: {
                        HStack(spacing: 6) {
                            Image(systemName: "checkmark.shield")
                                .font(.system(size: 12, weight: .semibold))
                            Text("Verify Trust Status")
                                .font(.system(size: 12, weight: .semibold))
                        }
                        .foregroundStyle(NetpaneTheme.textPrimary)
                        .padding(.horizontal, 14)
                        .padding(.vertical, 7)
                        .background(Capsule().fill(Color.white.opacity(0.09)))
                        .overlay(Capsule().strokeBorder(Color.white.opacity(0.20), lineWidth: 1))
                    }
                    .buttonStyle(.plain)
                    .accessibilityLabel("Verify Trust Status")

                    Spacer()
                }
                .padding(.top, 2)

                if let feedback = state.caTrustFeedback {
                    Text(feedback)
                        .font(.system(size: 11))
                        .foregroundStyle(trusted ? NetpaneTheme.emeraldText : NetpaneTheme.amberText)
                        .lineLimit(2)
                }
            }
            .padding(12)
            .background(RoundedRectangle(cornerRadius: 10, style: .continuous).fill(NetpaneTheme.cardFill))
            .overlay(RoundedRectangle(cornerRadius: 10, style: .continuous).strokeBorder(NetpaneTheme.cardBorder, lineWidth: 1))

            // Section 3 — Interception Controls Card
            VStack(spacing: 0) {
                HStack {
                    Text("HTTPS MITM Interception (Opt-In)")
                        .font(.system(size: 12.5, weight: .medium))
                        .foregroundStyle(NetpaneTheme.textPrimary)
                    Spacer()
                    NetpaneSwitch(isOn: Binding(
                        get: { state.sslProxyingEnabled },
                        set: { _ in state.toggleSslProxying() }
                    ), label: "HTTPS MITM Interception", compact: true)
                }
                .padding(.horizontal, 12)
                .padding(.vertical, 10)

                Divider()
                    .background(NetpaneTheme.subtleDivider)
                    .padding(.horizontal, 12)

                HStack {
                    Text("Honor built-in OS certificate-pinned bypass list")
                        .font(.system(size: 12.5, weight: .medium))
                        .foregroundStyle(NetpaneTheme.textPrimary)
                    Spacer()
                    NetpaneSwitch(isOn: Binding(
                        get: { state.honorSystemBypass },
                        set: { state.setHonorSystemBypass($0) }
                    ), label: "Honor OS certificate-pinned bypass list", compact: true)
                }
                .padding(.horizontal, 12)
                .padding(.vertical, 10)
            }
            .background(RoundedRectangle(cornerRadius: 10, style: .continuous).fill(NetpaneTheme.cardFill))
            .overlay(RoundedRectangle(cornerRadius: 10, style: .continuous).strokeBorder(NetpaneTheme.cardBorder, lineWidth: 1))
        }
        .padding(.horizontal, 18)
        .padding(.bottom, 16)
    }

    private func guidedStepRow(number: String, title: String, subtitle: String) -> some View {
        HStack(alignment: .top, spacing: 10) {
            Text(number)
                .font(.system(size: 11, weight: .bold))
                .foregroundStyle(.white)
                .frame(width: 20, height: 20)
                .background(Circle().fill(NetpaneTheme.sapphire))
            VStack(alignment: .leading, spacing: 2) {
                Text(title)
                    .font(.system(size: 12, weight: .semibold))
                    .foregroundStyle(NetpaneTheme.textPrimary)
                Text(subtitle)
                    .font(.system(size: 11))
                    .foregroundStyle(NetpaneTheme.textSecondary)
            }
            Spacer(minLength: 0)
        }
    }

    private var appRadarTab: some View {
        Form {
            Section("Per-App Network Monitor (Optional)") {
                Toggle(
                    effectiveMode == .mas
                        ? "Enable App Radar (kernel audit-token attribution)"
                        : "Enable App Radar (accept-time PID attribution)",
                    isOn: Binding(
                        get: { state.appRadarEnabled },
                        set: { state.toggleAppRadar($0) }
                    )
                )
                Text(
                    effectiveMode == .mas
                        ? "Uses kernel-provided signing IDs inside the App Proxy Extension with zero private syscalls and 0% overhead when OFF."
                        : "When turned OFF, Netpane performs zero libproc syscalls, runs zero background timers, and adds 0% CPU overhead."
                )
                .font(.caption)
                .foregroundStyle(NetpaneTheme.textSecondary)
            }
        }
        .formStyle(.grouped)
        .scrollContentBackground(.hidden)
    }
}
