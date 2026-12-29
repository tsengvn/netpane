import AppKit
import NetpaneCore
import SwiftUI

/// Screen 1/3 — System Menu Bar Quick Control Popover (matches `hybrid-01-menubar-quick.png`).
struct MenuBarPopoverView: View {
    @ObservedObject var state: AppState
    @ObservedObject var windowCoordinator: WindowCoordinator
    var onQuit: () -> Void

    var body: some View {
        ZStack {
            GlassChromeBackground(
                material: .popover,
                blendingMode: .behindWindow,
                tintColor: NSColor(calibratedRed: 0.06, green: 0.10, blue: 0.19, alpha: 0.78)
            )
            VStack(alignment: .leading, spacing: 11) {
                headerRow
                quickToggleCards
                profilesSection
                if state.appRadarEnabled {
                    activeAppsSection
                }
                if let err = state.statusError {
                    Text(err)
                        .font(.system(size: 11))
                        .foregroundStyle(NetpaneTheme.crimsonText)
                        .lineLimit(2)
                }
                footerRow
            }
            .padding(14)
        }
        .frame(width: 424)
        .sheet(isPresented: $state.showAddProxySheet) {
            AddProxySheetView(state: state)
        }
        .preferredColorScheme(.dark)
    }

    private var headerRow: some View {
        HStack(spacing: 10) {
            if let badge = NetpaneAssets.badgeImage() {
                Image(nsImage: badge)
                    .resizable()
                    .scaledToFit()
                    .frame(width: 36, height: 36)
                    .clipShape(RoundedRectangle(cornerRadius: 9, style: .continuous))
            }
            VStack(alignment: .leading, spacing: 1) {
                Text("Netpane Quick Control")
                    .font(.system(size: 14, weight: .bold))
                    .foregroundStyle(NetpaneTheme.textPrimary)
                    .lineLimit(1)
                Text(
                    state.distributionMode == .mas
                        ? "Port :\(String(state.proxyPort)) • \(state.systemProxyEnabled ? "System Capture ON" : "Sandboxed Proxy Ready")"
                        : "Port :\(String(state.proxyPort)) • \(state.watchdogActive ? "Watchdog Protected" : "Direct Mode Ready")"
                )
                    .font(.system(size: 10.5, design: .monospaced))
                    .foregroundStyle(NetpaneTheme.textSecondary)
                    .lineLimit(1)
            }
            Spacer(minLength: 6)
            HStack(spacing: 6) {
                Text(state.systemProxyEnabled ? "System ON" : "System OFF")
                    .font(.system(size: 11, weight: .semibold))
                    .foregroundStyle(state.systemProxyEnabled ? NetpaneTheme.emeraldText : NetpaneTheme.textSecondary)
                    .lineLimit(1)
                    .fixedSize()
                NetpaneSwitch(isOn: Binding(
                    get: { state.systemProxyEnabled },
                    set: { state.toggleSystemProxy($0) }
                ), label: "System Proxy")
            }
        }
    }

    private var quickToggleCards: some View {
        HStack(spacing: 8) {
            Button {
                state.toggleSslProxying()
            } label: {
                HStack {
                    VStack(alignment: .leading, spacing: 2) {
                        HStack(spacing: 5) {
                            Circle()
                                .fill(state.sslProxyingEnabled ? Color.white : NetpaneTheme.textMuted)
                                .frame(width: 7, height: 7)
                            Text("HTTPS Sniff")
                                .font(.system(size: 12, weight: .semibold))
                                .foregroundStyle(NetpaneTheme.textPrimary)
                        }
                        Text("\(formattedNumber(state.totalFlowCount)) flows")
                            .font(.system(size: 11, design: .monospaced))
                            .foregroundStyle(NetpaneTheme.textSecondary)
                    }
                    Spacer()
                    Text(state.sslProxyingEnabled ? "ON" : "OFF")
                        .font(.system(size: 11, weight: .bold))
                        .foregroundStyle(state.sslProxyingEnabled ? NetpaneTheme.textPrimary : NetpaneTheme.textMuted)
                }
                .padding(.horizontal, 11)
                .padding(.vertical, 9)
                .background(
                    RoundedRectangle(cornerRadius: 10, style: .continuous)
                        .fill(state.sslProxyingEnabled ? NetpaneTheme.sapphire.opacity(0.32) : NetpaneTheme.cardFill)
                )
                .overlay(
                    RoundedRectangle(cornerRadius: 10, style: .continuous)
                        .strokeBorder(state.sslProxyingEnabled ? NetpaneTheme.sapphireBright.opacity(0.65) : NetpaneTheme.cardBorder, lineWidth: 1)
                )
            }
            .buttonStyle(.plain)
            .accessibilityLabel("HTTPS MITM Sniff")
            .accessibilityValue(state.sslProxyingEnabled ? "On, \(state.totalFlowCount) flows" : "Off")

            Button {
                state.toggleMapRulesEnabled()
            } label: {
                HStack {
                    VStack(alignment: .leading, spacing: 2) {
                        HStack(spacing: 4) {
                            Text("⇄")
                                .font(.system(size: 12, weight: .bold))
                                .foregroundStyle(state.mapRulesEnabled ? NetpaneTheme.amberText : NetpaneTheme.textMuted)
                            Text("Map Rules")
                                .font(.system(size: 12, weight: .semibold))
                                .foregroundStyle(state.mapRulesEnabled ? NetpaneTheme.amberText : NetpaneTheme.textSecondary)
                        }
                        Text("\(state.activeMapRuleCount) active mock\(state.activeMapRuleCount == 1 ? "" : "s")")
                            .font(.system(size: 11, design: .monospaced))
                            .foregroundStyle(NetpaneTheme.textSecondary)
                    }
                    Spacer()
                    Text(state.mapRulesEnabled ? "ON" : "OFF")
                        .font(.system(size: 11, weight: .bold))
                        .foregroundStyle(state.mapRulesEnabled ? NetpaneTheme.amberText : NetpaneTheme.textMuted)
                }
                .padding(.horizontal, 11)
                .padding(.vertical, 9)
                .background(
                    RoundedRectangle(cornerRadius: 10, style: .continuous)
                        .fill(state.mapRulesEnabled ? NetpaneTheme.amber.opacity(0.18) : NetpaneTheme.cardFill)
                )
                .overlay(
                    RoundedRectangle(cornerRadius: 10, style: .continuous)
                        .strokeBorder(state.mapRulesEnabled ? NetpaneTheme.amber.opacity(0.55) : NetpaneTheme.cardBorder, lineWidth: 1)
                )
            }
            .buttonStyle(.plain)
            .accessibilityLabel("Map Rules Master Toggle")
            .accessibilityValue(state.mapRulesEnabled ? "On, \(state.activeMapRuleCount) active" : "Bypassed")
        }
    }

    private var profilesSection: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Text("PROXY & SOCKS5 PROFILES (⌥⌘1..\(max(1, min(9, state.profiles.count))))")
                    .font(.system(size: 10, weight: .bold))
                    .foregroundStyle(NetpaneTheme.textSecondary)
                    .tracking(0.4)
                Spacer()
                Button {
                    state.showAddProxySheet = true
                } label: {
                    Text("+ Paste URI")
                        .font(.system(size: 11, weight: .semibold))
                        .foregroundStyle(NetpaneTheme.textPrimary)
                        .padding(.horizontal, 9)
                        .padding(.vertical, 3)
                        .background(Capsule().fill(Color.white.opacity(0.10)))
                        .overlay(Capsule().strokeBorder(Color.white.opacity(0.18), lineWidth: 0.75))
                }
                .buttonStyle(.plain)
                .accessibilityLabel("Add or paste proxy URI")
            }

            if state.profiles.isEmpty {
                Text("No profiles yet. Click + Paste URI to add a SOCKS5h, HTTP, or HTTPS proxy.")
                    .font(.system(size: 11.5))
                    .foregroundStyle(NetpaneTheme.textSecondary)
                    .padding(10)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(RoundedRectangle(cornerRadius: 10).fill(NetpaneTheme.cardFill))
            } else {
                ForEach(state.profiles.prefix(5)) { profile in
                    let isActive = state.activeProfileID == profile.id
                    Group {
                        if isActive {
                            expandedActiveProfileCard(profile)
                        } else {
                            compactInactiveProfileRow(profile)
                        }
                    }
                    .contextMenu {
                        Button("Test Proxy") {
                            state.testProfile(profile)
                        }
                        Divider()
                        Button("Delete Profile", role: .destructive) {
                            state.deleteProfile(profile)
                        }
                    }
                }
            }
        }
    }

    private func expandedActiveProfileCard(_ profile: ProxyProfile) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 7) {
                Circle()
                    .fill(NetpaneTheme.emerald)
                    .frame(width: 9, height: 9)
                Text("\(profile.flagEmoji) \(profile.name)")
                    .font(.system(size: 13, weight: .bold))
                    .foregroundStyle(NetpaneTheme.textPrimary)
                Spacer()
                latencyBadge(profile.lastLatencyMs)
            }
            HStack {
                let exitStr = profile.exitIP ?? profile.host
                let ccStr = profile.countryCode.map { " (\($0))" } ?? ""
                let tlsStr = profile.lastTlsVersion ?? "Not tested"
                Text("Exit: \(exitStr)\(ccStr) · \(tlsStr)\(profile.lastTlsVersion != nil ? " ✓" : "")")
                    .font(.system(size: 11, design: .monospaced))
                    .foregroundStyle(NetpaneTheme.emeraldText.opacity(0.95))
                    .lineLimit(1)
                Spacer()
                Button {
                    state.testProfile(profile)
                } label: {
                    Text(state.isTestingProfileID == profile.id ? "Testing…" : "⚡ Test")
                        .font(.system(size: 11, weight: .bold))
                        .foregroundStyle(NetpaneTheme.emeraldText)
                        .padding(.horizontal, 10)
                        .padding(.vertical, 3)
                        .background(Capsule().fill(Color.black.opacity(0.32)))
                        .overlay(Capsule().strokeBorder(NetpaneTheme.emerald.opacity(0.65), lineWidth: 1))
                }
                .buttonStyle(.plain)
                .accessibilityLabel("Test \(profile.name)")
            }
        }
        .padding(11)
        .background(
            RoundedRectangle(cornerRadius: 11, style: .continuous)
                .fill(NetpaneTheme.emerald.opacity(0.22))
        )
        .overlay(
            RoundedRectangle(cornerRadius: 11, style: .continuous)
                .strokeBorder(NetpaneTheme.emerald.opacity(0.65), lineWidth: 1.2)
        )
    }

    private func compactInactiveProfileRow(_ profile: ProxyProfile) -> some View {
        Button {
            state.activateProfile(profile)
        } label: {
            HStack {
                VStack(alignment: .leading, spacing: 1) {
                    Text("\(profile.flagEmoji) \(profile.name)")
                        .font(.system(size: 12.5, weight: .semibold))
                        .foregroundStyle(NetpaneTheme.textPrimary)
                    Text(profile.authority)
                        .font(.system(size: 10.5, design: .monospaced))
                        .foregroundStyle(NetpaneTheme.textSecondary)
                }
                Spacer()
                latencyBadge(profile.lastLatencyMs)
            }
            .padding(.horizontal, 11)
            .padding(.vertical, 8)
            .background(RoundedRectangle(cornerRadius: 10, style: .continuous).fill(NetpaneTheme.cardFill))
            .overlay(RoundedRectangle(cornerRadius: 10, style: .continuous).strokeBorder(NetpaneTheme.cardBorder, lineWidth: 0.75))
        }
        .buttonStyle(.plain)
        .accessibilityLabel("Switch proxy to \(profile.name)")
    }

    private func latencyBadge(_ ms: UInt64?) -> some View {
        Text(ms.map { "\($0) ms" } ?? "—")
            .font(.system(size: 11, weight: .bold, design: .monospaced))
            .foregroundStyle(NetpaneTheme.emeraldText)
            .padding(.horizontal, 7)
            .padding(.vertical, 2)
            .background(RoundedRectangle(cornerRadius: 6).fill(NetpaneTheme.emerald.opacity(0.18)))
    }

    private var activeAppsSection: some View {
        VStack(alignment: .leading, spacing: 5) {
            HStack {
                Text("ACTIVE MAC APPS (OPTIONAL)")
                    .font(.system(size: 10, weight: .bold))
                    .foregroundStyle(NetpaneTheme.textSecondary)
                    .tracking(0.4)
                Spacer()
                Text("↑ \(state.totalUploadRateText) · ↓ \(state.totalDownloadRateText)")
                    .font(.system(size: 10.5, design: .monospaced))
                    .foregroundStyle(NetpaneTheme.textSecondary)
            }

            if state.activeApps.isEmpty {
                Text("Waiting for client connections…")
                    .font(.system(size: 11))
                    .foregroundStyle(NetpaneTheme.textMuted)
                    .padding(.vertical, 4)
            } else {
                ForEach(state.activeApps.prefix(3)) { app in
                    HStack(spacing: 8) {
                        Image(nsImage: state.appIcon(for: app))
                            .resizable()
                            .scaledToFit()
                            .frame(width: 16, height: 16)
                        Text(app.displayName)
                            .font(.system(size: 12, weight: .medium))
                            .foregroundStyle(NetpaneTheme.textPrimary)
                            .lineLimit(1)
                        Spacer()
                        Text(app.totalRateText)
                            .font(.system(size: 11, design: .monospaced))
                            .foregroundStyle(NetpaneTheme.emeraldText)
                        Button {
                            windowCoordinator.openSplitStudio(appState: state, filterApp: app)
                        } label: {
                            HStack(spacing: 3) {
                                Image(systemName: "magnifyingglass")
                                    .font(.system(size: 10, weight: .semibold))
                                Text("Sniff")
                                    .font(.system(size: 11, weight: .medium))
                            }
                            .foregroundStyle(NetpaneTheme.textPrimary.opacity(0.85))
                        }
                        .buttonStyle(.plain)
                        .accessibilityLabel("Sniff traffic for \(app.displayName)")
                    }
                    .padding(.horizontal, 10)
                    .padding(.vertical, 6)
                    .background(RoundedRectangle(cornerRadius: 8).fill(NetpaneTheme.cardFill))
                }
            }
        }
    }

    private var footerRow: some View {
        HStack(spacing: 8) {
            Button {
                windowCoordinator.openSplitStudio(appState: state)
            } label: {
                Text("Open Split Studio (⇧⌘N)")
                    .font(.system(size: 12.5, weight: .bold))
                    .foregroundStyle(.white)
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 8)
                    .background(Capsule().fill(NetpaneTheme.sapphire))
            }
            .buttonStyle(.plain)
            .accessibilityLabel("Open Split Studio")

            Button {
                windowCoordinator.openSettingsWindow()
            } label: {
                HStack(spacing: 3) {
                    Image(systemName: "gearshape")
                    Text("⌘,")
                        .font(.system(size: 11, weight: .semibold))
                }
                .foregroundStyle(NetpaneTheme.textPrimary)
                .padding(.horizontal, 10)
                .padding(.vertical, 8)
                .background(Capsule().fill(Color.white.opacity(0.10)))
                .overlay(Capsule().strokeBorder(Color.white.opacity(0.18), lineWidth: 0.75))
            }
            .buttonStyle(.plain)
            .accessibilityLabel("Open Settings")

            Button {
                onQuit()
            } label: {
                Image(systemName: "power")
                    .font(.system(size: 12, weight: .semibold))
                    .foregroundStyle(NetpaneTheme.textPrimary)
                    .frame(width: 32, height: 32)
                    .background(Circle().fill(Color.white.opacity(0.10)))
                    .overlay(Circle().strokeBorder(Color.white.opacity(0.18), lineWidth: 0.75))
            }
            .buttonStyle(.plain)
            .accessibilityLabel("Quit Netpane")
        }
        .padding(.top, 2)
    }

    private func formattedNumber(_ n: Int) -> String {
        let fmt = NumberFormatter()
        fmt.numberStyle = .decimal
        return fmt.string(from: NSNumber(value: n)) ?? "\(n)"
    }
}
