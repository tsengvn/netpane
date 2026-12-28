import AppKit
import NetpaneCore
import SwiftUI

/// Screen 2/3 — Tahoe Split Studio 3-Pane Window (matches `hybrid-02-split-studio.png`).
/// - Left Sidebar & Top Grouped Toolbar Capsules: Liquid Glass chrome (respecting Reduce Transparency)
/// - Center Flow Table & Trailing Inspector/Editor: STRICTLY SOLID high-contrast surfaces (ZERO glass!)
struct SplitStudioView: View {
    @ObservedObject var state: AppState
    @ObservedObject var windowCoordinator: WindowCoordinator
    @FocusState private var searchFocused: Bool

    var body: some View {
        VStack(spacing: 0) {
            topToolbarBar
            Divider().background(NetpaneTheme.subtleDivider)
            HStack(spacing: 0) {
                sidebarPane
                    .frame(width: 242)
                Divider().background(NetpaneTheme.subtleDivider)
                centerSnifferPane
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                Divider().background(NetpaneTheme.subtleDivider)
                trailingInspectorPane
                    .frame(width: 332)
            }
        }
        .frame(minWidth: 1080, minHeight: 620)
        .background(NetpaneTheme.contentSurface)
        .sheet(isPresented: $state.showAddProxySheet) {
            AddProxySheetView(state: state)
        }
        .onChange(of: state.searchFieldFocusNonce) { _, _ in
            searchFocused = true
        }
        .background(WindowAccessor { win in
            windowCoordinator.registerWindow(win)
        })
        .preferredColorScheme(.dark)
    }

    // MARK: - Top Grouped Toolbar Capsules (Liquid Glass Chrome)
    private var topToolbarBar: some View {
        ZStack {
            GlassChromeBackground(
                material: .headerView,
                blendingMode: .withinWindow,
                tintColor: NSColor(calibratedRed: 0.08, green: 0.12, blue: 0.22, alpha: 0.72)
            )
            HStack(spacing: 12) {
                Text("Netpane Studio")
                    .font(.system(size: 13.5, weight: .bold))
                    .foregroundStyle(NetpaneTheme.textPrimary)
                    .padding(.leading, 8)

                // Capsule 1: Capture + Clear
                HStack(spacing: 4) {
                    Button {
                        state.toggleCapturePaused()
                    } label: {
                        HStack(spacing: 6) {
                            Circle()
                                .fill(state.capturePaused ? NetpaneTheme.amber : Color.white)
                                .frame(width: 8, height: 8)
                            Text(state.capturePaused ? "Paused" : "Capturing")
                                .font(.system(size: 12, weight: .bold))
                        }
                        .foregroundStyle(.white)
                        .padding(.horizontal, 12)
                        .padding(.vertical, 6)
                        .background(Capsule().fill(state.capturePaused ? NetpaneTheme.amber.opacity(0.45) : NetpaneTheme.sapphireBright))
                    }
                    .buttonStyle(.plain)
                    .accessibilityLabel(state.capturePaused ? "Resume Capture" : "Pause Capture")

                    Button {
                        state.clearFlows()
                    } label: {
                        Text("Clear (⌘K)")
                            .font(.system(size: 12, weight: .semibold))
                            .foregroundStyle(NetpaneTheme.textPrimary)
                            .padding(.horizontal, 10)
                            .padding(.vertical, 6)
                    }
                    .buttonStyle(.plain)
                    .accessibilityLabel("Clear flows")
                }
                .padding(3)
                .background(Capsule().fill(Color.white.opacity(0.08)))
                .overlay(Capsule().strokeBorder(Color.white.opacity(0.18), lineWidth: 1))

                Spacer()

                // Capsule 2: Active Proxy + Latency Pill
                HStack(spacing: 6) {
                    if let active = state.activeProfile {
                        Button {
                            state.testProfile(active)
                        } label: {
                            HStack(spacing: 6) {
                                Circle()
                                    .fill(NetpaneTheme.emerald)
                                    .frame(width: 8, height: 8)
                                Text("\(active.name) · \(active.exitIP ?? active.host)")
                                    .font(.system(size: 11.5, weight: .semibold))
                                    .foregroundStyle(NetpaneTheme.textPrimary)
                                    .lineLimit(1)
                            }
                            .padding(.leading, 8)
                        }
                        .buttonStyle(.plain)

                        Button {
                            state.testProfile(active)
                        } label: {
                            Text("⚡ \(active.lastLatencyMs.map { "\($0) ms" } ?? "Test")\(active.countryCode.map { " · \($0)" } ?? "") ✓")
                                .font(.system(size: 11.5, weight: .bold, design: .monospaced))
                                .foregroundStyle(NetpaneTheme.emeraldText)
                                .padding(.horizontal, 10)
                                .padding(.vertical, 5)
                                .background(Capsule().fill(NetpaneTheme.emerald.opacity(0.22)))
                                .overlay(Capsule().strokeBorder(NetpaneTheme.emerald.opacity(0.45), lineWidth: 1))
                        }
                        .buttonStyle(.plain)
                        .accessibilityLabel("Test active proxy")
                    } else {
                        Button {
                            state.showAddProxySheet = true
                        } label: {
                            HStack(spacing: 6) {
                                Circle().fill(NetpaneTheme.textMuted).frame(width: 8, height: 8)
                                Text("Direct Connection · Add Proxy")
                                    .font(.system(size: 11.5, weight: .semibold))
                                    .foregroundStyle(NetpaneTheme.textSecondary)
                            }
                            .padding(.horizontal, 10)
                            .padding(.vertical, 5)
                        }
                        .buttonStyle(.plain)
                    }
                }
                .padding(3)
                .background(Capsule().fill(Color.white.opacity(0.08)))
                .overlay(Capsule().strokeBorder(Color.white.opacity(0.18), lineWidth: 1))

                // Capsule 3: Map Response + Settings
                HStack(spacing: 4) {
                    Button {
                        state.createMapResponseFromSelectedFlow()
                    } label: {
                        Text("⇄ Map Response (⌘M)")
                            .font(.system(size: 12, weight: .bold))
                            .foregroundStyle(NetpaneTheme.amberText)
                            .padding(.horizontal, 12)
                            .padding(.vertical, 6)
                            .background(Capsule().fill(NetpaneTheme.amber.opacity(0.20)))
                            .overlay(Capsule().strokeBorder(NetpaneTheme.amber.opacity(0.55), lineWidth: 1))
                    }
                    .buttonStyle(.plain)
                    .accessibilityLabel("Create Map Response from selected flow")

                    Button {
                        windowCoordinator.openSettingsWindow()
                    } label: {
                        Image(systemName: "gearshape")
                            .font(.system(size: 12.5, weight: .semibold))
                            .foregroundStyle(NetpaneTheme.textPrimary)
                            .padding(.horizontal, 8)
                            .padding(.vertical, 6)
                    }
                    .buttonStyle(.plain)
                    .accessibilityLabel("Open Settings")
                }
                .padding(3)
                .background(Capsule().fill(Color.white.opacity(0.08)))
                .overlay(Capsule().strokeBorder(Color.white.opacity(0.18), lineWidth: 1))
            }
            .padding(.horizontal, 14)
        }
        .frame(height: 52)
    }

    // MARK: - Left Sidebar (Liquid Glass Chrome)
    private var sidebarPane: some View {
        ZStack {
            GlassChromeBackground(
                material: .sidebar,
                blendingMode: .behindWindow,
                tintColor: NSColor(calibratedRed: 0.06, green: 0.09, blue: 0.18, alpha: 0.65)
            )
            VStack(alignment: .leading, spacing: 14) {
                // ① Proxy Profiles
                VStack(alignment: .leading, spacing: 6) {
                    HStack {
                        Text("① PROXY PROFILES")
                            .font(.system(size: 10, weight: .bold))
                            .foregroundStyle(NetpaneTheme.sapphireBright)
                            .padding(.horizontal, 7)
                            .padding(.vertical, 2)
                            .background(Capsule().strokeBorder(NetpaneTheme.sapphireBright.opacity(0.65), lineWidth: 1))
                        Spacer()
                        Button {
                            state.showAddProxySheet = true
                        } label: {
                            Text("+ Add")
                                .font(.system(size: 11, weight: .semibold))
                                .foregroundStyle(NetpaneTheme.textSecondary)
                        }
                        .buttonStyle(.plain)
                    }

                    ForEach(state.profiles) { profile in
                        let active = state.activeProfileID == profile.id
                        Button {
                            state.activateProfile(profile)
                        } label: {
                            HStack(spacing: 6) {
                                VStack(alignment: .leading, spacing: 1) {
                                    Text("\(profile.flagEmoji) \(profile.name)")
                                        .font(.system(size: 11.5, weight: .semibold))
                                        .foregroundStyle(NetpaneTheme.textPrimary)
                                        .lineLimit(1)
                                    if active {
                                        Text(profile.authority)
                                            .font(.system(size: 9.5, design: .monospaced))
                                            .foregroundStyle(NetpaneTheme.textSecondary)
                                    }
                                }
                                Spacer()
                                Text(profile.lastLatencyMs.map { "\($0)ms" } ?? "—")
                                    .font(.system(size: 10, weight: .bold, design: .monospaced))
                                    .foregroundStyle(NetpaneTheme.emeraldText)
                                    .padding(.horizontal, 5)
                                    .padding(.vertical, 2)
                                    .background(RoundedRectangle(cornerRadius: 4).fill(NetpaneTheme.emerald.opacity(0.18)))
                            }
                            .padding(.horizontal, 8)
                            .padding(.vertical, active ? 7 : 5)
                            .background(RoundedRectangle(cornerRadius: 8).fill(active ? NetpaneTheme.sapphire.opacity(0.32) : Color.clear))
                            .overlay(RoundedRectangle(cornerRadius: 8).strokeBorder(active ? NetpaneTheme.sapphireBright.opacity(0.55) : Color.clear, lineWidth: 1))
                        }
                        .buttonStyle(.plain)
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

                // Active Map Rules
                VStack(alignment: .leading, spacing: 6) {
                    Text("ACTIVE MAP RULES (\(state.mapRules.filter(\.enabled).count))")
                        .font(.system(size: 10, weight: .bold))
                        .foregroundStyle(NetpaneTheme.amberText)
                        .padding(.horizontal, 7)
                        .padding(.vertical, 2)
                        .background(Capsule().fill(NetpaneTheme.amber.opacity(0.15)))
                        .overlay(Capsule().strokeBorder(NetpaneTheme.amber.opacity(0.5), lineWidth: 1))

                    ForEach(state.mapRules) { rule in
                        let isEditing = state.editingRuleID == rule.id && state.inspectorTab == .mapRule
                        Button {
                            state.openRuleForEditing(rule)
                        } label: {
                            HStack {
                                Text(rule.displayPattern)
                                    .font(.system(size: 11, design: .monospaced))
                                    .foregroundStyle(isEditing ? NetpaneTheme.amberText : NetpaneTheme.textPrimary)
                                    .lineLimit(1)
                                Spacer()
                                Text(rule.displayBadge)
                                    .font(.system(size: 10, weight: .semibold))
                                    .foregroundStyle(isEditing ? NetpaneTheme.amberText : NetpaneTheme.textSecondary)
                            }
                            .padding(.horizontal, 8)
                            .padding(.vertical, 6)
                            .background(RoundedRectangle(cornerRadius: 7).fill(isEditing ? NetpaneTheme.amber.opacity(0.14) : NetpaneTheme.cardFill))
                            .overlay(RoundedRectangle(cornerRadius: 7).strokeBorder(isEditing ? NetpaneTheme.amber.opacity(0.45) : NetpaneTheme.cardBorder, lineWidth: 0.75))
                        }
                        .buttonStyle(.plain)
                        .contextMenu {
                            Button("Edit Rule") {
                                state.openRuleForEditing(rule)
                            }
                            Divider()
                            Button("Delete Rule", role: .destructive) {
                                state.deleteRule(id: rule.id)
                            }
                        }
                    }
                }

                Spacer()

                // Bottom-pinned App Filter (Optional) with inline master switch
                VStack(alignment: .leading, spacing: 6) {
                    HStack {
                        Text("APP FILTER (OPTIONAL)")
                            .font(.system(size: 9.5, weight: .bold))
                            .foregroundStyle(NetpaneTheme.emeraldText)
                            .padding(.horizontal, 6)
                            .padding(.vertical, 2)
                            .background(Capsule().strokeBorder(NetpaneTheme.emerald.opacity(0.55), lineWidth: 1))
                        Spacer()
                        NetpaneSwitch(isOn: Binding(
                            get: { state.appRadarEnabled },
                            set: { state.toggleAppRadar($0) }
                        ), label: "App Radar", compact: true)
                    }

                    if state.appRadarEnabled {
                        ForEach(state.activeApps.prefix(4)) { app in
                            let selected = state.selectedAppFilter?.pid == app.pid
                            Button {
                                state.selectedAppFilter = selected ? nil : app
                            } label: {
                                HStack(spacing: 6) {
                                    Image(nsImage: state.appIcon(for: app))
                                        .resizable()
                                        .scaledToFit()
                                        .frame(width: 14, height: 14)
                                    Text(app.displayName.replacingOccurrences(of: ".app", with: ""))
                                        .font(.system(size: 11, weight: selected ? .semibold : .regular))
                                        .foregroundStyle(NetpaneTheme.textPrimary)
                                        .lineLimit(1)
                                    Spacer()
                                    Text(app.totalRateText)
                                        .font(.system(size: 10, design: .monospaced))
                                        .foregroundStyle(selected ? NetpaneTheme.emeraldText : NetpaneTheme.textSecondary)
                                }
                                .padding(.horizontal, 7)
                                .padding(.vertical, 5)
                                .background(RoundedRectangle(cornerRadius: 7).fill(selected ? NetpaneTheme.emerald.opacity(0.18) : Color.clear))
                                .overlay(RoundedRectangle(cornerRadius: 7).strokeBorder(selected ? NetpaneTheme.emerald.opacity(0.5) : Color.clear, lineWidth: 0.75))
                            }
                            .buttonStyle(.plain)
                        }
                    } else {
                        Text("Off · 0 syscalls, 0% overhead")
                            .font(.system(size: 10.5))
                            .foregroundStyle(NetpaneTheme.textMuted)
                            .padding(.horizontal, 4)
                    }
                }
            }
            .padding(12)
        }
    }

    // MARK: - Center Sniffer Pane (STRICTLY SOLID High-Contrast Surface #0D1322)
    private var centerSnifferPane: some View {
        VStack(spacing: 0) {
            // Search + App Chip + Filter Pills
            HStack(spacing: 8) {
                HStack(spacing: 6) {
                    Image(systemName: "magnifyingglass")
                        .font(.system(size: 11.5))
                        .foregroundStyle(NetpaneTheme.textSecondary)
                    TextField("Filter URL, Domain...", text: $state.searchText)
                        .textFieldStyle(.plain)
                        .font(.system(size: 12))
                        .foregroundStyle(NetpaneTheme.textPrimary)
                        .focused($searchFocused)
                        .accessibilityLabel("Filter flows by URL or domain")
                    if let app = state.selectedAppFilter {
                        HStack(spacing: 4) {
                            Text("App: \(app.displayName.replacingOccurrences(of: ".app", with: ""))")
                                .font(.system(size: 11, weight: .semibold))
                                .foregroundStyle(NetpaneTheme.emeraldText)
                            Button {
                                state.selectedAppFilter = nil
                            } label: {
                                Image(systemName: "xmark")
                                    .font(.system(size: 9, weight: .bold))
                                    .foregroundStyle(NetpaneTheme.emeraldText)
                            }
                            .buttonStyle(.plain)
                            .accessibilityLabel("Clear app filter")
                        }
                        .padding(.horizontal, 7)
                        .padding(.vertical, 2)
                        .background(RoundedRectangle(cornerRadius: 5).fill(NetpaneTheme.emerald.opacity(0.18)))
                        .overlay(RoundedRectangle(cornerRadius: 5).strokeBorder(NetpaneTheme.emerald.opacity(0.45), lineWidth: 0.75))
                    }
                }
                .padding(.horizontal, 9)
                .padding(.vertical, 6)
                .background(RoundedRectangle(cornerRadius: 8).fill(Color.black.opacity(0.32)))
                .overlay(RoundedRectangle(cornerRadius: 8).strokeBorder(NetpaneTheme.cardBorder, lineWidth: 1))

                ForEach([FlowStatusFilter.all, .mapped, .stream]) { pill in
                    let active = state.statusFilter == pill
                    Button {
                        state.statusFilter = pill
                    } label: {
                        Text(pill == .mapped ? "⇄ Mapped" : pill.rawValue)
                            .font(.system(size: 11.5, weight: .semibold))
                            .foregroundStyle(
                                pill == .mapped && active ? NetpaneTheme.amberText :
                                    (active ? NetpaneTheme.textPrimary : NetpaneTheme.textSecondary)
                            )
                            .padding(.horizontal, 10)
                            .padding(.vertical, 5)
                            .background(
                                Capsule().fill(
                                    pill == .mapped && active ? NetpaneTheme.amber.opacity(0.20) :
                                        (active ? Color.white.opacity(0.14) : Color.white.opacity(0.04))
                                )
                            )
                            .overlay(
                                Capsule().strokeBorder(
                                    pill == .mapped && active ? NetpaneTheme.amber.opacity(0.55) : NetpaneTheme.cardBorder,
                                    lineWidth: 0.8
                                )
                            )
                    }
                    .buttonStyle(.plain)
                }
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 9)
            .background(NetpaneTheme.contentHeader)

            // Column Header Bar (aligned with NSTableView intercellSpacing=8pt + wrapCentered inset=4pt)
            HStack(spacing: 8) {
                Text("METHOD").frame(width: 56, alignment: .leading)
                Text("STATUS").frame(width: 72, alignment: .leading)
                Text("ENDPOINT").frame(maxWidth: .infinity, alignment: .leading)
                Text("TIME").frame(width: 68, alignment: .trailing)
            }
            .font(.system(size: 10.5, weight: .bold))
            .foregroundStyle(NetpaneTheme.textSecondary)
            .padding(.leading, 8)
            .padding(.trailing, 14)
            .padding(.vertical, 7)
            .background(NetpaneTheme.contentHeader)
            .overlay(Rectangle().frame(height: 1).foregroundStyle(NetpaneTheme.subtleDivider), alignment: .bottom)

            FlowTableView(
                flows: state.filteredFlows,
                selectedFlowID: $state.selectedFlowID,
                onSelect: { id in state.selectFlow(id) }
            )
        }
        .background(NetpaneTheme.contentSurface)
    }

    // MARK: - Trailing Inspector (STRICTLY SOLID High-Contrast Surface #111829)
    private var trailingInspectorPane: some View {
        VStack(alignment: .leading, spacing: 10) {
            // Segmented Tabs
            HStack(spacing: 4) {
                ForEach(InspectorTab.allCases) { tab in
                    let active = state.inspectorTab == tab
                    Button {
                        state.inspectorTab = tab
                    } label: {
                        Text(tab == .mapRule ? "⇄ Map Rule" : tab.rawValue)
                            .font(.system(size: 11.5, weight: .bold))
                            .foregroundStyle(
                                tab == .mapRule && active ? Color(nsColor: NSColor(calibratedRed: 0.08, green: 0.06, blue: 0.02, alpha: 1)) :
                                    (active ? NetpaneTheme.textPrimary : NetpaneTheme.textSecondary)
                            )
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 5)
                            .background(
                                Capsule().fill(
                                    tab == .mapRule && active ? NetpaneTheme.amber :
                                        (active ? Color.white.opacity(0.14) : Color.clear)
                                )
                            )
                    }
                    .buttonStyle(.plain)
                }
            }
            .padding(3)
            .background(Capsule().fill(Color.black.opacity(0.28)))

            switch state.inspectorTab {
            case .request:
                requestInspectorView
            case .response:
                responseInspectorView
            case .mapRule:
                mapRuleEditorView
            }
        }
        .padding(13)
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
        .background(NetpaneTheme.inspectorSurface)
    }

    private var requestInspectorView: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 10) {
                if let flow = state.selectedFlow {
                    Text("\(flow.displayMethod) \(flow.host)\(flow.path)")
                        .font(.system(size: 12, weight: .bold, design: .monospaced))
                        .foregroundStyle(NetpaneTheme.textPrimary)
                        .textSelection(.enabled)
                    if let detail = state.selectedFlowDetail {
                        sectionLabel("REQUEST HEADERS")
                        ForEach(Array(detail.request_headers.enumerated()), id: \.offset) { _, pair in
                            if pair.count == 2 {
                                HStack(alignment: .top, spacing: 6) {
                                    Text(pair[0] + ":")
                                        .font(.system(size: 10.5, weight: .bold, design: .monospaced))
                                        .foregroundStyle(NetpaneTheme.sapphireBright)
                                    Text(pair[1])
                                        .font(.system(size: 10.5, design: .monospaced))
                                        .foregroundStyle(NetpaneTheme.textPrimary)
                                        .textSelection(.enabled)
                                }
                            }
                        }
                        if let body = detail.request_body.preview_utf8, !body.isEmpty {
                            sectionLabel("BODY")
                            Text(body)
                                .font(.system(size: 11, design: .monospaced))
                                .foregroundStyle(NetpaneTheme.textPrimary)
                                .padding(8)
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .background(RoundedRectangle(cornerRadius: 8).fill(NetpaneTheme.editorSurface))
                                .textSelection(.enabled)
                        }
                    }
                } else {
                    Text("Select a captured flow to inspect its request.")
                        .font(.system(size: 12))
                        .foregroundStyle(NetpaneTheme.textSecondary)
                }
            }
        }
    }

    private var responseInspectorView: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 10) {
                if let flow = state.selectedFlow {
                    if flow.isStream && !state.selectedStreamFrames.isEmpty {
                        sectionLabel("WS / SSE FRAMES (\(state.selectedStreamFrames.count))")
                        ForEach(state.selectedStreamFrames) { frame in
                            VStack(alignment: .leading, spacing: 2) {
                                HStack {
                                    Text("#\(frame.seq) \(frame.direction.uppercased())")
                                        .font(.system(size: 10, weight: .bold, design: .monospaced))
                                        .foregroundStyle(frame.direction == "client_to_server" ? NetpaneTheme.sapphireBright : NetpaneTheme.emeraldText)
                                    Spacer()
                                    Text("\(frame.payload_bytes) B")
                                        .font(.system(size: 10, design: .monospaced))
                                        .foregroundStyle(NetpaneTheme.textMuted)
                                }
                                Text(frame.preview_utf8 ?? "<binary>")
                                    .font(.system(size: 10.5, design: .monospaced))
                                    .foregroundStyle(NetpaneTheme.textPrimary)
                                    .textSelection(.enabled)
                            }
                            .padding(7)
                            .background(RoundedRectangle(cornerRadius: 7).fill(NetpaneTheme.editorSurface))
                        }
                    } else if let detail = state.selectedFlowDetail {
                        sectionLabel("RESPONSE HEADERS")
                        ForEach(Array(detail.response_headers.enumerated()), id: \.offset) { _, pair in
                            if pair.count == 2 {
                                HStack(alignment: .top, spacing: 6) {
                                    Text(pair[0] + ":")
                                        .font(.system(size: 10.5, weight: .bold, design: .monospaced))
                                        .foregroundStyle(NetpaneTheme.emeraldText)
                                    Text(pair[1])
                                        .font(.system(size: 10.5, design: .monospaced))
                                        .foregroundStyle(NetpaneTheme.textPrimary)
                                        .textSelection(.enabled)
                                }
                            }
                        }
                        if let body = detail.response_body.preview_utf8, !body.isEmpty {
                            sectionLabel("BODY PREVIEW")
                            Text(body)
                                .font(.system(size: 11, design: .monospaced))
                                .foregroundStyle(NetpaneTheme.textPrimary)
                                .padding(8)
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .background(RoundedRectangle(cornerRadius: 8).fill(NetpaneTheme.editorSurface))
                                .textSelection(.enabled)
                        }
                    }
                } else {
                    Text("Select a captured flow to inspect its response.")
                        .font(.system(size: 12))
                        .foregroundStyle(NetpaneTheme.textSecondary)
                }
            }
        }
    }

    private var mapRuleEditorView: some View {
        VStack(alignment: .leading, spacing: 9) {
            HStack(spacing: 8) {
                Text("Map Response Rule")
                    .font(.system(size: 13.5, weight: .bold))
                    .foregroundStyle(NetpaneTheme.textPrimary)
                Spacer()
                if state.rules.contains(where: { $0.id == state.editingRuleID }) {
                    Button {
                        state.deleteRule(id: state.editingRuleID)
                    } label: {
                        Image(systemName: "trash")
                            .font(.system(size: 11.5, weight: .semibold))
                            .foregroundStyle(NetpaneTheme.crimsonText)
                            .padding(5)
                            .background(Circle().fill(NetpaneTheme.crimson.opacity(0.14)))
                    }
                    .buttonStyle(.plain)
                    .help("Delete this rule")
                    .accessibilityLabel("Delete map rule")
                }
                NetpaneSwitch(isOn: $state.editingRuleEnabled, label: "Enable this map rule")
            }

            // Visible & editable URL Wildcard Pattern card (host glob + path pattern)
            VStack(alignment: .leading, spacing: 4) {
                Text("URL WILDCARD PATTERN")
                    .font(.system(size: 9.5, weight: .bold))
                    .foregroundStyle(NetpaneTheme.textSecondary)
                    .tracking(0.4)
                HStack(spacing: 6) {
                    TextField("*.example.com", text: $state.editingHostGlob)
                        .textFieldStyle(.plain)
                        .font(.system(size: 11.5, weight: .semibold, design: .monospaced))
                        .foregroundStyle(NetpaneTheme.textPrimary)
                        .frame(maxWidth: 140)
                        .accessibilityLabel("Rule host wildcard pattern")
                    Text("/")
                        .font(.system(size: 11.5, design: .monospaced))
                        .foregroundStyle(NetpaneTheme.textMuted)
                    TextField("/v2/rooms*", text: $state.editingPattern)
                        .textFieldStyle(.plain)
                        .font(.system(size: 11.5, weight: .semibold, design: .monospaced))
                        .foregroundStyle(NetpaneTheme.amberText)
                        .frame(maxWidth: .infinity)
                        .accessibilityLabel("Rule path wildcard pattern")
                }
            }
            .padding(8)
            .background(RoundedRectangle(cornerRadius: 8).fill(Color.black.opacity(0.28)))
            .overlay(RoundedRectangle(cornerRadius: 8).strokeBorder(NetpaneTheme.amber.opacity(0.35), lineWidth: 1))

            HStack(spacing: 8) {
                VStack(alignment: .leading, spacing: 3) {
                    Text("STATUS")
                        .font(.system(size: 9.5, weight: .bold))
                        .foregroundStyle(NetpaneTheme.textSecondary)
                    Picker("", selection: $state.editingStatusCode) {
                        Text("200 OK").tag(UInt16(200))
                        Text("201 Created").tag(UInt16(201))
                        Text("400 Bad Req").tag(UInt16(400))
                        Text("401 Unauth").tag(UInt16(401))
                        Text("403 Forbidden").tag(UInt16(403))
                        Text("404 Not Found").tag(UInt16(404))
                        Text("500 Error").tag(UInt16(500))
                        Text("503 Unavail").tag(UInt16(503))
                    }
                    .labelsHidden()
                    .pickerStyle(.menu)
                }
                .padding(8)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(RoundedRectangle(cornerRadius: 8).fill(Color.black.opacity(0.28)))
                .overlay(RoundedRectangle(cornerRadius: 8).strokeBorder(NetpaneTheme.cardBorder, lineWidth: 1))

                VStack(alignment: .leading, spacing: 3) {
                    Text("MODE")
                        .font(.system(size: 9.5, weight: .bold))
                        .foregroundStyle(NetpaneTheme.textSecondary)
                    Picker("", selection: $state.editingMode) {
                        ForEach(MapRuleEditorMode.allCases) { m in
                            Text(m.rawValue).tag(m)
                        }
                    }
                    .labelsHidden()
                    .pickerStyle(.menu)
                }
                .padding(8)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(RoundedRectangle(cornerRadius: 8).fill(Color.black.opacity(0.28)))
                .overlay(RoundedRectangle(cornerRadius: 8).strokeBorder(NetpaneTheme.cardBorder, lineWidth: 1))
            }

            if state.editingMode == .inlineJSON {
                MapResponseCodeEditor(text: $state.editingBodyText)
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                    .clipShape(RoundedRectangle(cornerRadius: 9, style: .continuous))
                    .overlay(RoundedRectangle(cornerRadius: 9, style: .continuous).strokeBorder(NetpaneTheme.amber.opacity(0.38), lineWidth: 1))
            } else if state.editingMode == .localFile {
                VStack(alignment: .leading, spacing: 6) {
                    sectionLabel("LOCAL FILE PATH")
                    TextField("/path/to/mock.json", text: $state.editingLocalPath)
                        .textFieldStyle(.roundedBorder)
                        .font(.system(size: 11.5, design: .monospaced))
                    Spacer()
                }
            } else {
                VStack(alignment: .leading, spacing: 6) {
                    sectionLabel("REMOTE TARGET HOST")
                    TextField("staging-api.example.com", text: $state.editingRemoteTarget)
                        .textFieldStyle(.roundedBorder)
                        .font(.system(size: 11.5, design: .monospaced))
                    Spacer()
                }
            }

            if let banner = state.ruleSaveBanner {
                Text(banner)
                    .font(.system(size: 11, weight: .semibold))
                    .foregroundStyle(banner.hasPrefix("Error") ? NetpaneTheme.crimsonText : NetpaneTheme.emeraldText)
            }

            HStack(spacing: 8) {
                Button {
                    state.saveCurrentMapRule()
                } label: {
                    Text("✓ Save Rule (⌘S)")
                        .font(.system(size: 12, weight: .bold))
                        .foregroundStyle(NetpaneTheme.amberText)
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 8)
                        .background(Capsule().fill(NetpaneTheme.amber.opacity(0.24)))
                        .overlay(Capsule().strokeBorder(NetpaneTheme.amber.opacity(0.60), lineWidth: 1))
                }
                .buttonStyle(.plain)
                .accessibilityLabel("Save Map Response rule")

                Button {
                    state.chooseLocalFileForMapRule()
                } label: {
                    Text("Choose File…")
                        .font(.system(size: 12, weight: .semibold))
                        .foregroundStyle(NetpaneTheme.textPrimary)
                        .padding(.horizontal, 12)
                        .padding(.vertical, 8)
                        .background(Capsule().fill(Color.white.opacity(0.08)))
                        .overlay(Capsule().strokeBorder(Color.white.opacity(0.18), lineWidth: 1))
                }
                .buttonStyle(.plain)
                .accessibilityLabel("Choose local file for map rule")
            }
        }
    }

    private func sectionLabel(_ title: String) -> some View {
        Text(title)
            .font(.system(size: 9.5, weight: .bold))
            .foregroundStyle(NetpaneTheme.textSecondary)
            .tracking(0.5)
    }
}

/// Bridges an `NSWindow` reference into SwiftUI for activation-policy reconciliation on `⌘W`.
struct WindowAccessor: NSViewRepresentable {
    var onWindow: (NSWindow) -> Void

    func makeNSView(context: Context) -> NSView {
        let view = NSView()
        DispatchQueue.main.async {
            if let window = view.window {
                onWindow(window)
            }
        }
        return view
    }

    func updateNSView(_ view: NSView, context: Context) {
        if let window = view.window {
            onWindow(window)
        }
    }
}
