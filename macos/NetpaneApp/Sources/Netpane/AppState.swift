import AppKit
import Foundation
import NetpaneCore
import SwiftUI

enum InspectorTab: String, CaseIterable, Identifiable {
    case request = "Request"
    case response = "Response"
    case mapRule = "Map Rule"

    var id: String { rawValue }
}

enum MapRuleEditorMode: String, CaseIterable, Identifiable {
    case inlineJSON = "Inline JSON"
    case localFile = "Local File"
    case mapRemote = "Map Remote"

    var id: String { rawValue }
}

@MainActor
final class WindowCoordinator: NSObject, ObservableObject, NSWindowDelegate {
    private var openStudioHandler: (() -> Void)?
    private var openSettingsHandler: (() -> Void)?
    private var studioWindow: NSWindow?
    private var observedWindows = Set<ObjectIdentifier>()

    func register(openStudio: @escaping () -> Void, openSettings: @escaping () -> Void) {
        self.openStudioHandler = openStudio
        self.openSettingsHandler = openSettings
    }

    func registerWindow(_ window: NSWindow) {
        let id = ObjectIdentifier(window)
        guard !observedWindows.contains(id) else { return }
        observedWindows.insert(id)
        if window.identifier?.rawValue == "split-studio" || window.title.contains("Netpane Studio") {
            studioWindow = window
        }
        NotificationCenter.default.addObserver(
            forName: NSWindow.willCloseNotification,
            object: window,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor in
                self?.reconcileActivationPolicy(excluding: window)
            }
        }
    }

    func openSplitStudio(appState: AppState, filterApp: AppRadarDisplayItem? = nil) {
        if let app = filterApp {
            appState.selectedAppFilter = app
        }
        NSApp.setActivationPolicy(.regular)
        openStudioHandler?()
        DispatchQueue.main.async {
            NSApp.activate(ignoringOtherApps: true)
            if let win = NSApp.windows.first(where: { $0.title.contains("Netpane Studio") }) {
                win.makeKeyAndOrderFront(nil)
            }
        }
    }

    func openSettingsWindow() {
        NSApp.setActivationPolicy(.regular)
        NSApp.activate(ignoringOtherApps: true)
        openSettingsHandler?()
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.05) {
            NSApp.activate(ignoringOtherApps: true)
            if let win = NSApp.windows.first(where: {
                $0.title.lowercased().contains("settings") || $0.title.lowercased().contains("preferences")
            }) {
                win.makeKeyAndOrderFront(nil)
            }
        }
    }

    private func reconcileActivationPolicy(excluding closing: NSWindow) {
        DispatchQueue.main.async {
            let remainingVisible = NSApp.windows.filter { win in
                win !== closing
                    && win.isVisible
                    && !win.className.contains("StatusBarWindow")
                    && !win.className.contains("MenuBarExtra")
                    && (win.title.contains("Netpane Studio") || win.title.lowercased().contains("settings"))
            }
            if remainingVisible.isEmpty {
                NSApp.setActivationPolicy(.accessory)
            }
        }
    }
}

@MainActor
final class AppState: ObservableObject {
    let engine = NetpaneEngineClient()
    let vault: ProfileVault
    let batcher = FlowBatcher()
    let distributionMode: NetpaneDistributionMode
    let bookmarkStore: SecurityScopedBookmarkStore
    let proxyManager = TransparentProxyManagerController()
    lazy var transport = HybridMASEngineTransport(localEngine: engine)
    var onOpenSettingsRequested: ((Int) -> Void)?

    // Core Engine Status
    @Published var proxyPort: UInt16 = 9090
    @Published var systemProxyEnabled: Bool = false
    @Published var watchdogActive: Bool = false
    @Published var capturePaused: Bool = false
    @Published var sslProxyingEnabled: Bool = true
    @Published var honorSystemBypass: Bool = true
    @Published var mapRulesEnabled: Bool = true
    @Published var appRadarEnabled: Bool = false
    @Published var statusError: String?
    @Published var requestedSettingsTab: Int?
    @Published var caTrustFeedback: String?
    @Published var caGuidanceAmberNote: String?
    @Published var copiedTerminalEnvBanner: String?

    // Profiles
    @Published var profiles: [ProxyProfile] = []
    @Published var activeProfileID: UUID?
    @Published var isTestingProfileID: UUID?

    // Flows & Filters
    @Published var allFlows: [FlowRowDTO] = []
    @Published var selectedFlowID: UInt64?
    @Published var selectedFlowDetail: FlowDetailDTO?
    @Published var selectedStreamFrames: [StreamFrameDTO] = []
    @Published var searchText: String = ""
    @Published var statusFilter: FlowStatusFilter = .all
    @Published var selectedAppFilter: AppRadarDisplayItem? {
        didSet {
            guard distributionMode == .mas, !isDemoMode, oldValue != selectedAppFilter else { return }
            let signingID = selectedAppFilter?.bundleID
            Task { @MainActor [weak self] in
                guard let self else { return }
                await self.transport.setSoloApp(signingID: signingID, controller: self.proxyManager)
            }
        }
    }
    @Published var totalFlowCount: Int = 0
    @Published var searchFieldFocusNonce: Int = 0

    // Rules & Inspector Map Response Editor
    @Published var rules: [RuleEntryDTO] = []
    @Published var activeMapRuleCount: Int = 0
    @Published var inspectorTab: InspectorTab = .mapRule
    @Published var editingRuleID: String = ""
    @Published var editingRuleEnabled: Bool = true
    @Published var editingPattern: String = "/*"
    @Published var editingHostGlob: String = "*"
    @Published var editingStatusCode: UInt16 = 200
    @Published var editingMode: MapRuleEditorMode = .inlineJSON
    @Published var editingBodyText: String = "{\n  \"ok\": true\n}"
    @Published var editingLocalPath: String = ""
    @Published var editingRemoteTarget: String = ""
    @Published var ruleSaveBanner: String?

    // App Radar
    @Published var activeApps: [AppRadarDisplayItem] = []
    @Published var totalUploadRateText: String = "0 KB/s"
    @Published var totalDownloadRateText: String = "0 KB/s"

    // Sheets & Cert
    @Published var showAddProxySheet: Bool = false
    @Published var certStatus: CaCertStatusDTO?
    @Published var showLatencyInMenuBar: Bool = true
    @Published var showSpeedInMenuBar: Bool = true
    @Published var menuBarStatusMessage: String?

    private var pollTimer: Timer?
    private var appMetadataCache: [String: (name: String, bundleID: String?, path: String?, cachedAt: Date)] = [:]
    private var iconCache: [String: NSImage] = [:]
    private var isDemoMode: Bool = false
    private var hasBooted: Bool = false
    private var refreshInFlight: Bool = false
    private var isHandingOffToExtension: Bool = false

    var activeProfile: ProxyProfile? {
        profiles.first { $0.id == activeProfileID }
    }

    var mapRules: [RuleEntryDTO] {
        rules.filter(\.isMapRule)
    }

    var filteredFlows: [FlowRowDTO] {
        FlowFilterEngine.filter(
            flows: allFlows,
            searchText: searchText,
            statusFilter: statusFilter,
            appPid: selectedAppFilter?.pid
        )
    }

    var selectedFlow: FlowRowDTO? {
        guard let id = selectedFlowID else { return nil }
        return allFlows.first { $0.id == id }
    }

    init(
        vault: ProfileVault? = nil,
        distributionMode: NetpaneDistributionMode = .current,
        bookmarkStore: SecurityScopedBookmarkStore? = nil
    ) {
        self.distributionMode = distributionMode
        self.vault = vault ?? ProfileVault(
            metadataURL: ProfileVault.defaultMetadataURL(),
            secretStore: SecretStoreFactory.makeDefault()
        )
        self.bookmarkStore = bookmarkStore ?? SecurityScopedBookmarkStore()
        self.profiles = self.vault.list()
        self.sslProxyingEnabled = distributionMode.defaultSslProxyingEnabled
        self.proxyManager.onStatusChange = { [weak self] status in
            guard let self, self.distributionMode == .mas, !self.isDemoMode, self.hasBooted else { return }
            if status == .disconnected && !self.isHandingOffToExtension {
                self.systemProxyEnabled = false
                self.startLocalStandbyEngine()
            } else if status == .connected {
                self.systemProxyEnabled = true
                Task { @MainActor [weak self] in
                    guard let self else { return }
                    if let snap = await self.transport.listRules(controller: self.proxyManager) {
                        self.applyRulesSnapshot(snap)
                    }
                    await self.refreshCertStatusAsync()
                }
            }
        }
    }

    func bootEngine(listenPort: UInt16 = 9090, startPolling: Bool = true) {
        guard !hasBooted else { return }
        hasBooted = true
        self.proxyPort = listenPort
        if distributionMode == .mas {
            setenv("NETPANE_SANDBOXED", "1", 1)
            for id in bookmarkStore.allRecords().keys {
                _ = try? bookmarkStore.resolveAndSync(ruleID: id)
            }
        }
        if startLocalStandbyEngine() {
            if startPolling {
                self.startPolling()
            }
        } else {
            hasBooted = false
            statusError = "Failed to start embedded Rust proxy on port \(listenPort)."
        }
    }

    @discardableResult
    private func startLocalStandbyEngine() -> Bool {
        let runtimeDir = ProcessInfo.processInfo.environment["NETPANE_RUNTIME_DIR"]
            ?? (distributionMode == .mas ? AppGroupStorage.containerURL().path : nil)
        let caDir = distributionMode == .mas ? AppGroupStorage.caDirectory().path : nil
        guard engine.start(
            listenPort: proxyPort,
            runtimeDir: runtimeDir,
            caDir: caDir,
            sslProxyingEnabled: sslProxyingEnabled,
            loadPersistedRules: true
        ) else {
            return false
        }
        engine.setAppRadarEnabled(appRadarEnabled)
        engine.setCapturePaused(capturePaused)
        if let active = activeProfile {
            _ = engine.setUpstreamProxy(vault.resolveDTO(for: active))
        }
        if let st = engine.status() {
            applyStatus(st)
        }
        if let snap = engine.listRules() {
            applyRulesSnapshot(snap)
        }
        refreshCertStatus()
        return true
    }

    func shutdown() {
        pollTimer?.invalidate()
        pollTimer = nil
        engine.stop()
    }

    func startPolling() {
        pollTimer?.invalidate()
        pollTimer = Timer.scheduledTimer(withTimeInterval: 0.25, repeats: true) { [weak self] _ in
            Task { @MainActor in
                self?.refreshTick()
            }
        }
    }

    func refreshTick() {
        guard !isDemoMode, !refreshInFlight else { return }
        refreshInFlight = true
        let radarOn = self.appRadarEnabled
        let selectedID = self.selectedFlowID

        if distributionMode == .mas && proxyManager.isConnected {
            Task { @MainActor [weak self] in
                guard let self else { return }
                defer { self.refreshInFlight = false }
                let status = await self.transport.status(controller: self.proxyManager)
                let rows = await self.transport.queryFlows(limit: 250, controller: self.proxyManager)
                let radar = radarOn ? await self.transport.appRadarSnapshot(controller: self.proxyManager) : []
                var frames: [StreamFrameDTO]?
                if let sid = selectedID,
                   let flow = rows.first(where: { $0.id == sid }),
                   flow.isStream {
                    frames = await self.transport.getStreamFrames(flowID: sid, controller: self.proxyManager)?.frames
                }
                await self.batcher.enqueue(rows)
                let drained = await self.batcher.drainSorted()
                if let status {
                    self.applyStatus(status)
                    self.systemProxyEnabled = true
                }
                if rows.isEmpty && !self.allFlows.isEmpty {
                    self.allFlows = []
                } else if !drained.isEmpty {
                    self.allFlows = drained
                }
                if self.selectedFlowID == nil, let first = self.allFlows.first {
                    self.selectFlow(first.id)
                } else if let frames {
                    self.selectedStreamFrames = frames
                }
                if self.appRadarEnabled {
                    self.refreshAppRadarDisplay(radar)
                }
            }
            return
        }

        let eng = self.engine
        Task.detached(priority: .utility) { [weak self] in
            let status = eng.status()
            let rows = eng.queryFlows(limit: 250)
            let radar = radarOn ? eng.appRadarSnapshot() : []
            let frames: [StreamFrameDTO]? = {
                guard let sid = selectedID,
                      let flow = rows.first(where: { $0.id == sid }),
                      flow.isStream else { return nil }
                return eng.getStreamFrames(flowID: sid)?.frames
            }()
            guard let self else { return }
            await self.batcher.enqueue(rows)
            let drained = await self.batcher.drainSorted()
            await MainActor.run {
                defer { self.refreshInFlight = false }
                if let status {
                    self.applyStatus(status)
                }
                if rows.isEmpty && !self.allFlows.isEmpty {
                    self.allFlows = []
                } else if !drained.isEmpty {
                    self.allFlows = drained
                }
                if self.selectedFlowID == nil, let first = self.allFlows.first {
                    self.selectFlow(first.id)
                } else if let frames {
                    self.selectedStreamFrames = frames
                }
                if self.appRadarEnabled {
                    self.refreshAppRadarDisplay(radar)
                }
            }
        }
    }

    func applyStatus(_ st: EngineStatusDTO) {
        proxyPort = st.proxy_port
        systemProxyEnabled = st.system_proxy_enabled
        watchdogActive = st.watchdog_active
        capturePaused = st.capture_paused
        sslProxyingEnabled = st.ssl_proxying_enabled
        honorSystemBypass = st.honor_system_bypass
        mapRulesEnabled = st.map_rules_enabled
        appRadarEnabled = st.app_radar_enabled
        totalFlowCount = max(st.flow_count, allFlows.count)
        activeMapRuleCount = st.active_map_rule_count
    }

    func applyRulesSnapshot(_ snap: RulesSnapshotDTO) {
        sslProxyingEnabled = snap.ssl_proxying_enabled
        honorSystemBypass = snap.honor_system_bypass
        mapRulesEnabled = snap.map_rules_enabled
        activeMapRuleCount = snap.active_map_rule_count
        rules = snap.rules
    }

    func toggleSystemProxy(_ enabled: Bool) {
        statusError = nil
        if isDemoMode {
            systemProxyEnabled = enabled
            watchdogActive = enabled
            return
        }
        if distributionMode == .mas {
            if enabled {
                let port = proxyPort
                let ssl = sslProxyingEnabled
                let radar = appRadarEnabled
                let upstream = activeProfile.map { vault.resolveDTO(for: $0) }
                isHandingOffToExtension = true
                // Free the local standby listener so NetpaneProxyExtension.appex can bind cleanly.
                engine.stop()
                Task { @MainActor [weak self] in
                    guard let self else { return }
                    defer { self.isHandingOffToExtension = false }
                    let res = await self.proxyManager.enableSystemCapture(
                        listenPort: port,
                        sslProxyingEnabled: ssl,
                        appRadarEnabled: radar,
                        upstreamProxy: upstream
                    )
                    switch res {
                    case .success:
                        self.systemProxyEnabled = true
                    case .failure(let err):
                        self.systemProxyEnabled = false
                        self.statusError = err.localizedDescription
                        _ = self.startLocalStandbyEngine()
                    }
                }
            } else {
                proxyManager.disableSystemCapture()
                systemProxyEnabled = false
                if !proxyManager.isConnected {
                    _ = startLocalStandbyEngine()
                }
            }
            return
        }
        let eng = self.engine
        Task.detached(priority: .userInitiated) { [weak self] in
            let result = eng.setSystemProxy(enabled: enabled)
            let refreshed = eng.status()
            guard let self else { return }
            await MainActor.run {
                switch result {
                case .success:
                    self.systemProxyEnabled = enabled
                    if let refreshed { self.applyStatus(refreshed) }
                case .failure(let err):
                    self.statusError = err.message
                }
            }
        }
    }

    func setHonorSystemBypass(_ enabled: Bool) {
        honorSystemBypass = enabled
        guard !isDemoMode else { return }
        let ssl = sslProxyingEnabled
        if distributionMode == .mas {
            Task { @MainActor [weak self] in
                guard let self else { return }
                if let snap = await self.transport.updateSslSettings(
                    sslEnabled: ssl,
                    honorSystemBypass: enabled,
                    controller: self.proxyManager
                ) {
                    self.applyRulesSnapshot(snap)
                }
            }
            return
        }
        let eng = self.engine
        Task.detached(priority: .userInitiated) { [weak self] in
            let snap = eng.updateSslSettings(sslEnabled: ssl, honorSystemBypass: enabled)
            guard let self, let snap else { return }
            await MainActor.run {
                self.applyRulesSnapshot(snap)
            }
        }
    }

    func toggleCapturePaused() {
        capturePaused.toggle()
        guard !isDemoMode else { return }
        let paused = capturePaused
        if distributionMode == .mas {
            Task { @MainActor [weak self] in
                guard let self else { return }
                await self.transport.setCapturePaused(paused, controller: self.proxyManager)
            }
        } else {
            engine.setCapturePaused(paused)
        }
    }

    func toggleSslProxying() {
        let next = !sslProxyingEnabled
        if next && distributionMode == .mas && certStatus?.trusted_in_os != true {
            caGuidanceAmberNote = "Trust Netpane Root CA in Keychain Access before enabling HTTPS decryption."
            requestedSettingsTab = 1
            onOpenSettingsRequested?(1)
            return
        }
        caGuidanceAmberNote = nil
        sslProxyingEnabled = next
        guard !isDemoMode else { return }
        if distributionMode == .mas {
            Task { @MainActor [weak self] in
                guard let self else { return }
                if let snap = await self.transport.setSslProxying(next, controller: self.proxyManager) {
                    self.applyRulesSnapshot(snap)
                }
            }
        } else if let snap = engine.setSslProxying(enabled: next) {
            applyRulesSnapshot(snap)
        }
    }

    func toggleMapRulesEnabled() {
        let next = !mapRulesEnabled
        mapRulesEnabled = next
        guard !isDemoMode else { return }
        if distributionMode == .mas {
            Task { @MainActor [weak self] in
                guard let self else { return }
                if let snap = await self.transport.setMapRulesEnabled(next, controller: self.proxyManager) {
                    self.applyRulesSnapshot(snap)
                }
            }
        } else if let snap = engine.setMapRulesEnabled(next) {
            applyRulesSnapshot(snap)
        }
    }

    func toggleAppRadar(_ enabled: Bool) {
        appRadarEnabled = enabled
        if !isDemoMode {
            if distributionMode == .mas {
                Task { @MainActor [weak self] in
                    guard let self else { return }
                    await self.transport.setAppRadarEnabled(enabled, controller: self.proxyManager)
                }
            } else {
                engine.setAppRadarEnabled(enabled)
            }
        }
        if !enabled {
            activeApps = []
            selectedAppFilter = nil
            totalUploadRateText = "0 KB/s"
            totalDownloadRateText = "0 KB/s"
        }
    }

    func clearFlows() {
        allFlows = []
        selectedFlowID = nil
        selectedFlowDetail = nil
        selectedStreamFrames = []
        totalFlowCount = 0
        guard !isDemoMode else { return }
        if distributionMode == .mas {
            Task { @MainActor [weak self] in
                guard let self else { return }
                await self.transport.clearFlows(controller: self.proxyManager)
            }
        } else {
            engine.clearFlows()
        }
    }

    func selectFlow(_ id: UInt64) {
        selectedFlowID = id
        guard !isDemoMode else { return }
        let isStream = allFlows.first(where: { $0.id == id })?.isStream ?? false
        if distributionMode == .mas {
            Task { @MainActor [weak self] in
                guard let self else { return }
                let detail = await self.transport.getFlowDetail(flowID: id, controller: self.proxyManager)
                let frames: [StreamFrameDTO]
                if isStream {
                    frames = await self.transport.getStreamFrames(flowID: id, controller: self.proxyManager)?.frames ?? []
                } else {
                    frames = []
                }
                if self.selectedFlowID == id {
                    self.selectedFlowDetail = detail
                    self.selectedStreamFrames = frames
                }
            }
        } else {
            selectedFlowDetail = engine.getFlowDetail(flowID: id)
            if isStream {
                selectedStreamFrames = engine.getStreamFrames(flowID: id)?.frames ?? []
            } else {
                selectedStreamFrames = []
            }
        }
    }

    func activateProfile(_ profile: ProxyProfile) {
        activeProfileID = profile.id
        guard !isDemoMode else { return }
        let dto = vault.resolveDTO(for: profile)
        if distributionMode == .mas {
            Task { @MainActor [weak self] in
                guard let self else { return }
                await self.transport.setUpstreamProxy(dto, controller: self.proxyManager)
            }
        } else {
            _ = engine.setUpstreamProxy(dto)
        }
    }

    func deactivateProxyToDirect() {
        activeProfileID = nil
        guard !isDemoMode else { return }
        if distributionMode == .mas {
            Task { @MainActor [weak self] in
                guard let self else { return }
                await self.transport.setUpstreamProxy(nil, controller: self.proxyManager)
            }
        } else {
            _ = engine.setUpstreamProxy(nil)
        }
    }

    func saveAndActivateProfile(_ profile: ProxyProfile, password: String?) {
        do {
            let saved = try vault.upsert(profile, password: password)
            profiles = vault.list()
            activateProfile(saved)
        } catch {
            statusError = error.localizedDescription
        }
    }

    func deleteProfile(_ profile: ProxyProfile) {
        try? vault.delete(id: profile.id)
        profiles = vault.list()
        if activeProfileID == profile.id {
            deactivateProxyToDirect()
        }
    }

    func testProfile(_ profile: ProxyProfile) {
        isTestingProfileID = profile.id
        let dto = vault.resolveDTO(for: profile)
        Task.detached { [weak self] in
            let res = NetpaneEngineClient.probeProxy(config: dto)
            guard let self else { return }
            await MainActor.run {
                self.isTestingProfileID = nil
                try? self.vault.updateProbeResult(id: profile.id, result: res)
                self.profiles = self.vault.list()
            }
        }
    }

    func createMapResponseFromSelectedFlow() {
        guard let flow = selectedFlow else {
            inspectorTab = .mapRule
            return
        }
        editingRuleID = "map-\(flow.host)-\(flow.path.replacingOccurrences(of: "/", with: "_"))".prefix(80).description
        editingRuleEnabled = true
        editingHostGlob = flow.host
        let cleanPath = flow.path.split(separator: "?").first.map(String.init) ?? flow.path
        editingPattern = cleanPath.hasSuffix("*") ? cleanPath : "\(cleanPath)*"
        editingStatusCode = flow.status_code ?? 200
        editingMode = .inlineJSON
        if let preview = selectedFlowDetail?.response_body.preview_utf8, !preview.isEmpty {
            editingBodyText = preview
        }
        inspectorTab = .mapRule
    }

    func openRuleForEditing(_ rule: RuleEntryDTO) {
        editingRuleID = rule.id
        editingRuleEnabled = rule.enabled
        editingHostGlob = rule.match_spec.host_glob ?? "*"
        editingPattern = rule.match_spec.path_glob ?? "*"
        editingStatusCode = rule.action.status_code ?? 200
        switch rule.action.kind {
        case "map_local":
            editingMode = .localFile
            editingLocalPath = rule.action.local_path ?? ""
        case "map_remote":
            editingMode = .mapRemote
            editingRemoteTarget = rule.action.target_host ?? ""
        default:
            editingMode = .inlineJSON
            editingBodyText = rule.action.body_utf8 ?? "{}"
        }
        inspectorTab = .mapRule
    }

    func saveCurrentMapRule() {
        let id = editingRuleID.trimmingCharacters(in: .whitespaces).isEmpty
            ? "map-\(UUID().uuidString.prefix(8))"
            : editingRuleID
        editingRuleID = id

        let action: RuleActionDTO
        switch editingMode {
        case .inlineJSON:
            action = RuleActionDTO(
                kind: "map_response",
                status_code: editingStatusCode,
                headers: [["content-type", "application/json; charset=utf-8"]],
                body_utf8: editingBodyText
            )
        case .localFile:
            action = RuleActionDTO(
                kind: "map_local",
                status_code: editingStatusCode,
                local_path: editingLocalPath
            )
        case .mapRemote:
            let host = editingRemoteTarget.trimmingCharacters(in: .whitespaces)
            action = RuleActionDTO(
                kind: "map_remote",
                target_host: host.isEmpty ? "127.0.0.1" : host
            )
        }

        let entry = RuleEntryDTO(
            id: id,
            name: editingPattern,
            enabled: editingRuleEnabled,
            source: "user",
            priority: 100,
            match_spec: MatchSpecDTO(
                host_glob: editingHostGlob.trimmingCharacters(in: .whitespaces).isEmpty ? nil : editingHostGlob.trimmingCharacters(in: .whitespaces),
                path_glob: editingPattern.trimmingCharacters(in: .whitespaces).isEmpty ? nil : editingPattern.trimmingCharacters(in: .whitespaces)
            ),
            action: action
        )

        if isDemoMode {
            if let idx = rules.firstIndex(where: { $0.id == entry.id }) {
                rules[idx] = entry
            } else {
                rules.insert(entry, at: 0)
            }
            activeMapRuleCount = rules.filter { $0.enabled && $0.isMapRule }.count
            ruleSaveBanner = "Rule saved"
            return
        }

        if distributionMode == .mas {
            Task { @MainActor [weak self] in
                guard let self else { return }
                switch await self.transport.upsertRule(entry, controller: self.proxyManager) {
                case .success(let snap):
                    self.applyRulesSnapshot(snap)
                    self.ruleSaveBanner = "Rule saved"
                    DispatchQueue.main.asyncAfter(deadline: .now() + 2.0) { [weak self] in
                        if self?.ruleSaveBanner == "Rule saved" {
                            self?.ruleSaveBanner = nil
                        }
                    }
                case .failure(let err):
                    self.ruleSaveBanner = "Error: \(err.message)"
                }
            }
            return
        }

        switch engine.upsertRule(entry) {
        case .success(let snap):
            applyRulesSnapshot(snap)
            ruleSaveBanner = "Rule saved"
            DispatchQueue.main.asyncAfter(deadline: .now() + 2.0) { [weak self] in
                if self?.ruleSaveBanner == "Rule saved" {
                    self?.ruleSaveBanner = nil
                }
            }
        case .failure(let err):
            ruleSaveBanner = "Error: \(err.message)"
        }
    }

    func chooseLocalFileForMapRule() {
        let panel = NSOpenPanel()
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = false
        if panel.runModal() == .OK, let url = panel.url {
            let targetRuleID = editingRuleID.trimmingCharacters(in: .whitespaces).isEmpty
                ? "map-\(UUID().uuidString.prefix(8))"
                : editingRuleID
            editingRuleID = targetRuleID
            editingMode = .localFile
            if distributionMode == .mas {
                do {
                    let record = try bookmarkStore.registerFile(url: url, forRuleID: targetRuleID)
                    editingLocalPath = bookmarkStore.stagedFileURL(for: record).path
                    ruleSaveBanner = "Staged local file securely for sandboxed proxy."
                } catch {
                    ruleSaveBanner = "Error: \(error.localizedDescription)"
                }
            } else {
                editingLocalPath = url.path
            }
        }
    }

    func deleteRule(id: String) {
        bookmarkStore.deleteRule(ruleID: id)
        if isDemoMode {
            rules.removeAll { $0.id == id }
            activeMapRuleCount = rules.filter { $0.enabled && $0.isMapRule }.count
            return
        }
        if distributionMode == .mas {
            Task { @MainActor [weak self] in
                guard let self else { return }
                if let snap = await self.transport.deleteRule(id: id, controller: self.proxyManager) {
                    self.applyRulesSnapshot(snap)
                }
            }
        } else if let snap = engine.deleteRule(id: id) {
            applyRulesSnapshot(snap)
        }
    }

    func refreshCertStatus() {
        if distributionMode == .mas && proxyManager.isConnected {
            Task { @MainActor [weak self] in
                await self?.refreshCertStatusAsync()
            }
            return
        }
        certStatus = engine.certStatus()
    }

    private func refreshCertStatusAsync() async {
        certStatus = await transport.certStatus(controller: proxyManager)
    }

    func installRootCA() {
        if distributionMode == .mas {
            exportAndOpenRootCA()
            return
        }
        switch engine.installCA() {
        case .success(let msg):
            menuBarStatusMessage = msg
            refreshCertStatus()
        case .failure(let err):
            menuBarStatusMessage = err.message
        }
    }

    func exportAndOpenRootCA() {
        if distributionMode == .mas {
            Task { @MainActor [weak self] in
                guard let self else { return }
                let dto = await self.transport.generateVerifyCert(controller: self.proxyManager)
                self.presentExportRootCAPanel(verifyDTO: dto)
            }
            return
        }
        presentExportRootCAPanel(verifyDTO: engine.generateEphemeralVerifyCert())
    }

    private func presentExportRootCAPanel(verifyDTO: EphemeralVerifyCertDTO?) {
        let rootDER: Data?
        if let dto = verifyDTO,
           let decoded = Data(base64Encoded: dto.root_ca_der_base64) {
            rootDER = decoded
        } else if let derPath = certStatus?.cert_der_path {
            rootDER = try? Data(contentsOf: URL(fileURLWithPath: derPath))
        } else {
            rootDER = nil
        }

        guard let cerData = rootDER else {
            caTrustFeedback = "Root CA certificate is not yet available."
            return
        }

        let panel = NSSavePanel()
        panel.nameFieldStringValue = "Netpane-Local-Root-CA.cer"
        if panel.runModal() == .OK, let destURL = panel.url {
            do {
                try cerData.write(to: destURL, options: .atomic)
                caTrustFeedback = "Exported \(destURL.lastPathComponent). Opening Keychain Access…"
                let keychainApp = URL(fileURLWithPath: "/System/Applications/Utilities/Keychain Access.app")
                NSWorkspace.shared.open([destURL], withApplicationAt: keychainApp, configuration: NSWorkspace.OpenConfiguration()) { _, err in
                    if err != nil {
                        NSWorkspace.shared.open(destURL)
                    }
                }
            } catch {
                caTrustFeedback = "Failed to export Root CA: \(error.localizedDescription)"
            }
        }
    }

    func verifyRootCATrustStatus() {
        guard !isDemoMode else {
            let trusted = certStatus?.trusted_in_os ?? false
            caTrustFeedback = trusted
                ? "Verified via SecTrustEvaluateWithError for verify.netpane.local."
                : "Root CA is not marked Always Trust in Keychain Access yet."
            return
        }
        if distributionMode == .mas {
            Task { @MainActor [weak self] in
                guard let self else { return }
                let dto = await self.transport.generateVerifyCert(
                    host: RootCATrustVerifier.defaultVerifyHost,
                    controller: self.proxyManager
                )
                self.applyVerifyCertResult(dto)
            }
            return
        }
        applyVerifyCertResult(engine.generateEphemeralVerifyCert(host: RootCATrustVerifier.defaultVerifyHost))
    }

    private func applyVerifyCertResult(_ dto: EphemeralVerifyCertDTO?) {
        guard let dto else {
            caTrustFeedback = "Unable to generate ephemeral verification certificate."
            return
        }
        let result = RootCATrustVerifier.verify(using: dto)
        caTrustFeedback = result.detail
        if let existing = certStatus {
            certStatus = CaCertStatusDTO(
                exists: existing.exists,
                cert_pem_path: existing.cert_pem_path,
                cert_der_path: existing.cert_der_path,
                subject_cn: existing.subject_cn,
                fingerprint_sha256: existing.fingerprint_sha256,
                not_after_unix: existing.not_after_unix,
                trusted_in_os: result.trusted,
                trust_detail: result.detail,
                unknown_ca_hosts: existing.unknown_ca_hosts
            )
        }
        if result.trusted {
            caGuidanceAmberNote = nil
        }
    }

    func copyTerminalProxyEnv() {
        let snippet = TerminalEnvHelper.shellExportSnippet(port: proxyPort)
        let pb = NSPasteboard.general
        pb.clearContents()
        pb.setString(snippet, forType: .string)
        copiedTerminalEnvBanner = "Copied export ALL_PROXY / HTTP_PROXY / HTTPS_PROXY to clipboard."
        DispatchQueue.main.asyncAfter(deadline: .now() + 2.5) { [weak self] in
            if self?.copiedTerminalEnvBanner != nil {
                self?.copiedTerminalEnvBanner = nil
            }
        }
    }

    func exportHARWithSavePanel() {
        if distributionMode == .mas {
            Task { @MainActor [weak self] in
                guard let self,
                      let har = await self.transport.exportHAR(controller: self.proxyManager) else { return }
                let panel = NSSavePanel()
                panel.nameFieldStringValue = "netpane-session.har"
                if panel.runModal() == .OK, let url = panel.url {
                    try? har.data(using: .utf8)?.write(to: url, options: .atomic)
                }
            }
            return
        }
        guard let har = engine.exportHAR() else { return }
        let panel = NSSavePanel()
        panel.nameFieldStringValue = "netpane-session.har"
        if panel.runModal() == .OK, let url = panel.url {
            try? har.data(using: .utf8)?.write(to: url, options: .atomic)
        }
    }

    func appIcon(for item: AppRadarDisplayItem) -> NSImage {
        let key = item.bundleID ?? "pid:\(item.pid)"
        if let cached = iconCache[key] {
            return cached
        }
        let img: NSImage
        if let app = NSRunningApplication(processIdentifier: pid_t(item.pid)), let icon = app.icon {
            img = icon
        } else if let path = item.appPath, FileManager.default.fileExists(atPath: path) {
            img = NSWorkspace.shared.icon(forFile: path)
        } else if let bundleID = item.bundleID,
                  let appURL = NSWorkspace.shared.urlForApplication(withBundleIdentifier: bundleID) {
            img = NSWorkspace.shared.icon(forFile: appURL.path)
        } else {
            let symbolName: String
            let tint: NSColor
            let lower = item.displayName.lowercased()
            if lower.contains("safari") {
                symbolName = "safari.fill"
                tint = NSColor(calibratedRed: 0.25, green: 0.65, blue: 1.0, alpha: 1.0)
            } else if lower.contains("cursor") {
                symbolName = "cube.fill"
                tint = NSColor(calibratedRed: 0.68, green: 0.45, blue: 1.0, alpha: 1.0)
            } else if lower.contains("monopoly") || lower.contains("game") {
                symbolName = "gamecontroller.fill"
                tint = NSColor(calibratedRed: 0.96, green: 0.72, blue: 0.22, alpha: 1.0)
            } else {
                symbolName = "app.fill"
                tint = NSColor.secondaryLabelColor
            }
            let cfg = NSImage.SymbolConfiguration(pointSize: 15, weight: .semibold)
                .applying(NSImage.SymbolConfiguration(paletteColors: [tint]))
            img = NSImage(systemSymbolName: symbolName, accessibilityDescription: item.displayName)?
                .withSymbolConfiguration(cfg)
                ?? NSImage(size: NSSize(width: 18, height: 18))
        }
        iconCache[key] = img
        return img
    }

    private func refreshAppRadarDisplay(_ entries: [AppRadarEntryDTO]) {
        var totalTx = 0.0
        var totalRx = 0.0
        let now = Date()
        let items: [AppRadarDisplayItem] = entries.prefix(8).map { entry in
            totalTx += entry.tx_bytes_per_sec
            totalRx += entry.rx_bytes_per_sec
            let cacheKey = entry.app_id ?? "pid:\(entry.pid)"
            let cached = appMetadataCache[cacheKey]
            let meta: (name: String, bundleID: String?, path: String?, cachedAt: Date)
            if let c = cached, now.timeIntervalSince(c.cachedAt) < 30 {
                meta = c
            } else {
                let resolvedURL = entry.app_id.flatMap {
                    NSWorkspace.shared.urlForApplication(withBundleIdentifier: $0)
                }
                let running = entry.pid > 0 ? NSRunningApplication(processIdentifier: pid_t(entry.pid)) : nil
                let rawName = resolvedURL?.lastPathComponent
                    ?? running?.localizedName
                    ?? entry.path.map { URL(fileURLWithPath: $0).lastPathComponent }
                    ?? entry.app_id
                    ?? "PID \(entry.pid)"
                let name = rawName.hasSuffix(".app") ? rawName : (running?.bundleURL?.lastPathComponent ?? rawName)
                let newMeta = (
                    name: name,
                    bundleID: entry.app_id ?? running?.bundleIdentifier,
                    path: resolvedURL?.path ?? running?.bundleURL?.path ?? entry.path,
                    cachedAt: now
                )
                appMetadataCache[cacheKey] = newMeta
                meta = newMeta
            }
            return AppRadarDisplayItem(
                pid: entry.pid,
                displayName: meta.name,
                bundleID: meta.bundleID,
                appPath: meta.path,
                txBytesPerSec: entry.tx_bytes_per_sec,
                rxBytesPerSec: entry.rx_bytes_per_sec
            )
        }
        activeApps = items
        totalUploadRateText = AppRadarDisplayItem.formatRate(totalTx)
        totalDownloadRateText = AppRadarDisplayItem.formatRate(totalRx)
    }

    #if DEBUG || NETPANE_UI_VERIFY
    /// Populates realistic verification state for `--ui-verify-screenshots` (strictly isolated with mock env).
    func seedForUIVerification(masUntrustedCA: Bool = false) {
        isDemoMode = true
        proxyPort = 9090
        systemProxyEnabled = !masUntrustedCA
        watchdogActive = !masUntrustedCA
        capturePaused = false
        sslProxyingEnabled = !masUntrustedCA
        mapRulesEnabled = true
        appRadarEnabled = !masUntrustedCA
        totalFlowCount = 1420

        let sg = ProxyProfile(
            name: "SG-Fast SOCKS5",
            scheme: .socks5h,
            host: "198.51.100.12",
            port: 1080,
            username: "alice",
            hasPassword: true,
            countryCode: "SG",
            exitIP: "198.51.100.12",
            org: "Singtel",
            lastLatencyMs: 34,
            lastTlsVersion: "TLS 1.3",
            lastTestedAt: Date()
        )
        let us = ProxyProfile(
            name: "US-SanJose HTTPS",
            scheme: .https,
            host: "198.51.100.8",
            port: 8443,
            username: "dev",
            hasPassword: true,
            countryCode: "US",
            exitIP: "198.51.100.8",
            org: "Equinix",
            lastLatencyMs: 138,
            lastTlsVersion: "TLS 1.3"
        )
        let jp = ProxyProfile(
            name: "Tokyo WireProxy",
            scheme: .socks5,
            host: "203.0.113.9",
            port: 1085,
            countryCode: "JP",
            exitIP: "203.0.113.9",
            org: "Vultr",
            lastLatencyMs: 58,
            lastTlsVersion: "TLS 1.3"
        )
        profiles = [sg, us, jp]
        activeProfileID = sg.id

        let appGame = AppRadarDisplayItem(pid: 4101, displayName: "VietMonopoly.app", txBytesPerSec: 18_000, rxBytesPerSec: 130_480)
        let appCursor = AppRadarDisplayItem(pid: 4102, displayName: "Cursor.app", txBytesPerSec: 120_000, rxBytesPerSec: 719_680)
        let appSafari = AppRadarDisplayItem(pid: 4103, displayName: "Safari.app", txBytesPerSec: 48_000, rxBytesPerSec: 371_840)
        activeApps = [appGame, appCursor, appSafari]
        totalUploadRateText = "48 KB/s"
        totalDownloadRateText = "1.4 MB/s"

        let mappedJSON = """
        {
          "rooms": [
            {
              "code": "SAIGON99",
              "host": "Alice",
              "players": 4,
              "vip": true
            }
          ],
          "_mocked": true
        }
        """

        rules = [
            RuleEntryDTO(
                id: "mock-rooms",
                name: "/v2/rooms*",
                enabled: true,
                priority: 100,
                match_spec: MatchSpecDTO(host_glob: "game-api.hino.dev", path_glob: "/v2/rooms*"),
                action: RuleActionDTO(kind: "map_response", status_code: 200, headers: [["content-type", "application/json; charset=utf-8"]], body_utf8: mappedJSON)
            ),
            RuleEntryDTO(
                id: "mock-config",
                name: "/v1/config*",
                enabled: true,
                priority: 90,
                match_spec: MatchSpecDTO(host_glob: "cdn.hino.dev", path_glob: "/v1/config*"),
                action: RuleActionDTO(kind: "map_local", status_code: 200, local_path: "/tmp/mocks/config.json")
            ),
        ]
        activeMapRuleCount = 2
        editingRuleID = "mock-rooms"
        editingHostGlob = "game-api.hino.dev"
        editingPattern = "/v2/rooms*"
        editingStatusCode = 200
        editingMode = .inlineJSON
        editingBodyText = mappedJSON

        allFlows = [
            FlowRowDTO(
                id: 101, method: "GET", host: "game-api.hino.dev", path: "/v2/rooms?region=vn",
                status_code: 200, duration_ms: 28, matched_rule_id: "mock-rooms", matched_rule_action: "map_response", client_pid: 4101
            ),
            FlowRowDTO(
                id: 102, method: "POST", host: "game-api.hino.dev", path: "/v2/auth/attest",
                status_code: 200, duration_ms: 64, client_pid: 4101
            ),
            FlowRowDTO(
                id: 103, method: "WSS", scheme: "wss", host: "live.hino.dev", path: "/realtime/match_882",
                status_code: 101, duration_ms: nil, stream_kind: "websocket", stream_frame_count: 18, client_pid: 4101
            ),
            FlowRowDTO(
                id: 104, method: "GET", host: "cdn.hino.dev", path: "/bundles/tet-2027-manifest.json",
                status_code: 200, duration_ms: 19, client_pid: 4101
            ),
        ]
        selectedFlowID = 101
        selectedAppFilter = appGame
        selectedFlowDetail = FlowDetailDTO(
            summary: allFlows[0],
            request_headers: [["Host", "game-api.hino.dev"], ["Accept", "application/json"], ["User-Agent", "VietMonopoly/2.4"]],
            response_headers: [["Content-Type", "application/json; charset=utf-8"], ["X-Netpane-Rule", "mock-rooms"]],
            response_body: BodySliceInfoDTO(total_wire_bytes: UInt64(mappedJSON.utf8.count), captured_bytes: mappedJSON.utf8.count, preview_utf8: mappedJSON),
            timing: FlowTimingDTO(dns_connect_ms: 14, ttfb_ms: 26, transfer_ms: 2, total_ms: 28)
        )
        certStatus = CaCertStatusDTO(
            exists: true,
            cert_pem_path: "~/Library/Application Support/Netpane/ca/netpane-root-ca.pem",
            cert_der_path: "~/Library/Application Support/Netpane/ca/netpane-root-ca.der",
            subject_cn: "Netpane Root CA",
            fingerprint_sha256: "9b703aaf2d572e271bfc982dd9abf54009cd40238a7c12d9e41023f5a18c9012",
            not_after_unix: 1_900_000_000,
            trusted_in_os: !masUntrustedCA,
            trust_detail: masUntrustedCA
                ? "Not trusted yet. Follow steps 1 and 2 above, then verify."
                : "Trusted in macOS login keychain",
            unknown_ca_hosts: []
        )
        if masUntrustedCA {
            caTrustFeedback = "Waiting for Always Trust in Keychain Access…"
        }
    }
    #endif
}
