import Foundation
@preconcurrency import NetworkExtension

public enum TransparentProxyError: Error, LocalizedError, Sendable {
    case unavailable(String)
    case messageFailed(String)

    public var errorDescription: String? {
        switch self {
        case .unavailable(let msg), .messageFailed(let msg):
            return msg
        }
    }
}

/// Manages `NETransparentProxyManager` lifecycle and JSON-over-`sendProviderMessage` IPC
/// between the sandboxed Host App (`dev.hino.netpane`) and `NetpaneProxyExtension.appex`.
@MainActor
public final class TransparentProxyManagerController: ObservableObject {
    @Published public private(set) var vpnStatus: NEVPNStatus = .invalid
    @Published public private(set) var lastNotice: String?

    public var onStatusChange: ((NEVPNStatus) -> Void)?

    private var manager: NETransparentProxyManager?
    private nonisolated(unsafe) var statusObserver: NSObjectProtocol?
    private let encoder = JSONEncoder()

    public var isConnected: Bool {
        vpnStatus == .connected
    }

    public init() {}

    deinit {
        if let observer = statusObserver {
            NotificationCenter.default.removeObserver(observer)
        }
    }

    public static var isForbiddenByEnvironment: Bool {
        let env = ProcessInfo.processInfo.environment
        return env["NETPANE_FORBID_REAL_SYSPROXY"] == "1"
            || env["NETPANE_FORBID_REAL_SYSPROXY"]?.lowercased() == "true"
    }

    public func enableSystemCapture(
        listenPort: UInt16,
        sslProxyingEnabled: Bool,
        appRadarEnabled: Bool,
        upstreamProxy: UpstreamProxyDTO?
    ) async -> Result<Void, TransparentProxyError> {
        guard !Self.isForbiddenByEnvironment else {
            let msg = "System Transparent Proxy requires a signed MAS build with Network Extension provisioning. Local proxy :\(listenPort) remains active."
            lastNotice = msg
            return .failure(.unavailable(msg))
        }

        do {
            let managers = try await NETransparentProxyManager.loadAllFromPreferences()
            let extID = AppGroupStorage.proxyExtensionBundleID
            let mgr = managers.first { candidate in
                (candidate.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == extID
            } ?? NETransparentProxyManager()

            let proto = NETunnelProviderProtocol()
            proto.providerBundleIdentifier = extID
            proto.serverAddress = "Netpane Local Proxy"
            proto.providerConfiguration = [
                "listenPort": Int(listenPort),
                "appGroupID": AppGroupStorage.groupIdentifier ?? "",
                "sslProxyingEnabled": sslProxyingEnabled,
                "appRadarEnabled": appRadarEnabled,
            ]
            mgr.protocolConfiguration = proto
            mgr.localizedDescription = "Netpane Transparent Proxy"
            mgr.isEnabled = true

            try await mgr.saveToPreferences()
            try await mgr.loadFromPreferences()

            attach(manager: mgr)

            var startOptions: [String: NSObject] = [
                "listenPort": NSNumber(value: listenPort),
                "sslProxyingEnabled": NSNumber(value: sslProxyingEnabled),
                "appRadarEnabled": NSNumber(value: appRadarEnabled),
            ]
            if let upstreamProxy, let data = try? encoder.encode(upstreamProxy) {
                startOptions["upstreamProxyJSON"] = data as NSData
            }
            guard let session = mgr.connection as? NETunnelProviderSession else {
                let msg = "Unable to open Network Extension tunnel session."
                lastNotice = msg
                return .failure(.unavailable(msg))
            }
            try session.startVPNTunnel(options: startOptions)
            lastNotice = nil
            return .success(())
        } catch {
            let msg = "System Transparent Proxy requires a signed MAS build with Network Extension provisioning. Local proxy :\(listenPort) remains active."
            lastNotice = msg
            return .failure(.unavailable(msg))
        }
    }

    public func disableSystemCapture() {
        guard let session = manager?.connection as? NETunnelProviderSession else {
            vpnStatus = .disconnected
            onStatusChange?(.disconnected)
            return
        }
        session.stopVPNTunnel()
    }

    public func sendMessage(op: ProviderIPCOp, payload: Data? = nil) async -> Result<Data?, TransparentProxyError> {
        guard let session = manager?.connection as? NETunnelProviderSession,
              session.status == .connected else {
            return .failure(.unavailable("Transparent proxy extension is not connected."))
        }
        let req = ProviderIPCRequest(op: op, payload: payload)
        guard let rawReq = try? encoder.encode(req) else {
            return .failure(.messageFailed("Failed to encode IPC request."))
        }
        return await withCheckedContinuation { continuation in
            do {
                try session.sendProviderMessage(rawReq) { responseData in
                    guard let responseData,
                          let resp = try? JSONDecoder().decode(ProviderIPCResponse.self, from: responseData) else {
                        continuation.resume(returning: .failure(.messageFailed("Invalid IPC response from extension.")))
                        return
                    }
                    if resp.ok {
                        continuation.resume(returning: .success(resp.payload))
                    } else {
                        continuation.resume(returning: .failure(.messageFailed(resp.error ?? "Extension returned error.")))
                    }
                }
            } catch {
                continuation.resume(returning: .failure(.messageFailed(error.localizedDescription)))
            }
        }
    }

    private func attach(manager: NETransparentProxyManager) {
        self.manager = manager
        let initial = manager.connection.status
        self.vpnStatus = initial
        if let observer = statusObserver {
            NotificationCenter.default.removeObserver(observer)
        }
        statusObserver = NotificationCenter.default.addObserver(
            forName: .NEVPNStatusDidChange,
            object: manager.connection,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor [weak self] in
                guard let self else { return }
                let status = self.manager?.connection.status ?? .invalid
                self.vpnStatus = status
                self.onStatusChange?(status)
            }
        }
    }
}

/// Unified transport facade switching seamlessly between the `.appex` IPC tunnel
/// (when System Capture is ON) and the Host App's local standby engine (when OFF).
/// Covers all 20 `ProviderIPCOp` operations implemented by `TransparentProxyProvider`.
public final class HybridMASEngineTransport: @unchecked Sendable {
    public let localEngine: NetpaneEngineClient
    private let encoder = JSONEncoder()
    private let decoder = JSONDecoder()

    public init(localEngine: NetpaneEngineClient) {
        self.localEngine = localEngine
    }

    @MainActor
    public func status(controller: TransparentProxyManagerController) async -> EngineStatusDTO? {
        if controller.isConnected,
           case .success(let data?) = await controller.sendMessage(op: .status),
           let dto = try? decoder.decode(EngineStatusDTO.self, from: data) {
            return dto
        }
        return localEngine.status()
    }

    @MainActor
    public func queryFlows(limit: Int = 250, controller: TransparentProxyManagerController) async -> [FlowRowDTO] {
        if controller.isConnected,
           let payload = try? JSONSerialization.data(withJSONObject: ["limit": limit]),
           case .success(let data?) = await controller.sendMessage(op: .queryFlows, payload: payload),
           let resp = try? decoder.decode(FlowQueryResponseDTO.self, from: data) {
            return resp.flows
        }
        return localEngine.queryFlows(limit: limit)
    }

    @MainActor
    public func getFlowDetail(flowID: UInt64, controller: TransparentProxyManagerController) async -> FlowDetailDTO? {
        if controller.isConnected,
           let payload = try? encoder.encode(flowID),
           case .success(let data?) = await controller.sendMessage(op: .getFlowDetail, payload: payload),
           let dto = try? decoder.decode(FlowDetailDTO.self, from: data) {
            return dto
        }
        return localEngine.getFlowDetail(flowID: flowID)
    }

    @MainActor
    public func getStreamFrames(
        flowID: UInt64,
        sinceSeq: UInt32 = 0,
        limit: Int = 200,
        controller: TransparentProxyManagerController
    ) async -> StreamFramesResponseDTO? {
        if controller.isConnected,
           let payload = try? encoder.encode(ProviderStreamFramesQuery(flow_id: flowID, since_seq: sinceSeq, limit: limit)),
           case .success(let data?) = await controller.sendMessage(op: .getStreamFrames, payload: payload),
           let dto = try? decoder.decode(StreamFramesResponseDTO.self, from: data) {
            return dto
        }
        return localEngine.getStreamFrames(flowID: flowID, sinceSeq: sinceSeq, limit: limit)
    }

    @MainActor
    public func clearFlows(controller: TransparentProxyManagerController) async {
        if controller.isConnected {
            _ = await controller.sendMessage(op: .clearFlows)
            return
        }
        localEngine.clearFlows()
    }

    @MainActor
    public func setCapturePaused(_ paused: Bool, controller: TransparentProxyManagerController) async {
        if controller.isConnected,
           let payload = try? encoder.encode(paused) {
            _ = await controller.sendMessage(op: .setCapturePaused, payload: payload)
            return
        }
        localEngine.setCapturePaused(paused)
    }

    @MainActor
    public func setSslProxying(_ enabled: Bool, controller: TransparentProxyManagerController) async -> RulesSnapshotDTO? {
        if controller.isConnected,
           let payload = try? encoder.encode(enabled),
           case .success(let data?) = await controller.sendMessage(op: .setSslProxying, payload: payload),
           let snap = try? decoder.decode(RulesSnapshotDTO.self, from: data) {
            return snap
        }
        return localEngine.setSslProxying(enabled: enabled)
    }

    @MainActor
    public func updateSslSettings(
        sslEnabled: Bool,
        honorSystemBypass: Bool,
        controller: TransparentProxyManagerController
    ) async -> RulesSnapshotDTO? {
        if controller.isConnected,
           let payload = try? encoder.encode(ProviderSslSettingsPayload(
               ssl_proxying_enabled: sslEnabled,
               honor_system_bypass: honorSystemBypass
           )),
           case .success(let data?) = await controller.sendMessage(op: .updateSslSettings, payload: payload),
           let snap = try? decoder.decode(RulesSnapshotDTO.self, from: data) {
            return snap
        }
        return localEngine.updateSslSettings(sslEnabled: sslEnabled, honorSystemBypass: honorSystemBypass)
    }

    @MainActor
    public func setMapRulesEnabled(_ enabled: Bool, controller: TransparentProxyManagerController) async -> RulesSnapshotDTO? {
        if controller.isConnected,
           let payload = try? encoder.encode(enabled),
           case .success(let data?) = await controller.sendMessage(op: .setMapRulesEnabled, payload: payload),
           let snap = try? decoder.decode(RulesSnapshotDTO.self, from: data) {
            return snap
        }
        return localEngine.setMapRulesEnabled(enabled)
    }

    @MainActor
    public func setAppRadarEnabled(_ enabled: Bool, controller: TransparentProxyManagerController) async {
        if controller.isConnected,
           let payload = try? encoder.encode(enabled) {
            _ = await controller.sendMessage(op: .setAppRadarEnabled, payload: payload)
            return
        }
        localEngine.setAppRadarEnabled(enabled)
    }

    @MainActor
    public func appRadarSnapshot(controller: TransparentProxyManagerController) async -> [AppRadarEntryDTO] {
        if controller.isConnected,
           case .success(let data?) = await controller.sendMessage(op: .appRadarSnapshot),
           let entries = try? decoder.decode([AppRadarEntryDTO].self, from: data) {
            return entries
        }
        return localEngine.appRadarSnapshot()
    }

    @MainActor
    public func setSoloApp(signingID: String?, controller: TransparentProxyManagerController) async {
        if controller.isConnected,
           let payload = try? encoder.encode(ProviderSoloAppPayload(signing_id: signingID)) {
            _ = await controller.sendMessage(op: .setSoloApp, payload: payload)
        }
    }

    @MainActor
    public func setUpstreamProxy(_ dto: UpstreamProxyDTO?, controller: TransparentProxyManagerController) async {
        if controller.isConnected {
            let payload = dto.flatMap { try? encoder.encode($0) }
            _ = await controller.sendMessage(op: .setUpstreamProxy, payload: payload)
            return
        }
        _ = localEngine.setUpstreamProxy(dto)
    }

    @MainActor
    public func listRules(controller: TransparentProxyManagerController) async -> RulesSnapshotDTO? {
        if controller.isConnected,
           case .success(let data?) = await controller.sendMessage(op: .listRules),
           let snap = try? decoder.decode(RulesSnapshotDTO.self, from: data) {
            return snap
        }
        return localEngine.listRules()
    }

    @MainActor
    public func upsertRule(_ rule: RuleEntryDTO, controller: TransparentProxyManagerController) async -> Result<RulesSnapshotDTO, NetpaneEngineError> {
        if controller.isConnected {
            guard let payload = try? encoder.encode(rule) else {
                return .failure(NetpaneEngineError("Failed to encode rule"))
            }
            switch await controller.sendMessage(op: .upsertRule, payload: payload) {
            case .success(let data?):
                if let snap = try? decoder.decode(RulesSnapshotDTO.self, from: data) {
                    return .success(snap)
                }
                return .failure(NetpaneEngineError("Invalid rules snapshot from extension"))
            case .success(nil):
                return .failure(NetpaneEngineError("Empty response from extension"))
            case .failure(let err):
                return .failure(NetpaneEngineError(err.localizedDescription))
            }
        }
        return localEngine.upsertRule(rule)
    }

    @MainActor
    public func deleteRule(id: String, controller: TransparentProxyManagerController) async -> RulesSnapshotDTO? {
        if controller.isConnected,
           let payload = id.data(using: .utf8),
           case .success(let data?) = await controller.sendMessage(op: .deleteRule, payload: payload),
           let snap = try? decoder.decode(RulesSnapshotDTO.self, from: data) {
            return snap
        }
        return localEngine.deleteRule(id: id)
    }

    @MainActor
    public func certStatus(controller: TransparentProxyManagerController) async -> CaCertStatusDTO? {
        if controller.isConnected,
           case .success(let data?) = await controller.sendMessage(op: .certStatus),
           let dto = try? decoder.decode(CaCertStatusDTO.self, from: data) {
            return dto
        }
        return localEngine.certStatus()
    }

    @MainActor
    public func generateVerifyCert(
        host: String = RootCATrustVerifier.defaultVerifyHost,
        controller: TransparentProxyManagerController
    ) async -> EphemeralVerifyCertDTO? {
        if controller.isConnected,
           let payload = host.data(using: .utf8),
           case .success(let data?) = await controller.sendMessage(op: .generateVerifyCert, payload: payload),
           let dto = try? decoder.decode(EphemeralVerifyCertDTO.self, from: data) {
            return dto
        }
        return localEngine.generateEphemeralVerifyCert(host: host)
    }

    @MainActor
    public func exportHAR(controller: TransparentProxyManagerController) async -> String? {
        if controller.isConnected,
           case .success(let data?) = await controller.sendMessage(op: .exportHarToGroupFile),
           let result = try? decoder.decode(ProviderExportHarResult.self, from: data) {
            let fileURL = AppGroupStorage.containerURL().appendingPathComponent(result.relative_path)
            defer { try? FileManager.default.removeItem(at: fileURL) }
            return try? String(contentsOf: fileURL, encoding: .utf8)
        }
        return localEngine.exportHAR()
    }

    @MainActor
    public func terminalEnvBundle(controller: TransparentProxyManagerController) async -> TerminalEnvBundleDTO? {
        if controller.isConnected,
           case .success(let data?) = await controller.sendMessage(op: .terminalEnv),
           let dto = try? decoder.decode(TerminalEnvBundleDTO.self, from: data) {
            return dto
        }
        return localEngine.terminalEnvBundle()
    }
}
