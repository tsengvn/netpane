import Foundation
import NetpaneCore
import Network
@preconcurrency import NetworkExtension
import os

private final class ErrorCompletionBox: @unchecked Sendable {
    private let handler: (Error?) -> Void
    init(_ handler: @escaping (Error?) -> Void) { self.handler = handler }
    func call(_ error: Error?) { handler(error) }
}

private final class AppProxyTCPFlowAdapter: FlowIO, @unchecked Sendable {
    private let flow: NEAppProxyTCPFlow

    init(flow: NEAppProxyTCPFlow) {
        self.flow = flow
    }

    func readData(completionHandler: @escaping @Sendable (Data?, Error?) -> Void) {
        flow.readData(completionHandler: completionHandler)
    }

    func write(_ data: Data, withCompletionHandler completionHandler: @escaping @Sendable (Error?) -> Void) {
        flow.write(data, withCompletionHandler: completionHandler)
    }

    func closeReadWithError(_ error: Error?) {
        flow.closeReadWithError(error)
    }

    func closeWriteWithError(_ error: Error?) {
        flow.closeWriteWithError(error)
    }
}

/// Sandboxed `NETransparentProxyProvider` running the pure-Rust `libnetpane_ffi.a` engine
/// in-process inside `NetpaneProxyExtension.appex` for kernel-enforced NECP loop exemption.
final class TransparentProxyProvider: NETransparentProxyProvider, NEAppProxyUDPFlowHandling, @unchecked Sendable {
    private struct ProviderState {
        var appRadarEnabled: Bool = false
        var soloBypassSigningID: String?
        var activeUpstream: (host: String, port: UInt16)?
        var activeBridges: [UUID: SocketPairBridgePump] = [:]
        var ruleMode: String = "unconfigured"
    }

    private let engine = NetpaneEngineClient()
    private let stateLock = OSAllocatedUnfairLock(initialState: ProviderState())
    private let encoder = JSONEncoder()
    private let decoder = JSONDecoder()

    override func startProxy(options: [String: Any]?, completionHandler: @escaping (Error?) -> Void) {
        let cfg = (protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration
        let listenPort = (options?["listenPort"] as? NSNumber)?.uint16Value
            ?? (cfg?["listenPort"] as? NSNumber)?.uint16Value
            ?? 9090
        let sslEnabled = (options?["sslProxyingEnabled"] as? NSNumber)?.boolValue
            ?? (cfg?["sslProxyingEnabled"] as? NSNumber)?.boolValue
            ?? false
        let radarEnabled = (options?["appRadarEnabled"] as? NSNumber)?.boolValue
            ?? (cfg?["appRadarEnabled"] as? NSNumber)?.boolValue
            ?? false

        let runtimeDir = AppGroupStorage.containerURL()
        let caDir = AppGroupStorage.caDirectory(root: runtimeDir)
        guard engine.start(
            listenPort: listenPort,
            runtimeDir: runtimeDir.path,
            caDir: caDir.path,
            sslProxyingEnabled: sslEnabled,
            loadPersistedRules: true
        ) else {
            completionHandler(NSError(domain: "dev.hino.netpane.proxy-extension", code: 1, userInfo: [
                NSLocalizedDescriptionKey: "Failed to start embedded Rust proxy engine in extension."
            ]))
            return
        }

        engine.setAppRadarEnabled(radarEnabled)
        stateLock.withLock { st in
            st.appRadarEnabled = radarEnabled
        }

        if let upstreamData = options?["upstreamProxyJSON"] as? Data,
           let upstream = try? decoder.decode(UpstreamProxyDTO.self, from: upstreamData) {
            _ = engine.setUpstreamProxy(upstream)
            stateLock.withLock { st in
                st.activeUpstream = (upstream.host, upstream.port)
            }
        }

        let primarySettings = Self.buildNetworkSettings(useWildcardFallbackPorts: false)
        let completion = ErrorCompletionBox(completionHandler)
        setTunnelNetworkSettings(primarySettings) { [weak self] error in
            guard let self else {
                completion.call(error)
                return
            }
            if error == nil {
                self.stateLock.withLock { $0.ruleMode = "primary-wildcard-nil" }
                completion.call(nil)
                return
            }
            let fallbackSettings = Self.buildNetworkSettings(useWildcardFallbackPorts: true)
            self.setTunnelNetworkSettings(fallbackSettings) { fallbackError in
                if fallbackError == nil {
                    self.stateLock.withLock { $0.ruleMode = "fallback-explicit-ports" }
                }
                completion.call(fallbackError)
            }
        }
    }

    override func stopProxy(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        let bridges = stateLock.withLock { st -> [SocketPairBridgePump] in
            let list = Array(st.activeBridges.values)
            st.activeBridges.removeAll()
            return list
        }
        for bridge in bridges {
            bridge.cancel(error: nil)
        }
        engine.stop()
        completionHandler()
    }

    func handleNewUDPFlow(_ flow: NEAppProxyUDPFlow, initialRemoteFlowEndpoint remoteEndpoint: Network.NWEndpoint) -> Bool {
        // Leave DNS/mDNS/QUIC/FaceTime UDP traffic untouched.
        return false
    }

    override func handleNewFlow(_ flow: NEAppProxyFlow) -> Bool {
        guard let tcpFlow = flow as? NEAppProxyTCPFlow else {
            return false
        }
        guard let (targetHost, targetPort) = Self.extractHostPort(from: tcpFlow.remoteFlowEndpoint) else {
            return false
        }

        let signingID = tcpFlow.metaData.sourceAppSigningIdentifier
        let snapshot = stateLock.withLock { st in
            (st.appRadarEnabled, st.soloBypassSigningID, st.activeUpstream)
        }

        guard TransparentFlowPolicy.shouldIntercept(
            sourceSigningID: signingID,
            targetHost: targetHost,
            targetPort: targetPort,
            activeUpstream: snapshot.2,
            soloSigningID: snapshot.1
        ) else {
            return false
        }

        let sourceAppID: String? = snapshot.0 ? (signingID.isEmpty ? nil : signingID) : nil
        let sourcePID: UInt32 = snapshot.0 ? TransparentFlowPolicy.extractPID(from: tcpFlow.metaData.sourceAppAuditToken) : 0

        let adapter = AppProxyTCPFlowAdapter(flow: tcpFlow)
        let bridge = SocketPairBridgePump(flow: adapter) { [weak self] bridgeID in
            self?.stateLock.withLock { _ = $0.activeBridges.removeValue(forKey: bridgeID) }
        }
        stateLock.withLock { $0.activeBridges[bridge.id] = bridge }

        tcpFlow.open(withLocalFlowEndpoint: nil) { [weak self] error in
            guard let self else { return }
            if let error {
                self.stateLock.withLock { _ = $0.activeBridges.removeValue(forKey: bridge.id) }
                adapter.closeReadWithError(error)
                adapter.closeWriteWithError(error)
                return
            }
            let started = bridge.start { fd in
                self.engine.handleTransparentFlowFD(
                    fd: fd,
                    targetHost: targetHost,
                    targetPort: targetPort,
                    sourceAppID: sourceAppID,
                    sourcePID: sourcePID
                )
            }
            if !started {
                self.stateLock.withLock { _ = $0.activeBridges.removeValue(forKey: bridge.id) }
                adapter.closeReadWithError(nil)
                adapter.closeWriteWithError(nil)
            }
        }
        return true
    }

    override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)?) {
        guard let req = try? decoder.decode(ProviderIPCRequest.self, from: messageData) else {
            let err = try? encoder.encode(ProviderIPCResponse.failure(id: UUID(), error: "Invalid IPC request JSON."))
            completionHandler?(err)
            return
        }
        let resp = dispatchIPC(req)
        completionHandler?(try? encoder.encode(resp))
    }

    private func dispatchIPC(_ req: ProviderIPCRequest) -> ProviderIPCResponse {
        switch req.op {
        case .status:
            guard let st = engine.status(), let data = try? encoder.encode(st) else {
                return .failure(id: req.id, error: "Engine status unavailable.")
            }
            return .success(id: req.id, payload: data)

        case .queryFlows:
            var limit = 250
            if let payload = req.payload,
               let obj = try? JSONSerialization.jsonObject(with: payload) as? [String: Any],
               let raw = obj["limit"] as? Int {
                limit = raw
            }
            let flows = engine.queryFlows(limit: limit)
            let resp = FlowQueryResponseDTO(flows: flows, total_matched: flows.count, total_store: flows.count)
            return .success(id: req.id, payload: try? encoder.encode(resp))

        case .getFlowDetail:
            guard let payload = req.payload,
                  let flowID = try? decoder.decode(UInt64.self, from: payload),
                  let detail = engine.getFlowDetail(flowID: flowID) else {
                return .failure(id: req.id, error: "Flow detail not found.")
            }
            return .success(id: req.id, payload: try? encoder.encode(detail))

        case .getStreamFrames:
            guard let payload = req.payload,
                  let query = try? decoder.decode(ProviderStreamFramesQuery.self, from: payload),
                  let frames = engine.getStreamFrames(flowID: query.flow_id, sinceSeq: query.since_seq, limit: query.limit) else {
                return .failure(id: req.id, error: "Stream frames not found.")
            }
            return .success(id: req.id, payload: try? encoder.encode(frames))

        case .clearFlows:
            engine.clearFlows()
            return .success(id: req.id)

        case .setCapturePaused:
            if let payload = req.payload, let paused = try? decoder.decode(Bool.self, from: payload) {
                engine.setCapturePaused(paused)
            }
            return .success(id: req.id)

        case .setSslProxying:
            guard let payload = req.payload,
                  let enabled = try? decoder.decode(Bool.self, from: payload),
                  let snap = engine.setSslProxying(enabled: enabled) else {
                return .failure(id: req.id, error: "Failed to toggle SSL proxying.")
            }
            return .success(id: req.id, payload: try? encoder.encode(snap))

        case .updateSslSettings:
            guard let payload = req.payload,
                  let cfg = try? decoder.decode(ProviderSslSettingsPayload.self, from: payload),
                  let snap = engine.updateSslSettings(
                    sslEnabled: cfg.ssl_proxying_enabled,
                    honorSystemBypass: cfg.honor_system_bypass
                  ) else {
                return .failure(id: req.id, error: "Failed to update SSL settings.")
            }
            return .success(id: req.id, payload: try? encoder.encode(snap))

        case .setMapRulesEnabled:
            guard let payload = req.payload,
                  let enabled = try? decoder.decode(Bool.self, from: payload),
                  let snap = engine.setMapRulesEnabled(enabled) else {
                return .failure(id: req.id, error: "Failed to toggle map rules.")
            }
            return .success(id: req.id, payload: try? encoder.encode(snap))

        case .setAppRadarEnabled:
            if let payload = req.payload, let enabled = try? decoder.decode(Bool.self, from: payload) {
                engine.setAppRadarEnabled(enabled)
                stateLock.withLock { $0.appRadarEnabled = enabled }
            }
            return .success(id: req.id)

        case .appRadarSnapshot:
            let snapshot = engine.appRadarSnapshot()
            return .success(id: req.id, payload: try? encoder.encode(snapshot))

        case .setSoloApp:
            if let payload = req.payload,
               let solo = try? decoder.decode(ProviderSoloAppPayload.self, from: payload) {
                stateLock.withLock { $0.soloBypassSigningID = solo.signing_id }
            }
            return .success(id: req.id)

        case .setUpstreamProxy:
            if let payload = req.payload, !payload.isEmpty,
               let upstream = try? decoder.decode(UpstreamProxyDTO.self, from: payload) {
                _ = engine.setUpstreamProxy(upstream)
                stateLock.withLock { $0.activeUpstream = (upstream.host, upstream.port) }
            } else {
                _ = engine.setUpstreamProxy(nil)
                stateLock.withLock { $0.activeUpstream = nil }
            }
            return .success(id: req.id)

        case .listRules:
            guard let snap = engine.listRules() else {
                return .failure(id: req.id, error: "Rules unavailable.")
            }
            return .success(id: req.id, payload: try? encoder.encode(snap))

        case .upsertRule:
            guard let payload = req.payload,
                  let rule = try? decoder.decode(RuleEntryDTO.self, from: payload) else {
                return .failure(id: req.id, error: "Invalid rule payload.")
            }
            switch engine.upsertRule(rule) {
            case .success(let snap):
                return .success(id: req.id, payload: try? encoder.encode(snap))
            case .failure(let err):
                return .failure(id: req.id, error: err.message)
            }

        case .deleteRule:
            guard let payload = req.payload,
                  let ruleID = String(data: payload, encoding: .utf8),
                  let snap = engine.deleteRule(id: ruleID) else {
                return .failure(id: req.id, error: "Failed to delete rule.")
            }
            return .success(id: req.id, payload: try? encoder.encode(snap))

        case .certStatus:
            guard let status = engine.certStatus() else {
                return .failure(id: req.id, error: "Cert status unavailable.")
            }
            return .success(id: req.id, payload: try? encoder.encode(status))

        case .generateVerifyCert:
            let host = req.payload.flatMap { String(data: $0, encoding: .utf8) } ?? RootCATrustVerifier.defaultVerifyHost
            guard let dto = engine.generateEphemeralVerifyCert(host: host) else {
                return .failure(id: req.id, error: "Failed to generate verification certificate.")
            }
            return .success(id: req.id, payload: try? encoder.encode(dto))

        case .exportHarToGroupFile:
            guard let har = engine.exportHAR(), let harData = har.data(using: .utf8) else {
                return .failure(id: req.id, error: "Failed to export HAR.")
            }
            let fileName = "export-\(UUID().uuidString).har"
            let ipcDir = AppGroupStorage.ipcDirectory()
            let dest = ipcDir.appendingPathComponent(fileName)
            do {
                try harData.write(to: dest, options: .atomic)
                try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: dest.path)
                let result = ProviderExportHarResult(relative_path: "ipc/\(fileName)")
                return .success(id: req.id, payload: try? encoder.encode(result))
            } catch {
                return .failure(id: req.id, error: error.localizedDescription)
            }

        case .terminalEnv:
            guard let bundle = engine.terminalEnvBundle() else {
                return .failure(id: req.id, error: "Terminal env unavailable.")
            }
            return .success(id: req.id, payload: try? encoder.encode(bundle))
        }
    }

    private static func extractHostPort(from endpoint: Network.NWEndpoint) -> (String, UInt16)? {
        guard case .hostPort(let host, let port) = endpoint else {
            return nil
        }
        let portValue = port.rawValue
        guard portValue > 0 else { return nil }
        let hostString: String
        switch host {
        case .name(let hostname, _):
            hostString = hostname
        case .ipv4(let ip):
            hostString = ip.debugDescription
        case .ipv6(let ip):
            let raw = ip.debugDescription
            if let pct = raw.firstIndex(of: "%") {
                hostString = String(raw[..<pct])
            } else {
                hostString = raw
            }
        @unknown default:
            return nil
        }
        return (hostString, portValue)
    }

    /// SDK-compliant `NETransparentProxyNetworkSettings` (never port 53, never wildcard 0.0.0.0:0).
    private static func buildNetworkSettings(useWildcardFallbackPorts: Bool) -> NETransparentProxyNetworkSettings {
        let settings = NETransparentProxyNetworkSettings(tunnelRemoteAddress: "127.0.0.1")
        if useWildcardFallbackPorts {
            let ports: [UInt16] = [80, 443, 3000, 5000, 8000, 8080, 8443, 9443]
            var rules: [NENetworkRule] = []
            for port in ports {
                if let nwPort = NWEndpoint.Port(rawValue: port) {
                    rules.append(NENetworkRule(
                        remoteNetworkEndpoint: NWEndpoint.hostPort(host: .ipv4(.any), port: nwPort),
                        remotePrefix: 0,
                        localNetworkEndpoint: nil,
                        localPrefix: 0,
                        protocol: .TCP,
                        direction: .outbound
                    ))
                    rules.append(NENetworkRule(
                        remoteNetworkEndpoint: NWEndpoint.hostPort(host: .ipv6(.any), port: nwPort),
                        remotePrefix: 0,
                        localNetworkEndpoint: nil,
                        localPrefix: 0,
                        protocol: .TCP,
                        direction: .outbound
                    ))
                }
            }
            settings.includedNetworkRules = rules
        } else {
            settings.includedNetworkRules = [
                NENetworkRule(
                    remoteNetworkEndpoint: nil,
                    remotePrefix: 0,
                    localNetworkEndpoint: nil,
                    localPrefix: 0,
                    protocol: .TCP,
                    direction: .outbound
                )
            ]
        }

        settings.excludedNetworkRules = [
            excludedRule(ipv4: IPv4Address("127.0.0.0")!, prefix: 8),
            excludedRule(ipv4: IPv4Address("169.254.0.0")!, prefix: 16),
            excludedRule(ipv4: IPv4Address("224.0.0.0")!, prefix: 4),
            excludedRule(ipv6: IPv6Address("::1")!, prefix: 128),
            excludedRule(ipv6: IPv6Address("fe80::")!, prefix: 10),
            excludedRule(ipv6: IPv6Address("ff00::")!, prefix: 8),
        ]
        return settings
    }

    private static func excludedRule(ipv4: IPv4Address, prefix: Int) -> NENetworkRule {
        NENetworkRule(
            remoteNetworkEndpoint: NWEndpoint.hostPort(host: .ipv4(ipv4), port: .any),
            remotePrefix: prefix,
            localNetworkEndpoint: nil,
            localPrefix: 0,
            protocol: .any,
            direction: .outbound
        )
    }

    private static func excludedRule(ipv6: IPv6Address, prefix: Int) -> NENetworkRule {
        NENetworkRule(
            remoteNetworkEndpoint: NWEndpoint.hostPort(host: .ipv6(ipv6), port: .any),
            remotePrefix: prefix,
            localNetworkEndpoint: nil,
            localPrefix: 0,
            protocol: .any,
            direction: .outbound
        )
    }
}
