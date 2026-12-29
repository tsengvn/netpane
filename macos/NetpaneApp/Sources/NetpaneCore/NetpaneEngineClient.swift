import CNetpaneFFI
import Foundation

public struct NetpaneEngineError: Error, LocalizedError, Equatable, Sendable {
    public let message: String
    public init(_ message: String) { self.message = message }
    public var errorDescription: String? { message }
}

/// Thin Swift wrapper over the pure-Rust `libnetpane_ffi.a` C-ABI bridge.
public final class NetpaneEngineClient: @unchecked Sendable {
    private var handle: OpaquePointer?
    private let lock = NSLock()
    private let decoder = JSONDecoder()
    private let encoder = JSONEncoder()

    public init() {}

    deinit {
        stop()
    }

    public static func coreVersion() -> String {
        guard let ptr = netpane_ffi_version() else { return "unknown" }
        defer { netpane_ffi_string_free(ptr) }
        return String(cString: ptr)
    }

    public static func runWatchdog(journalPath: String, mockStateFile: String?) -> Int32 {
        journalPath.withCString { jPtr in
            if let mock = mockStateFile, !mock.isEmpty {
                return mock.withCString { mPtr in
                    netpane_ffi_run_watchdog(jPtr, mPtr)
                }
            }
            return netpane_ffi_run_watchdog(jPtr, nil)
        }
    }

    public func start(
        listenPort: UInt16 = 9090,
        runtimeDir: String? = nil,
        caDir: String? = nil,
        sslProxyingEnabled: Bool = true,
        loadPersistedRules: Bool = true
    ) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        if handle != nil { return true }

        var cfg: [String: Any] = [
            "listen_port": Int(listenPort),
            "ssl_proxying_enabled": sslProxyingEnabled,
            "load_persisted_rules": loadPersistedRules,
        ]
        if let runtimeDir, !runtimeDir.isEmpty {
            cfg["runtime_dir"] = runtimeDir
        }
        if let caDir, !caDir.isEmpty {
            cfg["ca_dir"] = caDir
        }
        let jsonData = (try? JSONSerialization.data(withJSONObject: cfg)) ?? Data("{}".utf8)
        let jsonStr = String(data: jsonData, encoding: .utf8) ?? "{}"
        handle = jsonStr.withCString { ptr in
            netpane_ffi_start(ptr)
        }
        return handle != nil
    }

    public func stop() {
        lock.lock()
        let h = handle
        handle = nil
        lock.unlock()
        if let h {
            netpane_ffi_stop_and_free(h)
        }
    }

    private func takeString(_ ptr: UnsafeMutablePointer<CChar>?) -> String? {
        guard let ptr else { return nil }
        defer { netpane_ffi_string_free(ptr) }
        return String(cString: ptr)
    }

    public func status() -> EngineStatusDTO? {
        lock.lock()
        guard let h = handle else { lock.unlock(); return nil }
        let json = takeString(netpane_ffi_status(h))
        lock.unlock()
        guard let data = json?.data(using: .utf8) else { return nil }
        return try? decoder.decode(EngineStatusDTO.self, from: data)
    }

    public func setSystemProxy(enabled: Bool) -> Result<Void, NetpaneEngineError> {
        lock.lock()
        guard let h = handle else { lock.unlock(); return .failure(NetpaneEngineError("Engine not running")) }
        let json = takeString(netpane_ffi_set_system_proxy(h, enabled))
        lock.unlock()
        guard let json, let data = json.data(using: .utf8) else {
            return .failure(NetpaneEngineError("Failed to update system proxy"))
        }
        if let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
           let err = obj["error"] as? String {
            return .failure(NetpaneEngineError(err))
        }
        return .success(())
    }

    public func setCapturePaused(_ paused: Bool) {
        lock.lock()
        defer { lock.unlock() }
        guard let h = handle else { return }
        _ = netpane_ffi_set_capture_paused(h, paused)
    }

    public func setSslProxying(enabled: Bool) -> RulesSnapshotDTO? {
        lock.lock()
        guard let h = handle else { lock.unlock(); return nil }
        let json = takeString(netpane_ffi_set_ssl_proxying(h, enabled))
        lock.unlock()
        guard let data = json?.data(using: .utf8) else { return nil }
        return try? decoder.decode(RulesSnapshotDTO.self, from: data)
    }

    public func setMapRulesEnabled(_ enabled: Bool) -> RulesSnapshotDTO? {
        lock.lock()
        guard let h = handle else { lock.unlock(); return nil }
        let json = takeString(netpane_ffi_set_map_rules_enabled(h, enabled))
        lock.unlock()
        guard let data = json?.data(using: .utf8) else { return nil }
        return try? decoder.decode(RulesSnapshotDTO.self, from: data)
    }

    public func setAppRadarEnabled(_ enabled: Bool) {
        lock.lock()
        defer { lock.unlock() }
        guard let h = handle else { return }
        _ = netpane_ffi_set_app_radar_enabled(h, enabled)
    }

    public func appRadarSnapshot() -> [AppRadarEntryDTO] {
        lock.lock()
        guard let h = handle else { lock.unlock(); return [] }
        let json = takeString(netpane_ffi_app_radar_snapshot(h))
        lock.unlock()
        guard let data = json?.data(using: .utf8) else { return [] }
        return (try? decoder.decode([AppRadarEntryDTO].self, from: data)) ?? []
    }

    public func setUpstreamProxy(_ config: UpstreamProxyDTO?) -> Bool {
        lock.lock()
        guard let h = handle else { lock.unlock(); return false }
        let rc: Int32
        if let config, let data = try? encoder.encode(config), let str = String(data: data, encoding: .utf8) {
            rc = str.withCString { ptr in netpane_ffi_set_upstream_proxy(h, ptr) }
        } else {
            rc = netpane_ffi_set_upstream_proxy(h, nil)
        }
        lock.unlock()
        return rc == 0
    }

    public static func probeProxy(config: UpstreamProxyDTO, opts: ProbeOptionsDTO = ProbeOptionsDTO()) -> ProbeResultDTO {
        let enc = JSONEncoder()
        let dec = JSONDecoder()
        guard let cfgData = try? enc.encode(config),
              let cfgStr = String(data: cfgData, encoding: .utf8) else {
            return ProbeResultDTO(ok: false, error_kind: "protocol_error", error: "Failed to encode proxy config")
        }
        let optsStr: String
        if let oData = try? enc.encode(opts), let s = String(data: oData, encoding: .utf8) {
            optsStr = s
        } else {
            optsStr = "{}"
        }
        let resultJSON: String? = cfgStr.withCString { cPtr in
            optsStr.withCString { oPtr in
                guard let out = netpane_ffi_probe_proxy(cPtr, oPtr) else { return nil }
                defer { netpane_ffi_string_free(out) }
                return String(cString: out)
            }
        }
        guard let json = resultJSON, let data = json.data(using: .utf8),
              let parsed = try? dec.decode(ProbeResultDTO.self, from: data) else {
            return ProbeResultDTO(ok: false, error_kind: "protocol_error", error: "Probe returned invalid response")
        }
        return parsed
    }

    public func queryFlows(limit: Int = 250) -> [FlowRowDTO] {
        lock.lock()
        guard let h = handle else { lock.unlock(); return [] }
        let qStr = "{\"limit\":\(limit)}"
        let json = qStr.withCString { ptr in
            takeString(netpane_ffi_query_flows(h, ptr))
        }
        lock.unlock()
        guard let data = json?.data(using: .utf8),
              let resp = try? decoder.decode(FlowQueryResponseDTO.self, from: data) else {
            return []
        }
        return resp.flows
    }

    public func clearFlows() {
        lock.lock()
        defer { lock.unlock() }
        guard let h = handle else { return }
        _ = netpane_ffi_clear_flows(h)
    }

    public func getFlowDetail(flowID: UInt64) -> FlowDetailDTO? {
        lock.lock()
        guard let h = handle else { lock.unlock(); return nil }
        let json = takeString(netpane_ffi_get_flow_detail(h, flowID))
        lock.unlock()
        guard let data = json?.data(using: .utf8) else { return nil }
        return try? decoder.decode(FlowDetailDTO.self, from: data)
    }

    public func getStreamFrames(flowID: UInt64, sinceSeq: UInt32 = 0, limit: Int = 200) -> StreamFramesResponseDTO? {
        lock.lock()
        guard let h = handle else { lock.unlock(); return nil }
        let json = takeString(netpane_ffi_get_stream_frames(h, flowID, sinceSeq, limit))
        lock.unlock()
        guard let data = json?.data(using: .utf8) else { return nil }
        return try? decoder.decode(StreamFramesResponseDTO.self, from: data)
    }

    public func listRules() -> RulesSnapshotDTO? {
        lock.lock()
        guard let h = handle else { lock.unlock(); return nil }
        let json = takeString(netpane_ffi_list_rules(h))
        lock.unlock()
        guard let data = json?.data(using: .utf8) else { return nil }
        return try? decoder.decode(RulesSnapshotDTO.self, from: data)
    }

    public func upsertRule(_ rule: RuleEntryDTO) -> Result<RulesSnapshotDTO, NetpaneEngineError> {
        lock.lock()
        guard let h = handle else { lock.unlock(); return .failure(NetpaneEngineError("Engine not running")) }
        guard let data = try? encoder.encode(rule), let str = String(data: data, encoding: .utf8) else {
            lock.unlock()
            return .failure(NetpaneEngineError("Failed to encode rule"))
        }
        let json = str.withCString { ptr in
            takeString(netpane_ffi_upsert_rule(h, ptr))
        }
        lock.unlock()
        guard let json, let respData = json.data(using: .utf8) else {
            return .failure(NetpaneEngineError("No response from rule store"))
        }
        if let snap = try? decoder.decode(RulesSnapshotDTO.self, from: respData) {
            return .success(snap)
        }
        if let obj = try? JSONSerialization.jsonObject(with: respData) as? [String: Any],
           let err = obj["error"] as? String {
            return .failure(NetpaneEngineError(err))
        }
        return .failure(NetpaneEngineError("Failed to upsert rule"))
    }

    public func deleteRule(id: String) -> RulesSnapshotDTO? {
        lock.lock()
        guard let h = handle else { lock.unlock(); return nil }
        let json = id.withCString { ptr in
            takeString(netpane_ffi_delete_rule(h, ptr))
        }
        lock.unlock()
        guard let data = json?.data(using: .utf8) else { return nil }
        return try? decoder.decode(RulesSnapshotDTO.self, from: data)
    }

    public func updateSslSettings(sslEnabled: Bool, honorSystemBypass: Bool) -> RulesSnapshotDTO? {
        lock.lock()
        guard let h = handle else { lock.unlock(); return nil }
        let json = takeString(netpane_ffi_update_ssl_settings(h, sslEnabled, honorSystemBypass))
        lock.unlock()
        guard let data = json?.data(using: .utf8) else { return nil }
        return try? decoder.decode(RulesSnapshotDTO.self, from: data)
    }

    public func certStatus() -> CaCertStatusDTO? {
        lock.lock()
        guard let h = handle else { lock.unlock(); return nil }
        let json = takeString(netpane_ffi_cert_status(h))
        lock.unlock()
        guard let data = json?.data(using: .utf8) else { return nil }
        return try? decoder.decode(CaCertStatusDTO.self, from: data)
    }

    public func installCA() -> Result<String, NetpaneEngineError> {
        lock.lock()
        guard let h = handle else { lock.unlock(); return .failure(NetpaneEngineError("Engine not running")) }
        let json = takeString(netpane_ffi_install_ca(h))
        lock.unlock()
        guard let json, let data = json.data(using: .utf8),
              let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            return .failure(NetpaneEngineError("Root CA install failed"))
        }
        if let err = obj["error"] as? String {
            return .failure(NetpaneEngineError(err))
        }
        return .success((obj["detail"] as? String) ?? "Installed Root CA")
    }

    public func exportHAR() -> String? {
        lock.lock()
        guard let h = handle else { lock.unlock(); return nil }
        let json = takeString(netpane_ffi_export_har(h))
        lock.unlock()
        return json
    }

    public func generateEphemeralVerifyCert(host: String = "verify.netpane.local") -> EphemeralVerifyCertDTO? {
        lock.lock()
        guard let h = handle else { lock.unlock(); return nil }
        let json = host.withCString { ptr in
            takeString(netpane_ffi_generate_ephemeral_verify_cert_der(h, ptr))
        }
        lock.unlock()
        guard let data = json?.data(using: .utf8) else { return nil }
        return try? decoder.decode(EphemeralVerifyCertDTO.self, from: data)
    }

    public func terminalEnvBundle() -> TerminalEnvBundleDTO? {
        lock.lock()
        guard let h = handle else { lock.unlock(); return nil }
        let json = takeString(netpane_ffi_terminal_env_bundle(h))
        lock.unlock()
        guard let data = json?.data(using: .utf8) else { return nil }
        return try? decoder.decode(TerminalEnvBundleDTO.self, from: data)
    }

    /// Hands ownership of `fd` to the pure-Rust engine on return == 0; caller must close `fd` otherwise.
    public func handleTransparentFlowFD(
        fd: Int32,
        targetHost: String,
        targetPort: UInt16,
        sourceAppID: String?,
        sourcePID: UInt32
    ) -> Int32 {
        lock.lock()
        guard let h = handle else { lock.unlock(); return -1 }
        let rc = targetHost.withCString { hostPtr -> Int32 in
            if let sourceAppID, !sourceAppID.isEmpty {
                return sourceAppID.withCString { appPtr in
                    netpane_ffi_handle_transparent_flow_fd(h, fd, hostPtr, targetPort, appPtr, sourcePID)
                }
            }
            return netpane_ffi_handle_transparent_flow_fd(h, fd, hostPtr, targetPort, nil, sourcePID)
        }
        lock.unlock()
        return rc
    }
}
