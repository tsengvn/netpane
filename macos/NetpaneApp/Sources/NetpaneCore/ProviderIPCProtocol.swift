import Foundation

public enum ProviderIPCOp: String, Codable, Sendable {
    case status
    case queryFlows = "query_flows"
    case getFlowDetail = "get_flow_detail"
    case getStreamFrames = "get_stream_frames"
    case clearFlows = "clear_flows"
    case setCapturePaused = "set_capture_paused"
    case setSslProxying = "set_ssl_proxying"
    case updateSslSettings = "update_ssl_settings"
    case setMapRulesEnabled = "set_map_rules_enabled"
    case setAppRadarEnabled = "set_app_radar_enabled"
    case appRadarSnapshot = "app_radar_snapshot"
    case setSoloApp = "set_solo_app"
    case setUpstreamProxy = "set_upstream_proxy"
    case listRules = "list_rules"
    case upsertRule = "upsert_rule"
    case deleteRule = "delete_rule"
    case certStatus = "cert_status"
    case generateVerifyCert = "generate_verify_cert"
    case exportHarToGroupFile = "export_har_to_group_file"
    case terminalEnv = "terminal_env"
}

public struct ProviderIPCRequest: Codable, Sendable {
    public var id: UUID
    public var op: ProviderIPCOp
    public var payload: Data?

    public init(id: UUID = UUID(), op: ProviderIPCOp, payload: Data? = nil) {
        self.id = id
        self.op = op
        self.payload = payload
    }
}

public struct ProviderIPCResponse: Codable, Sendable {
    public var id: UUID
    public var ok: Bool
    public var payload: Data?
    public var error: String?

    public init(id: UUID, ok: Bool, payload: Data? = nil, error: String? = nil) {
        self.id = id
        self.ok = ok
        self.payload = payload
        self.error = error
    }

    public static func success(id: UUID, payload: Data? = nil) -> Self {
        Self(id: id, ok: true, payload: payload, error: nil)
    }

    public static func failure(id: UUID, error: String) -> Self {
        Self(id: id, ok: false, payload: nil, error: error)
    }
}

public struct ProviderExportHarResult: Codable, Sendable {
    public var relative_path: String

    public init(relative_path: String) {
        self.relative_path = relative_path
    }
}

public struct ProviderSoloAppPayload: Codable, Sendable {
    public var signing_id: String?

    public init(signing_id: String?) {
        self.signing_id = signing_id
    }
}

public struct ProviderStreamFramesQuery: Codable, Sendable {
    public var flow_id: UInt64
    public var since_seq: UInt32
    public var limit: Int

    public init(flow_id: UInt64, since_seq: UInt32 = 0, limit: Int = 200) {
        self.flow_id = flow_id
        self.since_seq = since_seq
        self.limit = limit
    }
}

public struct ProviderSslSettingsPayload: Codable, Sendable {
    public var ssl_proxying_enabled: Bool
    public var honor_system_bypass: Bool

    public init(ssl_proxying_enabled: Bool, honor_system_bypass: Bool) {
        self.ssl_proxying_enabled = ssl_proxying_enabled
        self.honor_system_bypass = honor_system_bypass
    }
}
