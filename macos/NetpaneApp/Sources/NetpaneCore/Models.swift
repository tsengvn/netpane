import Foundation

public enum ProxyScheme: String, Codable, CaseIterable, Sendable, Identifiable {
    case http
    case https
    case socks5
    case socks5h

    public var id: String { rawValue }

    public var displayName: String {
        switch self {
        case .http: return "HTTP"
        case .https: return "HTTPS"
        case .socks5: return "SOCKS5"
        case .socks5h: return "SOCKS5h"
        }
    }

    public var defaultPort: UInt16 {
        switch self {
        case .http: return 8080
        case .https: return 443
        case .socks5, .socks5h: return 1080
        }
    }

    public var isRemoteDNS: Bool {
        self == .socks5h
    }
}

public struct UpstreamProxyDTO: Codable, Equatable, Sendable {
    public var scheme: ProxyScheme
    public var host: String
    public var port: UInt16
    public var username: String?
    public var password: String?

    public init(scheme: ProxyScheme, host: String, port: UInt16, username: String? = nil, password: String? = nil) {
        self.scheme = scheme
        self.host = host
        self.port = port
        self.username = username
        self.password = password
    }
}

/// Non-secret profile metadata persisted on disk. Passwords live EXCLUSIVELY in `SecretStore` (macOS Keychain in production).
public struct ProxyProfile: Codable, Identifiable, Equatable, Sendable {
    public var id: UUID
    public var name: String
    public var scheme: ProxyScheme
    public var host: String
    public var port: UInt16
    public var username: String?
    public var hasPassword: Bool
    public var countryCode: String?
    public var exitIP: String?
    public var org: String?
    public var lastLatencyMs: UInt64?
    public var lastTlsVersion: String?
    public var lastTestedAt: Date?

    public init(
        id: UUID = UUID(),
        name: String,
        scheme: ProxyScheme,
        host: String,
        port: UInt16,
        username: String? = nil,
        hasPassword: Bool = false,
        countryCode: String? = nil,
        exitIP: String? = nil,
        org: String? = nil,
        lastLatencyMs: UInt64? = nil,
        lastTlsVersion: String? = nil,
        lastTestedAt: Date? = nil
    ) {
        self.id = id
        self.name = name
        self.scheme = scheme
        self.host = host
        self.port = port
        self.username = username
        self.hasPassword = hasPassword
        self.countryCode = countryCode
        self.exitIP = exitIP
        self.org = org
        self.lastLatencyMs = lastLatencyMs
        self.lastTlsVersion = lastTlsVersion
        self.lastTestedAt = lastTestedAt
    }

    public var authority: String {
        host.contains(":") && !host.hasPrefix("[") ? "[\(host)]:\(port)" : "\(host):\(port)"
    }

    public var flagEmoji: String {
        switch (countryCode ?? "").uppercased() {
        case "SG": return "🇸🇬"
        case "US": return "🇺🇸"
        case "JP": return "🇯🇵"
        case "GB", "UK": return "🇬🇧"
        case "DE": return "🇩🇪"
        case "VN": return "🇻🇳"
        case "HK": return "🇭🇰"
        case "KR": return "🇰🇷"
        case "NL": return "🇳🇱"
        case "FR": return "🇫🇷"
        case "CA": return "🇨🇦"
        case "AU": return "🇦🇺"
        default: return "🌐"
        }
    }

    public var maskedURI: String {
        let auth: String
        if let user = username, !user.isEmpty {
            auth = hasPassword ? "\(user):••••••••@" : "\(user)@"
        } else {
            auth = ""
        }
        let frag = name.trimmingCharacters(in: .whitespaces).isEmpty ? "" : "#\(name.replacingOccurrences(of: " ", with: "-"))"
        return "\(scheme.rawValue)://\(auth)\(authority)\(frag)"
    }
}

public struct ProbeOptionsDTO: Codable, Sendable {
    public var test_url_override: String?
    public var timeout_ms: UInt64
    public var insecure_tls: Bool

    public init(testUrlOverride: String? = nil, timeoutMs: UInt64 = 8000, insecureTls: Bool = false) {
        self.test_url_override = testUrlOverride
        self.timeout_ms = timeoutMs
        self.insecure_tls = insecureTls
    }
}

public struct ProbeResultDTO: Codable, Equatable, Sendable {
    public var ok: Bool
    public var tcp_connect_ms: UInt64?
    public var tls_handshake_ms: UInt64?
    public var total_ms: UInt64
    public var tls_version: String?
    public var exit_ip: String?
    public var country: String?
    public var org: String?
    public var remote_dns_leak_free: Bool
    public var error_kind: String?
    public var error: String?

    public init(
        ok: Bool,
        tcp_connect_ms: UInt64? = nil,
        tls_handshake_ms: UInt64? = nil,
        total_ms: UInt64 = 0,
        tls_version: String? = nil,
        exit_ip: String? = nil,
        country: String? = nil,
        org: String? = nil,
        remote_dns_leak_free: Bool = false,
        error_kind: String? = nil,
        error: String? = nil
    ) {
        self.ok = ok
        self.tcp_connect_ms = tcp_connect_ms
        self.tls_handshake_ms = tls_handshake_ms
        self.total_ms = total_ms
        self.tls_version = tls_version
        self.exit_ip = exit_ip
        self.country = country
        self.org = org
        self.remote_dns_leak_free = remote_dns_leak_free
        self.error_kind = error_kind
        self.error = error
    }
}

public struct EngineStatusDTO: Codable, Equatable, Sendable {
    public var version: String
    public var proxy_ipv4: String
    public var proxy_port: UInt16
    public var system_proxy_enabled: Bool
    public var watchdog_active: Bool
    public var capture_paused: Bool
    public var ssl_proxying_enabled: Bool
    public var honor_system_bypass: Bool
    public var map_rules_enabled: Bool
    public var app_radar_enabled: Bool
    public var flow_count: Int
    public var active_map_rule_count: Int
    public var active_upstream: UpstreamProxyDTO?
}

public struct FlowRowDTO: Codable, Identifiable, Equatable, Sendable {
    public var id: UInt64
    public var kind: String
    public var state: String
    public var method: String
    public var scheme: String
    public var host: String
    public var port: UInt16
    public var path: String
    public var client_addr: String
    public var status_code: UInt16?
    public var content_type: String?
    public var req_body_bytes: UInt64
    public var res_body_bytes: UInt64
    public var started_at_ms: UInt64
    public var duration_ms: UInt64?
    public var sni: String?
    public var error: String?
    public var http_version: String?
    public var mitm_decrypted: Bool
    public var passthrough_reason: String?
    public var matched_rule_id: String?
    public var matched_rule_action: String?
    public var stream_kind: String?
    public var stream_frame_count: UInt32
    public var client_pid: UInt32?
    public var client_app_id: String?

    public init(
        id: UInt64,
        kind: String = "http",
        state: String = "completed",
        method: String,
        scheme: String = "https",
        host: String,
        port: UInt16 = 443,
        path: String,
        client_addr: String = "127.0.0.1:0",
        status_code: UInt16? = 200,
        content_type: String? = nil,
        req_body_bytes: UInt64 = 0,
        res_body_bytes: UInt64 = 0,
        started_at_ms: UInt64 = 0,
        duration_ms: UInt64? = nil,
        sni: String? = nil,
        error: String? = nil,
        http_version: String? = "HTTP/2",
        mitm_decrypted: Bool = true,
        passthrough_reason: String? = nil,
        matched_rule_id: String? = nil,
        matched_rule_action: String? = nil,
        stream_kind: String? = nil,
        stream_frame_count: UInt32 = 0,
        client_pid: UInt32? = nil,
        client_app_id: String? = nil
    ) {
        self.id = id
        self.kind = kind
        self.state = state
        self.method = method
        self.scheme = scheme
        self.host = host
        self.port = port
        self.path = path
        self.client_addr = client_addr
        self.status_code = status_code
        self.content_type = content_type
        self.req_body_bytes = req_body_bytes
        self.res_body_bytes = res_body_bytes
        self.started_at_ms = started_at_ms
        self.duration_ms = duration_ms
        self.sni = sni
        self.error = error
        self.http_version = http_version
        self.mitm_decrypted = mitm_decrypted
        self.passthrough_reason = passthrough_reason
        self.matched_rule_id = matched_rule_id
        self.matched_rule_action = matched_rule_action
        self.stream_kind = stream_kind
        self.stream_frame_count = stream_frame_count
        self.client_pid = client_pid
        self.client_app_id = client_app_id
    }

    public var isMapped: Bool {
        matched_rule_action == "map_response" || matched_rule_action == "map_local" || matched_rule_action == "map_remote"
    }

    public var isStream: Bool {
        stream_kind == "websocket" || stream_kind == "sse" || method.uppercased() == "WSS" || status_code == 101
    }

    public var displayMethod: String {
        if stream_kind == "websocket" || method.uppercased() == "WSS" {
            return "WSS"
        }
        return method.uppercased()
    }

    public var displayEndpoint: String {
        if stream_kind == "websocket" && stream_frame_count > 0 {
            return "\(host)\(path) (\(stream_frame_count) frames)"
        }
        return "\(host)\(path)"
    }

    public var displayTime: String {
        if state == "pending" || (isStream && duration_ms == nil) {
            return "LIVE"
        }
        if let ms = duration_ms {
            return "\(ms) ms"
        }
        return "—"
    }
}

public struct FlowQueryResponseDTO: Codable, Sendable {
    public var flows: [FlowRowDTO]
    public var total_matched: Int
    public var total_store: Int

    public init(flows: [FlowRowDTO], total_matched: Int, total_store: Int) {
        self.flows = flows
        self.total_matched = total_matched
        self.total_store = total_store
    }
}

public struct BodySliceInfoDTO: Codable, Equatable, Sendable {
    public var total_wire_bytes: UInt64
    public var captured_bytes: Int
    public var truncated: Bool
    public var content_encoding: String?
    public var preview_utf8: String?
    public var is_binary: Bool
    public var decoded_bytes: Int?
    public var decode_error: String?
    public var hex_preview: String?

    public init(
        total_wire_bytes: UInt64 = 0,
        captured_bytes: Int = 0,
        truncated: Bool = false,
        content_encoding: String? = nil,
        preview_utf8: String? = nil,
        is_binary: Bool = false,
        decoded_bytes: Int? = nil,
        decode_error: String? = nil,
        hex_preview: String? = nil
    ) {
        self.total_wire_bytes = total_wire_bytes
        self.captured_bytes = captured_bytes
        self.truncated = truncated
        self.content_encoding = content_encoding
        self.preview_utf8 = preview_utf8
        self.is_binary = is_binary
        self.decoded_bytes = decoded_bytes
        self.decode_error = decode_error
        self.hex_preview = hex_preview
    }
}

public struct FlowTimingDTO: Codable, Equatable, Sendable {
    public var dns_connect_ms: UInt64?
    public var ttfb_ms: UInt64?
    public var transfer_ms: UInt64?
    public var total_ms: UInt64?

    public init(dns_connect_ms: UInt64? = nil, ttfb_ms: UInt64? = nil, transfer_ms: UInt64? = nil, total_ms: UInt64? = nil) {
        self.dns_connect_ms = dns_connect_ms
        self.ttfb_ms = ttfb_ms
        self.transfer_ms = transfer_ms
        self.total_ms = total_ms
    }
}

public struct FlowDetailDTO: Codable, Equatable, Sendable {
    public var summary: FlowRowDTO
    public var request_headers: [[String]]
    public var response_headers: [[String]]
    public var request_body: BodySliceInfoDTO
    public var response_body: BodySliceInfoDTO
    public var timing: FlowTimingDTO
    public var effective_upstream_url: String?

    public init(
        summary: FlowRowDTO,
        request_headers: [[String]] = [],
        response_headers: [[String]] = [],
        request_body: BodySliceInfoDTO = BodySliceInfoDTO(),
        response_body: BodySliceInfoDTO = BodySliceInfoDTO(),
        timing: FlowTimingDTO = FlowTimingDTO(),
        effective_upstream_url: String? = nil
    ) {
        self.summary = summary
        self.request_headers = request_headers
        self.response_headers = response_headers
        self.request_body = request_body
        self.response_body = response_body
        self.timing = timing
        self.effective_upstream_url = effective_upstream_url
    }
}

public struct StreamFrameDTO: Codable, Identifiable, Equatable, Sendable {
    public var id: UInt32 { seq }
    public var seq: UInt32
    public var timestamp_unix_ms: UInt64
    public var direction: String
    public var kind: String
    public var payload_bytes: Int
    public var preview_utf8: String?
    public var truncated: Bool

    public init(
        seq: UInt32,
        timestamp_unix_ms: UInt64 = 0,
        direction: String,
        kind: String,
        payload_bytes: Int,
        preview_utf8: String?,
        truncated: Bool = false
    ) {
        self.seq = seq
        self.timestamp_unix_ms = timestamp_unix_ms
        self.direction = direction
        self.kind = kind
        self.payload_bytes = payload_bytes
        self.preview_utf8 = preview_utf8
        self.truncated = truncated
    }
}

public struct StreamFramesResponseDTO: Codable, Sendable {
    public var flow_id: UInt64
    public var stream_kind: String?
    public var total_frames: UInt32
    public var next_since_seq: UInt32
    public var frames: [StreamFrameDTO]
}

public struct MatchSpecDTO: Codable, Equatable, Sendable {
    public var host_glob: String?
    public var path_glob: String?
    public var method: String?

    public init(host_glob: String? = nil, path_glob: String? = nil, method: String? = nil) {
        self.host_glob = host_glob
        self.path_glob = path_glob
        self.method = method
    }
}

public struct RuleActionDTO: Codable, Equatable, Sendable {
    public var kind: String
    public var status_code: UInt16?
    public var headers: [[String]]?
    public var body_utf8: String?
    public var local_path: String?
    public var target_scheme: String?
    public var target_host: String?
    public var target_port: UInt16?
    public var path_prefix_from: String?
    public var path_prefix_to: String?
    public var preserve_original_host_header: Bool?
    public var mode: String?
    public var target_ip: String?
    public var bookmark_data_base64: String?

    public init(
        kind: String,
        status_code: UInt16? = nil,
        headers: [[String]]? = nil,
        body_utf8: String? = nil,
        local_path: String? = nil,
        target_scheme: String? = nil,
        target_host: String? = nil,
        target_port: UInt16? = nil,
        path_prefix_from: String? = nil,
        path_prefix_to: String? = nil,
        preserve_original_host_header: Bool? = nil,
        mode: String? = nil,
        target_ip: String? = nil,
        bookmark_data_base64: String? = nil
    ) {
        self.kind = kind
        self.status_code = status_code
        self.headers = headers
        self.body_utf8 = body_utf8
        self.local_path = local_path
        self.target_scheme = target_scheme
        self.target_host = target_host
        self.target_port = target_port
        self.path_prefix_from = path_prefix_from
        self.path_prefix_to = path_prefix_to
        self.preserve_original_host_header = preserve_original_host_header
        self.mode = mode
        self.target_ip = target_ip
        self.bookmark_data_base64 = bookmark_data_base64
    }
}

public struct RuleEntryDTO: Codable, Identifiable, Equatable, Sendable {
    public var id: String
    public var name: String
    public var enabled: Bool
    public var source: String?
    public var priority: Int32
    public var match_spec: MatchSpecDTO
    public var action: RuleActionDTO

    public init(
        id: String,
        name: String,
        enabled: Bool = true,
        source: String? = "user",
        priority: Int32 = 100,
        match_spec: MatchSpecDTO,
        action: RuleActionDTO
    ) {
        self.id = id
        self.name = name
        self.enabled = enabled
        self.source = source
        self.priority = priority
        self.match_spec = match_spec
        self.action = action
    }

    public var isMapRule: Bool {
        action.kind == "map_response" || action.kind == "map_local" || action.kind == "map_remote"
    }

    public var displayPattern: String {
        if let p = match_spec.path_glob, !p.isEmpty {
            return p
        }
        return match_spec.host_glob ?? "*"
    }

    public var displayBadge: String {
        switch action.kind {
        case "map_response":
            return "\(action.status_code ?? 200) JSON"
        case "map_local":
            return "Local File"
        case "map_remote":
            return "Map Remote"
        case "ssl_include":
            return "SSL Include"
        case "ssl_exclude":
            return "SSL Bypass"
        case "block":
            return "Block"
        default:
            return action.kind
        }
    }
}

public struct RulesSnapshotDTO: Codable, Sendable {
    public var ssl_proxying_enabled: Bool
    public var honor_system_bypass: Bool
    public var map_rules_enabled: Bool
    public var active_map_rule_count: Int
    public var builtin_bypass_hosts: [String]
    public var rules: [RuleEntryDTO]
}

public struct CaCertStatusDTO: Codable, Equatable, Sendable {
    public var exists: Bool
    public var cert_pem_path: String
    public var cert_der_path: String
    public var subject_cn: String
    public var fingerprint_sha256: String
    public var not_after_unix: Int64
    public var trusted_in_os: Bool
    public var trust_detail: String
    public var unknown_ca_hosts: [String]

    // Compatibility aliases matching existing SwiftUI call sites.
    public var common_name: String { subject_cn }
    public var pem_path: String { cert_pem_path }
    public var der_path: String { cert_der_path }
    public var trusted: Bool { trusted_in_os }

    enum CodingKeys: String, CodingKey {
        case exists
        case cert_pem_path
        case cert_der_path
        case subject_cn
        case fingerprint_sha256
        case not_after_unix
        case trusted_in_os
        case trust_detail
        case unknown_ca_hosts
    }

    public init(
        exists: Bool = true,
        cert_pem_path: String,
        cert_der_path: String,
        subject_cn: String,
        fingerprint_sha256: String,
        not_after_unix: Int64 = 0,
        trusted_in_os: Bool,
        trust_detail: String,
        unknown_ca_hosts: [String] = []
    ) {
        self.exists = exists
        self.cert_pem_path = cert_pem_path
        self.cert_der_path = cert_der_path
        self.subject_cn = subject_cn
        self.fingerprint_sha256 = fingerprint_sha256
        self.not_after_unix = not_after_unix
        self.trusted_in_os = trusted_in_os
        self.trust_detail = trust_detail
        self.unknown_ca_hosts = unknown_ca_hosts
    }

    public init(
        common_name: String,
        fingerprint_sha256: String,
        pem_path: String,
        der_path: String,
        trusted: Bool,
        trust_detail: String,
        unknown_ca_hosts: [String] = []
    ) {
        self.init(
            exists: true,
            cert_pem_path: pem_path,
            cert_der_path: der_path,
            subject_cn: common_name,
            fingerprint_sha256: fingerprint_sha256,
            not_after_unix: 0,
            trusted_in_os: trusted,
            trust_detail: trust_detail,
            unknown_ca_hosts: unknown_ca_hosts
        )
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.exists = try c.decode(Bool.self, forKey: .exists)
        self.cert_pem_path = try c.decode(String.self, forKey: .cert_pem_path)
        self.cert_der_path = try c.decode(String.self, forKey: .cert_der_path)
        self.subject_cn = try c.decode(String.self, forKey: .subject_cn)
        self.fingerprint_sha256 = try c.decode(String.self, forKey: .fingerprint_sha256)
        self.not_after_unix = try c.decode(Int64.self, forKey: .not_after_unix)
        self.trusted_in_os = try c.decode(Bool.self, forKey: .trusted_in_os)
        self.trust_detail = try c.decode(String.self, forKey: .trust_detail)
        self.unknown_ca_hosts = try c.decodeIfPresent([String].self, forKey: .unknown_ca_hosts) ?? []
    }
}

public struct EphemeralVerifyCertDTO: Codable, Equatable, Sendable {
    public var host: String
    public var leaf_der_base64: String
    public var root_ca_der_base64: String
    public var fingerprint_sha256: String

    public init(host: String, leaf_der_base64: String, root_ca_der_base64: String, fingerprint_sha256: String) {
        self.host = host
        self.leaf_der_base64 = leaf_der_base64
        self.root_ca_der_base64 = root_ca_der_base64
        self.fingerprint_sha256 = fingerprint_sha256
    }
}

public struct TerminalEnvBundleDTO: Codable, Equatable, Sendable {
    public var proxy_url: String
    public var ca_pem_path: String
    public var powershell: String
    public var cmd: String
    public var bash_zsh: String
    public var wsl: String

    public init(proxy_url: String, ca_pem_path: String, powershell: String, cmd: String, bash_zsh: String, wsl: String) {
        self.proxy_url = proxy_url
        self.ca_pem_path = ca_pem_path
        self.powershell = powershell
        self.cmd = cmd
        self.bash_zsh = bash_zsh
        self.wsl = wsl
    }
}

public struct AppRadarEntryDTO: Codable, Equatable, Sendable {
    public var pid: UInt32
    public var app_id: String?
    public var path: String?
    public var tx_bytes_per_sec: Double
    public var rx_bytes_per_sec: Double
    public var total_tx_bytes: UInt64
    public var total_rx_bytes: UInt64
    public var active_flows: UInt64
}

public struct AppRadarDisplayItem: Identifiable, Equatable, Sendable {
    public var id: UInt32 { pid }
    public var pid: UInt32
    public var displayName: String
    public var bundleID: String?
    public var appPath: String?
    public var txBytesPerSec: Double
    public var rxBytesPerSec: Double

    public var totalRateText: String {
        Self.formatRate(txBytesPerSec + rxBytesPerSec)
    }

    public static func formatRate(_ bytesPerSec: Double) -> String {
        if bytesPerSec >= 1_048_576 {
            return String(format: "%.1f MB/s", bytesPerSec / 1_048_576.0)
        }
        return String(format: "%.0f KB/s", max(0, bytesPerSec / 1024.0))
    }

    public init(
        pid: UInt32,
        displayName: String,
        bundleID: String? = nil,
        appPath: String? = nil,
        txBytesPerSec: Double = 0,
        rxBytesPerSec: Double = 0
    ) {
        self.pid = pid
        self.displayName = displayName
        self.bundleID = bundleID
        self.appPath = appPath
        self.txBytesPerSec = txBytesPerSec
        self.rxBytesPerSec = rxBytesPerSec
    }
}

public enum FlowStatusFilter: String, CaseIterable, Identifiable, Sendable {
    case all = "All"
    case mapped = "Mapped"
    case stream = "WS/SSE"
    case ok2xx = "2xx"
    case err4xx5xx = "4xx/5xx"

    public var id: String { rawValue }
}

public enum FlowFilterEngine {
    public static func filter(
        flows: [FlowRowDTO],
        searchText: String,
        statusFilter: FlowStatusFilter,
        appPid: UInt32?
    ) -> [FlowRowDTO] {
        let query = searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return flows.filter { flow in
            if let pid = appPid, flow.client_pid != pid {
                return false
            }
            switch statusFilter {
            case .all: break
            case .mapped:
                if !flow.isMapped { return false }
            case .stream:
                if !flow.isStream { return false }
            case .ok2xx:
                guard let code = flow.status_code, (200..<300).contains(code) else { return false }
            case .err4xx5xx:
                guard let code = flow.status_code, code >= 400 else { return false }
            }
            if !query.isEmpty {
                let haystack = "\(flow.displayMethod) \(flow.host) \(flow.path) \(flow.status_code.map(String.init) ?? "")".lowercased()
                if !haystack.contains(query) {
                    return false
                }
            }
            return true
        }
    }
}
