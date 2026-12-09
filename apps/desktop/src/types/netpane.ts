export interface EngineInfo {
  name: string;
  version: string;
  os: string;
  arch: string;
  default_port: number;
}

export type FlowKind = "http" | "connect_tunnel";
export type FlowState = "pending" | "paused" | "completed" | "failed" | "aborted";
export type MatchedRuleAction =
  | "map_local"
  | "map_remote"
  | "block"
  | "allow"
  | "dns_spoof"
  | "breakpoint"
  | "throttle"
  | "script";

export interface FlowRowSummary {
  id: number;
  kind: FlowKind;
  state: FlowState;
  method: string;
  scheme: string;
  host: string;
  port: number;
  path: string;
  client_addr: string;
  status_code: number | null;
  content_type: string | null;
  req_body_bytes: number;
  res_body_bytes: number;
  started_at_ms: number;
  duration_ms: number | null;
  sni: string | null;
  error: string | null;
  http_version?: string | null;
  mitm_decrypted?: boolean;
  passthrough_reason?: string | null;
  matched_rule_id?: string | null;
  matched_rule_action?: MatchedRuleAction | null;
  source?: "composer" | "mcp" | string | null;
  parent_flow_id?: number | null;
  stream_kind?: "websocket" | "sse" | string | null;
  stream_frame_count?: number;
}

export interface BodySliceInfo {
  total_wire_bytes: number;
  captured_bytes: number;
  truncated: boolean;
  content_encoding: string | null;
  preview_utf8: string | null;
  is_binary: boolean;
  decoded_bytes?: number | null;
  decode_error?: string | null;
  hex_preview?: string | null; // lowercase space-separated hex bytes e.g. "47 45 54 20..."
}

export interface FlowTiming {
  dns_connect_ms: number | null;
  ttfb_ms: number | null;
  transfer_ms: number | null;
  total_ms: number | null;
}

export interface FlowDetail {
  summary: FlowRowSummary;
  request_headers: [string, string][];
  response_headers: [string, string][];
  request_trailers?: [string, string][];
  response_trailers?: [string, string][];
  request_body: BodySliceInfo;
  response_body: BodySliceInfo;
  timing: FlowTiming;
  effective_upstream_url?: string | null;
}

export interface ProxyStatus {
  status: string;
  version: string;
  proxy_ipv4: string;
  proxy_ipv6: string | null;
  control_addr: string;
  flow_count: number;
  capture_paused: boolean;
}

export interface FlowsDeltaResponse {
  flows: FlowRowSummary[];
  next_seq: number;
  total: number;
}

export type FlowBodyPart = "request" | "response";

export type SourceFilter =
  | { kind: "all" }
  | { kind: "pinned" }
  | { kind: "client"; clientIp: string }
  | { kind: "domain"; host: string };

export interface ClientSummary {
  clientIp: string;
  count: number;
}

export interface DomainSummary {
  host: string;
  count: number;
  isSecure: boolean;
}

export interface QueryParamEntry {
  key: string;
  value: string;
}

export interface ParsedCookie {
  name: string;
  value: string;
}

export interface ParsedSetCookie {
  name: string;
  value: string;
  domain: string | null;
  path: string | null;
  expires: string | null;
  maxAge: string | null;
  sameSite: string | null;
  httpOnly: boolean;
  secure: boolean;
  raw: string;
}

export type RuleSource = "user" | "builtin" | "mcp";

export type BlockMode = "drop_connection" | "status403" | "status404";

export type RuleAction =
  | { kind: "ssl_include" }
  | { kind: "ssl_exclude" }
  | {
      kind: "map_local";
      local_path: string;
      status_code?: number;
      headers?: [string, string][];
    }
  | {
      kind: "map_remote";
      target_scheme?: string | null;
      target_host: string;
      target_port?: number | null;
      path_prefix_from?: string | null;
      path_prefix_to?: string | null;
      preserve_original_host_header?: boolean;
    }
  | {
      kind: "block";
      mode?: BlockMode;
    }
  | { kind: "allow" }
  | {
      kind: "dns_spoof";
      target_ip: string;
    }
  | {
      kind: "breakpoint";
      intercept_request?: boolean;
      intercept_response?: boolean;
    }
  | {
      kind: "throttle";
      profile: ThrottleProfile;
    }
  | {
      kind: "script";
      code: string;
      intercept_request?: boolean;
      intercept_response?: boolean;
    };

export interface RuleDraftPrefill {
  actionKind: RuleAction["kind"];
  name?: string;
  host_glob?: string;
  path_glob?: string;
  method?: string | null;
  intercept_request?: boolean;
  intercept_response?: boolean;
  throttle_profile?: ThrottleProfile;
  code?: string;
}

export interface MatchSpec {
  host_glob: string | null;
  path_glob: string | null;
  method: string | null;
}

export interface RuleEntry {
  id: string;
  name: string;
  enabled: boolean;
  source: RuleSource;
  priority: number;
  match_spec: MatchSpec;
  action: RuleAction;
}

export interface RulesSnapshot {
  ssl_proxying_enabled: boolean;
  honor_system_bypass: boolean;
  builtin_bypass_hosts: string[];
  rules: RuleEntry[];
}

export interface CaCertStatus {
  exists: boolean;
  cert_pem_path: string;
  cert_der_path: string;
  subject_cn: string;
  fingerprint_sha256: string;
  not_after_unix: number;
  trusted_in_os: boolean;
  trust_detail: string;
  unknown_ca_hosts: string[];
}

export type StatusGroup = "s1xx" | "s2xx" | "s3xx" | "s4xx" | "s5xx";

export type ContentCategory =
  | "json"
  | "xml"
  | "html"
  | "js"
  | "css"
  | "form"
  | "media"
  | "grpc"
  | "other";

export interface FlowFilterQuery {
  search?: string | null;
  use_regex?: boolean;
  search_headers?: boolean;
  search_bodies?: boolean;
  methods?: string[];
  status_groups?: StatusGroup[];
  content_categories?: ContentCategory[];
  host_glob?: string | null;
  client_ip?: string | null;
  pinned_only?: boolean;
  mitm_only?: boolean;
  limit?: number | null;
}

export interface FlowQueryResponse {
  flows: FlowRowSummary[];
  total_matched: number;
  total_store: number;
}

export interface UpstreamProxyConfig {
  host: string;
  port: number;
}

export interface SystemProxyStatus {
  enabled: boolean;
  listen_endpoint: string;
  chained_upstream: UpstreamProxyConfig | null;
  watchdog_active: boolean;
  backend_kind: string;
  detail: string;
}

export interface PinsSnapshot {
  pinned_hosts: string[];
}

export interface ComposeKeyValue {
  key: string;
  value: string;
  enabled: boolean;
}

export interface ComposeCookiePair {
  name: string;
  value: string;
  enabled: boolean;
}

export interface ComposeRequestSpec {
  parent_flow_id?: number | null;
  source?: string | null;
  method: string;
  url: string;
  headers: ComposeKeyValue[];
  cookies: ComposeCookiePair[];
  body_text?: string | null;
  body_base64?: string | null;
  apply_traffic_rules: boolean;
  follow_redirects: boolean;
  timeout_ms: number;
}

export interface SetCookieEntry {
  name: string;
  value: string;
  raw: string;
}

export interface ComposeResponseResult {
  recorded_flow_id: number;
  status_code: number;
  reason_phrase: string;
  http_version: string;
  duration_ms: number;
  effective_url: string;
  matched_rule_id?: string | null;
  matched_rule_action?: MatchedRuleAction | null;
  response_headers: [string, string][];
  set_cookies: SetCookieEntry[];
  body_bytes_len: number;
  body_decoded_utf8?: string | null;
  body_base64?: string | null;
  body_truncated: boolean;
}

export interface McpServerStatus {
  control_mcp_url: string;
  runtime_file_path: string;
  cli_binary_hint: string;
  total_mcp_requests: number;
  last_client_name?: string | null;
  last_request_unix_ms?: number | null;
  active_mcp_mock_count: number;
}

export type SimulatorSetupPlatform = "ios" | "android_enable" | "android_disable";

export interface SimulatorStatus {
  ios_simctl_available: boolean;
  booted_ios_simulators: string[];
  android_adb_available: boolean;
  connected_android_devices: string[];
}

export type BreakpointPhase = "request" | "response";
export type BreakpointTimeoutBehavior = "forward_unmodified" | "abort504";

export interface PausedBreakpointItem {
  breakpoint_id: string;
  flow_id: number;
  rule_id: string;
  phase: BreakpointPhase;
  paused_at_unix_ms: number;
  expires_at_unix_ms: number;
  method: string;
  url: string;
  request_headers: [string, string][];
  request_body_utf8?: string | null;
  request_body_base64?: string | null;
  request_body_truncated: boolean;
  status_code?: number | null;
  response_headers: [string, string][];
  response_body_utf8?: string | null;
  response_body_base64?: string | null;
  response_body_truncated: boolean;
}

export type BreakpointResolution =
  | { action: "forward" }
  | {
      action: "modify";
      method?: string | null;
      url?: string | null;
      headers?: ComposeKeyValue[] | null;
      cookies?: ComposeCookiePair[] | null;
      status_code?: number | null;
      body_text?: string | null;
      body_base64?: string | null;
    }
  | {
      action: "abort";
      status_code?: number | null;
    };

export interface BreakpointsSnapshot {
  breakpoints_enabled: boolean;
  timeout_ms: number;
  timeout_behavior: BreakpointTimeoutBehavior;
  paused: PausedBreakpointItem[];
}

export interface UpdateBreakpointSettingsRequest {
  breakpoints_enabled?: boolean | null;
  timeout_ms?: number | null;
  timeout_behavior?: BreakpointTimeoutBehavior | null;
}

export type StreamDirection = "client_to_server" | "server_to_client";
export type StreamFrameKind =
  | "ws_text"
  | "ws_binary"
  | "ws_ping"
  | "ws_pong"
  | "ws_close"
  | "sse_event";

export interface StreamFrameRecord {
  seq: number;
  timestamp_unix_ms: number;
  direction: StreamDirection;
  kind: StreamFrameKind;
  byte_len: number;
  sse_event_name?: string | null;
  sse_event_id?: string | null;
  close_code?: number | null;
  payload_utf8?: string | null;
  payload_base64?: string | null;
  payload_truncated: boolean;
}

export interface StreamFramesResponse {
  flow_id: number;
  stream_kind?: string | null;
  total_frames: number;
  frames: StreamFrameRecord[];
}

export type NetworkPresetId =
  | "none"
  | "offline"
  | "slow3g"
  | "fast3g"
  | "slow4g"
  | "lossy_wifi"
  | "satellite"
  | "custom";

export interface ThrottleProfile {
  enabled: boolean;
  preset: NetworkPresetId;
  latency_ms: number;
  jitter_ms: number;
  download_kbps: number;
  upload_kbps: number;
  packet_loss_pct: number;
}

export type CodegenTarget =
  | "curl_posix"
  | "curl_powershell"
  | "python_requests"
  | "js_fetch"
  | "node_axios"
  | "go_net_http"
  | "rust_reqwest"
  | "swift_url_session";

export type DiffChangeKind = "unchanged" | "added" | "removed" | "changed";
export interface DiffFieldEntry {
  key: string;
  left?: string | null;
  right?: string | null;
  change: DiffChangeKind;
}

export type DiffLineKind = "context" | "add" | "remove";
export interface DiffBodyLine {
  kind: DiffLineKind;
  text: string;
}

export interface FlowDiffReport {
  identical: boolean;
  summary_diffs: DiffFieldEntry[];
  query_diffs: DiffFieldEntry[];
  request_header_diffs: DiffFieldEntry[];
  response_header_diffs: DiffFieldEntry[];
  request_body_lines: DiffBodyLine[];
  response_body_lines: DiffBodyLine[];
}

export interface ScriptConsoleEntry {
  timestamp_unix_ms: number;
  flow_id?: number | null;
  rule_id?: string | null;
  level: "log" | "warn" | "error" | string;
  message: string;
}

export interface ScriptTestRequest {
  code: string;
  phase: "request" | "response";
  method: string;
  url: string;
  request_headers: [string, string][];
  request_body?: string | null;
  status_code?: number | null;
  response_headers: [string, string][];
  response_body?: string | null;
}

export interface ScriptTestResponse {
  ok: boolean;
  error?: string | null;
  duration_ms: number;
  short_circuited_response: boolean;
  method: string;
  url: string;
  request_headers: [string, string][];
  request_body?: string | null;
  status_code?: number | null;
  response_headers: [string, string][];
  response_body?: string | null;
  logs: ScriptConsoleEntry[];
}

export interface MobilePortalStatus {
  allow_remote_clients: boolean;
  lan_listen_addr?: string | null;
  lan_ip_candidates: string[];
  proxy_port_for_mobile: number;
  portal_url: string;
  qr_svg: string;
}

export interface TerminalEnvBundle {
  proxy_url: string;
  ca_pem_path: string;
  powershell: string;
  cmd: string;
  bash_zsh: string;
  wsl: string;
}
