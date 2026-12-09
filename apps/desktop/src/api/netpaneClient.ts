import { invoke } from "@tauri-apps/api/core";
import type {
  BreakpointResolution,
  BreakpointsSnapshot,
  CaCertStatus,
  CodegenTarget,
  ComposeRequestSpec,
  ComposeResponseResult,
  EngineInfo,
  FlowBodyPart,
  FlowDetail,
  FlowDiffReport,
  FlowFilterQuery,
  FlowQueryResponse,
  FlowRowSummary,
  FlowsDeltaResponse,
  McpServerStatus,
  MobilePortalStatus,
  PausedBreakpointItem,
  PinsSnapshot,
  ProxyStatus,
  RuleEntry,
  RulesSnapshot,
  ScriptConsoleEntry,
  ScriptTestRequest,
  ScriptTestResponse,
  SetCookieEntry,
  SimulatorSetupPlatform,
  SimulatorStatus,
  StreamFrameRecord,
  StreamFramesResponse,
  SystemProxyStatus,
  TerminalEnvBundle,
  ThrottleProfile,
  UpdateBreakpointSettingsRequest,
} from "../types/netpane";
import { evaluateMemoryFlowQuery } from "../utils/flowFilters";
import {
  buildDefaultQrSvg,
  buildMemoryTerminalEnvBundle,
  decodeBase64ToUtf8,
  diffFlowsInMemory,
  encodeUtf8ToBase64,
  exportHarJsonInMemory,
  generateFlowCodeInMemory,
  parseHarJsonToDetails,
  runScriptInMemory,
} from "../utils/phase8Helpers";
import { NO_THROTTLE_PROFILE } from "../utils/throttlePresets";

export interface NetpaneClient {
  readonly mode: "tauri" | "memory";
  getEngineInfo(): Promise<EngineInfo>;
  getProxyStatus(): Promise<ProxyStatus>;
  pollFlowsDelta(sinceSeq: number, limit: number): Promise<FlowsDeltaResponse>;
  getFlowDetail(flowId: number): Promise<FlowDetail | null>;
  clearFlows(): Promise<void>;
  setCapturePaused(paused: boolean): Promise<ProxyStatus>;
  getCaCertStatus(): Promise<CaCertStatus>;
  installCaCert(): Promise<CaCertStatus>;
  exportCaCertPem(): Promise<string>;
  getRulesSnapshot(): Promise<RulesSnapshot>;
  upsertRule(rule: RuleEntry): Promise<RulesSnapshot>;
  deleteRule(ruleId: string): Promise<RulesSnapshot>;
  updateSslSettings(
    sslProxyingEnabled?: boolean,
    honorSystemBypass?: boolean,
  ): Promise<RulesSnapshot>;
  queryFlows(query: FlowFilterQuery): Promise<FlowQueryResponse>;
  getPins(): Promise<PinsSnapshot>;
  togglePin(host: string, pinned?: boolean): Promise<PinsSnapshot>;
  getSystemProxyStatus(): Promise<SystemProxyStatus>;
  setSystemProxy(enabled: boolean): Promise<SystemProxyStatus>;
  sendComposedRequest(spec: ComposeRequestSpec): Promise<ComposeResponseResult>;
  getMcpStatus(): Promise<McpServerStatus>;
  clearMcpMocks(): Promise<RulesSnapshot>;
  getSimulatorStatus(): Promise<SimulatorStatus>;
  setupSimulator(platform: SimulatorSetupPlatform): Promise<string>;
  getBreakpointsSnapshot(): Promise<BreakpointsSnapshot>;
  updateBreakpointSettings(settings: UpdateBreakpointSettingsRequest): Promise<BreakpointsSnapshot>;
  resolveBreakpoint(
    breakpointId: string,
    resolution: BreakpointResolution,
  ): Promise<BreakpointsSnapshot>;
  resumeAllBreakpoints(action: "forward" | "abort"): Promise<BreakpointsSnapshot>;
  getStreamFrames(
    flowId: number,
    sinceSeq?: number,
    limit?: number,
  ): Promise<StreamFramesResponse>;
  getThrottleProfile(): Promise<ThrottleProfile>;
  setThrottleProfile(profile: ThrottleProfile): Promise<ThrottleProfile>;
  generateFlowCode(flowId: number, target: CodegenTarget): Promise<string>;
  diffFlows(leftFlowId: number, rightFlowId: number): Promise<FlowDiffReport>;
  testScript(req: ScriptTestRequest): Promise<ScriptTestResponse>;
  getScriptLogs(): Promise<ScriptConsoleEntry[]>;
  clearScriptLogs(): Promise<void>;
  exportHarJson(): Promise<string>;
  importHarJson(harJson: string): Promise<number>;
  exportSessionBase64(): Promise<string>;
  importSessionBase64(archiveBase64: string): Promise<number>;
  getMobilePortalStatus(): Promise<MobilePortalStatus>;
  setMobileAllowRemote(allowRemoteClients: boolean): Promise<MobilePortalStatus>;
  getTerminalEnvBundle(): Promise<TerminalEnvBundle>;
}

/**
 * Returns the custom Tauri protocol URL for streaming/downloading a flow body.
 */
export function getFlowBodyUrl(
  flowId: number,
  part: FlowBodyPart,
  decoded = true,
): string {
  return `netpanebody://localhost/flow/${flowId}/${part}${decoded ? "?decoded=true" : ""}`;
}

/**
 * Fetches the decoded UTF-8 flow body via the `netpanebody://` custom protocol when running
 * inside Tauri, falling back gracefully to `fallbackPreview` in browser preview / test mode.
 */
export async function getFlowDecodedBody(
  flowId: number,
  part: FlowBodyPart,
  fallbackPreview?: string | null,
): Promise<string> {
  if (isTauriRuntime() && typeof fetch === "function") {
    try {
      const response = await fetch(getFlowBodyUrl(flowId, part, true));
      if (response.ok) {
        return await response.text();
      }
    } catch {
      // Fall back to inline preview if stream fetch is unavailable.
    }
  }
  return fallbackPreview ?? "";
}

export function isTauriRuntime(): boolean {
  if (typeof window === "undefined") {
    return false;
  }
  const win = window as unknown as Record<string, unknown>;
  return "__TAURI_INTERNALS__" in win && Boolean(win.__TAURI_INTERNALS__);
}

export function createTauriNetpaneClient(): NetpaneClient {
  return {
    mode: "tauri",
    getEngineInfo() {
      return invoke<EngineInfo>("get_engine_info");
    },
    getProxyStatus() {
      return invoke<ProxyStatus>("get_proxy_status");
    },
    pollFlowsDelta(sinceSeq: number, limit: number) {
      return invoke<FlowsDeltaResponse>("poll_flows_delta", { sinceSeq, limit });
    },
    getFlowDetail(flowId: number) {
      return invoke<FlowDetail | null>("get_flow_detail", { flowId });
    },
    clearFlows() {
      return invoke<void>("clear_flows");
    },
    setCapturePaused(paused: boolean) {
      return invoke<ProxyStatus>("set_capture_paused", { paused });
    },
    getCaCertStatus() {
      return invoke<CaCertStatus>("get_ca_cert_status");
    },
    installCaCert() {
      return invoke<CaCertStatus>("install_ca_cert");
    },
    exportCaCertPem() {
      return invoke<string>("export_ca_cert_pem");
    },
    getRulesSnapshot() {
      return invoke<RulesSnapshot>("get_rules_snapshot");
    },
    upsertRule(rule: RuleEntry) {
      return invoke<RulesSnapshot>("upsert_rule", { rule });
    },
    deleteRule(ruleId: string) {
      return invoke<RulesSnapshot>("delete_rule", { ruleId });
    },
    updateSslSettings(sslProxyingEnabled?: boolean, honorSystemBypass?: boolean) {
      return invoke<RulesSnapshot>("update_ssl_settings", {
        sslProxyingEnabled,
        honorSystemBypass,
      });
    },
    queryFlows(query: FlowFilterQuery) {
      return invoke<FlowQueryResponse>("query_flows", { query });
    },
    getPins() {
      return invoke<PinsSnapshot>("get_pins");
    },
    togglePin(host: string, pinned?: boolean) {
      return invoke<PinsSnapshot>("toggle_pin", { host, pinned });
    },
    getSystemProxyStatus() {
      return invoke<SystemProxyStatus>("get_system_proxy_status");
    },
    setSystemProxy(enabled: boolean) {
      return invoke<SystemProxyStatus>("set_system_proxy", { enabled });
    },
    sendComposedRequest(spec: ComposeRequestSpec) {
      return invoke<ComposeResponseResult>("send_composed_request", { spec });
    },
    getMcpStatus() {
      return invoke<McpServerStatus>("get_mcp_status");
    },
    clearMcpMocks() {
      return invoke<RulesSnapshot>("clear_mcp_mocks");
    },
    getSimulatorStatus() {
      return invoke<SimulatorStatus>("get_simulator_status");
    },
    setupSimulator(platform: SimulatorSetupPlatform) {
      return invoke<string>("setup_simulator", { platform });
    },
    getBreakpointsSnapshot() {
      return invoke<BreakpointsSnapshot>("get_breakpoints_snapshot");
    },
    updateBreakpointSettings(settings: UpdateBreakpointSettingsRequest) {
      return invoke<BreakpointsSnapshot>("update_breakpoint_settings", { settings });
    },
    resolveBreakpoint(breakpointId: string, resolution: BreakpointResolution) {
      return invoke<BreakpointsSnapshot>("resolve_breakpoint", { breakpointId, resolution });
    },
    resumeAllBreakpoints(action: "forward" | "abort") {
      return invoke<BreakpointsSnapshot>("resume_all_breakpoints", { action });
    },
    getStreamFrames(flowId: number, sinceSeq?: number, limit?: number) {
      return invoke<StreamFramesResponse>("get_stream_frames", {
        flowId,
        sinceSeq: sinceSeq ?? 0,
        limit: limit ?? 500,
      });
    },
    getThrottleProfile() {
      return invoke<ThrottleProfile>("get_throttle_profile");
    },
    setThrottleProfile(profile: ThrottleProfile) {
      return invoke<ThrottleProfile>("set_throttle_profile", { profile });
    },
    generateFlowCode(flowId: number, target: CodegenTarget) {
      return invoke<string>("generate_flow_code", { flowId, target });
    },
    diffFlows(leftFlowId: number, rightFlowId: number) {
      return invoke<FlowDiffReport>("diff_flows", { leftFlowId, rightFlowId });
    },
    testScript(req: ScriptTestRequest) {
      return invoke<ScriptTestResponse>("test_script", { req });
    },
    getScriptLogs() {
      return invoke<ScriptConsoleEntry[]>("get_script_logs");
    },
    clearScriptLogs() {
      return invoke<void>("clear_script_logs");
    },
    exportHarJson() {
      return invoke<string>("export_har_json");
    },
    importHarJson(harJson: string) {
      return invoke<number>("import_har_json", { harJson });
    },
    exportSessionBase64() {
      return invoke<string>("export_session_base64");
    },
    importSessionBase64(archiveBase64: string) {
      return invoke<number>("import_session_base64", { archiveBase64 });
    },
    getMobilePortalStatus() {
      return invoke<MobilePortalStatus>("get_mobile_portal_status");
    },
    setMobileAllowRemote(allowRemoteClients: boolean) {
      return invoke<MobilePortalStatus>("set_mobile_allow_remote", { allowRemoteClients });
    },
    getTerminalEnvBundle() {
      return invoke<TerminalEnvBundle>("get_terminal_env_bundle");
    },
  };
}

export interface MemoryClientSeed {
  engineInfo?: EngineInfo;
  proxyStatus?: Partial<ProxyStatus>;
  details?: FlowDetail[];
  caCertStatus?: Partial<CaCertStatus>;
  caCertPem?: string;
  rulesSnapshot?: Partial<RulesSnapshot>;
  pinnedHosts?: string[];
  systemProxyStatus?: Partial<SystemProxyStatus>;
  mcpStatus?: Partial<McpServerStatus>;
  simulatorStatus?: Partial<SimulatorStatus>;
  breakpointsSnapshot?: Partial<BreakpointsSnapshot>;
  streamFrames?: Record<number, StreamFrameRecord[]>;
  throttleProfile?: Partial<ThrottleProfile>;
  scriptLogs?: ScriptConsoleEntry[];
  mobilePortalStatus?: Partial<MobilePortalStatus>;
  terminalEnvBundle?: Partial<TerminalEnvBundle>;
}

export interface MemoryNetpaneClient extends NetpaneClient {
  /** Pushes or updates a flow detail in the in-memory log (useful for tests & previews). */
  pushFlow(detail: FlowDetail): number;
  /** Pushes or updates a paused breakpoint item in memory (useful for tests & previews). */
  pushPausedBreakpoint(item: PausedBreakpointItem): void;
  /** Appends or updates a WebSocket/SSE stream frame in memory (useful for tests & previews). */
  pushStreamFrame(flowId: number, frame: StreamFrameRecord): void;
}

const DEFAULT_PREVIEW_ENGINE: EngineInfo = {
  name: "netpane",
  version: "0.1.0",
  os: "browser-preview",
  arch: "x86_64",
  default_port: 9090,
};

export function createPreviewSeedDetails(): FlowDetail[] {
  const baseTs = 1733616000000;
  return [
    {
      summary: {
        id: 1,
        kind: "http",
        state: "completed",
        method: "GET",
        scheme: "http",
        host: "api.netpane.local",
        port: 80,
        path: "/v1/sessions?env=staging&limit=25&tag=mobile&tag=ios",
        client_addr: "127.0.0.1:51422",
        status_code: 200,
        content_type: "application/json; charset=utf-8",
        req_body_bytes: 0,
        res_body_bytes: 412,
        started_at_ms: baseTs,
        duration_ms: 38,
        sni: null,
        error: null,
      },
      request_headers: [
        ["Host", "api.netpane.local"],
        ["User-Agent", "NetpanePreview/0.1 (CFNetwork)"],
        ["Accept", "application/json"],
        ["Cookie", "session_id=abc123==; theme=dark"],
      ],
      response_headers: [
        ["Content-Type", "application/json; charset=utf-8"],
        ["Cache-Control", "no-store"],
        ["Set-Cookie", "session_id=xyz789; Path=/; HttpOnly; SameSite=Lax"],
        ["Set-Cookie", "csrf_token=tok_42; Path=/; Secure; SameSite=Strict"],
      ],
      request_body: {
        total_wire_bytes: 0,
        captured_bytes: 0,
        truncated: false,
        content_encoding: null,
        preview_utf8: null,
        is_binary: false,
      },
      response_body: {
        total_wire_bytes: 412,
        captured_bytes: 412,
        truncated: false,
        content_encoding: null,
        preview_utf8: JSON.stringify({
          ok: true,
          environment: "staging",
          sessions: [
            { id: "sess_01", device: "iPhone 16 Pro Simulator", active: true },
            { id: "sess_02", device: "Pixel 9 Emulator", active: false },
          ],
        }),
        is_binary: false,
      },
      timing: {
        dns_connect_ms: 6,
        ttfb_ms: 24,
        transfer_ms: 8,
        total_ms: 38,
      },
    },
    {
      summary: {
        id: 2,
        kind: "http",
        state: "completed",
        method: "POST",
        scheme: "http",
        host: "api.netpane.local",
        port: 80,
        path: "/v1/events/batch",
        client_addr: "127.0.0.1:51428",
        status_code: 201,
        content_type: "application/json",
        req_body_bytes: 128,
        res_body_bytes: 64,
        started_at_ms: baseTs + 120,
        duration_ms: 52,
        sni: null,
        error: null,
      },
      request_headers: [
        ["Host", "api.netpane.local"],
        ["Content-Type", "application/json"],
        ["X-Trace-Id", "trc-99812"],
      ],
      response_headers: [
        ["Content-Type", "application/json"],
        ["X-Request-Id", "req-2048"],
      ],
      request_body: {
        total_wire_bytes: 128,
        captured_bytes: 128,
        truncated: false,
        content_encoding: null,
        preview_utf8: JSON.stringify({
          events: [{ name: "app_launch", ts: baseTs + 100 }],
        }),
        is_binary: false,
      },
      response_body: {
        total_wire_bytes: 64,
        captured_bytes: 64,
        truncated: false,
        content_encoding: null,
        preview_utf8: JSON.stringify({ accepted: 1, batchId: "b_8821" }),
        is_binary: false,
      },
      timing: {
        dns_connect_ms: 4,
        ttfb_ms: 39,
        transfer_ms: 9,
        total_ms: 52,
      },
    },
    {
      summary: {
        id: 3,
        kind: "connect_tunnel",
        state: "completed",
        method: "CONNECT",
        scheme: "https",
        host: "api.github.com",
        port: 443,
        path: "",
        client_addr: "[::1]:54001",
        status_code: 200,
        content_type: null,
        req_body_bytes: 1840,
        res_body_bytes: 24576,
        started_at_ms: baseTs + 300,
        duration_ms: 194,
        sni: "api.github.com",
        error: null,
        passthrough_reason: "not_in_ssl_include",
      },
      request_headers: [
        ["Host", "api.github.com:443"],
        ["Proxy-Connection", "Keep-Alive"],
      ],
      response_headers: [],
      request_body: {
        total_wire_bytes: 1840,
        captured_bytes: 0,
        truncated: false,
        content_encoding: null,
        preview_utf8: null,
        is_binary: true,
      },
      response_body: {
        total_wire_bytes: 24576,
        captured_bytes: 0,
        truncated: false,
        content_encoding: null,
        preview_utf8: null,
        is_binary: true,
      },
      timing: {
        dns_connect_ms: 28,
        ttfb_ms: 45,
        transfer_ms: 121,
        total_ms: 194,
      },
    },
    {
      summary: {
        id: 4,
        kind: "http",
        state: "completed",
        method: "GET",
        scheme: "http",
        host: "cdn.example.org",
        port: 80,
        path: "/releases/netpane-bundle.bin",
        client_addr: "192.168.1.42:60112",
        status_code: 200,
        content_type: "application/octet-stream",
        req_body_bytes: 0,
        res_body_bytes: 20_971_520,
        started_at_ms: baseTs + 650,
        duration_ms: 842,
        sni: null,
        error: null,
      },
      request_headers: [
        ["Host", "cdn.example.org"],
        ["Accept", "*/*"],
      ],
      response_headers: [
        ["Content-Type", "application/octet-stream"],
        ["Content-Length", "20971520"],
      ],
      request_body: {
        total_wire_bytes: 0,
        captured_bytes: 0,
        truncated: false,
        content_encoding: null,
        preview_utf8: null,
        is_binary: false,
      },
      response_body: {
        total_wire_bytes: 20_971_520,
        captured_bytes: 16_777_216,
        truncated: true,
        content_encoding: null,
        preview_utf8: null,
        is_binary: true,
      },
      timing: {
        dns_connect_ms: 19,
        ttfb_ms: 63,
        transfer_ms: 760,
        total_ms: 842,
      },
    },
    {
      summary: {
        id: 5,
        kind: "http",
        state: "completed",
        method: "POST",
        scheme: "https",
        host: "grpc.netpane.local",
        port: 443,
        path: "/netpane.v1.Telemetry/IngestBatch",
        client_addr: "127.0.0.1:52910",
        status_code: 200,
        content_type: "application/grpc",
        req_body_bytes: 256,
        res_body_bytes: 96,
        started_at_ms: baseTs + 900,
        duration_ms: 44,
        sni: "grpc.netpane.local",
        error: null,
        http_version: "HTTP/2",
        mitm_decrypted: true,
        passthrough_reason: null,
      },
      request_headers: [
        [":method", "POST"],
        [":authority", "grpc.netpane.local"],
        ["content-type", "application/grpc"],
        ["te", "trailers"],
      ],
      response_headers: [
        ["content-type", "application/grpc"],
        ["x-server-node", "edge-west-01"],
      ],
      request_trailers: [["x-client-checksum", "sha256:9f86d081"]],
      response_trailers: [
        ["grpc-status", "0"],
        ["grpc-message", "OK"],
        ["x-envoy-upstream-service-time", "12"],
      ],
      request_body: {
        total_wire_bytes: 256,
        captured_bytes: 256,
        truncated: false,
        content_encoding: null,
        preview_utf8: '{"batch_size":4,"source":"ios-simulator"}',
        is_binary: false,
      },
      response_body: {
        total_wire_bytes: 96,
        captured_bytes: 96,
        truncated: false,
        content_encoding: null,
        preview_utf8: '{"accepted":4}',
        is_binary: false,
      },
      timing: {
        dns_connect_ms: 8,
        ttfb_ms: 28,
        transfer_ms: 8,
        total_ms: 44,
      },
    },
  ];
}

const DEFAULT_MEMORY_CA_PEM = [
  "-----BEGIN CERTIFICATE-----",
  "MIIBkTCB+wIJAL5NetpaneDemoRootCA00000000000000000000000000000000",
  "MAoGCCqGSM49BAMCMBoxGDAWBgNVBAMMD05ldHBhbmUgUm9vdCBDQTAeFw0yNjEy",
  "MDcwMDAwMDBaFw0zNjEyMDcwMDAwMDBaMBoxGDAWBgNVBAMMD05ldHBhbmUgUm9v",
  "dCBDQTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABNetpaneDemoPublicKey===",
  "-----END CERTIFICATE-----",
].join("\n");

const DEFAULT_BUILTIN_BYPASS_HOSTS = [
  "msftconnecttest.com",
  "*.windowsupdate.com",
  "*.apple.com",
  "*.icloud.com",
];

function cloneRule(rule: RuleEntry): RuleEntry {
  const action =
    rule.action.kind === "map_local" && rule.action.headers
      ? {
          ...rule.action,
          headers: rule.action.headers.map(([k, v]) => [k, v] as [string, string]),
        }
      : rule.action.kind === "throttle"
        ? {
            ...rule.action,
            profile: { ...rule.action.profile },
          }
        : { ...rule.action };
  return {
    ...rule,
    match_spec: { ...rule.match_spec },
    action,
  };
}

function cloneRulesSnapshot(snapshot: RulesSnapshot): RulesSnapshot {
  return {
    ssl_proxying_enabled: snapshot.ssl_proxying_enabled,
    honor_system_bypass: snapshot.honor_system_bypass,
    builtin_bypass_hosts: [...snapshot.builtin_bypass_hosts],
    rules: snapshot.rules.map(cloneRule),
  };
}

function cloneCaStatus(status: CaCertStatus): CaCertStatus {
  return {
    ...status,
    unknown_ca_hosts: [...status.unknown_ca_hosts],
  };
}

function cloneSystemProxyStatus(status: SystemProxyStatus): SystemProxyStatus {
  return {
    ...status,
    chained_upstream: status.chained_upstream ? { ...status.chained_upstream } : null,
  };
}

function cloneMcpStatus(status: McpServerStatus): McpServerStatus {
  return { ...status };
}

function cloneSimulatorStatus(status: SimulatorStatus): SimulatorStatus {
  return {
    ...status,
    booted_ios_simulators: [...status.booted_ios_simulators],
    connected_android_devices: [...status.connected_android_devices],
  };
}

function clonePausedBreakpoint(item: PausedBreakpointItem): PausedBreakpointItem {
  return {
    ...item,
    request_headers: item.request_headers.map(([k, v]) => [k, v] as [string, string]),
    response_headers: item.response_headers.map(([k, v]) => [k, v] as [string, string]),
  };
}

function cloneBreakpointsSnapshot(snapshot: BreakpointsSnapshot): BreakpointsSnapshot {
  return {
    breakpoints_enabled: snapshot.breakpoints_enabled,
    timeout_ms: snapshot.timeout_ms,
    timeout_behavior: snapshot.timeout_behavior,
    paused: snapshot.paused.map(clonePausedBreakpoint),
  };
}

function cloneStreamFrame(frame: StreamFrameRecord): StreamFrameRecord {
  return { ...frame };
}

function cloneThrottleProfile(profile: ThrottleProfile): ThrottleProfile {
  return { ...profile };
}

function parseComposedUrlParts(rawUrl: string): {
  scheme: string;
  host: string;
  port: number;
  path: string;
  effectiveUrl: string;
} {
  const trimmed = rawUrl.trim();
  const normalized = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(trimmed)
    ? trimmed
    : `http://${trimmed || "localhost"}`;
  try {
    const parsed = new URL(normalized);
    const scheme = parsed.protocol.replace(/:$/, "") || "http";
    const port = parsed.port
      ? Number(parsed.port)
      : scheme === "https"
        ? 443
        : 80;
    const path = `${parsed.pathname || "/"}${parsed.search || ""}`;
    return {
      scheme,
      host: parsed.hostname || "localhost",
      port: Number.isFinite(port) && port > 0 ? port : 80,
      path,
      effectiveUrl: parsed.toString(),
    };
  } catch {
    return {
      scheme: "http",
      host: "localhost",
      port: 80,
      path: "/",
      effectiveUrl: normalized,
    };
  }
}

export function createMemoryNetpaneClient(seed: MemoryClientSeed = {}): MemoryNetpaneClient {
  const engineInfo: EngineInfo = seed.engineInfo ?? DEFAULT_PREVIEW_ENGINE;
  let capturePaused = seed.proxyStatus?.capture_paused ?? false;
  let seq = 0;

  const pinnedHosts = new Set<string>(
    (seed.pinnedHosts ?? []).map((h) => h.trim()).filter(Boolean),
  );

  let systemProxyStatus: SystemProxyStatus = {
    enabled: seed.systemProxyStatus?.enabled ?? false,
    listen_endpoint:
      seed.systemProxyStatus?.listen_endpoint ??
      seed.proxyStatus?.proxy_ipv4 ??
      `127.0.0.1:${engineInfo.default_port}`,
    chained_upstream: seed.systemProxyStatus?.chained_upstream
      ? { ...seed.systemProxyStatus.chained_upstream }
      : null,
    watchdog_active:
      seed.systemProxyStatus?.watchdog_active ?? Boolean(seed.systemProxyStatus?.enabled),
    backend_kind: seed.systemProxyStatus?.backend_kind ?? "memory-preview",
    detail:
      seed.systemProxyStatus?.detail ??
      (seed.systemProxyStatus?.enabled
        ? "System proxy enabled with crash-safe watchdog."
        : "System proxy disabled."),
  };

  let caCertStatus: CaCertStatus = {
    exists: seed.caCertStatus?.exists ?? true,
    cert_pem_path: seed.caCertStatus?.cert_pem_path ?? "~/.netpane/ca/netpane-root-ca.pem",
    cert_der_path: seed.caCertStatus?.cert_der_path ?? "~/.netpane/ca/netpane-root-ca.der",
    subject_cn: seed.caCertStatus?.subject_cn ?? "Netpane Root CA",
    fingerprint_sha256:
      seed.caCertStatus?.fingerprint_sha256 ??
      "A1B2C3D4E5F60718293A4B5C6D7E8F90A1B2C3D4E5F60718293A4B5C6D7E8F90",
    not_after_unix: seed.caCertStatus?.not_after_unix ?? 2112220800,
    trusted_in_os: seed.caCertStatus?.trusted_in_os ?? false,
    trust_detail:
      seed.caCertStatus?.trust_detail ??
      (seed.caCertStatus?.trusted_in_os
        ? "Trusted in OS Root Certificate Store."
        : "Not yet installed in the OS trusted root store."),
    unknown_ca_hosts: [...(seed.caCertStatus?.unknown_ca_hosts ?? [])],
  };

  const caCertPem = seed.caCertPem ?? DEFAULT_MEMORY_CA_PEM;

  let rulesSnapshot: RulesSnapshot = {
    ssl_proxying_enabled: seed.rulesSnapshot?.ssl_proxying_enabled ?? true,
    honor_system_bypass: seed.rulesSnapshot?.honor_system_bypass ?? true,
    builtin_bypass_hosts: [
      ...(seed.rulesSnapshot?.builtin_bypass_hosts ?? DEFAULT_BUILTIN_BYPASS_HOSTS),
    ],
    rules: (seed.rulesSnapshot?.rules ?? []).map(cloneRule),
  };

  const countMcpRules = (rules: readonly RuleEntry[]) =>
    rules.filter((r) => r.source === "mcp" && r.enabled).length;

  let mcpMockCountOverride: number | null =
    seed.mcpStatus?.active_mcp_mock_count !== undefined
      ? seed.mcpStatus.active_mcp_mock_count
      : null;

  let mcpStatus: McpServerStatus = {
    control_mcp_url:
      seed.mcpStatus?.control_mcp_url ??
      `http://${seed.proxyStatus?.control_addr ?? "127.0.0.1:9091"}/mcp`,
    runtime_file_path: seed.mcpStatus?.runtime_file_path ?? "~/.netpane/runtime.json",
    cli_binary_hint: seed.mcpStatus?.cli_binary_hint ?? "netpane",
    total_mcp_requests: seed.mcpStatus?.total_mcp_requests ?? 0,
    last_client_name: seed.mcpStatus?.last_client_name ?? null,
    last_request_unix_ms: seed.mcpStatus?.last_request_unix_ms ?? null,
    active_mcp_mock_count:
      mcpMockCountOverride ?? countMcpRules(rulesSnapshot.rules),
  };

  const simulatorStatus: SimulatorStatus = {
    ios_simctl_available: seed.simulatorStatus?.ios_simctl_available ?? false,
    booted_ios_simulators: [...(seed.simulatorStatus?.booted_ios_simulators ?? [])],
    android_adb_available: seed.simulatorStatus?.android_adb_available ?? true,
    connected_android_devices: [
      ...(seed.simulatorStatus?.connected_android_devices ?? ["emulator-5554"]),
    ],
  };

  let breakpointsSnapshot: BreakpointsSnapshot = {
    breakpoints_enabled: seed.breakpointsSnapshot?.breakpoints_enabled ?? true,
    timeout_ms: seed.breakpointsSnapshot?.timeout_ms ?? 60_000,
    timeout_behavior: seed.breakpointsSnapshot?.timeout_behavior ?? "forward_unmodified",
    paused: (seed.breakpointsSnapshot?.paused ?? []).map(clonePausedBreakpoint),
  };

  let throttleProfile: ThrottleProfile = {
    ...NO_THROTTLE_PROFILE,
    ...(seed.throttleProfile ?? {}),
  };

  const scriptLogs: ScriptConsoleEntry[] = (seed.scriptLogs ?? []).map((entry) => ({ ...entry }));

  const mobilePort = seed.mobilePortalStatus?.proxy_port_for_mobile ?? engineInfo.default_port;
  const mobilePortalUrl = seed.mobilePortalStatus?.portal_url ?? "http://proxy.netpane/ssl";
  let mobilePortalStatus: MobilePortalStatus = {
    allow_remote_clients: seed.mobilePortalStatus?.allow_remote_clients ?? false,
    lan_listen_addr:
      seed.mobilePortalStatus?.lan_listen_addr !== undefined
        ? seed.mobilePortalStatus.lan_listen_addr
        : seed.mobilePortalStatus?.allow_remote_clients
          ? `0.0.0.0:${mobilePort}`
          : null,
    lan_ip_candidates: [...(seed.mobilePortalStatus?.lan_ip_candidates ?? ["192.168.1.42", "10.0.0.15"])],
    proxy_port_for_mobile: mobilePort,
    portal_url: mobilePortalUrl,
    qr_svg: seed.mobilePortalStatus?.qr_svg ?? buildDefaultQrSvg(mobilePortalUrl),
  };

  const defaultProxyUrl = `http://${seed.proxyStatus?.proxy_ipv4 ?? `127.0.0.1:${engineInfo.default_port}`}`;
  const defaultTerminalEnv = buildMemoryTerminalEnvBundle(defaultProxyUrl, caCertStatus.cert_pem_path);
  const terminalEnvBundle: TerminalEnvBundle = {
    ...defaultTerminalEnv,
    ...(seed.terminalEnvBundle ?? {}),
  };

  const streamFramesByFlow = new Map<number, StreamFrameRecord[]>();
  if (seed.streamFrames) {
    for (const [rawFlowId, frames] of Object.entries(seed.streamFrames)) {
      const flowId = Number(rawFlowId);
      if (Number.isFinite(flowId)) {
        streamFramesByFlow.set(
          flowId,
          frames.map(cloneStreamFrame).sort((a, b) => a.seq - b.seq),
        );
      }
    }
  }

  const detailsById = new Map<number, FlowDetail>();
  const eventLog: { seq: number; summary: FlowRowSummary }[] = [];
  let maxFlowId = 0;

  const pushFlow = (detail: FlowDetail): number => {
    seq += 1;
    maxFlowId = Math.max(maxFlowId, detail.summary.id);
    detailsById.set(detail.summary.id, detail);
    eventLog.push({ seq, summary: detail.summary });
    return seq;
  };

  const pushPausedBreakpoint = (item: PausedBreakpointItem): void => {
    const cloned = clonePausedBreakpoint(item);
    const existingIdx = breakpointsSnapshot.paused.findIndex(
      (p) => p.breakpoint_id === cloned.breakpoint_id,
    );
    if (existingIdx >= 0) {
      breakpointsSnapshot.paused[existingIdx] = cloned;
    } else {
      breakpointsSnapshot.paused.push(cloned);
    }
  };

  const pushStreamFrame = (flowId: number, frame: StreamFrameRecord): void => {
    const existing = streamFramesByFlow.get(flowId) ?? [];
    const cloned = cloneStreamFrame(frame);
    const idx = existing.findIndex((f) => f.seq === cloned.seq);
    if (idx >= 0) {
      existing[idx] = cloned;
    } else {
      existing.push(cloned);
      existing.sort((a, b) => a.seq - b.seq);
    }
    streamFramesByFlow.set(flowId, existing);

    const detail = detailsById.get(flowId);
    if (detail) {
      const updated: FlowDetail = {
        ...detail,
        summary: {
          ...detail.summary,
          stream_frame_count: Math.max(
            detail.summary.stream_frame_count ?? 0,
            existing.length,
          ),
        },
      };
      pushFlow(updated);
    }
  };

  for (const detail of seed.details ?? []) {
    pushFlow(detail);
  }

  const buildStatus = (): ProxyStatus => ({
    status: capturePaused ? "paused" : "listening",
    version: engineInfo.version,
    proxy_ipv4: seed.proxyStatus?.proxy_ipv4 ?? `127.0.0.1:${engineInfo.default_port}`,
    proxy_ipv6: seed.proxyStatus?.proxy_ipv6 ?? `[::1]:${engineInfo.default_port}`,
    control_addr: seed.proxyStatus?.control_addr ?? "127.0.0.1:9091",
    flow_count: detailsById.size,
    capture_paused: capturePaused,
  });

  return {
    mode: "memory",
    pushFlow,
    pushPausedBreakpoint,
    pushStreamFrame,
    async getEngineInfo() {
      return { ...engineInfo };
    },
    async getProxyStatus() {
      return buildStatus();
    },
    async pollFlowsDelta(sinceSeq: number, limit: number) {
      const safeLimit = Math.max(1, limit);
      const matching = eventLog.filter((entry) => entry.seq > sinceSeq);
      const slice = matching.slice(0, safeLimit);
      const nextSeq = slice.length > 0 ? slice[slice.length - 1].seq : sinceSeq;

      return {
        flows: slice.map((entry) => entry.summary),
        next_seq: nextSeq,
        total: detailsById.size,
      };
    },
    async getFlowDetail(flowId: number) {
      return detailsById.get(flowId) ?? null;
    },
    async clearFlows() {
      detailsById.clear();
      streamFramesByFlow.clear();
      eventLog.length = 0;
      seq = 0;
    },
    async setCapturePaused(paused: boolean) {
      capturePaused = paused;
      return buildStatus();
    },
    async getCaCertStatus() {
      return cloneCaStatus(caCertStatus);
    },
    async installCaCert() {
      caCertStatus = {
        ...caCertStatus,
        exists: true,
        trusted_in_os: true,
        trust_detail: "Trusted in OS Root Certificate Store.",
      };
      return cloneCaStatus(caCertStatus);
    },
    async exportCaCertPem() {
      return caCertPem;
    },
    async getRulesSnapshot() {
      return cloneRulesSnapshot(rulesSnapshot);
    },
    async upsertRule(rule: RuleEntry) {
      const normalized = cloneRule(rule);
      const existingIdx = rulesSnapshot.rules.findIndex((r) => r.id === normalized.id);
      if (existingIdx >= 0) {
        rulesSnapshot.rules[existingIdx] = normalized;
      } else {
        rulesSnapshot.rules.push(normalized);
      }
      if (normalized.source === "mcp") {
        mcpMockCountOverride = null;
      }
      return cloneRulesSnapshot(rulesSnapshot);
    },
    async deleteRule(ruleId: string) {
      const removed = rulesSnapshot.rules.find((r) => r.id === ruleId);
      rulesSnapshot = {
        ...rulesSnapshot,
        rules: rulesSnapshot.rules.filter((r) => r.id !== ruleId),
      };
      if (removed?.source === "mcp") {
        mcpMockCountOverride = null;
      }
      return cloneRulesSnapshot(rulesSnapshot);
    },
    async updateSslSettings(sslProxyingEnabled?: boolean, honorSystemBypass?: boolean) {
      rulesSnapshot = {
        ...rulesSnapshot,
        ssl_proxying_enabled:
          typeof sslProxyingEnabled === "boolean"
            ? sslProxyingEnabled
            : rulesSnapshot.ssl_proxying_enabled,
        honor_system_bypass:
          typeof honorSystemBypass === "boolean"
            ? honorSystemBypass
            : rulesSnapshot.honor_system_bypass,
      };
      return cloneRulesSnapshot(rulesSnapshot);
    },
    async queryFlows(query: FlowFilterQuery) {
      return evaluateMemoryFlowQuery(detailsById.values(), query, pinnedHosts);
    },
    async getPins() {
      return { pinned_hosts: Array.from(pinnedHosts).sort((a, b) => a.localeCompare(b)) };
    },
    async togglePin(host: string, pinned?: boolean) {
      const normalized = host.trim();
      if (normalized) {
        const shouldPin = typeof pinned === "boolean" ? pinned : !pinnedHosts.has(normalized);
        if (shouldPin) {
          pinnedHosts.add(normalized);
        } else {
          pinnedHosts.delete(normalized);
        }
      }
      return { pinned_hosts: Array.from(pinnedHosts).sort((a, b) => a.localeCompare(b)) };
    },
    async getSystemProxyStatus() {
      return cloneSystemProxyStatus(systemProxyStatus);
    },
    async setSystemProxy(enabled: boolean) {
      systemProxyStatus = {
        ...systemProxyStatus,
        enabled,
        watchdog_active: enabled,
        detail: enabled
          ? "System proxy enabled with crash-safe watchdog."
          : "System proxy disabled.",
      };
      return cloneSystemProxyStatus(systemProxyStatus);
    },
    async sendComposedRequest(spec: ComposeRequestSpec): Promise<ComposeResponseResult> {
      const parsed = parseComposedUrlParts(spec.url);
      const recordedFlowId = maxFlowId + 1;
      const enabledHeaders = spec.headers
        .filter((h) => h.enabled && h.key.trim().length > 0)
        .map((h) => [h.key.trim(), h.value] as [string, string]);
      const enabledCookies = spec.cookies.filter((c) => c.enabled && c.name.trim().length > 0);
      const requestHeaders: [string, string][] = [["Host", parsed.host], ...enabledHeaders];
      if (enabledCookies.length > 0) {
        requestHeaders.push([
          "Cookie",
          enabledCookies.map((c) => `${c.name.trim()}=${c.value}`).join("; "),
        ]);
      }

      const responseBodyText = JSON.stringify(
        {
          ok: true,
          echo: {
            method: spec.method.toUpperCase(),
            url: parsed.effectiveUrl,
            cookies: Object.fromEntries(enabledCookies.map((c) => [c.name.trim(), c.value])),
            apply_traffic_rules: spec.apply_traffic_rules,
            follow_redirects: spec.follow_redirects,
          },
        },
        null,
        2,
      );

      const setCookies: SetCookieEntry[] = [
        {
          name: "netpane_session",
          value: `tok_${recordedFlowId}`,
          raw: `netpane_session=tok_${recordedFlowId}; Path=/; HttpOnly`,
        },
      ];
      const responseHeaders: [string, string][] = [
        ["Content-Type", "application/json; charset=utf-8"],
        ["X-Netpane-Composed", "true"],
        ...setCookies.map((sc) => ["Set-Cookie", sc.raw] as [string, string]),
      ];

      const reqBodyText = spec.body_text ?? null;
      const reqBytes = reqBodyText ? reqBodyText.length : 0;
      const resBytes = responseBodyText.length;

      const detail: FlowDetail = {
        summary: {
          id: recordedFlowId,
          kind: "http",
          state: "completed",
          method: spec.method.toUpperCase(),
          scheme: parsed.scheme,
          host: parsed.host,
          port: parsed.port,
          path: parsed.path,
          client_addr: "127.0.0.1:0",
          status_code: 200,
          content_type: "application/json; charset=utf-8",
          req_body_bytes: reqBytes,
          res_body_bytes: resBytes,
          started_at_ms: Date.now(),
          duration_ms: 18,
          sni: parsed.scheme === "https" ? parsed.host : null,
          error: null,
          http_version: "HTTP/1.1",
          mitm_decrypted: parsed.scheme === "https",
          source: spec.source ?? "composer",
          parent_flow_id: spec.parent_flow_id ?? null,
        },
        request_headers: requestHeaders,
        response_headers: responseHeaders,
        request_body: {
          total_wire_bytes: reqBytes,
          captured_bytes: reqBytes,
          truncated: false,
          content_encoding: null,
          preview_utf8: reqBodyText,
          is_binary: false,
        },
        response_body: {
          total_wire_bytes: resBytes,
          captured_bytes: resBytes,
          truncated: false,
          content_encoding: null,
          preview_utf8: responseBodyText,
          is_binary: false,
        },
        timing: {
          dns_connect_ms: 2,
          ttfb_ms: 12,
          transfer_ms: 4,
          total_ms: 18,
        },
      };

      pushFlow(detail);

      return {
        recorded_flow_id: recordedFlowId,
        status_code: 200,
        reason_phrase: "OK",
        http_version: "HTTP/1.1",
        duration_ms: 18,
        effective_url: parsed.effectiveUrl,
        matched_rule_id: null,
        matched_rule_action: null,
        response_headers: responseHeaders,
        set_cookies: setCookies,
        body_bytes_len: resBytes,
        body_decoded_utf8: responseBodyText,
        body_base64: null,
        body_truncated: false,
      };
    },
    async getMcpStatus(): Promise<McpServerStatus> {
      const liveMockCount =
        mcpMockCountOverride !== null
          ? mcpMockCountOverride
          : countMcpRules(rulesSnapshot.rules);
      mcpStatus = {
        ...mcpStatus,
        active_mcp_mock_count: liveMockCount,
      };
      return cloneMcpStatus(mcpStatus);
    },
    async clearMcpMocks(): Promise<RulesSnapshot> {
      rulesSnapshot = {
        ...rulesSnapshot,
        rules: rulesSnapshot.rules.filter((r) => r.source !== "mcp"),
      };
      mcpMockCountOverride = 0;
      mcpStatus = {
        ...mcpStatus,
        active_mcp_mock_count: 0,
      };
      return cloneRulesSnapshot(rulesSnapshot);
    },
    async getSimulatorStatus(): Promise<SimulatorStatus> {
      return cloneSimulatorStatus(simulatorStatus);
    },
    async setupSimulator(platform: SimulatorSetupPlatform): Promise<string> {
      switch (platform) {
        case "ios":
          return simulatorStatus.booted_ios_simulators.length > 0
            ? `Trusted Netpane Root CA in ${simulatorStatus.booted_ios_simulators.length} booted iOS Simulator(s).`
            : "Trusted Netpane Root CA in booted iOS Simulators.";
        case "android_enable":
          return `Enabled Android ADB reverse & global HTTP proxy (${buildStatus().proxy_ipv4}) on ${
            simulatorStatus.connected_android_devices.join(", ") || "connected device"
          }.`;
        case "android_disable":
          return `Cleared Android ADB global HTTP proxy on ${
            simulatorStatus.connected_android_devices.join(", ") || "connected device"
          }.`;
      }
    },
    async getBreakpointsSnapshot(): Promise<BreakpointsSnapshot> {
      return cloneBreakpointsSnapshot(breakpointsSnapshot);
    },
    async updateBreakpointSettings(
      settings: UpdateBreakpointSettingsRequest,
    ): Promise<BreakpointsSnapshot> {
      breakpointsSnapshot = {
        ...breakpointsSnapshot,
        breakpoints_enabled:
          typeof settings.breakpoints_enabled === "boolean"
            ? settings.breakpoints_enabled
            : breakpointsSnapshot.breakpoints_enabled,
        timeout_ms:
          typeof settings.timeout_ms === "number" &&
          Number.isFinite(settings.timeout_ms) &&
          settings.timeout_ms > 0
            ? settings.timeout_ms
            : breakpointsSnapshot.timeout_ms,
        timeout_behavior: settings.timeout_behavior ?? breakpointsSnapshot.timeout_behavior,
      };
      return cloneBreakpointsSnapshot(breakpointsSnapshot);
    },
    async resolveBreakpoint(
      breakpointId: string,
      resolution: BreakpointResolution,
    ): Promise<BreakpointsSnapshot> {
      const target = breakpointsSnapshot.paused.find((p) => p.breakpoint_id === breakpointId);
      breakpointsSnapshot = {
        ...breakpointsSnapshot,
        paused: breakpointsSnapshot.paused.filter((p) => p.breakpoint_id !== breakpointId),
      };
      if (target) {
        const existingFlow = detailsById.get(target.flow_id);
        if (existingFlow) {
          const isAbort = resolution.action === "abort";
          const nextSummary: FlowRowSummary = {
            ...existingFlow.summary,
            state: isAbort ? "aborted" : "completed",
            status_code:
              isAbort
                ? (resolution.status_code ?? null)
                : resolution.action === "modify" && resolution.status_code != null
                  ? resolution.status_code
                  : existingFlow.summary.status_code ?? 200,
            method:
              resolution.action === "modify" && resolution.method
                ? resolution.method.toUpperCase()
                : existingFlow.summary.method,
          };
          if (resolution.action === "modify" && resolution.url) {
            const parsed = parseComposedUrlParts(resolution.url);
            nextSummary.scheme = parsed.scheme;
            nextSummary.host = parsed.host;
            nextSummary.port = parsed.port;
            nextSummary.path = parsed.path;
          }
          const updatedDetail: FlowDetail = {
            ...existingFlow,
            summary: nextSummary,
          };
          if (resolution.action === "modify" && resolution.body_text !== undefined) {
            const bodyStr = resolution.body_text ?? "";
            if (target.phase === "request") {
              updatedDetail.request_body = {
                ...existingFlow.request_body,
                preview_utf8: resolution.body_text,
                total_wire_bytes: bodyStr.length,
                captured_bytes: bodyStr.length,
              };
              nextSummary.req_body_bytes = bodyStr.length;
            } else {
              updatedDetail.response_body = {
                ...existingFlow.response_body,
                preview_utf8: resolution.body_text,
                total_wire_bytes: bodyStr.length,
                captured_bytes: bodyStr.length,
              };
              nextSummary.res_body_bytes = bodyStr.length;
            }
          }
          pushFlow(updatedDetail);
        }
      }
      return cloneBreakpointsSnapshot(breakpointsSnapshot);
    },
    async resumeAllBreakpoints(action: "forward" | "abort"): Promise<BreakpointsSnapshot> {
      const drained = breakpointsSnapshot.paused;
      breakpointsSnapshot = {
        ...breakpointsSnapshot,
        paused: [],
      };
      for (const item of drained) {
        const existingFlow = detailsById.get(item.flow_id);
        if (existingFlow) {
          pushFlow({
            ...existingFlow,
            summary: {
              ...existingFlow.summary,
              state: action === "abort" ? "aborted" : "completed",
              status_code:
                action === "abort"
                  ? existingFlow.summary.status_code
                  : existingFlow.summary.status_code ?? 200,
            },
          });
        }
      }
      return cloneBreakpointsSnapshot(breakpointsSnapshot);
    },
    async getStreamFrames(
      flowId: number,
      sinceSeq = 0,
      limit = 500,
    ): Promise<StreamFramesResponse> {
      const safeLimit = Math.max(1, limit);
      const all = streamFramesByFlow.get(flowId) ?? [];
      const matching = all.filter((f) => f.seq > sinceSeq).slice(0, safeLimit);
      const detail = detailsById.get(flowId);
      return {
        flow_id: flowId,
        stream_kind: detail?.summary.stream_kind ?? null,
        total_frames: all.length,
        frames: matching.map(cloneStreamFrame),
      };
    },
    async getThrottleProfile(): Promise<ThrottleProfile> {
      return cloneThrottleProfile(throttleProfile);
    },
    async setThrottleProfile(profile: ThrottleProfile): Promise<ThrottleProfile> {
      throttleProfile = cloneThrottleProfile(profile);
      return cloneThrottleProfile(throttleProfile);
    },
    async generateFlowCode(flowId: number, target: CodegenTarget): Promise<string> {
      const detail = detailsById.get(flowId);
      if (!detail) {
        throw new Error(`Flow #${flowId} not found`);
      }
      return generateFlowCodeInMemory(detail, target);
    },
    async diffFlows(leftFlowId: number, rightFlowId: number): Promise<FlowDiffReport> {
      const left = detailsById.get(leftFlowId);
      const right = detailsById.get(rightFlowId);
      if (!left || !right) {
        throw new Error(
          `Cannot diff flows: ${!left ? `Flow #${leftFlowId}` : `Flow #${rightFlowId}`} not found`,
        );
      }
      return diffFlowsInMemory(left, right);
    },
    async testScript(req: ScriptTestRequest): Promise<ScriptTestResponse> {
      const result = runScriptInMemory(req);
      for (const entry of result.logs) {
        scriptLogs.push({ ...entry });
      }
      return result;
    },
    async getScriptLogs(): Promise<ScriptConsoleEntry[]> {
      return scriptLogs.map((entry) => ({ ...entry }));
    },
    async clearScriptLogs(): Promise<void> {
      scriptLogs.length = 0;
    },
    async exportHarJson(): Promise<string> {
      const ordered = Array.from(detailsById.values()).sort((a, b) => a.summary.id - b.summary.id);
      return exportHarJsonInMemory(ordered, engineInfo.version);
    },
    async importHarJson(harJson: string): Promise<number> {
      const imported = parseHarJsonToDetails(harJson, maxFlowId + 1);
      for (const detail of imported) {
        pushFlow(detail);
      }
      return imported.length;
    },
    async exportSessionBase64(): Promise<string> {
      const ordered = Array.from(detailsById.values()).sort((a, b) => a.summary.id - b.summary.id);
      const har = JSON.parse(exportHarJsonInMemory(ordered, engineInfo.version)) as unknown;
      const payload = JSON.stringify({
        format: "netpane-session",
        version: 1,
        har,
        rules: rulesSnapshot.rules.map(cloneRule),
        pinned_hosts: Array.from(pinnedHosts),
      });
      return encodeUtf8ToBase64(payload);
    },
    async importSessionBase64(archiveBase64: string): Promise<number> {
      const decoded = decodeBase64ToUtf8(archiveBase64);
      const parsed = JSON.parse(decoded) as {
        har?: unknown;
        rules?: RuleEntry[];
        pinned_hosts?: string[];
      };
      if (Array.isArray(parsed.rules)) {
        const cappedRules = parsed.rules.slice(0, 4096);
        for (const r of cappedRules) {
          const normalized = cloneRule(r);
          if (normalized.action.kind === "map_local" || normalized.action.kind === "script") {
            normalized.enabled = false;
          }
          const idx = rulesSnapshot.rules.findIndex((x) => x.id === normalized.id);
          if (idx >= 0) {
            rulesSnapshot.rules[idx] = normalized;
          } else if (rulesSnapshot.rules.length < 4096) {
            rulesSnapshot.rules.push(normalized);
          }
        }
      }
      if (Array.isArray(parsed.pinned_hosts)) {
        for (const host of parsed.pinned_hosts) {
          if (typeof host === "string" && host.trim()) {
            pinnedHosts.add(host.trim());
          }
        }
      }
      if (!parsed.har) {
        return 0;
      }
      const imported = parseHarJsonToDetails(JSON.stringify(parsed.har), maxFlowId + 1);
      for (const detail of imported) {
        pushFlow(detail);
      }
      return imported.length;
    },
    async getMobilePortalStatus(): Promise<MobilePortalStatus> {
      return {
        ...mobilePortalStatus,
        lan_ip_candidates: [...mobilePortalStatus.lan_ip_candidates],
      };
    },
    async setMobileAllowRemote(allowRemoteClients: boolean): Promise<MobilePortalStatus> {
      mobilePortalStatus = {
        ...mobilePortalStatus,
        allow_remote_clients: allowRemoteClients,
        lan_listen_addr: allowRemoteClients
          ? `0.0.0.0:${mobilePortalStatus.proxy_port_for_mobile}`
          : null,
      };
      return {
        ...mobilePortalStatus,
        lan_ip_candidates: [...mobilePortalStatus.lan_ip_candidates],
      };
    },
    async getTerminalEnvBundle(): Promise<TerminalEnvBundle> {
      return { ...terminalEnvBundle };
    },
  };
}

export function createNetpaneClient(): NetpaneClient {
  if (isTauriRuntime()) {
    return createTauriNetpaneClient();
  }
  return createMemoryNetpaneClient({
    details: createPreviewSeedDetails(),
  });
}

export const defaultNetpaneClient: NetpaneClient = createNetpaneClient();
