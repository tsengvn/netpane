import { beforeEach, describe, expect, it, vi } from "vitest";
import type {
  BreakpointResolution,
  ComposeRequestSpec,
  FlowFilterQuery,
  RuleEntry,
  ScriptTestRequest,
  ThrottleProfile,
  UpdateBreakpointSettingsRequest,
} from "../types/netpane";

const invokeMock = vi.fn();

vi.mock("@tauri-apps/api/core", () => ({
  invoke: (...args: unknown[]) => invokeMock(...args),
}));

import { createTauriNetpaneClient, getFlowBodyUrl } from "./netpaneClient";

describe("createTauriNetpaneClient Phase 2 & Phase 3 IPC contracts", () => {
  beforeEach(() => {
    invokeMock.mockReset();
    invokeMock.mockResolvedValue(undefined);
  });

  it("invokes all 7 locked Phase 2 Tauri command names and argument shapes", async () => {
    const client = createTauriNetpaneClient();

    await client.getCaCertStatus();
    expect(invokeMock).toHaveBeenLastCalledWith("get_ca_cert_status");

    await client.installCaCert();
    expect(invokeMock).toHaveBeenLastCalledWith("install_ca_cert");

    await client.exportCaCertPem();
    expect(invokeMock).toHaveBeenLastCalledWith("export_ca_cert_pem");

    await client.getRulesSnapshot();
    expect(invokeMock).toHaveBeenLastCalledWith("get_rules_snapshot");

    const sampleRule: RuleEntry = {
      id: "rule-1",
      name: "Decrypt API",
      enabled: true,
      source: "user",
      priority: 100,
      match_spec: {
        host_glob: "*.api.example.com",
        path_glob: null,
        method: null,
      },
      action: { kind: "ssl_include" },
    };

    await client.upsertRule(sampleRule);
    expect(invokeMock).toHaveBeenLastCalledWith("upsert_rule", { rule: sampleRule });

    await client.deleteRule("rule-1");
    expect(invokeMock).toHaveBeenLastCalledWith("delete_rule", { ruleId: "rule-1" });

    await client.updateSslSettings(true, false);
    expect(invokeMock).toHaveBeenLastCalledWith("update_ssl_settings", {
      sslProxyingEnabled: true,
      honorSystemBypass: false,
    });
  });

  it("invokes all 5 locked Phase 3 Tauri command names, argument shapes, and decoded body URL helper", async () => {
    const client = createTauriNetpaneClient();

    const query: FlowFilterQuery = {
      search: "secret-token",
      use_regex: true,
      search_headers: true,
      search_bodies: true,
      methods: ["POST"],
      status_groups: ["s4xx"],
      content_categories: ["json"],
      pinned_only: false,
      mitm_only: true,
      limit: 200,
    };

    await client.queryFlows(query);
    expect(invokeMock).toHaveBeenLastCalledWith("query_flows", { query });

    await client.getPins();
    expect(invokeMock).toHaveBeenLastCalledWith("get_pins");

    await client.togglePin("api.netpane.local", true);
    expect(invokeMock).toHaveBeenLastCalledWith("toggle_pin", {
      host: "api.netpane.local",
      pinned: true,
    });

    await client.getSystemProxyStatus();
    expect(invokeMock).toHaveBeenLastCalledWith("get_system_proxy_status");

    await client.setSystemProxy(true);
    expect(invokeMock).toHaveBeenLastCalledWith("set_system_proxy", { enabled: true });

    expect(getFlowBodyUrl(7, "response")).toBe(
      "netpanebody://localhost/flow/7/response?decoded=true",
    );
    expect(getFlowBodyUrl(7, "response", false)).toBe("netpanebody://localhost/flow/7/response");
  });

  it("invokes all 5 locked Phase 5 Tauri command names and argument shapes", async () => {
    const client = createTauriNetpaneClient();

    const spec: ComposeRequestSpec = {
      parent_flow_id: 42,
      source: "composer",
      method: "POST",
      url: "https://api.example.com/v1/orders?page=2",
      headers: [
        { key: "Authorization", value: "Bearer tok_1", enabled: true },
        { key: "Content-Type", value: "application/json", enabled: true },
      ],
      cookies: [
        { name: "sid", value: "abc", enabled: true },
        { name: "theme", value: "dark", enabled: false },
      ],
      body_text: '{"item":"book"}',
      body_base64: null,
      apply_traffic_rules: true,
      follow_redirects: true,
      timeout_ms: 30000,
    };

    await client.sendComposedRequest(spec);
    expect(invokeMock).toHaveBeenLastCalledWith("send_composed_request", { spec });

    await client.getMcpStatus();
    expect(invokeMock).toHaveBeenLastCalledWith("get_mcp_status");

    await client.clearMcpMocks();
    expect(invokeMock).toHaveBeenLastCalledWith("clear_mcp_mocks");

    await client.getSimulatorStatus();
    expect(invokeMock).toHaveBeenLastCalledWith("get_simulator_status");

    await client.setupSimulator("ios");
    expect(invokeMock).toHaveBeenLastCalledWith("setup_simulator", { platform: "ios" });

    await client.setupSimulator("android_enable");
    expect(invokeMock).toHaveBeenLastCalledWith("setup_simulator", {
      platform: "android_enable",
    });

    await client.setupSimulator("android_disable");
    expect(invokeMock).toHaveBeenLastCalledWith("setup_simulator", {
      platform: "android_disable",
    });
  });

  it("invokes all 4 locked Phase 6 Breakpoint Tauri command names and argument shapes", async () => {
    const client = createTauriNetpaneClient();

    await client.getBreakpointsSnapshot();
    expect(invokeMock).toHaveBeenLastCalledWith("get_breakpoints_snapshot");

    const settings: UpdateBreakpointSettingsRequest = {
      breakpoints_enabled: true,
      timeout_ms: 45_000,
      timeout_behavior: "abort504",
    };
    await client.updateBreakpointSettings(settings);
    expect(invokeMock).toHaveBeenLastCalledWith("update_breakpoint_settings", { settings });

    const resolution: BreakpointResolution = {
      action: "modify",
      method: "POST",
      url: "https://api.example.com/v1/checkout?dry_run=1",
      headers: [{ key: "X-Debug", value: "true", enabled: true }],
      cookies: [{ name: "sid", value: "mutated", enabled: true }],
      status_code: null,
      body_text: '{"amount":99}',
      body_base64: null,
    };
    await client.resolveBreakpoint("bp-101", resolution);
    expect(invokeMock).toHaveBeenLastCalledWith("resolve_breakpoint", {
      breakpointId: "bp-101",
      resolution,
    });

    await client.resumeAllBreakpoints("forward");
    expect(invokeMock).toHaveBeenLastCalledWith("resume_all_breakpoints", { action: "forward" });

    await client.resumeAllBreakpoints("abort");
    expect(invokeMock).toHaveBeenLastCalledWith("resume_all_breakpoints", { action: "abort" });
  });

  it("invokes all 3 locked Phase 7 Stream Frames & Network Throttling Tauri commands and argument shapes", async () => {
    const client = createTauriNetpaneClient();

    await client.getStreamFrames(42);
    expect(invokeMock).toHaveBeenLastCalledWith("get_stream_frames", {
      flowId: 42,
      sinceSeq: 0,
      limit: 500,
    });

    await client.getStreamFrames(42, 12, 250);
    expect(invokeMock).toHaveBeenLastCalledWith("get_stream_frames", {
      flowId: 42,
      sinceSeq: 12,
      limit: 250,
    });

    await client.getThrottleProfile();
    expect(invokeMock).toHaveBeenLastCalledWith("get_throttle_profile");

    const slow3g: ThrottleProfile = {
      enabled: true,
      preset: "slow3g",
      latency_ms: 400,
      jitter_ms: 60,
      download_kbps: 400,
      upload_kbps: 400,
      packet_loss_pct: 0,
    };
    await client.setThrottleProfile(slow3g);
    expect(invokeMock).toHaveBeenLastCalledWith("set_throttle_profile", { profile: slow3g });
  });

  it("invokes all 12 locked Phase 8 Script, Codegen, Diff, HAR/Session, Mobile QR & Terminal Env Tauri commands", async () => {
    const client = createTauriNetpaneClient();

    await client.generateFlowCode(12, "python_requests");
    expect(invokeMock).toHaveBeenLastCalledWith("generate_flow_code", {
      flowId: 12,
      target: "python_requests",
    });

    await client.diffFlows(12, 15);
    expect(invokeMock).toHaveBeenLastCalledWith("diff_flows", {
      leftFlowId: 12,
      rightFlowId: 15,
    });

    const scriptReq: ScriptTestRequest = {
      code: 'function onRequest(ctx, req) { console.log("hi"); }',
      phase: "request",
      method: "POST",
      url: "https://api.example.com/v1/orders",
      request_headers: [["Content-Type", "application/json"]],
      request_body: '{"ok":true}',
      status_code: null,
      response_headers: [],
      response_body: null,
    };
    await client.testScript(scriptReq);
    expect(invokeMock).toHaveBeenLastCalledWith("test_script", { req: scriptReq });

    await client.getScriptLogs();
    expect(invokeMock).toHaveBeenLastCalledWith("get_script_logs");

    await client.clearScriptLogs();
    expect(invokeMock).toHaveBeenLastCalledWith("clear_script_logs");

    await client.exportHarJson();
    expect(invokeMock).toHaveBeenLastCalledWith("export_har_json");

    await client.importHarJson('{"log":{"version":"1.2","entries":[]}}');
    expect(invokeMock).toHaveBeenLastCalledWith("import_har_json", {
      harJson: '{"log":{"version":"1.2","entries":[]}}',
    });

    await client.exportSessionBase64();
    expect(invokeMock).toHaveBeenLastCalledWith("export_session_base64");

    await client.importSessionBase64("eyJ2ZXJzaW9uIjoxfQ==");
    expect(invokeMock).toHaveBeenLastCalledWith("import_session_base64", {
      archiveBase64: "eyJ2ZXJzaW9uIjoxfQ==",
    });

    await client.getMobilePortalStatus();
    expect(invokeMock).toHaveBeenLastCalledWith("get_mobile_portal_status");

    await client.setMobileAllowRemote(true);
    expect(invokeMock).toHaveBeenLastCalledWith("set_mobile_allow_remote", {
      allowRemoteClients: true,
    });

    await client.getTerminalEnvBundle();
    expect(invokeMock).toHaveBeenLastCalledWith("get_terminal_env_bundle");
  });
});
