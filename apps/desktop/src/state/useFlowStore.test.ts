import { act, renderHook } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { NetpaneClient } from "../api/netpaneClient";
import type { FlowDetail, FlowRowSummary, FlowsDeltaResponse } from "../types/netpane";
import {
  classifyContentCategory,
  filterFlowsByQueryClientSide,
} from "../utils/flowFilters";
import {
  FlowLedger,
  filterFlows,
  loadPinnedDomains,
  savePinnedDomains,
  useFlowStore,
} from "./useFlowStore";

function makeSummary(overrides: Partial<FlowRowSummary> = {}): FlowRowSummary {
  return {
    id: 1,
    kind: "http",
    state: "completed",
    method: "GET",
    scheme: "http",
    host: "api.example.com",
    port: 80,
    path: "/v1/items",
    client_addr: "127.0.0.1:50001",
    status_code: 200,
    content_type: "application/json",
    req_body_bytes: 0,
    res_body_bytes: 256,
    started_at_ms: 1733616000000,
    duration_ms: 25,
    sni: null,
    error: null,
    ...overrides,
  };
}

describe("FlowLedger delta-merge & aggregations", () => {
  it("updates a Pending row id=1 in-place to Completed 200 on higher next_seq without duplication", () => {
    const ledger = new FlowLedger();

    const pending = makeSummary({
      id: 1,
      state: "pending",
      status_code: null,
      res_body_bytes: 0,
      duration_ms: null,
    });

    const changed1 = ledger.applyDelta({
      flows: [pending],
      next_seq: 1,
      total: 1,
    });
    expect(changed1).toBe(true);
    expect(ledger.flows).toHaveLength(1);
    expect(ledger.flows[0].state).toBe("pending");
    expect(ledger.flows[0].status_code).toBeNull();
    expect(ledger.totalBytes).toBe(0);

    // Empty poll does not bump revision or report change
    const revBeforeEmpty = ledger.revision;
    expect(ledger.applyDelta({ flows: [], next_seq: 1, total: 1 })).toBe(false);
    expect(ledger.revision).toBe(revBeforeEmpty);

    // Completed update for the same id=1 at higher seq
    const completed = makeSummary({
      id: 1,
      state: "completed",
      status_code: 200,
      res_body_bytes: 1024,
      duration_ms: 42,
    });
    const changed2 = ledger.applyDelta({
      flows: [completed],
      next_seq: 2,
      total: 1,
    });

    expect(changed2).toBe(true);
    expect(ledger.flows).toHaveLength(1);
    expect(ledger.idToIndex.get(1)).toBe(0);
    expect(ledger.flows[0].state).toBe("completed");
    expect(ledger.flows[0].status_code).toBe(200);
    expect(ledger.flows[0].duration_ms).toBe(42);
    expect(ledger.totalBytes).toBe(1024);
    expect(ledger.nextSeq).toBe(2);
  });

  it("groups clients by IP after stripping ephemeral source ports", () => {
    const ledger = new FlowLedger();
    ledger.applyDelta({
      flows: [
        makeSummary({ id: 1, client_addr: "127.0.0.1:51001" }),
        makeSummary({ id: 2, client_addr: "127.0.0.1:59822" }),
        makeSummary({ id: 3, client_addr: "[::1]:60100" }),
        makeSummary({ id: 4, client_addr: "[::1]:60101" }),
        makeSummary({ id: 5, client_addr: "10.0.2.15:44123" }),
      ],
      next_seq: 5,
      total: 5,
    });

    expect(ledger.getClientSummaries()).toEqual([
      { clientIp: "::1", count: 2 },
      { clientIp: "127.0.0.1", count: 2 },
      { clientIp: "10.0.2.15", count: 1 },
    ]);
  });

  it("filters flows by pinned domains, client IP, domain, and search query", () => {
    const flows: FlowRowSummary[] = [
      makeSummary({
        id: 1,
        host: "api.netpane.local",
        path: "/v1/orders",
        method: "POST",
        status_code: 201,
        content_type: "application/json",
        client_addr: "127.0.0.1:50001",
      }),
      makeSummary({
        id: 2,
        host: "cdn.assets.io",
        path: "/static/app.js",
        method: "GET",
        status_code: 200,
        content_type: "application/javascript",
        client_addr: "192.168.1.50:49100",
      }),
      makeSummary({
        id: 3,
        kind: "connect_tunnel",
        scheme: "https",
        method: "CONNECT",
        host: "auth.github.com",
        sni: "auth.github.com",
        path: "",
        status_code: 200,
        content_type: null,
        client_addr: "127.0.0.1:50099",
      }),
    ];

    const pinned = new Set(["api.netpane.local", "auth.github.com"]);

    expect(filterFlows(flows, { kind: "pinned" }, pinned, "").map((f) => f.id)).toEqual([1, 3]);
    expect(
      filterFlows(flows, { kind: "client", clientIp: "127.0.0.1" }, pinned, "").map((f) => f.id),
    ).toEqual([1, 3]);
    expect(
      filterFlows(flows, { kind: "domain", host: "cdn.assets.io" }, pinned, "").map((f) => f.id),
    ).toEqual([2]);
    expect(filterFlows(flows, { kind: "all" }, pinned, "201").map((f) => f.id)).toEqual([1]);
    expect(filterFlows(flows, { kind: "all" }, pinned, "javascript").map((f) => f.id)).toEqual([2]);
    expect(filterFlows(flows, { kind: "all" }, pinned, "github").map((f) => f.id)).toEqual([3]);
  });

  it("persists and reloads pinned domains from storage", () => {
    const map = new Map<string, string>();
    const storage = {
      getItem: (k: string) => map.get(k) ?? null,
      setItem: (k: string, v: string) => {
        map.set(k, v);
      },
    };

    savePinnedDomains(new Set(["api.netpane.local", "github.com"]), storage);
    const loaded = loadPinnedDomains(storage);
    expect(Array.from(loaded).sort()).toEqual(["api.netpane.local", "github.com"]);
  });

  it("resets ledger and sinceSeq when backend reports external clear (total === 0)", () => {
    const ledger = new FlowLedger();
    ledger.applyDelta({
      flows: [
        makeSummary({ id: 1, res_body_bytes: 512 }),
        makeSummary({ id: 2, res_body_bytes: 256 }),
      ],
      next_seq: 12,
      total: 2,
    });
    expect(ledger.flows).toHaveLength(2);
    expect(ledger.nextSeq).toBe(12);
    expect(ledger.totalBytes).toBe(768);

    const changed = ledger.applyDelta({
      flows: [],
      next_seq: 13,
      total: 0,
    });
    expect(changed).toBe(true);
    expect(ledger.flows).toHaveLength(0);
    expect(ledger.nextSeq).toBe(0);
    expect(ledger.totalBytes).toBe(0);
    expect(ledger.getClientSummaries()).toEqual([]);
    expect(ledger.getDomainSummaries()).toEqual([]);
  });

  it("evicts oldest flows cleanly when maxFlows ring cap is exceeded", () => {
    const ledger = new FlowLedger(3);
    ledger.applyDelta({
      flows: [
        makeSummary({ id: 1, host: "one.local", res_body_bytes: 100 }),
        makeSummary({ id: 2, host: "two.local", res_body_bytes: 200 }),
        makeSummary({ id: 3, host: "three.local", res_body_bytes: 300 }),
        makeSummary({ id: 4, host: "four.local", res_body_bytes: 400 }),
        makeSummary({ id: 5, host: "five.local", res_body_bytes: 500 }),
      ],
      next_seq: 5,
      total: 5,
    });

    expect(ledger.flows.map((f) => f.id)).toEqual([3, 4, 5]);
    expect(ledger.getById(1)).toBeUndefined();
    expect(ledger.getById(2)).toBeUndefined();
    expect(ledger.getById(3)?.host).toBe("three.local");
    expect(ledger.getById(5)?.host).toBe("five.local");
    expect(ledger.totalBytes).toBe(1200);
    expect(ledger.getDomainSummaries().map((d) => d.host).sort()).toEqual([
      "five.local",
      "four.local",
      "three.local",
    ]);
  });
});

describe("useFlowStore 30Hz polling guard", () => {
  afterEach(() => {
    vi.useRealTimers();
    window.localStorage.clear();
  });

  it("skips overlapping 33ms ticks while poll_flows_delta is in-flight", async () => {
    vi.useFakeTimers();

    let resolvePoll: ((val: FlowsDeltaResponse) => void) | null = null;
    const pollSpy = vi.fn(
      (_sinceSeq: number, _limit: number) =>
        new Promise<FlowsDeltaResponse>((resolve) => {
          resolvePoll = resolve;
        }),
    );

    const mockClient: NetpaneClient = {
      mode: "memory",
      getEngineInfo: vi.fn(async () => ({
        name: "netpane",
        version: "0.1.0",
        os: "windows",
        arch: "x86_64",
        default_port: 9090,
      })),
      getProxyStatus: vi.fn(async () => ({
        status: "listening",
        version: "0.1.0",
        proxy_ipv4: "127.0.0.1:9090",
        proxy_ipv6: "[::1]:9090",
        control_addr: "127.0.0.1:9091",
        flow_count: 0,
        capture_paused: false,
      })),
      pollFlowsDelta: pollSpy,
      getFlowDetail: vi.fn(async (_id: number): Promise<FlowDetail | null> => null),
      clearFlows: vi.fn(async () => {}),
      setCapturePaused: vi.fn(async (paused: boolean) => ({
        status: paused ? "paused" : "listening",
        version: "0.1.0",
        proxy_ipv4: "127.0.0.1:9090",
        proxy_ipv6: "[::1]:9090",
        control_addr: "127.0.0.1:9091",
        flow_count: 0,
        capture_paused: paused,
      })),
      getCaCertStatus: vi.fn(async () => ({
        exists: true,
        cert_pem_path: "~/.netpane/ca/netpane-root-ca.pem",
        cert_der_path: "~/.netpane/ca/netpane-root-ca.der",
        subject_cn: "Netpane Root CA",
        fingerprint_sha256: "AA".repeat(32),
        not_after_unix: 2112220800,
        trusted_in_os: false,
        trust_detail: "Not trusted yet",
        unknown_ca_hosts: [],
      })),
      installCaCert: vi.fn(async () => ({
        exists: true,
        cert_pem_path: "~/.netpane/ca/netpane-root-ca.pem",
        cert_der_path: "~/.netpane/ca/netpane-root-ca.der",
        subject_cn: "Netpane Root CA",
        fingerprint_sha256: "AA".repeat(32),
        not_after_unix: 2112220800,
        trusted_in_os: true,
        trust_detail: "Trusted",
        unknown_ca_hosts: [],
      })),
      exportCaCertPem: vi.fn(async () => "-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----"),
      getRulesSnapshot: vi.fn(async () => ({
        ssl_proxying_enabled: true,
        honor_system_bypass: true,
        builtin_bypass_hosts: ["msftconnecttest.com"],
        rules: [],
      })),
      upsertRule: vi.fn(async (rule) => ({
        ssl_proxying_enabled: true,
        honor_system_bypass: true,
        builtin_bypass_hosts: ["msftconnecttest.com"],
        rules: [rule],
      })),
      deleteRule: vi.fn(async () => ({
        ssl_proxying_enabled: true,
        honor_system_bypass: true,
        builtin_bypass_hosts: ["msftconnecttest.com"],
        rules: [],
      })),
      updateSslSettings: vi.fn(async (sslProxyingEnabled, honorSystemBypass) => ({
        ssl_proxying_enabled: sslProxyingEnabled ?? true,
        honor_system_bypass: honorSystemBypass ?? true,
        builtin_bypass_hosts: ["msftconnecttest.com"],
        rules: [],
      })),
      queryFlows: vi.fn(async () => ({
        flows: [],
        total_matched: 0,
        total_store: 0,
      })),
      getPins: vi.fn(async () => ({ pinned_hosts: [] })),
      togglePin: vi.fn(async (host: string) => ({ pinned_hosts: [host] })),
      getSystemProxyStatus: vi.fn(async () => ({
        enabled: false,
        listen_endpoint: "127.0.0.1:9090",
        chained_upstream: null,
        watchdog_active: false,
        backend_kind: "mock",
        detail: "disabled",
      })),
      setSystemProxy: vi.fn(async (enabled: boolean) => ({
        enabled,
        listen_endpoint: "127.0.0.1:9090",
        chained_upstream: null,
        watchdog_active: enabled,
        backend_kind: "mock",
        detail: enabled ? "enabled" : "disabled",
      })),
      sendComposedRequest: vi.fn(async (spec) => ({
        recorded_flow_id: 999,
        status_code: 200,
        reason_phrase: "OK",
        http_version: "HTTP/1.1",
        duration_ms: 10,
        effective_url: spec.url,
        matched_rule_id: null,
        matched_rule_action: null,
        response_headers: [],
        set_cookies: [],
        body_bytes_len: 0,
        body_decoded_utf8: "",
        body_base64: null,
        body_truncated: false,
      })),
      getMcpStatus: vi.fn(async () => ({
        control_mcp_url: "http://127.0.0.1:9091/mcp",
        runtime_file_path: "~/.netpane/runtime.json",
        cli_binary_hint: "netpane",
        total_mcp_requests: 0,
        last_client_name: null,
        last_request_unix_ms: null,
        active_mcp_mock_count: 0,
      })),
      clearMcpMocks: vi.fn(async () => ({
        ssl_proxying_enabled: true,
        honor_system_bypass: true,
        builtin_bypass_hosts: [],
        rules: [],
      })),
      getSimulatorStatus: vi.fn(async () => ({
        ios_simctl_available: false,
        booted_ios_simulators: [],
        android_adb_available: false,
        connected_android_devices: [],
      })),
      setupSimulator: vi.fn(async () => "ok"),
      getBreakpointsSnapshot: vi.fn(async () => ({
        breakpoints_enabled: true,
        timeout_ms: 60_000,
        timeout_behavior: "forward_unmodified" as const,
        paused: [],
      })),
      updateBreakpointSettings: vi.fn(async () => ({
        breakpoints_enabled: true,
        timeout_ms: 60_000,
        timeout_behavior: "forward_unmodified" as const,
        paused: [],
      })),
      resolveBreakpoint: vi.fn(async () => ({
        breakpoints_enabled: true,
        timeout_ms: 60_000,
        timeout_behavior: "forward_unmodified" as const,
        paused: [],
      })),
      resumeAllBreakpoints: vi.fn(async () => ({
        breakpoints_enabled: true,
        timeout_ms: 60_000,
        timeout_behavior: "forward_unmodified" as const,
        paused: [],
      })),
      getStreamFrames: vi.fn(async (flowId: number) => ({
        flow_id: flowId,
        stream_kind: null,
        total_frames: 0,
        frames: [],
      })),
      getThrottleProfile: vi.fn(async () => ({
        enabled: false,
        preset: "none" as const,
        latency_ms: 0,
        jitter_ms: 0,
        download_kbps: 0,
        upload_kbps: 0,
        packet_loss_pct: 0,
      })),
      setThrottleProfile: vi.fn(async (profile) => profile),
      generateFlowCode: vi.fn(async () => "curl https://example.com"),
      diffFlows: vi.fn(async () => ({
        identical: true,
        summary_diffs: [],
        query_diffs: [],
        request_header_diffs: [],
        response_header_diffs: [],
        request_body_lines: [],
        response_body_lines: [],
      })),
      testScript: vi.fn(async (req) => ({
        ok: true,
        error: null,
        duration_ms: 1,
        short_circuited_response: false,
        method: req.method,
        url: req.url,
        request_headers: req.request_headers,
        request_body: req.request_body ?? null,
        status_code: req.status_code ?? null,
        response_headers: req.response_headers,
        response_body: req.response_body ?? null,
        logs: [],
      })),
      getScriptLogs: vi.fn(async () => []),
      clearScriptLogs: vi.fn(async () => {}),
      exportHarJson: vi.fn(async () => '{"log":{"version":"1.2","entries":[]}}'),
      importHarJson: vi.fn(async () => 0),
      exportSessionBase64: vi.fn(async () => ""),
      importSessionBase64: vi.fn(async () => 0),
      getMobilePortalStatus: vi.fn(async () => ({
        allow_remote_clients: false,
        lan_listen_addr: null,
        lan_ip_candidates: ["192.168.1.42"],
        proxy_port_for_mobile: 9090,
        portal_url: "http://proxy.netpane/ssl",
        qr_svg: "<svg/>",
      })),
      setMobileAllowRemote: vi.fn(async (allow: boolean) => ({
        allow_remote_clients: allow,
        lan_listen_addr: allow ? "0.0.0.0:9090" : null,
        lan_ip_candidates: ["192.168.1.42"],
        proxy_port_for_mobile: 9090,
        portal_url: "http://proxy.netpane/ssl",
        qr_svg: "<svg/>",
      })),
      getTerminalEnvBundle: vi.fn(async () => ({
        proxy_url: "http://127.0.0.1:9090",
        ca_pem_path: "~/.netpane/ca/netpane-root-ca.pem",
        powershell: "",
        cmd: "",
        bash_zsh: "",
        wsl: "",
      })),
    };

    const { result, unmount } = renderHook(() =>
      useFlowStore({ client: mockClient, pollIntervalMs: 33 }),
    );

    // Initial tick fired immediately
    expect(pollSpy).toHaveBeenCalledTimes(1);

    // Advance 3 ticks while first IPC call is still pending -> must NOT overlap!
    await act(async () => {
      vi.advanceTimersByTime(99);
    });
    expect(pollSpy).toHaveBeenCalledTimes(1);

    // Resolve first call with Pending flow #1
    await act(async () => {
      resolvePoll?.({
        flows: [makeSummary({ id: 1, state: "pending", status_code: null })],
        next_seq: 1,
        total: 1,
      });
      await Promise.resolve();
    });

    expect(result.current.totalFlows).toBe(1);
    expect(result.current.filteredFlows[0].state).toBe("pending");

    // Next 33ms tick should now fire with sinceSeq = 1
    await act(async () => {
      vi.advanceTimersByTime(33);
    });
    expect(pollSpy).toHaveBeenCalledTimes(2);
    expect(pollSpy).toHaveBeenLastCalledWith(1, 500);

    unmount();
  });

  it("aligns flowFilters.ts MIME precedence, case-insensitive pinning & error search with Rust backend", () => {
    // image/svg+xml must classify as "media" (NOT "xml") matching flt-06 & Rust filter.rs
    expect(
      classifyContentCategory({ kind: "http", content_type: "image/svg+xml; charset=utf-8" }),
    ).toBe("media");
    expect(
      classifyContentCategory({ kind: "http", content_type: "application/xhtml+xml" }),
    ).toBe("html");
    expect(
      classifyContentCategory({ kind: "http", content_type: "application/rss+xml" }),
    ).toBe("xml");
    expect(
      classifyContentCategory({ kind: "http", content_type: "Application/gRPC+proto" }),
    ).toBe("grpc");

    const flows: FlowRowSummary[] = [
      makeSummary({
        id: 10,
        host: "API.Example.COM",
        sni: "sni.pinned.local",
        error: "upstream TLS handshake timeout",
        content_type: "image/svg+xml",
      }),
    ];

    // Case-insensitive pinned_only matches both host and sni
    expect(
      filterFlowsByQueryClientSide(
        flows,
        { pinned_only: true },
        new Set(["api.example.com"]),
      ).flows.map((f) => f.id),
    ).toEqual([10]);
    expect(
      filterFlowsByQueryClientSide(
        flows,
        { pinned_only: true },
        new Set(["SNI.PINNED.LOCAL"]),
      ).flows.map((f) => f.id),
    ).toEqual([10]);

    // Summary text search matches flow.error
    expect(
      filterFlowsByQueryClientSide(
        flows,
        { search: "handshake timeout" },
        new Set(),
      ).flows.map((f) => f.id),
    ).toEqual([10]);
  });

  it("does not starve debounced backend queryFlows under continuous 33ms live traffic", async () => {
    vi.useFakeTimers();

    let seqCounter = 0;
    const querySpy = vi.fn(async () => ({
      flows: [makeSummary({ id: 99, path: "/matched-body" })],
      total_matched: 1,
      total_store: 10,
    }));

    const mockClient: NetpaneClient = {
      mode: "memory",
      getEngineInfo: vi.fn(async () => ({
        name: "netpane",
        version: "0.1.0",
        os: "windows",
        arch: "x86_64",
        default_port: 9090,
      })),
      getProxyStatus: vi.fn(async () => ({
        status: "listening",
        version: "0.1.0",
        proxy_ipv4: "127.0.0.1:9090",
        proxy_ipv6: "[::1]:9090",
        control_addr: "127.0.0.1:9091",
        flow_count: seqCounter,
        capture_paused: false,
      })),
      pollFlowsDelta: vi.fn(async () => {
        seqCounter += 1;
        return {
          flows: [makeSummary({ id: seqCounter, path: `/live-${seqCounter}` })],
          next_seq: seqCounter,
          total: seqCounter,
        };
      }),
      getFlowDetail: vi.fn(async () => null),
      clearFlows: vi.fn(async () => {}),
      setCapturePaused: vi.fn(async (paused: boolean) => ({
        status: paused ? "paused" : "listening",
        version: "0.1.0",
        proxy_ipv4: "127.0.0.1:9090",
        proxy_ipv6: "[::1]:9090",
        control_addr: "127.0.0.1:9091",
        flow_count: seqCounter,
        capture_paused: paused,
      })),
      getCaCertStatus: vi.fn(async () => ({
        exists: true,
        cert_pem_path: "~/.netpane/ca/netpane-root-ca.pem",
        cert_der_path: "~/.netpane/ca/netpane-root-ca.der",
        subject_cn: "Netpane Root CA",
        fingerprint_sha256: "AA".repeat(32),
        not_after_unix: 2112220800,
        trusted_in_os: false,
        trust_detail: "Not trusted yet",
        unknown_ca_hosts: [],
      })),
      installCaCert: vi.fn(async () => ({
        exists: true,
        cert_pem_path: "~/.netpane/ca/netpane-root-ca.pem",
        cert_der_path: "~/.netpane/ca/netpane-root-ca.der",
        subject_cn: "Netpane Root CA",
        fingerprint_sha256: "AA".repeat(32),
        not_after_unix: 2112220800,
        trusted_in_os: true,
        trust_detail: "Trusted",
        unknown_ca_hosts: [],
      })),
      exportCaCertPem: vi.fn(async () => "PEM"),
      getRulesSnapshot: vi.fn(async () => ({
        ssl_proxying_enabled: true,
        honor_system_bypass: true,
        builtin_bypass_hosts: [],
        rules: [],
      })),
      upsertRule: vi.fn(async () => ({
        ssl_proxying_enabled: true,
        honor_system_bypass: true,
        builtin_bypass_hosts: [],
        rules: [],
      })),
      deleteRule: vi.fn(async () => ({
        ssl_proxying_enabled: true,
        honor_system_bypass: true,
        builtin_bypass_hosts: [],
        rules: [],
      })),
      updateSslSettings: vi.fn(async () => ({
        ssl_proxying_enabled: true,
        honor_system_bypass: true,
        builtin_bypass_hosts: [],
        rules: [],
      })),
      queryFlows: querySpy,
      getPins: vi.fn(async () => ({ pinned_hosts: [] })),
      togglePin: vi.fn(async (host: string) => ({ pinned_hosts: [host] })),
      getSystemProxyStatus: vi.fn(async () => ({
        enabled: false,
        listen_endpoint: "127.0.0.1:9090",
        chained_upstream: null,
        watchdog_active: false,
        backend_kind: "mock",
        detail: "disabled",
      })),
      setSystemProxy: vi.fn(async (enabled: boolean) => ({
        enabled,
        listen_endpoint: "127.0.0.1:9090",
        chained_upstream: null,
        watchdog_active: enabled,
        backend_kind: "mock",
        detail: enabled ? "enabled" : "disabled",
      })),
      sendComposedRequest: vi.fn(async (spec) => ({
        recorded_flow_id: 999,
        status_code: 200,
        reason_phrase: "OK",
        http_version: "HTTP/1.1",
        duration_ms: 10,
        effective_url: spec.url,
        matched_rule_id: null,
        matched_rule_action: null,
        response_headers: [],
        set_cookies: [],
        body_bytes_len: 0,
        body_decoded_utf8: "",
        body_base64: null,
        body_truncated: false,
      })),
      getMcpStatus: vi.fn(async () => ({
        control_mcp_url: "http://127.0.0.1:9091/mcp",
        runtime_file_path: "~/.netpane/runtime.json",
        cli_binary_hint: "netpane",
        total_mcp_requests: 0,
        last_client_name: null,
        last_request_unix_ms: null,
        active_mcp_mock_count: 0,
      })),
      clearMcpMocks: vi.fn(async () => ({
        ssl_proxying_enabled: true,
        honor_system_bypass: true,
        builtin_bypass_hosts: [],
        rules: [],
      })),
      getSimulatorStatus: vi.fn(async () => ({
        ios_simctl_available: false,
        booted_ios_simulators: [],
        android_adb_available: false,
        connected_android_devices: [],
      })),
      setupSimulator: vi.fn(async () => "ok"),
      getBreakpointsSnapshot: vi.fn(async () => ({
        breakpoints_enabled: true,
        timeout_ms: 60_000,
        timeout_behavior: "forward_unmodified" as const,
        paused: [],
      })),
      updateBreakpointSettings: vi.fn(async () => ({
        breakpoints_enabled: true,
        timeout_ms: 60_000,
        timeout_behavior: "forward_unmodified" as const,
        paused: [],
      })),
      resolveBreakpoint: vi.fn(async () => ({
        breakpoints_enabled: true,
        timeout_ms: 60_000,
        timeout_behavior: "forward_unmodified" as const,
        paused: [],
      })),
      resumeAllBreakpoints: vi.fn(async () => ({
        breakpoints_enabled: true,
        timeout_ms: 60_000,
        timeout_behavior: "forward_unmodified" as const,
        paused: [],
      })),
      getStreamFrames: vi.fn(async (flowId: number) => ({
        flow_id: flowId,
        stream_kind: null,
        total_frames: 0,
        frames: [],
      })),
      getThrottleProfile: vi.fn(async () => ({
        enabled: false,
        preset: "none" as const,
        latency_ms: 0,
        jitter_ms: 0,
        download_kbps: 0,
        upload_kbps: 0,
        packet_loss_pct: 0,
      })),
      setThrottleProfile: vi.fn(async (profile) => profile),
      generateFlowCode: vi.fn(async () => "curl https://example.com"),
      diffFlows: vi.fn(async () => ({
        identical: true,
        summary_diffs: [],
        query_diffs: [],
        request_header_diffs: [],
        response_header_diffs: [],
        request_body_lines: [],
        response_body_lines: [],
      })),
      testScript: vi.fn(async (req) => ({
        ok: true,
        error: null,
        duration_ms: 1,
        short_circuited_response: false,
        method: req.method,
        url: req.url,
        request_headers: req.request_headers,
        request_body: req.request_body ?? null,
        status_code: req.status_code ?? null,
        response_headers: req.response_headers,
        response_body: req.response_body ?? null,
        logs: [],
      })),
      getScriptLogs: vi.fn(async () => []),
      clearScriptLogs: vi.fn(async () => {}),
      exportHarJson: vi.fn(async () => '{"log":{"version":"1.2","entries":[]}}'),
      importHarJson: vi.fn(async () => 0),
      exportSessionBase64: vi.fn(async () => ""),
      importSessionBase64: vi.fn(async () => 0),
      getMobilePortalStatus: vi.fn(async () => ({
        allow_remote_clients: false,
        lan_listen_addr: null,
        lan_ip_candidates: ["192.168.1.42"],
        proxy_port_for_mobile: 9090,
        portal_url: "http://proxy.netpane/ssl",
        qr_svg: "<svg/>",
      })),
      setMobileAllowRemote: vi.fn(async (allow: boolean) => ({
        allow_remote_clients: allow,
        lan_listen_addr: allow ? "0.0.0.0:9090" : null,
        lan_ip_candidates: ["192.168.1.42"],
        proxy_port_for_mobile: 9090,
        portal_url: "http://proxy.netpane/ssl",
        qr_svg: "<svg/>",
      })),
      getTerminalEnvBundle: vi.fn(async () => ({
        proxy_url: "http://127.0.0.1:9090",
        ca_pem_path: "~/.netpane/ca/netpane-root-ca.pem",
        powershell: "",
        cmd: "",
        bash_zsh: "",
        wsl: "",
      })),
    };

    const { result, unmount } = renderHook(() =>
      useFlowStore({
        client: mockClient,
        pollIntervalMs: 33,
        queryDebounceMs: 150,
        liveQueryThrottleMs: 600,
      }),
    );

    act(() => {
      result.current.setSearchQuery("secret-token");
      result.current.setSearchBodies(true);
    });

    // Advance 200ms with 6 live 33ms traffic ticks arriving during the 150ms debounce window
    await act(async () => {
      vi.advanceTimersByTime(200);
      await Promise.resolve();
    });

    // Must have fired ONCE despite continuous 33ms traffic (zero starvation!)
    expect(querySpy).toHaveBeenCalledTimes(1);

    // Advance another 650ms of live traffic -> throttled refresh fires once
    await act(async () => {
      vi.advanceTimersByTime(650);
      await Promise.resolve();
    });
    expect(querySpy).toHaveBeenCalledTimes(2);

    unmount();
  });
});
