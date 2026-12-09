import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import App from "../App";
import { StreamFramesViewer } from "./StreamFramesViewer";
import { createMemoryNetpaneClient } from "../api/netpaneClient";
import type {
  FlowDetail,
  MatchedRuleAction,
  StreamFrameRecord,
} from "../types/netpane";

function makeStreamFlow(overrides: {
  id: number;
  host?: string;
  path?: string;
  status_code?: number;
  content_type?: string | null;
  stream_kind?: "websocket" | "sse" | null;
  stream_frame_count?: number;
  matched_rule_id?: string | null;
  matched_rule_action?: MatchedRuleAction | null;
}): FlowDetail {
  const host = overrides.host ?? "realtime.netpane.dev";
  const isSse = overrides.stream_kind === "sse";
  const contentType =
    overrides.content_type !== undefined
      ? overrides.content_type
      : isSse
        ? "text/event-stream; charset=utf-8"
        : null;

  return {
    summary: {
      id: overrides.id,
      kind: "http",
      state: "completed",
      method: "GET",
      scheme: "https",
      host,
      port: 443,
      path: overrides.path ?? (isSse ? "/v1/chat/completions?stream=true" : "/ws/v1/ticker"),
      client_addr: "127.0.0.1:59102",
      status_code: overrides.status_code ?? (isSse ? 200 : 101),
      content_type: contentType,
      req_body_bytes: 0,
      res_body_bytes: 1024,
      started_at_ms: 1733616000000 + overrides.id * 100,
      duration_ms: 420,
      sni: host,
      error: null,
      http_version: "HTTP/1.1",
      mitm_decrypted: true,
      matched_rule_id: overrides.matched_rule_id ?? null,
      matched_rule_action: overrides.matched_rule_action ?? null,
      stream_kind: overrides.stream_kind ?? null,
      stream_frame_count: overrides.stream_frame_count ?? 0,
    },
    request_headers: [
      ["Host", host],
      ...(isSse
        ? [["Accept", "text/event-stream"] as [string, string]]
        : [
            ["Upgrade", "websocket"] as [string, string],
            ["Connection", "Upgrade"] as [string, string],
          ]),
    ],
    response_headers: isSse
      ? [["Content-Type", "text/event-stream; charset=utf-8"]]
      : [
          ["Upgrade", "websocket"],
          ["Connection", "Upgrade"],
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
      total_wire_bytes: 0,
      captured_bytes: 0,
      truncated: false,
      content_encoding: null,
      preview_utf8: null,
      is_binary: false,
    },
    timing: {
      dns_connect_ms: 5,
      ttfb_ms: 18,
      transfer_ms: 397,
      total_ms: 420,
    },
  };
}

describe("Phase 7 WebSocket & SSE Live Messages Inspector + Network Throttling", () => {
  const originalClientHeight = Object.getOwnPropertyDescriptor(
    HTMLElement.prototype,
    "clientHeight",
  );
  const originalClientWidth = Object.getOwnPropertyDescriptor(
    HTMLElement.prototype,
    "clientWidth",
  );

  beforeAll(() => {
    Object.defineProperty(HTMLElement.prototype, "clientHeight", {
      configurable: true,
      get(this: HTMLElement) {
        return this.classList?.contains("flow-viewport") ? 600 : 0;
      },
    });
    Object.defineProperty(HTMLElement.prototype, "clientWidth", {
      configurable: true,
      get(this: HTMLElement) {
        return this.classList?.contains("flow-viewport") ? 960 : 0;
      },
    });
  });

  afterAll(() => {
    if (originalClientHeight) {
      Object.defineProperty(HTMLElement.prototype, "clientHeight", originalClientHeight);
    }
    if (originalClientWidth) {
      Object.defineProperty(HTMLElement.prototype, "clientWidth", originalClientWidth);
    }
  });

  afterEach(() => {
    cleanup();
    window.localStorage.clear();
    vi.restoreAllMocks();
  });

  it("auto-opens Messages tab on WebSocket flow, filters Sent vs Received & frame kinds, inspects JSON frame in collapsible JSON Tree, and incrementally fetches new frames", async () => {
    const wsFlow = makeStreamFlow({
      id: 701,
      host: "ws.trades.dev",
      path: "/v1/stream",
      status_code: 101,
      stream_kind: "websocket",
      stream_frame_count: 4,
    });

    const initialFrames: StreamFrameRecord[] = [
      {
        seq: 1,
        timestamp_unix_ms: 1733616001000,
        direction: "client_to_server",
        kind: "ws_text",
        byte_len: 46,
        payload_utf8: JSON.stringify({ op: "subscribe", channel: "btc-usd", depth: 10 }),
        payload_base64: null,
        payload_truncated: false,
      },
      {
        seq: 2,
        timestamp_unix_ms: 1733616001120,
        direction: "server_to_client",
        kind: "ws_text",
        byte_len: 78,
        payload_utf8: JSON.stringify({
          type: "ticker",
          symbol: "BTC-USD",
          quote: { bid: 98250.5, ask: 98251.0 },
        }),
        payload_base64: null,
        payload_truncated: false,
      },
      {
        seq: 3,
        timestamp_unix_ms: 1733616001250,
        direction: "client_to_server",
        kind: "ws_binary",
        byte_len: 4,
        payload_utf8: null,
        payload_base64: "3q2+7w==", // de ad be ef
        payload_truncated: false,
      },
      {
        seq: 4,
        timestamp_unix_ms: 1733616001300,
        direction: "server_to_client",
        kind: "ws_close",
        byte_len: 2,
        close_code: 1000,
        payload_utf8: null,
        payload_base64: null,
        payload_truncated: false,
      },
    ];

    const client = createMemoryNetpaneClient({
      details: [wsFlow],
      streamFrames: { 701: initialFrames },
    });
    const getFramesSpy = vi.spyOn(client, "getStreamFrames");

    render(<App client={client} pollIntervalMs={40} />);

    // Verify FlowTable WS badge & live frame counter
    await waitFor(() => {
      expect(screen.getByTestId("flow-stream-badge-701").textContent).toBe("WS");
      expect(screen.getByTestId("flow-stream-frames-701").textContent).toBe("4 frames");
    });

    // Click WebSocket flow -> Messages (4) tab is auto-selected
    fireEvent.click(document.querySelector('[data-flow-id="701"]')!);

    await waitFor(() => {
      const msgTab = screen.getByTestId("inspector-tab-messages");
      expect(msgTab.getAttribute("aria-selected")).toBe("true");
      expect(msgTab.textContent).toContain("Messages (4)");
      expect(screen.getByTestId("stream-frame-row-1")).toBeTruthy();
      expect(screen.getByTestId("stream-frame-row-2")).toBeTruthy();
      expect(screen.getByTestId("stream-frame-row-3")).toBeTruthy();
      expect(screen.getByTestId("stream-frame-row-4")).toBeTruthy();
    });

    expect(getFramesSpy).toHaveBeenCalledWith(701, 0, 500);
    expect(screen.getByTestId("stream-frame-row-4").textContent).toContain("CLOSE 1000");

    // Filter ↑ Sent -> only frames #1 and #3 visible
    fireEvent.click(screen.getByTestId("stream-dir-sent"));
    expect(screen.getByTestId("stream-frame-row-1")).toBeTruthy();
    expect(screen.getByTestId("stream-frame-row-3")).toBeTruthy();
    expect(screen.queryByTestId("stream-frame-row-2")).toBeNull();
    expect(screen.queryByTestId("stream-frame-row-4")).toBeNull();

    // Filter ↓ Received -> only frames #2 and #4 visible
    fireEvent.click(screen.getByTestId("stream-dir-received"));
    expect(screen.getByTestId("stream-frame-row-2")).toBeTruthy();
    expect(screen.getByTestId("stream-frame-row-4")).toBeTruthy();
    expect(screen.queryByTestId("stream-frame-row-1")).toBeNull();
    expect(screen.queryByTestId("stream-frame-row-3")).toBeNull();

    // Click JSON WebSocket frame #2 -> opens collapsible JsonTreeView automatically!
    fireEvent.click(screen.getByTestId("stream-frame-row-2"));
    await waitFor(() => {
      const jsonTree = screen.getByTestId("json-tree-view");
      expect(jsonTree).toBeTruthy();
      expect(within(jsonTree).getByText(/"BTC-USD"/)).toBeTruthy();
    });

    // Expand all in JSON tree and inspect nested quote.bid
    fireEvent.click(screen.getByTestId("json-expand-all"));
    expect(within(screen.getByTestId("json-tree-view")).getByText("98250.5")).toBeTruthy();

    // Reset direction filter to All, select Binary frame #3 -> auto-opens Hex dump showing de ad be ef
    fireEvent.click(screen.getByTestId("stream-dir-all"));
    fireEvent.click(screen.getByTestId("stream-kind-binary"));
    expect(screen.getByTestId("stream-frame-row-3")).toBeTruthy();
    expect(screen.queryByTestId("stream-frame-row-1")).toBeNull();

    fireEvent.click(screen.getByTestId("stream-frame-row-3"));
    await waitFor(() => {
      expect(screen.getByTestId("hex-body-viewer")).toBeTruthy();
      expect(screen.getByTestId("hex-row-0").textContent).toContain("de ad be ef");
    });

    // Reset kind filter and push a 5th live frame -> incrementally calls getStreamFrames(701, 4, 500)!
    fireEvent.click(screen.getByTestId("stream-kind-all"));

    // Verify Ping/Pong/Close control kind filter isolates Close frame #4
    fireEvent.click(screen.getByTestId("stream-kind-control"));
    expect(screen.getByTestId("stream-frame-row-4")).toBeTruthy();
    expect(screen.queryByTestId("stream-frame-row-1")).toBeNull();
    expect(screen.queryByTestId("stream-frame-row-3")).toBeNull();

    // Verify text search filter matches payload substring
    fireEvent.click(screen.getByTestId("stream-kind-all"));
    fireEvent.change(screen.getByTestId("stream-search-input"), { target: { value: "subscribe" } });
    expect(screen.getByTestId("stream-frame-row-1")).toBeTruthy();
    expect(screen.queryByTestId("stream-frame-row-2")).toBeNull();
    fireEvent.change(screen.getByTestId("stream-search-input"), { target: { value: "" } });

    client.pushStreamFrame(701, {
      seq: 5,
      timestamp_unix_ms: 1733616002000,
      direction: "server_to_client",
      kind: "ws_text",
      byte_len: 25,
      payload_utf8: '{"type":"pong_ack","ok":1}',
      payload_base64: null,
      payload_truncated: false,
    });

    await waitFor(() => {
      expect(screen.getByTestId("stream-frame-row-5")).toBeTruthy();
      expect(screen.getByTestId("inspector-tab-messages").textContent).toContain("Messages (5)");
      expect(screen.getByTestId("flow-stream-frames-701").textContent).toBe("5 frames");
    });
    expect(getFramesSpy).toHaveBeenCalledWith(701, 4, 500);
  });

  it("auto-opens Messages tab on SSE flow and renders SSE event:/id: badges and multi-line data: payload", async () => {
    const sseFlow = makeStreamFlow({
      id: 702,
      host: "api.llm.dev",
      path: "/v1/responses/stream",
      status_code: 200,
      content_type: "text/event-stream; charset=utf-8",
      stream_kind: "sse",
      stream_frame_count: 2,
    });

    const sseFrames: StreamFrameRecord[] = [
      {
        seq: 1,
        timestamp_unix_ms: 1733616005000,
        direction: "server_to_client",
        kind: "sse_event",
        byte_len: 64,
        sse_event_name: "token.delta",
        sse_event_id: "evt_42",
        payload_utf8: "line 1: Hello from Netpane\nline 2: multi-line SSE data chunk",
        payload_base64: null,
        payload_truncated: false,
      },
      {
        seq: 2,
        timestamp_unix_ms: 1733616005150,
        direction: "server_to_client",
        kind: "sse_event",
        byte_len: 48,
        sse_event_name: "response.done",
        sse_event_id: "evt_43",
        payload_utf8: JSON.stringify({ finish_reason: "stop", tokens: 128 }),
        payload_base64: null,
        payload_truncated: false,
      },
    ];

    const client = createMemoryNetpaneClient({
      details: [sseFlow],
      streamFrames: { 702: sseFrames },
    });

    render(<App client={client} pollIntervalMs={5000} />);

    await waitFor(() => {
      expect(screen.getByTestId("flow-stream-badge-702").textContent).toBe("SSE");
      expect(screen.getByTestId("flow-stream-frames-702").textContent).toBe("2 frames");
    });

    fireEvent.click(document.querySelector('[data-flow-id="702"]')!);

    await waitFor(() => {
      const msgTab = screen.getByTestId("inspector-tab-messages");
      expect(msgTab.getAttribute("aria-selected")).toBe("true");
      expect(msgTab.textContent).toContain("Messages (2)");
    });

    // Verify SSE event name & id badges on timeline row #1
    const row1 = screen.getByTestId("stream-frame-row-1");
    expect(row1.textContent).toContain("SSE: token.delta");
    expect(screen.getByTestId("stream-frame-sse-id-1").textContent).toBe("id: evt_42");

    // Clicking SSE frame #1 displays multi-line data: payload in Pretty Text along with event:/id: chips
    fireEvent.click(row1);
    await waitFor(() => {
      expect(screen.getByTestId("stream-detail-sse-event").textContent).toBe("event: token.delta");
      expect(screen.getByTestId("stream-detail-sse-id").textContent).toBe("id: evt_42");
      expect(screen.getByTestId("stream-frame-text-payload").textContent).toBe(
        "line 1: Hello from Netpane\nline 2: multi-line SSE data chunk",
      );
    });

    // Clicking JSON SSE frame #2 auto-renders JsonTreeView
    fireEvent.click(screen.getByTestId("stream-frame-row-2"));
    await waitFor(() => {
      const jsonTree = screen.getByTestId("json-tree-view");
      expect(jsonTree).toBeTruthy();
      expect(within(jsonTree).getByText(/"stop"/)).toBeTruthy();
    });
  });

  it("switches global Network Condition to Slow 3G, Custom (500 kbps, 120 ms), Offline, and Disable Throttling, plus creates a per-domain Throttle rule and renders THROTTLED badge", async () => {
    const throttledFlow = makeStreamFlow({
      id: 703,
      host: "api.payments.dev",
      path: "/v1/charges",
      status_code: 200,
      content_type: "application/json",
      stream_kind: null,
      matched_rule_id: "throttle-payments",
      matched_rule_action: "throttle",
    });

    const client = createMemoryNetpaneClient({
      details: [throttledFlow],
      rulesSnapshot: {
        ssl_proxying_enabled: true,
        honor_system_bypass: true,
        rules: [],
      },
    });
    const setThrottleSpy = vi.spyOn(client, "setThrottleProfile");
    const upsertRuleSpy = vi.spyOn(client, "upsertRule");

    render(<App client={client} pollIntervalMs={5000} />);

    // Verify THROTTLED badge on FlowTable row and default Toolbar pill text
    await waitFor(() => {
      expect(screen.getByTestId("flow-rule-badge-703").textContent).toBe("THROTTLED");
      expect(screen.getByTestId("toolbar-throttle-btn").textContent).toContain(
        "Network: No Throttling",
      );
    });

    // 1. Open NetworkThrottleModal -> select Slow 3G -> Apply Network Condition
    fireEvent.click(screen.getByTestId("toolbar-throttle-btn"));
    await waitFor(() => {
      expect(screen.getByTestId("network-throttle-modal")).toBeTruthy();
    });

    fireEvent.click(screen.getByTestId("throttle-preset-slow3g"));
    expect((screen.getByTestId("throttle-input-latency") as HTMLInputElement).value).toBe("400");
    expect((screen.getByTestId("throttle-input-download") as HTMLInputElement).value).toBe("400");
    expect((screen.getByTestId("throttle-input-upload") as HTMLInputElement).value).toBe("400");

    fireEvent.click(screen.getByTestId("throttle-apply-btn"));

    await waitFor(() => {
      expect(setThrottleSpy).toHaveBeenCalledWith({
        enabled: true,
        preset: "slow3g",
        latency_ms: 400,
        jitter_ms: 60,
        download_kbps: 400,
        upload_kbps: 400,
        packet_loss_pct: 0,
      });
      const pill = screen.getByTestId("toolbar-throttle-btn");
      expect(pill.textContent).toContain("Network: Slow 3G (400 kbps)");
      expect(pill.className).toContain("btn-throttle-active");
    });

    // 2. Re-open modal -> switch to Custom (500 kbps download/upload, 120 ms latency) -> Apply
    fireEvent.click(screen.getByTestId("toolbar-throttle-btn"));
    await waitFor(() => {
      expect(screen.getByTestId("network-throttle-modal")).toBeTruthy();
    });

    fireEvent.click(screen.getByTestId("throttle-preset-custom"));
    fireEvent.change(screen.getByTestId("throttle-input-latency"), { target: { value: "120" } });
    fireEvent.change(screen.getByTestId("throttle-input-jitter"), { target: { value: "10" } });
    fireEvent.change(screen.getByTestId("throttle-input-download"), { target: { value: "500" } });
    fireEvent.change(screen.getByTestId("throttle-input-upload"), { target: { value: "500" } });
    fireEvent.change(screen.getByTestId("throttle-input-packet-loss"), { target: { value: "2" } });

    fireEvent.click(screen.getByTestId("throttle-apply-btn"));

    await waitFor(() => {
      expect(setThrottleSpy).toHaveBeenLastCalledWith({
        enabled: true,
        preset: "custom",
        latency_ms: 120,
        jitter_ms: 10,
        download_kbps: 500,
        upload_kbps: 500,
        packet_loss_pct: 2,
      });
      expect(screen.getByTestId("toolbar-throttle-btn").textContent).toContain(
        "Network: Custom (500 kbps, 120 ms, 2% loss)",
      );
    });

    // 3. Switch to Offline -> pill turns red ("Network: Offline"), then Disable Throttling
    fireEvent.click(screen.getByTestId("toolbar-throttle-btn"));
    fireEvent.click(screen.getByTestId("throttle-preset-offline"));
    fireEvent.click(screen.getByTestId("throttle-apply-btn"));

    await waitFor(() => {
      const pill = screen.getByTestId("toolbar-throttle-btn");
      expect(pill.textContent).toContain("Network: Offline");
      expect(pill.className).toContain("btn-throttle-offline");
    });

    fireEvent.click(screen.getByTestId("toolbar-throttle-btn"));
    fireEvent.click(screen.getByTestId("throttle-disable-btn"));

    await waitFor(() => {
      expect(setThrottleSpy).toHaveBeenLastCalledWith({
        enabled: false,
        preset: "none",
        latency_ms: 0,
        jitter_ms: 0,
        download_kbps: 0,
        upload_kbps: 0,
        packet_loss_pct: 0,
      });
      expect(screen.getByTestId("toolbar-throttle-btn").textContent).toContain(
        "Network: No Throttling",
      );
    });

    // 4. Create a per-domain Throttle rule in RulesManagerDrawer (api.payments.dev -> 800 ms latency)
    fireEvent.click(screen.getByTestId("toolbar-ssl-rules-btn"));
    await waitFor(() => {
      expect(screen.getByTestId("rules-tab-throttle")).toBeTruthy();
    });

    fireEvent.click(screen.getByTestId("rules-tab-throttle"));
    expect(screen.getByTestId("throttle-rule-fields")).toBeTruthy();

    fireEvent.change(screen.getByLabelText("Host Wildcard"), {
      target: { value: "api.payments.dev" },
    });
    fireEvent.change(screen.getByTestId("rule-throttle-latency"), {
      target: { value: "800" },
    });
    fireEvent.click(screen.getByRole("button", { name: /Add Rule/i }));

    await waitFor(() => {
      expect(upsertRuleSpy).toHaveBeenCalledTimes(1);
    });

    expect(upsertRuleSpy.mock.calls[0][0]).toMatchObject({
      enabled: true,
      source: "user",
      match_spec: {
        host_glob: "api.payments.dev",
        path_glob: null,
        method: null,
      },
      action: {
        kind: "throttle",
        profile: {
          enabled: true,
          preset: "custom",
          latency_ms: 800,
          jitter_ms: 60,
          download_kbps: 400,
          upload_kbps: 400,
          packet_loss_pct: 0,
        },
      },
    });
    expect(screen.getByText("Throttle (800 ms)")).toBeTruthy();

    // 5. Close drawer, select flow #703, click 1-click "Throttle…" button -> prefills host & Slow 3G preset
    fireEvent.click(screen.getByLabelText("Close rules manager drawer"));
    fireEvent.click(document.querySelector('[data-flow-id="703"]')!);
    await waitFor(() => {
      expect(screen.getByTestId("inspector-throttle-btn")).toBeTruthy();
    });
    fireEvent.click(screen.getByTestId("inspector-throttle-btn"));
    await waitFor(() => {
      expect(screen.getByTestId("throttle-rule-fields")).toBeTruthy();
    });
    expect((screen.getByLabelText("Host Wildcard") as HTMLInputElement).value).toBe(
      "api.payments.dev",
    );
    expect((screen.getByTestId("rule-throttle-preset") as HTMLSelectElement).value).toBe("slow3g");
  });

  it("handles ring eviction (total_frames > 10,000) without infinite polling, fetches only once on mount/switch, and pre-slices huge payload snippets", async () => {
    const evictedFrames: StreamFrameRecord[] = [
      {
        seq: 10_004,
        timestamp_unix_ms: 1733616010000,
        direction: "server_to_client",
        kind: "ws_text",
        byte_len: 40_000,
        payload_utf8: `${"line\n".repeat(4000)}TAIL_MARKER`,
        payload_base64: null,
        payload_truncated: false,
      },
      {
        seq: 10_005,
        timestamp_unix_ms: 1733616010100,
        direction: "server_to_client",
        kind: "ws_binary",
        byte_len: 32_768,
        payload_utf8: null,
        // Valid unpadded base64 for 3x (de ad be ef) = 12 bytes -> 16 base64 chars, repeated
        payload_base64: "3q2+796tvu/erb7v".repeat(2000),
        payload_truncated: false,
      },
    ];

    const onFetchFrames = vi.fn(async (flowId: number, sinceSeq?: number) => ({
      flow_id: flowId,
      stream_kind: "websocket",
      total_frames: 10_005,
      frames: (sinceSeq ?? 0) === 0 ? evictedFrames : [],
    }));

    const { rerender } = render(
      <StreamFramesViewer
        flowId={901}
        streamKind="websocket"
        expectedFrameCount={10_005}
        onFetchFrames={onFetchFrames}
      />,
    );

    await waitFor(() => {
      expect(screen.getByTestId("stream-frame-row-10004")).toBeTruthy();
      expect(screen.getByTestId("stream-frame-row-10005")).toBeTruthy();
    });

    // Wait a tick and verify Effect #2 did NOT trigger a duplicate fetch or infinite poll!
    await new Promise((r) => setTimeout(r, 30));
    expect(onFetchFrames).toHaveBeenCalledTimes(1);
    expect(onFetchFrames).toHaveBeenCalledWith(901, 0, 500);

    // total_frames === 10_005 === lastSeqRef.current -> no bogus "Load Next 500" bar!
    expect(screen.queryByTestId("stream-load-more-btn")).toBeNull();

    // Verify pre-sliced UTF-8 & base64 snippets render cleanly and truncated
    const textRow = screen.getByTestId("stream-frame-row-10004");
    expect(textRow.textContent).toContain("line ↵ line");
    expect(textRow.textContent).not.toContain("TAIL_MARKER");
    const binRow = screen.getByTestId("stream-frame-row-10005");
    expect(binRow.textContent).toContain("[Binary · 32 KB] de ad be ef");

    // Re-rendering with the same expectedFrameCount (10_005) after ring eviction still does not poll
    rerender(
      <StreamFramesViewer
        flowId={901}
        streamKind="websocket"
        expectedFrameCount={10_005}
        onFetchFrames={onFetchFrames}
      />,
    );
    await new Promise((r) => setTimeout(r, 30));
    expect(onFetchFrames).toHaveBeenCalledTimes(1);

    // Switching to another flow triggers exactly ONE reset fetch (no redundant incremental fetch)
    rerender(
      <StreamFramesViewer
        flowId={902}
        streamKind="websocket"
        expectedFrameCount={10_005}
        onFetchFrames={onFetchFrames}
      />,
    );
    await waitFor(() => {
      expect(onFetchFrames).toHaveBeenCalledTimes(2);
    });
    await new Promise((r) => setTimeout(r, 30));
    expect(onFetchFrames).toHaveBeenCalledTimes(2);
    expect(onFetchFrames).toHaveBeenLastCalledWith(902, 0, 500);
  });
});
