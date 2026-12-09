import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import App from "../App";
import { createMemoryNetpaneClient } from "../api/netpaneClient";
import type {
  FlowDetail,
  FlowState,
  MatchedRuleAction,
  PausedBreakpointItem,
} from "../types/netpane";

function makeFlow(overrides: {
  id: number;
  state?: FlowState;
  method?: string;
  scheme?: string;
  host?: string;
  port?: number;
  path?: string;
  status_code?: number | null;
  matched_rule_id?: string | null;
  matched_rule_action?: MatchedRuleAction | null;
  request_headers?: [string, string][];
  response_headers?: [string, string][];
  request_body_utf8?: string | null;
  response_body_utf8?: string | null;
}): FlowDetail {
  const host = overrides.host ?? "api.checkout.dev";
  const reqBody = overrides.request_body_utf8 ?? '{"sku":"PRO-1","qty":1}';
  const resBody = overrides.response_body_utf8 ?? '{"ok":true,"orderId":"ord_1"}';
  return {
    summary: {
      id: overrides.id,
      kind: "http",
      state: overrides.state ?? "completed",
      method: overrides.method ?? "POST",
      scheme: overrides.scheme ?? "https",
      host,
      port: overrides.port ?? 443,
      path: overrides.path ?? "/v1/checkout?currency=USD",
      client_addr: "127.0.0.1:54321",
      status_code: overrides.status_code !== undefined ? overrides.status_code : 200,
      content_type: "application/json",
      req_body_bytes: reqBody ? reqBody.length : 0,
      res_body_bytes: resBody ? resBody.length : 0,
      started_at_ms: 1733616000000 + overrides.id * 100,
      duration_ms: overrides.state === "paused" ? null : 31,
      sni: host,
      error: null,
      http_version: "HTTP/1.1",
      mitm_decrypted: true,
      matched_rule_id: overrides.matched_rule_id ?? null,
      matched_rule_action: overrides.matched_rule_action ?? null,
    },
    request_headers: overrides.request_headers ?? [
      ["Host", host],
      ["Content-Type", "application/json"],
      ["Cookie", "session_id=orig_sess; role=user"],
      ["X-App-Build", "1042"],
    ],
    response_headers: overrides.response_headers ?? [
      ["Content-Type", "application/json"],
      ["X-Edge-Node", "us-west-2"],
    ],
    request_body: {
      total_wire_bytes: reqBody ? reqBody.length : 0,
      captured_bytes: reqBody ? reqBody.length : 0,
      truncated: false,
      content_encoding: null,
      preview_utf8: reqBody,
      is_binary: false,
    },
    response_body: {
      total_wire_bytes: resBody ? resBody.length : 0,
      captured_bytes: resBody ? resBody.length : 0,
      truncated: false,
      content_encoding: null,
      preview_utf8: resBody,
      is_binary: false,
    },
    timing: {
      dns_connect_ms: 4,
      ttfb_ms: 21,
      transfer_ms: 6,
      total_ms: overrides.state === "paused" ? null : 31,
    },
  };
}

describe("Phase 6 Live Breakpoints, Rules Breakpoints Tab & 1-Click Quick Repeat", () => {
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

  it("creates Breakpoint rules via RulesManagerDrawer (validating >=1 phase) and prefills from InspectorPane 1-click Breakpoint…", async () => {
    const flow = makeFlow({
      id: 301,
      method: "POST",
      host: "payments.app.dev",
      path: "/v2/charge?retry=0",
    });

    const client = createMemoryNetpaneClient({
      details: [flow],
      rulesSnapshot: {
        ssl_proxying_enabled: true,
        honor_system_bypass: true,
        rules: [],
      },
    });
    const upsertSpy = vi.spyOn(client, "upsertRule");

    render(<App client={client} pollIntervalMs={5000} />);

    // 1. Open RulesManagerDrawer -> Breakpoints tab -> test validation when both phases unchecked
    await waitFor(() => {
      expect(screen.getByTestId("toolbar-ssl-rules-btn")).toBeTruthy();
    });
    fireEvent.click(screen.getByTestId("toolbar-ssl-rules-btn"));
    fireEvent.click(screen.getByTestId("rules-tab-breakpoint"));

    expect(screen.getByTestId("breakpoint-fields")).toBeTruthy();
    expect((screen.getByTestId("rule-bp-intercept-request") as HTMLInputElement).checked).toBe(
      true,
    );
    expect((screen.getByTestId("rule-bp-intercept-response") as HTMLInputElement).checked).toBe(
      true,
    );

    fireEvent.change(screen.getByLabelText("Host Wildcard"), {
      target: { value: "*.payments.dev" },
    });
    fireEvent.change(screen.getByLabelText("Path Wildcard"), {
      target: { value: "/v2/*" },
    });

    // Uncheck both phases -> submitting should surface a validation error and NOT upsert
    fireEvent.click(screen.getByTestId("rule-bp-intercept-request"));
    fireEvent.click(screen.getByTestId("rule-bp-intercept-response"));
    fireEvent.click(screen.getByRole("button", { name: /Add Rule/i }));

    expect(screen.getByTestId("rule-form-validation-error").textContent).toMatch(
      /at least one phase/i,
    );
    expect(upsertSpy).not.toHaveBeenCalled();

    // Check both Request and Response -> submit -> verifies BP Req+Res pill and exact RuleEntry
    fireEvent.click(screen.getByTestId("rule-bp-intercept-request"));
    fireEvent.click(screen.getByTestId("rule-bp-intercept-response"));
    fireEvent.click(screen.getByRole("button", { name: /Add Rule/i }));

    await waitFor(() => {
      expect(upsertSpy).toHaveBeenCalledTimes(1);
    });

    expect(upsertSpy.mock.calls[0][0]).toMatchObject({
      enabled: true,
      source: "user",
      match_spec: {
        host_glob: "*.payments.dev",
        path_glob: "/v2/*",
        method: null,
      },
      action: {
        kind: "breakpoint",
        intercept_request: true,
        intercept_response: true,
      },
    });
    expect(screen.getByText("BP Req+Res")).toBeTruthy();

    // Close drawer, select flow #301, click 1-click "Breakpoint…" button in InspectorPane
    fireEvent.click(screen.getByLabelText("Close rules manager drawer"));

    await waitFor(() => {
      expect(document.querySelector('[data-flow-id="301"]')).not.toBeNull();
    });
    fireEvent.click(document.querySelector('[data-flow-id="301"]')!);

    await waitFor(() => {
      expect(screen.getByTestId("inspector-add-breakpoint-btn")).toBeTruthy();
    });
    fireEvent.click(screen.getByTestId("inspector-add-breakpoint-btn"));

    // Verify drawer opened on Breakpoints tab pre-populated with host, stripped path, method & both checkboxes checked
    await waitFor(() => {
      expect(screen.getByTestId("breakpoint-fields")).toBeTruthy();
    });
    expect((screen.getByLabelText("Rule Action") as HTMLSelectElement).value).toBe("breakpoint");
    expect((screen.getByLabelText("Host Wildcard") as HTMLInputElement).value).toBe(
      "payments.app.dev",
    );
    expect((screen.getByLabelText("Path Wildcard") as HTMLInputElement).value).toBe("/v2/charge");
    expect((screen.getByLabelText("HTTP Method") as HTMLSelectElement).value).toBe("POST");
    expect((screen.getByTestId("rule-bp-intercept-request") as HTMLInputElement).checked).toBe(
      true,
    );
    expect((screen.getByTestId("rule-bp-intercept-response") as HTMLInputElement).checked).toBe(
      true,
    );

    // Uncheck Response so it becomes a Request-only breakpoint (BP Req) and save
    fireEvent.click(screen.getByTestId("rule-bp-intercept-response"));
    fireEvent.click(screen.getByRole("button", { name: /Add Rule/i }));

    await waitFor(() => {
      expect(upsertSpy).toHaveBeenCalledTimes(2);
    });
    expect(upsertSpy.mock.calls[1][0]).toMatchObject({
      match_spec: {
        host_glob: "payments.app.dev",
        path_glob: "/v2/charge",
        method: "POST",
      },
      action: {
        kind: "breakpoint",
        intercept_request: true,
        intercept_response: false,
      },
    });
    expect(screen.getByText("BP Req")).toBeTruthy();
  });

  it("inspects a paused Request breakpoint, mutates Cookie, Query Param & JSON body, and forwards exact BreakpointResolution", async () => {
    const now = Date.now();
    const pausedFlow = makeFlow({
      id: 401,
      state: "paused",
      method: "POST",
      host: "api.shop.dev",
      path: "/v1/cart?coupon=SAVE10",
      status_code: null,
      matched_rule_id: "bp-rule-cart",
      matched_rule_action: "breakpoint",
    });

    const pausedRequestItem: PausedBreakpointItem = {
      breakpoint_id: "bp-req-401",
      flow_id: 401,
      rule_id: "bp-rule-cart",
      phase: "request",
      paused_at_unix_ms: now - 5_000,
      expires_at_unix_ms: now + 55_000,
      method: "POST",
      url: "https://api.shop.dev/v1/cart?coupon=SAVE10",
      request_headers: [
        ["Host", "api.shop.dev"],
        ["Content-Type", "application/json"],
        ["Cookie", "session_id=orig_sess; role=user"],
        ["X-App-Build", "1042"],
      ],
      request_body_utf8: '{"sku":"PRO-1","qty":1}',
      request_body_base64: null,
      request_body_truncated: false,
      status_code: null,
      response_headers: [],
      response_body_utf8: null,
      response_body_base64: null,
      response_body_truncated: false,
    };

    const client = createMemoryNetpaneClient({
      details: [pausedFlow],
      breakpointsSnapshot: {
        breakpoints_enabled: true,
        timeout_ms: 60_000,
        timeout_behavior: "forward_unmodified",
        paused: [pausedRequestItem],
      },
    });
    const resolveSpy = vi.spyOn(client, "resolveBreakpoint");

    render(<App client={client} pollIntervalMs={5000} />);

    // Verify Toolbar pulsing pill, live banner, and FlowTable PAUSED + BREAKPOINT badges
    await waitFor(() => {
      const toolbarBtn = screen.getByTestId("toolbar-breakpoints-btn");
      expect(toolbarBtn.textContent).toContain("Breakpoints (1 Paused)");
      expect(toolbarBtn.className).toContain("btn-breakpoints-paused");
    });
    expect(screen.getByTestId("live-breakpoint-banner")).toBeTruthy();

    await waitFor(() => {
      const row = document.querySelector('[data-flow-id="401"]');
      expect(row).not.toBeNull();
      expect(row?.textContent).toContain("PAUSED");
      expect(screen.getByTestId("flow-rule-badge-401").textContent).toBe("BREAKPOINT");
    });

    // Open BreakpointPanel via Toolbar pill
    fireEvent.click(screen.getByTestId("toolbar-breakpoints-btn"));
    await waitFor(() => {
      expect(screen.getByTestId("breakpoint-panel")).toBeTruthy();
      expect(screen.getByTestId("bp-queue-item-bp-req-401")).toBeTruthy();
    });

    // 1. Mutate Query Param coupon=SAVE10 -> SAVE50 and verify URL two-way syncs
    fireEvent.click(screen.getByTestId("bp-tab-params"));
    expect((screen.getByTestId("bp-param-key-0") as HTMLInputElement).value).toBe("coupon");
    fireEvent.change(screen.getByTestId("bp-param-value-0"), {
      target: { value: "SAVE50" },
    });
    expect((screen.getByTestId("bp-url-input") as HTMLInputElement).value).toBe(
      "https://api.shop.dev/v1/cart?coupon=SAVE50",
    );

    // 2. Mutate Cookies: disable "role" cookie and change "session_id" value to "vip_sess"
    fireEvent.click(screen.getByTestId("bp-tab-cookies"));
    expect((screen.getByTestId("bp-cookie-name-0") as HTMLInputElement).value).toBe("session_id");
    expect((screen.getByTestId("bp-cookie-name-1") as HTMLInputElement).value).toBe("role");

    fireEvent.change(screen.getByTestId("bp-cookie-value-0"), {
      target: { value: "vip_sess" },
    });
    fireEvent.click(screen.getByTestId("bp-cookie-toggle-1"));

    // 3. Mutate JSON Request Body and click "Format JSON"
    fireEvent.click(screen.getByTestId("bp-tab-body"));
    const bodyTextarea = screen.getByTestId("bp-body-textarea") as HTMLTextAreaElement;
    fireEvent.change(bodyTextarea, {
      target: { value: '{"sku":"PRO-1","qty":9,"vip":true}' },
    });
    fireEvent.click(screen.getByTestId("bp-format-json-btn"));
    expect(screen.getByTestId("bp-json-status").textContent).toBe("Valid JSON");

    // 4. Click "Execute / Forward Modified"
    fireEvent.click(screen.getByTestId("bp-resolve-modify-btn"));

    await waitFor(() => {
      expect(resolveSpy).toHaveBeenCalledTimes(1);
    });

    const [calledId, calledResolution] = resolveSpy.mock.calls[0];
    expect(calledId).toBe("bp-req-401");
    expect(calledResolution).toMatchObject({
      action: "modify",
      method: "POST",
      url: "https://api.shop.dev/v1/cart?coupon=SAVE50",
      status_code: null,
      body_base64: null,
      cookies: [
        { name: "session_id", value: "vip_sess", enabled: true },
        { name: "role", value: "user", enabled: false },
      ],
      headers: [
        { key: "Content-Type", value: "application/json", enabled: true },
        { key: "X-App-Build", value: "1042", enabled: true },
      ],
    });
    if (calledResolution.action === "modify") {
      expect(JSON.parse(calledResolution.body_text ?? "{}")).toEqual({
        sku: "PRO-1",
        qty: 9,
        vip: true,
      });
    }

    // Queue drains and Toolbar pill returns to idle
    await waitFor(() => {
      expect(screen.getByTestId("bp-queue-empty")).toBeTruthy();
      expect(screen.getByTestId("toolbar-breakpoints-btn").textContent).toBe("Breakpoints");
    });
  });

  it("mutates a paused Response breakpoint (200 -> 418 + JSON body), tests Resume All, settings toggle, and 1-click Quick Repeat without opening Composer", async () => {
    const now = Date.now();
    const pausedResFlow = makeFlow({
      id: 501,
      state: "paused",
      method: "GET",
      host: "api.teapot.dev",
      path: "/v1/brew",
      status_code: 200,
      matched_rule_id: "bp-rule-brew",
      matched_rule_action: "breakpoint",
    });
    const secondaryPausedFlow = makeFlow({
      id: 502,
      state: "paused",
      method: "GET",
      host: "api.teapot.dev",
      path: "/v1/status",
      status_code: null,
      matched_rule_id: "bp-rule-brew",
      matched_rule_action: "breakpoint",
    });

    const pausedResponseItem: PausedBreakpointItem = {
      breakpoint_id: "bp-res-501",
      flow_id: 501,
      rule_id: "bp-rule-brew",
      phase: "response",
      paused_at_unix_ms: now - 3_000,
      expires_at_unix_ms: now + 57_000,
      method: "GET",
      url: "https://api.teapot.dev/v1/brew",
      request_headers: [["Host", "api.teapot.dev"]],
      request_body_utf8: null,
      request_body_base64: null,
      request_body_truncated: false,
      status_code: 200,
      response_headers: [
        ["Content-Type", "application/json"],
        ["X-Origin", "coffee-machine"],
      ],
      response_body_utf8: '{"beverage":"coffee"}',
      response_body_base64: null,
      response_body_truncated: false,
    };

    const pausedSecondItem: PausedBreakpointItem = {
      breakpoint_id: "bp-req-502",
      flow_id: 502,
      rule_id: "bp-rule-brew",
      phase: "request",
      paused_at_unix_ms: now - 1_000,
      expires_at_unix_ms: now + 59_000,
      method: "GET",
      url: "https://api.teapot.dev/v1/status",
      request_headers: [["Host", "api.teapot.dev"]],
      request_body_utf8: null,
      request_body_base64: null,
      request_body_truncated: false,
      status_code: null,
      response_headers: [],
      response_body_utf8: null,
      response_body_base64: null,
      response_body_truncated: false,
    };

    const client = createMemoryNetpaneClient({
      details: [pausedResFlow, secondaryPausedFlow],
      breakpointsSnapshot: {
        breakpoints_enabled: true,
        timeout_ms: 60_000,
        timeout_behavior: "forward_unmodified",
        paused: [pausedResponseItem, pausedSecondItem],
      },
    });
    const resolveSpy = vi.spyOn(client, "resolveBreakpoint");
    const resumeAllSpy = vi.spyOn(client, "resumeAllBreakpoints");
    const updateSettingsSpy = vi.spyOn(client, "updateBreakpointSettings");
    const sendComposedSpy = vi.spyOn(client, "sendComposedRequest");

    render(<App client={client} pollIntervalMs={5000} />);

    // Verify 2 paused breakpoints badge
    await waitFor(() => {
      expect(screen.getByTestId("toolbar-breakpoints-btn").textContent).toContain(
        "Breakpoints (2 Paused)",
      );
    });

    // Open BreakpointPanel via live banner button
    fireEvent.click(screen.getByTestId("banner-open-breakpoints-btn"));
    await waitFor(() => {
      expect(screen.getByTestId("breakpoint-panel")).toBeTruthy();
      expect(screen.getByTestId("bp-response-req-summary").textContent).toContain(
        "GET https://api.teapot.dev/v1/brew",
      );
    });

    // 1. Change response status 200 -> 418 and mutate JSON response body
    fireEvent.change(screen.getByTestId("bp-status-code-input"), {
      target: { value: "418" },
    });
    fireEvent.change(screen.getByTestId("bp-body-textarea"), {
      target: { value: '{"beverage":"tea","teapot":true}' },
    });

    fireEvent.click(screen.getByTestId("bp-resolve-modify-btn"));

    await waitFor(() => {
      expect(resolveSpy).toHaveBeenCalledTimes(1);
    });
    expect(resolveSpy.mock.calls[0]).toEqual([
      "bp-res-501",
      {
        action: "modify",
        method: null,
        url: null,
        headers: [
          { key: "Content-Type", value: "application/json", enabled: true },
          { key: "X-Origin", value: "coffee-machine", enabled: true },
        ],
        cookies: null,
        status_code: 418,
        body_text: '{"beverage":"tea","teapot":true}',
        body_base64: null,
      },
    ]);

    // 2. Test Timeout Behavior selector + Resume All on remaining item (#502)
    fireEvent.change(screen.getByTestId("bp-timeout-behavior-select"), {
      target: { value: "abort504" },
    });
    await waitFor(() => {
      expect(updateSettingsSpy).toHaveBeenCalledWith({ timeout_behavior: "abort504" });
    });

    fireEvent.click(screen.getByTestId("bp-resume-all-btn"));
    await waitFor(() => {
      expect(resumeAllSpy).toHaveBeenCalledWith("forward");
      expect(screen.getByTestId("bp-queue-empty")).toBeTruthy();
    });

    // Close BreakpointPanel
    fireEvent.click(screen.getByTestId("bp-close-btn"));

    // 3. Test 1-click "Repeat" from InspectorPane on flow #501:
    //    Immediately fires sendComposedRequest without opening Composer and selects the new flow (#503)
    await waitFor(() => {
      expect(document.querySelector('[data-flow-id="501"]')).not.toBeNull();
    });
    fireEvent.click(document.querySelector('[data-flow-id="501"]')!);

    await waitFor(() => {
      expect(screen.getByTestId("inspector-quick-repeat-btn")).toBeTruthy();
      expect(screen.getByText("Flow #501")).toBeTruthy();
    });

    fireEvent.click(screen.getByTestId("inspector-quick-repeat-btn"));

    await waitFor(() => {
      expect(sendComposedSpy).toHaveBeenCalledTimes(1);
    });
    expect(sendComposedSpy.mock.calls[0][0]).toMatchObject({
      parent_flow_id: 501,
      source: "composer",
      method: "GET",
      url: "https://api.teapot.dev/v1/brew",
      apply_traffic_rules: true,
      follow_redirects: true,
    });

    // Composer drawer was NOT opened, and newly recorded Flow #503 is auto-selected!
    expect(screen.queryByTestId("composer-panel")).toBeNull();
    await waitFor(() => {
      expect(screen.getByText("Flow #503")).toBeTruthy();
      expect(screen.getByTestId("inspector-parent-flow-link").textContent).toContain(
        "Cloned from Flow #501",
      );
    });
  });

  it("supports Passthrough Unmodified, Abort (502), Drop TCP, Abort All, and Breakpoints Armed toggle", async () => {
    const now = Date.now();
    const makePausedItem = (id: string, flowId: number): PausedBreakpointItem => ({
      breakpoint_id: id,
      flow_id: flowId,
      rule_id: "bp-rule-all",
      phase: "request",
      paused_at_unix_ms: now,
      expires_at_unix_ms: now + 60_000,
      method: "GET",
      url: `https://api.test.dev/item/${flowId}`,
      request_headers: [["Host", "api.test.dev"]],
      request_body_utf8: null,
      request_body_base64: null,
      request_body_truncated: false,
      status_code: null,
      response_headers: [],
      response_body_utf8: null,
      response_body_base64: null,
      response_body_truncated: false,
    });

    const client = createMemoryNetpaneClient({
      details: [
        makeFlow({ id: 601, state: "paused", status_code: null }),
        makeFlow({ id: 602, state: "paused", status_code: null }),
        makeFlow({ id: 603, state: "paused", status_code: null }),
        makeFlow({ id: 604, state: "paused", status_code: null }),
      ],
      breakpointsSnapshot: {
        breakpoints_enabled: true,
        timeout_ms: 60_000,
        timeout_behavior: "forward_unmodified",
        paused: [
          makePausedItem("bp-601", 601),
          makePausedItem("bp-602", 602),
          makePausedItem("bp-603", 603),
          makePausedItem("bp-604", 604),
        ],
      },
    });
    const resolveSpy = vi.spyOn(client, "resolveBreakpoint");
    const resumeAllSpy = vi.spyOn(client, "resumeAllBreakpoints");
    const updateSettingsSpy = vi.spyOn(client, "updateBreakpointSettings");

    render(<App client={client} pollIntervalMs={5000} />);

    await waitFor(() => {
      expect(screen.getByTestId("toolbar-breakpoints-btn").textContent).toContain(
        "Breakpoints (4 Paused)",
      );
    });

    fireEvent.click(screen.getByTestId("toolbar-breakpoints-btn"));
    await waitFor(() => {
      expect(screen.getByTestId("breakpoint-panel")).toBeTruthy();
    });

    // Passthrough Unmodified on bp-601
    fireEvent.click(screen.getByTestId("bp-resolve-forward-btn"));
    await waitFor(() => {
      expect(resolveSpy).toHaveBeenCalledWith("bp-601", { action: "forward" });
    });

    // Abort (502) on bp-602
    fireEvent.click(screen.getByTestId("bp-resolve-abort-502-btn"));
    await waitFor(() => {
      expect(resolveSpy).toHaveBeenCalledWith("bp-602", { action: "abort", status_code: 502 });
    });

    // Drop TCP on bp-603
    fireEvent.click(screen.getByTestId("bp-resolve-drop-btn"));
    await waitFor(() => {
      expect(resolveSpy).toHaveBeenCalledWith("bp-603", { action: "abort", status_code: null });
    });

    // Abort All on remaining bp-604
    fireEvent.click(screen.getByTestId("bp-abort-all-btn"));
    await waitFor(() => {
      expect(resumeAllSpy).toHaveBeenCalledWith("abort");
      expect(screen.getByTestId("bp-queue-empty")).toBeTruthy();
    });

    // Disarm global Breakpoints toggle
    fireEvent.click(screen.getByTestId("bp-armed-toggle"));
    await waitFor(() => {
      expect(updateSettingsSpy).toHaveBeenCalledWith({ breakpoints_enabled: false });
    });
  });

  it("[P1-1] preserves unmodified >512 KiB / compressed body by sending body_text: null & body_base64: null when bodyDirty is false", async () => {
    const now = Date.now();
    const pausedResItem: PausedBreakpointItem = {
      breakpoint_id: "bp-res-large",
      flow_id: 701,
      rule_id: "bp-rule-large",
      phase: "response",
      paused_at_unix_ms: now - 2_000,
      expires_at_unix_ms: now + 58_000,
      method: "GET",
      url: "https://cdn.example.dev/bundle.json",
      request_headers: [["Host", "cdn.example.dev"]],
      request_body_utf8: null,
      request_body_base64: null,
      request_body_truncated: false,
      status_code: 200,
      response_headers: [
        ["Content-Type", "application/json"],
        ["Content-Encoding", "gzip"],
      ],
      response_body_utf8: '{"preview":"truncated-512kib-prefix"}',
      response_body_base64: null,
      response_body_truncated: true,
    };

    const pausedReqBinaryItem: PausedBreakpointItem = {
      breakpoint_id: "bp-req-bin",
      flow_id: 702,
      rule_id: "bp-rule-large",
      phase: "request",
      paused_at_unix_ms: now - 1_000,
      expires_at_unix_ms: now + 59_000,
      method: "POST",
      url: "https://cdn.example.dev/upload",
      request_headers: [
        ["Host", "cdn.example.dev"],
        ["Content-Type", "application/octet-stream"],
        ["X-Original", "yes"],
      ],
      request_body_utf8: null,
      request_body_base64: "AAECAwQFBgc=",
      request_body_truncated: true,
      status_code: null,
      response_headers: [],
      response_body_utf8: null,
      response_body_base64: null,
      response_body_truncated: false,
    };

    const client = createMemoryNetpaneClient({
      details: [
        makeFlow({ id: 701, state: "paused" }),
        makeFlow({ id: 702, state: "paused" }),
      ],
      breakpointsSnapshot: {
        breakpoints_enabled: true,
        timeout_ms: 60_000,
        timeout_behavior: "forward_unmodified",
        paused: [pausedResItem, pausedReqBinaryItem],
      },
    });
    const resolveSpy = vi.spyOn(client, "resolveBreakpoint");

    render(<App client={client} pollIntervalMs={5000} />);

    await waitFor(() => {
      expect(screen.getByTestId("toolbar-breakpoints-btn").textContent).toContain("2 Paused");
    });
    fireEvent.click(screen.getByTestId("toolbar-breakpoints-btn"));
    await waitFor(() => {
      expect(screen.getByTestId("bp-status-code-input")).toBeTruthy();
    });

    // Change status 200 -> 201 WITHOUT touching the body textarea (bodyDirty stays false)
    fireEvent.change(screen.getByTestId("bp-status-code-input"), { target: { value: "201" } });
    fireEvent.click(screen.getByTestId("bp-resolve-modify-btn"));

    await waitFor(() => {
      expect(resolveSpy).toHaveBeenCalledTimes(1);
    });
    expect(resolveSpy.mock.calls[0]).toEqual([
      "bp-res-large",
      {
        action: "modify",
        method: null,
        url: null,
        headers: [
          { key: "Content-Type", value: "application/json", enabled: true },
          { key: "Content-Encoding", value: "gzip", enabled: true },
        ],
        cookies: null,
        status_code: 201,
        body_text: null,
        body_base64: null,
      },
    ]);

    // Cleanly advanced to bp-req-bin; edit only a header without touching binary body
    await waitFor(() => {
      expect(screen.getByTestId("bp-url-input")).toBeTruthy();
    });
    fireEvent.click(screen.getByTestId("bp-tab-headers"));
    fireEvent.change(screen.getByTestId("bp-header-value-1"), { target: { value: "edited" } });
    fireEvent.click(screen.getByTestId("bp-resolve-modify-btn"));

    await waitFor(() => {
      expect(resolveSpy).toHaveBeenCalledTimes(2);
    });
    expect(resolveSpy.mock.calls[1]).toEqual([
      "bp-req-bin",
      {
        action: "modify",
        method: "POST",
        url: "https://cdn.example.dev/upload",
        headers: [
          { key: "Content-Type", value: "application/octet-stream", enabled: true },
          { key: "X-Original", value: "edited", enabled: true },
        ],
        cookies: [],
        status_code: null,
        body_text: null,
        body_base64: null,
      },
    ]);
  });

  it("[P1-2] does not silently fall back to bp-2 when selected bp-1 disappears externally (auto-timeout / MCP) and shows expiry notice until user selects bp-2", async () => {
    const now = Date.now();
    const bp1: PausedBreakpointItem = {
      breakpoint_id: "bp-ext-1",
      flow_id: 801,
      rule_id: "bp-rule-ext",
      phase: "request",
      paused_at_unix_ms: now - 50_000,
      expires_at_unix_ms: now + 10_000,
      method: "POST",
      url: "https://api.race.dev/first",
      request_headers: [["Host", "api.race.dev"]],
      request_body_utf8: '{"step":1}',
      request_body_base64: null,
      request_body_truncated: false,
      status_code: null,
      response_headers: [],
      response_body_utf8: null,
      response_body_base64: null,
      response_body_truncated: false,
    };
    const bp2: PausedBreakpointItem = {
      ...bp1,
      breakpoint_id: "bp-ext-2",
      flow_id: 802,
      url: "https://api.race.dev/second",
      request_body_utf8: '{"step":2}',
    };

    const client = createMemoryNetpaneClient({
      details: [
        makeFlow({ id: 801, state: "paused" }),
        makeFlow({ id: 802, state: "paused" }),
      ],
      breakpointsSnapshot: {
        breakpoints_enabled: true,
        timeout_ms: 60_000,
        timeout_behavior: "forward_unmodified",
        paused: [bp1, bp2],
      },
    });

    render(<App client={client} pollIntervalMs={5000} />);

    await waitFor(() => {
      expect(screen.getByTestId("toolbar-breakpoints-btn").textContent).toContain("2 Paused");
    });
    fireEvent.click(screen.getByTestId("toolbar-breakpoints-btn"));
    await waitFor(() => {
      expect((screen.getByTestId("bp-url-input") as HTMLInputElement).value).toBe(
        "https://api.race.dev/first",
      );
    });

    // Simulate external resolution/timeout of bp-ext-1 (e.g. MCP or auto-timeout) followed by refresh
    await client.resolveBreakpoint("bp-ext-1", { action: "forward" });
    fireEvent.click(screen.getByLabelText("Refresh paused breakpoints"));

    // Must show expired notice banner and MUST NOT auto-select bp-ext-2 or render editor actions
    await waitFor(() => {
      expect(screen.getByTestId("bp-selection-expired-banner").textContent).toContain(
        "The selected breakpoint expired or was resolved externally — select another paused item",
      );
    });
    expect(screen.queryByTestId("bp-url-input")).toBeNull();
    expect(screen.queryByTestId("bp-resolve-modify-btn")).toBeNull();
    expect(screen.queryByTestId("bp-resolve-abort-502-btn")).toBeNull();

    // Explicitly clicking bp-ext-2 clears the notice and opens bp-ext-2 in the editor
    fireEvent.click(screen.getByTestId("bp-queue-item-bp-ext-2"));
    await waitFor(() => {
      expect(screen.queryByTestId("bp-selection-expired-banner")).toBeNull();
      expect((screen.getByTestId("bp-url-input") as HTMLInputElement).value).toBe(
        "https://api.race.dev/second",
      );
    });
  });

  it("[P1-3] hides Repeat & Composer on CONNECT tunnels and paused flows, clears repeatError on switch, and fetches matching detail when clicking Repeat mid-switch", async () => {
    const flowA = makeFlow({
      id: 901,
      method: "POST",
      host: "alpha.example.dev",
      path: "/v1/alpha",
      request_headers: [
        ["Host", "alpha.example.dev"],
        ["Cookie", "sid=alpha_cookie"],
        ["X-Source", "alpha"],
      ],
      request_body_utf8: '{"from":"alpha"}',
    });
    const flowB = makeFlow({
      id: 902,
      method: "PUT",
      host: "beta.example.dev",
      path: "/v1/beta",
      request_headers: [
        ["Host", "beta.example.dev"],
        ["Cookie", "sid=beta_cookie"],
        ["X-Source", "beta"],
      ],
      request_body_utf8: '{"from":"beta"}',
    });
    const tunnelFlow: FlowDetail = {
      ...makeFlow({
        id: 903,
        method: "CONNECT",
        host: "tunnel.example.dev",
        path: "",
        status_code: 200,
      }),
      summary: {
        ...makeFlow({
          id: 903,
          method: "CONNECT",
          host: "tunnel.example.dev",
          path: "",
          status_code: 200,
        }).summary,
        kind: "connect_tunnel",
      },
    };
    const pausedFlow = makeFlow({
      id: 904,
      state: "paused",
      host: "paused.example.dev",
      path: "/v1/hold",
      status_code: null,
    });

    const client = createMemoryNetpaneClient({
      details: [flowA, flowB, tunnelFlow, pausedFlow],
    });
    const origGetDetail = client.getFlowDetail.bind(client);
    const origSendComposed = client.sendComposedRequest.bind(client);

    // Control getFlowDetail(902) to simulate a slow detail fetch when switching from 901 -> 902
    const detailGate: { release: (() => void) | null } = { release: null };
    let delayNext902 = false;
    const getDetailSpy = vi.spyOn(client, "getFlowDetail").mockImplementation(async (id) => {
      if (id === 902 && delayNext902) {
        delayNext902 = false;
        await new Promise<void>((resolve) => {
          detailGate.release = resolve;
        });
      }
      return origGetDetail(id);
    });

    let failFirstSend = true;
    const sendSpy = vi.spyOn(client, "sendComposedRequest").mockImplementation(async (spec) => {
      if (failFirstSend) {
        failFirstSend = false;
        throw new Error("simulated repeat failure");
      }
      return origSendComposed(spec);
    });

    render(<App client={client} pollIntervalMs={5000} />);

    // 1. CONNECT tunnel hides Repeat & Open in Composer
    await waitFor(() => {
      expect(document.querySelector('[data-flow-id="903"]')).not.toBeNull();
    });
    fireEvent.click(document.querySelector('[data-flow-id="903"]')!);
    await waitFor(() => {
      expect(screen.getByText("Flow #903")).toBeTruthy();
    });
    expect(screen.queryByTestId("inspector-quick-repeat-btn")).toBeNull();
    expect(screen.queryByTestId("inspector-open-composer-btn")).toBeNull();

    // 2. Paused flow hides Repeat & Open in Composer
    fireEvent.click(document.querySelector('[data-flow-id="904"]')!);
    await waitFor(() => {
      expect(screen.getByText("Flow #904")).toBeTruthy();
    });
    expect(screen.queryByTestId("inspector-quick-repeat-btn")).toBeNull();
    expect(screen.queryByTestId("inspector-open-composer-btn")).toBeNull();

    // 3. Select flowA (#901), trigger a failed Repeat so repeatError appears
    fireEvent.click(document.querySelector('[data-flow-id="901"]')!);
    await waitFor(() => {
      expect(screen.getByText("Flow #901")).toBeTruthy();
      expect(screen.getByTestId("inspector-quick-repeat-btn")).toBeTruthy();
    });
    fireEvent.click(screen.getByTestId("inspector-quick-repeat-btn"));
    await waitFor(() => {
      expect(screen.getByText(/Repeat Error: simulated repeat failure/i)).toBeTruthy();
    });

    // 4. Switch to flowB (#902) while flowB's detail fetch is STILL pending:
    //    - repeatError MUST clear immediately
    //    - Clicking Repeat immediately MUST fetch getFlowDetail(902) and replay flowB with its headers/cookies/body!
    delayNext902 = true;
    fireEvent.click(document.querySelector('[data-flow-id="902"]')!);
    await waitFor(() => {
      expect(screen.getByText("Flow #902")).toBeTruthy();
      expect(screen.queryByText(/Repeat Error:/i)).toBeNull();
    });

    fireEvent.click(screen.getByTestId("inspector-quick-repeat-btn"));
    // Unblock the initial pending detail load too
    detailGate.release?.();

    await waitFor(() => {
      expect(sendSpy).toHaveBeenCalledTimes(2);
    });
    expect(getDetailSpy).toHaveBeenCalledWith(902);
    const replayedSpec = sendSpy.mock.calls[1][0];
    expect(replayedSpec).toMatchObject({
      parent_flow_id: 902,
      method: "PUT",
      url: "https://beta.example.dev/v1/beta",
    });
    expect(JSON.parse(replayedSpec.body_text ?? "{}")).toEqual({ from: "beta" });
    expect(replayedSpec.cookies).toEqual([{ name: "sid", value: "beta_cookie", enabled: true }]);
    expect(replayedSpec.headers).toContainEqual({
      key: "X-Source",
      value: "beta",
      enabled: true,
    });
  });
});
