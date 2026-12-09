import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import App from "../App";
import { createMemoryNetpaneClient } from "../api/netpaneClient";
import { buildMcpSnippet } from "./McpModal";
import type { ComposeResponseResult, FlowDetail } from "../types/netpane";
import { cloneFlowToComposerTab } from "../utils/composerUtils";

function makeCapturedFlow(overrides: {
  id: number;
  method?: string;
  scheme?: string;
  host?: string;
  port?: number;
  path?: string;
  request_headers?: [string, string][];
  response_headers?: [string, string][];
  request_body_utf8?: string | null;
  response_body_utf8?: string | null;
  source?: "composer" | "mcp" | string | null;
  parent_flow_id?: number | null;
}): FlowDetail {
  const host = overrides.host ?? "api.staging.dev";
  const reqText = overrides.request_body_utf8 ?? null;
  const resText = overrides.response_body_utf8 ?? '{"ok":true}';
  return {
    summary: {
      id: overrides.id,
      kind: "http",
      state: "completed",
      method: overrides.method ?? "POST",
      scheme: overrides.scheme ?? "https",
      host,
      port: overrides.port ?? 443,
      path: overrides.path ?? "/v1/orders?page=1&limit=20",
      client_addr: "127.0.0.1:53011",
      status_code: 200,
      content_type: "application/json",
      req_body_bytes: reqText ? reqText.length : 0,
      res_body_bytes: resText ? resText.length : 0,
      started_at_ms: 1733616000000 + overrides.id * 100,
      duration_ms: 27,
      sni: host,
      error: null,
      http_version: "HTTP/1.1",
      mitm_decrypted: true,
      source: overrides.source ?? null,
      parent_flow_id: overrides.parent_flow_id ?? null,
    },
    request_headers: overrides.request_headers ?? [
      [":method", "POST"],
      [":path", overrides.path ?? "/v1/orders?page=1&limit=20"],
      ["Host", host],
      ["Content-Length", String(reqText ? reqText.length : 0)],
      ["Content-Type", "application/json"],
      ["Authorization", "Bearer tok_1"],
      ["Cookie", "sid=abc; theme=dark"],
      ["X-Client-Version", "2.4.0"],
    ],
    response_headers: overrides.response_headers ?? [
      ["Content-Type", "application/json"],
    ],
    request_body: {
      total_wire_bytes: reqText ? reqText.length : 0,
      captured_bytes: reqText ? reqText.length : 0,
      truncated: false,
      content_encoding: null,
      preview_utf8: reqText,
      is_binary: false,
    },
    response_body: {
      total_wire_bytes: resText ? resText.length : 0,
      captured_bytes: resText ? resText.length : 0,
      truncated: false,
      content_encoding: null,
      preview_utf8: resText,
      is_binary: false,
    },
    timing: {
      dns_connect_ms: 4,
      ttfb_ms: 17,
      transfer_ms: 6,
      total_ms: 27,
    },
  };
}

describe("Phase 5 Request Composer, Source Badges, and Local MCP + Simulators Modal", () => {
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

  it("clones a captured request into Composer with Cookies, Query Params, Bearer auth, and JSON body; two-way syncs URL & sends exact ComposeRequestSpec", async () => {
    const capturedFlow = makeCapturedFlow({
      id: 101,
      method: "POST",
      host: "api.shop.dev",
      path: "/v1/orders?page=1&limit=20",
      request_body_utf8: '{"sku":"BOOK-42","qty":2}',
    });

    const client = createMemoryNetpaneClient({
      details: [capturedFlow],
    });
    const sendSpy = vi.spyOn(client, "sendComposedRequest");

    render(<App client={client} pollIntervalMs={5000} />);

    // Select captured flow #101
    await waitFor(() => {
      expect(document.querySelector('[data-flow-id="101"]')).not.toBeNull();
    });
    fireEvent.click(document.querySelector('[data-flow-id="101"]')!);

    await waitFor(() => {
      expect(screen.getByTestId("inspector-open-composer-btn")).toBeTruthy();
    });

    // Wait for FlowDetail to load so headers/cookies/body are present before cloning
    await waitFor(() => {
      expect(screen.getByText("X-Client-Version")).toBeTruthy();
    });

    // Click "Open in Composer"
    fireEvent.click(screen.getByTestId("inspector-open-composer-btn"));

    await waitFor(() => {
      expect(screen.getByTestId("composer-panel")).toBeTruthy();
    });

    // Verify method, URL, and parent flow badge
    expect((screen.getByTestId("composer-method-select") as HTMLSelectElement).value).toBe("POST");
    expect((screen.getByTestId("composer-url-input") as HTMLInputElement).value).toBe(
      "https://api.shop.dev/v1/orders?page=1&limit=20",
    );
    expect(screen.getByTestId("composer-parent-flow-badge").textContent).toContain(
      "Cloned from Flow #101",
    );

    // 1. Verify Query Params table populated & two-way live synced with URL
    expect((screen.getByTestId("composer-param-key-0") as HTMLInputElement).value).toBe("page");
    expect((screen.getByTestId("composer-param-value-0") as HTMLInputElement).value).toBe("1");
    expect((screen.getByTestId("composer-param-key-1") as HTMLInputElement).value).toBe("limit");
    expect((screen.getByTestId("composer-param-value-1") as HTMLInputElement).value).toBe("20");

    // Change page=1 -> page=3 and verify URL updates live
    fireEvent.change(screen.getByTestId("composer-param-value-0"), {
      target: { value: "3" },
    });
    expect((screen.getByTestId("composer-url-input") as HTMLInputElement).value).toBe(
      "https://api.shop.dev/v1/orders?page=3&limit=20",
    );

    // Uncheck limit=20 -> URL omits limit without deleting the row!
    fireEvent.click(screen.getByTestId("composer-param-toggle-1"));
    expect((screen.getByTestId("composer-url-input") as HTMLInputElement).value).toBe(
      "https://api.shop.dev/v1/orders?page=3",
    );
    expect((screen.getByTestId("composer-param-key-1") as HTMLInputElement).value).toBe("limit");

    // Editing URL directly updates Query Params while keeping disabled limit row intact
    fireEvent.change(screen.getByTestId("composer-url-input"), {
      target: { value: "https://api.shop.dev/v1/orders?page=5" },
    });
    expect((screen.getByTestId("composer-param-value-0") as HTMLInputElement).value).toBe("5");
    expect((screen.getByTestId("composer-param-key-1") as HTMLInputElement).value).toBe("limit");

    // 2. Verify Cookies tab populated with sid=abc and theme=dark, then uncheck theme
    fireEvent.click(screen.getByTestId("composer-req-tab-cookies"));
    expect((screen.getByTestId("composer-cookie-name-0") as HTMLInputElement).value).toBe("sid");
    expect((screen.getByTestId("composer-cookie-value-0") as HTMLInputElement).value).toBe("abc");
    expect((screen.getByTestId("composer-cookie-name-1") as HTMLInputElement).value).toBe("theme");
    expect((screen.getByTestId("composer-cookie-value-1") as HTMLInputElement).value).toBe("dark");

    // Uncheck "theme" cookie
    fireEvent.click(screen.getByTestId("composer-cookie-toggle-1"));
    expect((screen.getByTestId("composer-cookie-toggle-1") as HTMLInputElement).checked).toBe(false);

    // 3. Verify Headers excluded :pseudo, Host, Cookie, Content-Length, and extracted Authorization
    fireEvent.click(screen.getByTestId("composer-req-tab-headers"));
    const headerKeys = [
      (screen.getByTestId("composer-header-key-0") as HTMLInputElement).value,
      (screen.getByTestId("composer-header-key-1") as HTMLInputElement).value,
    ];
    expect(headerKeys).toEqual(["Content-Type", "X-Client-Version"]);

    // 4. Verify Auth tab auto-detected Bearer token tok_1
    fireEvent.click(screen.getByTestId("composer-req-tab-auth"));
    expect((screen.getByTestId("composer-auth-mode-select") as HTMLSelectElement).value).toBe(
      "bearer",
    );
    expect((screen.getByTestId("composer-auth-bearer-input") as HTMLInputElement).value).toBe(
      "tok_1",
    );

    // 5. Verify Body tab auto-selected JSON and loaded formatted JSON body
    fireEvent.click(screen.getByTestId("composer-req-tab-body"));
    expect(screen.getByTestId("composer-json-status").textContent).toBe("Valid JSON");
    const bodyTextarea = screen.getByTestId("composer-body-textarea") as HTMLTextAreaElement;
    expect(JSON.parse(bodyTextarea.value)).toEqual({ sku: "BOOK-42", qty: 2 });

    // Send the composed request!
    fireEvent.click(screen.getByTestId("composer-send-btn"));

    await waitFor(() => {
      expect(sendSpy).toHaveBeenCalledTimes(1);
    });

    const sentSpec = sendSpy.mock.calls[0][0];
    expect(sentSpec).toMatchObject({
      parent_flow_id: 101,
      source: "composer",
      method: "POST",
      url: "https://api.shop.dev/v1/orders?page=5",
      apply_traffic_rules: true,
      follow_redirects: true,
      cookies: [
        { name: "sid", value: "abc", enabled: true },
        { name: "theme", value: "dark", enabled: false },
      ],
    });
    expect(sentSpec.headers).toEqual(
      expect.arrayContaining([
        { key: "Content-Type", value: "application/json", enabled: true },
        { key: "X-Client-Version", value: "2.4.0", enabled: true },
        { key: "Authorization", value: "Bearer tok_1", enabled: true },
      ]),
    );
    expect(JSON.parse(sentSpec.body_text ?? "{}")).toEqual({ sku: "BOOK-42", qty: 2 });

    // Verify response renders inline & Jump to Recorded Flow selects the new [COMPOSER] flow
    await waitFor(() => {
      expect(screen.getByTestId("composer-response-status").textContent).toContain("200 OK");
      expect(screen.getByTestId("composer-jump-flow-btn").textContent).toContain(
        "Jump to Recorded Flow #102",
      );
    });

    fireEvent.click(screen.getByTestId("composer-jump-flow-btn"));
    await waitFor(() => {
      expect(screen.queryByTestId("composer-panel")).toBeNull();
      expect(screen.getByTestId("flow-source-badge-102").textContent).toBe("COMPOSER");
      expect(screen.getByTestId("inspector-parent-flow-link").textContent).toContain(
        "Cloned from Flow #101",
      );
    });
  });

  it("chains Set-Cookie from ComposeResponseResult into the Composer Cookies table with 1 click", async () => {
    const capturedFlow = makeCapturedFlow({
      id: 201,
      method: "POST",
      host: "auth.app.dev",
      path: "/v1/login",
      request_headers: [
        ["Host", "auth.app.dev"],
        ["Cookie", "sid=abc; theme=dark"],
        ["Content-Type", "application/json"],
      ],
      request_body_utf8: '{"email":"dev@netpane.local"}',
    });

    const client = createMemoryNetpaneClient({ details: [capturedFlow] });
    const mockedResponse: ComposeResponseResult = {
      recorded_flow_id: 202,
      status_code: 200,
      reason_phrase: "OK",
      http_version: "HTTP/1.1",
      duration_ms: 14,
      effective_url: "https://auth.app.dev/v1/login",
      matched_rule_id: "rule-local-login",
      matched_rule_action: "map_local",
      response_headers: [
        ["Content-Type", "application/json"],
        ["Set-Cookie", "sid=new_tok; Path=/; HttpOnly"],
        ["Set-Cookie", "csrf=xyz99; Path=/; Secure"],
      ],
      set_cookies: [
        { name: "sid", value: "new_tok", raw: "sid=new_tok; Path=/; HttpOnly" },
        { name: "csrf", value: "xyz99", raw: "csrf=xyz99; Path=/; Secure" },
      ],
      body_bytes_len: 22,
      body_decoded_utf8: '{"authenticated":true}',
      body_base64: null,
      body_truncated: false,
    };
    vi.spyOn(client, "sendComposedRequest").mockResolvedValue(mockedResponse);

    render(<App client={client} pollIntervalMs={5000} />);

    await waitFor(() => {
      expect(document.querySelector('[data-flow-id="201"]')).not.toBeNull();
    });
    fireEvent.click(document.querySelector('[data-flow-id="201"]')!);
    await waitFor(() => {
      expect(screen.getByTestId("inspector-open-composer-btn")).toBeTruthy();
      expect(screen.getAllByRole("tab", { name: /Cookies/i })[0].textContent).toContain("2");
    });

    fireEvent.click(screen.getByTestId("inspector-open-composer-btn"));
    await waitFor(() => {
      expect(screen.getByTestId("composer-panel")).toBeTruthy();
    });

    // Send request to receive Set-Cookie: sid=new_tok; HttpOnly + csrf=xyz99
    fireEvent.click(screen.getByTestId("composer-send-btn"));

    await waitFor(() => {
      expect(screen.getByTestId("composer-response-rule-badge").textContent).toBe("LOCAL");
    });

    // Switch response sub-tab to Cookies (Set-Cookie) and click "Apply Set-Cookies to Request"
    fireEvent.click(screen.getByTestId("composer-res-tab-cookies"));
    expect(screen.getByText("sid=new_tok; Path=/; HttpOnly")).toBeTruthy();

    fireEvent.click(screen.getByTestId("composer-apply-set-cookies-btn"));
    expect(screen.getByTestId("composer-cookies-applied-notice")).toBeTruthy();

    // Verify Request Cookies table updated sid -> new_tok, preserved theme=dark, and appended csrf=xyz99
    fireEvent.click(screen.getByTestId("composer-req-tab-cookies"));
    expect((screen.getByTestId("composer-cookie-name-0") as HTMLInputElement).value).toBe("sid");
    expect((screen.getByTestId("composer-cookie-value-0") as HTMLInputElement).value).toBe(
      "new_tok",
    );
    expect((screen.getByTestId("composer-cookie-name-1") as HTMLInputElement).value).toBe("theme");
    expect((screen.getByTestId("composer-cookie-value-1") as HTMLInputElement).value).toBe("dark");
    expect((screen.getByTestId("composer-cookie-name-2") as HTMLInputElement).value).toBe("csrf");
    expect((screen.getByTestId("composer-cookie-value-2") as HTMLInputElement).value).toBe("xyz99");
  });

  it("opens Local MCP & Simulators Modal, copies Antigravity/Claude Code MCP config, clears MCP mocks, and runs iOS/Android simulator setup", async () => {
    const writeTextMock = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, "clipboard", {
      configurable: true,
      value: { writeText: writeTextMock },
    });

    const mcpFlow = makeCapturedFlow({
      id: 301,
      method: "GET",
      host: "api.mobile.dev",
      path: "/v1/feed",
      source: "mcp",
    });

    const client = createMemoryNetpaneClient({
      details: [mcpFlow],
      rulesSnapshot: {
        ssl_proxying_enabled: true,
        honor_system_bypass: true,
        rules: [
          {
            id: "mcp-mock-1",
            name: "MCP Mock Feed",
            enabled: true,
            source: "mcp",
            priority: 100,
            match_spec: { host_glob: "api.mobile.dev", path_glob: "/v1/feed", method: "GET" },
            action: { kind: "map_local", local_path: "~/.netpane/mocks/mcp-mock-1.json" },
          },
          {
            id: "mcp-mock-2",
            name: "MCP Mock Profile",
            enabled: true,
            source: "mcp",
            priority: 100,
            match_spec: { host_glob: "api.mobile.dev", path_glob: "/v1/me", method: "GET" },
            action: { kind: "map_local", local_path: "~/.netpane/mocks/mcp-mock-2.json" },
          },
        ],
      },
      mcpStatus: {
        control_mcp_url: "http://127.0.0.1:9091/mcp",
        runtime_file_path: "C:\\Users\\dev\\.netpane\\runtime.json",
        cli_binary_hint: "C:\\Program Files\\Netpane\\netpane.exe",
        total_mcp_requests: 17,
        last_client_name: "claude-code",
        last_request_unix_ms: 1733616123000,
      },
      simulatorStatus: {
        ios_simctl_available: true,
        booted_ios_simulators: ["iPhone 16 Pro (Booted)"],
        android_adb_available: true,
        connected_android_devices: ["emulator-5554"],
      },
    });

    const clearMcpMocksSpy = vi.spyOn(client, "clearMcpMocks");
    const setupSimSpy = vi.spyOn(client, "setupSimulator");

    render(<App client={client} pollIntervalMs={5000} />);

    // Verify FlowTable [MCP] badge and Toolbar Local MCP pill with mock count badge & live dot
    await waitFor(() => {
      expect(screen.getByTestId("flow-source-badge-301").textContent).toBe("MCP");
      expect(screen.getByTestId("toolbar-mcp-mock-badge").textContent).toBe("2");
      expect(screen.getByTestId("toolbar-mcp-dot").className).toContain("mcp-pill-dot-live");
    });

    // Open Local MCP Modal
    fireEvent.click(screen.getByTestId("toolbar-mcp-btn"));

    await waitFor(() => {
      expect(screen.getByTestId("mcp-modal")).toBeTruthy();
      expect(screen.getByTestId("mcp-total-requests").textContent).toBe("17");
      expect(screen.getByTestId("mcp-last-client").textContent).toBe("claude-code");
      expect(screen.getByTestId("mcp-active-mocks").textContent).toBe("2");
    });

    // Copy Antigravity MCP config
    fireEvent.click(screen.getByTestId("mcp-copy-snippet-btn"));
    expect(writeTextMock).toHaveBeenCalledTimes(1);
    expect(JSON.parse(writeTextMock.mock.calls[0][0])).toEqual({
      mcpServers: {
        netpane: {
          command: "C:\\Program Files\\Netpane\\netpane.exe",
          args: ["mcp"],
        },
      },
    });

    // Switch to Claude Code tab and copy config
    fireEvent.click(screen.getByTestId("mcp-snippet-tab-claude"));
    fireEvent.click(screen.getByTestId("mcp-copy-snippet-btn"));
    expect(writeTextMock).toHaveBeenCalledTimes(2);
    expect(JSON.parse(writeTextMock.mock.calls[1][0])).toEqual({
      mcpServers: {
        netpane: {
          command: "C:\\Program Files\\Netpane\\netpane.exe",
          args: ["mcp"],
        },
      },
    });

    // Switch to Cursor and Codex tabs to verify snippet rendering (valid stdio config, no bare unauth HTTP url)
    fireEvent.click(screen.getByTestId("mcp-snippet-tab-cursor"));
    expect(JSON.parse(screen.getByTestId("mcp-snippet-code").textContent ?? "{}")).toEqual({
      mcpServers: {
        netpane: {
          command: "C:\\Program Files\\Netpane\\netpane.exe",
          args: ["mcp"],
        },
      },
    });
    fireEvent.click(screen.getByTestId("mcp-snippet-tab-codex"));
    const codexParsed = JSON.parse(screen.getByTestId("mcp-snippet-code").textContent ?? "{}");
    expect(codexParsed).toEqual({
      mcpServers: {
        netpane: {
          command: "C:\\Program Files\\Netpane\\netpane.exe",
          args: ["mcp"],
        },
      },
    });
    expect(codexParsed.mcpServers.netpane).not.toHaveProperty("url");

    // Trigger 1-click "Clear MCP Mocks"
    fireEvent.click(screen.getByTestId("mcp-clear-mocks-btn"));
    await waitFor(() => {
      expect(clearMcpMocksSpy).toHaveBeenCalledTimes(1);
      expect(screen.getByTestId("mcp-active-mocks").textContent).toBe("0");
      expect(screen.queryByTestId("toolbar-mcp-mock-badge")).toBeNull();
    });

    // Verify detected iOS Simulator & Android Emulator devices and trigger 1-click setup actions
    expect(screen.getByText("iPhone 16 Pro (Booted)")).toBeTruthy();
    expect(screen.getByText("emulator-5554")).toBeTruthy();

    fireEvent.click(screen.getByTestId("sim-setup-ios-btn"));
    await waitFor(() => {
      expect(setupSimSpy).toHaveBeenCalledWith("ios");
      expect(screen.getByTestId("sim-setup-result").textContent).toContain("iOS Simulator");
    });

    fireEvent.click(screen.getByTestId("sim-setup-android-enable-btn"));
    await waitFor(() => {
      expect(setupSimSpy).toHaveBeenCalledWith("android_enable");
      expect(screen.getByTestId("sim-setup-result").textContent).toContain("emulator-5554");
    });

    fireEvent.click(screen.getByTestId("sim-setup-android-disable-btn"));
    await waitFor(() => {
      expect(setupSimSpy).toHaveBeenCalledWith("android_disable");
      expect(screen.getByTestId("sim-setup-result").textContent).toContain("Cleared Android ADB");
    });
  });

  it("supports opening Composer directly from Toolbar, multi-tab creation/duplication, and JSON formatting", async () => {
    const client = createMemoryNetpaneClient({ details: [] });
    render(<App client={client} pollIntervalMs={5000} />);

    // Open Composer from Toolbar when no tabs exist -> creates blank tab & updates Toolbar count
    fireEvent.click(screen.getByTestId("toolbar-composer-btn"));
    await waitFor(() => {
      expect(screen.getByTestId("composer-panel")).toBeTruthy();
      expect(screen.getByTestId("toolbar-composer-btn").textContent).toBe("Composer (1)");
    });

    // Create a second tab via "+ New Request"
    fireEvent.click(screen.getByTestId("composer-new-tab-btn"));
    expect(screen.getByTestId("toolbar-composer-btn").textContent).toBe("Composer (2)");

    // Switch body mode to JSON, enter minified JSON, click "Format JSON"
    fireEvent.click(screen.getByTestId("composer-req-tab-body"));
    fireEvent.click(screen.getByTestId("composer-body-mode-json"));
    fireEvent.change(screen.getByTestId("composer-body-textarea"), {
      target: { value: '{"a":1,"b":[true,false]}' },
    });
    expect(screen.getByTestId("composer-json-status").textContent).toBe("Valid JSON");

    fireEvent.click(screen.getByTestId("composer-format-json-btn"));
    expect((screen.getByTestId("composer-body-textarea") as HTMLTextAreaElement).value).toBe(
      JSON.stringify({ a: 1, b: [true, false] }, null, 2),
    );

    // Invalid JSON shows validation indicator
    fireEvent.change(screen.getByTestId("composer-body-textarea"), {
      target: { value: '{"broken": ' },
    });
    expect(screen.getByTestId("composer-json-status").textContent).toBe("Invalid JSON");
  });

  it("auto-detects Basic Auth & Form URL-Encoded bodies on clone, supports Ctrl+Enter send, and tab duplicate/close", async () => {
    const basicFormFlow = makeCapturedFlow({
      id: 401,
      method: "POST",
      host: "login.corp.dev",
      path: "/oauth/token",
      request_headers: [
        ["Host", "login.corp.dev"],
        ["Authorization", "Basic YWxpY2U6c2VjcmV0"], // alice:secret
        ["Content-Type", "application/x-www-form-urlencoded"],
      ],
      request_body_utf8: "grant_type=client_credentials&scope=read",
    });

    const client = createMemoryNetpaneClient({ details: [basicFormFlow] });
    const sendSpy = vi.spyOn(client, "sendComposedRequest");

    render(<App client={client} pollIntervalMs={5000} />);

    await waitFor(() => {
      expect(document.querySelector('[data-flow-id="401"]')).not.toBeNull();
    });
    fireEvent.click(document.querySelector('[data-flow-id="401"]')!);
    await waitFor(() => {
      expect(screen.getByTestId("inspector-open-composer-btn")).toBeTruthy();
      expect(screen.getByText("application/x-www-form-urlencoded")).toBeTruthy();
    });

    fireEvent.click(screen.getByTestId("inspector-open-composer-btn"));
    await waitFor(() => {
      expect(screen.getByTestId("composer-panel")).toBeTruthy();
    });

    // Verify Basic Auth decoded alice:secret
    fireEvent.click(screen.getByTestId("composer-req-tab-auth"));
    expect((screen.getByTestId("composer-auth-mode-select") as HTMLSelectElement).value).toBe(
      "basic",
    );
    expect((screen.getByTestId("composer-auth-basic-user") as HTMLInputElement).value).toBe("alice");
    expect((screen.getByTestId("composer-auth-basic-pass") as HTMLInputElement).value).toBe(
      "secret",
    );

    // Verify Form URL-Encoded body mode & disable second field ("scope")
    fireEvent.click(screen.getByTestId("composer-req-tab-body"));
    expect(screen.getByLabelText("Form field key 1")).toBeTruthy();
    expect((screen.getByLabelText("Form field value 1") as HTMLInputElement).value).toBe(
      "client_credentials",
    );
    fireEvent.click(screen.getByLabelText("Enable form field scope"));

    // Trigger send via Ctrl+Enter keyboard shortcut
    fireEvent.keyDown(screen.getByTestId("composer-panel"), {
      key: "Enter",
      ctrlKey: true,
    });

    await waitFor(() => {
      expect(sendSpy).toHaveBeenCalledTimes(1);
    });
    const sent = sendSpy.mock.calls[0][0];
    expect(sent.body_text).toBe("grant_type=client_credentials");
    expect(sent.headers).toEqual(
      expect.arrayContaining([
        { key: "Authorization", value: "Basic YWxpY2U6c2VjcmV0", enabled: true },
        { key: "Content-Type", value: "application/x-www-form-urlencoded", enabled: true },
      ]),
    );

    // Duplicate tab -> count goes to 2; close both -> Composer closes cleanly
    fireEvent.click(screen.getByRole("button", { name: /Duplicate tab/i }));
    expect(screen.getByTestId("toolbar-composer-btn").textContent).toBe("Composer (2)");
    fireEvent.click(screen.getAllByRole("button", { name: /Close tab/i })[0]);
    expect(screen.getByTestId("toolbar-composer-btn").textContent).toBe("Composer (1)");
    fireEvent.click(screen.getByRole("button", { name: /Close tab/i }));
    expect(screen.queryByTestId("composer-panel")).toBeNull();
    expect(screen.getByTestId("toolbar-composer-btn").textContent).toBe("Composer");
  });

  it("normalizes legacy 'netpane mcp' cli_binary_hint without double mcp and preserves bare-flag cookies on clone", () => {
    const legacySnippet = JSON.parse(
      buildMcpSnippet("antigravity", "netpane mcp", "http://127.0.0.1:9091/mcp"),
    );
    expect(legacySnippet).toEqual({
      mcpServers: {
        netpane: {
          command: "netpane",
          args: ["mcp"],
        },
      },
    });

    const codexSnippet = JSON.parse(
      buildMcpSnippet("codex", "C:\\Tools\\netpane.exe mcp", "http://127.0.0.1:9091/mcp"),
    );
    expect(codexSnippet).toEqual({
      mcpServers: {
        netpane: {
          command: "C:\\Tools\\netpane.exe",
          args: ["mcp"],
        },
      },
    });

    const bareCookieFlow = makeCapturedFlow({
      id: 501,
      method: "GET",
      host: "cookies.test",
      path: "/check",
      request_headers: [
        ["Host", "cookies.test"],
        ["Cookie", "sid=1; HttpOnlyFlag"],
      ],
    });
    const cloned = cloneFlowToComposerTab(bareCookieFlow.summary, bareCookieFlow);
    expect(cloned.cookies.map(({ name, value, enabled }) => ({ name, value, enabled }))).toEqual([
      { name: "sid", value: "1", enabled: true },
      { name: "HttpOnlyFlag", value: "", enabled: true },
    ]);
  });
});
