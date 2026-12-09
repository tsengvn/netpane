import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import App from "../App";
import { createMemoryNetpaneClient } from "../api/netpaneClient";
import type { FlowDetail, FlowDiffReport, FlowRowSummary, MatchedRuleAction } from "../types/netpane";
import { buildMemoryTerminalEnvBundle, generateFlowCodeInMemory } from "../utils/phase8Helpers";
import { FlowDiffModal, MAX_DIFF_SELECT_OPTIONS } from "./FlowDiffModal";

function makeFlow(overrides: {
  id: number;
  method?: string;
  host?: string;
  path?: string;
  status_code?: number;
  request_headers?: [string, string][];
  response_headers?: [string, string][];
  request_body?: string | null;
  response_body?: string | null;
  matched_rule_id?: string | null;
  matched_rule_action?: MatchedRuleAction | null;
}): FlowDetail {
  const host = overrides.host ?? "api.netpane.dev";
  const reqBody = overrides.request_body ?? null;
  const resBody = overrides.response_body ?? '{"ok":true}';

  return {
    summary: {
      id: overrides.id,
      kind: "http",
      state: "completed",
      method: overrides.method ?? "POST",
      scheme: "https",
      host,
      port: 443,
      path: overrides.path ?? "/v1/orders?env=prod&limit=10",
      client_addr: "127.0.0.1:52100",
      status_code: overrides.status_code ?? 200,
      content_type: "application/json; charset=utf-8",
      req_body_bytes: reqBody ? reqBody.length : 0,
      res_body_bytes: resBody ? resBody.length : 0,
      started_at_ms: 1733616000000 + overrides.id * 100,
      duration_ms: 35,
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
      ["X-Client-Version", "1.0.0"],
    ],
    response_headers: overrides.response_headers ?? [
      ["Content-Type", "application/json; charset=utf-8"],
      ["X-Server-Region", "us-west-2"],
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
      transfer_ms: 10,
      total_ms: 35,
    },
  };
}

describe("Phase 8 JS Scripting, 8-Language Copy-As, Flow Diff, HAR/Session I/O, Mobile QR & Terminal Env", () => {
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

  it("creates a JS Script rule, inserts a starter template, runs Live Sandbox Test, inspects & clears console logs, and renders SCRIPT badge", async () => {
    const scriptedFlow = makeFlow({
      id: 801,
      host: "api.checkout.dev",
      path: "/v1/orders",
      matched_rule_id: "user-script-checkout",
      matched_rule_action: "script",
    });

    const client = createMemoryNetpaneClient({
      details: [scriptedFlow],
      rulesSnapshot: {
        ssl_proxying_enabled: true,
        honor_system_bypass: true,
        rules: [],
      },
    });
    const upsertSpy = vi.spyOn(client, "upsertRule");
    const testScriptSpy = vi.spyOn(client, "testScript");

    render(<App client={client} pollIntervalMs={5000} />);

    // Verify SCRIPT badge renders on FlowTable and InspectorPane
    await waitFor(() => {
      const badge = screen.getByTestId("flow-rule-badge-801");
      expect(badge.textContent).toBe("SCRIPT");
      expect(badge.getAttribute("data-rule-action")).toBe("script");
    });

    fireEvent.click(document.querySelector('[data-flow-id="801"]')!);
    await waitFor(() => {
      expect(screen.getByTestId("inspector-rule-applied-banner").textContent).toContain("SCRIPT");
      expect(screen.getByTestId("inspector-rule-applied-banner").textContent).toContain(
        "Script Executed",
      );
    });

    // Open Rules Manager -> Scripting (JS) tab
    fireEvent.click(screen.getByTestId("toolbar-ssl-rules-btn"));
    await waitFor(() => {
      expect(screen.getByTestId("rules-tab-script")).toBeTruthy();
    });
    fireEvent.click(screen.getByTestId("rules-tab-script"));

    await waitFor(() => {
      expect(screen.getByTestId("script-rule-fields")).toBeTruthy();
      expect(screen.getByTestId("script-console-panel")).toBeTruthy();
    });

    // Insert the Dynamic Programmatic Mock starter template via 1-click button
    fireEvent.click(screen.getByTestId("script-template-mock"));
    const codeEditor = screen.getByTestId("rule-script-code-editor") as HTMLTextAreaElement;
    expect(codeEditor.value).toContain("req.respondWith");

    // Run Live Sandbox Test and verify short-circuited response + Live Script Console entry
    fireEvent.click(screen.getByTestId("script-run-sandbox-btn"));

    await waitFor(() => {
      expect(testScriptSpy).toHaveBeenCalledTimes(1);
      const sandboxRes = screen.getByTestId("script-sandbox-result");
      expect(sandboxRes.textContent).toContain("OK");
      expect(sandboxRes.textContent).toContain("Short-Circuited (200)");
      expect(sandboxRes.textContent).toContain('"mocked":true');
    });

    await waitFor(() => {
      const consoleList = screen.getByTestId("script-console-list");
      expect(consoleList.textContent).toContain("Short-circuiting GET");
    });

    // Clear console logs and verify console empties
    fireEvent.click(screen.getByTestId("script-logs-clear-btn"));
    await waitFor(() => {
      expect(screen.queryByTestId("script-console-list")).toBeNull();
    });

    // Save the Script rule and assert exact RuleEntry payload
    fireEvent.change(screen.getByLabelText("Host Wildcard"), {
      target: { value: "api.checkout.dev" },
    });
    fireEvent.change(screen.getByLabelText("Path Wildcard"), {
      target: { value: "/v1/flags*" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Add Rule" }));

    await waitFor(() => {
      expect(upsertSpy).toHaveBeenCalledTimes(1);
    });
    const savedRule = upsertSpy.mock.calls[0][0];
    expect(savedRule.action.kind).toBe("script");
    if (savedRule.action.kind === "script") {
      expect(savedRule.action.code).toContain("req.respondWith");
      expect(savedRule.action.intercept_request).toBe(true);
      expect(savedRule.action.intercept_response).toBe(false);
    }
    expect(savedRule.match_spec.host_glob).toBe("api.checkout.dev");
    expect(savedRule.match_spec.path_glob).toBe("/v1/flags*");
  });

  it("generates Python (requests) and Rust (reqwest) code via Copy As… and compares two flows in FlowDiffModal", async () => {
    const clipboardWrite = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, "clipboard", {
      configurable: true,
      value: { writeText: clipboardWrite },
    });

    const flowA = makeFlow({
      id: 810,
      method: "POST",
      host: "api.payments.dev",
      path: "/v1/charges?env=staging&currency=USD",
      status_code: 200,
      request_headers: [
        ["Host", "api.payments.dev"],
        ["Content-Type", "application/json"],
        ["X-Api-Version", "2025-01"],
      ],
      response_headers: [
        ["Content-Type", "application/json"],
        ["X-Node", "west-1"],
      ],
      request_body: JSON.stringify({ z: 1, amount: 1000, currency: "USD" }),
      response_body: JSON.stringify({ status: "approved", id: "ch_1" }),
    });

    const flowB = makeFlow({
      id: 811,
      method: "POST",
      host: "api.payments.dev",
      path: "/v1/charges?env=prod&currency=USD",
      status_code: 201,
      request_headers: [
        ["Host", "api.payments.dev"],
        ["Content-Type", "application/json"],
        ["X-Api-Version", "2026-01"],
        ["X-Idempotency-Key", "idem_99"],
      ],
      response_headers: [
        ["Content-Type", "application/json"],
        ["X-Node", "east-2"],
      ],
      request_body: JSON.stringify({ amount: 2500, currency: "USD", z: 1 }),
      response_body: JSON.stringify({ status: "captured", id: "ch_2" }),
    });

    const client = createMemoryNetpaneClient({ details: [flowA, flowB] });
    const codegenSpy = vi.spyOn(client, "generateFlowCode");
    const diffSpy = vi.spyOn(client, "diffFlows");

    render(<App client={client} pollIntervalMs={5000} />);

    await waitFor(() => {
      expect(document.querySelector('[data-flow-id="810"]')).toBeTruthy();
      expect(document.querySelector('[data-flow-id="811"]')).toBeTruthy();
    });

    // Select Flow #810
    fireEvent.click(document.querySelector('[data-flow-id="810"]')!);
    await waitFor(() => {
      expect(screen.getByTestId("inspector-copy-as-btn")).toBeTruthy();
    });

    // Generate Python (requests) via Copy As menu
    fireEvent.click(screen.getByTestId("inspector-copy-as-btn"));
    expect(screen.getByTestId("inspector-copy-as-menu")).toBeTruthy();
    fireEvent.click(screen.getByTestId("copy-as-option-python_requests"));

    await waitFor(() => {
      expect(codegenSpy).toHaveBeenCalledWith(810, "python_requests");
      const preview = screen.getByTestId("inspector-codegen-code");
      expect(preview.textContent).toContain("import requests");
      expect(preview.textContent).toContain("api.payments.dev/v1/charges");
    });
    expect(clipboardWrite).toHaveBeenLastCalledWith(expect.stringContaining("import requests"));

    // Generate Rust (reqwest) via Copy As menu
    fireEvent.click(screen.getByTestId("inspector-copy-as-btn"));
    fireEvent.click(screen.getByTestId("copy-as-option-rust_reqwest"));

    await waitFor(() => {
      expect(codegenSpy).toHaveBeenCalledWith(810, "rust_reqwest");
      const preview = screen.getByTestId("inspector-codegen-code");
      expect(preview.textContent).toContain("reqwest::Client::new()");
      expect(preview.textContent).toContain('.header("X-Api-Version", "2025-01")');
    });
    expect(clipboardWrite).toHaveBeenLastCalledWith(
      expect.stringContaining("reqwest::Client::new()"),
    );

    // Mark Flow #810 for Diff, then select Flow #811 and click Compare with #810
    fireEvent.click(screen.getByTestId("inspector-mark-diff-btn"));
    expect(screen.getByTestId("inspector-open-diff-btn").textContent).toContain("Pinned Left #810");

    fireEvent.click(document.querySelector('[data-flow-id="811"]')!);
    await waitFor(() => {
      expect(screen.getByTestId("inspector-compare-diff-btn").textContent).toContain(
        "Compare with #810",
      );
    });

    fireEvent.click(screen.getByTestId("inspector-compare-diff-btn"));

    await waitFor(() => {
      expect(screen.getByTestId("flow-diff-modal")).toBeTruthy();
      expect(diffSpy).toHaveBeenCalledWith(810, 811);
      expect(screen.getByTestId("diff-status-banner").textContent).toContain(
        "Comparing Flow #810 vs Flow #811",
      );
    });

    // Verify Query, Request Headers, and Canonical JSON-Sorted Body diffs render
    const querySection = screen.getByTestId("diff-section-query");
    expect(within(querySection).getByText("staging")).toBeTruthy();
    expect(within(querySection).getByText("prod")).toBeTruthy();

    const reqHdrSection = screen.getByTestId("diff-section-req-headers");
    expect(reqHdrSection.textContent).toContain("X-Idempotency-Key");
    expect(reqHdrSection.textContent).toContain("+ADD");

    const reqBodySection = screen.getByTestId("diff-section-req-body");
    expect(reqBodySection.textContent).toContain('"amount": 1000');
    expect(reqBodySection.textContent).toContain('"amount": 2500');

    // Swap flows in FlowDiffModal -> calls diffFlows(811, 810)
    fireEvent.click(screen.getByTestId("diff-swap-btn"));
    await waitFor(() => {
      expect(diffSpy).toHaveBeenCalledWith(811, 810);
    });
  });

  it("exports/imports HAR 1.2, toggles Mobile LAN QR Portal (<img src=data:image/svg+xml...>), and copies WSL2 / PowerShell terminal env setup", async () => {
    const clipboardWrite = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, "clipboard", {
      configurable: true,
      value: { writeText: clipboardWrite },
    });

    const createObjectURLSpy = vi.fn(() => "blob:netpane-test");
    const revokeObjectURLSpy = vi.fn();
    vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => {});
    Object.defineProperty(URL, "createObjectURL", {
      configurable: true,
      value: createObjectURLSpy,
    });
    Object.defineProperty(URL, "revokeObjectURL", {
      configurable: true,
      value: revokeObjectURLSpy,
    });

    const initialFlow = makeFlow({
      id: 820,
      method: "GET",
      host: "api.har-demo.dev",
      path: "/v1/health",
      status_code: 200,
      response_body: '{"healthy":true}',
    });

    const client = createMemoryNetpaneClient({ details: [initialFlow] });
    const exportHarSpy = vi.spyOn(client, "exportHarJson");
    const importHarSpy = vi.spyOn(client, "importHarJson");
    const exportSessionSpy = vi.spyOn(client, "exportSessionBase64");
    const importSessionSpy = vi.spyOn(client, "importSessionBase64");
    const setMobileRemoteSpy = vi.spyOn(client, "setMobileAllowRemote");

    render(<App client={client} pollIntervalMs={5000} />);

    await waitFor(() => {
      expect(document.querySelector('[data-flow-id="820"]')).toBeTruthy();
    });

    // 1. Export HAR 1.2 via Sidebar footer HAR / Session menu (relocated off top Toolbar)
    fireEvent.click(screen.getByTestId("sidebar-har-session-btn"));
    expect(screen.getByTestId("sidebar-har-session-menu")).toBeTruthy();
    fireEvent.click(screen.getByTestId("menu-export-har-btn"));

    await waitFor(() => {
      expect(exportHarSpy).toHaveBeenCalledTimes(1);
      expect(screen.getByTestId("session-io-toast").textContent).toContain("Exported HAR 1.2");
    });

    // 2. Import HAR 1.2 file via hidden <input type="file"> and verify new flow appears immediately
    const harPayload = JSON.stringify({
      log: {
        version: "1.2",
        creator: { name: "External", version: "1.0" },
        entries: [
          {
            startedDateTime: "2026-12-08T12:00:00.000Z",
            time: 42,
            request: {
              method: "POST",
              url: "https://imported.har.dev/v2/sync",
              httpVersion: "HTTP/1.1",
              headers: [{ name: "Host", value: "imported.har.dev" }],
            },
            response: {
              status: 202,
              httpVersion: "HTTP/1.1",
              headers: [{ name: "Content-Type", value: "application/json" }],
              content: { size: 15, mimeType: "application/json", text: '{"queued":true}' },
            },
          },
        ],
      },
    });
    const harFile = new File([harPayload], "capture.har", { type: "application/json" });
    fireEvent.change(screen.getByTestId("har-file-input"), {
      target: { files: [harFile] },
    });

    await waitFor(() => {
      expect(importHarSpy).toHaveBeenCalledTimes(1);
      expect(screen.getByTestId("session-io-toast").textContent).toContain(
        "Imported 1 flow from capture.har",
      );
      expect(document.querySelector('[data-flow-id="821"]')).toBeTruthy();
    });

    // 2b. Save & Open .netpane project archive round-trip
    fireEvent.click(screen.getByTestId("sidebar-har-session-btn"));
    fireEvent.click(screen.getByTestId("menu-export-session-btn"));
    await waitFor(() => {
      expect(exportSessionSpy).toHaveBeenCalledTimes(1);
      expect(screen.getByTestId("session-io-toast").textContent).toContain("session.netpane");
    });

    const exportedB64 = await exportSessionSpy.mock.results[0].value;
    const rawBin = atob(exportedB64);
    const bytes = new Uint8Array(rawBin.length);
    for (let i = 0; i < rawBin.length; i += 1) {
      bytes[i] = rawBin.charCodeAt(i);
    }
    const sessionFile = new File([bytes], "saved.netpane", { type: "application/octet-stream" });
    fireEvent.change(screen.getByTestId("session-file-input"), {
      target: { files: [sessionFile] },
    });
    await waitFor(() => {
      expect(importSessionSpy).toHaveBeenCalledTimes(1);
      expect(screen.getByTestId("session-io-toast").textContent).toContain("Opened saved.netpane");
    });

    // 3. Open Devices & Terminal modal -> verify QR <img> uses safe data:image/svg+xml URI and toggle LAN remote
    fireEvent.click(screen.getByTestId("toolbar-devices-env-btn"));

    await waitFor(() => {
      expect(screen.getByTestId("devices-env-modal")).toBeTruthy();
      const qrImg = screen.getByTestId("mobile-qr-img") as HTMLImageElement;
      expect(qrImg.tagName.toLowerCase()).toBe("img");
      expect(qrImg.getAttribute("src")).toMatch(/^data:image\/svg\+xml;utf8,/);
      expect(screen.getByTestId("mobile-portal-url").textContent).toBe("http://proxy.netpane/ssl");
    });

    const lanToggle = screen.getByTestId("mobile-allow-remote-toggle") as HTMLInputElement;
    expect(lanToggle.checked).toBe(false);
    fireEvent.click(lanToggle);

    await waitFor(() => {
      expect(setMobileRemoteSpy).toHaveBeenCalledWith(true);
      expect(lanToggle.checked).toBe(true);
      expect(screen.getByTestId("mobile-lan-status").textContent).toContain("0.0.0.0:9090");
    });

    // 4. Switch to Terminal & WSL2 tab -> copy PowerShell & WSL2 environment snippets
    fireEvent.click(screen.getByTestId("devices-tab-terminal"));

    await waitFor(() => {
      const code = screen.getByTestId("terminal-env-code");
      expect(code.textContent).toContain("$env:HTTP_PROXY = 'http://127.0.0.1:9090'");
      expect(code.textContent).toContain("$env:NODE_EXTRA_CA_CERTS =");
    });

    fireEvent.click(screen.getByTestId("terminal-copy-btn"));
    expect(clipboardWrite).toHaveBeenLastCalledWith(
      expect.stringContaining("$env:HTTPS_PROXY = 'http://127.0.0.1:9090'"),
    );

    fireEvent.click(screen.getByTestId("terminal-tab-wsl"));
    await waitFor(() => {
      const code = screen.getByTestId("terminal-env-code");
      expect(code.textContent).toContain("WIN_HOST=");
      expect(code.textContent).toContain('export HTTPS_PROXY="http://$WIN_HOST:9090"');
    });

    fireEvent.click(screen.getByTestId("terminal-copy-btn"));
    expect(clipboardWrite).toHaveBeenLastCalledWith(expect.stringContaining("WIN_HOST="));
  });

  it("caps FlowDiffModal <option> count to <= 500 for large flow tables, preserves selected IDs, and filters by #ID", async () => {
    const manyFlows: FlowRowSummary[] = Array.from({ length: 1200 }, (_, i) => ({
      id: i + 1,
      kind: "http",
      state: "completed",
      method: i % 2 === 0 ? "GET" : "POST",
      scheme: "https",
      host: i === 1198 ? "needle.special.dev" : "api.scale.dev",
      port: 443,
      path: `/v1/item/${i + 1}`,
      client_addr: "127.0.0.1:50000",
      status_code: 200,
      content_type: "application/json",
      req_body_bytes: 0,
      res_body_bytes: 12,
      started_at_ms: 1733616000000 + i,
      duration_ms: 5,
      sni: "api.scale.dev",
      error: null,
      http_version: "HTTP/1.1",
      mitm_decrypted: true,
    }));

    const emptyReport: FlowDiffReport = {
      identical: true,
      summary_diffs: [],
      query_diffs: [],
      request_header_diffs: [],
      response_header_diffs: [],
      request_body_lines: [],
      response_body_lines: [],
    };
    const onDiffFlows = vi.fn().mockResolvedValue(emptyReport);

    render(
      <FlowDiffModal
        open={true}
        flows={manyFlows}
        initialLeftFlowId={1}
        initialRightFlowId={1200}
        onClose={() => {}}
        onDiffFlows={onDiffFlows}
      />,
    );

    const leftSelect = screen.getByTestId("diff-left-select") as HTMLSelectElement;
    const rightSelect = screen.getByTestId("diff-right-select") as HTMLSelectElement;

    expect(leftSelect.querySelectorAll("option").length).toBeLessThanOrEqual(
      MAX_DIFF_SELECT_OPTIONS,
    );
    expect(rightSelect.querySelectorAll("option").length).toBeLessThanOrEqual(
      MAX_DIFF_SELECT_OPTIONS,
    );
    expect(leftSelect.value).toBe("1");
    expect(rightSelect.value).toBe("1200");
    expect(screen.getByTestId("diff-flow-cap-note").textContent).toContain("Showing 500 of");

    // Quick filter by #ID / host narrows options while preserving currently selected values
    fireEvent.change(screen.getByTestId("diff-flow-filter-input"), {
      target: { value: "needle.special.dev" },
    });
    await waitFor(() => {
      const rightOpts = Array.from(rightSelect.querySelectorAll("option")).map((o) => o.value);
      expect(rightOpts).toContain("1199");
      expect(rightOpts).toContain("1200");
      expect(rightOpts.length).toBe(2);
    });
  });

  it("escapes PowerShell Unicode curly single quotes, validates methods, and quotes cmd.exe env vars", () => {
    const nastyFlow = makeFlow({
      id: 901,
      method: "GET; whoami",
      host: "api.example.com",
      path: "/v1/q?a='1'&b=\u20192\u2018\r\n",
      request_headers: [
        [":method", "GET"],
        ["Host", "api.example.com"],
        ["X-Quote", "it\u2019s \u201A\u201B'ok'\r\n"],
      ],
    });
    const ps = generateFlowCodeInMemory(nastyFlow, "curl_powershell");
    expect(ps).toContain("curl.exe -X 'GET; WHOAMI'");
    expect(ps).toContain("a=''1''&b=\u2019\u20192\u2018\u2018");
    expect(ps).toContain("it\u2019\u2019s \u201A\u201A\u201B\u201B''ok''");
    expect(ps).not.toContain(":method");
    expect(ps).not.toContain("\r");
    expect(ps).not.toContain("\n");

    const bundle = buildMemoryTerminalEnvBundle(
      "http://127.0.0.1:9090",
      "C:\\Users\\Alice Dev & O'Brien\u2019s %TEMP%\"bad\\ca.pem",
    );
    expect(bundle.powershell).toContain("O''Brien\u2019\u2019s");
    expect(bundle.cmd).toContain(
      'set "SSL_CERT_FILE=C:\\Users\\Alice Dev & O\'Brien\u2019s %%TEMP%%bad\\ca.pem"',
    );
  });
});
