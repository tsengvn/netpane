import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import App from "../App";
import { createMemoryNetpaneClient } from "../api/netpaneClient";
import type { FlowDetail } from "../types/netpane";

function makeFlowDetail(overrides: {
  id: number;
  method?: string;
  host?: string;
  path?: string;
  status_code?: number | null;
  content_type?: string | null;
  mitm_decrypted?: boolean;
  request_headers?: [string, string][];
  response_headers?: [string, string][];
  response_body_text?: string | null;
}): FlowDetail {
  return {
    summary: {
      id: overrides.id,
      kind: "http",
      state: "completed",
      method: overrides.method ?? "GET",
      scheme: overrides.mitm_decrypted ? "https" : "http",
      host: overrides.host ?? "api.example.com",
      port: overrides.mitm_decrypted ? 443 : 80,
      path: overrides.path ?? `/v1/resource/${overrides.id}`,
      client_addr: "127.0.0.1:51000",
      status_code: overrides.status_code !== undefined ? overrides.status_code : 200,
      content_type:
        overrides.content_type !== undefined ? overrides.content_type : "application/json",
      req_body_bytes: 0,
      res_body_bytes: overrides.response_body_text?.length ?? 0,
      started_at_ms: 1733616000000 + overrides.id * 100,
      duration_ms: 25,
      sni: overrides.mitm_decrypted ? (overrides.host ?? "api.example.com") : null,
      error: null,
      http_version: overrides.mitm_decrypted ? "HTTP/2" : "HTTP/1.1",
      mitm_decrypted: overrides.mitm_decrypted ?? false,
    },
    request_headers: overrides.request_headers ?? [["Host", overrides.host ?? "api.example.com"]],
    response_headers: overrides.response_headers ?? [
      ["Content-Type", overrides.content_type ?? "application/json"],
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
      total_wire_bytes: overrides.response_body_text?.length ?? 0,
      captured_bytes: overrides.response_body_text?.length ?? 0,
      truncated: false,
      content_encoding: null,
      preview_utf8: overrides.response_body_text ?? null,
      is_binary: false,
    },
    timing: {
      dns_connect_ms: 4,
      ttfb_ms: 15,
      transfer_ms: 6,
      total_ms: 25,
    },
  };
}

describe("Phase 3 FilterBar, Server-Synced Pinning & System Proxy Toolbar Pill", () => {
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
  });

  it("applies multi-layer client filters (4xx + JSON) instantly and triggers backend queryFlows when Body search scope is toggled ON", async () => {
    const details: FlowDetail[] = [
      makeFlowDetail({
        id: 101,
        method: "GET",
        host: "api.acme.dev",
        path: "/v1/orders",
        status_code: 200,
        content_type: "application/json",
        response_body_text: '{"status":"ok","items":[]}',
      }),
      makeFlowDetail({
        id: 102,
        method: "POST",
        host: "api.acme.dev",
        path: "/v1/checkout",
        status_code: 422,
        content_type: "application/json",
        response_body_text: '{"error":"insufficient_funds_needle","code":42201}',
      }),
      makeFlowDetail({
        id: 103,
        method: "GET",
        host: "static.acme.dev",
        path: "/missing.html",
        status_code: 404,
        content_type: "text/html",
        response_body_text: "<h1>Not Found</h1>",
      }),
      makeFlowDetail({
        id: 104,
        method: "GET",
        host: "secure.acme.dev",
        path: "/v1/secret",
        status_code: 200,
        content_type: "application/json",
        mitm_decrypted: true,
        response_headers: [
          ["Content-Type", "application/json"],
          ["X-Custom-Token", "header-magic-999"],
        ],
        response_body_text: '{"secret":"top-secret-body-token"}',
      }),
    ];

    const client = createMemoryNetpaneClient({
      details,
      pinnedHosts: ["secure.acme.dev"],
    });
    const queryFlowsSpy = vi.spyOn(client, "queryFlows");
    const togglePinSpy = vi.spyOn(client, "togglePin");

    render(<App client={client} pollIntervalMs={5000} />);

    await waitFor(() => {
      expect(document.querySelector('[data-flow-id="101"]')).not.toBeNull();
      expect(document.querySelector('[data-flow-id="102"]')).not.toBeNull();
      expect(document.querySelector('[data-flow-id="103"]')).not.toBeNull();
      expect(document.querySelector('[data-flow-id="104"]')).not.toBeNull();
    });

    // Click Status 4xx chip -> shows 102 (422 JSON) and 103 (404 HTML)
    fireEvent.click(screen.getByTestId("filter-status-s4xx"));
    expect(document.querySelector('[data-flow-id="101"]')).toBeNull();
    expect(document.querySelector('[data-flow-id="102"]')).not.toBeNull();
    expect(document.querySelector('[data-flow-id="103"]')).not.toBeNull();
    expect(document.querySelector('[data-flow-id="104"]')).toBeNull();

    // Add Content Category JSON chip -> narrows to ONLY 102 (422 JSON) at 0ms without hitting backend
    fireEvent.click(screen.getByTestId("filter-category-json"));
    expect(document.querySelector('[data-flow-id="102"]')).not.toBeNull();
    expect(document.querySelector('[data-flow-id="103"]')).toBeNull();
    expect(queryFlowsSpy).not.toHaveBeenCalled();

    // Reset Filters restores all 4 rows
    fireEvent.click(screen.getByTestId("filter-reset-btn"));
    expect(document.querySelector('[data-flow-id="101"]')).not.toBeNull();
    expect(document.querySelector('[data-flow-id="103"]')).not.toBeNull();
    expect(document.querySelector('[data-flow-id="104"]')).not.toBeNull();

    // Verify server-synced initial pin ("secure.acme.dev") works with Pinned chip
    fireEvent.click(screen.getByTestId("filter-chip-pinned"));
    expect(document.querySelector('[data-flow-id="104"]')).not.toBeNull();
    expect(document.querySelector('[data-flow-id="101"]')).toBeNull();
    fireEvent.click(screen.getByTestId("filter-reset-btn"));

    // Pinning api.acme.dev via star button calls backend togglePin
    const pinApiBtns = screen.getAllByRole("button", { name: "Pin api.acme.dev" });
    fireEvent.click(pinApiBtns[0]);
    await waitFor(() => {
      expect(togglePinSpy).toHaveBeenCalledWith("api.acme.dev", true);
    });

    // Type body-only string without Body scope -> 0 client matches, no backend queryFlows call
    const searchInput = screen.getByTestId("filter-search-input");
    fireEvent.change(searchInput, { target: { value: "top-secret-body-token" } });
    expect(document.querySelector('[data-flow-id="104"]')).toBeNull();
    expect(queryFlowsSpy).not.toHaveBeenCalled();

    // Toggle Body scope ON -> debounced (150ms) backend queryFlows fires and finds Flow #104!
    fireEvent.click(screen.getByTestId("filter-toggle-body"));
    await waitFor(
      () => {
        expect(queryFlowsSpy).toHaveBeenCalled();
        expect(document.querySelector('[data-flow-id="104"]')).not.toBeNull();
      },
      { timeout: 1500 },
    );
    expect(queryFlowsSpy).toHaveBeenLastCalledWith(
      expect.objectContaining({
        search: "top-secret-body-token",
        search_bodies: true,
      }),
    );

    // Invalid regex with Regex (.*) toggled ON shows error banner cleanly
    fireEvent.click(screen.getByTestId("filter-toggle-regex"));
    fireEvent.change(searchInput, { target: { value: "[unterminated(" } });
    await waitFor(
      () => {
        expect(screen.getByTestId("filter-query-error")).toBeTruthy();
      },
      { timeout: 1500 },
    );
  });

  it("toggles System Proxy pill in Toolbar and displays chained_upstream badge & watchdog tooltip", async () => {
    const client = createMemoryNetpaneClient({
      details: [],
      systemProxyStatus: {
        enabled: false,
        listen_endpoint: "127.0.0.1:9090",
        chained_upstream: {
          host: "corp-proxy.internal",
          port: 8080,
        },
        watchdog_active: false,
        backend_kind: "wininet",
        detail: "WinINet proxy currently disabled",
      },
    });
    const setSysProxySpy = vi.spyOn(client, "setSystemProxy");

    render(<App client={client} pollIntervalMs={5000} />);

    // Initially OFF
    await waitFor(() => {
      expect(screen.getByTestId("toolbar-system-proxy-pill").textContent).toContain(
        "System Proxy: OFF",
      );
    });
    expect(screen.queryByTestId("toolbar-chained-upstream-badge")).toBeNull();

    // Click to enable System Proxy -> calls setSystemProxy(true)
    fireEvent.click(screen.getByTestId("toolbar-system-proxy-pill"));

    await waitFor(() => {
      expect(setSysProxySpy).toHaveBeenCalledWith(true);
      expect(screen.getByTestId("toolbar-system-proxy-pill").textContent).toContain(
        "System Proxy: ON",
      );
    });

    // Displays chained upstream sub-badge and watchdog shield tooltip
    const chainedBadge = screen.getByTestId("toolbar-chained-upstream-badge");
    expect(chainedBadge.textContent).toContain("Chained → corp-proxy.internal:8080");
    expect(screen.getByTestId("toolbar-system-proxy-pill").getAttribute("title")).toContain(
      "Crash-safe watchdog active",
    );

    // Click again to disable -> calls setSystemProxy(false)
    fireEvent.click(screen.getByTestId("toolbar-system-proxy-pill"));
    await waitFor(() => {
      expect(setSysProxySpy).toHaveBeenCalledWith(false);
      expect(screen.getByTestId("toolbar-system-proxy-pill").textContent).toContain(
        "System Proxy: OFF",
      );
    });
  });
});
