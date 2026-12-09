import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import App from "../App";
import { createMemoryNetpaneClient } from "../api/netpaneClient";
import type { FlowDetail, MatchedRuleAction } from "../types/netpane";

function makeRuleFlow(overrides: {
  id: number;
  kind?: "http" | "connect_tunnel";
  method?: string;
  scheme?: string;
  host?: string;
  port?: number;
  path?: string;
  status_code?: number | null;
  matched_rule_id?: string | null;
  matched_rule_action?: MatchedRuleAction | null;
  effective_upstream_url?: string | null;
}): FlowDetail {
  const kind = overrides.kind ?? "http";
  const host = overrides.host ?? "api.prod.dev";
  return {
    summary: {
      id: overrides.id,
      kind,
      state: "completed",
      method: overrides.method ?? (kind === "connect_tunnel" ? "CONNECT" : "GET"),
      scheme: overrides.scheme ?? "https",
      host,
      port: overrides.port ?? 443,
      path: overrides.path ?? "/v1/users?active=1&page=2",
      client_addr: "127.0.0.1:55201",
      status_code: overrides.status_code !== undefined ? overrides.status_code : 200,
      content_type: kind === "connect_tunnel" ? null : "application/json",
      req_body_bytes: 0,
      res_body_bytes: 128,
      started_at_ms: 1733616000000 + overrides.id * 50,
      duration_ms: 19,
      sni: host,
      error: null,
      http_version: kind === "connect_tunnel" ? null : "HTTP/1.1",
      mitm_decrypted: kind === "http",
      matched_rule_id: overrides.matched_rule_id ?? null,
      matched_rule_action: overrides.matched_rule_action ?? null,
    },
    request_headers: [["Host", host]],
    response_headers: [["Content-Type", "application/json"]],
    request_body: {
      total_wire_bytes: 0,
      captured_bytes: 0,
      truncated: false,
      content_encoding: null,
      preview_utf8: null,
      is_binary: false,
    },
    response_body: {
      total_wire_bytes: 128,
      captured_bytes: 128,
      truncated: false,
      content_encoding: null,
      preview_utf8: '{"ok":true}',
      is_binary: false,
    },
    timing: {
      dns_connect_ms: 3,
      ttfb_ms: 11,
      transfer_ms: 5,
      total_ms: 19,
    },
    effective_upstream_url: overrides.effective_upstream_url ?? null,
  };
}

describe("Phase 4 Unified Rules Manager, Flow Context Actions & Rule-Hit Badges", () => {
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

  it("creates Map Local, Map Remote, Block/Allow, and DNS Spoof rules with exact RuleEntry JSON payloads", async () => {
    const client = createMemoryNetpaneClient({
      details: [],
      rulesSnapshot: {
        ssl_proxying_enabled: true,
        honor_system_bypass: true,
        rules: [],
      },
    });
    const upsertSpy = vi.spyOn(client, "upsertRule");

    render(<App client={client} pollIntervalMs={5000} />);

    // Open unified Rules Manager drawer
    await waitFor(() => {
      expect(screen.getByTestId("toolbar-ssl-rules-btn").textContent).toContain("Rules (0)");
    });
    fireEvent.click(screen.getByTestId("toolbar-ssl-rules-btn"));

    // 1. Create a Map Local rule (status 201 + custom response header)
    fireEvent.click(screen.getByTestId("rules-tab-map_local"));
    fireEvent.change(screen.getByLabelText("Rule Name"), {
      target: { value: "Mock Users API" },
    });
    fireEvent.change(screen.getByLabelText("Host Wildcard"), {
      target: { value: "*.api.dev" },
    });
    fireEvent.change(screen.getByLabelText("Path Wildcard"), {
      target: { value: "/v1/users*" },
    });
    fireEvent.change(screen.getByLabelText("HTTP Method"), {
      target: { value: "POST" },
    });
    fireEvent.change(screen.getByLabelText("Local File or Directory Path"), {
      target: { value: "D:\\mocks\\users.json" },
    });
    fireEvent.change(screen.getByLabelText("Status Code"), {
      target: { value: "201" },
    });
    fireEvent.change(screen.getByLabelText("Custom Response Headers"), {
      target: { value: "X-Mock-Source: netpane\nCache-Control: no-store" },
    });
    fireEvent.click(screen.getByRole("button", { name: /Add Rule/i }));

    await waitFor(() => {
      expect(upsertSpy).toHaveBeenCalledTimes(1);
    });
    expect(upsertSpy.mock.calls[0][0]).toMatchObject({
      name: "Mock Users API",
      enabled: true,
      source: "user",
      priority: 100,
      match_spec: {
        host_glob: "*.api.dev",
        path_glob: "/v1/users*",
        method: "POST",
      },
      action: {
        kind: "map_local",
        local_path: "D:\\mocks\\users.json",
        status_code: 201,
        headers: [
          ["X-Mock-Source", "netpane"],
          ["Cache-Control", "no-store"],
        ],
      },
    });
    expect(screen.getByText("Map Local (201)")).toBeTruthy();

    // 2. Create a Map Remote rule (http, 127.0.0.1, port 4000, prefix rewrite /prod -> /api, preserve host)
    fireEvent.click(screen.getByTestId("rules-tab-map_remote"));
    fireEvent.change(screen.getByLabelText("Rule Name"), {
      target: { value: "Redirect Prod to Local" },
    });
    fireEvent.change(screen.getByLabelText("Host Wildcard"), {
      target: { value: "api.prod.example.com" },
    });
    fireEvent.change(screen.getByLabelText("Path Wildcard"), {
      target: { value: "/prod/*" },
    });
    fireEvent.change(screen.getByLabelText("Target Scheme"), {
      target: { value: "http" },
    });
    fireEvent.change(screen.getByLabelText("Target Host"), {
      target: { value: "127.0.0.1" },
    });
    fireEvent.change(screen.getByLabelText("Target Port"), {
      target: { value: "4000" },
    });
    fireEvent.change(screen.getByLabelText("Path Prefix From"), {
      target: { value: "/prod" },
    });
    fireEvent.change(screen.getByLabelText("Path Prefix To"), {
      target: { value: "/api" },
    });
    fireEvent.click(screen.getByLabelText("Preserve Original Host Header"));
    fireEvent.click(screen.getByRole("button", { name: /Add Rule/i }));

    await waitFor(() => {
      expect(upsertSpy).toHaveBeenCalledTimes(2);
    });
    expect(upsertSpy.mock.calls[1][0]).toMatchObject({
      name: "Redirect Prod to Local",
      enabled: true,
      source: "user",
      priority: 100,
      match_spec: {
        host_glob: "api.prod.example.com",
        path_glob: "/prod/*",
        method: null,
      },
      action: {
        kind: "map_remote",
        target_scheme: "http",
        target_host: "127.0.0.1",
        target_port: 4000,
        path_prefix_from: "/prod",
        path_prefix_to: "/api",
        preserve_original_host_header: true,
      },
    });

    // 3. Create a Block rule (default priority 150) & verify Allow priority defaults to 300
    fireEvent.click(screen.getByTestId("rules-tab-block_allow"));
    expect((screen.getByLabelText("Priority") as HTMLInputElement).value).toBe("150");
    fireEvent.change(screen.getByLabelText("Host Wildcard"), {
      target: { value: "*.ads.tracker.net" },
    });
    fireEvent.change(screen.getByLabelText("Block Mode"), {
      target: { value: "drop_connection" },
    });
    fireEvent.click(screen.getByRole("button", { name: /Add Rule/i }));

    await waitFor(() => {
      expect(upsertSpy).toHaveBeenCalledTimes(3);
    });
    expect(upsertSpy.mock.calls[2][0]).toMatchObject({
      enabled: true,
      source: "user",
      priority: 150,
      match_spec: {
        host_glob: "*.ads.tracker.net",
        path_glob: null,
        method: null,
      },
      action: {
        kind: "block",
        mode: "drop_connection",
      },
    });
    expect(screen.getByText("Block Drop")).toBeTruthy();

    // Switching action to Allow sets default priority 300 (> block priority 150)
    fireEvent.change(screen.getByLabelText("Rule Action"), { target: { value: "allow" } });
    expect((screen.getByLabelText("Priority") as HTMLInputElement).value).toBe("300");

    // 4. Create a DNS Spoof rule with client-side IP validation
    fireEvent.click(screen.getByTestId("rules-tab-dns_spoof"));
    fireEvent.change(screen.getByLabelText("Host Wildcard"), {
      target: { value: "staging.myapp.dev" },
    });
    fireEvent.change(screen.getByLabelText("Target IP Address"), {
      target: { value: "not-an-ip" },
    });
    fireEvent.click(screen.getByRole("button", { name: /Add Rule/i }));

    // Invalid IP is rejected client-side without calling upsertRule
    expect(screen.getByTestId("rule-form-validation-error")).toBeTruthy();
    expect(upsertSpy).toHaveBeenCalledTimes(3);

    // Valid IPv4 succeeds
    fireEvent.change(screen.getByLabelText("Target IP Address"), {
      target: { value: "127.0.0.1" },
    });
    fireEvent.click(screen.getByRole("button", { name: /Add Rule/i }));

    await waitFor(() => {
      expect(upsertSpy).toHaveBeenCalledTimes(4);
    });
    expect(upsertSpy.mock.calls[3][0]).toMatchObject({
      enabled: true,
      source: "user",
      priority: 100,
      match_spec: {
        host_glob: "staging.myapp.dev",
        path_glob: null,
        method: null,
      },
      action: {
        kind: "dns_spoof",
        target_ip: "127.0.0.1",
      },
    });
    expect(screen.getByText("DNS → 127.0.0.1")).toBeTruthy();
    expect(screen.getByTestId("toolbar-ssl-rules-btn").textContent).toContain("Rules (4)");
  });

  it("pre-populates Map Local / Map Remote drawer and 1-click creates Block Host rule from an inspected flow", async () => {
    const details: FlowDetail[] = [
      makeRuleFlow({
        id: 201,
        method: "POST",
        host: "checkout.shop.dev",
        path: "/v2/cart/items?coupon=SAVE10&debug=true",
        status_code: 200,
      }),
    ];

    const client = createMemoryNetpaneClient({ details });
    const upsertSpy = vi.spyOn(client, "upsertRule");

    render(<App client={client} pollIntervalMs={5000} />);

    await waitFor(() => {
      expect(document.querySelector('[data-flow-id="201"]')).not.toBeNull();
    });
    fireEvent.click(document.querySelector('[data-flow-id="201"]')!);

    // Right-click flow row #201 -> quick rule actions are in row context menu (not right panel)
    expect(screen.queryByTestId("inspector-map-local-btn")).toBeNull();
    fireEvent.contextMenu(document.querySelector('[data-flow-id="201"]')!);

    await waitFor(() => {
      expect(screen.getByTestId("flow-ctx-map-local")).toBeTruthy();
    });

    // Click "Map Local…" -> drawer opens pre-populated with stripped path and method
    fireEvent.click(screen.getByTestId("flow-ctx-map-local"));

    await waitFor(() => {
      expect(screen.getByRole("dialog", { name: /SSL Proxying Rules/i })).toBeTruthy();
    });
    expect((screen.getByLabelText("Rule Action") as HTMLSelectElement).value).toBe("map_local");
    expect((screen.getByLabelText("Host Wildcard") as HTMLInputElement).value).toBe(
      "checkout.shop.dev",
    );
    expect((screen.getByLabelText("Path Wildcard") as HTMLInputElement).value).toBe(
      "/v2/cart/items",
    );
    expect((screen.getByLabelText("HTTP Method") as HTMLSelectElement).value).toBe("POST");

    // Close drawer, then right-click row & test "Map Remote…" pre-population (appends "*" to stripped path)
    fireEvent.click(screen.getByRole("button", { name: /Close rules manager drawer/i }));
    fireEvent.contextMenu(document.querySelector('[data-flow-id="201"]')!);
    fireEvent.click(screen.getByTestId("flow-ctx-map-remote"));

    await waitFor(() => {
      expect((screen.getByLabelText("Rule Action") as HTMLSelectElement).value).toBe("map_remote");
    });
    expect((screen.getByLabelText("Host Wildcard") as HTMLInputElement).value).toBe(
      "checkout.shop.dev",
    );
    expect((screen.getByLabelText("Path Wildcard") as HTMLInputElement).value).toBe(
      "/v2/cart/items*",
    );

    // Close drawer, then right-click row & click 1-click "Block Host" -> creates enabled status403 block rule immediately
    fireEvent.click(screen.getByRole("button", { name: /Close rules manager drawer/i }));
    fireEvent.contextMenu(document.querySelector('[data-flow-id="201"]')!);
    fireEvent.click(screen.getByTestId("flow-ctx-block-host"));

    await waitFor(() => {
      expect(upsertSpy).toHaveBeenCalledTimes(1);
    });
    expect(upsertSpy.mock.calls[0][0]).toMatchObject({
      enabled: true,
      source: "user",
      priority: 150,
      match_spec: {
        host_glob: "checkout.shop.dev",
        path_glob: null,
        method: null,
      },
      action: {
        kind: "block",
        mode: "status403",
      },
    });

    fireEvent.contextMenu(document.querySelector('[data-flow-id="201"]')!);
    await waitFor(() => {
      const blockBtn = screen.getByTestId("flow-ctx-block-host") as HTMLButtonElement;
      expect(blockBtn.disabled).toBe(true);
      expect(blockBtn.textContent).toContain("Host Blocked");
    });
  });

  it("renders color-coded FlowTable rule-hit badges (LOCAL/REMOTE/BLOCKED/DNS/ALLOW) and InspectorPane effective_upstream_url banner", async () => {
    const details: FlowDetail[] = [
      makeRuleFlow({
        id: 301,
        host: "api.local.dev",
        path: "/v1/users",
        status_code: 200,
        matched_rule_id: "rule-local-users",
        matched_rule_action: "map_local",
        effective_upstream_url: "file://D:/mocks/users.json",
      }),
      makeRuleFlow({
        id: 302,
        host: "api.prod.dev",
        path: "/v1/orders?active=1",
        status_code: 200,
        matched_rule_id: "rule-remote-orders",
        matched_rule_action: "map_remote",
        effective_upstream_url: "http://127.0.0.1:4000/v1/orders?active=1",
      }),
      makeRuleFlow({
        id: 303,
        host: "ads.tracker.dev",
        path: "/pixel.gif",
        status_code: 403,
        matched_rule_id: "rule-block-ads",
        matched_rule_action: "block",
      }),
      makeRuleFlow({
        id: 304,
        host: "staging.myapp.dev",
        path: "/health",
        status_code: 200,
        matched_rule_id: "rule-dns-staging",
        matched_rule_action: "dns_spoof",
        effective_upstream_url: "dns://127.0.0.1:443",
      }),
      makeRuleFlow({
        id: 305,
        host: "allowed.tracker.dev",
        path: "/ok",
        status_code: 200,
        matched_rule_id: "rule-allow-override",
        matched_rule_action: "allow",
      }),
    ];

    const client = createMemoryNetpaneClient({ details });
    render(<App client={client} pollIntervalMs={5000} />);

    // Verify all 5 rule-hit badges in FlowTable
    await waitFor(() => {
      expect(screen.getByTestId("flow-rule-badge-301").textContent).toBe("LOCAL");
      expect(screen.getByTestId("flow-rule-badge-302").textContent).toBe("REMOTE");
      expect(screen.getByTestId("flow-rule-badge-303").textContent).toBe("BLOCKED");
      expect(screen.getByTestId("flow-rule-badge-304").textContent).toBe("DNS");
      expect(screen.getByTestId("flow-rule-badge-305").textContent).toBe("ALLOW");
    });
    expect(screen.getByTestId("flow-rule-badge-301").className).toContain("rule-hit-tone-purple");
    expect(screen.getByTestId("flow-rule-badge-302").className).toContain("rule-hit-tone-cyan");
    expect(screen.getByTestId("flow-rule-badge-303").className).toContain("rule-hit-tone-red");
    expect(screen.getByTestId("flow-rule-badge-304").className).toContain("rule-hit-tone-amber");
    expect(screen.getByTestId("flow-rule-badge-305").className).toContain("rule-hit-tone-teal");

    // Select Map Local flow -> verify Rule Applied banner with file:// URL & rule id
    fireEvent.click(document.querySelector('[data-flow-id="301"]')!);
    await waitFor(() => {
      expect(screen.getByTestId("inspector-rule-applied-banner")).toBeTruthy();
      expect(screen.getByTestId("inspector-effective-upstream-url").textContent).toBe(
        "file://D:/mocks/users.json",
      );
    });
    expect(screen.getByTestId("inspector-rule-applied-banner").textContent).toContain(
      "Mapped Local",
    );
    expect(screen.getByTestId("inspector-matched-rule-id").textContent).toContain(
      "rule-local-users",
    );

    // Select Map Remote flow -> verify Rule Applied banner updates to http://127.0.0.1:4000/...
    fireEvent.click(document.querySelector('[data-flow-id="302"]')!);
    await waitFor(() => {
      expect(screen.getByTestId("inspector-effective-upstream-url").textContent).toBe(
        "http://127.0.0.1:4000/v1/orders?active=1",
      );
    });
    expect(screen.getByTestId("inspector-rule-applied-banner").textContent).toContain(
      "Mapped Remote",
    );
    expect(screen.getByTestId("inspector-matched-rule-id").textContent).toContain(
      "rule-remote-orders",
    );
  });

  it("omits CONNECT method on tunnel prefill, supports IPv6 DNS spoof, category filtering, and in-place rule editing", async () => {
    const details: FlowDetail[] = [
      makeRuleFlow({
        id: 401,
        kind: "connect_tunnel",
        method: "CONNECT",
        host: "tunnel.corp.dev",
        path: "",
      }),
    ];

    const client = createMemoryNetpaneClient({
      details,
      rulesSnapshot: {
        ssl_proxying_enabled: true,
        honor_system_bypass: true,
        rules: [
          {
            id: "existing-dns-1",
            name: "Local Staging DNS",
            enabled: true,
            source: "user",
            priority: 100,
            match_spec: {
              host_glob: "staging.corp.dev",
              path_glob: null,
              method: null,
            },
            action: { kind: "dns_spoof", target_ip: "127.0.0.1" },
          },
          {
            id: "existing-ssl-1",
            name: "Decrypt API",
            enabled: true,
            source: "user",
            priority: 100,
            match_spec: {
              host_glob: "api.corp.dev",
              path_glob: null,
              method: null,
            },
            action: { kind: "ssl_include" },
          },
        ],
      },
    });
    const upsertSpy = vi.spyOn(client, "upsertRule");

    render(<App client={client} pollIntervalMs={5000} />);

    // Right-click CONNECT tunnel flow and click "Map Local…" -> method must be cleared ("")
    await waitFor(() => {
      expect(document.querySelector('[data-flow-id="401"]')).not.toBeNull();
    });
    fireEvent.contextMenu(document.querySelector('[data-flow-id="401"]')!);
    await waitFor(() => {
      expect(screen.getByTestId("flow-ctx-map-local")).toBeTruthy();
    });
    fireEvent.click(screen.getByTestId("flow-ctx-map-local"));

    await waitFor(() => {
      expect((screen.getByLabelText("Rule Action") as HTMLSelectElement).value).toBe("map_local");
    });
    expect((screen.getByLabelText("Host Wildcard") as HTMLInputElement).value).toBe(
      "tunnel.corp.dev",
    );
    expect((screen.getByLabelText("HTTP Method") as HTMLSelectElement).value).toBe("");

    // Switch to DNS Spoof tab -> only DNS rule is listed (SSL rule is filtered out)
    fireEvent.click(screen.getByTestId("rules-tab-dns_spoof"));
    expect(screen.getByText("staging.corp.dev")).toBeTruthy();
    expect(screen.queryByText("api.corp.dev")).toBeNull();

    // Edit existing DNS rule to IPv6 ::1 and verify ID is preserved
    fireEvent.click(screen.getByRole("button", { name: "Edit rule staging.corp.dev" }));
    fireEvent.change(screen.getByLabelText("Target IP Address"), {
      target: { value: "::1" },
    });
    fireEvent.click(screen.getByRole("button", { name: /Save Rule/i }));

    await waitFor(() => {
      expect(upsertSpy).toHaveBeenCalledTimes(1);
    });
    expect(upsertSpy.mock.calls[0][0]).toMatchObject({
      id: "existing-dns-1",
      action: { kind: "dns_spoof", target_ip: "::1" },
    });
    expect(screen.getByText("DNS → ::1")).toBeTruthy();
  });

  it("rejects host:port in Map Remote Target Host, resets stale fields on edit, and syncs enabled toggle while editing", async () => {
    const client = createMemoryNetpaneClient({
      details: [],
      rulesSnapshot: {
        ssl_proxying_enabled: true,
        honor_system_bypass: true,
        rules: [
          {
            id: "existing-ml-1",
            name: "Local Mock",
            enabled: true,
            source: "user",
            priority: 100,
            match_spec: {
              host_glob: "mock.corp.dev",
              path_glob: "/v1/*",
              method: null,
            },
            action: {
              kind: "map_local",
              local_path: "D:\\mocks\\stale.json",
              status_code: 201,
              headers: [["X-Stale", "1"]],
            },
          },
          {
            id: "existing-mr-1",
            name: "Remote Staging",
            enabled: true,
            source: "user",
            priority: 100,
            match_spec: {
              host_glob: "remote.corp.dev",
              path_glob: null,
              method: null,
            },
            action: {
              kind: "map_remote",
              target_scheme: "http",
              target_host: "127.0.0.1",
              target_port: 4000,
              path_prefix_from: null,
              path_prefix_to: null,
              preserve_original_host_header: false,
            },
          },
        ],
      },
    });
    const upsertSpy = vi.spyOn(client, "upsertRule");

    render(<App client={client} pollIntervalMs={5000} />);

    await waitFor(() => {
      expect(screen.getByTestId("toolbar-ssl-rules-btn").textContent).toContain("Rules (2)");
    });
    fireEvent.click(screen.getByTestId("toolbar-ssl-rules-btn"));

    // P1-4: Reject unbracketed host:port in Map Remote Target Host
    fireEvent.click(screen.getByTestId("rules-tab-map_remote"));
    fireEvent.change(screen.getByLabelText("Host Wildcard"), {
      target: { value: "api.prod.dev" },
    });
    fireEvent.change(screen.getByLabelText("Target Host"), {
      target: { value: "127.0.0.1:4000" },
    });
    fireEvent.click(screen.getByRole("button", { name: /Add Rule/i }));

    expect(screen.getByTestId("rule-form-validation-error").textContent).toContain("Target Port");
    expect(upsertSpy).not.toHaveBeenCalled();

    // Valid bracketed IPv6 literal with separate Target Port succeeds
    fireEvent.change(screen.getByLabelText("Target Host"), {
      target: { value: "[::1]" },
    });
    fireEvent.change(screen.getByLabelText("Target Port"), {
      target: { value: "4000" },
    });
    fireEvent.click(screen.getByRole("button", { name: /Add Rule/i }));

    await waitFor(() => {
      expect(upsertSpy).toHaveBeenCalledTimes(1);
    });
    expect(upsertSpy.mock.calls[0][0]).toMatchObject({
      action: {
        kind: "map_remote",
        target_host: "[::1]",
        target_port: 4000,
      },
    });

    // P1-5a: Edit Map Local rule, then edit Map Remote rule -> switching back to Map Local must have cleared stale fields
    fireEvent.click(screen.getByTestId("rules-tab-all"));
    fireEvent.click(screen.getByRole("button", { name: "Edit rule mock.corp.dev" }));
    expect((screen.getByLabelText("Local File or Directory Path") as HTMLInputElement).value).toBe(
      "D:\\mocks\\stale.json",
    );

    fireEvent.click(screen.getByRole("button", { name: "Edit rule remote.corp.dev" }));
    fireEvent.change(screen.getByLabelText("Rule Action"), { target: { value: "map_local" } });
    expect((screen.getByLabelText("Local File or Directory Path") as HTMLInputElement).value).toBe(
      "",
    );
    expect((screen.getByLabelText("Custom Response Headers") as HTMLTextAreaElement).value).toBe(
      "",
    );
    expect((screen.getByLabelText("Status Code") as HTMLInputElement).value).toBe("200");

    // P1-5b: Re-open edit on remote.corp.dev, toggle its On checkbox off, then Save Rule -> enabled stays false!
    fireEvent.click(screen.getByRole("button", { name: "Edit rule remote.corp.dev" }));
    fireEvent.click(screen.getByLabelText("Toggle rule remote.corp.dev"));

    await waitFor(() => {
      expect(upsertSpy).toHaveBeenCalledTimes(2);
    });
    expect(upsertSpy.mock.calls[1][0]).toMatchObject({
      id: "existing-mr-1",
      enabled: false,
    });

    fireEvent.change(screen.getByLabelText("Target Port"), { target: { value: "4001" } });
    fireEvent.click(screen.getByRole("button", { name: /Save Rule/i }));

    await waitFor(() => {
      expect(upsertSpy).toHaveBeenCalledTimes(3);
    });
    expect(upsertSpy.mock.calls[2][0]).toMatchObject({
      id: "existing-mr-1",
      enabled: false,
      action: {
        kind: "map_remote",
        target_port: 4001,
      },
    });
  });
});
