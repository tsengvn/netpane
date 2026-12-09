import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import App from "../App";
import { createMemoryNetpaneClient, createPreviewSeedDetails } from "../api/netpaneClient";
import type { FlowDetail } from "../types/netpane";
import {
  formatPassthroughReason,
  formatProtocolLabel,
  formatSha256Fingerprint,
} from "../utils/format";

describe("Phase 2 FlowTable SSL/HTTP2 Badges & Inspector Actions/Trailers", () => {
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

  it("renders TUNNEL + passthrough reason badge, allows 1-click Enable SSL Proxying on tunnel flow, and renders HTTP/2 gRPC trailers", async () => {
    const client = createMemoryNetpaneClient({
      details: createPreviewSeedDetails(),
    });
    const upsertSpy = vi.spyOn(client, "upsertRule");

    render(<App client={client} pollIntervalMs={5000} />);

    // Wait for flows to populate
    await waitFor(() => {
      expect(document.querySelector('[data-flow-id="3"]')).not.toBeNull();
      expect(document.querySelector('[data-flow-id="5"]')).not.toBeNull();
    });

    // Flow #3 is connect_tunnel with passthrough_reason: "not_in_ssl_include"
    const tunnelRow = document.querySelector('[data-flow-id="3"]')!;
    expect(tunnelRow.textContent).toContain("TUNNEL");
    expect(tunnelRow.textContent).toContain("Not Included");

    // Flow #5 is HTTP/2 MITM decrypted with gRPC trailers
    const h2Row = document.querySelector('[data-flow-id="5"]')!;
    expect(h2Row.textContent).toContain("HTTP/2");
    expect(h2Row.querySelector('[data-mitm-decrypted="true"]')).not.toBeNull();

    // Select Flow #3 (CONNECT tunnel) -> verify passthrough explanation & 1-click Enable SSL Proxying
    fireEvent.click(tunnelRow);

    await waitFor(() => {
      expect(screen.getByTestId("tunnel-passthrough-reason")).toBeTruthy();
    });
    expect(screen.getByTestId("tunnel-passthrough-reason").textContent).toContain(
      "not_in_ssl_include",
    );

    const enableSslBtn = screen.getByRole("button", {
      name: /Enable SSL Proxying for api\.github\.com/i,
    });
    fireEvent.click(enableSslBtn);

    await waitFor(() => {
      expect(upsertSpy).toHaveBeenCalledTimes(1);
    });
    expect(upsertSpy.mock.calls[0][0].action).toEqual({ kind: "ssl_include" });
    expect(upsertSpy.mock.calls[0][0].match_spec.host_glob).toBe("api.github.com");

    await waitFor(() => {
      expect(screen.getByTestId("tunnel-ssl-enabled-state")).toBeTruthy();
    });

    // Select Flow #5 (HTTP/2 MITM decrypted gRPC flow)
    fireEvent.click(h2Row);

    await waitFor(() => {
      expect(screen.getByTestId("mitm-decrypted-badge")).toBeTruthy();
    });
    expect(screen.getByTestId("mitm-decrypted-badge").textContent).toContain("HTTP/2 Decrypted");

    // Request Trailers render immediately in Request Headers tab (default active tab)
    expect(screen.getByTestId("request-trailers-section")).toBeTruthy();
    expect(screen.getByText("x-client-checksum")).toBeTruthy();

    // Switch Response tab to Headers -> Response Trailers render right below headers with grpc-status highlighted
    const responseTabs = screen.getByRole("tablist", { name: "Response tabs" });
    const resHeadersTab = responseTabs.querySelectorAll('[role="tab"]')[0];
    fireEvent.click(resHeadersTab);

    await waitFor(() => {
      expect(screen.getByTestId("response-trailers-section")).toBeTruthy();
    });
    const resTrailersSection = screen.getByTestId("response-trailers-section");
    expect(resTrailersSection.textContent).toContain("grpc-status");
    expect(resTrailersSection.textContent).toContain("0 (OK)");
    expect(resTrailersSection.textContent).toContain("grpc-message");
    expect(resTrailersSection.textContent).toContain("OK");

    // Click 1-click "Bypass SSL for grpc.netpane.local" on decrypted flow header
    const bypassBtn = screen.getByRole("button", {
      name: /Bypass SSL for grpc\.netpane\.local/i,
    });
    fireEvent.click(bypassBtn);

    await waitFor(() => {
      expect(upsertSpy).toHaveBeenCalledTimes(2);
    });
    expect(upsertSpy.mock.calls[1][0].action).toEqual({ kind: "ssl_exclude" });
    expect(upsertSpy.mock.calls[1][0].match_spec.host_glob).toBe("grpc.netpane.local");
  });

  it("formats passthrough reasons, protocol labels, and SHA-256 fingerprints cleanly", () => {
    expect(formatPassthroughReason("ssl_excluded")?.badge).toBe("Excluded");
    expect(formatPassthroughReason("system_bypass")?.badge).toBe("System Bypass");
    expect(formatPassthroughReason("ssl_disabled")?.badge).toBe("SSL Off");
    expect(formatPassthroughReason("non_tls_stream")?.badge).toBe("Non-TLS");
    expect(formatPassthroughReason(null)).toBeNull();

    expect(formatSha256Fingerprint("a1b2c3d4")).toBe("A1:B2:C3:D4");

    const sampleH2: FlowDetail["summary"] = {
      id: 99,
      kind: "http",
      state: "completed",
      method: "GET",
      scheme: "https",
      host: "api.test.dev",
      port: 443,
      path: "/v2",
      client_addr: "127.0.0.1:4444",
      status_code: 200,
      content_type: "application/json",
      req_body_bytes: 0,
      res_body_bytes: 12,
      started_at_ms: 0,
      duration_ms: 10,
      sni: "api.test.dev",
      error: null,
      http_version: "HTTP/2",
      mitm_decrypted: true,
    };
    expect(formatProtocolLabel(sampleH2)).toBe("HTTP/2");
    expect(formatProtocolLabel({ ...sampleH2, kind: "connect_tunnel" })).toBe("TUNNEL");
  });
});
