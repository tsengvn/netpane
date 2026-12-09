import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";
import App from "./App";
import {
  createMemoryNetpaneClient,
  createPreviewSeedDetails,
} from "./api/netpaneClient";

describe("Netpane 3-Pane Desktop Shell", () => {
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

  it("renders 3 panes, lazily loads FlowDetail on row selection, and displays headers, query, cookies, JSON body, and tunnel metadata", async () => {
    const client = createMemoryNetpaneClient({
      details: createPreviewSeedDetails(),
    });

    render(<App client={client} pollIntervalMs={5000} />);

    // Verify all 3 panes are present
    expect(screen.getByLabelText("Sources")).toBeTruthy();
    expect(screen.getByLabelText("Flows")).toBeTruthy();
    expect(screen.getByLabelText("Inspector")).toBeTruthy();

    // Wait for initial delta poll to populate virtualized rows
    await waitFor(() => {
      expect(screen.getByText("/v1/sessions?env=staging&limit=25&tag=mobile&tag=ios")).toBeTruthy();
    });

    // Click Flow #1 (HTTP JSON GET with query params and duplicate Set-Cookie headers)
    const flowRow1 = document.querySelector('[data-flow-id="1"]');
    expect(flowRow1).not.toBeNull();
    fireEvent.click(flowRow1!);

    // Response JSON body should render in JsonTreeView (depth < 2 expanded by default)
    await waitFor(() => {
      expect(screen.getByTestId("json-tree-view")).toBeTruthy();
      expect(screen.getByText(/"staging"/)).toBeTruthy();
    });
    fireEvent.click(screen.getByTestId("json-expand-all"));
    expect(screen.getByText(/"iPhone 16 Pro Simulator"/)).toBeTruthy();

    // Request Headers should render in wire order
    expect(screen.getByText("User-Agent")).toBeTruthy();
    expect(screen.getByText("NetpanePreview/0.1 (CFNetwork)")).toBeTruthy();

    // Switch Request tab to Query Params
    fireEvent.click(screen.getByRole("tab", { name: /Query Params/i }));
    expect(screen.getByText("staging")).toBeTruthy();
    expect(screen.getByText("mobile")).toBeTruthy();
    expect(screen.getByText("ios")).toBeTruthy();

    // Switch Response tab to Cookies (2 duplicate Set-Cookie headers)
    const responseTabs = screen.getByRole("tablist", { name: "Response tabs" });
    const resCookiesTab = responseTabs.querySelectorAll('[role="tab"]')[1];
    fireEvent.click(resCookiesTab);
    expect(screen.getByText("csrf_token")).toBeTruthy();
    expect(screen.getByText("tok_42")).toBeTruthy();
    expect(screen.getByText("HttpOnly")).toBeTruthy();

    // Switch to Flow #3 (CONNECT tunnel) -> renders Tunnel Metadata card
    const flowRow3 = document.querySelector('[data-flow-id="3"]');
    expect(flowRow3).not.toBeNull();
    fireEvent.click(flowRow3!);

    await waitFor(() => {
      expect(screen.getByTestId("tunnel-metadata-card")).toBeTruthy();
    });
    expect(screen.getByText("TLS / TCP CONNECT Tunnel")).toBeTruthy();

    // Switch to Flow #4 (Truncated binary body) -> shows warning banner & netpanebody:// link
    const flowRow4 = document.querySelector('[data-flow-id="4"]');
    expect(flowRow4).not.toBeNull();
    fireEvent.click(flowRow4!);

    await waitFor(() => {
      expect(screen.getByRole("tab", { name: /Response/i })).toBeTruthy();
    });
    const resTabList = screen.getByRole("tablist", { name: "Response tabs" });
    const resBodyTab = resTabList.querySelectorAll('[role="tab"]')[2];
    fireEvent.click(resBodyTab);

    await waitFor(() => {
      const link = screen.getByRole("link", {
        name: "netpanebody://localhost/flow/4/response",
      });
      expect(link.getAttribute("href")).toBe("netpanebody://localhost/flow/4/response");
    });
  });

  it("supports keyboard ArrowDown/ArrowUp row navigation across captured flows", async () => {
    const client = createMemoryNetpaneClient({
      details: createPreviewSeedDetails(),
    });

    render(<App client={client} pollIntervalMs={5000} />);

    await waitFor(() => {
      expect(document.querySelector('[data-flow-id="1"]')).not.toBeNull();
    });

    const grid = screen.getByRole("grid");
    fireEvent.keyDown(grid, { key: "ArrowDown" });
    await waitFor(() => {
      expect(document.querySelector('[data-flow-id="1"]')?.getAttribute("aria-selected")).toBe(
        "true",
      );
    });

    fireEvent.keyDown(grid, { key: "ArrowDown" });
    await waitFor(() => {
      expect(document.querySelector('[data-flow-id="2"]')?.getAttribute("aria-selected")).toBe(
        "true",
      );
    });

    fireEvent.keyDown(grid, { key: "ArrowUp" });
    await waitFor(() => {
      expect(document.querySelector('[data-flow-id="1"]')?.getAttribute("aria-selected")).toBe(
        "true",
      );
    });
  });

  it("supports pausing capture, pinning a domain, and clearing flows", async () => {
    const client = createMemoryNetpaneClient({
      details: createPreviewSeedDetails(),
    });

    render(<App client={client} pollIntervalMs={5000} />);

    await waitFor(() => {
      expect(document.querySelector('[data-flow-id="1"]')).not.toBeNull();
    });

    // Toggle Recording -> Paused
    const recordBtn = screen.getByRole("button", { name: /Recording/i });
    fireEvent.click(recordBtn);
    await waitFor(() => {
      expect(screen.getByRole("button", { name: /Paused/i })).toBeTruthy();
    });

    // Pin api.netpane.local via sidebar pin button
    const pinButtons = screen.getAllByRole("button", { name: "Pin api.netpane.local" });
    fireEvent.click(pinButtons[0]);
    expect(screen.getAllByRole("button", { name: "Unpin api.netpane.local" }).length).toBeGreaterThan(0);

    // Clear all flows
    fireEvent.click(screen.getByRole("button", { name: /Clear/i }));
    await waitFor(() => {
      expect(screen.getByText("Waiting for network traffic")).toBeTruthy();
    });
  });
});
