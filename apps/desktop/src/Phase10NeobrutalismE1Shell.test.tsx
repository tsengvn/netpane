import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";
import App from "./App";
import {
  createMemoryNetpaneClient,
  createPreviewSeedDetails,
} from "./api/netpaneClient";

describe("Phase 10 T1 TypeUI Neobrutalism × E1 Unified Dark-Ink Sidebar & Inset Master-Detail Shell", () => {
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

  it("renders all workspace triggers AND Pinned Domains inside one unified left sidebar (E1)", async () => {
    const client = createMemoryNetpaneClient({
      details: createPreviewSeedDetails(),
      pinnedHosts: ["api.netpane.local"],
      rulesSnapshot: {
        ssl_proxying_enabled: true,
        honor_system_bypass: true,
        builtin_bypass_hosts: [],
        rules: [],
      },
    });

    render(<App client={client} pollIntervalMs={5000} />);

    const shell = screen.getByTestId("app-shell");
    expect(shell.classList.contains("shell-e1-frame")).toBe(true);

    const sidebar = screen.getByLabelText("Sources");
    const scoped = within(sidebar);

    await waitFor(() => {
      expect(scoped.getByTestId("toolbar-ssl-rules-btn").textContent).toContain(
        "Traffic & SSL Rules (0)",
      );
    });

    // All 7 workspace triggers live in the unified left sidebar
    expect(scoped.getByTestId("nav-workspace-traffic").textContent).toContain("Live Traffic");
    expect(scoped.getByTestId("toolbar-composer-btn").textContent).toBe("Composer");
    expect(scoped.getByTestId("toolbar-breakpoints-btn").textContent).toBe("Breakpoints");
    expect(scoped.getByTestId("toolbar-ssl-rules-btn").textContent).toBe(
      "Traffic & SSL Rules (0)",
    );
    expect(scoped.getByTestId("toolbar-mcp-btn").textContent).toContain("Local MCP");
    expect(scoped.getByTestId("toolbar-devices-env-btn").textContent).toContain(
      "Devices & Terminal",
    );
    expect(scoped.getByTestId("toolbar-ca-pill").textContent).toMatch(
      /Trust Root CA|CA Trusted/,
    );

    // Sources & Pinned Domains live below Workspaces in the same unified <aside>
    expect(scoped.getByText("All Traffic")).toBeTruthy();
    expect(scoped.getByText("All Pinned")).toBeTruthy();
    expect(
      scoped.getAllByRole("button", { name: "Unpin api.netpane.local" }).length,
    ).toBeGreaterThanOrEqual(1);
  });

  it("renders ONLY runtime proxy controls in the inset Toolbar with zero workspace button duplication", async () => {
    const client = createMemoryNetpaneClient({
      details: createPreviewSeedDetails(),
    });

    render(<App client={client} pollIntervalMs={5000} />);

    const inset = screen.getByTestId("inset-workspace");
    const toolbar = within(inset).getByTestId("inset-toolbar");
    const tb = within(toolbar);

    await waitFor(() => {
      expect(tb.getByTestId("toolbar-system-proxy-pill").textContent).toContain(
        "System Proxy: OFF",
      );
    });

    // Runtime proxy controls present inside inset Toolbar (HAR / Session relocated to Sidebar footer)
    expect(tb.getByRole("heading", { level: 1, name: "Live Traffic" })).toBeTruthy();
    expect(tb.getByTestId("toolbar-throttle-btn").textContent).toContain(
      "Network: No Throttling",
    );
    expect(tb.queryByTestId("toolbar-har-session-btn")).toBeNull();
    expect(screen.getByTestId("sidebar-har-session-btn").textContent).toContain("HAR / Session");
    expect(tb.getByTestId("toolbar-tail-btn").textContent).toContain("Tail");
    expect(tb.getByTestId("toolbar-dock-btn")).toBeTruthy();
    expect(tb.getByRole("button", { name: /Clear/i })).toBeTruthy();
    expect(tb.getByRole("button", { name: /Recording/i })).toBeTruthy();

    // Zero workspace button duplication inside the top Toolbar
    expect(tb.queryByTestId("toolbar-composer-btn")).toBeNull();
    expect(tb.queryByTestId("toolbar-breakpoints-btn")).toBeNull();
    expect(tb.queryByTestId("toolbar-ssl-rules-btn")).toBeNull();
    expect(tb.queryByTestId("toolbar-mcp-btn")).toBeNull();
    expect(tb.queryByTestId("toolbar-devices-env-btn")).toBeNull();
    expect(tb.queryByTestId("toolbar-ca-pill")).toBeNull();
  });

  it("defaults inspectorDock to right (Master-Detail split) and toggles cleanly between right and bottom", async () => {
    const client = createMemoryNetpaneClient({
      details: createPreviewSeedDetails(),
    });

    render(<App client={client} pollIntervalMs={5000} />);

    const mainStage = screen.getByTestId("main-stage");
    const dockBtn = screen.getByTestId("toolbar-dock-btn");

    expect(mainStage.getAttribute("data-dock")).toBe("right");
    expect(mainStage.classList.contains("main-stage-right")).toBe(true);
    expect(dockBtn.getAttribute("data-dock")).toBe("right");

    // Toggle right -> bottom
    fireEvent.click(dockBtn);
    expect(mainStage.getAttribute("data-dock")).toBe("bottom");
    expect(mainStage.classList.contains("main-stage-bottom")).toBe(true);
    expect(dockBtn.getAttribute("data-dock")).toBe("bottom");

    // Toggle bottom -> right
    fireEvent.click(dockBtn);
    expect(mainStage.getAttribute("data-dock")).toBe("right");
    expect(mainStage.classList.contains("main-stage-right")).toBe(true);
    expect(dockBtn.getAttribute("data-dock")).toBe("right");
  });

  it("opens ComposerPanel from Open in Composer and returns cleanly to Live Traffic via the unified sidebar", async () => {
    const client = createMemoryNetpaneClient({
      details: createPreviewSeedDetails(),
    });

    render(<App client={client} pollIntervalMs={5000} />);

    await waitFor(() => {
      expect(document.querySelector('[data-flow-id="1"]')).not.toBeNull();
    });

    // Select Flow #1 and click Open in Composer
    fireEvent.click(document.querySelector('[data-flow-id="1"]')!);
    await waitFor(() => {
      expect(screen.getByTestId("inspector-open-composer-btn")).toBeTruthy();
    });
    fireEvent.click(screen.getByTestId("inspector-open-composer-btn"));

    await waitFor(() => {
      expect(screen.getByTestId("composer-panel")).toBeTruthy();
    });
    expect(
      screen.getByTestId("toolbar-composer-btn").classList.contains("sidebar-ws-btn-active"),
    ).toBe(true);

    // Click Live Traffic in unified sidebar -> closes ComposerPanel and reactivates Live Traffic
    fireEvent.click(screen.getByTestId("nav-workspace-traffic"));

    await waitFor(() => {
      expect(screen.queryByTestId("composer-panel")).toBeNull();
    });
    expect(
      screen.getByTestId("nav-workspace-traffic").classList.contains("sidebar-ws-btn-active"),
    ).toBe(true);
  });

  it("collapses and expands the unified sidebar via the header toggle without unmounting Sources", () => {
    const client = createMemoryNetpaneClient({
      details: createPreviewSeedDetails(),
    });

    render(<App client={client} pollIntervalMs={5000} />);

    const slot = screen.getByTestId("sidebar-slot");
    const toggleBtn = screen.getByTestId("toolbar-sidebar-toggle-btn");

    expect(slot.getAttribute("data-collapsed")).toBe("false");
    expect(screen.getByLabelText("Sources")).toBeTruthy();

    fireEvent.click(toggleBtn);
    expect(slot.getAttribute("data-collapsed")).toBe("true");
    expect(slot.classList.contains("sidebar-slot-collapsed")).toBe(true);
    expect(screen.getByLabelText("Sources")).toBeTruthy();

    fireEvent.click(toggleBtn);
    expect(slot.getAttribute("data-collapsed")).toBe("false");
    expect(slot.classList.contains("sidebar-slot-collapsed")).toBe(false);
  });
});
