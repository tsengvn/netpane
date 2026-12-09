import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from "vitest";
import App from "../App";
import { createMemoryNetpaneClient, createPreviewSeedDetails } from "../api/netpaneClient";
import { FLOW_COLUMNS_STORAGE_KEY } from "../utils/flowColumns";

describe("FlowTable context menus, custom columns & relocated HAR/Session controls", () => {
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

  beforeEach(() => {
    window.localStorage.clear();
  });

  afterEach(() => {
    cleanup();
    window.localStorage.clear();
  });

  it("moves rule actions (Map Local, Map Remote, Breakpoint, Throttle, Script, Block Host) out of right panel to flow row right-click menu", async () => {
    const seed = createPreviewSeedDetails();
    const firstFlowId = seed[0].summary.id;
    const client = createMemoryNetpaneClient({
      details: seed,
    });

    render(<App client={client} pollIntervalMs={5000} />);

    await waitFor(() => {
      expect(document.querySelector(`[data-flow-id="${firstFlowId}"]`)).not.toBeNull();
    });

    // Clicking a row opens Inspector WITHOUT the cluttered quick-rule-actions bar
    fireEvent.click(document.querySelector(`[data-flow-id="${firstFlowId}"]`)!);
    await waitFor(() => {
      expect(screen.getByText(new RegExp(`Flow #${firstFlowId}`, "i"))).toBeTruthy();
    });
    expect(screen.queryByTestId("inspector-map-local-btn")).toBeNull();
    expect(screen.queryByTestId("inspector-map-remote-btn")).toBeNull();
    expect(screen.queryByTestId("inspector-add-breakpoint-btn")).toBeNull();
    expect(screen.queryByTestId("inspector-throttle-btn")).toBeNull();
    expect(screen.queryByTestId("inspector-script-btn")).toBeNull();
    expect(screen.queryByTestId("inspector-block-host-btn")).toBeNull();

    // Right-clicking a flow row opens the row context menu with all rule actions
    fireEvent.contextMenu(document.querySelector(`[data-flow-id="${firstFlowId}"]`)!);
    const menu = screen.getByTestId("flow-row-context-menu");
    expect(within(menu).getByTestId("flow-ctx-map-local")).toBeTruthy();
    expect(within(menu).getByTestId("flow-ctx-map-remote")).toBeTruthy();
    expect(within(menu).getByTestId("flow-ctx-breakpoint")).toBeTruthy();
    expect(within(menu).getByTestId("flow-ctx-throttle")).toBeTruthy();
    expect(within(menu).getByTestId("flow-ctx-script")).toBeTruthy();
    expect(within(menu).getByTestId("flow-ctx-block-host")).toBeTruthy();

    // Clicking Script… opens RulesManagerDrawer prefilled with Script action
    fireEvent.click(within(menu).getByTestId("flow-ctx-script"));
    await waitFor(() => {
      expect((screen.getByLabelText("Rule Action") as HTMLSelectElement).value).toBe("script");
    });
  });

  it("allows customizing visible columns via right-click on main panel header and persists to localStorage", async () => {
    const seed = createPreviewSeedDetails();
    const firstFlowId = seed[0].summary.id;
    const client = createMemoryNetpaneClient({
      details: seed,
    });

    const { unmount } = render(<App client={client} pollIntervalMs={5000} />);

    await waitFor(() => {
      expect(document.querySelector(`[data-flow-id="${firstFlowId}"]`)).not.toBeNull();
    });

    const header = screen.getByTestId("flow-grid-header");
    expect(within(header).getByText("Host / SNI")).toBeTruthy();
    expect(within(header).queryByText("Client IP")).toBeNull();

    // Right-click header -> opens column picker menu
    fireEvent.contextMenu(header);
    const colMenu = screen.getByTestId("flow-column-menu");

    // Enable optional "Client IP" and "Port" columns; hide "Proto"
    fireEvent.click(within(colMenu).getByTestId("flow-column-toggle-client"));
    fireEvent.click(within(colMenu).getByTestId("flow-column-toggle-port"));
    fireEvent.click(within(colMenu).getByTestId("flow-column-toggle-proto"));

    expect(within(header).getByText("Client IP")).toBeTruthy();
    expect(within(header).getByText("Port")).toBeTruthy();
    expect(within(header).queryByText("Proto")).toBeNull();

    // Persisted in localStorage
    const savedRaw = window.localStorage.getItem(FLOW_COLUMNS_STORAGE_KEY);
    expect(savedRaw).toContain('"client"');
    expect(savedRaw).toContain('"port"');
    expect(savedRaw).not.toContain('"proto"');

    // Remounting preserves custom columns
    unmount();
    render(<App client={client} pollIntervalMs={5000} />);
    const headerAfterRemount = screen.getByTestId("flow-grid-header");
    expect(within(headerAfterRemount).getByText("Client IP")).toBeTruthy();
    expect(within(headerAfterRemount).queryByText("Proto")).toBeNull();

    // Reset restores defaults
    fireEvent.contextMenu(headerAfterRemount);
    fireEvent.click(screen.getByTestId("flow-column-reset-btn"));
    expect(within(headerAfterRemount).getByText("Proto")).toBeTruthy();
    expect(within(headerAfterRemount).queryByText("Client IP")).toBeNull();
  });

  it("relocates HAR / Session out of the top toolbar into the Sidebar footer", async () => {
    const client = createMemoryNetpaneClient({
      details: createPreviewSeedDetails(),
    });

    render(<App client={client} pollIntervalMs={5000} />);

    const toolbar = screen.getByTestId("inset-toolbar");
    expect(within(toolbar).queryByTestId("toolbar-har-session-btn")).toBeNull();

    const footer = screen.getByTestId("sidebar-footer");
    const btn = within(footer).getByTestId("sidebar-har-session-btn");
    fireEvent.click(btn);
    expect(screen.getByTestId("sidebar-har-session-menu")).toBeTruthy();
    expect(screen.getByTestId("menu-export-har-btn")).toBeTruthy();
    expect(screen.getByTestId("menu-import-har-btn")).toBeTruthy();
    expect(screen.getByTestId("menu-export-session-btn")).toBeTruthy();
    expect(screen.getByTestId("menu-import-session-btn")).toBeTruthy();
  });
});
