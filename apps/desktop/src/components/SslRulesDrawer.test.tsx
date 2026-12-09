import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import App from "../App";
import { createMemoryNetpaneClient } from "../api/netpaneClient";

describe("SSL Proxying Rules Drawer", () => {
  afterEach(() => {
    cleanup();
    window.localStorage.clear();
  });

  it("adds *.example.com ssl_include rule, toggles master ssl_proxying_enabled, shows MCP/User badges, and deletes rules", async () => {
    const client = createMemoryNetpaneClient({
      rulesSnapshot: {
        ssl_proxying_enabled: true,
        honor_system_bypass: true,
        builtin_bypass_hosts: [
          "msftconnecttest.com",
          "*.windowsupdate.com",
          "*.apple.com",
          "*.icloud.com",
        ],
        rules: [
          {
            id: "mcp-rule-1",
            name: "MCP Decrypt API",
            enabled: true,
            source: "mcp",
            priority: 50,
            match_spec: {
              host_glob: "api.simulator.local",
              path_glob: null,
              method: null,
            },
            action: { kind: "ssl_include" },
          },
        ],
      },
    });

    const upsertSpy = vi.spyOn(client, "upsertRule");
    const deleteSpy = vi.spyOn(client, "deleteRule");
    const settingsSpy = vi.spyOn(client, "updateSslSettings");

    render(<App client={client} pollIntervalMs={5000} />);

    // Toolbar SSL Rules button reflects initial count (1)
    await waitFor(() => {
      expect(screen.getByTestId("toolbar-ssl-rules-btn").textContent).toContain("SSL Rules (1)");
    });

    // Open SSL Rules Drawer
    fireEvent.click(screen.getByTestId("toolbar-ssl-rules-btn"));
    expect(screen.getByRole("dialog", { name: /SSL Proxying Rules/i })).toBeTruthy();

    // Existing MCP rule displays [MCP] badge
    expect(screen.getByText("[MCP]")).toBeTruthy();
    expect(screen.getByText("api.simulator.local")).toBeTruthy();

    // Expand built-in bypass hosts collapsible preview
    fireEvent.click(screen.getByRole("button", { name: /Built-in bypass hosts \(4\)/i }));
    expect(screen.getByTestId("builtin-bypass-list").textContent).toContain("msftconnecttest.com");
    expect(screen.getByTestId("builtin-bypass-list").textContent).toContain("*.apple.com");

    // Add *.example.com Decrypt (Include) rule
    const hostInput = screen.getByLabelText("Host Wildcard");
    fireEvent.change(hostInput, { target: { value: "*.example.com" } });
    fireEvent.change(screen.getByLabelText("Rule Action"), { target: { value: "ssl_include" } });
    fireEvent.click(screen.getByRole("button", { name: /Add Rule/i }));

    await waitFor(() => {
      expect(upsertSpy).toHaveBeenCalledTimes(1);
      expect(screen.getByText("*.example.com")).toBeTruthy();
    });

    const addedRule = upsertSpy.mock.calls[0][0];
    expect(addedRule.action).toEqual({ kind: "ssl_include" });
    expect(addedRule.match_spec.host_glob).toBe("*.example.com");
    expect(addedRule.source).toBe("user");
    expect(screen.getByText("[User]")).toBeTruthy();
    expect(screen.getByTestId("toolbar-ssl-rules-btn").textContent).toContain("SSL Rules (2)");

    // Toggle existing MCP rule enabled checkbox off
    const mcpToggle = screen.getByLabelText("Toggle rule api.simulator.local") as HTMLInputElement;
    expect(mcpToggle.checked).toBe(true);
    fireEvent.click(mcpToggle);

    await waitFor(() => {
      expect(upsertSpy).toHaveBeenCalledTimes(2);
      expect(upsertSpy.mock.calls[1][0]).toMatchObject({
        id: "mcp-rule-1",
        enabled: false,
      });
    });

    // Toggle master Enable SSL Proxying off
    const masterToggle = screen.getByLabelText("Enable SSL Proxying") as HTMLInputElement;
    expect(masterToggle.checked).toBe(true);
    fireEvent.click(masterToggle);

    await waitFor(() => {
      expect(settingsSpy).toHaveBeenCalledWith(false, undefined);
      expect((screen.getByLabelText("Enable SSL Proxying") as HTMLInputElement).checked).toBe(
        false,
      );
    });

    // Toggle Honor OS & Pinning Bypass List off
    const bypassToggle = screen.getByLabelText("Honor OS & Pinning Bypass List") as HTMLInputElement;
    expect(bypassToggle.checked).toBe(true);
    fireEvent.click(bypassToggle);

    await waitFor(() => {
      expect(settingsSpy).toHaveBeenCalledWith(undefined, false);
      expect(
        (screen.getByLabelText("Honor OS & Pinning Bypass List") as HTMLInputElement).checked,
      ).toBe(false);
    });

    // Delete the newly added *.example.com rule
    fireEvent.click(screen.getByRole("button", { name: "Delete rule *.example.com" }));

    await waitFor(() => {
      expect(deleteSpy).toHaveBeenCalledWith(addedRule.id);
      expect(screen.queryByText("*.example.com")).toBeNull();
    });
    expect(screen.getByTestId("toolbar-ssl-rules-btn").textContent).toContain("SSL Rules (1)");
  });
});
