import { useEffect, useMemo, useState } from "react";
import type {
  McpServerStatus,
  RulesSnapshot,
  SimulatorSetupPlatform,
  SimulatorStatus,
} from "../types/netpane";
import {
  AlertTriangleIcon,
  CheckIcon,
  CloseIcon,
  CopyIcon,
  CpuIcon,
  RefreshIcon,
  ShieldCheckIcon,
  SmartphoneIcon,
  TrashIcon,
} from "./Icons";

export type McpClientSnippetId = "antigravity" | "claude" | "cursor" | "codex";

export interface McpModalProps {
  open: boolean;
  mcpStatus: McpServerStatus | null;
  mcpLoading: boolean;
  mcpError: string | null;
  simulatorStatus: SimulatorStatus | null;
  simulatorLoading: boolean;
  simulatorError: string | null;
  clearingMocks: boolean;
  onClose: () => void;
  onRefreshMcpStatus: () => Promise<McpServerStatus | null>;
  onClearMcpMocks: () => Promise<RulesSnapshot | null>;
  onRefreshSimulatorStatus: () => Promise<SimulatorStatus | null>;
  onSetupSimulator: (platform: SimulatorSetupPlatform) => Promise<string>;
}

const SNIPPET_TABS: readonly { id: McpClientSnippetId; label: string; hint: string }[] = [
  {
    id: "antigravity",
    label: "Antigravity",
    hint: "Paste into Antigravity MCP servers config (stdio bridge auto-attaches via runtime.json).",
  },
  {
    id: "claude",
    label: "Claude Code",
    hint: "Add to ~/.claude.json or project .mcp.json (stdio bridge auto-attaches via runtime.json).",
  },
  {
    id: "cursor",
    label: "Cursor",
    hint: "Add to .cursor/mcp.json or global Cursor MCP Settings (stdio bridge auto-attaches via runtime.json).",
  },
  {
    id: "codex",
    label: "Codex",
    hint: "Paste into Codex MCP configuration (stdio bridge auto-attaches and authenticates via runtime.json).",
  },
];

function copyText(text: string): void {
  if (typeof navigator !== "undefined" && navigator.clipboard?.writeText) {
    void navigator.clipboard.writeText(text).catch(() => {});
  }
}

export function normalizeCliBinaryHint(cliBinaryHint: string): string {
  const trimmed = cliBinaryHint.trim();
  if (!trimmed) {
    return "netpane";
  }
  const stripped = trimmed.replace(/\s+mcp$/i, "").trim();
  return stripped || "netpane";
}

export function buildMcpSnippet(
  _client: McpClientSnippetId,
  cliBinaryHint: string,
  _controlMcpUrl: string,
): string {
  const command = normalizeCliBinaryHint(cliBinaryHint);
  return JSON.stringify(
    {
      mcpServers: {
        netpane: {
          command,
          args: ["mcp"],
        },
      },
    },
    null,
    2,
  );
}

function formatLastSeen(unixMs: number | null | undefined): string {
  if (!unixMs || !Number.isFinite(unixMs)) {
    return "Never";
  }
  const date = new Date(unixMs);
  if (Number.isNaN(date.getTime())) {
    return "Never";
  }
  return date.toLocaleTimeString([], {
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

export function McpModal({
  open,
  mcpStatus,
  mcpLoading,
  mcpError,
  simulatorStatus,
  simulatorLoading,
  simulatorError,
  clearingMocks,
  onClose,
  onRefreshMcpStatus,
  onClearMcpMocks,
  onRefreshSimulatorStatus,
  onSetupSimulator,
}: McpModalProps) {
  const [selectedSnippet, setSelectedSnippet] = useState<McpClientSnippetId>("antigravity");
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [clearNotice, setClearNotice] = useState<string | null>(null);
  const [simBusyPlatform, setSimBusyPlatform] = useState<SimulatorSetupPlatform | null>(null);
  const [simResultMessage, setSimResultMessage] = useState<string | null>(null);
  const [simActionError, setSimActionError] = useState<string | null>(null);

  useEffect(() => {
    if (!open) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        onClose();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [open, onClose]);

  const cliBinaryHint = mcpStatus?.cli_binary_hint || "netpane";
  const controlMcpUrl = mcpStatus?.control_mcp_url || "http://127.0.0.1:9091/mcp";
  const runtimeFilePath = mcpStatus?.runtime_file_path || "~/.netpane/runtime.json";
  const totalRequests = mcpStatus?.total_mcp_requests ?? 0;
  const activeMockCount = mcpStatus?.active_mcp_mock_count ?? 0;
  const isAgentConnected = totalRequests > 0 || Boolean(mcpStatus?.last_client_name);

  const snippetText = useMemo(
    () => buildMcpSnippet(selectedSnippet, cliBinaryHint, controlMcpUrl),
    [selectedSnippet, cliBinaryHint, controlMcpUrl],
  );

  const activeSnippetMeta = useMemo(
    () => SNIPPET_TABS.find((t) => t.id === selectedSnippet) ?? SNIPPET_TABS[0],
    [selectedSnippet],
  );

  if (!open) {
    return null;
  }

  const handleCopy = (key: string, value: string) => {
    copyText(value);
    setCopiedKey(key);
    window.setTimeout(() => {
      setCopiedKey((curr) => (curr === key ? null : curr));
    }, 1500);
  };

  const handleClearMocks = async () => {
    setClearNotice(null);
    const updated = await onClearMcpMocks();
    if (updated) {
      setClearNotice("Cleared all MCP-injected Map Local mock rules.");
    }
  };

  const handleSetupSimulator = async (platform: SimulatorSetupPlatform) => {
    setSimBusyPlatform(platform);
    setSimResultMessage(null);
    setSimActionError(null);
    try {
      const msg = await onSetupSimulator(platform);
      setSimResultMessage(msg);
    } catch (err: unknown) {
      setSimActionError(
        err instanceof Error ? err.message : `Failed to run simulator setup (${platform})`,
      );
    } finally {
      setSimBusyPlatform(null);
    }
  };

  const handleRefreshAll = () => {
    void onRefreshMcpStatus();
    void onRefreshSimulatorStatus();
  };

  const bootedIos = simulatorStatus?.booted_ios_simulators ?? [];
  const connectedAndroid = simulatorStatus?.connected_android_devices ?? [];

  return (
    <div
      className="modal-backdrop"
      role="presentation"
      onClick={onClose}
      data-testid="mcp-modal-backdrop"
    >
      <div
        className="modal-dialog mcp-modal-dialog"
        role="dialog"
        aria-modal="true"
        aria-labelledby="mcp-modal-title"
        data-testid="mcp-modal"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="modal-header">
          <div className="modal-title-group">
            <CpuIcon size={17} className="mcp-header-icon" />
            <div>
              <h2 id="mcp-modal-title" className="modal-title">
                Local MCP &amp; Mobile Simulators
              </h2>
              <p className="modal-subtitle">
                Live-attach AI agents to sniff traffic &amp; inject zero-restart mocks, plus 1-click iOS/Android proxy setup.
              </p>
            </div>
          </div>

          <div className="mcp-header-actions">
            <button
              type="button"
              className="btn-xs"
              onClick={handleRefreshAll}
              disabled={mcpLoading || simulatorLoading}
              aria-label="Refresh MCP and simulator status"
            >
              <RefreshIcon size={11} />
              <span>Refresh</span>
            </button>
            <button
              type="button"
              className="btn-icon-close"
              onClick={onClose}
              aria-label="Close Local MCP modal"
              data-testid="mcp-modal-close-btn"
            >
              <CloseIcon size={12} />
            </button>
          </div>
        </div>

        <div className="modal-body mcp-modal-body">
          {/* 1. Live Local MCP Server Status */}
          <section className="mcp-section-card" aria-label="Local MCP server status">
            <div className="mcp-section-header">
              <div className="mcp-status-heading">
                <span
                  className={`mcp-conn-dot ${isAgentConnected ? "mcp-conn-dot-live" : "mcp-conn-dot-idle"}`}
                  aria-hidden="true"
                />
                <span className="mcp-section-title">Local MCP Server</span>
                <span className={`meta-chip mono ${isAgentConnected ? "mcp-chip-live" : ""}`}>
                  {isAgentConnected ? "Agent Connected" : "Ready / Listening"}
                </span>
              </div>

              <button
                type="button"
                className="btn btn-sm btn-danger-outline"
                onClick={() => void handleClearMocks()}
                disabled={clearingMocks}
                data-testid="mcp-clear-mocks-btn"
              >
                <TrashIcon size={12} />
                <span>
                  {clearingMocks
                    ? "Clearing…"
                    : `Clear MCP Mocks${activeMockCount > 0 ? ` (${activeMockCount})` : ""}`}
                </span>
              </button>
            </div>

            {mcpError && (
              <div className="alert-banner alert-banner-error" role="alert">
                <AlertTriangleIcon size={13} />
                <span>{mcpError}</span>
              </div>
            )}

            {clearNotice && (
              <div className="alert-banner alert-banner-success" role="status" data-testid="mcp-clear-notice">
                <CheckIcon size={13} />
                <span>{clearNotice}</span>
              </div>
            )}

            <div className="mcp-stats-grid mono">
              <div className="mcp-stat-tile">
                <span className="mcp-stat-label">Total MCP Calls</span>
                <span className="mcp-stat-value tabular-nums" data-testid="mcp-total-requests">
                  {totalRequests.toLocaleString()}
                </span>
              </div>
              <div className="mcp-stat-tile">
                <span className="mcp-stat-label">Active [MCP] Mocks</span>
                <span className="mcp-stat-value tabular-nums" data-testid="mcp-active-mocks">
                  {activeMockCount}
                </span>
              </div>
              <div className="mcp-stat-tile">
                <span className="mcp-stat-label">Last Client</span>
                <span className="mcp-stat-value truncate" data-testid="mcp-last-client">
                  {mcpStatus?.last_client_name || "None yet"}
                </span>
              </div>
              <div className="mcp-stat-tile">
                <span className="mcp-stat-label">Last Request</span>
                <span className="mcp-stat-value tabular-nums">
                  {formatLastSeen(mcpStatus?.last_request_unix_ms)}
                </span>
              </div>
            </div>

            <dl className="cert-meta-grid mcp-endpoints-grid">
              <dt>Streamable HTTP</dt>
              <dd className="cert-copy-cell">
                <code className="mono cert-path" data-testid="mcp-control-url">
                  {controlMcpUrl}
                </code>
                <button
                  type="button"
                  className="btn-xs"
                  onClick={() => handleCopy("http-url", controlMcpUrl)}
                  data-testid="mcp-copy-http-url-btn"
                >
                  <CopyIcon size={11} />
                  <span>{copiedKey === "http-url" ? "Copied" : "Copy URL"}</span>
                </button>
              </dd>

              <dt>Runtime File</dt>
              <dd className="cert-copy-cell">
                <code className="mono cert-path" data-testid="mcp-runtime-path">
                  {runtimeFilePath}
                </code>
                <button
                  type="button"
                  className="btn-xs"
                  onClick={() => handleCopy("runtime-path", runtimeFilePath)}
                >
                  <CopyIcon size={11} />
                  <span>{copiedKey === "runtime-path" ? "Copied" : "Copy"}</span>
                </button>
              </dd>
            </dl>
          </section>

          {/* 2. 1-Click Copy MCP Config Snippets */}
          <section className="mcp-section-card" aria-label="MCP client configuration snippets">
            <div className="mcp-section-header">
              <span className="mcp-section-title">1-Click MCP Client Config</span>
              <button
                type="button"
                className="btn btn-primary btn-sm"
                onClick={() => handleCopy(`snippet-${selectedSnippet}`, snippetText)}
                data-testid="mcp-copy-snippet-btn"
              >
                {copiedKey === `snippet-${selectedSnippet}` ? (
                  <CheckIcon size={12} />
                ) : (
                  <CopyIcon size={12} />
                )}
                <span>
                  {copiedKey === `snippet-${selectedSnippet}`
                    ? `Copied ${activeSnippetMeta.label} Config`
                    : `Copy ${activeSnippetMeta.label} Config`}
                </span>
              </button>
            </div>

            <div className="mcp-snippet-tabs" role="tablist" aria-label="AI Agent MCP clients">
              {SNIPPET_TABS.map((tab) => (
                <button
                  key={tab.id}
                  type="button"
                  role="tab"
                  aria-selected={selectedSnippet === tab.id}
                  className={`rules-tab-btn ${
                    selectedSnippet === tab.id ? "rules-tab-btn-active" : ""
                  }`}
                  onClick={() => setSelectedSnippet(tab.id)}
                  data-testid={`mcp-snippet-tab-${tab.id}`}
                >
                  {tab.label}
                </button>
              ))}
            </div>

            <p className="mcp-snippet-hint">{activeSnippetMeta.hint}</p>

            <pre className="code-viewer mono mcp-snippet-code" data-testid="mcp-snippet-code">
              {snippetText}
            </pre>

            <div className="mcp-http-alt-row mono">
              <span>Streamable HTTP endpoint (requires Bearer token from runtime.json):</span>
              <code className="inline-code">{controlMcpUrl}</code>
            </div>
          </section>

          {/* 3. iOS Simulator & Android Emulator Fast-Track Card */}
          <section
            className="mcp-section-card"
            aria-label="iOS Simulator and Android Emulator fast-track setup"
            data-testid="mcp-simulators-card"
          >
            <div className="mcp-section-header">
              <div className="mcp-status-heading">
                <SmartphoneIcon size={14} className="mcp-sim-icon" />
                <span className="mcp-section-title">
                  iOS Simulator &amp; Android Emulator Fast-Track
                </span>
              </div>
              {simulatorLoading && <span className="loading-indicator">Scanning…</span>}
            </div>

            {(simActionError || simulatorError) && (
              <div className="alert-banner alert-banner-error" role="alert">
                <AlertTriangleIcon size={13} />
                <span>{simActionError ?? simulatorError}</span>
              </div>
            )}

            {simResultMessage && (
              <div
                className="alert-banner alert-banner-success"
                role="status"
                data-testid="sim-setup-result"
              >
                <CheckIcon size={13} />
                <span>{simResultMessage}</span>
              </div>
            )}

            <div className="sim-cards-grid">
              {/* iOS Simulator Card */}
              <div className="sim-platform-card" data-testid="sim-ios-card">
                <div className="sim-platform-top">
                  <span className="sim-platform-name">iOS Simulator (simctl)</span>
                  <span
                    className={`meta-chip mono ${
                      simulatorStatus?.ios_simctl_available ? "mcp-chip-live" : ""
                    }`}
                  >
                    {simulatorStatus?.ios_simctl_available
                      ? `${bootedIos.length} booted`
                      : "simctl unavailable"}
                  </span>
                </div>

                {bootedIos.length > 0 ? (
                  <ul className="sim-device-list mono">
                    {bootedIos.map((dev) => (
                      <li key={dev}>{dev}</li>
                    ))}
                  </ul>
                ) : (
                  <p className="sim-empty-desc">
                    {simulatorStatus?.ios_simctl_available
                      ? "No booted iOS Simulators detected. Boot a simulator in Xcode to trust the CA."
                      : "Xcode simctl is available on macOS hosts."}
                  </p>
                )}

                <div className="sim-actions-row">
                  <button
                    type="button"
                    className="btn btn-primary btn-sm"
                    disabled={
                      simBusyPlatform !== null ||
                      simulatorStatus?.ios_simctl_available === false
                    }
                    onClick={() => void handleSetupSimulator("ios")}
                    data-testid="sim-setup-ios-btn"
                  >
                    <ShieldCheckIcon size={12} />
                    <span>
                      {simBusyPlatform === "ios"
                        ? "Installing CA…"
                        : "Trust Root CA in iOS Simulator"}
                    </span>
                  </button>
                </div>
              </div>

              {/* Android Emulator Card */}
              <div className="sim-platform-card" data-testid="sim-android-card">
                <div className="sim-platform-top">
                  <span className="sim-platform-name">Android Emulator / ADB</span>
                  <span
                    className={`meta-chip mono ${
                      simulatorStatus?.android_adb_available ? "mcp-chip-live" : ""
                    }`}
                  >
                    {simulatorStatus?.android_adb_available
                      ? `${connectedAndroid.length} connected`
                      : "adb unavailable"}
                  </span>
                </div>

                {connectedAndroid.length > 0 ? (
                  <ul className="sim-device-list mono">
                    {connectedAndroid.map((dev) => (
                      <li key={dev}>{dev}</li>
                    ))}
                  </ul>
                ) : (
                  <p className="sim-empty-desc">
                    {simulatorStatus?.android_adb_available
                      ? "No connected Android devices or emulators detected."
                      : "Install Android Platform Tools (adb) to configure emulator proxy automatically."}
                  </p>
                )}

                <div className="sim-actions-row">
                  <button
                    type="button"
                    className="btn btn-primary btn-sm"
                    disabled={
                      simBusyPlatform !== null ||
                      simulatorStatus?.android_adb_available === false
                    }
                    onClick={() => void handleSetupSimulator("android_enable")}
                    data-testid="sim-setup-android-enable-btn"
                  >
                    <span>
                      {simBusyPlatform === "android_enable"
                        ? "Enabling…"
                        : "Enable Android ADB Proxy"}
                    </span>
                  </button>
                  <button
                    type="button"
                    className="btn btn-sm"
                    disabled={
                      simBusyPlatform !== null ||
                      simulatorStatus?.android_adb_available === false
                    }
                    onClick={() => void handleSetupSimulator("android_disable")}
                    data-testid="sim-setup-android-disable-btn"
                  >
                    <span>
                      {simBusyPlatform === "android_disable"
                        ? "Clearing…"
                        : "Clear Android Proxy"}
                    </span>
                  </button>
                </div>
              </div>
            </div>
          </section>
        </div>
      </div>
    </div>
  );
}
