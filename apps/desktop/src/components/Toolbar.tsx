import { useEffect, useRef, useState, type ChangeEvent } from "react";
import type { ProxyStatus, SystemProxyStatus, ThrottleProfile } from "../types/netpane";
import { formatBytes } from "../utils/format";
import {
  formatThrottleProfileSummary,
  formatThrottleToolbarLabel,
  isThrottleActive,
} from "../utils/throttlePresets";
import {
  AlertTriangleIcon,
  ArchiveIcon,
  ArrowDownToLineIcon,
  ChevronDownIcon,
  DownloadIcon,
  GaugeIcon,
  PanelBottomIcon,
  PanelLeftIcon,
  PanelRightIcon,
  PauseIcon,
  PowerIcon,
  RecordDotIcon,
  ShieldCheckIcon,
  TrashIcon,
  UploadIcon,
} from "./Icons";

export type InspectorDock = "right" | "bottom";

export interface ToolbarProps {
  proxyStatus: ProxyStatus;
  connected: boolean;
  ipcMode: "tauri" | "memory";
  totalFlows: number;
  visibleFlows: number;
  totalBytes: number;
  autoScroll: boolean;
  dock: InspectorDock;
  sidebarCollapsed: boolean;
  systemProxyStatus: SystemProxyStatus | null;
  systemProxyLoading: boolean;
  systemProxyError: string | null;
  throttleProfile?: ThrottleProfile | null;
  onToggleSidebar: () => void;
  onTogglePause: () => void;
  onClear: () => void;
  onToggleAutoScroll: () => void;
  onToggleDock: () => void;
  onToggleSystemProxy: () => void;
  onOpenThrottleModal?: () => void;
  onExportHar?: () => Promise<void>;
  onImportHarFile?: (file: File) => Promise<void>;
  onExportSession?: () => Promise<void>;
  onImportSessionFile?: (file: File) => Promise<void>;
}

export function Toolbar({
  proxyStatus,
  connected,
  ipcMode,
  totalFlows,
  visibleFlows,
  totalBytes,
  autoScroll,
  dock,
  sidebarCollapsed,
  systemProxyStatus,
  systemProxyLoading,
  systemProxyError,
  throttleProfile = null,
  onToggleSidebar,
  onTogglePause,
  onClear,
  onToggleAutoScroll,
  onToggleDock,
  onToggleSystemProxy,
  onOpenThrottleModal,
  onExportHar,
  onImportHarFile,
  onExportSession,
  onImportSessionFile,
}: ToolbarProps) {
  const [harMenuOpen, setHarMenuOpen] = useState(false);
  const harMenuRef = useRef<HTMLDivElement | null>(null);
  const harFileInputRef = useRef<HTMLInputElement | null>(null);
  const sessionFileInputRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    if (!harMenuOpen) return;
    const handleOutside = (e: MouseEvent) => {
      if (harMenuRef.current && e.target instanceof Node && !harMenuRef.current.contains(e.target)) {
        setHarMenuOpen(false);
      }
    };
    window.addEventListener("mousedown", handleOutside);
    return () => window.removeEventListener("mousedown", handleOutside);
  }, [harMenuOpen]);

  const handleHarFileChange = (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = "";
    if (file && onImportHarFile) {
      void onImportHarFile(file);
    }
  };

  const handleSessionFileChange = (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = "";
    if (file && onImportSessionFile) {
      void onImportSessionFile(file);
    }
  };

  const hasHarSessionActions = Boolean(
    onExportHar || onImportHarFile || onExportSession || onImportSessionFile,
  );
  const isPaused = proxyStatus.capture_paused;
  const statusDotClass = !connected
    ? "status-dot status-dot-offline"
    : isPaused
      ? "status-dot status-dot-paused"
      : "status-dot status-dot-live";

  const isFiltered = visibleFlows !== totalFlows;
  const throttleActive = isThrottleActive(throttleProfile);
  const throttleOffline = throttleActive && throttleProfile?.preset === "offline";
  const throttleLabel = formatThrottleToolbarLabel(throttleProfile);

  const sysProxyEnabled = systemProxyStatus?.enabled === true;
  const chainedUpstream = systemProxyStatus?.chained_upstream ?? null;
  const watchdogActive = systemProxyStatus?.watchdog_active === true;

  const sysProxyTooltipParts: string[] = [];
  if (sysProxyEnabled) {
    sysProxyTooltipParts.push(
      watchdogActive
        ? "Crash-safe watchdog active — OS system proxy auto-restores immediately on exit or crash."
        : "OS system proxy is enabled.",
    );
    if (chainedUpstream) {
      sysProxyTooltipParts.push(
        `Chaining outbound traffic through upstream proxy ${chainedUpstream.host}:${chainedUpstream.port}.`,
      );
    }
  } else {
    sysProxyTooltipParts.push(
      "Enable OS system proxy with crash-safe watchdog rollback so desktop apps route through Netpane.",
    );
  }
  if (systemProxyStatus?.backend_kind) {
    sysProxyTooltipParts.push(`Backend: ${systemProxyStatus.backend_kind}`);
  }
  if (systemProxyStatus?.detail) {
    sysProxyTooltipParts.push(systemProxyStatus.detail);
  }
  if (systemProxyError) {
    sysProxyTooltipParts.push(`Error: ${systemProxyError}`);
  }
  const sysProxyTooltip = sysProxyTooltipParts.join(" · ");

  return (
    <header className="toolbar" role="banner" data-testid="inset-toolbar">
      <div className="toolbar-group toolbar-left-group">
        <button
          type="button"
          className={`btn btn-sidebar-toggle ${sidebarCollapsed ? "" : "btn-active-subtle"}`}
          onClick={onToggleSidebar}
          aria-expanded={!sidebarCollapsed}
          aria-label={sidebarCollapsed ? "Expand sidebar" : "Collapse sidebar"}
          title={sidebarCollapsed ? "Expand navigation sidebar" : "Collapse navigation sidebar"}
          data-testid="toolbar-sidebar-toggle-btn"
        >
          <PanelLeftIcon size={14} />
        </button>

        <h1 className="toolbar-title">Live Traffic</h1>

        <div
          className="status-endpoint-pill"
          title={`Proxy listener (${ipcMode === "tauri" ? "Tauri IPC" : "Preview Memory Adapter"})`}
        >
          <span className={statusDotClass} aria-hidden="true" />
          <span className="mono tabular-nums">{proxyStatus.proxy_ipv4}</span>
          {proxyStatus.proxy_ipv6 && (
            <>
              <span className="pill-divider">·</span>
              <span className="mono tabular-nums">{proxyStatus.proxy_ipv6}</span>
            </>
          )}
        </div>

        <div className="metrics-pill" aria-label="Traffic metrics">
          <span className="mono tabular-nums">
            {isFiltered
              ? `${visibleFlows.toLocaleString()} / ${totalFlows.toLocaleString()}`
              : totalFlows.toLocaleString()}{" "}
            {totalFlows === 1 ? "flow" : "flows"}
          </span>
          <span className="pill-divider">·</span>
          <span className="mono tabular-nums">{formatBytes(totalBytes)}</span>
        </div>
      </div>

      <div className="toolbar-group toolbar-controls-group">
        <button
          type="button"
          className={`btn btn-sysproxy ${
            sysProxyEnabled ? "btn-sysproxy-on" : "btn-sysproxy-off"
          } ${systemProxyError ? "btn-sysproxy-error" : ""}`}
          onClick={onToggleSystemProxy}
          disabled={systemProxyLoading}
          aria-pressed={sysProxyEnabled}
          aria-busy={systemProxyLoading}
          title={sysProxyTooltip}
          data-testid="toolbar-system-proxy-pill"
        >
          {sysProxyEnabled ? (
            <ShieldCheckIcon size={13} className="sysproxy-shield-icon" aria-hidden="true" />
          ) : (
            <PowerIcon size={13} aria-hidden="true" />
          )}
          <span>
            {systemProxyLoading
              ? sysProxyEnabled
                ? "System Proxy: Disabling…"
                : "System Proxy: Enabling…"
              : sysProxyEnabled
                ? "System Proxy: ON"
                : "System Proxy: OFF"}
          </span>
          {sysProxyEnabled && chainedUpstream && (
            <span
              className="sysproxy-chained-badge mono"
              data-testid="toolbar-chained-upstream-badge"
              title={`Chained through corporate upstream proxy ${chainedUpstream.host}:${chainedUpstream.port}`}
            >
              Chained → {chainedUpstream.host}:{chainedUpstream.port}
            </span>
          )}
          {systemProxyError && (
            <span
              className="sysproxy-err-badge"
              data-testid="toolbar-system-proxy-error"
              title={systemProxyError}
            >
              <AlertTriangleIcon size={12} />
            </span>
          )}
        </button>

        {onOpenThrottleModal && (
          <button
            type="button"
            className={`btn btn-throttle-pill ${
              throttleOffline
                ? "btn-throttle-offline"
                : throttleActive
                  ? "btn-throttle-active"
                  : ""
            }`}
            onClick={onOpenThrottleModal}
            title={
              throttleActive && throttleProfile
                ? `Active network condition: ${formatThrottleProfileSummary(throttleProfile)}`
                : "Configure global Network Conditions & Throttling (3G, 4G, Satellite, Offline, Custom)"
            }
            data-testid="toolbar-throttle-btn"
          >
            <span
              className={`throttle-pill-dot ${
                throttleOffline
                  ? "throttle-pill-dot-offline"
                  : throttleActive
                    ? "throttle-pill-dot-active"
                    : "throttle-pill-dot-off"
              }`}
              aria-hidden="true"
            />
            <GaugeIcon size={13} />
            <span>{throttleLabel}</span>
          </button>
        )}

        {hasHarSessionActions && (
          <div className="dropdown-anchor" ref={harMenuRef}>
            <button
              type="button"
              className={`btn ${harMenuOpen ? "btn-active" : ""}`}
              onClick={() => setHarMenuOpen((prev) => !prev)}
              aria-haspopup="menu"
              aria-expanded={harMenuOpen}
              aria-label="HAR / Session"
              data-testid="toolbar-har-session-btn"
              title="Export/Import HAR 1.2 captures and save/open .netpane session archives"
            >
              <ArchiveIcon size={13} />
              <span className="toolbar-har-label">HAR / Session</span>
              <ChevronDownIcon size={11} />
            </button>

            <input
              ref={harFileInputRef}
              type="file"
              accept=".har,.json,application/json"
              className="sr-only-file-input"
              onChange={handleHarFileChange}
              data-testid="har-file-input"
              aria-label="Import HAR 1.2 file"
            />
            <input
              ref={sessionFileInputRef}
              type="file"
              accept=".netpane"
              className="sr-only-file-input"
              onChange={handleSessionFileChange}
              data-testid="session-file-input"
              aria-label="Open Netpane session file"
            />

            {harMenuOpen && (
              <div
                className="dropdown-menu toolbar-dropdown-menu"
                role="menu"
                aria-label="HAR and Session actions"
                data-testid="toolbar-har-session-menu"
              >
                {onExportHar && (
                  <button
                    type="button"
                    role="menuitem"
                    className="dropdown-menu-item"
                    onClick={() => {
                      setHarMenuOpen(false);
                      void onExportHar();
                    }}
                    data-testid="menu-export-har-btn"
                  >
                    <DownloadIcon size={13} />
                    <span>Export HAR 1.2 (.har)</span>
                  </button>
                )}
                {onImportHarFile && (
                  <button
                    type="button"
                    role="menuitem"
                    className="dropdown-menu-item"
                    onClick={() => {
                      setHarMenuOpen(false);
                      harFileInputRef.current?.click();
                    }}
                    data-testid="menu-import-har-btn"
                  >
                    <UploadIcon size={13} />
                    <span>Import HAR 1.2…</span>
                  </button>
                )}
                <div className="dropdown-menu-divider" role="separator" />
                {onExportSession && (
                  <button
                    type="button"
                    role="menuitem"
                    className="dropdown-menu-item"
                    onClick={() => {
                      setHarMenuOpen(false);
                      void onExportSession();
                    }}
                    data-testid="menu-export-session-btn"
                  >
                    <ArchiveIcon size={13} />
                    <span>Save Project (.netpane)</span>
                  </button>
                )}
                {onImportSessionFile && (
                  <button
                    type="button"
                    role="menuitem"
                    className="dropdown-menu-item"
                    onClick={() => {
                      setHarMenuOpen(false);
                      sessionFileInputRef.current?.click();
                    }}
                    data-testid="menu-import-session-btn"
                  >
                    <UploadIcon size={13} />
                    <span>Open Project (.netpane)…</span>
                  </button>
                )}
              </div>
            )}
          </div>
        )}

        <button
          type="button"
          className={`btn btn-icon-label toolbar-tail-btn ${autoScroll ? "btn-active" : ""}`}
          onClick={onToggleAutoScroll}
          aria-pressed={autoScroll}
          title="Auto-scroll tail to latest flows"
          data-testid="toolbar-tail-btn"
        >
          <ArrowDownToLineIcon size={13} />
          <span className="toolbar-btn-label">Tail</span>
        </button>

        <button
          type="button"
          className="btn btn-icon-label toolbar-dock-btn"
          onClick={onToggleDock}
          aria-label={dock === "right" ? "Dock inspector to bottom" : "Dock inspector to right"}
          title={
            dock === "right"
              ? "Inspector docked Right — click to switch to Bottom split"
              : "Inspector docked Bottom — click to switch to Right split"
          }
          data-testid="toolbar-dock-btn"
          data-dock={dock}
        >
          {dock === "right" ? <PanelBottomIcon size={13} /> : <PanelRightIcon size={13} />}
          <span className="toolbar-btn-label">{dock === "right" ? "Right" : "Bottom"}</span>
        </button>

        <button
          type="button"
          className="btn"
          onClick={onClear}
          title="Clear captured flows (Ctrl+K / Cmd+K)"
          data-testid="toolbar-clear-btn"
        >
          <TrashIcon size={13} />
          <span>Clear</span>
        </button>

        <button
          type="button"
          className={`btn btn-primary-cta btn-record ${
            isPaused ? "btn-record-paused" : "btn-record-active"
          }`}
          onClick={onTogglePause}
          aria-pressed={!isPaused}
          title="Toggle capture recording (Space)"
          data-testid="toolbar-record-btn"
        >
          {isPaused ? <PauseIcon size={12} /> : <RecordDotIcon size={10} />}
          <span>{isPaused ? "Paused" : "Recording"}</span>
        </button>
      </div>
    </header>
  );
}
