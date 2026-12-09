import { memo, useEffect, useMemo, useRef, useState, type ChangeEvent } from "react";
import type {
  BreakpointsSnapshot,
  CaCertStatus,
  ClientSummary,
  DomainSummary,
  McpServerStatus,
  MobilePortalStatus,
  ProxyStatus,
  RulesSnapshot,
  SourceFilter,
} from "../types/netpane";
import {
  ActivityIcon,
  ArchiveIcon,
  ChevronDownIcon,
  ClientIcon,
  CpuIcon,
  DownloadIcon,
  GlobeIcon,
  LayersIcon,
  LockIcon,
  OctagonPauseIcon,
  QrCodeIcon,
  SendIcon,
  ShieldAlertIcon,
  ShieldCheckIcon,
  SlidersIcon,
  StarIcon,
  UploadIcon,
} from "./Icons";

const SIDEBAR_DOMAINS_PAGE_SIZE = 100;

export type ActiveWorkspace =
  | "traffic"
  | "composer"
  | "breakpoints"
  | "rules"
  | "mcp"
  | "devices"
  | "certs";

export interface SidebarProps {
  totalFlows: number;
  pinnedDomains: ReadonlySet<string>;
  pinnedFlowCount: number;
  clients: readonly ClientSummary[];
  domains: readonly DomainSummary[];
  sourceFilter: SourceFilter;
  proxyStatus: ProxyStatus;
  connected: boolean;
  activeWorkspace: ActiveWorkspace;
  caCertStatus: CaCertStatus | null;
  rulesSnapshot: RulesSnapshot | null;
  mcpStatus?: McpServerStatus | null;
  composerTabCount?: number;
  breakpointsSnapshot?: BreakpointsSnapshot | null;
  mobilePortalStatus?: MobilePortalStatus | null;
  onSelectFilter: (filter: SourceFilter) => void;
  onTogglePinDomain: (host: string) => void;
  onSelectLiveTraffic: () => void;
  onOpenComposer: () => void;
  onOpenBreakpoints: () => void;
  onOpenSslRules: () => void;
  onOpenMcpModal: () => void;
  onOpenDevicesEnvModal: () => void;
  onOpenCertWizard: () => void;
  onExportHar?: () => Promise<void>;
  onImportHarFile?: (file: File) => Promise<void>;
  onExportSession?: () => Promise<void>;
  onImportSessionFile?: (file: File) => Promise<void>;
}

function extractPortLabel(listenAddr: string): string {
  const idx = listenAddr.lastIndexOf(":");
  if (idx >= 0 && idx < listenAddr.length - 1) {
    return listenAddr.slice(idx);
  }
  return listenAddr;
}

function compareAscii(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

export const Sidebar = memo(function Sidebar({
  totalFlows,
  pinnedDomains,
  pinnedFlowCount,
  clients,
  domains,
  sourceFilter,
  proxyStatus,
  connected,
  activeWorkspace,
  caCertStatus,
  rulesSnapshot,
  mcpStatus = null,
  composerTabCount = 0,
  breakpointsSnapshot = null,
  mobilePortalStatus = null,
  onSelectFilter,
  onTogglePinDomain,
  onSelectLiveTraffic,
  onOpenComposer,
  onOpenBreakpoints,
  onOpenSslRules,
  onOpenMcpModal,
  onOpenDevicesEnvModal,
  onOpenCertWizard,
  onExportHar,
  onImportHarFile,
  onExportSession,
  onImportSessionFile,
}: SidebarProps) {
  const [domainVisibleLimit, setDomainVisibleLimit] = useState(SIDEBAR_DOMAINS_PAGE_SIZE);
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
    const handleKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        setHarMenuOpen(false);
      }
    };
    window.addEventListener("mousedown", handleOutside);
    window.addEventListener("keydown", handleKey);
    return () => {
      window.removeEventListener("mousedown", handleOutside);
      window.removeEventListener("keydown", handleKey);
    };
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

  const domainMap = useMemo(() => {
    const map = new Map<string, DomainSummary>();
    for (const d of domains) {
      map.set(d.host, d);
    }
    return map;
  }, [domains]);

  const pinnedList = useMemo(
    () => Array.from(pinnedDomains).sort(compareAscii),
    [pinnedDomains],
  );

  const visibleDomains = useMemo(
    () => (domains.length > domainVisibleLimit ? domains.slice(0, domainVisibleLimit) : domains),
    [domains, domainVisibleLimit],
  );
  const hiddenDomainCount = Math.max(0, domains.length - visibleDomains.length);

  const isPaused = proxyStatus.capture_paused;
  const statusDotClass = !connected
    ? "status-dot status-dot-offline"
    : isPaused
      ? "status-dot status-dot-paused"
      : "status-dot status-dot-live";

  const caTrusted = caCertStatus?.trusted_in_os === true;
  const unknownCaCount = caCertStatus?.unknown_ca_hosts.length ?? 0;
  const sslEnabled = rulesSnapshot?.ssl_proxying_enabled === true;
  const sslRuleCount = rulesSnapshot?.rules.length ?? 0;
  const mcpConnected =
    (mcpStatus?.total_mcp_requests ?? 0) > 0 || Boolean(mcpStatus?.last_client_name);
  const mcpMockCount = mcpStatus?.active_mcp_mock_count ?? 0;
  const pausedBreakpointCount = breakpointsSnapshot?.paused.length ?? 0;
  const breakpointsArmed = breakpointsSnapshot?.breakpoints_enabled ?? true;
  const mobileLanActive = mobilePortalStatus?.allow_remote_clients === true;

  return (
    <aside className="pane sidebar-pane sidebar-e1" aria-label="Sources">
      <div className="sidebar-brand">
        <div className="sidebar-brand-left">
          <span className="sidebar-brand-stamp" aria-hidden="true">
            NP
          </span>
          <span className="sidebar-brand-title">Netpane</span>
        </div>
        <span
          className="sidebar-port-pill mono tabular-nums"
          title={`Proxy listening on ${proxyStatus.proxy_ipv4}`}
        >
          <span className={statusDotClass} aria-hidden="true" />
          <span>{extractPortLabel(proxyStatus.proxy_ipv4)}</span>
        </span>
      </div>

      <nav className="sidebar-workspaces" aria-label="Workspaces">
        <div className="sidebar-section-heading">Workspaces</div>

        <button
          type="button"
          className={`sidebar-ws-btn ${activeWorkspace === "traffic" ? "sidebar-ws-btn-active" : ""}`}
          onClick={onSelectLiveTraffic}
          aria-current={activeWorkspace === "traffic" ? "page" : undefined}
          data-testid="nav-workspace-traffic"
        >
          <ActivityIcon size={14} className="sidebar-ws-icon" />
          <span className="sidebar-ws-label">Live Traffic</span>
          <span className="sidebar-ws-count mono tabular-nums">{totalFlows.toLocaleString()}</span>
        </button>

        <button
          type="button"
          className={`sidebar-ws-btn btn-composer-pill ${
            composerTabCount > 0 ? "btn-composer-active" : ""
          } ${activeWorkspace === "composer" ? "sidebar-ws-btn-active" : ""}`}
          onClick={onOpenComposer}
          aria-current={activeWorkspace === "composer" ? "page" : undefined}
          title="Open Postman-style multi-tab Request Composer / API Tester"
          data-testid="toolbar-composer-btn"
        >
          <SendIcon size={14} className="sidebar-ws-icon" />
          <span className="sidebar-ws-label">
            {composerTabCount > 0 ? `Composer (${composerTabCount})` : "Composer"}
          </span>
        </button>

        <button
          type="button"
          className={`sidebar-ws-btn btn-breakpoints-pill ${
            pausedBreakpointCount > 0
              ? "btn-breakpoints-paused"
              : breakpointsArmed
                ? "btn-breakpoints-armed"
                : ""
          } ${activeWorkspace === "breakpoints" ? "sidebar-ws-btn-active" : ""}`}
          onClick={onOpenBreakpoints}
          aria-current={activeWorkspace === "breakpoints" ? "page" : undefined}
          title={
            pausedBreakpointCount > 0
              ? `${pausedBreakpointCount} paused flow(s) waiting for mid-flight resolution`
              : breakpointsArmed
                ? "Open Live Breakpoint Interceptor Queue (Breakpoints Armed)"
                : "Open Live Breakpoint Interceptor Queue (Breakpoints Disarmed)"
          }
          data-testid="toolbar-breakpoints-btn"
        >
          <span
            className={`bp-pill-dot ${
              pausedBreakpointCount > 0
                ? "bp-pill-dot-paused"
                : breakpointsArmed
                  ? "bp-pill-dot-armed"
                  : "bp-pill-dot-off"
            }`}
            aria-hidden="true"
          />
          <OctagonPauseIcon size={14} className="sidebar-ws-icon" />
          <span className="sidebar-ws-label">
            {pausedBreakpointCount > 0
              ? `Breakpoints (${pausedBreakpointCount} Paused)`
              : "Breakpoints"}
          </span>
        </button>

        <button
          type="button"
          className={`sidebar-ws-btn btn-ssl-rules ${sslEnabled ? "btn-ssl-rules-active" : ""} ${
            activeWorkspace === "rules" ? "sidebar-ws-btn-active" : ""
          }`}
          onClick={onOpenSslRules}
          aria-current={activeWorkspace === "rules" ? "page" : undefined}
          title={
            sslEnabled
              ? "Manage Map Local, Map Remote, Block/Allow, DNS Spoof, Scripting (JS), and SSL Proxying rules (SSL enabled)"
              : "Manage Map Local, Map Remote, Block/Allow, DNS Spoof, Scripting (JS), and SSL Proxying rules (SSL disabled)"
          }
          data-testid="toolbar-ssl-rules-btn"
        >
          <span
            className={`ssl-status-dot ${sslEnabled ? "ssl-status-dot-on" : "ssl-status-dot-off"}`}
            aria-hidden="true"
          />
          <SlidersIcon size={14} className="sidebar-ws-icon" />
          <span className="sidebar-ws-label">Traffic &amp; SSL Rules ({sslRuleCount})</span>
        </button>

        <button
          type="button"
          className={`sidebar-ws-btn btn-mcp-pill ${mcpConnected ? "btn-mcp-connected" : ""} ${
            activeWorkspace === "mcp" ? "sidebar-ws-btn-active" : ""
          }`}
          onClick={onOpenMcpModal}
          aria-current={activeWorkspace === "mcp" ? "page" : undefined}
          title={
            mcpConnected
              ? `Local MCP active (${mcpStatus?.last_client_name ?? "AI Agent"} · ${mcpStatus?.total_mcp_requests ?? 0} calls)`
              : "Configure Local MCP server for AI agents and iOS/Android simulators"
          }
          data-testid="toolbar-mcp-btn"
        >
          <span
            className={`mcp-pill-dot ${mcpConnected ? "mcp-pill-dot-live" : "mcp-pill-dot-idle"}`}
            data-testid="toolbar-mcp-dot"
            aria-hidden="true"
          />
          <CpuIcon size={14} className="sidebar-ws-icon" />
          <span className="sidebar-ws-label">Local MCP</span>
          {mcpMockCount > 0 && (
            <span
              className="mcp-mock-badge mono tabular-nums"
              data-testid="toolbar-mcp-mock-badge"
              title={`${mcpMockCount} active [MCP] mock rule(s)`}
            >
              {mcpMockCount}
            </span>
          )}
        </button>

        <button
          type="button"
          className={`sidebar-ws-btn btn-devices-pill ${
            mobileLanActive ? "btn-devices-lan-on" : ""
          } ${activeWorkspace === "devices" ? "sidebar-ws-btn-active" : ""}`}
          onClick={onOpenDevicesEnvModal}
          aria-current={activeWorkspace === "devices" ? "page" : undefined}
          title={
            mobileLanActive
              ? `Mobile LAN QR portal active (${mobilePortalStatus?.lan_listen_addr ?? "0.0.0.0:9090"})`
              : "Configure Physical Mobile QR Portal & Terminal/WSL2 environment variables"
          }
          data-testid="toolbar-devices-env-btn"
        >
          {mobileLanActive && (
            <span className="ssl-status-dot ssl-status-dot-on" aria-hidden="true" />
          )}
          <QrCodeIcon size={14} className="sidebar-ws-icon" />
          <span className="sidebar-ws-label">Devices &amp; Terminal</span>
        </button>

        <button
          type="button"
          className={`sidebar-ws-btn btn-ca-pill ${
            caTrusted ? "btn-ca-trusted" : "btn-ca-untrusted"
          } ${activeWorkspace === "certs" ? "sidebar-ws-btn-active" : ""}`}
          onClick={onOpenCertWizard}
          aria-current={activeWorkspace === "certs" ? "page" : undefined}
          title={
            caTrusted
              ? "Netpane Root CA is trusted in OS certificate store"
              : "Install and trust Netpane Root CA for HTTPS decryption"
          }
          data-testid="toolbar-ca-pill"
        >
          {caTrusted ? (
            <ShieldCheckIcon size={14} className="sidebar-ws-icon" />
          ) : (
            <ShieldAlertIcon size={14} className="sidebar-ws-icon" />
          )}
          <span className="sidebar-ws-label">{caTrusted ? "CA Trusted" : "Trust Root CA"}</span>
          {unknownCaCount > 0 && (
            <span
              className="toolbar-alert-badge mono tabular-nums"
              title={`${unknownCaCount} host(s) rejected TLS handshake (unknown_ca)`}
              data-testid="toolbar-unknown-ca-badge"
            >
              {unknownCaCount}
            </span>
          )}
        </button>
      </nav>

      <div className="sidebar-divider" aria-hidden="true" />

      <div className="sidebar-scroll">
        <div className="source-section">
          <div className="source-section-title">Sources &amp; Pinned Domains</div>
          <button
            type="button"
            className={`source-row ${sourceFilter.kind === "all" ? "source-row-active" : ""}`}
            onClick={() => onSelectFilter({ kind: "all" })}
          >
            <span className="source-row-main">
              <LayersIcon size={13} className="source-icon" />
              <span className="source-label">All Traffic</span>
            </span>
            <span className="count-pill tabular-nums">{totalFlows.toLocaleString()}</span>
          </button>

          <button
            type="button"
            className={`source-row ${sourceFilter.kind === "pinned" ? "source-row-active" : ""}`}
            onClick={() => onSelectFilter({ kind: "pinned" })}
          >
            <span className="source-row-main">
              <StarIcon size={12} filled className="source-icon star-filled" />
              <span className="source-label">All Pinned</span>
            </span>
            <span className="count-pill tabular-nums">{pinnedFlowCount.toLocaleString()}</span>
          </button>

          {pinnedList.length === 0 ? (
            <div className="source-empty">Star any domain to pin it here</div>
          ) : (
            pinnedList.map((host) => {
              const info = domainMap.get(host);
              const isSelected = sourceFilter.kind === "domain" && sourceFilter.host === host;
              return (
                <div
                  key={`pinned-${host}`}
                  className={`source-row-wrap ${isSelected ? "source-row-active" : ""}`}
                >
                  <button
                    type="button"
                    className="source-row-btn"
                    onClick={() => onSelectFilter({ kind: "domain", host })}
                    title={host}
                  >
                    {info?.isSecure ? (
                      <LockIcon size={12} className="source-icon icon-secure" />
                    ) : (
                      <GlobeIcon size={12} className="source-icon icon-plain" />
                    )}
                    <span className="source-label">{host}</span>
                  </button>
                  <button
                    type="button"
                    className="pin-btn pin-btn-active"
                    onClick={(e) => {
                      e.stopPropagation();
                      onTogglePinDomain(host);
                    }}
                    aria-label={`Unpin ${host}`}
                    title={`Unpin ${host}`}
                  >
                    <StarIcon size={12} filled />
                  </button>
                  <span className="count-pill tabular-nums">
                    {(info?.count ?? 0).toLocaleString()}
                  </span>
                </div>
              );
            })
          )}
        </div>

        <div className="source-section">
          <div className="source-section-title">Clients ({clients.length})</div>
          {clients.length === 0 ? (
            <div className="source-empty">No clients connected yet</div>
          ) : (
            clients.map((client) => {
              const isSelected =
                sourceFilter.kind === "client" && sourceFilter.clientIp === client.clientIp;
              return (
                <button
                  key={client.clientIp}
                  type="button"
                  className={`source-row ${isSelected ? "source-row-active" : ""}`}
                  onClick={() => onSelectFilter({ kind: "client", clientIp: client.clientIp })}
                  title={client.clientIp}
                >
                  <span className="source-row-main">
                    <ClientIcon size={12} className="source-icon" />
                    <span className="source-label mono">{client.clientIp}</span>
                  </span>
                  <span className="count-pill tabular-nums">{client.count.toLocaleString()}</span>
                </button>
              );
            })
          )}
        </div>

        <div className="source-section">
          <div className="source-section-title">Domains ({domains.length})</div>
          {domains.length === 0 ? (
            <div className="source-empty">No captured domains yet</div>
          ) : (
            <>
              {visibleDomains.map((domain) => {
                const isPinned = pinnedDomains.has(domain.host);
                const isSelected =
                  sourceFilter.kind === "domain" && sourceFilter.host === domain.host;
                return (
                  <div
                    key={domain.host}
                    className={`source-row-wrap ${isSelected ? "source-row-active" : ""}`}
                  >
                    <button
                      type="button"
                      className="source-row-btn"
                      onClick={() => onSelectFilter({ kind: "domain", host: domain.host })}
                      title={domain.host}
                    >
                      {domain.isSecure ? (
                        <LockIcon size={12} className="source-icon icon-secure" />
                      ) : (
                        <GlobeIcon size={12} className="source-icon icon-plain" />
                      )}
                      <span className="source-label">{domain.host}</span>
                    </button>
                    <button
                      type="button"
                      className={`pin-btn ${isPinned ? "pin-btn-active" : ""}`}
                      onClick={(e) => {
                        e.stopPropagation();
                        onTogglePinDomain(domain.host);
                      }}
                      aria-label={isPinned ? `Unpin ${domain.host}` : `Pin ${domain.host}`}
                      title={isPinned ? `Unpin ${domain.host}` : `Pin ${domain.host}`}
                    >
                      <StarIcon size={12} filled={isPinned} />
                    </button>
                    <span className="count-pill tabular-nums">{domain.count.toLocaleString()}</span>
                  </div>
                );
              })}
              {hiddenDomainCount > 0 && (
                <button
                  type="button"
                  className="sidebar-show-more-btn"
                  onClick={() =>
                    setDomainVisibleLimit((prev) => prev + SIDEBAR_DOMAINS_PAGE_SIZE)
                  }
                >
                  Show {Math.min(hiddenDomainCount, SIDEBAR_DOMAINS_PAGE_SIZE)} more domains (
                  {hiddenDomainCount.toLocaleString()} hidden)
                </button>
              )}
            </>
          )}
        </div>
      </div>

      {hasHarSessionActions && (
        <div className="sidebar-footer" ref={harMenuRef} data-testid="sidebar-footer">
          <button
            type="button"
            className={`sidebar-ws-btn sidebar-footer-btn ${harMenuOpen ? "sidebar-ws-btn-active" : ""}`}
            onClick={() => setHarMenuOpen((prev) => !prev)}
            aria-haspopup="menu"
            aria-expanded={harMenuOpen}
            aria-label="HAR / Session"
            data-testid="sidebar-har-session-btn"
            title="Export/Import HAR 1.2 captures and save/open .netpane session archives"
          >
            <ArchiveIcon size={14} className="sidebar-ws-icon" />
            <span className="sidebar-ws-label">HAR / Session</span>
            <ChevronDownIcon size={11} className="sidebar-footer-chevron" />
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
              className="dropdown-menu sidebar-footer-menu"
              role="menu"
              aria-label="HAR and Session actions"
              data-testid="sidebar-har-session-menu"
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
    </aside>
  );
});
