import { useEffect, useState } from "react";
import type { MobilePortalStatus, TerminalEnvBundle } from "../types/netpane";
import {
  AlertTriangleIcon,
  CheckIcon,
  CloseIcon,
  CopyIcon,
  QrCodeIcon,
  RefreshIcon,
  ShieldCheckIcon,
  SmartphoneIcon,
  TerminalIcon,
} from "./Icons";

export type DevicesEnvTab = "mobile" | "terminal";
export type TerminalShellKey = "powershell" | "cmd" | "bash_zsh" | "wsl";

export interface DevicesAndEnvModalProps {
  open: boolean;
  mobilePortalStatus: MobilePortalStatus | null;
  mobilePortalLoading: boolean;
  mobilePortalError: string | null;
  terminalEnvBundle: TerminalEnvBundle | null;
  terminalEnvLoading: boolean;
  terminalEnvError: string | null;
  onClose: () => void;
  onRefreshMobilePortal: () => Promise<MobilePortalStatus | null>;
  onSetMobileAllowRemote: (allowRemoteClients: boolean) => Promise<MobilePortalStatus | null>;
  onRefreshTerminalEnv: () => Promise<TerminalEnvBundle | null>;
}

const SHELL_TABS: readonly { id: TerminalShellKey; label: string; hint: string }[] = [
  {
    id: "powershell",
    label: "PowerShell",
    hint: "Run in Windows PowerShell or pwsh to route curl, Python, Node.js, and Cargo through Netpane.",
  },
  {
    id: "cmd",
    label: "CMD",
    hint: "Run in Windows Command Prompt (cmd.exe) to set proxy and Root CA environment variables.",
  },
  {
    id: "bash_zsh",
    label: "Bash / Zsh",
    hint: "Run in macOS Terminal, Git Bash, or Linux shells to trust the local Netpane Root CA.",
  },
  {
    id: "wsl",
    label: "WSL2",
    hint: "Auto-detects the Windows host gateway IP from WSL2 (enable LAN access if using mirrored/NAT networking).",
  },
];

function copyText(text: string): void {
  if (typeof navigator !== "undefined" && navigator.clipboard?.writeText) {
    void navigator.clipboard.writeText(text).catch(() => {});
  }
}

export function DevicesAndEnvModal({
  open,
  mobilePortalStatus,
  mobilePortalLoading,
  mobilePortalError,
  terminalEnvBundle,
  terminalEnvLoading,
  terminalEnvError,
  onClose,
  onRefreshMobilePortal,
  onSetMobileAllowRemote,
  onRefreshTerminalEnv,
}: DevicesAndEnvModalProps) {
  const [activeTab, setActiveTab] = useState<DevicesEnvTab>("mobile");
  const [selectedShell, setSelectedShell] = useState<TerminalShellKey>("powershell");
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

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

  if (!open) {
    return null;
  }

  const handleCopy = (key: string, text: string) => {
    copyText(text);
    setCopiedKey(key);
    window.setTimeout(() => {
      setCopiedKey((curr) => (curr === key ? null : curr));
    }, 1500);
  };

  const allowRemote = mobilePortalStatus?.allow_remote_clients === true;
  const lanIps = mobilePortalStatus?.lan_ip_candidates ?? [];
  const primaryLanIp = lanIps[0] ?? "192.168.1.x";
  const mobilePort = mobilePortalStatus?.proxy_port_for_mobile ?? 9090;
  const portalUrl = mobilePortalStatus?.portal_url ?? "http://proxy.netpane/ssl";
  const qrSvg = mobilePortalStatus?.qr_svg ?? "";
  const qrDataUri = qrSvg ? `data:image/svg+xml;utf8,${encodeURIComponent(qrSvg)}` : null;

  const activeShellMeta = SHELL_TABS.find((t) => t.id === selectedShell) ?? SHELL_TABS[0];
  const shellSnippet = terminalEnvBundle ? terminalEnvBundle[selectedShell] : "";

  return (
    <div
      className="modal-backdrop"
      role="presentation"
      onClick={onClose}
      data-testid="devices-env-backdrop"
    >
      <div
        className="modal-dialog devices-env-dialog"
        role="dialog"
        aria-modal="true"
        aria-labelledby="devices-env-title"
        data-testid="devices-env-modal"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="modal-header">
          <div className="modal-title-group">
            <QrCodeIcon size={17} className="devices-header-icon" />
            <div>
              <h2 id="devices-env-title" className="modal-title">
                Mobile Devices &amp; Terminal / WSL2 Setup
              </h2>
              <p className="modal-subtitle">
                Connect physical iOS/Android devices via opt-in LAN QR portal, or copy shell CA
                environment hooks.
              </p>
            </div>
          </div>

          <div className="mcp-header-actions">
            <button
              type="button"
              className="btn-xs"
              disabled={mobilePortalLoading || terminalEnvLoading}
              onClick={() => {
                void onRefreshMobilePortal();
                void onRefreshTerminalEnv();
              }}
              aria-label="Refresh devices and terminal status"
            >
              <RefreshIcon size={11} />
              <span>Refresh</span>
            </button>
            <button
              type="button"
              className="btn-icon-close"
              onClick={onClose}
              aria-label="Close Devices and Terminal modal"
              data-testid="devices-env-close-btn"
            >
              <CloseIcon size={12} />
            </button>
          </div>
        </div>

        <div className="devices-tab-bar" role="tablist" aria-label="Device and environment tabs">
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === "mobile"}
            className={`tab-btn ${activeTab === "mobile" ? "tab-btn-active" : ""}`}
            onClick={() => setActiveTab("mobile")}
            data-testid="devices-tab-mobile"
          >
            <SmartphoneIcon size={12} />
            <span>Physical Mobile Devices (LAN QR)</span>
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === "terminal"}
            className={`tab-btn ${activeTab === "terminal" ? "tab-btn-active" : ""}`}
            onClick={() => setActiveTab("terminal")}
            data-testid="devices-tab-terminal"
          >
            <TerminalIcon size={12} />
            <span>Terminal &amp; WSL2 Env</span>
          </button>
        </div>

        <div className="modal-body devices-modal-body">
          {activeTab === "mobile" && (
            <div className="devices-mobile-pane" data-testid="devices-mobile-pane">
              {mobilePortalError && (
                <div className="alert-banner alert-banner-error" role="alert">
                  <AlertTriangleIcon size={13} />
                  <span>{mobilePortalError}</span>
                </div>
              )}

              <section className="mcp-section-card">
                <label className="setting-toggle-row">
                  <div className="setting-toggle-copy">
                    <span className="setting-toggle-title">
                      Allow Remote / Mobile Devices (LAN)
                    </span>
                    <span className="setting-toggle-desc">
                      Opt-in security toggle: binds <code className="inline-code">0.0.0.0:{mobilePort}</code>{" "}
                      only while enabled so phones on the same Wi-Fi can connect.
                    </span>
                  </div>
                  <input
                    type="checkbox"
                    className="toggle-checkbox"
                    checked={allowRemote}
                    disabled={mobilePortalLoading}
                    onChange={(e) => void onSetMobileAllowRemote(e.target.checked)}
                    aria-label="Allow Remote / Mobile Devices (LAN)"
                    data-testid="mobile-allow-remote-toggle"
                  />
                </label>

                <div className="mobile-lan-status-row mono" data-testid="mobile-lan-status">
                  <span
                    className={`mcp-conn-dot ${allowRemote ? "mcp-conn-dot-live" : "mcp-conn-dot-idle"}`}
                    aria-hidden="true"
                  />
                  <span>
                    {allowRemote
                      ? `LAN Listener Active: ${mobilePortalStatus?.lan_listen_addr ?? `0.0.0.0:${mobilePort}`}`
                      : "LAN Listener Disabled (loopback 127.0.0.1 only)"}
                  </span>
                </div>
              </section>

              <div className="mobile-portal-grid">
                <section className="mcp-section-card mobile-qr-card">
                  <div className="mcp-section-header">
                    <span className="mcp-section-title">Scan CA Portal QR</span>
                    <span className="meta-chip mono">Port {mobilePort}</span>
                  </div>

                  <div className="mobile-qr-frame">
                    {qrDataUri ? (
                      <img
                        src={qrDataUri}
                        alt="QR code for Netpane Root CA mobile download portal"
                        className="mobile-qr-img"
                        data-testid="mobile-qr-img"
                      />
                    ) : (
                      <div className="mobile-qr-placeholder">Loading QR code…</div>
                    )}
                  </div>

                  <div className="mobile-portal-url-row">
                    <code className="mono cert-path" data-testid="mobile-portal-url">
                      {portalUrl}
                    </code>
                    <button
                      type="button"
                      className="btn-xs"
                      onClick={() => handleCopy("portal-url", portalUrl)}
                      data-testid="mobile-copy-portal-url-btn"
                    >
                      {copiedKey === "portal-url" ? <CheckIcon size={11} /> : <CopyIcon size={11} />}
                      <span>{copiedKey === "portal-url" ? "Copied" : "Copy"}</span>
                    </button>
                  </div>
                </section>

                <section className="mcp-section-card mobile-steps-card">
                  <div className="mcp-section-header">
                    <div className="mcp-status-heading">
                      <ShieldCheckIcon size={14} className="icon-secure" />
                      <span className="mcp-section-title">iOS &amp; Android Onboarding</span>
                    </div>
                  </div>

                  <div className="mobile-lan-candidates">
                    <div className="form-label">Detected LAN IP Candidates</div>
                    <div className="mobile-ip-chip-list">
                      {lanIps.length === 0 ? (
                        <span className="source-empty">No LAN interface detected.</span>
                      ) : (
                        lanIps.map((ip) => (
                          <button
                            key={ip}
                            type="button"
                            className="btn-xs mono"
                            onClick={() => handleCopy(`ip-${ip}`, `${ip}:${mobilePort}`)}
                            title={`Copy ${ip}:${mobilePort}`}
                          >
                            <span>
                              {ip}:{mobilePort}
                            </span>
                            {copiedKey === `ip-${ip}` ? (
                              <CheckIcon size={10} />
                            ) : (
                              <CopyIcon size={10} />
                            )}
                          </button>
                        ))
                      )}
                    </div>
                  </div>

                  <ol className="mobile-onboarding-steps">
                    <li>
                      Enable <strong>Allow Remote / Mobile Devices (LAN)</strong> above while
                      connected to the same Wi-Fi network.
                    </li>
                    <li>
                      On your phone&apos;s Wi-Fi settings, set Manual HTTP Proxy to{" "}
                      <code className="inline-code">
                        {primaryLanIp}:{mobilePort}
                      </code>
                      .
                    </li>
                    <li>
                      Scan the QR code or open <code className="inline-code">{portalUrl}</code> in
                      Safari/Chrome to download the Netpane Root CA profile.
                    </li>
                    <li>
                      <strong>iOS:</strong> Settings → Profile Downloaded → Install → Certificate
                      Trust Settings → Enable full trust for Netpane Root CA.{" "}
                      <strong>Android:</strong> Settings → Security → Install CA Certificate.
                    </li>
                  </ol>
                </section>
              </div>
            </div>
          )}

          {activeTab === "terminal" && (
            <div className="devices-terminal-pane" data-testid="devices-terminal-pane">
              {terminalEnvError && (
                <div className="alert-banner alert-banner-error" role="alert">
                  <AlertTriangleIcon size={13} />
                  <span>{terminalEnvError}</span>
                </div>
              )}

              <section className="mcp-section-card">
                <dl className="cert-meta-grid">
                  <dt>Proxy URL</dt>
                  <dd className="mono">{terminalEnvBundle?.proxy_url ?? "http://127.0.0.1:9090"}</dd>
                  <dt>Root CA PEM</dt>
                  <dd className="mono cert-path">
                    {terminalEnvBundle?.ca_pem_path ?? "~/.netpane/ca/netpane-root-ca.pem"}
                  </dd>
                </dl>
              </section>

              <section className="mcp-section-card">
                <div className="mcp-section-header">
                  <span className="mcp-section-title">1-Click Shell Environment Setup</span>
                  <button
                    type="button"
                    className="btn btn-primary btn-sm"
                    disabled={!shellSnippet}
                    onClick={() => handleCopy(`shell-${selectedShell}`, shellSnippet)}
                    data-testid="terminal-copy-btn"
                  >
                    {copiedKey === `shell-${selectedShell}` ? (
                      <CheckIcon size={12} />
                    ) : (
                      <CopyIcon size={12} />
                    )}
                    <span>
                      {copiedKey === `shell-${selectedShell}`
                        ? `Copied ${activeShellMeta.label}`
                        : `Copy ${activeShellMeta.label} Snippet`}
                    </span>
                  </button>
                </div>

                <div className="mcp-snippet-tabs" role="tablist" aria-label="Shell environments">
                  {SHELL_TABS.map((shell) => (
                    <button
                      key={shell.id}
                      type="button"
                      role="tab"
                      aria-selected={selectedShell === shell.id}
                      className={`rules-tab-btn ${
                        selectedShell === shell.id ? "rules-tab-btn-active" : ""
                      }`}
                      onClick={() => setSelectedShell(shell.id)}
                      data-testid={`terminal-tab-${shell.id}`}
                    >
                      {shell.label}
                    </button>
                  ))}
                </div>

                <p className="mcp-snippet-hint">{activeShellMeta.hint}</p>

                <pre className="code-viewer mono mcp-snippet-code" data-testid="terminal-env-code">
                  {terminalEnvLoading && !shellSnippet
                    ? "Loading shell environment snippets…"
                    : shellSnippet}
                </pre>
              </section>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
