import { useEffect, useMemo, useState } from "react";
import type { CaCertStatus, RulesSnapshot } from "../types/netpane";
import { formatSha256Fingerprint, formatUnixDate } from "../utils/format";
import {
  AlertTriangleIcon,
  CheckIcon,
  CloseIcon,
  CopyIcon,
  DownloadIcon,
  ShieldAlertIcon,
  ShieldCheckIcon,
} from "./Icons";

export interface CertWizardModalProps {
  open: boolean;
  caCertStatus: CaCertStatus | null;
  rulesSnapshot: RulesSnapshot | null;
  installing: boolean;
  error: string | null;
  onClose: () => void;
  onInstallCaCert: () => Promise<CaCertStatus | null>;
  onExportCaCertPem: () => Promise<string>;
  onRefreshStatus: () => Promise<CaCertStatus | null>;
  onBypassHost: (host: string) => Promise<RulesSnapshot | null>;
}

function copyText(text: string): void {
  if (typeof navigator !== "undefined" && navigator.clipboard?.writeText) {
    void navigator.clipboard.writeText(text).catch(() => {});
  }
}

export function CertWizardModal({
  open,
  caCertStatus,
  rulesSnapshot,
  installing,
  error,
  onClose,
  onInstallCaCert,
  onExportCaCertPem,
  onRefreshStatus,
  onBypassHost,
}: CertWizardModalProps) {
  const [copiedField, setCopiedField] = useState<string | null>(null);
  const [exporting, setExporting] = useState(false);
  const [exportNotice, setExportNotice] = useState<string | null>(null);
  const [localError, setLocalError] = useState<string | null>(null);
  const [bypassingHost, setBypassingHost] = useState<string | null>(null);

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

  const bypassedHosts = useMemo(() => {
    const set = new Set<string>();
    for (const rule of rulesSnapshot?.rules ?? []) {
      if (rule.enabled && rule.action.kind === "ssl_exclude" && rule.match_spec.host_glob) {
        set.add(rule.match_spec.host_glob.toLowerCase());
      }
    }
    return set;
  }, [rulesSnapshot]);

  if (!open) {
    return null;
  }

  const trusted = caCertStatus?.trusted_in_os === true;
  const formattedFingerprint = caCertStatus
    ? formatSha256Fingerprint(caCertStatus.fingerprint_sha256)
    : "—";
  const expiryDate = caCertStatus ? formatUnixDate(caCertStatus.not_after_unix) : "—";
  const unknownCaHosts = caCertStatus?.unknown_ca_hosts ?? [];
  const activeError = localError ?? error;

  const handleCopy = (field: string, value: string) => {
    copyText(value);
    setCopiedField(field);
    window.setTimeout(() => {
      setCopiedField((curr) => (curr === field ? null : curr));
    }, 1400);
  };

  const handleInstall = async () => {
    setLocalError(null);
    setExportNotice(null);
    const updated = await onInstallCaCert();
    if (updated) {
      await onRefreshStatus();
    }
  };

  const handleDownloadPem = async () => {
    setExporting(true);
    setLocalError(null);
    setExportNotice(null);
    try {
      const pem = await onExportCaCertPem();
      if (typeof URL !== "undefined" && typeof URL.createObjectURL === "function") {
        const blob = new Blob([pem], { type: "application/x-pem-file" });
        const url = URL.createObjectURL(blob);
        const anchor = document.createElement("a");
        anchor.href = url;
        anchor.download = "netpane-root-ca.pem";
        document.body.appendChild(anchor);
        anchor.click();
        anchor.remove();
        URL.revokeObjectURL(url);
      } else {
        copyText(pem);
      }
      setExportNotice("Root CA PEM exported (netpane-root-ca.pem).");
    } catch (err: unknown) {
      setLocalError(err instanceof Error ? err.message : "Failed to export Root CA PEM");
    } finally {
      setExporting(false);
    }
  };

  const handleBypassHost = async (host: string) => {
    setBypassingHost(host);
    setLocalError(null);
    try {
      await onBypassHost(host);
    } catch (err: unknown) {
      setLocalError(err instanceof Error ? err.message : `Failed to bypass ${host}`);
    } finally {
      setBypassingHost(null);
    }
  };

  return (
    <div
      className="modal-backdrop"
      role="presentation"
      onClick={onClose}
      data-testid="cert-wizard-backdrop"
    >
      <div
        className="modal-dialog cert-wizard-dialog"
        role="dialog"
        aria-modal="true"
        aria-labelledby="cert-wizard-title"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="modal-header">
          <div className="modal-title-group">
            {trusted ? (
              <ShieldCheckIcon size={17} className="cert-icon-trusted" />
            ) : (
              <ShieldAlertIcon size={17} className="cert-icon-untrusted" />
            )}
            <div>
              <h2 id="cert-wizard-title" className="modal-title">
                Root CA Certificate Setup
              </h2>
              <p className="modal-subtitle">
                Local ECDSA P-256 authority used to decrypt included HTTPS &amp; HTTP/2 traffic.
              </p>
            </div>
          </div>
          <button
            type="button"
            className="btn-icon-close"
            onClick={onClose}
            aria-label="Close certificate setup wizard"
          >
            <CloseIcon size={12} />
          </button>
        </div>

        <div className="modal-body">
          <div
            className={`cert-status-banner ${trusted ? "cert-status-trusted" : "cert-status-untrusted"}`}
            data-testid="cert-trust-status"
          >
            <div className="cert-status-row">
              {trusted ? (
                <ShieldCheckIcon size={15} className="cert-icon-trusted" />
              ) : (
                <ShieldAlertIcon size={15} className="cert-icon-untrusted" />
              )}
              <span className="cert-status-badge">
                {trusted ? "Trusted in OS Certificate Store" : "Not Yet Trusted"}
              </span>
            </div>
            <p className="cert-status-detail">
              {caCertStatus?.trust_detail ??
                "Checking local Netpane Root CA certificate store status…"}
            </p>
          </div>

          {activeError && (
            <div className="alert-banner alert-banner-error" role="alert">
              <AlertTriangleIcon size={14} />
              <span>{activeError}</span>
            </div>
          )}

          {exportNotice && (
            <div className="alert-banner alert-banner-success" role="status">
              <CheckIcon size={13} />
              <span>{exportNotice}</span>
            </div>
          )}

          <div className="cert-meta-card">
            <dl className="cert-meta-grid">
              <dt>Subject CN</dt>
              <dd className="mono">{caCertStatus?.subject_cn ?? "Netpane Root CA"}</dd>

              <dt>Expires</dt>
              <dd className="mono">{expiryDate}</dd>

              <dt>SHA-256</dt>
              <dd className="cert-copy-cell">
                <span className="mono cert-fingerprint" data-testid="cert-fingerprint">
                  {formattedFingerprint}
                </span>
                <button
                  type="button"
                  className="btn-xs"
                  onClick={() => handleCopy("fingerprint", formattedFingerprint)}
                  disabled={!caCertStatus?.fingerprint_sha256}
                >
                  <CopyIcon size={11} />
                  <span>{copiedField === "fingerprint" ? "Copied" : "Copy"}</span>
                </button>
              </dd>

              <dt>PEM Path</dt>
              <dd className="cert-copy-cell">
                <span className="mono cert-path">{caCertStatus?.cert_pem_path ?? "—"}</span>
                {caCertStatus?.cert_pem_path && (
                  <button
                    type="button"
                    className="btn-xs"
                    onClick={() => handleCopy("pem", caCertStatus.cert_pem_path)}
                  >
                    <CopyIcon size={11} />
                    <span>{copiedField === "pem" ? "Copied" : "Copy"}</span>
                  </button>
                )}
              </dd>

              <dt>DER Path</dt>
              <dd className="cert-copy-cell">
                <span className="mono cert-path">{caCertStatus?.cert_der_path ?? "—"}</span>
                {caCertStatus?.cert_der_path && (
                  <button
                    type="button"
                    className="btn-xs"
                    onClick={() => handleCopy("der", caCertStatus.cert_der_path)}
                  >
                    <CopyIcon size={11} />
                    <span>{copiedField === "der" ? "Copied" : "Copy"}</span>
                  </button>
                )}
              </dd>
            </dl>
          </div>

          {unknownCaHosts.length > 0 && (
            <div
              className="unknown-ca-banner"
              role="region"
              aria-label="Untrusted or certificate-pinned hosts"
              data-testid="unknown-ca-banner"
            >
              <div className="unknown-ca-header">
                <AlertTriangleIcon size={14} className="warning-icon" />
                <div>
                  <div className="unknown-ca-title">
                    TLS Handshake Rejected ({unknownCaHosts.length}{" "}
                    {unknownCaHosts.length === 1 ? "host" : "hosts"})
                  </div>
                  <div className="unknown-ca-desc">
                    Clients aborted TLS with <code className="inline-code">unknown_ca</code> —
                    usually due to certificate pinning or a custom trust store. Add a 1-click SSL
                    bypass rule to tunnel these hosts untouched:
                  </div>
                </div>
              </div>

              <ul className="unknown-ca-list">
                {unknownCaHosts.map((host) => {
                  const alreadyBypassed = bypassedHosts.has(host.toLowerCase());
                  const busy = bypassingHost === host;
                  return (
                    <li key={host} className="unknown-ca-item">
                      <span className="mono unknown-ca-host">{host}</span>
                      {alreadyBypassed ? (
                        <span className="rule-action-pill rule-action-exclude">
                          <CheckIcon size={11} />
                          <span>Bypassed</span>
                        </span>
                      ) : (
                        <button
                          type="button"
                          className="btn btn-amber-subtle"
                          disabled={busy}
                          onClick={() => void handleBypassHost(host)}
                        >
                          {busy ? "Bypassing…" : "Bypass SSL"}
                        </button>
                      )}
                    </li>
                  );
                })}
              </ul>
            </div>
          )}
        </div>

        <div className="modal-footer">
          <button
            type="button"
            className="btn btn-primary"
            onClick={() => void handleInstall()}
            disabled={installing}
          >
            <ShieldCheckIcon size={13} />
            <span>{installing ? "Installing…" : "Install & Trust Root CA"}</span>
          </button>

          <button
            type="button"
            className="btn"
            onClick={() => void handleDownloadPem()}
            disabled={exporting}
          >
            <DownloadIcon size={13} />
            <span>{exporting ? "Exporting…" : "Download Root CA (.pem)"}</span>
          </button>

          <button type="button" className="btn btn-ghost modal-footer-spacer" onClick={onClose}>
            Done
          </button>
        </div>
      </div>
    </div>
  );
}
