import { useEffect, useRef, useState, type FormEvent } from "react";
import type { NetworkPresetId, ThrottleProfile } from "../types/netpane";
import {
  NO_THROTTLE_PROFILE,
  THROTTLE_PRESETS,
  createProfileForPreset,
  formatThrottleProfileSummary,
  isThrottleActive,
} from "../utils/throttlePresets";
import {
  AlertTriangleIcon,
  CheckIcon,
  CloseIcon,
  GaugeIcon,
  PowerIcon,
  SlidersIcon,
} from "./Icons";

export interface NetworkThrottleModalProps {
  open: boolean;
  profile: ThrottleProfile | null;
  saving: boolean;
  error: string | null;
  onClose: () => void;
  onApplyProfile: (profile: ThrottleProfile) => Promise<ThrottleProfile | null>;
  onOpenThrottleRules?: () => void;
}

function parseNonNegativeInt(raw: string, fallback = 0): number | null {
  const trimmed = raw.trim();
  if (!trimmed) return fallback;
  const val = Number(trimmed);
  if (!Number.isFinite(val) || val < 0) return null;
  return Math.round(val);
}

function parsePacketLoss(raw: string): number | null {
  const trimmed = raw.trim();
  if (!trimmed) return 0;
  const val = Number(trimmed);
  if (!Number.isFinite(val) || val < 0 || val > 100) return null;
  return val;
}

export function NetworkThrottleModal({
  open,
  profile,
  saving,
  error,
  onClose,
  onApplyProfile,
  onOpenThrottleRules,
}: NetworkThrottleModalProps) {
  const [preset, setPreset] = useState<NetworkPresetId>("none");
  const [latencyText, setLatencyText] = useState("0");
  const [jitterText, setJitterText] = useState("0");
  const [downloadText, setDownloadText] = useState("0");
  const [uploadText, setUploadText] = useState("0");
  const [packetLossText, setPacketLossText] = useState("0");
  const [validationError, setValidationError] = useState<string | null>(null);
  const wasOpenRef = useRef(false);

  useEffect(() => {
    const justOpened = open && !wasOpenRef.current;
    wasOpenRef.current = open;
    if (!justOpened) return;
    const source = profile ?? NO_THROTTLE_PROFILE;
    const effectivePreset: NetworkPresetId = source.enabled ? source.preset : "none";
    setPreset(effectivePreset);
    setLatencyText(String(source.latency_ms ?? 0));
    setJitterText(String(source.jitter_ms ?? 0));
    setDownloadText(String(source.download_kbps ?? 0));
    setUploadText(String(source.upload_kbps ?? 0));
    setPacketLossText(String(source.packet_loss_pct ?? 0));
    setValidationError(null);
  }, [open, profile]);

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

  const handleSelectPreset = (nextPreset: NetworkPresetId) => {
    setValidationError(null);
    setPreset(nextPreset);
    if (nextPreset === "custom") {
      // Keep current numeric values if non-zero, otherwise seed sensible editable defaults
      const allZero =
        latencyText === "0" &&
        jitterText === "0" &&
        downloadText === "0" &&
        uploadText === "0" &&
        packetLossText === "0";
      if (allZero) {
        const defaults = createProfileForPreset("custom");
        setLatencyText(String(defaults.latency_ms));
        setJitterText(String(defaults.jitter_ms));
        setDownloadText(String(defaults.download_kbps));
        setUploadText(String(defaults.upload_kbps));
        setPacketLossText(String(defaults.packet_loss_pct));
      }
      return;
    }
    const spec = createProfileForPreset(nextPreset);
    setLatencyText(String(spec.latency_ms));
    setJitterText(String(spec.jitter_ms));
    setDownloadText(String(spec.download_kbps));
    setUploadText(String(spec.upload_kbps));
    setPacketLossText(String(spec.packet_loss_pct));
  };

  const handleNumericChange = (setter: (value: string) => void, value: string) => {
    setter(value);
    setValidationError(null);
    if (preset !== "custom") {
      setPreset("custom");
    }
  };

  const handleSubmit = async (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    setValidationError(null);

    if (preset === "none") {
      const updated = await onApplyProfile({ ...NO_THROTTLE_PROFILE });
      if (updated) {
        onClose();
      }
      return;
    }

    const latencyMs = parseNonNegativeInt(latencyText);
    const jitterMs = parseNonNegativeInt(jitterText);
    const downloadKbps = parseNonNegativeInt(downloadText);
    const uploadKbps = parseNonNegativeInt(uploadText);
    const packetLossPct = parsePacketLoss(packetLossText);

    if (latencyMs === null || jitterMs === null || downloadKbps === null || uploadKbps === null) {
      setValidationError("Latency, jitter, download, and upload must be non-negative numbers.");
      return;
    }
    if (packetLossPct === null) {
      setValidationError("Packet loss must be a number between 0 and 100%.");
      return;
    }

    const nextProfile: ThrottleProfile = {
      enabled: true,
      preset,
      latency_ms: latencyMs,
      jitter_ms: jitterMs,
      download_kbps: downloadKbps,
      upload_kbps: uploadKbps,
      packet_loss_pct: packetLossPct,
    };

    const updated = await onApplyProfile(nextProfile);
    if (updated) {
      onClose();
    }
  };

  const handleDisable = async () => {
    setValidationError(null);
    const updated = await onApplyProfile({ ...NO_THROTTLE_PROFILE });
    if (updated) {
      onClose();
    }
  };

  const activeNow = isThrottleActive(profile);

  return (
    <div
      className="modal-backdrop throttle-backdrop"
      role="presentation"
      onClick={onClose}
      data-testid="network-throttle-backdrop"
    >
      <div
        className="modal-dialog throttle-modal-dialog"
        role="dialog"
        aria-modal="true"
        aria-labelledby="throttle-modal-title"
        onClick={(e) => e.stopPropagation()}
        data-testid="network-throttle-modal"
      >
        <div className="modal-header">
          <div className="modal-title-group">
            <GaugeIcon
              size={17}
              className={`throttle-header-icon ${
                profile?.enabled && profile.preset === "offline"
                  ? "throttle-icon-offline"
                  : activeNow
                    ? "throttle-icon-active"
                    : ""
              }`}
            />
            <div>
              <h2 id="throttle-modal-title" className="modal-title">
                Network Conditions &amp; Throttling
              </h2>
              <p className="modal-subtitle">
                Simulate mobile 3G/4G links, high-latency satellite, packet loss, or offline mode
                globally across proxied traffic.
              </p>
            </div>
          </div>
          <button
            type="button"
            className="btn-icon-close"
            onClick={onClose}
            aria-label="Close network throttling modal"
            data-testid="throttle-close-btn"
          >
            <CloseIcon size={12} />
          </button>
        </div>

        <form className="modal-body throttle-modal-body" onSubmit={(e) => void handleSubmit(e)}>
          {activeNow && profile && (
            <div
              className={`throttle-active-banner ${
                profile.preset === "offline" ? "throttle-banner-offline" : "throttle-banner-amber"
              }`}
              data-testid="throttle-active-banner"
            >
              <span className="mono">
                Active condition: <strong>{formatThrottleProfileSummary(profile)}</strong>
              </span>
            </div>
          )}

          {(validationError || error) && (
            <div className="alert-banner alert-banner-error" role="alert">
              <AlertTriangleIcon size={14} />
              <span>{validationError ?? error}</span>
            </div>
          )}

          <div className="throttle-section">
            <div className="throttle-section-heading">
              <span>Quick Presets</span>
              {onOpenThrottleRules && (
                <button
                  type="button"
                  className="btn-xs"
                  onClick={() => {
                    onClose();
                    onOpenThrottleRules();
                  }}
                  data-testid="throttle-open-rules-btn"
                >
                  <SlidersIcon size={11} />
                  <span>Per-Domain Throttle Rules…</span>
                </button>
              )}
            </div>

            <div className="throttle-presets-grid" role="radiogroup" aria-label="Network presets">
              {THROTTLE_PRESETS.map((item) => {
                const selected = preset === item.id;
                const isOfflineCard = item.id === "offline";
                return (
                  <button
                    key={item.id}
                    type="button"
                    role="radio"
                    aria-checked={selected}
                    className={`throttle-preset-card ${
                      selected
                        ? isOfflineCard
                          ? "throttle-preset-selected-offline"
                          : "throttle-preset-selected"
                        : ""
                    }`}
                    onClick={() => handleSelectPreset(item.id)}
                    data-testid={`throttle-preset-${item.id}`}
                  >
                    <div className="throttle-preset-top">
                      <span className="throttle-preset-name">{item.label}</span>
                      {selected && <CheckIcon size={12} className="throttle-preset-check" />}
                    </div>
                    <div className="throttle-preset-sub mono">{item.subtitle}</div>
                  </button>
                );
              })}
            </div>
          </div>

          <div className="throttle-section">
            <div className="throttle-section-heading">
              <span>Parameters</span>
              <span className="throttle-param-hint mono">
                0 kbps = unlimited bandwidth (except Offline)
              </span>
            </div>

            <div className="throttle-inputs-grid">
              <div className="form-field">
                <label htmlFor="throttle-latency-input" className="form-label">
                  Latency (ms)
                </label>
                <input
                  id="throttle-latency-input"
                  type="number"
                  min={0}
                  className="text-input mono"
                  value={latencyText}
                  onChange={(e) => handleNumericChange(setLatencyText, e.target.value)}
                  aria-label="Latency (ms)"
                  data-testid="throttle-input-latency"
                />
              </div>

              <div className="form-field">
                <label htmlFor="throttle-jitter-input" className="form-label">
                  Jitter (ms)
                </label>
                <input
                  id="throttle-jitter-input"
                  type="number"
                  min={0}
                  className="text-input mono"
                  value={jitterText}
                  onChange={(e) => handleNumericChange(setJitterText, e.target.value)}
                  aria-label="Jitter (ms)"
                  data-testid="throttle-input-jitter"
                />
              </div>

              <div className="form-field">
                <label htmlFor="throttle-download-input" className="form-label">
                  Download (kbps)
                </label>
                <input
                  id="throttle-download-input"
                  type="number"
                  min={0}
                  className="text-input mono"
                  value={downloadText}
                  onChange={(e) => handleNumericChange(setDownloadText, e.target.value)}
                  aria-label="Download (kbps)"
                  data-testid="throttle-input-download"
                />
              </div>

              <div className="form-field">
                <label htmlFor="throttle-upload-input" className="form-label">
                  Upload (kbps)
                </label>
                <input
                  id="throttle-upload-input"
                  type="number"
                  min={0}
                  className="text-input mono"
                  value={uploadText}
                  onChange={(e) => handleNumericChange(setUploadText, e.target.value)}
                  aria-label="Upload (kbps)"
                  data-testid="throttle-input-upload"
                />
              </div>

              <div className="form-field">
                <label htmlFor="throttle-loss-input" className="form-label">
                  Packet Loss (0–100%)
                </label>
                <input
                  id="throttle-loss-input"
                  type="number"
                  min={0}
                  max={100}
                  step="any"
                  className="text-input mono"
                  value={packetLossText}
                  onChange={(e) => handleNumericChange(setPacketLossText, e.target.value)}
                  aria-label="Packet Loss (%)"
                  data-testid="throttle-input-packet-loss"
                />
              </div>
            </div>
          </div>

          <div className="modal-footer throttle-modal-footer">
            <button
              type="button"
              className="btn"
              disabled={saving}
              onClick={() => void handleDisable()}
              data-testid="throttle-disable-btn"
            >
              <PowerIcon size={12} />
              <span>Disable Throttling</span>
            </button>

            <div className="throttle-footer-right">
              <button type="button" className="btn" onClick={onClose}>
                Cancel
              </button>
              <button
                type="submit"
                className="btn btn-primary"
                disabled={saving}
                data-testid="throttle-apply-btn"
              >
                <CheckIcon size={12} />
                <span>{saving ? "Applying…" : "Apply Network Condition"}</span>
              </button>
            </div>
          </div>
        </form>
      </div>
    </div>
  );
}
