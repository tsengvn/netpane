import { useEffect, useMemo, useRef, useState } from "react";
import type {
  BreakpointResolution,
  BreakpointsSnapshot,
  BreakpointTimeoutBehavior,
  ComposeCookiePair,
  ComposeKeyValue,
  PausedBreakpointItem,
  UpdateBreakpointSettingsRequest,
} from "../types/netpane";
import {
  buildUrlWithQueryParams,
  COMPOSER_HTTP_METHODS,
  formatJsonText,
  nextComposerId,
  syncQueryParamsFromUrl,
  validateJsonText,
  type ComposerCookieRow,
  type ComposerParamRow,
} from "../utils/composerUtils";
import { parseQueryParams, parseRequestCookies } from "../utils/httpParsers";
import {
  AlertTriangleIcon,
  BanIcon,
  CloseIcon,
  OctagonPauseIcon,
  PlayIcon,
  PlusIcon,
  RefreshIcon,
  SlidersIcon,
  TrashIcon,
} from "./Icons";

type BreakpointEditorTab = "params" | "cookies" | "headers" | "body";

interface BreakpointEditorDraft {
  breakpointId: string;
  phase: PausedBreakpointItem["phase"];
  method: string;
  url: string;
  queryParams: ComposerParamRow[];
  cookies: ComposerCookieRow[];
  headers: ComposerParamRow[];
  statusCodeText: string;
  bodyText: string;
  bodyDirty: boolean;
}

export interface BreakpointPanelProps {
  open: boolean;
  snapshot: BreakpointsSnapshot | null;
  saving: boolean;
  error: string | null;
  onClose: () => void;
  onRefresh: () => Promise<BreakpointsSnapshot | null>;
  onUpdateSettings: (
    settings: UpdateBreakpointSettingsRequest,
  ) => Promise<BreakpointsSnapshot | null>;
  onResolve: (
    breakpointId: string,
    resolution: BreakpointResolution,
  ) => Promise<BreakpointsSnapshot | null>;
  onResumeAll: (action: "forward" | "abort") => Promise<BreakpointsSnapshot | null>;
  onOpenBreakpointRules?: () => void;
}

const QUICK_RESPONSE_STATUSES = [200, 400, 401, 404, 418, 500] as const;

function createDraftFromPausedItem(item: PausedBreakpointItem): BreakpointEditorDraft {
  const method = (item.method || "GET").toUpperCase();
  const queryParams: ComposerParamRow[] =
    item.phase === "request"
      ? parseQueryParams(item.url).map((entry) => ({
          id: nextComposerId("bpq"),
          key: entry.key,
          value: entry.value,
          enabled: true,
        }))
      : [];

  const cookies: ComposerCookieRow[] =
    item.phase === "request"
      ? parseRequestCookies(item.request_headers).map((c) => ({
          id: nextComposerId("bpc"),
          name: c.name,
          value: c.value,
          enabled: true,
        }))
      : [];

  const rawHeaders =
    item.phase === "request" ? item.request_headers : item.response_headers;
  const excludedHeaders =
    item.phase === "request"
      ? new Set(["cookie", "host", "content-length"])
      : new Set(["content-length"]);

  const headers: ComposerParamRow[] = [];
  for (const [key, value] of rawHeaders) {
    if (key.startsWith(":")) {
      continue;
    }
    if (excludedHeaders.has(key.toLowerCase())) {
      continue;
    }
    headers.push({
      id: nextComposerId("bph"),
      key,
      value,
      enabled: true,
    });
  }

  const rawBody =
    item.phase === "request"
      ? (item.request_body_utf8 ?? "")
      : (item.response_body_utf8 ?? "");

  return {
    breakpointId: item.breakpoint_id,
    phase: item.phase,
    method,
    url: item.url,
    queryParams,
    cookies,
    headers,
    statusCodeText: String(item.status_code ?? 200),
    bodyText: rawBody,
    bodyDirty: false,
  };
}

function computeRemainingSeconds(expiresAtUnixMs: number, nowMs: number): number {
  if (!Number.isFinite(expiresAtUnixMs)) {
    return 0;
  }
  return Math.max(0, Math.ceil((expiresAtUnixMs - nowMs) / 1000));
}

export function BreakpointPanel({
  open,
  snapshot,
  saving,
  error,
  onClose,
  onRefresh,
  onUpdateSettings,
  onResolve,
  onResumeAll,
  onOpenBreakpointRules,
}: BreakpointPanelProps) {
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [awaitingManualSelection, setAwaitingManualSelection] = useState(false);
  const [editorTab, setEditorTab] = useState<BreakpointEditorTab>("body");
  const [draftsById, setDraftsById] = useState<Record<string, BreakpointEditorDraft>>({});
  const [nowMs, setNowMs] = useState(() => Date.now());
  const [localError, setLocalError] = useState<string | null>(null);
  const [jsonFormatError, setJsonFormatError] = useState<string | null>(null);
  const locallyResolvedIdRef = useRef<string | null>(null);

  const paused = useMemo(() => snapshot?.paused ?? [], [snapshot]);
  const breakpointsEnabled = snapshot?.breakpoints_enabled ?? true;
  const timeoutMs = snapshot?.timeout_ms ?? 60_000;
  const timeoutBehavior: BreakpointTimeoutBehavior =
    snapshot?.timeout_behavior ?? "forward_unmodified";
  const timeoutSeconds = Math.max(1, Math.round(timeoutMs / 1000));

  // Refresh snapshot whenever opened; reset stale manual-selection hold when closed
  useEffect(() => {
    if (!open) {
      locallyResolvedIdRef.current = null;
      setAwaitingManualSelection(false);
      return;
    }
    void onRefresh();
  }, [open, onRefresh]);

  // Live 1s countdown ticker while panel is open with paused items
  useEffect(() => {
    if (!open) return;
    setNowMs(Date.now());
    const timer = window.setInterval(() => {
      setNowMs(Date.now());
    }, 1000);
    return () => window.clearInterval(timer);
  }, [open]);

  // Escape key closes panel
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

  // Synchronize drafts with live paused queue (initialize new items, drop resolved ones)
  useEffect(() => {
    setDraftsById((prev) => {
      const activeIds = new Set(paused.map((item) => item.breakpoint_id));
      let changed = false;
      const next: Record<string, BreakpointEditorDraft> = {};

      for (const [id, draft] of Object.entries(prev)) {
        if (activeIds.has(id)) {
          next[id] = draft;
        } else {
          changed = true;
        }
      }

      for (const item of paused) {
        if (!next[item.breakpoint_id]) {
          next[item.breakpoint_id] = createDraftFromPausedItem(item);
          changed = true;
        }
      }

      return changed ? next : prev;
    });
  }, [paused]);

  // Detect external disappearance (auto-timeout or MCP resolve) of the currently selected item
  // without silently falling back to paused[0] (which could mutate/abort the wrong breakpoint).
  const selectedIdDisappearedExternally =
    selectedId !== null &&
    paused.length > 0 &&
    !paused.some((item) => item.breakpoint_id === selectedId) &&
    locallyResolvedIdRef.current !== selectedId;

  const showExpiredSelectionNotice =
    paused.length > 0 && (awaitingManualSelection || selectedIdDisappearedExternally);

  // Keep selected item valid as items arrive/resolve
  const selectedItem = useMemo(() => {
    if (paused.length === 0) return null;
    if (awaitingManualSelection) {
      return selectedId
        ? (paused.find((item) => item.breakpoint_id === selectedId) ?? null)
        : null;
    }
    if (selectedId !== null) {
      const found = paused.find((item) => item.breakpoint_id === selectedId);
      if (found) return found;
      if (locallyResolvedIdRef.current === selectedId) {
        return paused[0];
      }
      return null;
    }
    return paused[0];
  }, [paused, selectedId, awaitingManualSelection]);

  useEffect(() => {
    if (paused.length === 0) {
      locallyResolvedIdRef.current = null;
      if (selectedId !== null) {
        setSelectedId(null);
        setLocalError(null);
        setJsonFormatError(null);
      }
      if (awaitingManualSelection) {
        setAwaitingManualSelection(false);
      }
      return;
    }

    if (selectedIdDisappearedExternally) {
      setAwaitingManualSelection(true);
      setSelectedId(null);
      setLocalError(null);
      setJsonFormatError(null);
      return;
    }

    if (selectedItem && selectedItem.breakpoint_id !== selectedId) {
      if (locallyResolvedIdRef.current === selectedId) {
        locallyResolvedIdRef.current = null;
      }
      setSelectedId(selectedItem.breakpoint_id);
      setLocalError(null);
      setJsonFormatError(null);
    }
  }, [
    paused,
    selectedId,
    selectedItem,
    awaitingManualSelection,
    selectedIdDisappearedExternally,
  ]);

  // If switching to a response breakpoint while on request-only tabs, move to body
  useEffect(() => {
    if (selectedItem?.phase === "response" && (editorTab === "params" || editorTab === "cookies")) {
      setEditorTab("body");
    }
  }, [selectedItem?.phase, editorTab]);

  const activeDraft = useMemo(() => {
    if (!selectedItem) return null;
    return draftsById[selectedItem.breakpoint_id] ?? createDraftFromPausedItem(selectedItem);
  }, [selectedItem, draftsById]);

  const jsonValidation = useMemo(() => {
    if (!activeDraft || !activeDraft.bodyText.trim()) {
      return { valid: true, error: null, looksJson: false };
    }
    const trimmed = activeDraft.bodyText.trim();
    const looksJson = trimmed.startsWith("{") || trimmed.startsWith("[");
    if (!looksJson) {
      return { valid: true, error: null, looksJson: false };
    }
    const res = validateJsonText(activeDraft.bodyText);
    return { ...res, looksJson: true };
  }, [activeDraft]);

  const methodOptions = useMemo(() => {
    if (!activeDraft) return [...COMPOSER_HTTP_METHODS];
    const current = activeDraft.method.toUpperCase();
    return (COMPOSER_HTTP_METHODS as readonly string[]).includes(current)
      ? [...COMPOSER_HTTP_METHODS]
      : [current, ...COMPOSER_HTTP_METHODS];
  }, [activeDraft]);

  if (!open) {
    return null;
  }

  const mutateDraft = (updater: (prev: BreakpointEditorDraft) => BreakpointEditorDraft) => {
    if (!selectedItem) return;
    const id = selectedItem.breakpoint_id;
    setDraftsById((prev) => {
      const current = prev[id] ?? createDraftFromPausedItem(selectedItem);
      return {
        ...prev,
        [id]: updater(current),
      };
    });
  };

  const handleUrlChange = (nextUrl: string) => {
    mutateDraft((prev) => ({
      ...prev,
      url: nextUrl,
      queryParams: syncQueryParamsFromUrl(nextUrl, prev.queryParams),
    }));
  };

  const handleQueryParamsUpdate = (
    updater: (rows: ComposerParamRow[]) => ComposerParamRow[],
  ) => {
    mutateDraft((prev) => {
      const nextParams = updater(prev.queryParams);
      const nextUrl = buildUrlWithQueryParams(prev.url, nextParams);
      return {
        ...prev,
        queryParams: nextParams,
        url: nextUrl,
      };
    });
  };

  const handleCookiesUpdate = (
    updater: (rows: ComposerCookieRow[]) => ComposerCookieRow[],
  ) => {
    mutateDraft((prev) => ({
      ...prev,
      cookies: updater(prev.cookies),
    }));
  };

  const handleHeadersUpdate = (
    updater: (rows: ComposerParamRow[]) => ComposerParamRow[],
  ) => {
    mutateDraft((prev) => ({
      ...prev,
      headers: updater(prev.headers),
    }));
  };

  const handleFormatJson = () => {
    if (!activeDraft) return;
    const res = formatJsonText(activeDraft.bodyText);
    if (res.error) {
      setJsonFormatError(res.error);
      return;
    }
    setJsonFormatError(null);
    mutateDraft((prev) => ({
      ...prev,
      bodyText: res.formatted,
      bodyDirty: true,
    }));
  };

  const resolveSelectedItem = async (
    targetId: string,
    resolution: BreakpointResolution,
  ) => {
    locallyResolvedIdRef.current = targetId;
    try {
      const nextSnap = await onResolve(targetId, resolution);
      if (!nextSnap || nextSnap.paused.some((item) => item.breakpoint_id === targetId)) {
        locallyResolvedIdRef.current = null;
      }
    } catch (err) {
      locallyResolvedIdRef.current = null;
      throw err;
    }
  };

  const handleExecuteModified = async () => {
    if (!selectedItem || !activeDraft) return;
    setLocalError(null);

    const headers: ComposeKeyValue[] = activeDraft.headers
      .filter((h) => h.key.trim().length > 0)
      .map((h) => ({
        key: h.key.trim(),
        value: h.value,
        enabled: h.enabled,
      }));

    if (selectedItem.phase === "request") {
      const trimmedUrl = activeDraft.url.trim();
      if (!trimmedUrl) {
        setLocalError("Request URL cannot be empty.");
        return;
      }

      const cookies: ComposeCookiePair[] = activeDraft.cookies
        .filter((c) => c.name.trim().length > 0)
        .map((c) => ({
          name: c.name.trim(),
          value: c.value,
          enabled: c.enabled,
        }));

      const resolution: BreakpointResolution = {
        action: "modify",
        method: activeDraft.method.toUpperCase(),
        url: trimmedUrl,
        headers,
        cookies,
        status_code: null,
        body_text: activeDraft.bodyDirty ? activeDraft.bodyText : null,
        body_base64: null,
      };

      await resolveSelectedItem(selectedItem.breakpoint_id, resolution);
      return;
    }

    // Response phase
    const parsedStatus = Number.parseInt(activeDraft.statusCodeText.trim(), 10);
    if (!Number.isInteger(parsedStatus) || parsedStatus < 100 || parsedStatus > 599) {
      setLocalError("Response Status Code must be an integer between 100 and 599.");
      return;
    }

    const resolution: BreakpointResolution = {
      action: "modify",
      method: null,
      url: null,
      headers,
      cookies: null,
      status_code: parsedStatus,
      body_text: activeDraft.bodyDirty ? activeDraft.bodyText : null,
      body_base64: null,
    };

    await resolveSelectedItem(selectedItem.breakpoint_id, resolution);
  };

  const handlePassthrough = async () => {
    if (!selectedItem) return;
    setLocalError(null);
    await resolveSelectedItem(selectedItem.breakpoint_id, { action: "forward" });
  };

  const handleAbort502 = async () => {
    if (!selectedItem) return;
    setLocalError(null);
    await resolveSelectedItem(selectedItem.breakpoint_id, { action: "abort", status_code: 502 });
  };

  const handleDropTcp = async () => {
    if (!selectedItem) return;
    setLocalError(null);
    await resolveSelectedItem(selectedItem.breakpoint_id, { action: "abort", status_code: null });
  };

  const enabledParamCount =
    activeDraft?.queryParams.filter((p) => p.enabled && p.key.trim()).length ?? 0;
  const enabledCookieCount =
    activeDraft?.cookies.filter((c) => c.enabled && c.name.trim()).length ?? 0;
  const enabledHeaderCount =
    activeDraft?.headers.filter((h) => h.enabled && h.key.trim()).length ?? 0;

  return (
    <div
      className="modal-backdrop bp-backdrop"
      role="presentation"
      onClick={onClose}
      data-testid="breakpoint-backdrop"
    >
      <div
        className="bp-dialog"
        role="dialog"
        aria-modal="true"
        aria-label="Live Breakpoint Interceptor"
        data-testid="breakpoint-panel"
        onClick={(e) => e.stopPropagation()}
      >
        {/* Top Bar: Title, Armed Toggle, Timeout Behavior, Queue Flush Controls */}
        <div className="bp-header">
          <div className="bp-header-left">
            <OctagonPauseIcon size={16} className="bp-header-icon" />
            <div>
              <h2 className="modal-title">Live Breakpoint Interceptor</h2>
              <p className="modal-subtitle">
                Inspect and mutate paused HTTP/HTTPS requests &amp; responses mid-flight before
                forwarding.
              </p>
            </div>
          </div>

          <div className="bp-header-controls">
            <label className="bp-armed-toggle-label" title="Arm or disarm all Breakpoint rules globally">
              <input
                type="checkbox"
                className="toggle-checkbox"
                checked={breakpointsEnabled}
                disabled={saving}
                onChange={(e) =>
                  void onUpdateSettings({ breakpoints_enabled: e.target.checked })
                }
                aria-label="Breakpoints Armed"
                data-testid="bp-armed-toggle"
              />
              <span className={breakpointsEnabled ? "bp-armed-on" : "bp-armed-off"}>
                {breakpointsEnabled ? "Breakpoints Armed" : "Breakpoints Disarmed"}
              </span>
            </label>

            <select
              className="select-input bp-timeout-select"
              value={timeoutBehavior}
              disabled={saving}
              onChange={(e) =>
                void onUpdateSettings({
                  timeout_behavior: e.target.value as BreakpointTimeoutBehavior,
                })
              }
              aria-label="Breakpoint Timeout Behavior"
              data-testid="bp-timeout-behavior-select"
            >
              <option value="forward_unmodified">
                Forward on Timeout ({timeoutSeconds}s)
              </option>
              <option value="abort504">
                Abort 504 on Timeout ({timeoutSeconds}s)
              </option>
            </select>

            <button
              type="button"
              className="btn btn-sm"
              disabled={saving || paused.length === 0}
              onClick={() => void onResumeAll("forward")}
              data-testid="bp-resume-all-btn"
              title="Forward all paused breakpoints unmodified"
            >
              <PlayIcon size={11} />
              <span>Resume All</span>
            </button>

            <button
              type="button"
              className="btn btn-sm btn-danger-outline"
              disabled={saving || paused.length === 0}
              onClick={() => void onResumeAll("abort")}
              data-testid="bp-abort-all-btn"
              title="Abort all paused breakpoints"
            >
              <BanIcon size={11} />
              <span>Abort All</span>
            </button>

            <button
              type="button"
              className="btn btn-icon-only"
              onClick={() => void onRefresh()}
              aria-label="Refresh paused breakpoints"
              title="Refresh paused breakpoints"
            >
              <RefreshIcon size={12} />
            </button>

            <button
              type="button"
              className="btn-icon-close"
              onClick={onClose}
              aria-label="Close breakpoint interceptor"
              data-testid="bp-close-btn"
            >
              <CloseIcon size={12} />
            </button>
          </div>
        </div>

        {(error || localError) && (
          <div className="bp-error-wrap">
            <div className="alert-banner alert-banner-error" role="alert" data-testid="bp-error-banner">
              <AlertTriangleIcon size={14} />
              <span>{localError || error}</span>
            </div>
          </div>
        )}

        {showExpiredSelectionNotice && (
          <div className="bp-error-wrap">
            <div
              className="alert-banner alert-banner-warning"
              role="status"
              data-testid="bp-selection-expired-banner"
            >
              <AlertTriangleIcon size={14} />
              <span>
                The selected breakpoint expired or was resolved externally — select another paused
                item
              </span>
            </div>
          </div>
        )}

        {/* Main 2-Column Split: Left Queue List + Right Mid-Flight Editor */}
        <div className="bp-workspace">
          {/* LEFT: Paused Queue */}
          <aside className="bp-queue-pane" aria-label="Paused breakpoints queue">
            <div className="pane-header">
              <span>Paused Queue</span>
              <span className="count-pill" data-testid="bp-queue-count">
                {paused.length}
              </span>
            </div>

            <div className="bp-queue-list">
              {paused.length === 0 ? (
                <div className="bp-queue-empty" data-testid="bp-queue-empty">
                  <OctagonPauseIcon size={22} className="bp-empty-icon" />
                  <div className="bp-empty-title">No paused traffic</div>
                  <p className="bp-empty-desc">
                    Matching requests or responses will pause here for live inspection and editing.
                  </p>
                  {onOpenBreakpointRules && (
                    <button
                      type="button"
                      className="btn btn-sm"
                      onClick={onOpenBreakpointRules}
                      data-testid="bp-open-rules-btn"
                    >
                      <SlidersIcon size={11} />
                      <span>Manage Breakpoint Rules</span>
                    </button>
                  )}
                </div>
              ) : (
                paused.map((item) => {
                  const isSelected = selectedItem?.breakpoint_id === item.breakpoint_id;
                  const remainingSec = computeRemainingSeconds(item.expires_at_unix_ms, nowMs);
                  const isUrgent = remainingSec <= 10;
                  return (
                    <button
                      key={item.breakpoint_id}
                      type="button"
                      className={`bp-queue-card ${isSelected ? "bp-queue-card-selected" : ""}`}
                      onClick={() => {
                        locallyResolvedIdRef.current = null;
                        setAwaitingManualSelection(false);
                        setSelectedId(item.breakpoint_id);
                        setLocalError(null);
                        setJsonFormatError(null);
                      }}
                      data-testid={`bp-queue-item-${item.breakpoint_id}`}
                    >
                      <div className="bp-queue-card-top">
                        <span
                          className={`bp-phase-badge ${
                            item.phase === "request" ? "bp-phase-req" : "bp-phase-res"
                          } mono`}
                        >
                          {item.phase === "request" ? "REQ PAUSED" : "RES PAUSED"}
                        </span>
                        <span className="bp-flow-id mono">#{item.flow_id}</span>
                        <span
                          className={`bp-countdown mono tabular-nums ${
                            isUrgent ? "bp-countdown-urgent" : ""
                          }`}
                          data-testid={`bp-countdown-${item.breakpoint_id}`}
                          title="Remaining seconds before automatic timeout action"
                        >
                          {remainingSec}s
                        </span>
                      </div>

                      <div className="bp-queue-card-url mono" title={item.url}>
                        <span className={`method-tag method-${item.method.toLowerCase()}`}>
                          {item.method}
                        </span>
                        <span className="truncate">{item.url}</span>
                      </div>

                      {item.phase === "response" && item.status_code != null && (
                        <div className="bp-queue-card-meta mono">
                          Upstream Status: {item.status_code}
                        </div>
                      )}
                    </button>
                  );
                })
              )}
            </div>
          </aside>

          {/* RIGHT: Mid-Flight Editor */}
          <section className="bp-editor-pane" aria-label="Mid-flight editor">
            {!selectedItem || !activeDraft ? (
              <div className="bp-editor-empty">
                <div className="flow-empty-title">Select a paused flow to edit mid-flight</div>
                <p className="flow-empty-desc">
                  Modify request Method, URL, Query Params, Cookies, Headers, or JSON Body — or
                  override a response Status Code, Headers, and Body before delivering to the
                  client.
                </p>
              </div>
            ) : (
              <>
                {/* Editor Top Header */}
                <div className="bp-editor-top">
                  <div className="bp-editor-meta-row">
                    <span
                      className={`bp-phase-badge ${
                        selectedItem.phase === "request" ? "bp-phase-req" : "bp-phase-res"
                      } mono`}
                    >
                      {selectedItem.phase === "request"
                        ? "REQUEST BREAKPOINT"
                        : "RESPONSE BREAKPOINT"}
                    </span>
                    <span className="meta-chip mono">Flow #{selectedItem.flow_id}</span>
                    <span className="meta-chip mono" title={`Matched Rule: ${selectedItem.rule_id}`}>
                      Rule: {selectedItem.rule_id}
                    </span>
                    <span className="bp-editor-countdown mono tabular-nums">
                      Auto-timeout in {computeRemainingSeconds(selectedItem.expires_at_unix_ms, nowMs)}s
                    </span>
                  </div>

                  {selectedItem.phase === "request" ? (
                    <div className="composer-url-row">
                      <select
                        className={`select-input composer-method-select mono method-${activeDraft.method.toLowerCase()}`}
                        value={activeDraft.method}
                        onChange={(e) =>
                          mutateDraft((prev) => ({
                            ...prev,
                            method: e.target.value,
                          }))
                        }
                        aria-label="Breakpoint Request Method"
                        data-testid="bp-method-select"
                      >
                        {methodOptions.map((m) => (
                          <option key={m} value={m}>
                            {m}
                          </option>
                        ))}
                      </select>

                      <input
                        type="text"
                        className="text-input mono composer-url-input"
                        value={activeDraft.url}
                        onChange={(e) => handleUrlChange(e.target.value)}
                        aria-label="Breakpoint Request URL"
                        data-testid="bp-url-input"
                      />
                    </div>
                  ) : (
                    <div className="bp-response-header-bar">
                      <div
                        className="bp-response-req-summary mono truncate"
                        title={`${selectedItem.method} ${selectedItem.url}`}
                        data-testid="bp-response-req-summary"
                      >
                        <span className={`method-tag method-${selectedItem.method.toLowerCase()}`}>
                          {selectedItem.method}
                        </span>{" "}
                        <span>{selectedItem.url}</span>
                      </div>

                      <div className="bp-status-edit-row">
                        <label htmlFor="bp-status-code-input" className="bp-status-label">
                          Status Code
                        </label>
                        <input
                          id="bp-status-code-input"
                          type="number"
                          min={100}
                          max={599}
                          className="text-input mono bp-status-input"
                          value={activeDraft.statusCodeText}
                          onChange={(e) =>
                            mutateDraft((prev) => ({
                              ...prev,
                              statusCodeText: e.target.value,
                            }))
                          }
                          aria-label="Response Status Code"
                          data-testid="bp-status-code-input"
                        />
                        <div className="bp-status-presets" aria-label="Quick status presets">
                          {QUICK_RESPONSE_STATUSES.map((code) => (
                            <button
                              key={code}
                              type="button"
                              className={`btn-xs mono ${
                                activeDraft.statusCodeText === String(code) ? "btn-xs-active" : ""
                              }`}
                              onClick={() =>
                                mutateDraft((prev) => ({
                                  ...prev,
                                  statusCodeText: String(code),
                                }))
                              }
                            >
                              {code}
                            </button>
                          ))}
                        </div>
                      </div>
                    </div>
                  )}
                </div>

                {/* Editor Subtabs */}
                <div className="subtab-bar">
                  <span className="subtab-heading">
                    {selectedItem.phase === "request" ? "Mutate Request" : "Mutate Response"}
                  </span>
                  <div className="subtab-list" role="tablist" aria-label="Breakpoint editor tabs">
                    {selectedItem.phase === "request" && (
                      <>
                        <button
                          type="button"
                          role="tab"
                          aria-selected={editorTab === "params"}
                          className={`subtab-btn ${editorTab === "params" ? "subtab-btn-active" : ""}`}
                          onClick={() => setEditorTab("params")}
                          data-testid="bp-tab-params"
                        >
                          Query Params
                          {activeDraft.queryParams.length > 0 && (
                            <span className="subtab-count">
                              {enabledParamCount}/{activeDraft.queryParams.length}
                            </span>
                          )}
                        </button>
                        <button
                          type="button"
                          role="tab"
                          aria-selected={editorTab === "cookies"}
                          className={`subtab-btn ${editorTab === "cookies" ? "subtab-btn-active" : ""}`}
                          onClick={() => setEditorTab("cookies")}
                          data-testid="bp-tab-cookies"
                        >
                          Cookies
                          {activeDraft.cookies.length > 0 && (
                            <span className="subtab-count">
                              {enabledCookieCount}/{activeDraft.cookies.length}
                            </span>
                          )}
                        </button>
                      </>
                    )}
                    <button
                      type="button"
                      role="tab"
                      aria-selected={editorTab === "headers"}
                      className={`subtab-btn ${editorTab === "headers" ? "subtab-btn-active" : ""}`}
                      onClick={() => setEditorTab("headers")}
                      data-testid="bp-tab-headers"
                    >
                      Headers
                      {activeDraft.headers.length > 0 && (
                        <span className="subtab-count">{enabledHeaderCount}</span>
                      )}
                    </button>
                    <button
                      type="button"
                      role="tab"
                      aria-selected={editorTab === "body"}
                      className={`subtab-btn ${editorTab === "body" ? "subtab-btn-active" : ""}`}
                      onClick={() => setEditorTab("body")}
                      data-testid="bp-tab-body"
                    >
                      Body
                      {activeDraft.bodyText.length > 0 && (
                        <span className="subtab-count">{activeDraft.bodyText.length} B</span>
                      )}
                    </button>
                  </div>
                </div>

                {/* Editor Body Scroll */}
                <div className="composer-pane-scroll">
                  {selectedItem.phase === "request" && editorTab === "params" && (
                    <div className="composer-kv-section" data-testid="bp-params-panel">
                      <div className="composer-kv-toolbar">
                        <span className="composer-hint">
                          Two-way synced with the URL bar. Unchecking omits the param mid-flight.
                        </span>
                        <button
                          type="button"
                          className="btn-xs"
                          onClick={() =>
                            handleQueryParamsUpdate((rows) => [
                              ...rows,
                              { id: nextComposerId("bpq"), key: "", value: "", enabled: true },
                            ])
                          }
                          data-testid="bp-add-param-btn"
                        >
                          <PlusIcon size={11} />
                          <span>Add Param</span>
                        </button>
                      </div>

                      {activeDraft.queryParams.length === 0 ? (
                        <div className="inspector-empty-sub">
                          No query parameters on this request.
                        </div>
                      ) : (
                        <table className="kv-table composer-edit-table">
                          <thead>
                            <tr>
                              <th style={{ width: 34 }}>On</th>
                              <th style={{ width: "38%" }}>Key</th>
                              <th>Value</th>
                              <th style={{ width: 34 }} />
                            </tr>
                          </thead>
                          <tbody>
                            {activeDraft.queryParams.map((row, idx) => (
                              <tr
                                key={row.id}
                                className={row.enabled ? "" : "composer-row-disabled"}
                              >
                                <td className="composer-check-cell">
                                  <input
                                    type="checkbox"
                                    checked={row.enabled}
                                    onChange={(e) =>
                                      handleQueryParamsUpdate((rows) =>
                                        rows.map((r) =>
                                          r.id === row.id
                                            ? { ...r, enabled: e.target.checked }
                                            : r,
                                        ),
                                      )
                                    }
                                    aria-label={`Enable query parameter ${row.key || idx + 1}`}
                                    data-testid={`bp-param-toggle-${idx}`}
                                  />
                                </td>
                                <td>
                                  <input
                                    type="text"
                                    className="composer-cell-input mono"
                                    value={row.key}
                                    onChange={(e) =>
                                      handleQueryParamsUpdate((rows) =>
                                        rows.map((r) =>
                                          r.id === row.id ? { ...r, key: e.target.value } : r,
                                        ),
                                      )
                                    }
                                    placeholder="key"
                                    aria-label={`Query parameter key ${idx + 1}`}
                                    data-testid={`bp-param-key-${idx}`}
                                  />
                                </td>
                                <td>
                                  <input
                                    type="text"
                                    className="composer-cell-input mono"
                                    value={row.value}
                                    onChange={(e) =>
                                      handleQueryParamsUpdate((rows) =>
                                        rows.map((r) =>
                                          r.id === row.id ? { ...r, value: e.target.value } : r,
                                        ),
                                      )
                                    }
                                    placeholder="value"
                                    aria-label={`Query parameter value ${idx + 1}`}
                                    data-testid={`bp-param-value-${idx}`}
                                  />
                                </td>
                                <td>
                                  <button
                                    type="button"
                                    className="rule-delete-btn"
                                    onClick={() =>
                                      handleQueryParamsUpdate((rows) =>
                                        rows.filter((r) => r.id !== row.id),
                                      )
                                    }
                                    aria-label={`Remove query parameter ${row.key || idx + 1}`}
                                  >
                                    <TrashIcon size={12} />
                                  </button>
                                </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      )}
                    </div>
                  )}

                  {selectedItem.phase === "request" && editorTab === "cookies" && (
                    <div className="composer-kv-section" data-testid="bp-cookies-panel">
                      <div className="composer-kv-toolbar">
                        <span className="composer-hint">
                          Toggle or mutate cookies before forwarding the request upstream.
                        </span>
                        <button
                          type="button"
                          className="btn-xs"
                          onClick={() =>
                            handleCookiesUpdate((rows) => [
                              ...rows,
                              { id: nextComposerId("bpc"), name: "", value: "", enabled: true },
                            ])
                          }
                          data-testid="bp-add-cookie-btn"
                        >
                          <PlusIcon size={11} />
                          <span>Add Cookie</span>
                        </button>
                      </div>

                      {activeDraft.cookies.length === 0 ? (
                        <div className="inspector-empty-sub">No request cookies captured.</div>
                      ) : (
                        <table className="kv-table composer-edit-table">
                          <thead>
                            <tr>
                              <th style={{ width: 34 }}>On</th>
                              <th style={{ width: "38%" }}>Name</th>
                              <th>Value</th>
                              <th style={{ width: 34 }} />
                            </tr>
                          </thead>
                          <tbody>
                            {activeDraft.cookies.map((row, idx) => (
                              <tr
                                key={row.id}
                                className={row.enabled ? "" : "composer-row-disabled"}
                              >
                                <td className="composer-check-cell">
                                  <input
                                    type="checkbox"
                                    checked={row.enabled}
                                    onChange={(e) =>
                                      handleCookiesUpdate((rows) =>
                                        rows.map((r) =>
                                          r.id === row.id
                                            ? { ...r, enabled: e.target.checked }
                                            : r,
                                        ),
                                      )
                                    }
                                    aria-label={`Enable cookie ${row.name || idx + 1}`}
                                    data-testid={`bp-cookie-toggle-${idx}`}
                                  />
                                </td>
                                <td>
                                  <input
                                    type="text"
                                    className="composer-cell-input mono"
                                    value={row.name}
                                    onChange={(e) =>
                                      handleCookiesUpdate((rows) =>
                                        rows.map((r) =>
                                          r.id === row.id ? { ...r, name: e.target.value } : r,
                                        ),
                                      )
                                    }
                                    placeholder="session_id"
                                    aria-label={`Cookie name ${idx + 1}`}
                                    data-testid={`bp-cookie-name-${idx}`}
                                  />
                                </td>
                                <td>
                                  <input
                                    type="text"
                                    className="composer-cell-input mono"
                                    value={row.value}
                                    onChange={(e) =>
                                      handleCookiesUpdate((rows) =>
                                        rows.map((r) =>
                                          r.id === row.id ? { ...r, value: e.target.value } : r,
                                        ),
                                      )
                                    }
                                    placeholder="value"
                                    aria-label={`Cookie value ${idx + 1}`}
                                    data-testid={`bp-cookie-value-${idx}`}
                                  />
                                </td>
                                <td>
                                  <button
                                    type="button"
                                    className="rule-delete-btn"
                                    onClick={() =>
                                      handleCookiesUpdate((rows) =>
                                        rows.filter((r) => r.id !== row.id),
                                      )
                                    }
                                    aria-label={`Remove cookie ${row.name || idx + 1}`}
                                  >
                                    <TrashIcon size={12} />
                                  </button>
                                </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      )}
                    </div>
                  )}

                  {editorTab === "headers" && (
                    <div className="composer-kv-section" data-testid="bp-headers-panel">
                      <div className="composer-kv-toolbar">
                        <span className="composer-hint">
                          {selectedItem.phase === "request"
                            ? "Request headers (Cookie, Host, and Content-Length are managed separately)."
                            : "Response headers (Content-Length is recalculated automatically on modify)."}
                        </span>
                        <button
                          type="button"
                          className="btn-xs"
                          onClick={() =>
                            handleHeadersUpdate((rows) => [
                              ...rows,
                              { id: nextComposerId("bph"), key: "", value: "", enabled: true },
                            ])
                          }
                          data-testid="bp-add-header-btn"
                        >
                          <PlusIcon size={11} />
                          <span>Add Header</span>
                        </button>
                      </div>

                      {activeDraft.headers.length === 0 ? (
                        <div className="inspector-empty-sub">No editable headers.</div>
                      ) : (
                        <table className="kv-table composer-edit-table">
                          <thead>
                            <tr>
                              <th style={{ width: 34 }}>On</th>
                              <th style={{ width: "38%" }}>Header</th>
                              <th>Value</th>
                              <th style={{ width: 34 }} />
                            </tr>
                          </thead>
                          <tbody>
                            {activeDraft.headers.map((row, idx) => (
                              <tr
                                key={row.id}
                                className={row.enabled ? "" : "composer-row-disabled"}
                              >
                                <td className="composer-check-cell">
                                  <input
                                    type="checkbox"
                                    checked={row.enabled}
                                    onChange={(e) =>
                                      handleHeadersUpdate((rows) =>
                                        rows.map((r) =>
                                          r.id === row.id
                                            ? { ...r, enabled: e.target.checked }
                                            : r,
                                        ),
                                      )
                                    }
                                    aria-label={`Enable header ${row.key || idx + 1}`}
                                    data-testid={`bp-header-toggle-${idx}`}
                                  />
                                </td>
                                <td>
                                  <input
                                    type="text"
                                    className="composer-cell-input mono"
                                    value={row.key}
                                    onChange={(e) =>
                                      handleHeadersUpdate((rows) =>
                                        rows.map((r) =>
                                          r.id === row.id ? { ...r, key: e.target.value } : r,
                                        ),
                                      )
                                    }
                                    placeholder="X-Custom-Header"
                                    aria-label={`Header key ${idx + 1}`}
                                    data-testid={`bp-header-key-${idx}`}
                                  />
                                </td>
                                <td>
                                  <input
                                    type="text"
                                    className="composer-cell-input mono"
                                    value={row.value}
                                    onChange={(e) =>
                                      handleHeadersUpdate((rows) =>
                                        rows.map((r) =>
                                          r.id === row.id ? { ...r, value: e.target.value } : r,
                                        ),
                                      )
                                    }
                                    placeholder="value"
                                    aria-label={`Header value ${idx + 1}`}
                                    data-testid={`bp-header-value-${idx}`}
                                  />
                                </td>
                                <td>
                                  <button
                                    type="button"
                                    className="rule-delete-btn"
                                    onClick={() =>
                                      handleHeadersUpdate((rows) =>
                                        rows.filter((r) => r.id !== row.id),
                                      )
                                    }
                                    aria-label={`Remove header ${row.key || idx + 1}`}
                                  >
                                    <TrashIcon size={12} />
                                  </button>
                                </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      )}
                    </div>
                  )}

                  {editorTab === "body" && (
                    <div className="composer-body-panel" data-testid="bp-body-panel">
                      <div className="composer-body-mode-bar">
                        <span className="composer-hint">
                          {selectedItem.phase === "request"
                            ? "Decoded Request Body (UTF-8)"
                            : "Decoded Response Body (UTF-8)"}
                        </span>

                        <div className="composer-json-tools">
                          {(selectedItem.phase === "request"
                            ? selectedItem.request_body_truncated
                            : selectedItem.response_body_truncated) && (
                            <span className="meta-chip composer-json-invalid">
                              Truncated Body
                            </span>
                          )}
                          {jsonValidation.looksJson && (
                            <span
                              className={`meta-chip ${
                                jsonValidation.valid
                                  ? "composer-json-valid"
                                  : "composer-json-invalid"
                              }`}
                              data-testid="bp-json-status"
                            >
                              {jsonValidation.valid ? "Valid JSON" : "Invalid JSON"}
                            </span>
                          )}
                          <button
                            type="button"
                            className="btn-xs"
                            onClick={handleFormatJson}
                            data-testid="bp-format-json-btn"
                          >
                            Format JSON
                          </button>
                        </div>
                      </div>

                      {jsonFormatError && (
                        <div className="alert-banner alert-banner-error" role="alert">
                          <AlertTriangleIcon size={13} />
                          <span>JSON Format Error: {jsonFormatError}</span>
                        </div>
                      )}

                      <textarea
                        className="textarea-input mono composer-body-textarea"
                        rows={12}
                        value={activeDraft.bodyText}
                        onChange={(e) => {
                          setJsonFormatError(null);
                          mutateDraft((prev) => ({
                            ...prev,
                            bodyText: e.target.value,
                            bodyDirty: true,
                          }));
                        }}
                        placeholder={
                          selectedItem.phase === "request"
                            ? "Enter or mutate request payload…"
                            : "Enter or mutate response payload…"
                        }
                        aria-label={
                          selectedItem.phase === "request"
                            ? "Decoded Request Body"
                            : "Decoded Response Body"
                        }
                        data-testid="bp-body-textarea"
                      />
                    </div>
                  )}
                </div>

                {/* Action Bar */}
                <div className="bp-action-bar">
                  <button
                    type="button"
                    className="btn btn-primary"
                    disabled={saving}
                    onClick={() => void handleExecuteModified()}
                    data-testid="bp-resolve-modify-btn"
                  >
                    <PlayIcon size={11} />
                    <span>Execute / Forward Modified</span>
                  </button>

                  <button
                    type="button"
                    className="btn"
                    disabled={saving}
                    onClick={() => void handlePassthrough()}
                    data-testid="bp-resolve-forward-btn"
                  >
                    <span>Passthrough Unmodified</span>
                  </button>

                  <div className="bp-action-spacer" />

                  <button
                    type="button"
                    className="btn btn-danger-outline"
                    disabled={saving}
                    onClick={() => void handleAbort502()}
                    data-testid="bp-resolve-abort-502-btn"
                  >
                    <BanIcon size={11} />
                    <span>Abort (502)</span>
                  </button>

                  <button
                    type="button"
                    className="btn btn-danger-outline"
                    disabled={saving}
                    onClick={() => void handleDropTcp()}
                    data-testid="bp-resolve-drop-btn"
                  >
                    <span>Drop TCP</span>
                  </button>
                </div>
              </>
            )}
          </section>
        </div>
      </div>
    </div>
  );
}
