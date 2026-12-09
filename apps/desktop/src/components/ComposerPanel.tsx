import { useEffect, useMemo, useState, type KeyboardEvent as ReactKeyboardEvent } from "react";
import type { ComposeRequestSpec, ComposeResponseResult } from "../types/netpane";
import {
  buildComposeRequestSpec,
  buildResponseBodySlice,
  buildUrlWithQueryParams,
  COMPOSER_HTTP_METHODS,
  deriveTabTitle,
  formatJsonText,
  mergeSetCookiesIntoRequestCookies,
  nextComposerId,
  parseFormUrlEncodedRows,
  serializeFormUrlEncodedRows,
  syncQueryParamsFromUrl,
  validateJsonText,
  findResponseContentType,
  type ComposerAuthMode,
  type ComposerBodyMode,
  type ComposerCookieRow,
  type ComposerParamRow,
  type ComposerTabState,
} from "../utils/composerUtils";
import { formatBytes, formatDuration, formatMatchedRuleAction } from "../utils/format";
import { BodyViewer } from "./BodyViewers";
import {
  AlertTriangleIcon,
  CheckIcon,
  CloseIcon,
  CopyIcon,
  ExternalLinkIcon,
  PlusIcon,
  SendIcon,
  TrashIcon,
} from "./Icons";

type ComposerRequestSubTab = "params" | "cookies" | "headers" | "auth" | "body";
type ComposerResponseSubTab = "body" | "cookies" | "headers";

export interface ComposerPanelProps {
  open: boolean;
  tabs: ComposerTabState[];
  activeTabId: string | null;
  onClose: () => void;
  onSelectTab: (tabId: string) => void;
  onNewTab: () => void;
  onDuplicateTab: (tabId: string) => void;
  onCloseTab: (tabId: string) => void;
  onUpdateTab: (tabId: string, updater: (prev: ComposerTabState) => ComposerTabState) => void;
  onSendRequest: (spec: ComposeRequestSpec) => Promise<ComposeResponseResult>;
  onJumpToFlow: (flowId: number) => void;
}

function getResponseStatusTone(code: number): string {
  if (code >= 200 && code < 300) return "ok";
  if (code >= 300 && code < 400) return "redirect";
  if (code >= 400 && code < 500) return "client-err";
  if (code >= 500) return "server-err";
  return "ok";
}

export function ComposerPanel({
  open,
  tabs,
  activeTabId,
  onClose,
  onSelectTab,
  onNewTab,
  onDuplicateTab,
  onCloseTab,
  onUpdateTab,
  onSendRequest,
  onJumpToFlow,
}: ComposerPanelProps) {
  const [reqSubTab, setReqSubTab] = useState<ComposerRequestSubTab>("params");
  const [resSubTab, setResSubTab] = useState<ComposerResponseSubTab>("body");
  const [cookieAppliedNotice, setCookieAppliedNotice] = useState<string | null>(null);
  const [jsonFormatError, setJsonFormatError] = useState<string | null>(null);

  const activeTab = useMemo(() => {
    if (tabs.length === 0) return null;
    return tabs.find((t) => t.id === activeTabId) ?? tabs[0];
  }, [tabs, activeTabId]);

  useEffect(() => {
    setCookieAppliedNotice(null);
    setJsonFormatError(null);
  }, [activeTab?.id]);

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

  const jsonValidation = useMemo(() => {
    if (!activeTab || activeTab.bodyMode !== "json") {
      return { valid: true, error: null };
    }
    return validateJsonText(activeTab.bodyText);
  }, [activeTab]);

  const responseBodySlice = useMemo(() => {
    if (!activeTab?.response) return null;
    return buildResponseBodySlice(activeTab.response);
  }, [activeTab?.response]);

  const responseContentType = useMemo(() => {
    if (!activeTab?.response) return null;
    return findResponseContentType(activeTab.response.response_headers);
  }, [activeTab?.response]);

  if (!open || !activeTab) {
    return null;
  }

  const mutateActiveTab = (updater: (prev: ComposerTabState) => ComposerTabState) => {
    onUpdateTab(activeTab.id, updater);
  };

  const handleSend = async () => {
    const trimmedUrl = activeTab.url.trim();
    if (!trimmedUrl) {
      mutateActiveTab((prev) => ({
        ...prev,
        error: "Please enter a request URL before sending.",
      }));
      return;
    }

    const spec = buildComposeRequestSpec(activeTab);
    mutateActiveTab((prev) => ({
      ...prev,
      sending: true,
      error: null,
    }));

    try {
      const result = await onSendRequest(spec);
      mutateActiveTab((prev) => ({
        ...prev,
        sending: false,
        error: null,
        response: result,
      }));
    } catch (err: unknown) {
      mutateActiveTab((prev) => ({
        ...prev,
        sending: false,
        error: err instanceof Error ? err.message : "Request execution failed.",
      }));
    }
  };

  const handlePanelKeyDown = (e: ReactKeyboardEvent<HTMLDivElement>) => {
    if ((e.metaKey || e.ctrlKey) && e.key === "Enter") {
      e.preventDefault();
      if (!activeTab.sending) {
        void handleSend();
      }
    }
  };

  const handleUrlChange = (nextUrl: string) => {
    mutateActiveTab((prev) => ({
      ...prev,
      url: nextUrl,
      title: deriveTabTitle(prev.method, nextUrl, prev.title),
      queryParams: syncQueryParamsFromUrl(nextUrl, prev.queryParams),
    }));
  };

  const handleQueryParamsUpdate = (
    updater: (rows: ComposerParamRow[]) => ComposerParamRow[],
  ) => {
    mutateActiveTab((prev) => {
      const nextParams = updater(prev.queryParams);
      const nextUrl = buildUrlWithQueryParams(prev.url, nextParams);
      return {
        ...prev,
        queryParams: nextParams,
        url: nextUrl,
        title: deriveTabTitle(prev.method, nextUrl, prev.title),
      };
    });
  };

  const handleCookiesUpdate = (
    updater: (rows: ComposerCookieRow[]) => ComposerCookieRow[],
  ) => {
    mutateActiveTab((prev) => ({
      ...prev,
      cookies: updater(prev.cookies),
    }));
  };

  const handleHeadersUpdate = (
    updater: (rows: ComposerParamRow[]) => ComposerParamRow[],
  ) => {
    mutateActiveTab((prev) => ({
      ...prev,
      headers: updater(prev.headers),
    }));
  };

  const handleFormFieldsUpdate = (
    updater: (rows: ComposerParamRow[]) => ComposerParamRow[],
  ) => {
    mutateActiveTab((prev) => {
      const nextFields = updater(prev.formFields);
      return {
        ...prev,
        formFields: nextFields,
        bodyText: serializeFormUrlEncodedRows(nextFields),
      };
    });
  };

  const handleBodyModeChange = (nextMode: ComposerBodyMode) => {
    setJsonFormatError(null);
    mutateActiveTab((prev) => {
      if (nextMode === "form_urlencoded") {
        const nextFormFields =
          prev.formFields.length > 0
            ? prev.formFields
            : parseFormUrlEncodedRows(prev.bodyText);
        return {
          ...prev,
          bodyMode: nextMode,
          formFields: nextFormFields,
        };
      }
      if (prev.bodyMode === "form_urlencoded" && (nextMode === "raw" || nextMode === "json")) {
        return {
          ...prev,
          bodyMode: nextMode,
          bodyText: prev.bodyText || serializeFormUrlEncodedRows(prev.formFields),
        };
      }
      return {
        ...prev,
        bodyMode: nextMode,
      };
    });
  };

  const handleFormatJson = () => {
    const res = formatJsonText(activeTab.bodyText);
    if (res.error) {
      setJsonFormatError(res.error);
      return;
    }
    setJsonFormatError(null);
    mutateActiveTab((prev) => ({
      ...prev,
      bodyText: res.formatted,
    }));
  };

  const handleApplySetCookies = () => {
    if (!activeTab.response || activeTab.response.set_cookies.length === 0) {
      return;
    }
    const count = activeTab.response.set_cookies.length;
    mutateActiveTab((prev) => ({
      ...prev,
      cookies: mergeSetCookiesIntoRequestCookies(prev.cookies, prev.response?.set_cookies ?? []),
    }));
    setCookieAppliedNotice(
      `Applied ${count} ${count === 1 ? "cookie" : "cookies"} to Request Cookies.`,
    );
    window.setTimeout(() => setCookieAppliedNotice(null), 2600);
  };

  const enabledQueryCount = activeTab.queryParams.filter((p) => p.enabled && p.key.trim()).length;
  const enabledCookieCount = activeTab.cookies.filter((c) => c.enabled && c.name.trim()).length;
  const enabledHeaderCount = activeTab.headers.filter((h) => h.enabled && h.key.trim()).length;
  const responseRuleHit = formatMatchedRuleAction(activeTab.response?.matched_rule_action);

  return (
    <div
      className="modal-backdrop composer-backdrop"
      role="presentation"
      onClick={onClose}
      data-testid="composer-backdrop"
    >
      <div
        className="composer-dialog"
        role="dialog"
        aria-modal="true"
        aria-label="Request Composer"
        data-testid="composer-panel"
        onClick={(e) => e.stopPropagation()}
        onKeyDown={handlePanelKeyDown}
      >
        {/* Multi-Tab Bar */}
        <div className="composer-tabbar">
          <div className="composer-tabs-scroll" role="tablist" aria-label="Composer request tabs">
            {tabs.map((tab) => {
              const isActive = tab.id === activeTab.id;
              return (
                <div
                  key={tab.id}
                  role="tab"
                  aria-selected={isActive}
                  tabIndex={0}
                  className={`composer-tab ${isActive ? "composer-tab-active" : ""}`}
                  data-testid={`composer-tab-${tab.id}`}
                  onClick={() => onSelectTab(tab.id)}
                  onKeyDown={(e) => {
                    if (e.key === "Enter" || e.key === " ") {
                      e.preventDefault();
                      onSelectTab(tab.id);
                    }
                  }}
                >
                  <span className={`method-tag method-${tab.method.toLowerCase()} mono composer-tab-method`}>
                    {tab.method}
                  </span>
                  <span className="composer-tab-title truncate" title={tab.url || tab.title}>
                    {tab.title}
                  </span>
                  <button
                    type="button"
                    className="composer-tab-action"
                    onClick={(e) => {
                      e.stopPropagation();
                      onDuplicateTab(tab.id);
                    }}
                    title={`Duplicate ${tab.title}`}
                    aria-label={`Duplicate tab ${tab.title}`}
                  >
                    <CopyIcon size={10} />
                  </button>
                  <button
                    type="button"
                    className="composer-tab-action"
                    onClick={(e) => {
                      e.stopPropagation();
                      onCloseTab(tab.id);
                    }}
                    title={`Close ${tab.title}`}
                    aria-label={`Close tab ${tab.title}`}
                  >
                    <CloseIcon size={10} />
                  </button>
                </div>
              );
            })}

            <button
              type="button"
              className="composer-new-tab-btn"
              onClick={onNewTab}
              data-testid="composer-new-tab-btn"
              title="Open new blank request tab"
            >
              <PlusIcon size={12} />
              <span>New Request</span>
            </button>
          </div>

          <button
            type="button"
            className="btn-icon-close"
            onClick={onClose}
            aria-label="Close request composer"
            data-testid="composer-close-btn"
          >
            <CloseIcon size={12} />
          </button>
        </div>

        {/* Request URL & Execution Bar */}
        <div className="composer-request-bar">
          <div className="composer-url-row">
            <select
              className={`select-input composer-method-select mono method-${activeTab.method.toLowerCase()}`}
              value={activeTab.method}
              onChange={(e) =>
                mutateActiveTab((prev) => ({
                  ...prev,
                  method: e.target.value,
                  title: deriveTabTitle(e.target.value, prev.url, prev.title),
                }))
              }
              aria-label="Request Method"
              data-testid="composer-method-select"
            >
              {COMPOSER_HTTP_METHODS.map((m) => (
                <option key={m} value={m}>
                  {m}
                </option>
              ))}
            </select>

            <input
              type="text"
              className="text-input mono composer-url-input"
              value={activeTab.url}
              onChange={(e) => handleUrlChange(e.target.value)}
              placeholder="https://api.example.com/v1/resource?page=1"
              aria-label="Request URL"
              data-testid="composer-url-input"
            />

            <button
              type="button"
              className="btn btn-primary composer-send-btn"
              disabled={activeTab.sending}
              onClick={() => void handleSend()}
              data-testid="composer-send-btn"
              title="Send composed request (Ctrl+Enter / Cmd+Enter)"
            >
              <SendIcon size={12} />
              <span>{activeTab.sending ? "Sending…" : "Send"}</span>
              <kbd className="kbd">⌘↵</kbd>
            </button>
          </div>

          <div className="composer-options-row">
            <label className="rule-checkbox-row">
              <input
                type="checkbox"
                checked={activeTab.applyTrafficRules}
                onChange={(e) =>
                  mutateActiveTab((prev) => ({
                    ...prev,
                    applyTrafficRules: e.target.checked,
                  }))
                }
                data-testid="composer-apply-rules-checkbox"
              />
              <span>Apply Netpane Rules</span>
            </label>

            <label className="rule-checkbox-row">
              <input
                type="checkbox"
                checked={activeTab.followRedirects}
                onChange={(e) =>
                  mutateActiveTab((prev) => ({
                    ...prev,
                    followRedirects: e.target.checked,
                  }))
                }
                data-testid="composer-follow-redirects-checkbox"
              />
              <span>Follow Redirects</span>
            </label>

            <label className="composer-timeout-label">
              <span>Timeout (ms)</span>
              <input
                type="number"
                min={500}
                max={300_000}
                step={500}
                className="text-input mono composer-timeout-input"
                value={activeTab.timeoutMs}
                onChange={(e) => {
                  const parsed = Number(e.target.value);
                  mutateActiveTab((prev) => ({
                    ...prev,
                    timeoutMs: Number.isFinite(parsed) && parsed > 0 ? parsed : 30_000,
                  }));
                }}
                aria-label="Request Timeout (ms)"
              />
            </label>

            {activeTab.parentFlowId !== null && (
              <span
                className="composer-parent-pill mono"
                data-testid="composer-parent-flow-badge"
              >
                Cloned from Flow #{activeTab.parentFlowId}
              </span>
            )}
          </div>
        </div>

        {/* Split Request / Response Workspace */}
        <div className="composer-workspace">
          {/* LEFT: Request Builder */}
          <div className="composer-pane composer-request-pane" aria-label="Request builder">
            <div className="subtab-bar">
              <span className="subtab-heading">Request</span>
              <div className="subtab-list" role="tablist" aria-label="Composer request sections">
                <button
                  type="button"
                  role="tab"
                  aria-selected={reqSubTab === "params"}
                  className={`subtab-btn ${reqSubTab === "params" ? "subtab-btn-active" : ""}`}
                  onClick={() => setReqSubTab("params")}
                  data-testid="composer-req-tab-params"
                >
                  Query Params
                  {activeTab.queryParams.length > 0 && (
                    <span className="subtab-count">{enabledQueryCount}/{activeTab.queryParams.length}</span>
                  )}
                </button>
                <button
                  type="button"
                  role="tab"
                  aria-selected={reqSubTab === "cookies"}
                  className={`subtab-btn ${reqSubTab === "cookies" ? "subtab-btn-active" : ""}`}
                  onClick={() => setReqSubTab("cookies")}
                  data-testid="composer-req-tab-cookies"
                >
                  Cookies
                  {activeTab.cookies.length > 0 && (
                    <span className="subtab-count">{activeTab.cookies.length}</span>
                  )}
                </button>
                <button
                  type="button"
                  role="tab"
                  aria-selected={reqSubTab === "headers"}
                  className={`subtab-btn ${reqSubTab === "headers" ? "subtab-btn-active" : ""}`}
                  onClick={() => setReqSubTab("headers")}
                  data-testid="composer-req-tab-headers"
                >
                  Headers
                  {activeTab.headers.length > 0 && (
                    <span className="subtab-count">{enabledHeaderCount}</span>
                  )}
                </button>
                <button
                  type="button"
                  role="tab"
                  aria-selected={reqSubTab === "auth"}
                  className={`subtab-btn ${reqSubTab === "auth" ? "subtab-btn-active" : ""}`}
                  onClick={() => setReqSubTab("auth")}
                  data-testid="composer-req-tab-auth"
                >
                  Auth
                  {activeTab.authMode !== "none" && (
                    <span className="subtab-count">{activeTab.authMode}</span>
                  )}
                </button>
                <button
                  type="button"
                  role="tab"
                  aria-selected={reqSubTab === "body"}
                  className={`subtab-btn ${reqSubTab === "body" ? "subtab-btn-active" : ""}`}
                  onClick={() => setReqSubTab("body")}
                  data-testid="composer-req-tab-body"
                >
                  Body
                  {activeTab.bodyMode !== "none" && (
                    <span className="subtab-count">{activeTab.bodyMode === "form_urlencoded" ? "form" : activeTab.bodyMode}</span>
                  )}
                </button>
              </div>
            </div>

            <div className="composer-pane-scroll">
              {reqSubTab === "params" && (
                <div className="composer-kv-section" data-testid="composer-params-panel">
                  <div className="composer-kv-toolbar">
                    <span className="composer-hint">
                      Two-way synced with the URL bar. Unchecking omits the parameter without deleting it.
                    </span>
                    <button
                      type="button"
                      className="btn-xs"
                      onClick={() =>
                        handleQueryParamsUpdate((rows) => [
                          ...rows,
                          { id: nextComposerId("qp"), key: "", value: "", enabled: true },
                        ])
                      }
                      data-testid="composer-add-param-btn"
                    >
                      <PlusIcon size={11} />
                      <span>Add Param</span>
                    </button>
                  </div>

                  {activeTab.queryParams.length === 0 ? (
                    <div className="inspector-empty-sub">
                      No query parameters. Click &ldquo;Add Param&rdquo; or append <code className="inline-code">?key=value</code> to the URL.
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
                        {activeTab.queryParams.map((row, idx) => (
                          <tr
                            key={row.id}
                            className={!row.enabled ? "composer-row-disabled" : ""}
                          >
                            <td className="composer-check-cell">
                              <input
                                type="checkbox"
                                checked={row.enabled}
                                onChange={(e) =>
                                  handleQueryParamsUpdate((rows) =>
                                    rows.map((r) =>
                                      r.id === row.id ? { ...r, enabled: e.target.checked } : r,
                                    ),
                                  )
                                }
                                aria-label={`Enable param ${row.key || idx + 1}`}
                                data-testid={`composer-param-toggle-${idx}`}
                              />
                            </td>
                            <td>
                              <input
                                type="text"
                                className="composer-cell-input mono"
                                value={row.key}
                                placeholder="key"
                                onChange={(e) =>
                                  handleQueryParamsUpdate((rows) =>
                                    rows.map((r) =>
                                      r.id === row.id ? { ...r, key: e.target.value } : r,
                                    ),
                                  )
                                }
                                aria-label={`Param key ${idx + 1}`}
                                data-testid={`composer-param-key-${idx}`}
                              />
                            </td>
                            <td>
                              <input
                                type="text"
                                className="composer-cell-input mono"
                                value={row.value}
                                placeholder="value"
                                onChange={(e) =>
                                  handleQueryParamsUpdate((rows) =>
                                    rows.map((r) =>
                                      r.id === row.id ? { ...r, value: e.target.value } : r,
                                    ),
                                  )
                                }
                                aria-label={`Param value ${idx + 1}`}
                                data-testid={`composer-param-value-${idx}`}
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
                                aria-label={`Delete param ${row.key || idx + 1}`}
                              >
                                <TrashIcon size={11} />
                              </button>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  )}
                </div>
              )}

              {reqSubTab === "cookies" && (
                <div className="composer-kv-section" data-testid="composer-cookies-panel">
                  <div className="composer-kv-toolbar">
                    <span className="composer-hint">
                      Toggle individual cookies on/off or edit values without hand-editing raw <code className="inline-code">Cookie</code> headers.
                    </span>
                    <button
                      type="button"
                      className="btn-xs"
                      onClick={() =>
                        handleCookiesUpdate((rows) => [
                          ...rows,
                          { id: nextComposerId("ck"), name: "", value: "", enabled: true },
                        ])
                      }
                      data-testid="composer-add-cookie-btn"
                    >
                      <PlusIcon size={11} />
                      <span>Add Cookie</span>
                    </button>
                  </div>

                  {activeTab.cookies.length === 0 ? (
                    <div className="inspector-empty-sub">
                      No request cookies. Click &ldquo;Add Cookie&rdquo; or apply <code className="inline-code">Set-Cookie</code> values from a response.
                    </div>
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
                        {activeTab.cookies.map((row, idx) => (
                          <tr
                            key={row.id}
                            className={!row.enabled ? "composer-row-disabled" : ""}
                          >
                            <td className="composer-check-cell">
                              <input
                                type="checkbox"
                                checked={row.enabled}
                                onChange={(e) =>
                                  handleCookiesUpdate((rows) =>
                                    rows.map((r) =>
                                      r.id === row.id ? { ...r, enabled: e.target.checked } : r,
                                    ),
                                  )
                                }
                                aria-label={`Enable cookie ${row.name || idx + 1}`}
                                data-testid={`composer-cookie-toggle-${idx}`}
                              />
                            </td>
                            <td>
                              <input
                                type="text"
                                className="composer-cell-input mono"
                                value={row.name}
                                placeholder="cookie_name"
                                onChange={(e) =>
                                  handleCookiesUpdate((rows) =>
                                    rows.map((r) =>
                                      r.id === row.id ? { ...r, name: e.target.value } : r,
                                    ),
                                  )
                                }
                                aria-label={`Cookie name ${idx + 1}`}
                                data-testid={`composer-cookie-name-${idx}`}
                              />
                            </td>
                            <td>
                              <input
                                type="text"
                                className="composer-cell-input mono"
                                value={row.value}
                                placeholder="value"
                                onChange={(e) =>
                                  handleCookiesUpdate((rows) =>
                                    rows.map((r) =>
                                      r.id === row.id ? { ...r, value: e.target.value } : r,
                                    ),
                                  )
                                }
                                aria-label={`Cookie value ${idx + 1}`}
                                data-testid={`composer-cookie-value-${idx}`}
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
                                aria-label={`Delete cookie ${row.name || idx + 1}`}
                              >
                                <TrashIcon size={11} />
                              </button>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  )}
                </div>
              )}

              {reqSubTab === "headers" && (
                <div className="composer-kv-section" data-testid="composer-headers-panel">
                  <div className="composer-kv-toolbar">
                    <span className="composer-hint">
                      HTTP/2 pseudo-headers, <code className="inline-code">Cookie</code>, <code className="inline-code">Host</code>, and <code className="inline-code">Content-Length</code> are managed automatically.
                    </span>
                    <button
                      type="button"
                      className="btn-xs"
                      onClick={() =>
                        handleHeadersUpdate((rows) => [
                          ...rows,
                          { id: nextComposerId("hdr"), key: "", value: "", enabled: true },
                        ])
                      }
                      data-testid="composer-add-header-btn"
                    >
                      <PlusIcon size={11} />
                      <span>Add Header</span>
                    </button>
                  </div>

                  {activeTab.headers.length === 0 ? (
                    <div className="inspector-empty-sub">
                      No custom request headers. Click &ldquo;Add Header&rdquo; to attach one.
                    </div>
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
                        {activeTab.headers.map((row, idx) => (
                          <tr
                            key={row.id}
                            className={!row.enabled ? "composer-row-disabled" : ""}
                          >
                            <td className="composer-check-cell">
                              <input
                                type="checkbox"
                                checked={row.enabled}
                                onChange={(e) =>
                                  handleHeadersUpdate((rows) =>
                                    rows.map((r) =>
                                      r.id === row.id ? { ...r, enabled: e.target.checked } : r,
                                    ),
                                  )
                                }
                                aria-label={`Enable header ${row.key || idx + 1}`}
                                data-testid={`composer-header-toggle-${idx}`}
                              />
                            </td>
                            <td>
                              <input
                                type="text"
                                className="composer-cell-input mono"
                                value={row.key}
                                placeholder="Header-Name"
                                onChange={(e) =>
                                  handleHeadersUpdate((rows) =>
                                    rows.map((r) =>
                                      r.id === row.id ? { ...r, key: e.target.value } : r,
                                    ),
                                  )
                                }
                                aria-label={`Header key ${idx + 1}`}
                                data-testid={`composer-header-key-${idx}`}
                              />
                            </td>
                            <td>
                              <input
                                type="text"
                                className="composer-cell-input mono"
                                value={row.value}
                                placeholder="value"
                                onChange={(e) =>
                                  handleHeadersUpdate((rows) =>
                                    rows.map((r) =>
                                      r.id === row.id ? { ...r, value: e.target.value } : r,
                                    ),
                                  )
                                }
                                aria-label={`Header value ${idx + 1}`}
                                data-testid={`composer-header-value-${idx}`}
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
                                aria-label={`Delete header ${row.key || idx + 1}`}
                              >
                                <TrashIcon size={11} />
                              </button>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  )}
                </div>
              )}

              {reqSubTab === "auth" && (
                <div className="composer-auth-panel" data-testid="composer-auth-panel">
                  <div className="form-field">
                    <label className="form-label" htmlFor="composer-auth-mode-select">
                      Authorization Type
                    </label>
                    <select
                      id="composer-auth-mode-select"
                      className="select-input"
                      value={activeTab.authMode}
                      onChange={(e) =>
                        mutateActiveTab((prev) => ({
                          ...prev,
                          authMode: e.target.value as ComposerAuthMode,
                        }))
                      }
                      aria-label="Authorization Type"
                      data-testid="composer-auth-mode-select"
                    >
                      <option value="none">No Auth</option>
                      <option value="inherit">Inherit Headers</option>
                      <option value="bearer">Bearer Token</option>
                      <option value="basic">Basic Auth</option>
                    </select>
                  </div>

                  {activeTab.authMode === "bearer" && (
                    <div className="form-field">
                      <label className="form-label" htmlFor="composer-auth-bearer-input">
                        Bearer Token
                      </label>
                      <input
                        id="composer-auth-bearer-input"
                        type="text"
                        className="text-input mono"
                        value={activeTab.bearerToken}
                        onChange={(e) =>
                          mutateActiveTab((prev) => ({
                            ...prev,
                            bearerToken: e.target.value,
                          }))
                        }
                        placeholder="eyJhbGciOiJIUzI1NiIs..."
                        aria-label="Bearer Token"
                        data-testid="composer-auth-bearer-input"
                      />
                      <span className="composer-hint">
                        Sent as <code className="inline-code">Authorization: Bearer &lt;token&gt;</code>.
                      </span>
                    </div>
                  )}

                  {activeTab.authMode === "basic" && (
                    <div className="composer-basic-auth-grid">
                      <div className="form-field">
                        <label className="form-label" htmlFor="composer-auth-basic-user">
                          Username
                        </label>
                        <input
                          id="composer-auth-basic-user"
                          type="text"
                          className="text-input mono"
                          value={activeTab.basicUsername}
                          onChange={(e) =>
                            mutateActiveTab((prev) => ({
                              ...prev,
                              basicUsername: e.target.value,
                            }))
                          }
                          aria-label="Basic Username"
                          data-testid="composer-auth-basic-user"
                        />
                      </div>
                      <div className="form-field">
                        <label className="form-label" htmlFor="composer-auth-basic-pass">
                          Password
                        </label>
                        <input
                          id="composer-auth-basic-pass"
                          type="password"
                          className="text-input mono"
                          value={activeTab.basicPassword}
                          onChange={(e) =>
                            mutateActiveTab((prev) => ({
                              ...prev,
                              basicPassword: e.target.value,
                            }))
                          }
                          aria-label="Basic Password"
                          data-testid="composer-auth-basic-pass"
                        />
                      </div>
                    </div>
                  )}

                  {activeTab.authMode === "inherit" && (
                    <div className="inspector-empty-sub">
                      Uses whatever <code className="inline-code">Authorization</code> header is configured directly in the Headers tab.
                    </div>
                  )}

                  {activeTab.authMode === "none" && (
                    <div className="inspector-empty-sub">
                      No <code className="inline-code">Authorization</code> header will be attached to this request.
                    </div>
                  )}
                </div>
              )}

              {reqSubTab === "body" && (
                <div className="composer-body-panel" data-testid="composer-body-panel">
                  <div className="composer-body-mode-bar">
                    <div className="body-mode-tabs" role="tablist" aria-label="Request body mode">
                      {(
                        [
                          { id: "none", label: "None" },
                          { id: "json", label: "JSON" },
                          { id: "form_urlencoded", label: "Form URL-Encoded" },
                          { id: "raw", label: "Raw Text" },
                        ] as const
                      ).map((mode) => (
                        <button
                          key={mode.id}
                          type="button"
                          role="tab"
                          aria-selected={activeTab.bodyMode === mode.id}
                          className={`body-mode-tab ${
                            activeTab.bodyMode === mode.id ? "body-mode-tab-active" : ""
                          }`}
                          onClick={() => handleBodyModeChange(mode.id)}
                          data-testid={`composer-body-mode-${mode.id}`}
                        >
                          {mode.label}
                        </button>
                      ))}
                    </div>

                    {activeTab.bodyMode === "json" && (
                      <div className="composer-json-tools">
                        <span
                          className={`meta-chip mono ${
                            jsonValidation.valid
                              ? "composer-json-valid"
                              : "composer-json-invalid"
                          }`}
                          data-testid="composer-json-status"
                          title={jsonValidation.error ?? "Valid JSON"}
                        >
                          {jsonValidation.valid ? "Valid JSON" : "Invalid JSON"}
                        </span>
                        <button
                          type="button"
                          className="btn-xs"
                          onClick={handleFormatJson}
                          data-testid="composer-format-json-btn"
                        >
                          Format JSON
                        </button>
                      </div>
                    )}
                  </div>

                  {jsonFormatError && activeTab.bodyMode === "json" && (
                    <div className="alert-banner alert-banner-error" role="alert">
                      <AlertTriangleIcon size={13} />
                      <span>{jsonFormatError}</span>
                    </div>
                  )}

                  {activeTab.bodyMode === "none" && (
                    <div className="inspector-empty-sub">
                      This request has no body payload.
                    </div>
                  )}

                  {(activeTab.bodyMode === "json" || activeTab.bodyMode === "raw") && (
                    <textarea
                      className="textarea-input mono composer-body-textarea"
                      value={activeTab.bodyText}
                      onChange={(e) => {
                        setJsonFormatError(null);
                        mutateActiveTab((prev) => ({
                          ...prev,
                          bodyText: e.target.value,
                        }));
                      }}
                      placeholder={
                        activeTab.bodyMode === "json"
                          ? '{\n  "key": "value"\n}'
                          : "Enter raw request body text…"
                      }
                      aria-label="Request Body"
                      data-testid="composer-body-textarea"
                    />
                  )}

                  {activeTab.bodyMode === "form_urlencoded" && (
                    <div className="composer-kv-section">
                      <div className="composer-kv-toolbar">
                        <span className="composer-hint">
                          Encoded as <code className="inline-code">application/x-www-form-urlencoded</code>.
                        </span>
                        <button
                          type="button"
                          className="btn-xs"
                          onClick={() =>
                            handleFormFieldsUpdate((rows) => [
                              ...rows,
                              { id: nextComposerId("frm"), key: "", value: "", enabled: true },
                            ])
                          }
                          data-testid="composer-add-form-field-btn"
                        >
                          <PlusIcon size={11} />
                          <span>Add Field</span>
                        </button>
                      </div>

                      {activeTab.formFields.length === 0 ? (
                        <div className="inspector-empty-sub">
                          No form fields. Click &ldquo;Add Field&rdquo; to add key-value pairs.
                        </div>
                      ) : (
                        <table className="kv-table composer-edit-table">
                          <thead>
                            <tr>
                              <th style={{ width: 34 }}>On</th>
                              <th style={{ width: "38%" }}>Field</th>
                              <th>Value</th>
                              <th style={{ width: 34 }} />
                            </tr>
                          </thead>
                          <tbody>
                            {activeTab.formFields.map((row, idx) => (
                              <tr
                                key={row.id}
                                className={!row.enabled ? "composer-row-disabled" : ""}
                              >
                                <td className="composer-check-cell">
                                  <input
                                    type="checkbox"
                                    checked={row.enabled}
                                    onChange={(e) =>
                                      handleFormFieldsUpdate((rows) =>
                                        rows.map((r) =>
                                          r.id === row.id ? { ...r, enabled: e.target.checked } : r,
                                        ),
                                      )
                                    }
                                    aria-label={`Enable form field ${row.key || idx + 1}`}
                                  />
                                </td>
                                <td>
                                  <input
                                    type="text"
                                    className="composer-cell-input mono"
                                    value={row.key}
                                    placeholder="field"
                                    onChange={(e) =>
                                      handleFormFieldsUpdate((rows) =>
                                        rows.map((r) =>
                                          r.id === row.id ? { ...r, key: e.target.value } : r,
                                        ),
                                      )
                                    }
                                    aria-label={`Form field key ${idx + 1}`}
                                  />
                                </td>
                                <td>
                                  <input
                                    type="text"
                                    className="composer-cell-input mono"
                                    value={row.value}
                                    placeholder="value"
                                    onChange={(e) =>
                                      handleFormFieldsUpdate((rows) =>
                                        rows.map((r) =>
                                          r.id === row.id ? { ...r, value: e.target.value } : r,
                                        ),
                                      )
                                    }
                                    aria-label={`Form field value ${idx + 1}`}
                                  />
                                </td>
                                <td>
                                  <button
                                    type="button"
                                    className="rule-delete-btn"
                                    onClick={() =>
                                      handleFormFieldsUpdate((rows) =>
                                        rows.filter((r) => r.id !== row.id),
                                      )
                                    }
                                    aria-label={`Delete form field ${row.key || idx + 1}`}
                                  >
                                    <TrashIcon size={11} />
                                  </button>
                                </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      )}
                    </div>
                  )}
                </div>
              )}
            </div>
          </div>

          {/* RIGHT: Inline Response Viewer */}
          <div className="composer-pane composer-response-pane" aria-label="Composed response viewer">
            <div className="subtab-bar">
              <span className="subtab-heading">Response</span>
              {activeTab.response && (
                <div className="subtab-list" role="tablist" aria-label="Composer response sections">
                  <button
                    type="button"
                    role="tab"
                    aria-selected={resSubTab === "body"}
                    className={`subtab-btn ${resSubTab === "body" ? "subtab-btn-active" : ""}`}
                    onClick={() => setResSubTab("body")}
                    data-testid="composer-res-tab-body"
                  >
                    Body
                  </button>
                  <button
                    type="button"
                    role="tab"
                    aria-selected={resSubTab === "cookies"}
                    className={`subtab-btn ${resSubTab === "cookies" ? "subtab-btn-active" : ""}`}
                    onClick={() => setResSubTab("cookies")}
                    data-testid="composer-res-tab-cookies"
                  >
                    Cookies (Set-Cookie)
                    {activeTab.response.set_cookies.length > 0 && (
                      <span className="subtab-count">{activeTab.response.set_cookies.length}</span>
                    )}
                  </button>
                  <button
                    type="button"
                    role="tab"
                    aria-selected={resSubTab === "headers"}
                    className={`subtab-btn ${resSubTab === "headers" ? "subtab-btn-active" : ""}`}
                    onClick={() => setResSubTab("headers")}
                    data-testid="composer-res-tab-headers"
                  >
                    Headers
                    <span className="subtab-count">{activeTab.response.response_headers.length}</span>
                  </button>
                </div>
              )}
            </div>

            {activeTab.error && (
              <div className="composer-error-wrap">
                <div className="alert-banner alert-banner-error" role="alert" data-testid="composer-error-banner">
                  <AlertTriangleIcon size={14} />
                  <span>{activeTab.error}</span>
                </div>
              </div>
            )}

            {activeTab.response ? (
              <>
                <div className="composer-response-status-bar" data-testid="composer-response-status">
                  <div className="composer-response-metrics mono">
                    <span
                      className={`status-pill status-pill-${getResponseStatusTone(
                        activeTab.response.status_code,
                      )}`}
                    >
                      {activeTab.response.status_code} {activeTab.response.reason_phrase}
                    </span>
                    <span className="meta-chip">{activeTab.response.http_version}</span>
                    <span className="meta-chip tabular-nums">
                      {formatDuration(activeTab.response.duration_ms)}
                    </span>
                    <span className="meta-chip tabular-nums">
                      {formatBytes(activeTab.response.body_bytes_len)}
                    </span>
                    {responseRuleHit && (
                      <span
                        className={`rule-hit-badge rule-hit-tone-${responseRuleHit.tone}`}
                        data-testid="composer-response-rule-badge"
                        title={
                          activeTab.response.matched_rule_id
                            ? `${responseRuleHit.label} (Rule: ${activeTab.response.matched_rule_id})`
                            : responseRuleHit.label
                        }
                      >
                        {responseRuleHit.badge}
                      </span>
                    )}
                  </div>

                  <button
                    type="button"
                    className="btn-xs btn-xs-indigo"
                    onClick={() => onJumpToFlow(activeTab.response!.recorded_flow_id)}
                    data-testid="composer-jump-flow-btn"
                  >
                    <ExternalLinkIcon size={11} />
                    <span>Jump to Recorded Flow #{activeTab.response.recorded_flow_id}</span>
                  </button>
                </div>

                {activeTab.response.effective_url && (
                  <div className="composer-effective-url mono" title={activeTab.response.effective_url}>
                    <span className="composer-effective-label">Effective URL:</span>{" "}
                    <span className="truncate">{activeTab.response.effective_url}</span>
                  </div>
                )}

                <div className="composer-pane-scroll">
                  {resSubTab === "body" && responseBodySlice && (
                    <BodyViewer
                      flowId={activeTab.response.recorded_flow_id}
                      part="response"
                      body={responseBodySlice}
                      contentType={responseContentType}
                    />
                  )}

                  {resSubTab === "cookies" && (
                    <div className="composer-set-cookies-panel" data-testid="composer-set-cookies-panel">
                      <div className="composer-kv-toolbar">
                        <span className="composer-hint">
                          {activeTab.response.set_cookies.length > 0
                            ? `${activeTab.response.set_cookies.length} Set-Cookie header(s) returned by server.`
                            : "No Set-Cookie headers returned by this response."}
                        </span>
                        {activeTab.response.set_cookies.length > 0 && (
                          <button
                            type="button"
                            className="btn btn-primary btn-sm"
                            onClick={handleApplySetCookies}
                            data-testid="composer-apply-set-cookies-btn"
                          >
                            <CheckIcon size={12} />
                            <span>Apply Set-Cookies to Request</span>
                          </button>
                        )}
                      </div>

                      {cookieAppliedNotice && (
                        <div className="alert-banner alert-banner-success" role="status" data-testid="composer-cookies-applied-notice">
                          <CheckIcon size={13} />
                          <span>{cookieAppliedNotice}</span>
                        </div>
                      )}

                      {activeTab.response.set_cookies.length > 0 && (
                        <table className="kv-table">
                          <thead>
                            <tr>
                              <th style={{ width: "26%" }}>Name</th>
                              <th style={{ width: "30%" }}>Value</th>
                              <th>Raw Set-Cookie</th>
                            </tr>
                          </thead>
                          <tbody>
                            {activeTab.response.set_cookies.map((sc, idx) => (
                              <tr key={`${idx}-${sc.name}`}>
                                <td className="kv-key mono">{sc.name || "(unnamed)"}</td>
                                <td className="kv-val mono">{sc.value}</td>
                                <td className="kv-val mono">{sc.raw}</td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      )}
                    </div>
                  )}

                  {resSubTab === "headers" && (
                    <div className="composer-res-headers-panel" data-testid="composer-res-headers-panel">
                      {activeTab.response.response_headers.length === 0 ? (
                        <div className="inspector-empty-sub">No response headers returned.</div>
                      ) : (
                        <table className="kv-table">
                          <thead>
                            <tr>
                              <th style={{ width: "36%" }}>Header</th>
                              <th>Value</th>
                            </tr>
                          </thead>
                          <tbody>
                            {activeTab.response.response_headers.map(([name, value], idx) => (
                              <tr key={`${idx}-${name}`}>
                                <td className="kv-key mono">{name}</td>
                                <td className="kv-val mono">{value}</td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      )}
                    </div>
                  )}
                </div>
              </>
            ) : (
              <div className="composer-response-empty">
                <div className="inspector-idle-title">
                  {activeTab.sending ? "Executing composed request…" : "Ready to send"}
                </div>
                <p className="inspector-idle-desc">
                  Press <strong>Send</strong> or <kbd className="kbd">Ctrl+Enter</kbd> to execute this
                  request through Netpane. Every run is recorded in the Flow Table with a{" "}
                  <span className="flow-source-badge flow-source-composer">COMPOSER</span> badge.
                </p>
                {enabledCookieCount > 0 && (
                  <div className="composer-ready-hint mono">
                    {enabledCookieCount} active {enabledCookieCount === 1 ? "cookie" : "cookies"} queued
                  </div>
                )}
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
