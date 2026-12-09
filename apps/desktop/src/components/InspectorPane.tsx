import { useEffect, useMemo, useRef, useState } from "react";
import type {
  CodegenTarget,
  EngineInfo,
  FlowDetail,
  FlowRowSummary,
  FlowTiming,
  ProxyStatus,
  RuleDraftPrefill,
  RulesSnapshot,
  StreamFramesResponse,
} from "../types/netpane";
import { CODEGEN_TARGETS } from "../utils/phase8Helpers";
import {
  formatBytes,
  formatDuration,
  formatMatchedRuleAction,
  formatPassthroughReason,
  getStatusPresentation,
} from "../utils/format";
import {
  buildFlowDisplayUrl,
  extractClientIp,
  parseQueryParams,
  parseRequestCookies,
  parseResponseSetCookies,
  stripQuery,
} from "../utils/httpParsers";
import { BodyViewer } from "./BodyViewers";
import {
  ActivityIcon,
  ArrowRightLeftIcon,
  BanIcon,
  CheckIcon,
  ChevronDownIcon,
  CloseIcon,
  CodeIcon,
  CopyIcon,
  FileCodeIcon,
  GaugeIcon,
  GitCompareIcon,
  LockIcon,
  OctagonPauseIcon,
  RepeatIcon,
  SendIcon,
  ShieldCheckIcon,
} from "./Icons";
import { StreamFramesViewer } from "./StreamFramesViewer";
import { createProfileForPreset } from "../utils/throttlePresets";

type InspectorViewMode = "split" | "request" | "response" | "messages" | "timing";
type RequestSubTab = "headers" | "query" | "cookies" | "body";
type ResponseSubTab = "headers" | "cookies" | "body" | "timing";
type TunnelSubTab = "overview" | "headers" | "timing";

export interface InspectorPaneProps {
  summary: FlowRowSummary | null;
  detail: FlowDetail | null;
  loading: boolean;
  error: string | null;
  engineInfo: EngineInfo;
  proxyStatus: ProxyStatus;
  dock: "right" | "bottom";
  rulesSnapshot?: RulesSnapshot | null;
  onEnableSslForHost?: (host: string) => Promise<RulesSnapshot | null>;
  onBypassSslForHost?: (host: string) => Promise<RulesSnapshot | null>;
  onCreateRuleFromFlow?: (draft: RuleDraftPrefill) => void;
  onBlockHost?: (host: string) => Promise<RulesSnapshot | null>;
  onOpenInComposer?: (summary: FlowRowSummary, detail: FlowDetail | null) => void;
  onQuickRepeat?: (summary: FlowRowSummary, detail: FlowDetail | null) => Promise<void>;
  onSelectFlow?: (flowId: number) => void;
  onFetchStreamFrames?: (
    flowId: number,
    sinceSeq?: number,
    limit?: number,
  ) => Promise<StreamFramesResponse>;
  onGenerateFlowCode?: (flowId: number, target: CodegenTarget) => Promise<string>;
  diffLeftFlowId?: number | null;
  onMarkFlowForDiff?: (flowId: number | null) => void;
  onOpenDiffModal?: (leftFlowId: number, rightFlowId?: number | null) => void;
}

function copyText(text: string): void {
  if (typeof navigator !== "undefined" && navigator.clipboard?.writeText) {
    void navigator.clipboard.writeText(text).catch(() => {});
  }
}

function HeadersView({
  headers,
  emptyLabel,
}: {
  headers: [string, string][];
  emptyLabel: string;
}) {
  const [filter, setFilter] = useState("");
  const [copied, setCopied] = useState(false);

  const normalized = filter.trim().toLowerCase();
  const visible = useMemo(() => {
    if (!normalized) return headers;
    return headers.filter(
      ([name, value]) =>
        name.toLowerCase().includes(normalized) ||
        value.toLowerCase().includes(normalized),
    );
  }, [headers, normalized]);

  const handleCopyAll = () => {
    const raw = headers.map(([k, v]) => `${k}: ${v}`).join("\n");
    copyText(raw);
    setCopied(true);
    window.setTimeout(() => setCopied(false), 1200);
  };

  if (headers.length === 0) {
    return <div className="inspector-empty-sub">{emptyLabel}</div>;
  }

  return (
    <div className="headers-container">
      <div className="subpanel-toolbar">
        <input
          type="text"
          className="mini-filter-input"
          value={filter}
          onChange={(e) => setFilter(e.target.value)}
          placeholder="Filter headers…"
          aria-label="Filter headers"
        />
        <button type="button" className="btn-xs" onClick={handleCopyAll}>
          <CopyIcon size={11} />
          <span>{copied ? "Copied" : "Copy All"}</span>
        </button>
      </div>

      <table className="kv-table">
        <thead>
          <tr>
            <th style={{ width: "36%" }}>Header</th>
            <th>Value</th>
          </tr>
        </thead>
        <tbody>
          {visible.map(([name, value], idx) => (
            <tr key={`${idx}-${name}`}>
              <td className="kv-key mono">{name}</td>
              <td className="kv-val mono">
                <div className="kv-val-wrap">
                  <span>{value}</span>
                  <button
                    type="button"
                    className="kv-copy-btn"
                    onClick={() => copyText(`${name}: ${value}`)}
                    title={`Copy ${name}`}
                    aria-label={`Copy header ${name}`}
                  >
                    <CopyIcon size={11} />
                  </button>
                </div>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function TrailersView({
  title,
  trailers,
  testId,
}: {
  title: string;
  trailers: [string, string][];
  testId: string;
}) {
  const [copied, setCopied] = useState(false);

  if (trailers.length === 0) {
    return null;
  }

  const handleCopyAll = () => {
    const raw = trailers.map(([k, v]) => `${k}: ${v}`).join("\n");
    copyText(raw);
    setCopied(true);
    window.setTimeout(() => setCopied(false), 1200);
  };

  return (
    <div className="trailers-section" data-testid={testId}>
      <div className="trailers-section-header">
        <div className="trailers-heading-group">
          <span className="trailers-heading">{title}</span>
          <span className="meta-chip meta-chip-h2 mono">HTTP/2 Trailers</span>
          <span className="count-pill">{trailers.length}</span>
        </div>
        <button type="button" className="btn-xs" onClick={handleCopyAll}>
          <CopyIcon size={11} />
          <span>{copied ? "Copied" : "Copy Trailers"}</span>
        </button>
      </div>

      <table className="kv-table trailers-table">
        <thead>
          <tr>
            <th style={{ width: "36%" }}>Trailer</th>
            <th>Value</th>
          </tr>
        </thead>
        <tbody>
          {trailers.map(([name, value], idx) => {
            const lower = name.toLowerCase();
            const isGrpcStatus = lower === "grpc-status";
            const isGrpcMessage = lower === "grpc-message";
            const isGrpcOk = isGrpcStatus && value.trim() === "0";
            const rowClass = isGrpcStatus
              ? isGrpcOk
                ? "trailer-row-grpc-ok"
                : "trailer-row-grpc-err"
              : isGrpcMessage
                ? "trailer-row-grpc-msg"
                : "";

            return (
              <tr key={`${idx}-${name}`} className={rowClass}>
                <td className="kv-key mono">
                  <span className={isGrpcStatus || isGrpcMessage ? "grpc-trailer-key" : ""}>
                    {name}
                  </span>
                </td>
                <td className="kv-val mono">
                  <div className="kv-val-wrap">
                    {isGrpcStatus ? (
                      <span
                        className={`grpc-status-badge ${
                          isGrpcOk ? "grpc-status-ok" : "grpc-status-err"
                        }`}
                      >
                        {value}
                        {isGrpcOk ? " (OK)" : ""}
                      </span>
                    ) : (
                      <span className={isGrpcMessage ? "grpc-message-val" : ""}>{value}</span>
                    )}
                    <button
                      type="button"
                      className="kv-copy-btn"
                      onClick={() => copyText(`${name}: ${value}`)}
                      title={`Copy ${name}`}
                      aria-label={`Copy trailer ${name}`}
                    >
                      <CopyIcon size={11} />
                    </button>
                  </div>
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

function QueryParamsView({ path }: { path: string }) {
  const params = useMemo(() => parseQueryParams(path), [path]);

  if (params.length === 0) {
    return <div className="inspector-empty-sub">No query parameters on this request.</div>;
  }

  return (
    <table className="kv-table">
      <thead>
        <tr>
          <th style={{ width: "36%" }}>Parameter</th>
          <th>Value</th>
        </tr>
      </thead>
      <tbody>
        {params.map((entry, idx) => (
          <tr key={`${idx}-${entry.key}`}>
            <td className="kv-key mono">{entry.key}</td>
            <td className="kv-val mono">{entry.value}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

function RequestCookiesView({ headers }: { headers: [string, string][] }) {
  const cookies = useMemo(() => parseRequestCookies(headers), [headers]);

  if (cookies.length === 0) {
    return <div className="inspector-empty-sub">No request cookies sent.</div>;
  }

  return (
    <table className="kv-table">
      <thead>
        <tr>
          <th style={{ width: "36%" }}>Cookie</th>
          <th>Value</th>
        </tr>
      </thead>
      <tbody>
        {cookies.map((cookie, idx) => (
          <tr key={`${idx}-${cookie.name}`}>
            <td className="kv-key mono">{cookie.name || "(unnamed)"}</td>
            <td className="kv-val mono">{cookie.value}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

function ResponseCookiesView({ headers }: { headers: [string, string][] }) {
  const cookies = useMemo(() => parseResponseSetCookies(headers), [headers]);

  if (cookies.length === 0) {
    return <div className="inspector-empty-sub">No Set-Cookie headers on this response.</div>;
  }

  return (
    <table className="kv-table">
      <thead>
        <tr>
          <th>Name</th>
          <th>Value</th>
          <th>Scope</th>
          <th>Flags</th>
        </tr>
      </thead>
      <tbody>
        {cookies.map((cookie, idx) => (
          <tr key={`${idx}-${cookie.name}`}>
            <td className="kv-key mono">{cookie.name || "(unnamed)"}</td>
            <td className="kv-val mono">{cookie.value}</td>
            <td className="kv-val mono">
              {[
                cookie.domain ? `Domain=${cookie.domain}` : null,
                cookie.path ? `Path=${cookie.path}` : null,
                cookie.maxAge ? `Max-Age=${cookie.maxAge}` : null,
                cookie.expires ? `Expires=${cookie.expires}` : null,
              ]
                .filter(Boolean)
                .join("; ") || "—"}
            </td>
            <td className="kv-flags">
              {cookie.httpOnly && <span className="flag-chip">HttpOnly</span>}
              {cookie.secure && <span className="flag-chip">Secure</span>}
              {cookie.sameSite && (
                <span className="flag-chip">SameSite={cookie.sameSite}</span>
              )}
              {!cookie.httpOnly && !cookie.secure && !cookie.sameSite && "—"}
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

function TimingView({ timing, fallbackTotalMs }: { timing: FlowTiming; fallbackTotalMs: number | null }) {
  const dns = timing.dns_connect_ms ?? 0;
  const ttfb = timing.ttfb_ms ?? 0;
  const transfer = timing.transfer_ms ?? 0;
  const sumPhases = dns + ttfb + transfer;
  const total = timing.total_ms ?? fallbackTotalMs ?? (sumPhases > 0 ? sumPhases : 0);
  const scale = Math.max(total, sumPhases, 1);

  const phases = [
    {
      label: "DNS & TCP Connect",
      ms: timing.dns_connect_ms,
      offsetPct: 0,
      widthPct: (dns / scale) * 100,
      tone: "dns",
    },
    {
      label: "Waiting (TTFB)",
      ms: timing.ttfb_ms,
      offsetPct: (dns / scale) * 100,
      widthPct: (ttfb / scale) * 100,
      tone: "ttfb",
    },
    {
      label: "Content Transfer",
      ms: timing.transfer_ms,
      offsetPct: ((dns + ttfb) / scale) * 100,
      widthPct: (transfer / scale) * 100,
      tone: "transfer",
    },
    {
      label: "Total Duration",
      ms: timing.total_ms ?? fallbackTotalMs,
      offsetPct: 0,
      widthPct: total > 0 ? (total / scale) * 100 : 0,
      tone: "total",
    },
  ];

  return (
    <div className="timing-panel">
      {phases.map((phase) => {
        const pct =
          phase.ms !== null && total > 0 ? Math.round((phase.ms / total) * 100) : null;
        return (
          <div key={phase.label} className="timing-row">
            <div className="timing-label">{phase.label}</div>
            <div className="timing-track" aria-hidden="true">
              <div
                className={`timing-bar timing-bar-${phase.tone}`}
                style={{
                  left: `${Math.min(100, phase.offsetPct)}%`,
                  width: `${Math.max(phase.ms ? 2 : 0, Math.min(100, phase.widthPct))}%`,
                }}
              />
            </div>
            <div className="timing-value mono tabular-nums">
              {formatDuration(phase.ms)}
              {pct !== null && phase.tone !== "total" ? (
                <span className="timing-pct"> ({pct}%)</span>
              ) : null}
            </div>
          </div>
        );
      })}
    </div>
  );
}

function TunnelMetadataCard({
  summary,
  rulesSnapshot,
  onEnableSslForHost,
}: {
  summary: FlowRowSummary;
  rulesSnapshot?: RulesSnapshot | null;
  onEnableSslForHost?: (host: string) => Promise<RulesSnapshot | null>;
}) {
  const [enabling, setEnabling] = useState(false);
  const totalBytes = summary.req_body_bytes + summary.res_body_bytes;
  const targetHost = summary.sni || summary.host;
  const passthroughInfo = formatPassthroughReason(summary.passthrough_reason);

  const alreadyIncluded = useMemo(() => {
    if (!targetHost) return false;
    return (rulesSnapshot?.rules ?? []).some(
      (r) =>
        r.enabled &&
        r.action.kind === "ssl_include" &&
        (r.match_spec.host_glob ?? "").toLowerCase() === targetHost.toLowerCase(),
    );
  }, [rulesSnapshot, targetHost]);

  const handleEnableSsl = async () => {
    if (!onEnableSslForHost || !targetHost) return;
    setEnabling(true);
    try {
      await onEnableSslForHost(targetHost);
    } finally {
      setEnabling(false);
    }
  };

  return (
    <div className="tunnel-card" data-testid="tunnel-metadata-card">
      <div className="tunnel-card-header">
        <LockIcon size={15} className="icon-secure" />
        <div className="tunnel-card-header-copy">
          <div className="tunnel-card-title">TLS / TCP CONNECT Tunnel</div>
          <div className="tunnel-card-subtitle mono">
            {summary.host}:{summary.port}
          </div>
        </div>
      </div>

      {passthroughInfo && (
        <div className="tunnel-passthrough-box" data-testid="tunnel-passthrough-reason">
          <div className="tunnel-passthrough-top">
            <span
              className={`passthrough-reason-badge passthrough-tone-${passthroughInfo.tone}`}
            >
              {passthroughInfo.badge}
            </span>
            <code className="inline-code">{passthroughInfo.code}</code>
          </div>
          <p className="tunnel-passthrough-desc">{passthroughInfo.explanation}</p>
        </div>
      )}

      {onEnableSslForHost && targetHost && (
        <div className="tunnel-ssl-action-row">
          {alreadyIncluded ? (
            <div className="ssl-action-confirmed" data-testid="tunnel-ssl-enabled-state">
              <CheckIcon size={13} />
              <span>
                SSL Proxying rule added for <code className="inline-code">{targetHost}</code>{" "}
                (applies to new connections).
              </span>
            </div>
          ) : (
            <button
              type="button"
              className="btn btn-primary"
              disabled={enabling}
              onClick={() => void handleEnableSsl()}
            >
              <ShieldCheckIcon size={13} />
              <span>
                {enabling
                  ? `Enabling SSL Proxying for ${targetHost}…`
                  : `Enable SSL Proxying for ${targetHost}`}
              </span>
            </button>
          )}
        </div>
      )}

      <div className="tunnel-metrics-grid">
        <div className="tunnel-metric">
          <div className="tunnel-metric-label">TLS SNI</div>
          <div className="tunnel-metric-value mono">{summary.sni ?? "Not observed"}</div>
        </div>
        <div className="tunnel-metric">
          <div className="tunnel-metric-label">Duration</div>
          <div className="tunnel-metric-value mono tabular-nums">
            {formatDuration(summary.duration_ms)}
          </div>
        </div>
        <div className="tunnel-metric">
          <div className="tunnel-metric-label">Uploaded (Client → Server)</div>
          <div className="tunnel-metric-value mono tabular-nums">
            {formatBytes(summary.req_body_bytes)}
            <span className="metric-raw"> ({summary.req_body_bytes.toLocaleString()} B)</span>
          </div>
        </div>
        <div className="tunnel-metric">
          <div className="tunnel-metric-label">Downloaded (Server → Client)</div>
          <div className="tunnel-metric-value mono tabular-nums">
            {formatBytes(summary.res_body_bytes)}
            <span className="metric-raw"> ({summary.res_body_bytes.toLocaleString()} B)</span>
          </div>
        </div>
        <div className="tunnel-metric">
          <div className="tunnel-metric-label">Total Transferred</div>
          <div className="tunnel-metric-value mono tabular-nums">
            {formatBytes(totalBytes)}
          </div>
        </div>
        <div className="tunnel-metric">
          <div className="tunnel-metric-label">Client Address</div>
          <div className="tunnel-metric-value mono">{summary.client_addr}</div>
        </div>
      </div>

      {summary.error && (
        <div className="tunnel-error mono">Error: {summary.error}</div>
      )}
    </div>
  );
}

function findHeaderContentType(headers: [string, string][]): string | null {
  for (const [name, value] of headers) {
    if (name.toLowerCase() === "content-type") {
      return value;
    }
  }
  return null;
}

export function InspectorPane({
  summary,
  detail,
  loading,
  error,
  engineInfo,
  proxyStatus,
  dock,
  rulesSnapshot,
  onEnableSslForHost,
  onBypassSslForHost,
  onCreateRuleFromFlow,
  onBlockHost,
  onOpenInComposer,
  onQuickRepeat,
  onSelectFlow,
  onFetchStreamFrames,
  onGenerateFlowCode,
  diffLeftFlowId = null,
  onMarkFlowForDiff,
  onOpenDiffModal,
}: InspectorPaneProps) {
  const [viewMode, setViewMode] = useState<InspectorViewMode>("split");
  const [reqTab, setReqTab] = useState<RequestSubTab>("headers");
  const [resTab, setResTab] = useState<ResponseSubTab>("body");
  const [tunnelTab, setTunnelTab] = useState<TunnelSubTab>("overview");
  const [copiedUrl, setCopiedUrl] = useState(false);
  const [copiedUpstreamUrl, setCopiedUpstreamUrl] = useState(false);
  const [bypassingHost, setBypassingHost] = useState(false);
  const [blockingHost, setBlockingHost] = useState(false);
  const [repeating, setRepeating] = useState(false);
  const [repeatError, setRepeatError] = useState<string | null>(null);
  const [loadedStreamFrameTotal, setLoadedStreamFrameTotal] = useState<number | null>(null);
  const lastAutoSelectedStreamFlowRef = useRef<number | null>(null);
  const [copyAsOpen, setCopyAsOpen] = useState(false);
  const [codegenLoading, setCodegenLoading] = useState(false);
  const [codegenError, setCodegenError] = useState<string | null>(null);
  const [generatedSnippet, setGeneratedSnippet] = useState<{
    target: CodegenTarget;
    label: string;
    code: string;
  } | null>(null);
  const [copiedSnippet, setCopiedSnippet] = useState(false);
  const copyAsContainerRef = useRef<HTMLDivElement | null>(null);

  const matchedDetail = detail && summary && detail.summary.id === summary.id ? detail : null;
  const activeSummary = matchedDetail?.summary ?? summary;

  const activeIsTunnel = activeSummary?.kind === "connect_tunnel";
  const normalizedStreamKind =
    (summary?.stream_kind ?? activeSummary?.stream_kind)?.toLowerCase() ?? null;
  const liveStreamFrameCount = Math.max(
    summary?.stream_frame_count ?? 0,
    matchedDetail?.summary.stream_frame_count ?? 0,
  );
  const activeContentTypeLower = (activeSummary?.content_type ?? "").toLowerCase();
  const isStreamFlow = Boolean(
    activeSummary &&
      !activeIsTunnel &&
      (normalizedStreamKind === "websocket" ||
        normalizedStreamKind === "sse" ||
        activeSummary.status_code === 101 ||
        activeContentTypeLower.includes("text/event-stream")),
  );
  const effectiveStreamKind: "websocket" | "sse" =
    normalizedStreamKind === "sse" ||
    (normalizedStreamKind !== "websocket" && activeContentTypeLower.includes("text/event-stream"))
      ? "sse"
      : "websocket";

  useEffect(() => {
    setRepeatError(null);
    setLoadedStreamFrameTotal(null);
    setCopyAsOpen(false);
    setCodegenError(null);
    setGeneratedSnippet(null);
  }, [summary?.id]);

  useEffect(() => {
    if (!copyAsOpen) return;
    const handleOutside = (e: MouseEvent) => {
      if (
        copyAsContainerRef.current &&
        e.target instanceof Node &&
        !copyAsContainerRef.current.contains(e.target)
      ) {
        setCopyAsOpen(false);
      }
    };
    window.addEventListener("mousedown", handleOutside);
    return () => window.removeEventListener("mousedown", handleOutside);
  }, [copyAsOpen]);

  // Auto-select the Messages tab when selecting a WebSocket or SSE flow, and fall back to Split for normal HTTP flows
  useEffect(() => {
    if (!activeSummary) {
      lastAutoSelectedStreamFlowRef.current = null;
      return;
    }
    if (isStreamFlow) {
      if (lastAutoSelectedStreamFlowRef.current !== activeSummary.id) {
        lastAutoSelectedStreamFlowRef.current = activeSummary.id;
        setViewMode("messages");
      }
    } else {
      lastAutoSelectedStreamFlowRef.current = null;
      setViewMode((prev) => (prev === "messages" ? "split" : prev));
    }
  }, [activeSummary, isStreamFlow]);

  if (!activeSummary) {
    return (
      <section className="pane inspector-pane" aria-label="Inspector">
        <div className="pane-header">
          <span>Inspector</span>
        </div>
        <div className="inspector-idle">
          <div className="inspector-idle-title">Select a flow to inspect</div>
          <p className="inspector-idle-desc">
            Click any captured HTTP request or CONNECT tunnel, or use{" "}
            <kbd className="kbd">↑</kbd> / <kbd className="kbd">↓</kbd> to scrub through traffic.
          </p>
          <div className="engine-meta-card">
            <div className="engine-meta-title">Proxy Runtime</div>
            <dl className="engine-meta-grid mono">
              <dt>Version</dt>
              <dd>v{proxyStatus.version || engineInfo.version}</dd>
              <dt>IPv4 Proxy</dt>
              <dd>{proxyStatus.proxy_ipv4}</dd>
              <dt>IPv6 Proxy</dt>
              <dd>{proxyStatus.proxy_ipv6 ?? "disabled"}</dd>
              <dt>Control API</dt>
              <dd>{proxyStatus.control_addr}</dd>
              <dt>Platform</dt>
              <dd>
                {engineInfo.os}/{engineInfo.arch}
              </dd>
            </dl>
          </div>
        </div>
      </section>
    );
  }

  const displayUrl = buildFlowDisplayUrl(activeSummary);
  const status = getStatusPresentation(activeSummary);
  const isTunnel = activeSummary.kind === "connect_tunnel";
  const isDecrypted = activeSummary.mitm_decrypted === true;
  const targetHost = activeSummary.sni || activeSummary.host;

  const alreadyBypassed =
    isDecrypted &&
    Boolean(targetHost) &&
    (rulesSnapshot?.rules ?? []).some(
      (r) =>
        r.enabled &&
        r.action.kind === "ssl_exclude" &&
        (r.match_spec.host_glob ?? "").toLowerCase() === targetHost.toLowerCase(),
    );

  const alreadyBlockedHost =
    Boolean(activeSummary.host) &&
    (rulesSnapshot?.rules ?? []).some(
      (r) =>
        r.enabled &&
        r.action.kind === "block" &&
        !r.match_spec.path_glob &&
        !r.match_spec.method &&
        (r.match_spec.host_glob ?? "").toLowerCase() === activeSummary.host.toLowerCase(),
    );

  const matchedRuleHit = formatMatchedRuleAction(activeSummary.matched_rule_action);
  const effectiveUpstreamUrl = matchedDetail?.effective_upstream_url ?? null;
  const showRuleAppliedBanner = Boolean(matchedRuleHit || effectiveUpstreamUrl);

  const reqTrailers = matchedDetail?.request_trailers ?? [];
  const resTrailers = matchedDetail?.response_trailers ?? [];
  const grpcStatusEntry = resTrailers.find(([k]) => k.toLowerCase() === "grpc-status");

  const reqQueryCount = parseQueryParams(activeSummary.path).length;
  const reqCookieCount = matchedDetail ? parseRequestCookies(matchedDetail.request_headers).length : 0;
  const resCookieCount = matchedDetail ? parseResponseSetCookies(matchedDetail.response_headers).length : 0;

  const reqContentType = matchedDetail ? findHeaderContentType(matchedDetail.request_headers) : null;
  const resContentType =
    activeSummary.content_type ??
    (matchedDetail ? findHeaderContentType(matchedDetail.response_headers) : null);
  const canReplayOrCompose = !isTunnel && activeSummary.state !== "paused";

  const handleCopyUrl = () => {
    copyText(displayUrl);
    setCopiedUrl(true);
    window.setTimeout(() => setCopiedUrl(false), 1200);
  };

  const handleBypassSsl = async () => {
    if (!onBypassSslForHost || !targetHost) return;
    setBypassingHost(true);
    try {
      await onBypassSslForHost(targetHost);
    } finally {
      setBypassingHost(false);
    }
  };

  const handleMapLocalFromFlow = () => {
    if (!onCreateRuleFromFlow) return;
    const cleanPath = stripQuery(activeSummary.path);
    onCreateRuleFromFlow({
      actionKind: "map_local",
      name: `Map Local ${activeSummary.host}${cleanPath}`,
      host_glob: activeSummary.host,
      path_glob: cleanPath,
      method: activeSummary.method === "CONNECT" ? null : activeSummary.method,
    });
  };

  const handleMapRemoteFromFlow = () => {
    if (!onCreateRuleFromFlow) return;
    const cleanPath = stripQuery(activeSummary.path);
    onCreateRuleFromFlow({
      actionKind: "map_remote",
      name: `Map Remote ${activeSummary.host}${cleanPath}`,
      host_glob: activeSummary.host,
      path_glob: `${cleanPath}*`,
      method: activeSummary.method === "CONNECT" ? null : activeSummary.method,
    });
  };

  const handleBreakpointFromFlow = () => {
    if (!onCreateRuleFromFlow) return;
    const cleanPath = stripQuery(activeSummary.path);
    onCreateRuleFromFlow({
      actionKind: "breakpoint",
      name: `Breakpoint ${activeSummary.host}${cleanPath}`,
      host_glob: activeSummary.host,
      path_glob: cleanPath,
      method: activeSummary.method === "CONNECT" ? null : activeSummary.method,
      intercept_request: true,
      intercept_response: true,
    });
  };

  const handleThrottleFromFlow = () => {
    if (!onCreateRuleFromFlow) return;
    onCreateRuleFromFlow({
      actionKind: "throttle",
      name: `Throttle ${activeSummary.host}`,
      host_glob: activeSummary.host,
      path_glob: "",
      method: null,
      throttle_profile: createProfileForPreset("slow3g"),
    });
  };

  const handleScriptFromFlow = () => {
    if (!onCreateRuleFromFlow) return;
    const cleanPath = stripQuery(activeSummary.path);
    onCreateRuleFromFlow({
      actionKind: "script",
      name: `Script ${activeSummary.host}${cleanPath}`,
      host_glob: activeSummary.host,
      path_glob: cleanPath,
      method: activeSummary.method === "CONNECT" ? null : activeSummary.method,
      intercept_request: true,
      intercept_response: true,
    });
  };

  const handleCopyAsSelect = async (target: CodegenTarget) => {
    if (!onGenerateFlowCode) return;
    setCopyAsOpen(false);
    setCodegenLoading(true);
    setCodegenError(null);
    const meta = CODEGEN_TARGETS.find((t) => t.id === target);
    try {
      const code = await onGenerateFlowCode(activeSummary.id, target);
      copyText(code);
      setGeneratedSnippet({
        target,
        label: meta?.label ?? target,
        code,
      });
      setCopiedSnippet(true);
      window.setTimeout(() => setCopiedSnippet(false), 1500);
    } catch (err: unknown) {
      setCodegenError(err instanceof Error ? err.message : "Failed to generate code snippet");
    } finally {
      setCodegenLoading(false);
    }
  };

  const handleQuickRepeatClick = async () => {
    if (!onQuickRepeat || !canReplayOrCompose) return;
    setRepeating(true);
    setRepeatError(null);
    try {
      await onQuickRepeat(activeSummary, matchedDetail);
    } catch (err: unknown) {
      setRepeatError(err instanceof Error ? err.message : "Quick repeat failed.");
    } finally {
      setRepeating(false);
    }
  };

  const handleBlockHost = async () => {
    if (!onBlockHost || !activeSummary.host) return;
    setBlockingHost(true);
    try {
      await onBlockHost(activeSummary.host);
    } finally {
      setBlockingHost(false);
    }
  };

  const handleCopyEffectiveUpstream = () => {
    if (!effectiveUpstreamUrl) return;
    copyText(effectiveUpstreamUrl);
    setCopiedUpstreamUrl(true);
    window.setTimeout(() => setCopiedUpstreamUrl(false), 1200);
  };

  return (
    <section className="pane inspector-pane" aria-label="Inspector">
      <div className="inspector-summary-bar">
        <div className="inspector-summary-top">
          <span className={`status-pill status-pill-${status.tone} mono`}>{status.label}</span>
          <span className={`method-tag method-${activeSummary.method.toLowerCase()} mono`}>
            {activeSummary.method}
          </span>
          <span className="inspector-url mono" title={displayUrl}>
            {displayUrl}
          </span>
          <button
            type="button"
            className="btn-xs"
            onClick={handleCopyUrl}
            aria-label="Copy flow URL"
          >
            <CopyIcon size={11} />
            <span>{copiedUrl ? "Copied" : "Copy"}</span>
          </button>
          {!isTunnel && onGenerateFlowCode && (
            <div className="dropdown-anchor" ref={copyAsContainerRef}>
              <button
                type="button"
                className={`btn-xs ${copyAsOpen ? "btn-xs-active" : ""}`}
                disabled={codegenLoading}
                onClick={() => setCopyAsOpen((prev) => !prev)}
                aria-haspopup="menu"
                aria-expanded={copyAsOpen}
                data-testid="inspector-copy-as-btn"
                title="Copy request as cURL, Python, JavaScript, Node.js, Go, Rust, or Swift"
              >
                <CodeIcon size={11} />
                <span>{codegenLoading ? "Generating…" : "Copy As"}</span>
                <ChevronDownIcon size={10} />
              </button>
              {copyAsOpen && (
                <div
                  className="dropdown-menu copy-as-menu"
                  role="menu"
                  aria-label="Copy flow as code"
                  data-testid="inspector-copy-as-menu"
                >
                  {CODEGEN_TARGETS.map((item) => (
                    <button
                      key={item.id}
                      type="button"
                      role="menuitem"
                      className="dropdown-menu-item"
                      onClick={() => void handleCopyAsSelect(item.id)}
                      data-testid={`copy-as-option-${item.id}`}
                    >
                      <span>{item.label}</span>
                    </button>
                  ))}
                </div>
              )}
            </div>
          )}
          {onMarkFlowForDiff && (
            diffLeftFlowId === null ? (
              <button
                type="button"
                className="btn-xs"
                onClick={() => onMarkFlowForDiff(activeSummary.id)}
                data-testid="inspector-mark-diff-btn"
                title="Pin this flow as the Left side of a side-by-side Traffic Diff"
              >
                <GitCompareIcon size={11} />
                <span>Mark for Diff</span>
              </button>
            ) : diffLeftFlowId === activeSummary.id ? (
              <>
                <button
                  type="button"
                  className="btn-xs btn-xs-cyan"
                  onClick={() => onOpenDiffModal?.(activeSummary.id, null)}
                  data-testid="inspector-open-diff-btn"
                  title="Open Traffic Diff modal with this flow pinned as Left"
                >
                  <GitCompareIcon size={11} />
                  <span>Pinned Left #{activeSummary.id}</span>
                </button>
                <button
                  type="button"
                  className="btn-xs"
                  onClick={() => onMarkFlowForDiff(null)}
                  data-testid="inspector-clear-diff-pin-btn"
                  title="Clear pinned diff flow"
                >
                  <CloseIcon size={10} />
                </button>
              </>
            ) : (
              <button
                type="button"
                className="btn-xs btn-xs-cyan"
                onClick={() => onOpenDiffModal?.(diffLeftFlowId, activeSummary.id)}
                data-testid="inspector-compare-diff-btn"
                title={`Compare pinned Flow #${diffLeftFlowId} with Flow #${activeSummary.id}`}
              >
                <GitCompareIcon size={11} />
                <span>Compare with #{diffLeftFlowId}</span>
              </button>
            )
          )}
          {canReplayOrCompose && onQuickRepeat && (
            <button
              type="button"
              className="btn-xs btn-xs-emerald"
              disabled={repeating}
              onClick={() => void handleQuickRepeatClick()}
              data-testid="inspector-quick-repeat-btn"
              title="Immediately replay this captured request as-is without opening the Composer"
            >
              <RepeatIcon size={11} />
              <span>{repeating ? "Repeating…" : "Repeat"}</span>
            </button>
          )}
          {canReplayOrCompose && onOpenInComposer && (
            <button
              type="button"
              className="btn-xs btn-xs-indigo"
              onClick={() => onOpenInComposer(activeSummary, matchedDetail)}
              data-testid="inspector-open-composer-btn"
              title="Clone this request (URL, Query Params, Cookies, Auth, Headers, and Body) into a new Request Composer tab"
            >
              <SendIcon size={11} />
              <span>Open in Composer</span>
            </button>
          )}
        </div>

        <div className="inspector-summary-meta mono">
          <span>Flow #{activeSummary.id}</span>
          {activeSummary.source === "composer" && (
            <span className="flow-source-badge flow-source-composer">COMPOSER</span>
          )}
          {activeSummary.source === "mcp" && (
            <span className="flow-source-badge flow-source-mcp">MCP</span>
          )}
          {activeSummary.parent_flow_id != null && (
            <>
              <span>·</span>
              {onSelectFlow ? (
                <button
                  type="button"
                  className="inspector-parent-flow-btn mono"
                  onClick={() => onSelectFlow(activeSummary.parent_flow_id!)}
                  data-testid="inspector-parent-flow-link"
                >
                  Cloned from Flow #{activeSummary.parent_flow_id}
                </button>
              ) : (
                <span data-testid="inspector-parent-flow-link">
                  Cloned from Flow #{activeSummary.parent_flow_id}
                </span>
              )}
            </>
          )}
          <span>·</span>
          <span>Client {extractClientIp(activeSummary.client_addr)}</span>
          <span>·</span>
          <span>{formatDuration(activeSummary.duration_ms)}</span>
          <span>·</span>
          <span>
            ↑ {formatBytes(activeSummary.req_body_bytes)} / ↓{" "}
            {formatBytes(activeSummary.res_body_bytes)}
          </span>
          {isDecrypted && (
            <>
              <span>·</span>
              <span className="mitm-decrypted-pill" data-testid="mitm-decrypted-badge">
                <LockIcon size={10} />
                <span>{activeSummary.http_version || "HTTPS"} Decrypted</span>
              </span>
              {onBypassSslForHost && targetHost && (
                alreadyBypassed ? (
                  <span className="rule-action-pill rule-action-exclude">
                    <CheckIcon size={10} />
                    <span>Bypassed</span>
                  </span>
                ) : (
                  <button
                    type="button"
                    className="btn-xs btn-xs-amber"
                    disabled={bypassingHost}
                    onClick={() => void handleBypassSsl()}
                  >
                    {bypassingHost ? "Bypassing…" : `Bypass SSL for ${targetHost}`}
                  </button>
                )
              )}
            </>
          )}
          {grpcStatusEntry && (
            <>
              <span>·</span>
              <span
                className={`grpc-status-badge ${
                  grpcStatusEntry[1].trim() === "0" ? "grpc-status-ok" : "grpc-status-err"
                }`}
              >
                grpc-status: {grpcStatusEntry[1]}
              </span>
            </>
          )}
        </div>

        {(onCreateRuleFromFlow || onBlockHost) && (
          <div className="inspector-quick-actions" aria-label="Quick rule actions">
            {onCreateRuleFromFlow && (
              <>
                <button
                  type="button"
                  className="btn-xs btn-xs-purple"
                  onClick={handleMapLocalFromFlow}
                  data-testid="inspector-map-local-btn"
                  title={`Create Map Local rule for ${activeSummary.host}${stripQuery(activeSummary.path)}`}
                >
                  <FileCodeIcon size={11} />
                  <span>Map Local…</span>
                </button>
                <button
                  type="button"
                  className="btn-xs btn-xs-cyan"
                  onClick={handleMapRemoteFromFlow}
                  data-testid="inspector-map-remote-btn"
                  title={`Create Map Remote rule for ${activeSummary.host}${stripQuery(activeSummary.path)}*`}
                >
                  <ArrowRightLeftIcon size={11} />
                  <span>Map Remote…</span>
                </button>
                <button
                  type="button"
                  className="btn-xs btn-xs-amber"
                  onClick={handleBreakpointFromFlow}
                  data-testid="inspector-add-breakpoint-btn"
                  title={`Create Breakpoint rule (Req + Res) for ${activeSummary.host}${stripQuery(activeSummary.path)}`}
                >
                  <OctagonPauseIcon size={11} />
                  <span>Breakpoint…</span>
                </button>
                <button
                  type="button"
                  className="btn-xs btn-xs-amber"
                  onClick={handleThrottleFromFlow}
                  data-testid="inspector-throttle-btn"
                  title={`Create per-domain Throttle rule for ${activeSummary.host}`}
                >
                  <GaugeIcon size={11} />
                  <span>Throttle…</span>
                </button>
                <button
                  type="button"
                  className="btn-xs btn-xs-emerald"
                  onClick={handleScriptFromFlow}
                  data-testid="inspector-script-btn"
                  title={`Create QuickJS Script rule for ${activeSummary.host}${stripQuery(activeSummary.path)}`}
                >
                  <CodeIcon size={11} />
                  <span>Script…</span>
                </button>
              </>
            )}
            {onBlockHost && activeSummary.host && (
              alreadyBlockedHost ? (
                <span
                  className="rule-action-pill rule-action-block"
                  data-testid="inspector-host-blocked-badge"
                >
                  <CheckIcon size={10} />
                  <span>Host Blocked</span>
                </span>
              ) : (
                <button
                  type="button"
                  className="btn-xs btn-xs-red"
                  disabled={blockingHost}
                  onClick={() => void handleBlockHost()}
                  data-testid="inspector-block-host-btn"
                  title={`Create Block (403) rule for ${activeSummary.host}`}
                >
                  <BanIcon size={11} />
                  <span>{blockingHost ? "Blocking…" : "Block Host"}</span>
                </button>
              )
            )}
          </div>
        )}
      </div>

      {showRuleAppliedBanner && (
        <div
          className={`inspector-rule-banner inspector-rule-tone-${matchedRuleHit?.tone ?? "cyan"}`}
          data-testid="inspector-rule-applied-banner"
        >
          <div className="inspector-rule-banner-main">
            {matchedRuleHit && (
              <span className={`rule-hit-badge rule-hit-tone-${matchedRuleHit.tone} mono`}>
                {matchedRuleHit.badge}
              </span>
            )}
            <span className="inspector-rule-banner-label">
              {matchedRuleHit ? matchedRuleHit.label : "Rule Applied"}
              {effectiveUpstreamUrl ? " →" : ""}
            </span>
            {effectiveUpstreamUrl && (
              <code
                className="inspector-rule-upstream mono"
                title={effectiveUpstreamUrl}
                data-testid="inspector-effective-upstream-url"
              >
                {effectiveUpstreamUrl}
              </code>
            )}
          </div>
          <div className="inspector-rule-banner-meta">
            {activeSummary.matched_rule_id && (
              <span
                className="meta-chip mono"
                data-testid="inspector-matched-rule-id"
                title={`Matched Rule ID: ${activeSummary.matched_rule_id}`}
              >
                Rule: {activeSummary.matched_rule_id}
              </span>
            )}
            {effectiveUpstreamUrl && (
              <button
                type="button"
                className="btn-xs"
                onClick={handleCopyEffectiveUpstream}
                aria-label="Copy effective upstream URL"
              >
                <CopyIcon size={11} />
                <span>{copiedUpstreamUrl ? "Copied" : "Copy Target"}</span>
              </button>
            )}
          </div>
        </div>
      )}

      {activeSummary.error && !isTunnel && (
        <div className="inspector-error-bar mono">Proxy Error: {activeSummary.error}</div>
      )}

      {error && <div className="inspector-error-bar mono">IPC Error: {error}</div>}
      {repeatError && <div className="inspector-error-bar mono">Repeat Error: {repeatError}</div>}
      {codegenError && (
        <div className="inspector-error-bar mono">Codegen Error: {codegenError}</div>
      )}

      {generatedSnippet && (
        <div className="inspector-codegen-preview" data-testid="inspector-codegen-preview">
          <div className="inspector-codegen-header">
            <div className="inspector-codegen-title-group">
              <CodeIcon size={12} />
              <span className="inspector-codegen-lang">{generatedSnippet.label}</span>
              <span className="meta-chip mono">
                {copiedSnippet ? "Copied to clipboard" : "Ready"}
              </span>
            </div>
            <div className="inspector-codegen-actions">
              <button
                type="button"
                className="btn-xs"
                onClick={() => {
                  copyText(generatedSnippet.code);
                  setCopiedSnippet(true);
                  window.setTimeout(() => setCopiedSnippet(false), 1400);
                }}
                data-testid="inspector-codegen-copy-btn"
              >
                <CopyIcon size={11} />
                <span>{copiedSnippet ? "Copied" : "Copy"}</span>
              </button>
              <button
                type="button"
                className="btn-xs"
                onClick={() => setGeneratedSnippet(null)}
                aria-label="Close code preview"
                data-testid="inspector-codegen-close-btn"
              >
                <CloseIcon size={10} />
              </button>
            </div>
          </div>
          <pre className="inspector-codegen-code mono" data-testid="inspector-codegen-code">
            {generatedSnippet.code}
          </pre>
        </div>
      )}

      {isTunnel ? (
        <div className="inspector-body-wrap">
          <div className="inspector-mode-bar" role="tablist" aria-label="Tunnel inspector tabs">
            {(["overview", "headers", "timing"] as const).map((tab) => (
              <button
                key={tab}
                type="button"
                role="tab"
                aria-selected={tunnelTab === tab}
                className={`tab-btn ${tunnelTab === tab ? "tab-btn-active" : ""}`}
                onClick={() => setTunnelTab(tab)}
              >
                {tab === "overview"
                  ? "Tunnel Metadata"
                  : tab === "headers"
                    ? `CONNECT Headers (${matchedDetail?.request_headers.length ?? 0})`
                    : "Timing"}
              </button>
            ))}
          </div>

          <div className="inspector-panel-scroll">
            {tunnelTab === "overview" && (
              <TunnelMetadataCard
                summary={activeSummary}
                rulesSnapshot={rulesSnapshot}
                onEnableSslForHost={onEnableSslForHost}
              />
            )}
            {tunnelTab === "headers" && (
              <HeadersView
                headers={matchedDetail?.request_headers ?? []}
                emptyLabel={loading ? "Loading CONNECT headers…" : "No CONNECT headers recorded."}
              />
            )}
            {tunnelTab === "timing" && (
              <TimingView
                timing={
                  matchedDetail?.timing ?? {
                    dns_connect_ms: null,
                    ttfb_ms: null,
                    transfer_ms: null,
                    total_ms: activeSummary.duration_ms,
                  }
                }
                fallbackTotalMs={activeSummary.duration_ms}
              />
            )}
          </div>
        </div>
      ) : (
        <div className="inspector-body-wrap">
          <div className="inspector-mode-bar" role="tablist" aria-label="Inspector sections">
            {isStreamFlow && (
              <button
                type="button"
                role="tab"
                aria-selected={viewMode === "messages"}
                className={`tab-btn tab-btn-stream ${viewMode === "messages" ? "tab-btn-active" : ""}`}
                onClick={() => setViewMode("messages")}
                data-testid="inspector-tab-messages"
              >
                <ActivityIcon size={11} />
                <span>
                  Messages ({Math.max(liveStreamFrameCount, loadedStreamFrameTotal ?? 0)})
                </span>
              </button>
            )}
            {(
              [
                { id: "split", label: "Split (Req + Res)" },
                { id: "request", label: "Request" },
                { id: "response", label: "Response" },
                { id: "timing", label: "Timing" },
              ] as const
            ).map((mode) => (
              <button
                key={mode.id}
                type="button"
                role="tab"
                aria-selected={viewMode === mode.id}
                className={`tab-btn ${viewMode === mode.id ? "tab-btn-active" : ""}`}
                onClick={() => setViewMode(mode.id)}
              >
                {mode.label}
              </button>
            ))}
            {loading && <span className="loading-indicator">Loading…</span>}
          </div>

          {viewMode === "messages" && isStreamFlow ? (
            onFetchStreamFrames ? (
              <StreamFramesViewer
                flowId={activeSummary.id}
                streamKind={effectiveStreamKind}
                expectedFrameCount={liveStreamFrameCount}
                onFetchFrames={onFetchStreamFrames}
                onTotalFramesChange={setLoadedStreamFrameTotal}
              />
            ) : (
              <div className="inspector-empty-sub">Stream frame reader unavailable.</div>
            )
          ) : viewMode === "timing" ? (
            <div className="inspector-panel-scroll">
              <TimingView
                timing={
                  matchedDetail?.timing ?? {
                    dns_connect_ms: null,
                    ttfb_ms: null,
                    transfer_ms: null,
                    total_ms: activeSummary.duration_ms,
                  }
                }
                fallbackTotalMs={activeSummary.duration_ms}
              />
            </div>
          ) : (
            <div
              className={`inspector-split-container ${
                viewMode === "split"
                  ? dock === "bottom"
                    ? "inspector-split-horizontal"
                    : "inspector-split-vertical"
                  : "inspector-single"
              }`}
            >
              {(viewMode === "split" || viewMode === "request") && (
                <div className="inspector-half" aria-label="Request inspector">
                  <div className="subtab-bar">
                    <span className="subtab-heading">Request</span>
                    <div className="subtab-list" role="tablist" aria-label="Request tabs">
                      <button
                        type="button"
                        role="tab"
                        aria-selected={reqTab === "headers"}
                        className={`subtab-btn ${reqTab === "headers" ? "subtab-btn-active" : ""}`}
                        onClick={() => setReqTab("headers")}
                      >
                        Headers
                        <span className="subtab-count">{matchedDetail?.request_headers.length ?? 0}</span>
                        {reqTrailers.length > 0 && (
                          <span className="subtab-trailer-pill">+{reqTrailers.length}T</span>
                        )}
                      </button>
                      <button
                        type="button"
                        role="tab"
                        aria-selected={reqTab === "query"}
                        className={`subtab-btn ${reqTab === "query" ? "subtab-btn-active" : ""}`}
                        onClick={() => setReqTab("query")}
                      >
                        Query Params
                        {reqQueryCount > 0 && (
                          <span className="subtab-count">{reqQueryCount}</span>
                        )}
                      </button>
                      <button
                        type="button"
                        role="tab"
                        aria-selected={reqTab === "cookies"}
                        className={`subtab-btn ${reqTab === "cookies" ? "subtab-btn-active" : ""}`}
                        onClick={() => setReqTab("cookies")}
                      >
                        Cookies
                        {reqCookieCount > 0 && (
                          <span className="subtab-count">{reqCookieCount}</span>
                        )}
                      </button>
                      <button
                        type="button"
                        role="tab"
                        aria-selected={reqTab === "body"}
                        className={`subtab-btn ${reqTab === "body" ? "subtab-btn-active" : ""}`}
                        onClick={() => setReqTab("body")}
                      >
                        Body / Raw
                      </button>
                    </div>
                  </div>

                  <div className="inspector-panel-scroll">
                    {reqTab === "headers" && (
                      <>
                        <HeadersView
                          headers={matchedDetail?.request_headers ?? []}
                          emptyLabel={loading ? "Loading request headers…" : "No request headers."}
                        />
                        {reqTrailers.length > 0 && (
                          <TrailersView
                            title="Request Trailers"
                            trailers={reqTrailers}
                            testId="request-trailers-section"
                          />
                        )}
                      </>
                    )}
                    {reqTab === "query" && <QueryParamsView path={activeSummary.path} />}
                    {reqTab === "cookies" && (
                      <RequestCookiesView headers={matchedDetail?.request_headers ?? []} />
                    )}
                    {reqTab === "body" &&
                      (matchedDetail ? (
                        <BodyViewer
                          flowId={activeSummary.id}
                          part="request"
                          body={matchedDetail.request_body}
                          contentType={reqContentType}
                        />
                      ) : (
                        <div className="inspector-empty-sub">Loading request body…</div>
                      ))}
                  </div>
                </div>
              )}

              {(viewMode === "split" || viewMode === "response") && (
                <div className="inspector-half" aria-label="Response inspector">
                  <div className="subtab-bar">
                    <span className="subtab-heading">Response</span>
                    <div className="subtab-list" role="tablist" aria-label="Response tabs">
                      <button
                        type="button"
                        role="tab"
                        aria-selected={resTab === "headers"}
                        className={`subtab-btn ${resTab === "headers" ? "subtab-btn-active" : ""}`}
                        onClick={() => setResTab("headers")}
                      >
                        Headers
                        <span className="subtab-count">{matchedDetail?.response_headers.length ?? 0}</span>
                        {resTrailers.length > 0 && (
                          <span className="subtab-trailer-pill">+{resTrailers.length}T</span>
                        )}
                      </button>
                      <button
                        type="button"
                        role="tab"
                        aria-selected={resTab === "cookies"}
                        className={`subtab-btn ${resTab === "cookies" ? "subtab-btn-active" : ""}`}
                        onClick={() => setResTab("cookies")}
                      >
                        Cookies
                        {resCookieCount > 0 && (
                          <span className="subtab-count">{resCookieCount}</span>
                        )}
                      </button>
                      <button
                        type="button"
                        role="tab"
                        aria-selected={resTab === "body"}
                        className={`subtab-btn ${resTab === "body" ? "subtab-btn-active" : ""}`}
                        onClick={() => setResTab("body")}
                      >
                        Body / Raw
                      </button>
                      <button
                        type="button"
                        role="tab"
                        aria-selected={resTab === "timing"}
                        className={`subtab-btn ${resTab === "timing" ? "subtab-btn-active" : ""}`}
                        onClick={() => setResTab("timing")}
                      >
                        Timing
                      </button>
                    </div>
                  </div>

                  <div className="inspector-panel-scroll">
                    {resTab === "headers" && (
                      <>
                        <HeadersView
                          headers={matchedDetail?.response_headers ?? []}
                          emptyLabel={
                            loading ? "Loading response headers…" : "No response headers."
                          }
                        />
                        {resTrailers.length > 0 && (
                          <TrailersView
                            title="Response Trailers"
                            trailers={resTrailers}
                            testId="response-trailers-section"
                          />
                        )}
                      </>
                    )}
                    {resTab === "cookies" && (
                      <ResponseCookiesView headers={matchedDetail?.response_headers ?? []} />
                    )}
                    {resTab === "body" &&
                      (matchedDetail ? (
                        <BodyViewer
                          flowId={activeSummary.id}
                          part="response"
                          body={matchedDetail.response_body}
                          contentType={resContentType}
                        />
                      ) : (
                        <div className="inspector-empty-sub">Loading response body…</div>
                      ))}
                    {resTab === "timing" && (
                      <TimingView
                        timing={
                          matchedDetail?.timing ?? {
                            dns_connect_ms: null,
                            ttfb_ms: null,
                            transfer_ms: null,
                            total_ms: activeSummary.duration_ms,
                          }
                        }
                        fallbackTotalMs={activeSummary.duration_ms}
                      />
                    )}
                  </div>
                </div>
              )}
            </div>
          )}
        </div>
      )}
    </section>
  );
}
