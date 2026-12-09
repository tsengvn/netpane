import {
  memo,
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
  type CSSProperties,
  type KeyboardEvent,
  type MouseEvent as ReactMouseEvent,
  type WheelEvent as ReactWheelEvent,
} from "react";
import { useVirtualizer } from "@tanstack/react-virtual";
import type { FlowRowSummary, RuleDraftPrefill, RulesSnapshot } from "../types/netpane";
import {
  buildFlowGridTemplateColumns,
  DEFAULT_VISIBLE_FLOW_COLUMNS,
  FLOW_COLUMNS,
  formatFlowStartTime,
  getVisibleColumnDefs,
  loadVisibleFlowColumns,
  saveVisibleFlowColumns,
  toggleFlowColumn,
  type FlowColumnDefinition,
  type FlowColumnId,
} from "../utils/flowColumns";
import {
  formatBytes,
  formatDuration,
  formatMatchedRuleAction,
  formatPassthroughReason,
  formatProtocolLabel,
  formatShortContentType,
  getStatusPresentation,
} from "../utils/format";
import {
  buildFlowDisplayUrl,
  extractClientIp,
  getFlowDomainHost,
  stripQuery,
} from "../utils/httpParsers";
import { createProfileForPreset } from "../utils/throttlePresets";
import {
  ArrowRightLeftIcon,
  BanIcon,
  CheckIcon,
  CodeIcon,
  CopyIcon,
  FileCodeIcon,
  GaugeIcon,
  GitCompareIcon,
  LockIcon,
  OctagonPauseIcon,
  RepeatIcon,
  RotateCcwIcon,
  SendIcon,
  ShieldCheckIcon,
  StarIcon,
} from "./Icons";

const ROW_HEIGHT = 34;

function copyText(text: string): void {
  if (typeof navigator !== "undefined" && navigator.clipboard?.writeText) {
    void navigator.clipboard.writeText(text).catch(() => {});
  }
}

function clampMenuPosition(
  clientX: number,
  clientY: number,
  estimatedWidth: number,
  estimatedHeight: number,
): { left: number; top: number } {
  const vw = typeof window !== "undefined" && window.innerWidth > 0 ? window.innerWidth : 1280;
  const vh = typeof window !== "undefined" && window.innerHeight > 0 ? window.innerHeight : 800;
  const left = Math.max(8, Math.min(clientX, vw - estimatedWidth - 8));
  const top = Math.max(8, Math.min(clientY, vh - estimatedHeight - 8));
  return { left, top };
}

export interface FlowTableProps {
  flows: readonly FlowRowSummary[];
  revision: number;
  selectedFlowId: number | null;
  pinnedDomains: ReadonlySet<string>;
  autoScroll: boolean;
  proxyAddress: string;
  rulesSnapshot?: RulesSnapshot | null;
  diffLeftFlowId?: number | null;
  onSelectFlow: (flowId: number) => void;
  onTogglePinDomain: (host: string) => void;
  onAutoScrollChange: (enabled: boolean) => void;
  onCreateRuleFromFlow?: (draft: RuleDraftPrefill) => void;
  onBlockHost?: (host: string) => Promise<RulesSnapshot | null>;
  onEnableSslForHost?: (host: string) => Promise<RulesSnapshot | null>;
  onBypassSslForHost?: (host: string) => Promise<RulesSnapshot | null>;
  onQuickRepeat?: (summary: FlowRowSummary) => Promise<void>;
  onOpenInComposer?: (summary: FlowRowSummary) => void;
  onMarkFlowForDiff?: (flowId: number | null) => void;
  onOpenDiffModal?: (leftFlowId: number, rightFlowId?: number | null) => void;
}

interface FlowRowProps {
  flow: FlowRowSummary;
  rowIndex: number;
  isSelected: boolean;
  isPinned: boolean;
  columns: readonly FlowColumnDefinition[];
  onSelectFlow: (flowId: number) => void;
  onTogglePinDomain: (host: string) => void;
  onRowContextMenu: (e: ReactMouseEvent<HTMLDivElement>, flow: FlowRowSummary) => void;
}

const FlowRow = memo(function FlowRow({
  flow,
  rowIndex,
  isSelected,
  isPinned,
  columns,
  onSelectFlow,
  onTogglePinDomain,
  onRowContextMenu,
}: FlowRowProps) {
  const status = getStatusPresentation(flow);
  const domainHost = getFlowDomainHost(flow);
  const isTunnel = flow.kind === "connect_tunnel";
  const isDecrypted = flow.mitm_decrypted === true;
  const isSecure = isTunnel || isDecrypted || flow.scheme.toLowerCase() === "https";
  const streamKind = flow.stream_kind?.toLowerCase() ?? null;
  const isWsStream = streamKind === "websocket";
  const isSseStream = streamKind === "sse";
  const hasStreamBadge = Boolean(streamKind);
  const streamFrameCount = flow.stream_frame_count ?? 0;
  const passthroughInfo = isTunnel ? formatPassthroughReason(flow.passthrough_reason) : null;
  const ruleHit = formatMatchedRuleAction(flow.matched_rule_action);
  const totalSize = flow.req_body_bytes + flow.res_body_bytes;
  const displaySize = isTunnel ? totalSize : flow.res_body_bytes || flow.req_body_bytes;

  const renderCell = (col: FlowColumnDefinition) => {
    switch (col.id) {
      case "id":
        return (
          <div key="id" className="flow-col flow-col-id mono tabular-nums" role="gridcell">
            {flow.id}
          </div>
        );

      case "status":
        return (
          <div key="status" className="flow-col flow-col-status" role="gridcell">
            <span className={`status-pill status-pill-${status.tone} mono`}>{status.label}</span>
          </div>
        );

      case "method":
        return (
          <div key="method" className="flow-col flow-col-method" role="gridcell">
            <span className={`method-tag method-${flow.method.toLowerCase()} mono`}>
              {flow.method}
            </span>
          </div>
        );

      case "proto":
        return (
          <div
            key="proto"
            className="flow-col flow-col-proto mono"
            role="gridcell"
            title={
              isWsStream
                ? `WebSocket stream (${streamFrameCount} ${streamFrameCount === 1 ? "frame" : "frames"})`
                : isSseStream
                  ? `Server-Sent Events stream (${streamFrameCount} ${streamFrameCount === 1 ? "frame" : "frames"})`
                  : isDecrypted
                    ? `Decrypted via SSL MITM (${formatProtocolLabel(flow)})`
                    : passthroughInfo
                      ? passthroughInfo.explanation
                      : formatProtocolLabel(flow)
            }
          >
            {hasStreamBadge ? (
              <span
                className={`proto-stream-badge ${
                  isWsStream
                    ? "proto-stream-ws"
                    : isSseStream
                      ? "proto-stream-sse"
                      : "proto-stream-other"
                }`}
                data-testid={`flow-stream-badge-${flow.id}`}
                data-stream-kind={streamKind}
              >
                {isDecrypted && <LockIcon size={10} className="proto-mitm-lock" />}
                <span>{isWsStream ? "WS" : isSseStream ? "SSE" : streamKind?.toUpperCase()}</span>
              </span>
            ) : isDecrypted ? (
              <span className="proto-mitm-badge" data-mitm-decrypted="true">
                <LockIcon size={10} className="proto-mitm-lock" />
                <span>{formatProtocolLabel(flow)}</span>
              </span>
            ) : (
              <span className={`proto-tag ${isTunnel ? "proto-tunnel" : ""}`}>
                {formatProtocolLabel(flow)}
              </span>
            )}
          </div>
        );

      case "host":
        return (
          <div
            key="host"
            className="flow-col flow-col-host"
            role="gridcell"
            title={flow.sni ? `${flow.host} (SNI: ${flow.sni})` : flow.host}
          >
            <button
              type="button"
              className={`row-pin-btn ${isPinned ? "row-pin-btn-active" : ""}`}
              onClick={(e) => {
                e.stopPropagation();
                onTogglePinDomain(domainHost);
              }}
              aria-label={isPinned ? `Unpin ${domainHost}` : `Pin ${domainHost}`}
              title={isPinned ? `Unpin ${domainHost}` : `Pin ${domainHost}`}
            >
              <StarIcon size={11} filled={isPinned} />
            </button>
            {isSecure && (
              <LockIcon
                size={11}
                className={`row-lock-icon ${isDecrypted ? "row-lock-mitm" : isTunnel ? "row-lock-tunnel" : ""}`}
              />
            )}
            <span className="truncate">{domainHost}</span>
          </div>
        );

      case "path":
        return (
          <div
            key="path"
            className="flow-col flow-col-path mono"
            role="gridcell"
            title={
              isTunnel
                ? `TCP tunnel → ${flow.host}:${flow.port}${passthroughInfo ? ` (${passthroughInfo.explanation})` : ""}`
                : flow.path
            }
          >
            <span className="truncate">
              {isTunnel ? `→ ${flow.host}:${flow.port}` : flow.path || "/"}
            </span>
            {hasStreamBadge && (
              <span
                className={`flow-stream-frames-badge mono ${
                  isWsStream ? "flow-stream-frames-ws" : "flow-stream-frames-sse"
                }`}
                data-testid={`flow-stream-frames-${flow.id}`}
                title={`${streamFrameCount} captured ${isSseStream ? "SSE" : "stream"} ${
                  streamFrameCount === 1 ? "frame" : "frames"
                }`}
              >
                {streamFrameCount} {streamFrameCount === 1 ? "frame" : "frames"}
              </span>
            )}
            {flow.source === "composer" && (
              <span
                className="flow-source-badge flow-source-composer"
                data-testid={`flow-source-badge-${flow.id}`}
                title={
                  flow.parent_flow_id != null
                    ? `Sent from Request Composer (Cloned from Flow #${flow.parent_flow_id})`
                    : "Sent from Request Composer"
                }
              >
                COMPOSER
              </span>
            )}
            {flow.source === "mcp" && (
              <span
                className="flow-source-badge flow-source-mcp"
                data-testid={`flow-source-badge-${flow.id}`}
                title="Triggered via Local MCP"
              >
                MCP
              </span>
            )}
            {ruleHit && (
              <span
                className={`rule-hit-badge rule-hit-tone-${ruleHit.tone}`}
                data-testid={`flow-rule-badge-${flow.id}`}
                data-rule-action={ruleHit.action}
                title={
                  flow.matched_rule_id
                    ? `${ruleHit.label} (Rule: ${flow.matched_rule_id})`
                    : ruleHit.label
                }
              >
                {ruleHit.badge}
              </span>
            )}
            {passthroughInfo && (
              <span
                className={`passthrough-reason-badge passthrough-tone-${passthroughInfo.tone}`}
                title={passthroughInfo.explanation}
              >
                {passthroughInfo.badge}
              </span>
            )}
          </div>
        );

      case "type":
        return (
          <div
            key="type"
            className="flow-col flow-col-type mono"
            role="gridcell"
            title={flow.content_type ?? ""}
          >
            <span className="type-badge">{formatShortContentType(flow)}</span>
          </div>
        );

      case "size":
        return (
          <div
            key="size"
            className="flow-col flow-col-size mono tabular-nums"
            role="gridcell"
            title={`Request: ${formatBytes(flow.req_body_bytes)} · Response: ${formatBytes(flow.res_body_bytes)}`}
          >
            {formatBytes(displaySize)}
          </div>
        );

      case "time":
        return (
          <div key="time" className="flow-col flow-col-time mono tabular-nums" role="gridcell">
            {formatDuration(flow.duration_ms)}
          </div>
        );

      case "client": {
        const ip = extractClientIp(flow.client_addr);
        return (
          <div
            key="client"
            className="flow-col flow-col-client mono tabular-nums"
            role="gridcell"
            title={flow.client_addr}
          >
            <span className="truncate">{ip}</span>
          </div>
        );
      }

      case "started":
        return (
          <div key="started" className="flow-col flow-col-started mono tabular-nums" role="gridcell">
            {formatFlowStartTime(flow.started_at_ms)}
          </div>
        );

      case "port":
        return (
          <div key="port" className="flow-col flow-col-port mono tabular-nums" role="gridcell">
            {flow.port}
          </div>
        );

      case "rule":
        return (
          <div
            key="rule"
            className="flow-col flow-col-rule mono"
            role="gridcell"
            title={flow.matched_rule_id ?? ""}
          >
            {ruleHit ? (
              <span className={`rule-hit-badge rule-hit-tone-${ruleHit.tone}`}>
                {ruleHit.badge}
              </span>
            ) : (
              <span className="flow-col-muted">—</span>
            )}
          </div>
        );

      case "source":
        return (
          <div key="source" className="flow-col flow-col-source mono" role="gridcell">
            {flow.source ? (
              <span
                className={`flow-source-badge ${
                  flow.source === "composer"
                    ? "flow-source-composer"
                    : flow.source === "mcp"
                      ? "flow-source-mcp"
                      : ""
                }`}
              >
                {flow.source.toUpperCase()}
              </span>
            ) : (
              <span className="flow-col-muted">PROXY</span>
            )}
          </div>
        );

      case "req_size":
        return (
          <div key="req_size" className="flow-col flow-col-size mono tabular-nums" role="gridcell">
            {formatBytes(flow.req_body_bytes)}
          </div>
        );

      case "res_size":
        return (
          <div key="res_size" className="flow-col flow-col-size mono tabular-nums" role="gridcell">
            {formatBytes(flow.res_body_bytes)}
          </div>
        );
    }
  };

  return (
    <div
      data-index={rowIndex}
      data-flow-id={flow.id}
      role="row"
      aria-selected={isSelected}
      className={`flow-grid-row ${isSelected ? "flow-row-selected" : ""} ${
        rowIndex % 2 === 1 ? "flow-row-alt" : ""
      } ${
        flow.state === "paused"
          ? "flow-row-paused"
          : flow.state === "failed" || flow.state === "aborted"
            ? "flow-row-failed"
            : ""
      }`}
      style={{ height: `${ROW_HEIGHT}px` }}
      onClick={() => onSelectFlow(flow.id)}
      onContextMenu={(e) => onRowContextMenu(e, flow)}
    >
      {columns.map(renderCell)}
    </div>
  );
});

interface RowContextMenuState {
  flow: FlowRowSummary;
  left: number;
  top: number;
}

interface ColumnMenuState {
  left: number;
  top: number;
}

export const FlowTable = memo(function FlowTable({
  flows,
  revision,
  selectedFlowId,
  pinnedDomains,
  autoScroll,
  proxyAddress,
  rulesSnapshot = null,
  diffLeftFlowId = null,
  onSelectFlow,
  onTogglePinDomain,
  onAutoScrollChange,
  onCreateRuleFromFlow,
  onBlockHost,
  onEnableSslForHost,
  onBypassSslForHost,
  onQuickRepeat,
  onOpenInComposer,
  onMarkFlowForDiff,
  onOpenDiffModal,
}: FlowTableProps) {
  const scrollRef = useRef<HTMLDivElement | null>(null);
  const prevCountRef = useRef(flows.length);
  const lastScrollTopRef = useRef(0);
  const tailRafRef = useRef<number | null>(null);

  const [visibleColumnIds, setVisibleColumnIds] = useState<FlowColumnId[]>(() =>
    loadVisibleFlowColumns(),
  );
  const [columnMenu, setColumnMenu] = useState<ColumnMenuState | null>(null);
  const [rowMenu, setRowMenu] = useState<RowContextMenuState | null>(null);
  const columnMenuRef = useRef<HTMLDivElement | null>(null);
  const rowMenuRef = useRef<HTMLDivElement | null>(null);

  const visibleColumns = useMemo(
    () => getVisibleColumnDefs(visibleColumnIds),
    [visibleColumnIds],
  );
  const gridTemplateColumns = useMemo(
    () => buildFlowGridTemplateColumns(visibleColumnIds),
    [visibleColumnIds],
  );
  const paneStyle = useMemo(
    () => ({ "--flow-grid-columns": gridTemplateColumns }) as CSSProperties,
    [gridTemplateColumns],
  );

  const getItemKey = useCallback(
    (index: number) => flows[index]?.id ?? index,
    [flows],
  );

  const virtualizer = useVirtualizer({
    count: flows.length,
    getScrollElement: () => scrollRef.current,
    estimateSize: () => ROW_HEIGHT,
    getItemKey,
    overscan: 16,
    initialRect: { width: 960, height: 600 },
  });

  // Coalesced auto-tail to newest row ONLY when autoScroll is active and flow count grew.
  useEffect(() => {
    const grew = flows.length > prevCountRef.current;
    prevCountRef.current = flows.length;
    if (!autoScroll || !grew || flows.length === 0) {
      return;
    }
    if (tailRafRef.current !== null) {
      return;
    }
    tailRafRef.current = window.requestAnimationFrame(() => {
      tailRafRef.current = null;
      const el = scrollRef.current;
      if (el) {
        el.scrollTop = el.scrollHeight;
        lastScrollTopRef.current = el.scrollTop;
      } else {
        try {
          virtualizer.scrollToIndex(flows.length - 1, { align: "end" });
        } catch {
          // Safe no-op in non-layout test environments
        }
      }
    });
  }, [flows.length, revision, autoScroll, virtualizer]);

  useEffect(() => {
    return () => {
      if (tailRafRef.current !== null) {
        window.cancelAnimationFrame(tailRafRef.current);
        tailRafRef.current = null;
      }
    };
  }, []);

  // Close context menus on outside click or Escape key
  useEffect(() => {
    if (!columnMenu && !rowMenu) return;

    const handleMouseDown = (e: MouseEvent) => {
      const target = e.target;
      if (
        columnMenuRef.current &&
        target instanceof Node &&
        columnMenuRef.current.contains(target)
      ) {
        return;
      }
      if (rowMenuRef.current && target instanceof Node && rowMenuRef.current.contains(target)) {
        return;
      }
      setColumnMenu(null);
      setRowMenu(null);
    };

    const handleKey = (e: globalThis.KeyboardEvent) => {
      if (e.key === "Escape") {
        setColumnMenu(null);
        setRowMenu(null);
      }
    };

    window.addEventListener("mousedown", handleMouseDown);
    window.addEventListener("keydown", handleKey);
    return () => {
      window.removeEventListener("mousedown", handleMouseDown);
      window.removeEventListener("keydown", handleKey);
    };
  }, [columnMenu, rowMenu]);

  const handleWheel = useCallback(
    (e: ReactWheelEvent<HTMLDivElement>) => {
      // Immediately cancel tail mode on upward user scroll intent so WKWebView never fights momentum scroll
      if (e.deltaY < 0 && autoScroll) {
        onAutoScrollChange(false);
      }
    },
    [autoScroll, onAutoScrollChange],
  );

  const handleScroll = useCallback(() => {
    if (rowMenu || columnMenu) {
      setRowMenu(null);
      setColumnMenu(null);
    }
    const el = scrollRef.current;
    if (!el) return;
    const currentTop = el.scrollTop;
    const scrolledUp = currentTop < lastScrollTopRef.current - 2;
    lastScrollTopRef.current = currentTop;

    if (el.scrollHeight <= el.clientHeight + ROW_HEIGHT * 2) {
      return;
    }
    const distanceFromBottom = el.scrollHeight - currentTop - el.clientHeight;
    if ((scrolledUp || distanceFromBottom > ROW_HEIGHT * 2) && autoScroll) {
      onAutoScrollChange(false);
    }
  }, [autoScroll, onAutoScrollChange, rowMenu, columnMenu]);

  const handleKeyDown = useCallback(
    (e: KeyboardEvent<HTMLDivElement>) => {
      if (flows.length === 0) return;

      if (e.key === "ArrowDown" || e.key === "ArrowUp" || e.key === "Home" || e.key === "End") {
        e.preventDefault();
        const currentIndex =
          selectedFlowId !== null ? flows.findIndex((f) => f.id === selectedFlowId) : -1;

        let nextIndex = 0;
        if (e.key === "ArrowDown") {
          nextIndex = currentIndex < 0 ? 0 : Math.min(flows.length - 1, currentIndex + 1);
        } else if (e.key === "ArrowUp") {
          nextIndex = currentIndex <= 0 ? 0 : currentIndex - 1;
        } else if (e.key === "Home") {
          nextIndex = 0;
        } else if (e.key === "End") {
          nextIndex = flows.length - 1;
        }

        const nextFlow = flows[nextIndex];
        if (nextFlow) {
          onSelectFlow(nextFlow.id);
          try {
            virtualizer.scrollToIndex(nextIndex, { align: "auto" });
          } catch {
            // Safe no-op in non-layout test environments
          }
        }
      }
    },
    [flows, selectedFlowId, onSelectFlow, virtualizer],
  );

  const handleHeaderContextMenu = useCallback((e: ReactMouseEvent<HTMLDivElement>) => {
    e.preventDefault();
    setRowMenu(null);
    const pos = clampMenuPosition(e.clientX, e.clientY, 224, 380);
    setColumnMenu(pos);
  }, []);

  const handleRowContextMenu = useCallback(
    (e: ReactMouseEvent<HTMLDivElement>, flow: FlowRowSummary) => {
      e.preventDefault();
      e.stopPropagation();
      setColumnMenu(null);
      onSelectFlow(flow.id);
      const pos = clampMenuPosition(e.clientX, e.clientY, 240, 380);
      setRowMenu({ flow, ...pos });
    },
    [onSelectFlow],
  );

  const handleToggleColumn = useCallback((columnId: FlowColumnId) => {
    setVisibleColumnIds((prev) => {
      const next = toggleFlowColumn(prev, columnId);
      saveVisibleFlowColumns(next);
      return next;
    });
  }, []);

  const handleResetColumns = useCallback(() => {
    const defaults = [...DEFAULT_VISIBLE_FLOW_COLUMNS];
    saveVisibleFlowColumns(defaults);
    setVisibleColumnIds(defaults);
  }, []);

  const virtualItems = virtualizer.getVirtualItems();
  const windowOffsetY = virtualItems.length > 0 ? virtualItems[0].start : 0;

  // Derived metadata for active row context menu (only computed while menu is open)
  const rowMenuMeta = useMemo(() => {
    if (!rowMenu) return null;
    const flow = rowMenu.flow;
    const isTunnel = flow.kind === "connect_tunnel";
    const isDecrypted = flow.mitm_decrypted === true;
    const canReplayOrCompose = !isTunnel && flow.state !== "paused";
    const targetHost = flow.sni || flow.host;
    const domainHost = getFlowDomainHost(flow);
    const isPinned = pinnedDomains.has(domainHost);
    const cleanPath = stripQuery(flow.path);
    const rules = rulesSnapshot?.rules ?? [];

    const alreadyBlockedHost =
      Boolean(flow.host) &&
      rules.some(
        (r) =>
          r.enabled &&
          r.action.kind === "block" &&
          !r.match_spec.path_glob &&
          !r.match_spec.method &&
          (r.match_spec.host_glob ?? "").toLowerCase() === flow.host.toLowerCase(),
      );

    const alreadySslIncluded =
      isTunnel &&
      Boolean(targetHost) &&
      rules.some(
        (r) =>
          r.enabled &&
          r.action.kind === "ssl_include" &&
          (r.match_spec.host_glob ?? "").toLowerCase() === targetHost.toLowerCase(),
      );

    const alreadySslBypassed =
      isDecrypted &&
      Boolean(targetHost) &&
      rules.some(
        (r) =>
          r.enabled &&
          r.action.kind === "ssl_exclude" &&
          (r.match_spec.host_glob ?? "").toLowerCase() === targetHost.toLowerCase(),
      );

    return {
      flow,
      isTunnel,
      isDecrypted,
      canReplayOrCompose,
      targetHost,
      domainHost,
      isPinned,
      cleanPath,
      alreadyBlockedHost,
      alreadySslIncluded,
      alreadySslBypassed,
    };
  }, [rowMenu, pinnedDomains, rulesSnapshot]);

  return (
    <section className="pane flow-pane" aria-label="Flows" style={paneStyle}>
      <div
        className="flow-grid-header"
        role="row"
        data-testid="flow-grid-header"
        title="Right-click header to customize visible columns"
        onContextMenu={handleHeaderContextMenu}
      >
        {visibleColumns.map((col) => (
          <div
            key={col.id}
            className={`flow-col flow-col-${col.id === "req_size" || col.id === "res_size" ? "size" : col.id}`}
            role="columnheader"
            data-column-id={col.id}
          >
            {col.label}
          </div>
        ))}
      </div>

      <div
        ref={scrollRef}
        className="flow-viewport"
        role="grid"
        aria-label="Captured HTTP and tunnel flows"
        aria-rowcount={flows.length}
        tabIndex={0}
        onWheel={handleWheel}
        onScroll={handleScroll}
        onKeyDown={handleKeyDown}
      >
        {flows.length === 0 ? (
          <div className="flow-empty-state">
            <div className="flow-empty-title">Waiting for network traffic</div>
            <p className="flow-empty-desc">
              Route HTTP or HTTPS clients to <code className="inline-code">{proxyAddress}</code>{" "}
              to inspect live requests, responses, and CONNECT tunnels.
            </p>
          </div>
        ) : (
          <div
            className="flow-virtual-canvas"
            style={{ height: `${virtualizer.getTotalSize()}px` }}
          >
            {/* Single translated inner window avoids per-row large translateY layers that trigger WKWebView tile clipping */}
            <div
              className="flow-virtual-window"
              style={{ transform: `translateY(${windowOffsetY}px)` }}
            >
              {virtualItems.map((virtualRow) => {
                const flow = flows[virtualRow.index];
                if (!flow) return null;
                const domainHost = getFlowDomainHost(flow);
                return (
                  <FlowRow
                    key={flow.id}
                    flow={flow}
                    rowIndex={virtualRow.index}
                    isSelected={flow.id === selectedFlowId}
                    isPinned={pinnedDomains.has(domainHost)}
                    columns={visibleColumns}
                    onSelectFlow={onSelectFlow}
                    onTogglePinDomain={onTogglePinDomain}
                    onRowContextMenu={handleRowContextMenu}
                  />
                );
              })}
            </div>
          </div>
        )}
      </div>

      {columnMenu && (
        <div
          ref={columnMenuRef}
          className="context-menu flow-column-menu"
          role="menu"
          aria-label="Customize columns"
          data-testid="flow-column-menu"
          style={{ left: `${columnMenu.left}px`, top: `${columnMenu.top}px` }}
        >
          <div className="context-menu-header">
            <span>Columns</span>
            <button
              type="button"
              className="context-menu-reset-btn"
              onClick={handleResetColumns}
              data-testid="flow-column-reset-btn"
              title="Reset to default columns"
            >
              <RotateCcwIcon size={11} />
              <span>Reset</span>
            </button>
          </div>
          <div className="context-menu-scroll">
            {FLOW_COLUMNS.map((col) => {
              const checked = visibleColumnIds.includes(col.id);
              const isLastVisible = checked && visibleColumnIds.length <= 1;
              return (
                <button
                  key={col.id}
                  type="button"
                  role="menuitemcheckbox"
                  aria-checked={checked}
                  disabled={isLastVisible}
                  className={`context-menu-item ${checked ? "context-menu-item-checked" : ""}`}
                  onClick={() => handleToggleColumn(col.id)}
                  data-testid={`flow-column-toggle-${col.id}`}
                >
                  <span className={`context-menu-check ${checked ? "context-menu-check-on" : ""}`}>
                    {checked && <CheckIcon size={10} />}
                  </span>
                  <span>{col.label}</span>
                  {!col.defaultVisible && <span className="context-menu-tag">Extra</span>}
                </button>
              );
            })}
          </div>
        </div>
      )}

      {rowMenu && rowMenuMeta && (
        <div
          ref={rowMenuRef}
          className="context-menu flow-row-context-menu"
          role="menu"
          aria-label={`Actions for Flow #${rowMenuMeta.flow.id}`}
          data-testid="flow-row-context-menu"
          style={{ left: `${rowMenu.left}px`, top: `${rowMenu.top}px` }}
        >
          <div className="context-menu-header mono">
            <span className="truncate">
              #{rowMenuMeta.flow.id} {rowMenuMeta.flow.method} {rowMenuMeta.domainHost}
            </span>
          </div>

          {(onCreateRuleFromFlow || onBlockHost || onEnableSslForHost || onBypassSslForHost) && (
            <>
              <div className="context-menu-section-label">Traffic Rules</div>
              {onCreateRuleFromFlow && (
                <>
                  <button
                    type="button"
                    role="menuitem"
                    className="context-menu-item"
                    data-testid="flow-ctx-map-local"
                    onClick={() => {
                      const f = rowMenuMeta.flow;
                      setRowMenu(null);
                      onCreateRuleFromFlow({
                        actionKind: "map_local",
                        name: `Map Local ${f.host}${rowMenuMeta.cleanPath}`,
                        host_glob: f.host,
                        path_glob: rowMenuMeta.cleanPath,
                        method: f.method === "CONNECT" ? null : f.method,
                      });
                    }}
                  >
                    <FileCodeIcon size={12} />
                    <span>Map Local…</span>
                  </button>
                  <button
                    type="button"
                    role="menuitem"
                    className="context-menu-item"
                    data-testid="flow-ctx-map-remote"
                    onClick={() => {
                      const f = rowMenuMeta.flow;
                      setRowMenu(null);
                      onCreateRuleFromFlow({
                        actionKind: "map_remote",
                        name: `Map Remote ${f.host}${rowMenuMeta.cleanPath}`,
                        host_glob: f.host,
                        path_glob: `${rowMenuMeta.cleanPath}*`,
                        method: f.method === "CONNECT" ? null : f.method,
                      });
                    }}
                  >
                    <ArrowRightLeftIcon size={12} />
                    <span>Map Remote…</span>
                  </button>
                  <button
                    type="button"
                    role="menuitem"
                    className="context-menu-item"
                    data-testid="flow-ctx-breakpoint"
                    onClick={() => {
                      const f = rowMenuMeta.flow;
                      setRowMenu(null);
                      onCreateRuleFromFlow({
                        actionKind: "breakpoint",
                        name: `Breakpoint ${f.host}${rowMenuMeta.cleanPath}`,
                        host_glob: f.host,
                        path_glob: rowMenuMeta.cleanPath,
                        method: f.method === "CONNECT" ? null : f.method,
                        intercept_request: true,
                        intercept_response: true,
                      });
                    }}
                  >
                    <OctagonPauseIcon size={12} />
                    <span>Breakpoint…</span>
                  </button>
                  <button
                    type="button"
                    role="menuitem"
                    className="context-menu-item"
                    data-testid="flow-ctx-throttle"
                    onClick={() => {
                      const f = rowMenuMeta.flow;
                      setRowMenu(null);
                      onCreateRuleFromFlow({
                        actionKind: "throttle",
                        name: `Throttle ${f.host}`,
                        host_glob: f.host,
                        path_glob: "",
                        method: null,
                        throttle_profile: createProfileForPreset("slow3g"),
                      });
                    }}
                  >
                    <GaugeIcon size={12} />
                    <span>Throttle…</span>
                  </button>
                  <button
                    type="button"
                    role="menuitem"
                    className="context-menu-item"
                    data-testid="flow-ctx-script"
                    onClick={() => {
                      const f = rowMenuMeta.flow;
                      setRowMenu(null);
                      onCreateRuleFromFlow({
                        actionKind: "script",
                        name: `Script ${f.host}${rowMenuMeta.cleanPath}`,
                        host_glob: f.host,
                        path_glob: rowMenuMeta.cleanPath,
                        method: f.method === "CONNECT" ? null : f.method,
                        intercept_request: true,
                        intercept_response: true,
                      });
                    }}
                  >
                    <CodeIcon size={12} />
                    <span>Script…</span>
                  </button>
                </>
              )}

              {onBlockHost && rowMenuMeta.flow.host && (
                <button
                  type="button"
                  role="menuitem"
                  className="context-menu-item context-menu-item-danger"
                  disabled={rowMenuMeta.alreadyBlockedHost}
                  data-testid="flow-ctx-block-host"
                  onClick={() => {
                    const host = rowMenuMeta.flow.host;
                    setRowMenu(null);
                    void onBlockHost(host);
                  }}
                >
                  <BanIcon size={12} />
                  <span>
                    {rowMenuMeta.alreadyBlockedHost
                      ? `Host Blocked (${rowMenuMeta.flow.host})`
                      : `Block Host (${rowMenuMeta.flow.host})`}
                  </span>
                </button>
              )}

              {rowMenuMeta.isTunnel && onEnableSslForHost && rowMenuMeta.targetHost && (
                <button
                  type="button"
                  role="menuitem"
                  className="context-menu-item"
                  disabled={rowMenuMeta.alreadySslIncluded}
                  data-testid="flow-ctx-enable-ssl"
                  onClick={() => {
                    const host = rowMenuMeta.targetHost;
                    setRowMenu(null);
                    void onEnableSslForHost(host);
                  }}
                >
                  <ShieldCheckIcon size={12} />
                  <span>
                    {rowMenuMeta.alreadySslIncluded
                      ? `SSL Enabled (${rowMenuMeta.targetHost})`
                      : `Enable SSL Proxying (${rowMenuMeta.targetHost})`}
                  </span>
                </button>
              )}

              {rowMenuMeta.isDecrypted && onBypassSslForHost && rowMenuMeta.targetHost && (
                <button
                  type="button"
                  role="menuitem"
                  className="context-menu-item"
                  disabled={rowMenuMeta.alreadySslBypassed}
                  data-testid="flow-ctx-bypass-ssl"
                  onClick={() => {
                    const host = rowMenuMeta.targetHost;
                    setRowMenu(null);
                    void onBypassSslForHost(host);
                  }}
                >
                  <LockIcon size={12} />
                  <span>
                    {rowMenuMeta.alreadySslBypassed
                      ? `SSL Bypassed (${rowMenuMeta.targetHost})`
                      : `Bypass SSL (${rowMenuMeta.targetHost})`}
                  </span>
                </button>
              )}

              <div className="dropdown-menu-divider" role="separator" />
            </>
          )}

          <div className="context-menu-section-label">Flow Actions</div>

          {rowMenuMeta.canReplayOrCompose && onQuickRepeat && (
            <button
              type="button"
              role="menuitem"
              className="context-menu-item"
              data-testid="flow-ctx-repeat"
              onClick={() => {
                const f = rowMenuMeta.flow;
                setRowMenu(null);
                void onQuickRepeat(f);
              }}
            >
              <RepeatIcon size={12} />
              <span>Repeat Request</span>
            </button>
          )}

          {rowMenuMeta.canReplayOrCompose && onOpenInComposer && (
            <button
              type="button"
              role="menuitem"
              className="context-menu-item"
              data-testid="flow-ctx-composer"
              onClick={() => {
                const f = rowMenuMeta.flow;
                setRowMenu(null);
                onOpenInComposer(f);
              }}
            >
              <SendIcon size={12} />
              <span>Open in Composer</span>
            </button>
          )}

          <button
            type="button"
            role="menuitem"
            className="context-menu-item"
            data-testid="flow-ctx-copy-url"
            onClick={() => {
              copyText(buildFlowDisplayUrl(rowMenuMeta.flow));
              setRowMenu(null);
            }}
          >
            <CopyIcon size={12} />
            <span>Copy URL</span>
          </button>

          {onMarkFlowForDiff && (
            diffLeftFlowId !== null && diffLeftFlowId !== rowMenuMeta.flow.id ? (
              <button
                type="button"
                role="menuitem"
                className="context-menu-item"
                data-testid="flow-ctx-compare-diff"
                onClick={() => {
                  const rightId = rowMenuMeta.flow.id;
                  setRowMenu(null);
                  onOpenDiffModal?.(diffLeftFlowId, rightId);
                }}
              >
                <GitCompareIcon size={12} />
                <span>Compare with #{diffLeftFlowId}</span>
              </button>
            ) : (
              <button
                type="button"
                role="menuitem"
                className="context-menu-item"
                data-testid="flow-ctx-mark-diff"
                onClick={() => {
                  const id = rowMenuMeta.flow.id;
                  setRowMenu(null);
                  onMarkFlowForDiff(diffLeftFlowId === id ? null : id);
                }}
              >
                <GitCompareIcon size={12} />
                <span>{diffLeftFlowId === rowMenuMeta.flow.id ? "Unpin Diff Flow" : "Mark for Diff"}</span>
              </button>
            )
          )}

          <button
            type="button"
            role="menuitem"
            className="context-menu-item"
            data-testid="flow-ctx-pin-domain"
            onClick={() => {
              const host = rowMenuMeta.domainHost;
              setRowMenu(null);
              onTogglePinDomain(host);
            }}
          >
            <StarIcon size={12} filled={rowMenuMeta.isPinned} />
            <span>
              {rowMenuMeta.isPinned
                ? `Unpin ${rowMenuMeta.domainHost}`
                : `Pin ${rowMenuMeta.domainHost}`}
            </span>
          </button>
        </div>
      )}
    </section>
  );
});
