import { useEffect, useRef, type KeyboardEvent } from "react";
import { useVirtualizer } from "@tanstack/react-virtual";
import type { FlowRowSummary } from "../types/netpane";
import {
  formatBytes,
  formatDuration,
  formatMatchedRuleAction,
  formatPassthroughReason,
  formatProtocolLabel,
  formatShortContentType,
  getStatusPresentation,
} from "../utils/format";
import { getFlowDomainHost } from "../utils/httpParsers";
import { LockIcon, StarIcon } from "./Icons";

const ROW_HEIGHT = 34;

export interface FlowTableProps {
  flows: readonly FlowRowSummary[];
  revision: number;
  selectedFlowId: number | null;
  pinnedDomains: ReadonlySet<string>;
  autoScroll: boolean;
  proxyAddress: string;
  onSelectFlow: (flowId: number) => void;
  onTogglePinDomain: (host: string) => void;
  onAutoScrollChange: (enabled: boolean) => void;
}

export function FlowTable({
  flows,
  revision,
  selectedFlowId,
  pinnedDomains,
  autoScroll,
  proxyAddress,
  onSelectFlow,
  onTogglePinDomain,
  onAutoScrollChange,
}: FlowTableProps) {
  const scrollRef = useRef<HTMLDivElement | null>(null);
  const prevCountRef = useRef(flows.length);

  const virtualizer = useVirtualizer({
    count: flows.length,
    getScrollElement: () => scrollRef.current,
    estimateSize: () => ROW_HEIGHT,
    overscan: 14,
    initialRect: { width: 960, height: 600 },
  });

  // Auto-tail to newest row when enabled and count increases
  useEffect(() => {
    const grew = flows.length > prevCountRef.current;
    prevCountRef.current = flows.length;
    if (autoScroll && grew && flows.length > 0) {
      try {
        virtualizer.scrollToIndex(flows.length - 1, { align: "end" });
      } catch {
        // Safe no-op in non-layout test environments
      }
    }
  }, [flows.length, revision, autoScroll, virtualizer]);

  // Keep selected row scrolled into view when navigating via keyboard
  useEffect(() => {
    if (selectedFlowId === null) return;
    const idx = flows.findIndex((f) => f.id === selectedFlowId);
    if (idx >= 0) {
      try {
        virtualizer.scrollToIndex(idx, { align: "auto" });
      } catch {
        // Safe no-op in non-layout test environments
      }
    }
  }, [selectedFlowId, flows, virtualizer]);

  const handleScroll = () => {
    const el = scrollRef.current;
    if (!el) return;
    if (el.scrollHeight <= el.clientHeight + ROW_HEIGHT * 2) {
      return;
    }
    const distanceFromBottom = el.scrollHeight - el.scrollTop - el.clientHeight;
    if (distanceFromBottom > ROW_HEIGHT * 2 && autoScroll) {
      onAutoScrollChange(false);
    }
  };

  const handleKeyDown = (e: KeyboardEvent<HTMLDivElement>) => {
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
      }
    }
  };

  const virtualItems = virtualizer.getVirtualItems();

  return (
    <section className="pane flow-pane" aria-label="Flows">
      <div className="flow-grid-header" role="row">
        <div className="flow-col flow-col-id" role="columnheader">#</div>
        <div className="flow-col flow-col-status" role="columnheader">Status</div>
        <div className="flow-col flow-col-method" role="columnheader">Method</div>
        <div className="flow-col flow-col-proto" role="columnheader">Proto</div>
        <div className="flow-col flow-col-host" role="columnheader">Host / SNI</div>
        <div className="flow-col flow-col-path" role="columnheader">Path</div>
        <div className="flow-col flow-col-type" role="columnheader">Type</div>
        <div className="flow-col flow-col-size" role="columnheader">Size</div>
        <div className="flow-col flow-col-time" role="columnheader">Time</div>
      </div>

      <div
        ref={scrollRef}
        className="flow-viewport"
        role="grid"
        aria-label="Captured HTTP and tunnel flows"
        aria-rowcount={flows.length}
        tabIndex={0}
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
            {virtualItems.map((virtualRow) => {
              const flow = flows[virtualRow.index];
              if (!flow) return null;

              const status = getStatusPresentation(flow);
              const domainHost = getFlowDomainHost(flow);
              const isPinned = pinnedDomains.has(domainHost);
              const isSelected = flow.id === selectedFlowId;
              const isTunnel = flow.kind === "connect_tunnel";
              const isDecrypted = flow.mitm_decrypted === true;
              const isSecure = isTunnel || isDecrypted || flow.scheme.toLowerCase() === "https";
              const streamKind = flow.stream_kind?.toLowerCase() ?? null;
              const isWsStream = streamKind === "websocket";
              const isSseStream = streamKind === "sse";
              const hasStreamBadge = Boolean(streamKind);
              const streamFrameCount = flow.stream_frame_count ?? 0;
              const passthroughInfo = isTunnel
                ? formatPassthroughReason(flow.passthrough_reason)
                : null;
              const ruleHit = formatMatchedRuleAction(flow.matched_rule_action);
              const totalSize = flow.req_body_bytes + flow.res_body_bytes;
              const displaySize = isTunnel ? totalSize : flow.res_body_bytes || flow.req_body_bytes;

              return (
                <div
                  key={flow.id}
                  data-index={virtualRow.index}
                  data-flow-id={flow.id}
                  role="row"
                  aria-selected={isSelected}
                  className={`flow-grid-row ${isSelected ? "flow-row-selected" : ""} ${
                    virtualRow.index % 2 === 1 ? "flow-row-alt" : ""
                  } ${
                    flow.state === "paused"
                      ? "flow-row-paused"
                      : flow.state === "failed" || flow.state === "aborted"
                        ? "flow-row-failed"
                        : ""
                  }`}
                  style={{
                    height: `${virtualRow.size}px`,
                    transform: `translateY(${virtualRow.start}px)`,
                  }}
                  onClick={() => onSelectFlow(flow.id)}
                >
                  <div className="flow-col flow-col-id mono tabular-nums" role="gridcell">
                    {flow.id}
                  </div>

                  <div className="flow-col flow-col-status" role="gridcell">
                    <span className={`status-pill status-pill-${status.tone} mono`}>
                      {status.label}
                    </span>
                  </div>

                  <div className="flow-col flow-col-method" role="gridcell">
                    <span className={`method-tag method-${flow.method.toLowerCase()} mono`}>
                      {flow.method}
                    </span>
                  </div>

                  <div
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

                  <div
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

                  <div
                    className="flow-col flow-col-path mono"
                    role="gridcell"
                    title={
                      isTunnel
                        ? `TCP tunnel → ${flow.host}:${flow.port}${passthroughInfo ? ` (${passthroughInfo.explanation})` : ""}`
                        : flow.path
                    }
                  >
                    <span className="truncate">
                      {isTunnel
                        ? `→ ${flow.host}:${flow.port}`
                        : flow.path || "/"}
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

                  <div
                    className="flow-col flow-col-type mono"
                    role="gridcell"
                    title={flow.content_type ?? ""}
                  >
                    <span className="type-badge">{formatShortContentType(flow)}</span>
                  </div>

                  <div
                    className="flow-col flow-col-size mono tabular-nums"
                    role="gridcell"
                    title={`Request: ${formatBytes(flow.req_body_bytes)} · Response: ${formatBytes(flow.res_body_bytes)}`}
                  >
                    {formatBytes(displaySize)}
                  </div>

                  <div className="flow-col flow-col-time mono tabular-nums" role="gridcell">
                    {formatDuration(flow.duration_ms)}
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>
    </section>
  );
}
