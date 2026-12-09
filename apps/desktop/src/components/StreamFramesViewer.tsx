import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useVirtualizer } from "@tanstack/react-virtual";
import type {
  StreamFrameKind,
  StreamFrameRecord,
  StreamFramesResponse,
} from "../types/netpane";
import { parseJsonSafe } from "../utils/bodyParsers";
import {
  base64ToHexPreview,
  formatBytes,
  formatFrameTimestamp,
} from "../utils/format";
import { HexBodyView, JsonTreeView } from "./BodyViewers";
import {
  AlertTriangleIcon,
  CheckIcon,
  CloseIcon,
  CopyIcon,
  RefreshIcon,
  SearchIcon,
} from "./Icons";

type DirectionFilter = "all" | "sent" | "received";
type KindFilter = "all" | "text_sse" | "binary" | "control";
type FrameDetailMode = "json" | "text" | "hex";

const VIRTUALIZE_THRESHOLD = 60;
const FRAME_ROW_HEIGHT = 28;
const FRAME_PAGE_LIMIT = 500;
const MAX_CLIENT_FRAMES = 10_000;

export interface StreamFramesViewerProps {
  flowId: number;
  streamKind: "websocket" | "sse";
  expectedFrameCount: number;
  onFetchFrames: (
    flowId: number,
    sinceSeq?: number,
    limit?: number,
  ) => Promise<StreamFramesResponse>;
  onTotalFramesChange?: (total: number) => void;
}

function copyText(text: string): void {
  if (typeof navigator !== "undefined" && navigator.clipboard?.writeText) {
    void navigator.clipboard.writeText(text).catch(() => {});
  }
}

function isControlFrameKind(kind: StreamFrameKind): boolean {
  return kind === "ws_ping" || kind === "ws_pong" || kind === "ws_close";
}

function isTextOrSseKind(kind: StreamFrameKind): boolean {
  return kind === "ws_text" || kind === "sse_event";
}

function formatKindBadge(frame: StreamFrameRecord): {
  label: string;
  tone: string;
} {
  switch (frame.kind) {
    case "ws_text":
      return { label: "TEXT", tone: "text" };
    case "ws_binary":
      return { label: "BIN", tone: "binary" };
    case "ws_ping":
      return { label: "PING", tone: "control" };
    case "ws_pong":
      return { label: "PONG", tone: "control" };
    case "ws_close":
      return {
        label: frame.close_code != null ? `CLOSE ${frame.close_code}` : "CLOSE",
        tone: "close",
      };
    case "sse_event":
      return {
        label: `SSE: ${frame.sse_event_name?.trim() || "message"}`,
        tone: "sse",
      };
  }
}

function buildPayloadSnippet(frame: StreamFrameRecord): string {
  if (frame.payload_utf8 != null && frame.payload_utf8.length > 0) {
    const rawPrefix = frame.payload_utf8.slice(0, 256);
    const collapsed = rawPrefix.replace(/\r?\n/g, " ↵ ");
    return collapsed.length > 160 || frame.payload_utf8.length > 256
      ? `${collapsed.slice(0, 160)}…`
      : collapsed;
  }
  if (frame.payload_base64 && frame.payload_base64.length > 0) {
    const b64Prefix = frame.payload_base64.slice(0, 32);
    const hex = base64ToHexPreview(b64Prefix);
    if (hex) {
      const shortHex =
        hex.length > 48 || frame.payload_base64.length > 32
          ? `${hex.slice(0, 48)}…`
          : hex;
      return `[Binary · ${formatBytes(frame.byte_len)}] ${shortHex}`;
    }
    return `[Binary · ${formatBytes(frame.byte_len)}]`;
  }
  if (frame.kind === "ws_close" && frame.close_code != null) {
    return `Close frame (code ${frame.close_code})`;
  }
  if (frame.byte_len === 0) {
    return "(empty)";
  }
  return `[${formatBytes(frame.byte_len)} payload]`;
}

function mergeFramesBySeq(
  existing: readonly StreamFrameRecord[],
  incoming: readonly StreamFrameRecord[],
): StreamFrameRecord[] {
  if (incoming.length === 0) {
    return existing as StreamFrameRecord[];
  }
  // O(delta) fast-path when incoming frames are strictly newer and sorted by seq
  const lastExistingSeq = existing.length > 0 ? existing[existing.length - 1].seq : -1;
  let monotonic = incoming[0].seq > lastExistingSeq;
  for (let i = 1; monotonic && i < incoming.length; i += 1) {
    if (incoming[i].seq <= incoming[i - 1].seq) {
      monotonic = false;
    }
  }
  if (monotonic) {
    const merged = existing.length === 0 ? [...incoming] : [...existing, ...incoming];
    return merged.length > MAX_CLIENT_FRAMES
      ? merged.slice(merged.length - MAX_CLIENT_FRAMES)
      : merged;
  }

  const bySeq = new Map<number, StreamFrameRecord>();
  for (const frame of existing) {
    bySeq.set(frame.seq, frame);
  }
  for (const frame of incoming) {
    bySeq.set(frame.seq, frame);
  }
  const sorted = Array.from(bySeq.values()).sort((a, b) => a.seq - b.seq);
  if (sorted.length > MAX_CLIENT_FRAMES) {
    return sorted.slice(sorted.length - MAX_CLIENT_FRAMES);
  }
  return sorted;
}

export function StreamFramesViewer({
  flowId,
  streamKind,
  expectedFrameCount,
  onFetchFrames,
  onTotalFramesChange,
}: StreamFramesViewerProps) {
  const [frames, setFrames] = useState<StreamFrameRecord[]>([]);
  const [lastLoadedSeq, setLastLoadedSeq] = useState(0);
  const [totalFrames, setTotalFrames] = useState<number>(expectedFrameCount);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const [directionFilter, setDirectionFilter] = useState<DirectionFilter>("all");
  const [kindFilter, setKindFilter] = useState<KindFilter>("all");
  const [searchQuery, setSearchQuery] = useState("");
  const [selectedSeq, setSelectedSeq] = useState<number | null>(null);
  const [detailMode, setDetailMode] = useState<FrameDetailMode>("text");
  const [copiedPayload, setCopiedPayload] = useState(false);

  const lastSeqRef = useRef(0);
  const fetchGenRef = useRef(0);
  const inFlightRef = useRef(false);
  const resetInFlightRef = useRef(false);
  const resetExpectedRef = useRef(expectedFrameCount);
  const expectedFrameCountRef = useRef(expectedFrameCount);
  expectedFrameCountRef.current = expectedFrameCount;
  const pendingIncrementalRef = useRef(false);
  const scrollRef = useRef<HTMLDivElement | null>(null);

  const fetchFramesIncremental = useCallback(
    async (targetFlowId: number, reset: boolean) => {
      if (reset) {
        fetchGenRef.current += 1;
        lastSeqRef.current = 0;
        setLastLoadedSeq(0);
        resetInFlightRef.current = true;
        pendingIncrementalRef.current = false;
      } else if (inFlightRef.current) {
        pendingIncrementalRef.current = true;
        return;
      }

      const gen = fetchGenRef.current;
      inFlightRef.current = true;
      setLoading(true);
      setError(null);

      try {
        const sinceSeq = reset ? 0 : lastSeqRef.current;
        const response = await onFetchFrames(targetFlowId, sinceSeq, FRAME_PAGE_LIMIT);
        if (gen !== fetchGenRef.current) {
          return;
        }

        let maxSeq = sinceSeq;
        for (const frame of response.frames) {
          if (frame.seq > maxSeq) {
            maxSeq = frame.seq;
          }
        }
        lastSeqRef.current = maxSeq;
        setLastLoadedSeq(maxSeq);

        setFrames((prev) =>
          reset
            ? mergeFramesBySeq([], response.frames)
            : mergeFramesBySeq(prev, response.frames),
        );

        const nextTotal = Math.max(response.total_frames, maxSeq);
        setTotalFrames(nextTotal);
        onTotalFramesChange?.(nextTotal);
      } catch (err: unknown) {
        if (gen !== fetchGenRef.current) {
          return;
        }
        setError(err instanceof Error ? err.message : "Failed to fetch stream frames");
      } finally {
        if (gen === fetchGenRef.current) {
          inFlightRef.current = false;
          resetInFlightRef.current = false;
          setLoading(false);
          if (pendingIncrementalRef.current) {
            pendingIncrementalRef.current = false;
            if (expectedFrameCountRef.current > lastSeqRef.current) {
              void fetchFramesIncremental(targetFlowId, false);
            }
          }
        }
      }
    },
    [onFetchFrames, onTotalFramesChange],
  );

  // Reset and load frames whenever selected flow changes
  useEffect(() => {
    setFrames([]);
    setLastLoadedSeq(0);
    setTotalFrames(expectedFrameCount);
    setSelectedSeq(null);
    setDirectionFilter("all");
    setKindFilter("all");
    setSearchQuery("");
    setError(null);
    resetExpectedRef.current = expectedFrameCount;
    void fetchFramesIncremental(flowId, true);
    // Intentionally only trigger full reset on flowId/fetcher change
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [flowId, fetchFramesIncremental]);

  // Incrementally fetch new frames whenever summary.stream_frame_count grows beyond lastSeqRef
  useEffect(() => {
    if (resetInFlightRef.current) {
      if (expectedFrameCount > resetExpectedRef.current) {
        setTotalFrames((prev) => Math.max(prev, expectedFrameCount));
        pendingIncrementalRef.current = true;
      }
      return;
    }
    if (expectedFrameCount > lastSeqRef.current) {
      setTotalFrames((prev) => Math.max(prev, expectedFrameCount));
      void fetchFramesIncremental(flowId, false);
    }
  }, [flowId, expectedFrameCount, fetchFramesIncremental]);

  const normalizedSearch = searchQuery.trim().toLowerCase();

  const filteredFrames = useMemo(() => {
    return frames.filter((frame) => {
      if (directionFilter === "sent" && frame.direction !== "client_to_server") {
        return false;
      }
      if (directionFilter === "received" && frame.direction !== "server_to_client") {
        return false;
      }
      if (kindFilter === "text_sse" && !isTextOrSseKind(frame.kind)) {
        return false;
      }
      if (kindFilter === "binary" && frame.kind !== "ws_binary") {
        return false;
      }
      if (kindFilter === "control" && !isControlFrameKind(frame.kind)) {
        return false;
      }
      if (normalizedSearch) {
        const matchesText =
          (frame.payload_utf8 ?? "").toLowerCase().includes(normalizedSearch) ||
          (frame.sse_event_name ?? "").toLowerCase().includes(normalizedSearch) ||
          (frame.sse_event_id ?? "").toLowerCase().includes(normalizedSearch) ||
          frame.kind.toLowerCase().includes(normalizedSearch) ||
          `#${frame.seq}`.includes(normalizedSearch) ||
          (frame.close_code != null && String(frame.close_code).includes(normalizedSearch));
        if (!matchesText) {
          return false;
        }
      }
      return true;
    });
  }, [frames, directionFilter, kindFilter, normalizedSearch]);

  const selectedFrame = useMemo(() => {
    if (selectedSeq === null) {
      return null;
    }
    return frames.find((f) => f.seq === selectedSeq) ?? null;
  }, [frames, selectedSeq]);

  const selectedJsonParsed = useMemo(() => {
    if (!selectedFrame?.payload_utf8) {
      return { ok: false as const, value: null };
    }
    const trimmed = selectedFrame.payload_utf8.trimStart();
    if (!trimmed.startsWith("{") && !trimmed.startsWith("[")) {
      return { ok: false as const, value: null };
    }
    return parseJsonSafe(selectedFrame.payload_utf8);
  }, [selectedFrame]);

  const selectedHexPreview = useMemo(() => {
    if (!selectedFrame) {
      return null;
    }
    return base64ToHexPreview(selectedFrame.payload_base64);
  }, [selectedFrame]);

  // Pick best detail viewer mode automatically when selecting a frame
  useEffect(() => {
    if (!selectedFrame) {
      return;
    }
    if (selectedJsonParsed.ok) {
      setDetailMode("json");
    } else if (
      selectedFrame.kind === "ws_binary" ||
      (!selectedFrame.payload_utf8 && Boolean(selectedFrame.payload_base64))
    ) {
      setDetailMode("hex");
    } else {
      setDetailMode("text");
    }
    setCopiedPayload(false);
  }, [selectedFrame, selectedJsonParsed.ok]);

  const shouldVirtualize = filteredFrames.length > VIRTUALIZE_THRESHOLD;
  const virtualizer = useVirtualizer({
    count: shouldVirtualize ? filteredFrames.length : 0,
    getScrollElement: () => scrollRef.current,
    estimateSize: () => FRAME_ROW_HEIGHT,
    overscan: 12,
    initialRect: { width: 640, height: 300 },
  });

  const sentCount = useMemo(
    () => frames.filter((f) => f.direction === "client_to_server").length,
    [frames],
  );
  const receivedCount = frames.length - sentCount;

  const handleCopySelectedPayload = () => {
    if (!selectedFrame) return;
    let text = "";
    if (detailMode === "json" && selectedJsonParsed.ok) {
      text = JSON.stringify(selectedJsonParsed.value, null, 2);
    } else if (selectedFrame.payload_utf8 != null) {
      text = selectedFrame.payload_utf8;
    } else if (selectedHexPreview) {
      text = selectedHexPreview;
    } else if (selectedFrame.payload_base64) {
      text = selectedFrame.payload_base64;
    }
    if (!text) return;
    copyText(text);
    setCopiedPayload(true);
    window.setTimeout(() => setCopiedPayload(false), 1200);
  };

  const renderFrameRow = (frame: StreamFrameRecord, style?: React.CSSProperties) => {
    const isSelected = frame.seq === selectedSeq;
    const isSent = frame.direction === "client_to_server";
    const kindMeta = formatKindBadge(frame);
    const snippet = buildPayloadSnippet(frame);

    return (
      <div
        key={frame.seq}
        role="row"
        aria-selected={isSelected}
        data-testid={`stream-frame-row-${frame.seq}`}
        data-frame-seq={frame.seq}
        data-direction={frame.direction}
        data-kind={frame.kind}
        className={`stream-frame-row ${isSelected ? "stream-frame-row-selected" : ""}`}
        style={style}
        onClick={() => setSelectedSeq(frame.seq)}
      >
        <div className="stream-col stream-col-seq mono tabular-nums">#{frame.seq}</div>
        <div
          className={`stream-col stream-col-dir mono ${
            isSent ? "stream-dir-sent" : "stream-dir-received"
          }`}
          title={isSent ? "Client → Server (Sent)" : "Server → Client (Received)"}
        >
          {isSent ? "↑" : "↓"}
        </div>
        <div className="stream-col stream-col-kind">
          <span className={`stream-kind-badge stream-kind-${kindMeta.tone} mono`}>
            {kindMeta.label}
          </span>
          {frame.kind === "sse_event" && frame.sse_event_id && (
            <span
              className="stream-sse-id-badge mono"
              data-testid={`stream-frame-sse-id-${frame.seq}`}
            >
              id: {frame.sse_event_id}
            </span>
          )}
        </div>
        <div className="stream-col stream-col-payload mono truncate" title={snippet}>
          {snippet}
        </div>
        <div className="stream-col stream-col-size mono tabular-nums">
          {formatBytes(frame.byte_len)}
        </div>
        <div className="stream-col stream-col-time mono tabular-nums">
          {formatFrameTimestamp(frame.timestamp_unix_ms)}
        </div>
      </div>
    );
  };

  const hasMoreFramesOnServer = totalFrames > lastLoadedSeq;

  return (
    <div className="stream-viewer" data-testid="stream-frames-viewer">
      <div className="stream-filter-toolbar">
        <div className="stream-chip-group" role="group" aria-label="Filter by direction">
          <button
            type="button"
            className={`stream-chip ${directionFilter === "all" ? "stream-chip-active" : ""}`}
            aria-pressed={directionFilter === "all"}
            onClick={() => setDirectionFilter("all")}
            data-testid="stream-dir-all"
          >
            All ({frames.length})
          </button>
          <button
            type="button"
            className={`stream-chip stream-chip-sent ${
              directionFilter === "sent" ? "stream-chip-active" : ""
            }`}
            aria-pressed={directionFilter === "sent"}
            onClick={() => setDirectionFilter("sent")}
            data-testid="stream-dir-sent"
          >
            ↑ Sent ({sentCount})
          </button>
          <button
            type="button"
            className={`stream-chip stream-chip-received ${
              directionFilter === "received" ? "stream-chip-active" : ""
            }`}
            aria-pressed={directionFilter === "received"}
            onClick={() => setDirectionFilter("received")}
            data-testid="stream-dir-received"
          >
            ↓ Received ({receivedCount})
          </button>
        </div>

        <div className="stream-chip-group" role="group" aria-label="Filter by frame kind">
          <button
            type="button"
            className={`stream-chip ${kindFilter === "all" ? "stream-chip-active" : ""}`}
            aria-pressed={kindFilter === "all"}
            onClick={() => setKindFilter("all")}
            data-testid="stream-kind-all"
          >
            All Kinds
          </button>
          <button
            type="button"
            className={`stream-chip ${kindFilter === "text_sse" ? "stream-chip-active" : ""}`}
            aria-pressed={kindFilter === "text_sse"}
            onClick={() => setKindFilter("text_sse")}
            data-testid="stream-kind-text"
          >
            Text/SSE
          </button>
          <button
            type="button"
            className={`stream-chip ${kindFilter === "binary" ? "stream-chip-active" : ""}`}
            aria-pressed={kindFilter === "binary"}
            onClick={() => setKindFilter("binary")}
            data-testid="stream-kind-binary"
          >
            Binary
          </button>
          <button
            type="button"
            className={`stream-chip ${kindFilter === "control" ? "stream-chip-active" : ""}`}
            aria-pressed={kindFilter === "control"}
            onClick={() => setKindFilter("control")}
            data-testid="stream-kind-control"
          >
            Ping/Pong/Close
          </button>
        </div>

        <div className="stream-search-wrap">
          <SearchIcon size={11} className="search-icon" />
          <input
            type="text"
            className="stream-search-input"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Search payload, event, or ID…"
            aria-label="Search stream frames"
            data-testid="stream-search-input"
          />
          {searchQuery && (
            <button
              type="button"
              className="search-clear-btn"
              onClick={() => setSearchQuery("")}
              aria-label="Clear frame search"
            >
              <CloseIcon size={10} />
            </button>
          )}
        </div>

        <button
          type="button"
          className="btn-xs"
          disabled={loading}
          onClick={() => void fetchFramesIncremental(flowId, false)}
          title="Fetch latest frames"
          data-testid="stream-refresh-btn"
        >
          <RefreshIcon size={11} />
          <span>{loading ? "Syncing…" : "Sync"}</span>
        </button>
      </div>

      {error && (
        <div className="inspector-error-bar mono" role="alert">
          <AlertTriangleIcon size={12} /> Stream Error: {error}
        </div>
      )}

      <div className="stream-timeline-pane">
        <div className="stream-table-header mono" role="row">
          <div className="stream-col stream-col-seq">#</div>
          <div className="stream-col stream-col-dir">Dir</div>
          <div className="stream-col stream-col-kind">Frame</div>
          <div className="stream-col stream-col-payload">Payload Preview</div>
          <div className="stream-col stream-col-size">Size</div>
          <div className="stream-col stream-col-time">Time</div>
        </div>

        <div
          ref={scrollRef}
          className="stream-frames-list"
          role="grid"
          aria-label={streamKind === "sse" ? "SSE events" : "WebSocket frames"}
          data-testid="stream-frames-list"
        >
          {filteredFrames.length === 0 ? (
            <div className="inspector-empty-sub" data-testid="stream-frames-empty">
              {loading
                ? "Loading stream frames…"
                : frames.length === 0
                  ? `No ${streamKind === "sse" ? "SSE events" : "WebSocket frames"} captured yet.`
                  : "No frames match the current direction, kind, or search filters."}
            </div>
          ) : shouldVirtualize ? (
            <div
              className="flow-virtual-canvas"
              style={{ height: `${virtualizer.getTotalSize()}px` }}
            >
              {virtualizer.getVirtualItems().map((vRow) => {
                const frame = filteredFrames[vRow.index];
                if (!frame) return null;
                return renderFrameRow(frame, {
                  position: "absolute",
                  top: 0,
                  left: 0,
                  width: "100%",
                  height: `${vRow.size}px`,
                  transform: `translateY(${vRow.start}px)`,
                });
              })}
            </div>
          ) : (
            filteredFrames.map((frame) => renderFrameRow(frame))
          )}
        </div>

        {hasMoreFramesOnServer && (
          <div className="stream-load-more-bar mono">
            <span>
              Loaded {frames.length.toLocaleString()} of {totalFrames.toLocaleString()} frames
            </span>
            <button
              type="button"
              className="btn-xs"
              disabled={loading}
              onClick={() => void fetchFramesIncremental(flowId, false)}
              data-testid="stream-load-more-btn"
            >
              Load Next {FRAME_PAGE_LIMIT}
            </button>
          </div>
        )}
      </div>

      <div className="stream-detail-pane" data-testid="stream-frame-detail">
        {!selectedFrame ? (
          <div className="stream-detail-empty">
            Click any {streamKind === "sse" ? "SSE event" : "WebSocket frame"} above to inspect its
            full payload in <strong>JSON Tree</strong>, <strong>Pretty Text</strong>, or{" "}
            <strong>Hex</strong>.
          </div>
        ) : (
          <>
            <div className="stream-detail-toolbar">
              <div className="stream-detail-tabs" role="tablist" aria-label="Frame payload view mode">
                <button
                  type="button"
                  role="tab"
                  aria-selected={detailMode === "json"}
                  className={`body-mode-tab ${detailMode === "json" ? "body-mode-tab-active" : ""}`}
                  onClick={() => setDetailMode("json")}
                  data-testid="stream-detail-mode-json"
                >
                  JSON Tree
                </button>
                <button
                  type="button"
                  role="tab"
                  aria-selected={detailMode === "text"}
                  className={`body-mode-tab ${detailMode === "text" ? "body-mode-tab-active" : ""}`}
                  onClick={() => setDetailMode("text")}
                  data-testid="stream-detail-mode-text"
                >
                  Pretty Text
                </button>
                <button
                  type="button"
                  role="tab"
                  aria-selected={detailMode === "hex"}
                  className={`body-mode-tab ${detailMode === "hex" ? "body-mode-tab-active" : ""}`}
                  onClick={() => setDetailMode("hex")}
                  data-testid="stream-detail-mode-hex"
                >
                  Hex
                </button>
              </div>

              <div className="stream-detail-meta mono">
                <span className="meta-chip">#{selectedFrame.seq}</span>
                <span
                  className={`meta-chip ${
                    selectedFrame.direction === "client_to_server"
                      ? "stream-meta-sent"
                      : "stream-meta-received"
                  }`}
                >
                  {selectedFrame.direction === "client_to_server"
                    ? "↑ Client → Server"
                    : "↓ Server → Client"}
                </span>
                {selectedFrame.kind === "sse_event" && (
                  <span className="meta-chip meta-chip-accent" data-testid="stream-detail-sse-event">
                    event: {selectedFrame.sse_event_name || "message"}
                  </span>
                )}
                {selectedFrame.sse_event_id && (
                  <span className="meta-chip" data-testid="stream-detail-sse-id">
                    id: {selectedFrame.sse_event_id}
                  </span>
                )}
                {selectedFrame.close_code != null && (
                  <span className="meta-chip">close: {selectedFrame.close_code}</span>
                )}
                <span className="meta-chip">{formatBytes(selectedFrame.byte_len)}</span>
                {selectedFrame.payload_truncated && (
                  <span className="meta-chip stream-meta-truncated">Truncated</span>
                )}
                <button type="button" className="btn-xs" onClick={handleCopySelectedPayload}>
                  {copiedPayload ? <CheckIcon size={11} /> : <CopyIcon size={11} />}
                  <span>{copiedPayload ? "Copied" : "Copy"}</span>
                </button>
              </div>
            </div>

            <div className="stream-detail-body">
              {detailMode === "json" ? (
                selectedJsonParsed.ok ? (
                  <JsonTreeView data={selectedJsonParsed.value} onCopy={copyText} />
                ) : (
                  <div className="inspector-empty-sub">
                    Selected frame payload is not valid JSON. Switch to{" "}
                    <strong>Pretty Text</strong> or <strong>Hex</strong>.
                  </div>
                )
              ) : detailMode === "hex" ? (
                <HexBodyView
                  hexPreview={selectedHexPreview}
                  previewUtf8={selectedFrame.payload_utf8}
                  totalWireBytes={selectedFrame.byte_len}
                  onCopy={copyText}
                />
              ) : selectedFrame.payload_utf8 != null ? (
                <pre
                  className="code-viewer mono stream-text-viewer"
                  data-testid="stream-frame-text-payload"
                >
                  {selectedJsonParsed.ok
                    ? JSON.stringify(selectedJsonParsed.value, null, 2)
                    : selectedFrame.payload_utf8}
                </pre>
              ) : (
                <div className="inspector-empty-sub">
                  Binary frame without UTF-8 text preview. Switch to <strong>Hex</strong> to inspect
                  raw bytes.
                </div>
              )}
            </div>
          </>
        )}
      </div>
    </div>
  );
}
