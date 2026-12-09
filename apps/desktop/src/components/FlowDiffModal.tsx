import { useEffect, useMemo, useState } from "react";
import type {
  DiffBodyLine,
  DiffFieldEntry,
  FlowDiffReport,
  FlowRowSummary,
} from "../types/netpane";
import {
  AlertTriangleIcon,
  ArrowRightLeftIcon,
  CheckIcon,
  CloseIcon,
  GitCompareIcon,
} from "./Icons";

export const MAX_DIFF_SELECT_OPTIONS = 500;

export interface FlowDiffModalProps {
  open: boolean;
  flows: readonly FlowRowSummary[];
  initialLeftFlowId: number | null;
  initialRightFlowId: number | null;
  onClose: () => void;
  onDiffFlows: (leftFlowId: number, rightFlowId: number) => Promise<FlowDiffReport>;
}

function formatFlowOption(flow: FlowRowSummary): string {
  const status = flow.status_code !== null ? String(flow.status_code) : flow.state.toUpperCase();
  const path = flow.kind === "connect_tunnel" ? `:${flow.port}` : flow.path || "/";
  const trimmedPath = path.length > 48 ? `${path.slice(0, 48)}…` : path;
  return `#${flow.id} [${status}] ${flow.method} ${flow.host}${trimmedPath}`;
}

function matchesDiffFlowFilter(flow: FlowRowSummary, needle: string): boolean {
  const cleanNeedle = needle.startsWith("#") ? needle.slice(1) : needle;
  if (cleanNeedle && String(flow.id).includes(cleanNeedle)) {
    return true;
  }
  if (flow.method.toLowerCase().includes(needle)) {
    return true;
  }
  if (flow.host.toLowerCase().includes(needle)) {
    return true;
  }
  if (flow.path.toLowerCase().includes(needle)) {
    return true;
  }
  if (flow.status_code !== null && String(flow.status_code).includes(needle)) {
    return true;
  }
  return false;
}

function buildCappedSelectOptions(
  allFlows: readonly FlowRowSummary[],
  cappedMatches: readonly FlowRowSummary[],
  selectedId: number | null,
): FlowRowSummary[] {
  if (selectedId === null) {
    return [...cappedMatches];
  }
  if (cappedMatches.some((f) => f.id === selectedId)) {
    return [...cappedMatches];
  }
  const selected = allFlows.find((f) => f.id === selectedId);
  if (!selected) {
    return [...cappedMatches];
  }
  if (cappedMatches.length >= MAX_DIFF_SELECT_OPTIONS) {
    return [selected, ...cappedMatches.slice(0, MAX_DIFF_SELECT_OPTIONS - 1)];
  }
  return [selected, ...cappedMatches];
}

function countFieldChanges(entries: readonly DiffFieldEntry[]): number {
  return entries.filter((e) => e.change !== "unchanged").length;
}

function countBodyChanges(lines: readonly DiffBodyLine[]): number {
  return lines.filter((l) => l.kind !== "context").length;
}

function DiffFieldsTable({
  title,
  entries,
  onlyChanges,
  emptyLabel,
  testId,
}: {
  title: string;
  entries: readonly DiffFieldEntry[];
  onlyChanges: boolean;
  emptyLabel: string;
  testId: string;
}) {
  const changeCount = countFieldChanges(entries);
  const visible = onlyChanges ? entries.filter((e) => e.change !== "unchanged") : entries;

  return (
    <section className="diff-section-card" data-testid={testId}>
      <div className="diff-section-header">
        <span className="diff-section-title">{title}</span>
        <span className={`meta-chip mono ${changeCount > 0 ? "diff-chip-changed" : ""}`}>
          {changeCount} {changeCount === 1 ? "change" : "changes"} / {entries.length}
        </span>
      </div>

      {visible.length === 0 ? (
        <div className="diff-empty-note">{emptyLabel}</div>
      ) : (
        <table className="kv-table diff-kv-table">
          <thead>
            <tr>
              <th style={{ width: "24%" }}>Field</th>
              <th style={{ width: "34%" }}>Left</th>
              <th style={{ width: "34%" }}>Right</th>
              <th style={{ width: "8%" }}>Diff</th>
            </tr>
          </thead>
          <tbody>
            {visible.map((entry, idx) => (
              <tr
                key={`${entry.key}-${idx}`}
                className={`diff-row diff-row-${entry.change}`}
                data-diff-change={entry.change}
              >
                <td className="kv-key mono">{entry.key}</td>
                <td className="kv-val mono diff-cell-left">{entry.left ?? "—"}</td>
                <td className="kv-val mono diff-cell-right">{entry.right ?? "—"}</td>
                <td className="mono">
                  <span className={`diff-change-pill diff-change-${entry.change}`}>
                    {entry.change === "added"
                      ? "+ADD"
                      : entry.change === "removed"
                        ? "-DEL"
                        : entry.change === "changed"
                          ? "~MOD"
                          : "EQ"}
                  </span>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </section>
  );
}

function DiffBodySection({
  title,
  lines,
  onlyChanges,
  emptyLabel,
  testId,
}: {
  title: string;
  lines: readonly DiffBodyLine[];
  onlyChanges: boolean;
  emptyLabel: string;
  testId: string;
}) {
  const changeCount = countBodyChanges(lines);
  const visible = onlyChanges ? lines.filter((l) => l.kind !== "context") : lines;

  return (
    <section className="diff-section-card" data-testid={testId}>
      <div className="diff-section-header">
        <span className="diff-section-title">{title}</span>
        <span className={`meta-chip mono ${changeCount > 0 ? "diff-chip-changed" : ""}`}>
          {changeCount} {changeCount === 1 ? "diff line" : "diff lines"}
        </span>
      </div>

      {visible.length === 0 ? (
        <div className="diff-empty-note">{emptyLabel}</div>
      ) : (
        <div className="diff-body-code mono" role="region" aria-label={title}>
          {visible.map((line, idx) => (
            <div
              key={`${idx}-${line.kind}`}
              className={`diff-body-line diff-line-${line.kind}`}
              data-line-kind={line.kind}
            >
              <span className="diff-line-gutter" aria-hidden="true">
                {line.kind === "add" ? "+" : line.kind === "remove" ? "-" : " "}
              </span>
              <span className="diff-line-text">{line.text}</span>
            </div>
          ))}
        </div>
      )}
    </section>
  );
}

export function FlowDiffModal({
  open,
  flows,
  initialLeftFlowId,
  initialRightFlowId,
  onClose,
  onDiffFlows,
}: FlowDiffModalProps) {
  const [leftId, setLeftId] = useState<number | null>(initialLeftFlowId);
  const [rightId, setRightId] = useState<number | null>(initialRightFlowId);
  const [flowFilter, setFlowFilter] = useState("");
  const [onlyChanges, setOnlyChanges] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [report, setReport] = useState<FlowDiffReport | null>(null);

  // Sync initial selection ONLY when modal opens or initial IDs change (not on every live traffic tick)
  useEffect(() => {
    if (!open) return;
    const fallbackLeft = initialLeftFlowId ?? flows[0]?.id ?? null;
    const fallbackRight =
      initialRightFlowId ??
      flows.find((f) => f.id !== fallbackLeft)?.id ??
      fallbackLeft;
    setLeftId(fallbackLeft);
    setRightId(fallbackRight);
    setFlowFilter("");
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, initialLeftFlowId, initialRightFlowId]);

  const { cappedMatches, totalMatchCount } = useMemo(() => {
    const needle = flowFilter.trim().toLowerCase();
    if (!needle) {
      return {
        cappedMatches: flows.slice(0, MAX_DIFF_SELECT_OPTIONS),
        totalMatchCount: flows.length,
      };
    }
    const matches: FlowRowSummary[] = [];
    let total = 0;
    for (let i = 0; i < flows.length; i += 1) {
      const f = flows[i];
      if (matchesDiffFlowFilter(f, needle)) {
        total += 1;
        if (matches.length < MAX_DIFF_SELECT_OPTIONS) {
          matches.push(f);
        }
      }
    }
    return { cappedMatches: matches, totalMatchCount: total };
  }, [flows, flowFilter]);

  const leftOptions = useMemo(
    () => buildCappedSelectOptions(flows, cappedMatches, leftId),
    [flows, cappedMatches, leftId],
  );

  const rightOptions = useMemo(
    () => buildCappedSelectOptions(flows, cappedMatches, rightId),
    [flows, cappedMatches, rightId],
  );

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

  useEffect(() => {
    if (!open || leftId === null || rightId === null) {
      setReport(null);
      return;
    }
    let cancelled = false;
    setLoading(true);
    setError(null);
    onDiffFlows(leftId, rightId)
      .then((res) => {
        if (cancelled) return;
        setReport(res);
        setLoading(false);
      })
      .catch((err: unknown) => {
        if (cancelled) return;
        setError(err instanceof Error ? err.message : "Failed to compute flow diff");
        setReport(null);
        setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [open, leftId, rightId, onDiffFlows]);

  const totalDifferences = useMemo(() => {
    if (!report) return 0;
    return (
      countFieldChanges(report.summary_diffs) +
      countFieldChanges(report.query_diffs) +
      countFieldChanges(report.request_header_diffs) +
      countFieldChanges(report.response_header_diffs) +
      countBodyChanges(report.request_body_lines) +
      countBodyChanges(report.response_body_lines)
    );
  }, [report]);

  if (!open) {
    return null;
  }

  const handleSwap = () => {
    setLeftId(rightId);
    setRightId(leftId);
  };

  return (
    <div
      className="modal-backdrop"
      role="presentation"
      onClick={onClose}
      data-testid="flow-diff-backdrop"
    >
      <div
        className="modal-dialog flow-diff-dialog"
        role="dialog"
        aria-modal="true"
        aria-labelledby="flow-diff-title"
        data-testid="flow-diff-modal"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="modal-header">
          <div className="modal-title-group">
            <GitCompareIcon size={17} className="diff-header-icon" />
            <div>
              <h2 id="flow-diff-title" className="modal-title">
                Side-by-Side Traffic Diff
              </h2>
              <p className="modal-subtitle">
                Compare Summary/Status, Query Params, Headers, and Canonical JSON-Sorted Bodies.
              </p>
            </div>
          </div>

          <button
            type="button"
            className="btn-icon-close"
            onClick={onClose}
            aria-label="Close Flow Diff modal"
            data-testid="flow-diff-close-btn"
          >
            <CloseIcon size={12} />
          </button>
        </div>

        <div className="diff-filter-bar">
          <input
            type="search"
            className="text-input mono diff-flow-filter-input"
            value={flowFilter}
            onChange={(e) => setFlowFilter(e.target.value)}
            placeholder="Filter flows by #ID, method, host, path, or status…"
            aria-label="Filter flows for diff"
            data-testid="diff-flow-filter-input"
          />
          {totalMatchCount > MAX_DIFF_SELECT_OPTIONS && (
            <span className="meta-chip mono diff-flow-cap-note" data-testid="diff-flow-cap-note">
              Showing {MAX_DIFF_SELECT_OPTIONS} of {totalMatchCount.toLocaleString()} flows
            </span>
          )}
        </div>

        <div className="diff-picker-bar">
          <div className="diff-picker-group">
            <label htmlFor="diff-left-flow" className="diff-picker-label">
              Left (Base)
            </label>
            <select
              id="diff-left-flow"
              className="select-input mono diff-flow-select"
              value={leftId !== null ? String(leftId) : ""}
              onChange={(e) => setLeftId(e.target.value ? Number(e.target.value) : null)}
              data-testid="diff-left-select"
            >
              {leftOptions.length === 0 && <option value="">No matching flows</option>}
              {leftOptions.map((f) => (
                <option key={f.id} value={String(f.id)}>
                  {formatFlowOption(f)}
                </option>
              ))}
            </select>
          </div>

          <button
            type="button"
            className="btn-xs diff-swap-btn"
            onClick={handleSwap}
            disabled={leftId === null || rightId === null}
            title="Swap Left and Right flows"
            data-testid="diff-swap-btn"
          >
            <ArrowRightLeftIcon size={12} />
            <span>Swap</span>
          </button>

          <div className="diff-picker-group">
            <label htmlFor="diff-right-flow" className="diff-picker-label">
              Right (Target)
            </label>
            <select
              id="diff-right-flow"
              className="select-input mono diff-flow-select"
              value={rightId !== null ? String(rightId) : ""}
              onChange={(e) => setRightId(e.target.value ? Number(e.target.value) : null)}
              data-testid="diff-right-select"
            >
              {rightOptions.length === 0 && <option value="">No matching flows</option>}
              {rightOptions.map((f) => (
                <option key={f.id} value={String(f.id)}>
                  {formatFlowOption(f)}
                </option>
              ))}
            </select>
          </div>

          <label className="diff-only-changes-label">
            <input
              type="checkbox"
              className="toggle-checkbox"
              checked={onlyChanges}
              onChange={(e) => setOnlyChanges(e.target.checked)}
              data-testid="diff-only-changes-toggle"
            />
            <span>Only Changes</span>
          </label>
        </div>

        <div className="modal-body diff-modal-body">
          {error && (
            <div className="alert-banner alert-banner-error" role="alert">
              <AlertTriangleIcon size={14} />
              <span>{error}</span>
            </div>
          )}

          {loading && <div className="diff-loading-note">Computing structural traffic diff…</div>}

          {!loading && !error && !report && (
            <div className="diff-empty-note">
              Select two captured flows above to compare headers, query parameters, and bodies.
            </div>
          )}

          {!loading && report && (
            <>
              <div
                className={`alert-banner ${
                  report.identical ? "alert-banner-success" : "alert-banner-info"
                }`}
                data-testid="diff-status-banner"
              >
                {report.identical ? (
                  <>
                    <CheckIcon size={13} />
                    <span>
                      Flow #{leftId} and Flow #{rightId} are structurally identical.
                    </span>
                  </>
                ) : (
                  <>
                    <GitCompareIcon size={13} />
                    <span>
                      Comparing Flow #{leftId} vs Flow #{rightId} ·{" "}
                      <strong>{totalDifferences}</strong> structural{" "}
                      {totalDifferences === 1 ? "difference" : "differences"} detected.
                    </span>
                  </>
                )}
              </div>

              <DiffFieldsTable
                title="Summary & Status"
                entries={report.summary_diffs}
                onlyChanges={onlyChanges}
                emptyLabel="Summary and status fields match."
                testId="diff-section-summary"
              />

              <DiffFieldsTable
                title="Query Parameters"
                entries={report.query_diffs}
                onlyChanges={onlyChanges}
                emptyLabel="No query parameter differences."
                testId="diff-section-query"
              />

              <DiffFieldsTable
                title="Request Headers"
                entries={report.request_header_diffs}
                onlyChanges={onlyChanges}
                emptyLabel="No request header differences."
                testId="diff-section-req-headers"
              />

              <DiffFieldsTable
                title="Response Headers"
                entries={report.response_header_diffs}
                onlyChanges={onlyChanges}
                emptyLabel="No response header differences."
                testId="diff-section-res-headers"
              />

              <DiffBodySection
                title="Request Body (Canonical JSON-Sorted)"
                lines={report.request_body_lines}
                onlyChanges={onlyChanges}
                emptyLabel="No request body differences."
                testId="diff-section-req-body"
              />

              <DiffBodySection
                title="Response Body (Canonical JSON-Sorted)"
                lines={report.response_body_lines}
                onlyChanges={onlyChanges}
                emptyLabel="No response body differences."
                testId="diff-section-res-body"
              />
            </>
          )}
        </div>
      </div>
    </div>
  );
}
