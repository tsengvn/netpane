export type FlowColumnId =
  | "id"
  | "status"
  | "method"
  | "proto"
  | "host"
  | "path"
  | "type"
  | "size"
  | "time"
  | "client"
  | "started"
  | "port"
  | "rule"
  | "source"
  | "req_size"
  | "res_size";

export interface FlowColumnDefinition {
  id: FlowColumnId;
  label: string;
  track: string;
  defaultVisible: boolean;
  align?: "left" | "right";
}

export const FLOW_COLUMNS: readonly FlowColumnDefinition[] = [
  { id: "id", label: "#", track: "44px", defaultVisible: true },
  { id: "status", label: "Status", track: "66px", defaultVisible: true },
  { id: "method", label: "Method", track: "58px", defaultVisible: true },
  { id: "proto", label: "Proto", track: "72px", defaultVisible: true },
  { id: "host", label: "Host / SNI", track: "minmax(125px, 1.05fr)", defaultVisible: true },
  { id: "path", label: "Path", track: "minmax(220px, 2.2fr)", defaultVisible: true },
  { id: "type", label: "Type", track: "56px", defaultVisible: true },
  { id: "size", label: "Size", track: "64px", defaultVisible: true, align: "right" },
  { id: "time", label: "Time", track: "60px", defaultVisible: true, align: "right" },
  { id: "client", label: "Client IP", track: "110px", defaultVisible: false },
  { id: "started", label: "Start Time", track: "88px", defaultVisible: false },
  { id: "port", label: "Port", track: "56px", defaultVisible: false, align: "right" },
  { id: "rule", label: "Rule", track: "92px", defaultVisible: false },
  { id: "source", label: "Source", track: "82px", defaultVisible: false },
  { id: "req_size", label: "Req Size", track: "70px", defaultVisible: false, align: "right" },
  { id: "res_size", label: "Res Size", track: "70px", defaultVisible: false, align: "right" },
] as const;

export const DEFAULT_VISIBLE_FLOW_COLUMNS: readonly FlowColumnId[] = FLOW_COLUMNS.filter(
  (c) => c.defaultVisible,
).map((c) => c.id);

export const FLOW_COLUMNS_STORAGE_KEY = "netpane.flowTable.visibleColumns";

const VALID_COLUMN_IDS = new Set<string>(FLOW_COLUMNS.map((c) => c.id));
const COLUMN_BY_ID = new Map<FlowColumnId, FlowColumnDefinition>(
  FLOW_COLUMNS.map((c) => [c.id, c]),
);

export function loadVisibleFlowColumns(
  storage?: Pick<Storage, "getItem"> | null,
): FlowColumnId[] {
  try {
    const target = storage ?? (typeof window !== "undefined" ? window.localStorage : null);
    if (!target) return [...DEFAULT_VISIBLE_FLOW_COLUMNS];
    const raw = target.getItem(FLOW_COLUMNS_STORAGE_KEY);
    if (!raw) return [...DEFAULT_VISIBLE_FLOW_COLUMNS];
    const parsed: unknown = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [...DEFAULT_VISIBLE_FLOW_COLUMNS];
    const valid = parsed.filter(
      (id): id is FlowColumnId => typeof id === "string" && VALID_COLUMN_IDS.has(id),
    );
    const uniqueOrdered = FLOW_COLUMNS.filter((c) => valid.includes(c.id)).map((c) => c.id);
    return uniqueOrdered.length > 0 ? uniqueOrdered : [...DEFAULT_VISIBLE_FLOW_COLUMNS];
  } catch {
    return [...DEFAULT_VISIBLE_FLOW_COLUMNS];
  }
}

export function saveVisibleFlowColumns(
  columns: readonly FlowColumnId[],
  storage?: Pick<Storage, "setItem"> | null,
): void {
  try {
    const target = storage ?? (typeof window !== "undefined" ? window.localStorage : null);
    if (!target) return;
    target.setItem(FLOW_COLUMNS_STORAGE_KEY, JSON.stringify(columns));
  } catch {
    // Ignore storage quota or sandbox errors cleanly.
  }
}

export function toggleFlowColumn(
  current: readonly FlowColumnId[],
  columnId: FlowColumnId,
): FlowColumnId[] {
  const has = current.includes(columnId);
  if (has) {
    // Always keep at least one visible column so the table is never blank.
    if (current.length <= 1) {
      return [...current];
    }
    return current.filter((id) => id !== columnId);
  }
  const nextSet = new Set<FlowColumnId>([...current, columnId]);
  return FLOW_COLUMNS.filter((c) => nextSet.has(c.id)).map((c) => c.id);
}

export function getVisibleColumnDefs(
  visibleIds: readonly FlowColumnId[],
): FlowColumnDefinition[] {
  const out: FlowColumnDefinition[] = [];
  for (const id of visibleIds) {
    const def = COLUMN_BY_ID.get(id);
    if (def) out.push(def);
  }
  return out.length > 0 ? out : FLOW_COLUMNS.filter((c) => c.defaultVisible);
}

export function buildFlowGridTemplateColumns(visibleIds: readonly FlowColumnId[]): string {
  const defs = getVisibleColumnDefs(visibleIds);
  const hasFlexible = defs.some((d) => d.track.includes("fr"));
  if (hasFlexible) {
    return defs.map((d) => d.track).join(" ");
  }
  // If user hid both Host and Path, let the last visible column expand cleanly to fill width.
  return defs
    .map((d, idx) => (idx === defs.length - 1 ? `minmax(${d.track}, 1fr)` : d.track))
    .join(" ");
}

export function formatFlowStartTime(startedAtMs: number): string {
  if (!Number.isFinite(startedAtMs) || startedAtMs <= 0) {
    return "—";
  }
  const d = new Date(startedAtMs);
  const hh = String(d.getHours()).padStart(2, "0");
  const mm = String(d.getMinutes()).padStart(2, "0");
  const ss = String(d.getSeconds()).padStart(2, "0");
  const ms = String(d.getMilliseconds()).padStart(3, "0");
  return `${hh}:${mm}:${ss}.${ms}`;
}
