import { useCallback, useDeferredValue, useEffect, useMemo, useRef, useState } from "react";
import { defaultNetpaneClient, type NetpaneClient } from "../api/netpaneClient";
import type {
  BreakpointResolution,
  BreakpointsSnapshot,
  CaCertStatus,
  ClientSummary,
  CodegenTarget,
  ComposeRequestSpec,
  ComposeResponseResult,
  ContentCategory,
  DomainSummary,
  EngineInfo,
  FlowDetail,
  FlowDiffReport,
  FlowFilterQuery,
  FlowRowSummary,
  FlowsDeltaResponse,
  McpServerStatus,
  MobilePortalStatus,
  ProxyStatus,
  RuleEntry,
  RulesSnapshot,
  ScriptConsoleEntry,
  ScriptTestRequest,
  ScriptTestResponse,
  SimulatorSetupPlatform,
  SimulatorStatus,
  SourceFilter,
  StatusGroup,
  StreamFramesResponse,
  SystemProxyStatus,
  TerminalEnvBundle,
  ThrottleProfile,
  UpdateBreakpointSettingsRequest,
} from "../types/netpane";
import { filterFlowsByQueryClientSide } from "../utils/flowFilters";
import { extractClientIp, getFlowDomainHost } from "../utils/httpParsers";

export const PINNED_DOMAINS_STORAGE_KEY = "netpane.pinnedDomains";
export const DEFAULT_POLL_INTERVAL_MS = 100; // 10Hz coalesced delta poll
export const DEFAULT_POLL_LIMIT = 500;
export const DEFAULT_QUERY_DEBOUNCE_MS = 150;
export const DEFAULT_LIVE_QUERY_THROTTLE_MS = 600;
export const MAX_CLIENT_FLOWS = 100_000;
const STATUS_POLL_INTERVAL_MS = 2_500;
const OS_STATUS_POLL_INTERVAL_MS = 15_000;
const DETAIL_PENDING_THROTTLE_MS = 500;

function jsonEqual<T>(a: T, b: T): boolean {
  if (Object.is(a, b)) return true;
  if (a == null || b == null) return false;
  try {
    return JSON.stringify(a) === JSON.stringify(b);
  } catch {
    return false;
  }
}

function stringSetsEqual(a: ReadonlySet<string>, b: ReadonlySet<string>): boolean {
  if (a.size !== b.size) return false;
  for (const item of a) {
    if (!b.has(item)) return false;
  }
  return true;
}

function compareAscii(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

const DEFAULT_ENGINE_INFO: EngineInfo = {
  name: "netpane",
  version: "0.1.0",
  os: "unknown",
  arch: "unknown",
  default_port: 9090,
};

const DEFAULT_PROXY_STATUS: ProxyStatus = {
  status: "starting",
  version: "0.1.0",
  proxy_ipv4: "127.0.0.1:9090",
  proxy_ipv6: "[::1]:9090",
  control_addr: "127.0.0.1:9091",
  flow_count: 0,
  capture_paused: false,
};

interface DomainBucket {
  count: number;
  secureCount: number;
}

/**
 * High-throughput O(1) indexed flow ledger.
 * Merges incoming delta rows in-place by `id` without duplicating rows or
 * causing O(N^2) scans across 50,000+ captured flows.
 */
export class FlowLedger {
  public flows: FlowRowSummary[] = [];
  public readonly idToIndex = new Map<number, number>();
  public nextSeq = 0;
  public totalBytes = 0;
  public revision = 0;
  public readonly maxFlows: number;

  private readonly clientCounts = new Map<string, number>();
  private readonly domainBuckets = new Map<string, DomainBucket>();

  constructor(maxFlows: number = MAX_CLIENT_FLOWS) {
    this.maxFlows = Math.max(1, maxFlows);
  }

  private decrementClient(ip: string): void {
    const next = (this.clientCounts.get(ip) ?? 0) - 1;
    if (next <= 0) {
      this.clientCounts.delete(ip);
    } else {
      this.clientCounts.set(ip, next);
    }
  }

  private incrementClient(ip: string): void {
    this.clientCounts.set(ip, (this.clientCounts.get(ip) ?? 0) + 1);
  }

  private decrementDomain(host: string, wasSecure: boolean): void {
    const bucket = this.domainBuckets.get(host);
    if (!bucket) return;
    bucket.count -= 1;
    if (wasSecure) {
      bucket.secureCount = Math.max(0, bucket.secureCount - 1);
    }
    if (bucket.count <= 0) {
      this.domainBuckets.delete(host);
    }
  }

  private incrementDomain(host: string, isSecure: boolean): void {
    const bucket = this.domainBuckets.get(host);
    if (bucket) {
      bucket.count += 1;
      if (isSecure) {
        bucket.secureCount += 1;
      }
    } else {
      this.domainBuckets.set(host, {
        count: 1,
        secureCount: isSecure ? 1 : 0,
      });
    }
  }

  private static isSecureFlow(row: FlowRowSummary): boolean {
    return row.kind === "connect_tunnel" || row.scheme.toLowerCase() === "https";
  }

  public applyDelta(delta: FlowsDeltaResponse): boolean {
    // External clear detection (e.g. POST /api/v1/flows/clear via CLI/MCP)
    if (delta.total === 0 && this.flows.length > 0) {
      this.clear();
      return true;
    }

    const nextSeq = Math.max(this.nextSeq, delta.next_seq);
    if (delta.flows.length === 0) {
      this.nextSeq = nextSeq;
      return false;
    }

    for (const row of delta.flows) {
      const existingIdx = this.idToIndex.get(row.id);
      const nextBytes = row.req_body_bytes + row.res_body_bytes;
      const nextIp = extractClientIp(row.client_addr);
      const nextDomain = getFlowDomainHost(row);
      const nextSecure = FlowLedger.isSecureFlow(row);

      if (existingIdx !== undefined) {
        const prev = this.flows[existingIdx];
        const prevBytes = prev.req_body_bytes + prev.res_body_bytes;
        const prevIp = extractClientIp(prev.client_addr);
        const prevDomain = getFlowDomainHost(prev);
        const prevSecure = FlowLedger.isSecureFlow(prev);

        this.totalBytes += nextBytes - prevBytes;

        if (prevIp !== nextIp) {
          this.decrementClient(prevIp);
          this.incrementClient(nextIp);
        }

        if (prevDomain !== nextDomain || prevSecure !== nextSecure) {
          this.decrementDomain(prevDomain, prevSecure);
          this.incrementDomain(nextDomain, nextSecure);
        }

        this.flows[existingIdx] = row;
      } else {
        const idx = this.flows.length;
        this.flows.push(row);
        this.idToIndex.set(row.id, idx);
        this.totalBytes += nextBytes;
        this.incrementClient(nextIp);
        this.incrementDomain(nextDomain, nextSecure);
      }
    }

    // Enforce bounded client-side ring cap matching Rust FlowStore (default 100,000).
    // Uses amortized hysteresis compaction for large caps so steady-state 100k traffic
    // stays O(delta) instead of copying 100k elements + rebuilding Map on every tick.
    const slack = this.maxFlows >= 1_000 ? 4_096 : 0;
    if (this.flows.length > this.maxFlows + slack) {
      const excess = this.flows.length - this.maxFlows;
      for (let i = 0; i < excess; i += 1) {
        const evicted = this.flows[i];
        this.totalBytes = Math.max(
          0,
          this.totalBytes - (evicted.req_body_bytes + evicted.res_body_bytes),
        );
        this.decrementClient(extractClientIp(evicted.client_addr));
        this.decrementDomain(getFlowDomainHost(evicted), FlowLedger.isSecureFlow(evicted));
      }
      this.flows = this.flows.slice(excess);
      this.idToIndex.clear();
      for (let i = 0; i < this.flows.length; i += 1) {
        this.idToIndex.set(this.flows[i].id, i);
      }
    }

    this.nextSeq = nextSeq;
    this.revision += 1;
    return true;
  }

  public getById(id: number): FlowRowSummary | undefined {
    const idx = this.idToIndex.get(id);
    return idx !== undefined ? this.flows[idx] : undefined;
  }

  public clear(): void {
    this.flows = [];
    this.idToIndex.clear();
    this.clientCounts.clear();
    this.domainBuckets.clear();
    this.nextSeq = 0;
    this.totalBytes = 0;
    this.revision += 1;
  }

  public getClientSummaries(): ClientSummary[] {
    const list: ClientSummary[] = [];
    this.clientCounts.forEach((count, clientIp) => {
      list.push({ clientIp, count });
    });
    list.sort((a, b) => b.count - a.count || a.clientIp.localeCompare(b.clientIp));
    return list;
  }

  public getDomainSummaries(): DomainSummary[] {
    const list: DomainSummary[] = [];
    this.domainBuckets.forEach((bucket, host) => {
      list.push({
        host,
        count: bucket.count,
        isSecure: bucket.secureCount > 0,
      });
    });
    list.sort((a, b) => b.count - a.count || compareAscii(a.host, b.host));
    return list;
  }
}

export function matchesSearchQuery(flow: FlowRowSummary, normalizedQuery: string): boolean {
  if (!normalizedQuery) {
    return true;
  }
  if (flow.host.toLowerCase().includes(normalizedQuery)) return true;
  if (flow.sni && flow.sni.toLowerCase().includes(normalizedQuery)) return true;
  if (flow.path.toLowerCase().includes(normalizedQuery)) return true;
  if (flow.method.toLowerCase().includes(normalizedQuery)) return true;
  if (flow.status_code !== null && String(flow.status_code).includes(normalizedQuery)) {
    return true;
  }
  if (flow.content_type && flow.content_type.toLowerCase().includes(normalizedQuery)) {
    return true;
  }
  if (flow.kind === "connect_tunnel" && "tunnel".includes(normalizedQuery)) {
    return true;
  }
  if (flow.http_version && flow.http_version.toLowerCase().includes(normalizedQuery)) {
    return true;
  }
  if (flow.passthrough_reason && flow.passthrough_reason.toLowerCase().includes(normalizedQuery)) {
    return true;
  }
  if (flow.matched_rule_action && flow.matched_rule_action.toLowerCase().includes(normalizedQuery)) {
    return true;
  }
  if (flow.matched_rule_id && flow.matched_rule_id.toLowerCase().includes(normalizedQuery)) {
    return true;
  }
  if (flow.source && flow.source.toLowerCase().includes(normalizedQuery)) {
    return true;
  }
  if (flow.state.toLowerCase().includes(normalizedQuery)) {
    return true;
  }
  if (flow.stream_kind && flow.stream_kind.toLowerCase().includes(normalizedQuery)) {
    return true;
  }
  return false;
}

export function filterFlows(
  flows: readonly FlowRowSummary[],
  sourceFilter: SourceFilter,
  pinnedDomains: ReadonlySet<string>,
  searchQuery: string,
): FlowRowSummary[] {
  const normalizedQuery = searchQuery.trim().toLowerCase();

  if (sourceFilter.kind === "all" && !normalizedQuery) {
    return flows as FlowRowSummary[];
  }

  const out: FlowRowSummary[] = [];
  for (let i = 0; i < flows.length; i += 1) {
    const flow = flows[i];

    if (sourceFilter.kind === "pinned") {
      if (!pinnedDomains.has(getFlowDomainHost(flow))) {
        continue;
      }
    } else if (sourceFilter.kind === "client") {
      if (extractClientIp(flow.client_addr) !== sourceFilter.clientIp) {
        continue;
      }
    } else if (sourceFilter.kind === "domain") {
      if (getFlowDomainHost(flow) !== sourceFilter.host) {
        continue;
      }
    }

    if (normalizedQuery && !matchesSearchQuery(flow, normalizedQuery)) {
      continue;
    }

    out.push(flow);
  }
  return out;
}

export function loadPinnedDomains(storage?: Pick<Storage, "getItem"> | null): Set<string> {
  try {
    const target = storage ?? (typeof window !== "undefined" ? window.localStorage : null);
    if (!target) return new Set();
    const raw = target.getItem(PINNED_DOMAINS_STORAGE_KEY);
    if (!raw) return new Set();
    const parsed: unknown = JSON.parse(raw);
    if (!Array.isArray(parsed)) return new Set();
    return new Set(parsed.filter((item): item is string => typeof item === "string"));
  } catch {
    return new Set();
  }
}

export function savePinnedDomains(
  pinned: ReadonlySet<string>,
  storage?: Pick<Storage, "setItem"> | null,
): void {
  try {
    const target = storage ?? (typeof window !== "undefined" ? window.localStorage : null);
    if (!target) return;
    target.setItem(PINNED_DOMAINS_STORAGE_KEY, JSON.stringify(Array.from(pinned)));
  } catch {
    // Ignore quota or storage restriction errors cleanly.
  }
}

export interface UseFlowStoreOptions {
  client?: NetpaneClient;
  pollIntervalMs?: number;
  pollLimit?: number;
  queryDebounceMs?: number;
  liveQueryThrottleMs?: number;
}

export interface FlowStoreState {
  engineInfo: EngineInfo;
  proxyStatus: ProxyStatus;
  connected: boolean;
  ipcMode: "tauri" | "memory";
  totalFlows: number;
  totalBytes: number;
  revision: number;
  allFlows: FlowRowSummary[];
  filteredFlows: FlowRowSummary[];
  clients: ClientSummary[];
  domains: DomainSummary[];
  pinnedDomains: Set<string>;
  pinnedFlowCount: number;
  sourceFilter: SourceFilter;
  searchQuery: string;
  useRegex: boolean;
  searchHeaders: boolean;
  searchBodies: boolean;
  selectedMethods: string[];
  selectedStatusGroups: StatusGroup[];
  selectedContentCategories: ContentCategory[];
  pinnedOnly: boolean;
  mitmOnly: boolean;
  hasActiveFilters: boolean;
  filterQueryLoading: boolean;
  filterQueryError: string | null;
  autoScroll: boolean;
  selectedFlowId: number | null;
  selectedSummary: FlowRowSummary | null;
  selectedDetail: FlowDetail | null;
  detailLoading: boolean;
  detailError: string | null;
  caCertStatus: CaCertStatus | null;
  caCertInstalling: boolean;
  caCertError: string | null;
  rulesSnapshot: RulesSnapshot | null;
  rulesSaving: boolean;
  rulesError: string | null;
  systemProxyStatus: SystemProxyStatus | null;
  systemProxyLoading: boolean;
  systemProxyError: string | null;
  mcpStatus: McpServerStatus | null;
  mcpLoading: boolean;
  mcpError: string | null;
  simulatorStatus: SimulatorStatus | null;
  simulatorLoading: boolean;
  simulatorError: string | null;
  breakpointsSnapshot: BreakpointsSnapshot | null;
  breakpointsSaving: boolean;
  breakpointsError: string | null;
  throttleProfile: ThrottleProfile | null;
  throttleSaving: boolean;
  throttleError: string | null;
  scriptLogs: ScriptConsoleEntry[];
  scriptLogsLoading: boolean;
  mobilePortalStatus: MobilePortalStatus | null;
  mobilePortalLoading: boolean;
  mobilePortalError: string | null;
  terminalEnvBundle: TerminalEnvBundle | null;
  terminalEnvLoading: boolean;
  terminalEnvError: string | null;
  setSourceFilter: (filter: SourceFilter) => void;
  setSearchQuery: (query: string) => void;
  setUseRegex: (enabled: boolean) => void;
  setSearchHeaders: (enabled: boolean) => void;
  setSearchBodies: (enabled: boolean) => void;
  toggleMethodFilter: (method: string) => void;
  toggleStatusGroupFilter: (group: StatusGroup) => void;
  toggleContentCategoryFilter: (category: ContentCategory) => void;
  clearContentCategoryFilters: () => void;
  setPinnedOnly: (enabled: boolean) => void;
  setMitmOnly: (enabled: boolean) => void;
  resetFilters: () => void;
  setAutoScroll: (enabled: boolean) => void;
  togglePinDomain: (host: string) => void;
  selectFlow: (flowId: number | null) => void;
  togglePause: () => Promise<void>;
  clearFlows: () => Promise<void>;
  refreshCaCertStatus: () => Promise<CaCertStatus | null>;
  installCaCert: () => Promise<CaCertStatus | null>;
  exportCaCertPem: () => Promise<string>;
  refreshRulesSnapshot: () => Promise<RulesSnapshot | null>;
  upsertRule: (rule: RuleEntry) => Promise<RulesSnapshot | null>;
  deleteRule: (ruleId: string) => Promise<RulesSnapshot | null>;
  updateSslSettings: (
    sslProxyingEnabled?: boolean,
    honorSystemBypass?: boolean,
  ) => Promise<RulesSnapshot | null>;
  enableSslForHost: (host: string) => Promise<RulesSnapshot | null>;
  bypassSslForHost: (host: string) => Promise<RulesSnapshot | null>;
  blockHost: (host: string) => Promise<RulesSnapshot | null>;
  refreshSystemProxyStatus: () => Promise<SystemProxyStatus | null>;
  setSystemProxy: (enabled: boolean) => Promise<SystemProxyStatus | null>;
  toggleSystemProxy: () => Promise<SystemProxyStatus | null>;
  refreshMcpStatus: () => Promise<McpServerStatus | null>;
  clearMcpMocks: () => Promise<RulesSnapshot | null>;
  refreshSimulatorStatus: () => Promise<SimulatorStatus | null>;
  setupSimulator: (platform: SimulatorSetupPlatform) => Promise<string>;
  sendComposedRequest: (spec: ComposeRequestSpec) => Promise<ComposeResponseResult>;
  refreshBreakpointsSnapshot: () => Promise<BreakpointsSnapshot | null>;
  updateBreakpointSettings: (
    settings: UpdateBreakpointSettingsRequest,
  ) => Promise<BreakpointsSnapshot | null>;
  resolveBreakpoint: (
    breakpointId: string,
    resolution: BreakpointResolution,
  ) => Promise<BreakpointsSnapshot | null>;
  resumeAllBreakpoints: (action: "forward" | "abort") => Promise<BreakpointsSnapshot | null>;
  refreshThrottleProfile: () => Promise<ThrottleProfile | null>;
  setThrottleProfile: (profile: ThrottleProfile) => Promise<ThrottleProfile | null>;
  getStreamFrames: (
    flowId: number,
    sinceSeq?: number,
    limit?: number,
  ) => Promise<StreamFramesResponse>;
  generateFlowCode: (flowId: number, target: CodegenTarget) => Promise<string>;
  diffFlows: (leftFlowId: number, rightFlowId: number) => Promise<FlowDiffReport>;
  testScript: (req: ScriptTestRequest) => Promise<ScriptTestResponse>;
  refreshScriptLogs: () => Promise<ScriptConsoleEntry[]>;
  clearScriptLogs: () => Promise<void>;
  exportHarJson: () => Promise<string>;
  importHarJson: (harJson: string) => Promise<number>;
  exportSessionBase64: () => Promise<string>;
  importSessionBase64: (archiveBase64: string) => Promise<number>;
  refreshMobilePortalStatus: () => Promise<MobilePortalStatus | null>;
  setMobileAllowRemote: (allowRemoteClients: boolean) => Promise<MobilePortalStatus | null>;
  refreshTerminalEnvBundle: () => Promise<TerminalEnvBundle | null>;
}

function slugifyHost(host: string): string {
  return (
    host
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, "-")
      .replace(/^-+|-+$/g, "")
      .slice(0, 32) || "host"
  );
}

export function useFlowStore(options: UseFlowStoreOptions = {}): FlowStoreState {
  const client = options.client ?? defaultNetpaneClient;
  const pollIntervalMs = options.pollIntervalMs ?? DEFAULT_POLL_INTERVAL_MS;
  const pollLimit = options.pollLimit ?? DEFAULT_POLL_LIMIT;
  const queryDebounceMs = options.queryDebounceMs ?? DEFAULT_QUERY_DEBOUNCE_MS;
  const liveQueryThrottleMs = options.liveQueryThrottleMs ?? DEFAULT_LIVE_QUERY_THROTTLE_MS;

  const ledgerRef = useRef<FlowLedger>(new FlowLedger());
  const clearGenRef = useRef(0);
  const pollInFlightRef = useRef(false);
  const lastStatusPollAtRef = useRef<number>(Date.now());
  const lastOsStatusPollAtRef = useRef<number>(Date.now());
  const pinMutationGenRef = useRef(0);
  const queryReqIdRef = useRef(0);
  const queryInFlightRef = useRef(false);
  const lastQueryRunAtRef = useRef(0);
  const liveRefreshTimerRef = useRef<number | null>(null);
  const lastDetailFetchAtRef = useRef(0);
  const lastDetailKeyRef = useRef<string>("");
  const detailThrottleTimerRef = useRef<number | null>(null);

  const [revision, setRevision] = useState(0);
  const [engineInfo, setEngineInfo] = useState<EngineInfo>(DEFAULT_ENGINE_INFO);
  const [proxyStatus, setProxyStatus] = useState<ProxyStatus>(DEFAULT_PROXY_STATUS);
  const [connected, setConnected] = useState(false);

  const [sourceFilter, setSourceFilter] = useState<SourceFilter>({ kind: "all" });
  const [searchQuery, setSearchQuery] = useState("");
  const [useRegex, setUseRegex] = useState(false);
  const [searchHeaders, setSearchHeaders] = useState(false);
  const [searchBodies, setSearchBodies] = useState(false);
  const [selectedMethods, setSelectedMethods] = useState<string[]>([]);
  const [selectedStatusGroups, setSelectedStatusGroups] = useState<StatusGroup[]>([]);
  const [selectedContentCategories, setSelectedContentCategories] = useState<ContentCategory[]>(
    [],
  );
  const [pinnedOnly, setPinnedOnly] = useState(false);
  const [mitmOnly, setMitmOnly] = useState(false);

  const [backendQueryFlows, setBackendQueryFlows] = useState<FlowRowSummary[] | null>(null);
  const [filterQueryLoading, setFilterQueryLoading] = useState(false);
  const [backendQueryError, setBackendQueryError] = useState<string | null>(null);

  const [autoScroll, setAutoScroll] = useState(true);
  const [pinnedDomains, setPinnedDomains] = useState<Set<string>>(() => loadPinnedDomains());
  const pinnedDomainsRef = useRef<Set<string>>(pinnedDomains);
  pinnedDomainsRef.current = pinnedDomains;

  const [selectedFlowId, setSelectedFlowId] = useState<number | null>(null);
  const [selectedDetail, setSelectedDetail] = useState<FlowDetail | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [detailError, setDetailError] = useState<string | null>(null);

  const [caCertStatus, setCaCertStatus] = useState<CaCertStatus | null>(null);
  const [caCertInstalling, setCaCertInstalling] = useState(false);
  const [caCertError, setCaCertError] = useState<string | null>(null);

  const [rulesSnapshot, setRulesSnapshot] = useState<RulesSnapshot | null>(null);
  const rulesSnapshotRef = useRef<RulesSnapshot | null>(null);
  const [rulesSaving, setRulesSaving] = useState(false);
  const [rulesError, setRulesError] = useState<string | null>(null);

  const [systemProxyStatus, setSystemProxyStatus] = useState<SystemProxyStatus | null>(null);
  const systemProxyStatusRef = useRef<SystemProxyStatus | null>(null);
  const [systemProxyLoading, setSystemProxyLoading] = useState(false);
  const [systemProxyError, setSystemProxyError] = useState<string | null>(null);

  const [mcpStatus, setMcpStatus] = useState<McpServerStatus | null>(null);
  const [mcpLoading, setMcpLoading] = useState(false);
  const [mcpError, setMcpError] = useState<string | null>(null);

  const [simulatorStatus, setSimulatorStatus] = useState<SimulatorStatus | null>(null);
  const [simulatorLoading, setSimulatorLoading] = useState(false);
  const [simulatorError, setSimulatorError] = useState<string | null>(null);

  const [breakpointsSnapshot, setBreakpointsSnapshot] = useState<BreakpointsSnapshot | null>(null);
  const breakpointsSnapshotRef = useRef<BreakpointsSnapshot | null>(null);
  const [breakpointsSaving, setBreakpointsSaving] = useState(false);
  const [breakpointsError, setBreakpointsError] = useState<string | null>(null);

  const [throttleProfile, setThrottleProfileState] = useState<ThrottleProfile | null>(null);
  const [throttleSaving, setThrottleSaving] = useState(false);
  const [throttleError, setThrottleError] = useState<string | null>(null);

  const [scriptLogs, setScriptLogs] = useState<ScriptConsoleEntry[]>([]);
  const [scriptLogsLoading, setScriptLogsLoading] = useState(false);
  const [mobilePortalStatus, setMobilePortalStatus] = useState<MobilePortalStatus | null>(null);
  const [mobilePortalLoading, setMobilePortalLoading] = useState(false);
  const [mobilePortalError, setMobilePortalError] = useState<string | null>(null);
  const [terminalEnvBundle, setTerminalEnvBundle] = useState<TerminalEnvBundle | null>(null);
  const [terminalEnvLoading, setTerminalEnvLoading] = useState(false);
  const [terminalEnvError, setTerminalEnvError] = useState<string | null>(null);

  const commitProxyStatus = useCallback((status: ProxyStatus) => {
    setProxyStatus((prev) => (jsonEqual(prev, status) ? prev : status));
  }, []);

  const commitCaCertStatus = useCallback((status: CaCertStatus) => {
    setCaCertStatus((prev) => (jsonEqual(prev, status) ? prev : status));
  }, []);

  const commitMcpStatus = useCallback((status: McpServerStatus) => {
    setMcpStatus((prev) => (jsonEqual(prev, status) ? prev : status));
  }, []);

  const commitThrottleProfile = useCallback((profile: ThrottleProfile) => {
    setThrottleProfileState((prev) => (jsonEqual(prev, profile) ? prev : profile));
  }, []);

  const commitBreakpointsSnapshot = useCallback((snapshot: BreakpointsSnapshot) => {
    if (jsonEqual(breakpointsSnapshotRef.current, snapshot)) return;
    breakpointsSnapshotRef.current = snapshot;
    setBreakpointsSnapshot(snapshot);
  }, []);

  const commitRulesSnapshot = useCallback((snapshot: RulesSnapshot) => {
    if (jsonEqual(rulesSnapshotRef.current, snapshot)) return;
    rulesSnapshotRef.current = snapshot;
    setRulesSnapshot(snapshot);
  }, []);

  const commitSystemProxyStatus = useCallback((status: SystemProxyStatus) => {
    if (jsonEqual(systemProxyStatusRef.current, status)) return;
    systemProxyStatusRef.current = status;
    setSystemProxyStatus(status);
  }, []);

  const commitPinnedHosts = useCallback((hosts: readonly string[]) => {
    const next = new Set(hosts.map((h) => h.trim()).filter(Boolean));
    if (stringSetsEqual(pinnedDomainsRef.current, next)) {
      return;
    }
    pinnedDomainsRef.current = next;
    savePinnedDomains(next);
    setPinnedDomains(next);
  }, []);

  // Initial engine, status, CA cert, SSL rules, pins, and system proxy fetch
  useEffect(() => {
    let active = true;
    const pinGenAtStart = pinMutationGenRef.current;

    Promise.all([
      client.getEngineInfo().catch(() => null),
      client.getProxyStatus().catch(() => null),
      client.getCaCertStatus().catch(() => null),
      client.getRulesSnapshot().catch(() => null),
      client.getPins().catch(() => null),
      client.getSystemProxyStatus().catch(() => null),
      client.getMcpStatus().catch(() => null),
      client.getBreakpointsSnapshot().catch(() => null),
      client.getThrottleProfile().catch(() => null),
      client.getMobilePortalStatus().catch(() => null),
    ]).then(([info, status, certStatus, rules, pins, sysProxy, mcp, bpSnapshot, throttle, mobilePortal]) => {
      if (!active) return;
      if (info) {
        setEngineInfo(info);
      }
      if (status) {
        commitProxyStatus(status);
        setConnected(true);
      }
      if (certStatus) {
        commitCaCertStatus(certStatus);
      }
      if (rules) {
        commitRulesSnapshot(rules);
      }
      if (pins && pinGenAtStart === pinMutationGenRef.current) {
        commitPinnedHosts(pins.pinned_hosts);
      }
      if (sysProxy) {
        commitSystemProxyStatus(sysProxy);
      }
      if (mcp) {
        commitMcpStatus(mcp);
      }
      if (bpSnapshot) {
        commitBreakpointsSnapshot(bpSnapshot);
      }
      if (throttle) {
        commitThrottleProfile(throttle);
      }
      if (mobilePortal) {
        setMobilePortalStatus(mobilePortal);
      }
      const now = Date.now();
      lastStatusPollAtRef.current = now;
      lastOsStatusPollAtRef.current = now;
    });

    return () => {
      active = false;
    };
  }, [
    client,
    commitProxyStatus,
    commitCaCertStatus,
    commitMcpStatus,
    commitThrottleProfile,
    commitRulesSnapshot,
    commitPinnedHosts,
    commitSystemProxyStatus,
    commitBreakpointsSnapshot,
  ]);

  // Coalesced delta polling loop with strict in-flight guard, visibility backoff,
  // structural equality guards (0 re-renders when idle), and slow off-hot-path OS polling.
  useEffect(() => {
    let active = true;

    const tick = async () => {
      if (!active || pollInFlightRef.current) {
        return;
      }
      if (typeof document !== "undefined" && document.hidden) {
        return;
      }

      pollInFlightRef.current = true;
      const genAtStart = clearGenRef.current;

      try {
        const delta = await client.pollFlowsDelta(ledgerRef.current.nextSeq, pollLimit);
        if (!active || genAtStart !== clearGenRef.current) {
          return;
        }

        const changed = ledgerRef.current.applyDelta(delta);
        setConnected((prev) => (prev ? prev : true));
        if (changed) {
          setRevision(ledgerRef.current.revision);
          if (delta.total === 0) {
            setSelectedFlowId(null);
            setSelectedDetail(null);
            setDetailError(null);
          }

          // Immediately refresh breakpoints whenever any flow enters/leaves paused state
          const hasPausedDelta = delta.flows.some((f) => f.state === "paused");
          const hadPaused = (breakpointsSnapshotRef.current?.paused.length ?? 0) > 0;
          if (hasPausedDelta || hadPaused) {
            const bpNow = await client.getBreakpointsSnapshot().catch(() => null);
            if (active && bpNow && genAtStart === clearGenRef.current) {
              commitBreakpointsSnapshot(bpNow);
            }
          }
        }

        const now = Date.now();

        // Lightweight non-OS status refresh (~every 2.5s), guarded by deep equality so idle ticks cause 0 re-renders
        if (now - lastStatusPollAtRef.current >= STATUS_POLL_INTERVAL_MS) {
          lastStatusPollAtRef.current = now;
          const pinGenAtTick = pinMutationGenRef.current;
          const [status, rules, pins, mcp, bpSnapshot, throttle] = await Promise.all([
            client.getProxyStatus().catch(() => null),
            client.getRulesSnapshot().catch(() => null),
            client.getPins().catch(() => null),
            client.getMcpStatus().catch(() => null),
            client.getBreakpointsSnapshot().catch(() => null),
            client.getThrottleProfile().catch(() => null),
          ]);
          if (active && genAtStart === clearGenRef.current) {
            if (status) {
              commitProxyStatus(status);
            }
            if (rules) {
              commitRulesSnapshot(rules);
            }
            if (pins && pinGenAtTick === pinMutationGenRef.current) {
              commitPinnedHosts(pins.pinned_hosts);
            }
            if (mcp) {
              commitMcpStatus(mcp);
            }
            if (bpSnapshot) {
              commitBreakpointsSnapshot(bpSnapshot);
            }
            if (throttle) {
              commitThrottleProfile(throttle);
            }
          }
        }

        // Slow off-hot-path OS status refresh (~every 15s) to detect external system proxy / CA changes
        if (now - lastOsStatusPollAtRef.current >= OS_STATUS_POLL_INTERVAL_MS) {
          lastOsStatusPollAtRef.current = now;
          const [certStatus, sysProxy] = await Promise.all([
            client.getCaCertStatus().catch(() => null),
            client.getSystemProxyStatus().catch(() => null),
          ]);
          if (active && genAtStart === clearGenRef.current) {
            if (certStatus) {
              commitCaCertStatus(certStatus);
            }
            if (sysProxy) {
              commitSystemProxyStatus(sysProxy);
            }
          }
        }
      } catch {
        if (active) {
          setConnected((prev) => (prev ? false : prev));
        }
      } finally {
        pollInFlightRef.current = false;
      }
    };

    void tick();
    const timer = window.setInterval(() => {
      void tick();
    }, pollIntervalMs);

    const onVisibilityChange = () => {
      if (typeof document !== "undefined" && !document.hidden) {
        void tick();
      }
    };
    if (typeof document !== "undefined") {
      document.addEventListener("visibilitychange", onVisibilityChange);
    }

    return () => {
      active = false;
      window.clearInterval(timer);
      if (typeof document !== "undefined") {
        document.removeEventListener("visibilitychange", onVisibilityChange);
      }
    };
  }, [
    client,
    pollIntervalMs,
    pollLimit,
    commitProxyStatus,
    commitCaCertStatus,
    commitMcpStatus,
    commitThrottleProfile,
    commitRulesSnapshot,
    commitPinnedHosts,
    commitSystemProxyStatus,
    commitBreakpointsSnapshot,
  ]);

  const selectedSummary = useMemo(() => {
    if (selectedFlowId === null) {
      return null;
    }
    return ledgerRef.current.getById(selectedFlowId) ?? null;
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [selectedFlowId, revision]);

  const selectedSummaryState = selectedSummary?.state ?? null;
  const selectedSummaryBytes =
    (selectedSummary?.req_body_bytes ?? 0) + (selectedSummary?.res_body_bytes ?? 0);

  // Lazily load FlowDetail when selection changes or selected flow completes/updates.
  // Throttles byte-only refreshes while `pending` so live streams/downloads never fire 10–30 IPCs/sec.
  useEffect(() => {
    if (detailThrottleTimerRef.current !== null) {
      window.clearTimeout(detailThrottleTimerRef.current);
      detailThrottleTimerRef.current = null;
    }

    if (selectedFlowId === null) {
      lastDetailKeyRef.current = "";
      setSelectedDetail(null);
      setDetailLoading(false);
      setDetailError(null);
      return;
    }

    let cancelled = false;
    const identityKey = `${selectedFlowId}:${selectedSummaryState ?? ""}`;
    const isByteOnlyUpdate =
      identityKey === lastDetailKeyRef.current && selectedSummaryState === "pending";

    const runFetch = () => {
      lastDetailKeyRef.current = identityKey;
      lastDetailFetchAtRef.current = Date.now();
      if (!isByteOnlyUpdate) {
        setDetailLoading(true);
      }
      setDetailError(null);

      client
        .getFlowDetail(selectedFlowId)
        .then((detail) => {
          if (cancelled) return;
          setSelectedDetail(detail);
          setDetailLoading(false);
        })
        .catch((err: unknown) => {
          if (cancelled) return;
          setDetailError(err instanceof Error ? err.message : "Failed to load flow details");
          setDetailLoading(false);
        });
    };

    if (isByteOnlyUpdate) {
      const elapsed = Date.now() - lastDetailFetchAtRef.current;
      const waitMs = Math.max(0, DETAIL_PENDING_THROTTLE_MS - elapsed);
      if (waitMs > 0) {
        detailThrottleTimerRef.current = window.setTimeout(() => {
          detailThrottleTimerRef.current = null;
          if (!cancelled) runFetch();
        }, waitMs);
      } else {
        runFetch();
      }
    } else {
      runFetch();
    }

    return () => {
      cancelled = true;
      if (detailThrottleTimerRef.current !== null) {
        window.clearTimeout(detailThrottleTimerRef.current);
        detailThrottleTimerRef.current = null;
      }
    };
  }, [client, selectedFlowId, selectedSummaryState, selectedSummaryBytes]);

  const togglePinDomain = useCallback(
    (host: string) => {
      const normalized = host.trim();
      if (!normalized) return;

      const mutationGen = ++pinMutationGenRef.current;
      const shouldPin = !pinnedDomainsRef.current.has(normalized);

      // Optimistic local update for 0ms visual feedback
      const optimistic = new Set(pinnedDomainsRef.current);
      if (shouldPin) {
        optimistic.add(normalized);
      } else {
        optimistic.delete(normalized);
      }
      pinnedDomainsRef.current = optimistic;
      savePinnedDomains(optimistic);
      setPinnedDomains(optimistic);

      // Sync with backend pin store
      void client
        .togglePin(normalized, shouldPin)
        .then((snapshot) => {
          if (mutationGen === pinMutationGenRef.current) {
            commitPinnedHosts(snapshot.pinned_hosts);
          }
        })
        .catch(() => {
          // Keep optimistic local pin state if backend is transiently unavailable
        });
    },
    [client, commitPinnedHosts],
  );

  const togglePause = useCallback(async () => {
    const nextPaused = !proxyStatus.capture_paused;
    try {
      const updated = await client.setCapturePaused(nextPaused);
      setProxyStatus(updated);
    } catch {
      // Keep UI responsive even if backend is transiently unavailable
    }
  }, [client, proxyStatus.capture_paused]);

  const clearFlows = useCallback(async () => {
    clearGenRef.current += 1;
    queryReqIdRef.current += 1;
    ledgerRef.current.clear();
    setRevision(ledgerRef.current.revision);
    setBackendQueryFlows(null);
    setBackendQueryError(null);
    setFilterQueryLoading(false);
    setSelectedFlowId(null);
    setSelectedDetail(null);
    setDetailError(null);

    try {
      await client.clearFlows();
      const status = await client.getProxyStatus().catch(() => null);
      if (status) {
        setProxyStatus(status);
      }
    } catch {
      // Ledger is already cleared locally
    }
  }, [client]);

  const selectFlow = useCallback((flowId: number | null) => {
    setSelectedFlowId(flowId);
  }, []);

  const refreshCaCertStatus = useCallback(async (): Promise<CaCertStatus | null> => {
    try {
      const next = await client.getCaCertStatus();
      setCaCertStatus(next);
      setCaCertError(null);
      return next;
    } catch (err: unknown) {
      setCaCertError(err instanceof Error ? err.message : "Failed to inspect Root CA status");
      return null;
    }
  }, [client]);

  const installCaCert = useCallback(async (): Promise<CaCertStatus | null> => {
    setCaCertInstalling(true);
    setCaCertError(null);
    try {
      const next = await client.installCaCert();
      setCaCertStatus(next);
      return next;
    } catch (err: unknown) {
      setCaCertError(err instanceof Error ? err.message : "Failed to install Root CA certificate");
      return null;
    } finally {
      setCaCertInstalling(false);
    }
  }, [client]);

  const exportCaCertPem = useCallback(async (): Promise<string> => {
    setCaCertError(null);
    try {
      return await client.exportCaCertPem();
    } catch (err: unknown) {
      const message = err instanceof Error ? err.message : "Failed to export Root CA PEM";
      setCaCertError(message);
      throw err;
    }
  }, [client]);

  const refreshRulesSnapshot = useCallback(async (): Promise<RulesSnapshot | null> => {
    try {
      const next = await client.getRulesSnapshot();
      commitRulesSnapshot(next);
      setRulesError(null);
      return next;
    } catch (err: unknown) {
      setRulesError(err instanceof Error ? err.message : "Failed to load SSL rules");
      return null;
    }
  }, [client, commitRulesSnapshot]);

  const upsertRule = useCallback(
    async (rule: RuleEntry): Promise<RulesSnapshot | null> => {
      setRulesSaving(true);
      setRulesError(null);
      try {
        const next = await client.upsertRule(rule);
        commitRulesSnapshot(next);
        return next;
      } catch (err: unknown) {
        setRulesError(err instanceof Error ? err.message : "Failed to save SSL rule");
        return null;
      } finally {
        setRulesSaving(false);
      }
    },
    [client, commitRulesSnapshot],
  );

  const deleteRule = useCallback(
    async (ruleId: string): Promise<RulesSnapshot | null> => {
      setRulesSaving(true);
      setRulesError(null);
      try {
        const next = await client.deleteRule(ruleId);
        commitRulesSnapshot(next);
        return next;
      } catch (err: unknown) {
        setRulesError(err instanceof Error ? err.message : "Failed to delete SSL rule");
        return null;
      } finally {
        setRulesSaving(false);
      }
    },
    [client, commitRulesSnapshot],
  );

  const updateSslSettings = useCallback(
    async (
      sslProxyingEnabled?: boolean,
      honorSystemBypass?: boolean,
    ): Promise<RulesSnapshot | null> => {
      setRulesSaving(true);
      setRulesError(null);
      try {
        const next = await client.updateSslSettings(sslProxyingEnabled, honorSystemBypass);
        commitRulesSnapshot(next);
        return next;
      } catch (err: unknown) {
        setRulesError(err instanceof Error ? err.message : "Failed to update SSL settings");
        return null;
      } finally {
        setRulesSaving(false);
      }
    },
    [client, commitRulesSnapshot],
  );

  const enableSslForHost = useCallback(
    async (host: string): Promise<RulesSnapshot | null> => {
      const trimmed = host.trim();
      if (!trimmed) return null;
      const existing = rulesSnapshotRef.current?.rules.find(
        (r) =>
          r.action.kind === "ssl_include" &&
          (r.match_spec.host_glob ?? "").toLowerCase() === trimmed.toLowerCase(),
      );
      const rule: RuleEntry = existing
        ? { ...existing, enabled: true }
        : {
            id: `user-ssl-include-${slugifyHost(trimmed)}-${Date.now().toString(36)}`,
            name: `Decrypt ${trimmed}`,
            enabled: true,
            source: "user",
            priority: 100,
            match_spec: {
              host_glob: trimmed,
              path_glob: null,
              method: null,
            },
            action: { kind: "ssl_include" },
          };
      return upsertRule(rule);
    },
    [upsertRule],
  );

  const bypassSslForHost = useCallback(
    async (host: string): Promise<RulesSnapshot | null> => {
      const trimmed = host.trim();
      if (!trimmed) return null;
      const existing = rulesSnapshotRef.current?.rules.find(
        (r) =>
          r.action.kind === "ssl_exclude" &&
          (r.match_spec.host_glob ?? "").toLowerCase() === trimmed.toLowerCase(),
      );
      const rule: RuleEntry = existing
        ? { ...existing, enabled: true }
        : {
            id: `user-ssl-exclude-${slugifyHost(trimmed)}-${Date.now().toString(36)}`,
            name: `Bypass ${trimmed}`,
            enabled: true,
            source: "user",
            priority: 200,
            match_spec: {
              host_glob: trimmed,
              path_glob: null,
              method: null,
            },
            action: { kind: "ssl_exclude" },
          };
      return upsertRule(rule);
    },
    [upsertRule],
  );

  const blockHost = useCallback(
    async (host: string): Promise<RulesSnapshot | null> => {
      const trimmed = host.trim();
      if (!trimmed) return null;
      const existing = rulesSnapshotRef.current?.rules.find(
        (r) =>
          r.action.kind === "block" &&
          !r.match_spec.path_glob &&
          !r.match_spec.method &&
          (r.match_spec.host_glob ?? "").toLowerCase() === trimmed.toLowerCase(),
      );
      const rule: RuleEntry = existing
        ? { ...existing, enabled: true, action: { kind: "block", mode: "status403" } }
        : {
            id: `user-block-${slugifyHost(trimmed)}-${Date.now().toString(36)}`,
            name: `Block ${trimmed}`,
            enabled: true,
            source: "user",
            priority: 150,
            match_spec: {
              host_glob: trimmed,
              path_glob: null,
              method: null,
            },
            action: { kind: "block", mode: "status403" },
          };
      return upsertRule(rule);
    },
    [upsertRule],
  );

  const refreshSystemProxyStatus = useCallback(async (): Promise<SystemProxyStatus | null> => {
    try {
      const next = await client.getSystemProxyStatus();
      commitSystemProxyStatus(next);
      setSystemProxyError(null);
      return next;
    } catch (err: unknown) {
      setSystemProxyError(
        err instanceof Error ? err.message : "Failed to query system proxy status",
      );
      return null;
    }
  }, [client, commitSystemProxyStatus]);

  const setSystemProxy = useCallback(
    async (enabled: boolean): Promise<SystemProxyStatus | null> => {
      setSystemProxyLoading(true);
      setSystemProxyError(null);
      try {
        const next = await client.setSystemProxy(enabled);
        commitSystemProxyStatus(next);
        return next;
      } catch (err: unknown) {
        setSystemProxyError(
          err instanceof Error ? err.message : "Failed to update OS system proxy",
        );
        return null;
      } finally {
        setSystemProxyLoading(false);
      }
    },
    [client, commitSystemProxyStatus],
  );

  const toggleSystemProxy = useCallback(async (): Promise<SystemProxyStatus | null> => {
    const currentlyEnabled = systemProxyStatusRef.current?.enabled === true;
    return setSystemProxy(!currentlyEnabled);
  }, [setSystemProxy]);

  const refreshMcpStatus = useCallback(async (): Promise<McpServerStatus | null> => {
    setMcpLoading(true);
    try {
      const next = await client.getMcpStatus();
      setMcpStatus(next);
      setMcpError(null);
      return next;
    } catch (err: unknown) {
      setMcpError(err instanceof Error ? err.message : "Failed to load Local MCP status");
      return null;
    } finally {
      setMcpLoading(false);
    }
  }, [client]);

  const clearMcpMocks = useCallback(async (): Promise<RulesSnapshot | null> => {
    setRulesSaving(true);
    setMcpError(null);
    setRulesError(null);
    try {
      const nextRules = await client.clearMcpMocks();
      commitRulesSnapshot(nextRules);
      const nextMcp = await client.getMcpStatus().catch(() => null);
      if (nextMcp) {
        setMcpStatus(nextMcp);
      } else {
        setMcpStatus((prev) => (prev ? { ...prev, active_mcp_mock_count: 0 } : prev));
      }
      return nextRules;
    } catch (err: unknown) {
      const message = err instanceof Error ? err.message : "Failed to clear MCP mocks";
      setMcpError(message);
      setRulesError(message);
      return null;
    } finally {
      setRulesSaving(false);
    }
  }, [client, commitRulesSnapshot]);

  const refreshSimulatorStatus = useCallback(async (): Promise<SimulatorStatus | null> => {
    setSimulatorLoading(true);
    try {
      const next = await client.getSimulatorStatus();
      setSimulatorStatus(next);
      setSimulatorError(null);
      return next;
    } catch (err: unknown) {
      setSimulatorError(
        err instanceof Error ? err.message : "Failed to detect iOS/Android simulators",
      );
      return null;
    } finally {
      setSimulatorLoading(false);
    }
  }, [client]);

  const setupSimulator = useCallback(
    async (platform: SimulatorSetupPlatform): Promise<string> => {
      setSimulatorLoading(true);
      setSimulatorError(null);
      try {
        const message = await client.setupSimulator(platform);
        const refreshed = await client.getSimulatorStatus().catch(() => null);
        if (refreshed) {
          setSimulatorStatus(refreshed);
        }
        return message;
      } catch (err: unknown) {
        const message =
          err instanceof Error ? err.message : `Failed to run simulator setup (${platform})`;
        setSimulatorError(message);
        throw err;
      } finally {
        setSimulatorLoading(false);
      }
    },
    [client],
  );

  const sendComposedRequest = useCallback(
    async (spec: ComposeRequestSpec): Promise<ComposeResponseResult> => {
      const result = await client.sendComposedRequest(spec);
      // Immediately pull latest flows delta so "Jump to Recorded Flow #ID" works with zero lag
      const genAtStart = clearGenRef.current;
      try {
        const delta = await client.pollFlowsDelta(ledgerRef.current.nextSeq, pollLimit);
        if (genAtStart === clearGenRef.current && ledgerRef.current.applyDelta(delta)) {
          setRevision(ledgerRef.current.revision);
        }
      } catch {
        // Periodic poll will sync if this opportunistic delta fails
      }
      return result;
    },
    [client, pollLimit],
  );

  const refreshBreakpointsSnapshot = useCallback(async (): Promise<BreakpointsSnapshot | null> => {
    try {
      const next = await client.getBreakpointsSnapshot();
      commitBreakpointsSnapshot(next);
      setBreakpointsError(null);
      return next;
    } catch (err: unknown) {
      setBreakpointsError(
        err instanceof Error ? err.message : "Failed to load breakpoints snapshot",
      );
      return null;
    }
  }, [client, commitBreakpointsSnapshot]);

  const updateBreakpointSettings = useCallback(
    async (
      settings: UpdateBreakpointSettingsRequest,
    ): Promise<BreakpointsSnapshot | null> => {
      setBreakpointsSaving(true);
      setBreakpointsError(null);
      try {
        const next = await client.updateBreakpointSettings(settings);
        commitBreakpointsSnapshot(next);
        return next;
      } catch (err: unknown) {
        setBreakpointsError(
          err instanceof Error ? err.message : "Failed to update breakpoint settings",
        );
        return null;
      } finally {
        setBreakpointsSaving(false);
      }
    },
    [client, commitBreakpointsSnapshot],
  );

  const resolveBreakpoint = useCallback(
    async (
      breakpointId: string,
      resolution: BreakpointResolution,
    ): Promise<BreakpointsSnapshot | null> => {
      setBreakpointsSaving(true);
      setBreakpointsError(null);
      const genAtStart = clearGenRef.current;
      try {
        const next = await client.resolveBreakpoint(breakpointId, resolution);
        commitBreakpointsSnapshot(next);
        try {
          const delta = await client.pollFlowsDelta(ledgerRef.current.nextSeq, pollLimit);
          if (genAtStart === clearGenRef.current && ledgerRef.current.applyDelta(delta)) {
            setRevision(ledgerRef.current.revision);
          }
        } catch {
          // Periodic poll will sync if opportunistic delta fails
        }
        return next;
      } catch (err: unknown) {
        setBreakpointsError(
          err instanceof Error ? err.message : "Failed to resolve paused breakpoint",
        );
        return null;
      } finally {
        setBreakpointsSaving(false);
      }
    },
    [client, commitBreakpointsSnapshot, pollLimit],
  );

  const resumeAllBreakpoints = useCallback(
    async (action: "forward" | "abort"): Promise<BreakpointsSnapshot | null> => {
      setBreakpointsSaving(true);
      setBreakpointsError(null);
      const genAtStart = clearGenRef.current;
      try {
        const next = await client.resumeAllBreakpoints(action);
        commitBreakpointsSnapshot(next);
        try {
          const delta = await client.pollFlowsDelta(ledgerRef.current.nextSeq, pollLimit);
          if (genAtStart === clearGenRef.current && ledgerRef.current.applyDelta(delta)) {
            setRevision(ledgerRef.current.revision);
          }
        } catch {
          // Periodic poll will sync if opportunistic delta fails
        }
        return next;
      } catch (err: unknown) {
        setBreakpointsError(
          err instanceof Error ? err.message : "Failed to flush paused breakpoints",
        );
        return null;
      } finally {
        setBreakpointsSaving(false);
      }
    },
    [client, commitBreakpointsSnapshot, pollLimit],
  );

  const refreshThrottleProfile = useCallback(async (): Promise<ThrottleProfile | null> => {
    try {
      const next = await client.getThrottleProfile();
      setThrottleProfileState(next);
      setThrottleError(null);
      return next;
    } catch (err: unknown) {
      setThrottleError(
        err instanceof Error ? err.message : "Failed to load network throttle profile",
      );
      return null;
    }
  }, [client]);

  const setThrottleProfile = useCallback(
    async (profile: ThrottleProfile): Promise<ThrottleProfile | null> => {
      setThrottleSaving(true);
      setThrottleError(null);
      try {
        const next = await client.setThrottleProfile(profile);
        setThrottleProfileState(next);
        return next;
      } catch (err: unknown) {
        setThrottleError(
          err instanceof Error ? err.message : "Failed to apply network throttle profile",
        );
        return null;
      } finally {
        setThrottleSaving(false);
      }
    },
    [client],
  );

  const getStreamFrames = useCallback(
    (flowId: number, sinceSeq?: number, limit?: number): Promise<StreamFramesResponse> => {
      return client.getStreamFrames(flowId, sinceSeq, limit);
    },
    [client],
  );

  const generateFlowCode = useCallback(
    (flowId: number, target: CodegenTarget): Promise<string> => {
      return client.generateFlowCode(flowId, target);
    },
    [client],
  );

  const diffFlows = useCallback(
    (leftFlowId: number, rightFlowId: number): Promise<FlowDiffReport> => {
      return client.diffFlows(leftFlowId, rightFlowId);
    },
    [client],
  );

  const refreshScriptLogs = useCallback(async (): Promise<ScriptConsoleEntry[]> => {
    setScriptLogsLoading(true);
    try {
      const next = await client.getScriptLogs();
      setScriptLogs(next);
      return next;
    } catch {
      return [];
    } finally {
      setScriptLogsLoading(false);
    }
  }, [client]);

  const testScript = useCallback(
    async (req: ScriptTestRequest): Promise<ScriptTestResponse> => {
      const res = await client.testScript(req);
      const latestLogs = await client.getScriptLogs().catch(() => null);
      if (latestLogs) {
        setScriptLogs(latestLogs);
      } else if (res.logs.length > 0) {
        setScriptLogs((prev) => [...prev, ...res.logs]);
      }
      return res;
    },
    [client],
  );

  const clearScriptLogs = useCallback(async (): Promise<void> => {
    await client.clearScriptLogs();
    setScriptLogs([]);
  }, [client]);

  const exportHarJson = useCallback((): Promise<string> => {
    return client.exportHarJson();
  }, [client]);

  const importHarJson = useCallback(
    async (harJson: string): Promise<number> => {
      const count = await client.importHarJson(harJson);
      const genAtStart = clearGenRef.current;
      try {
        const [delta, status] = await Promise.all([
          client.pollFlowsDelta(ledgerRef.current.nextSeq, Math.max(pollLimit, count + 50)),
          client.getProxyStatus().catch(() => null),
        ]);
        if (genAtStart === clearGenRef.current && ledgerRef.current.applyDelta(delta)) {
          setRevision(ledgerRef.current.revision);
        }
        if (status) {
          setProxyStatus(status);
        }
      } catch {
        // Periodic poll will sync
      }
      return count;
    },
    [client, pollLimit],
  );

  const exportSessionBase64 = useCallback((): Promise<string> => {
    return client.exportSessionBase64();
  }, [client]);

  const importSessionBase64 = useCallback(
    async (archiveBase64: string): Promise<number> => {
      const count = await client.importSessionBase64(archiveBase64);
      const genAtStart = clearGenRef.current;
      try {
        const [delta, status, rules, pins] = await Promise.all([
          client.pollFlowsDelta(ledgerRef.current.nextSeq, Math.max(pollLimit, count + 50)),
          client.getProxyStatus().catch(() => null),
          client.getRulesSnapshot().catch(() => null),
          client.getPins().catch(() => null),
        ]);
        if (genAtStart === clearGenRef.current && ledgerRef.current.applyDelta(delta)) {
          setRevision(ledgerRef.current.revision);
        }
        if (status) {
          setProxyStatus(status);
        }
        if (rules) {
          commitRulesSnapshot(rules);
        }
        if (pins) {
          commitPinnedHosts(pins.pinned_hosts);
        }
      } catch {
        // Periodic poll will sync
      }
      return count;
    },
    [client, pollLimit, commitRulesSnapshot, commitPinnedHosts],
  );

  const refreshMobilePortalStatus = useCallback(async (): Promise<MobilePortalStatus | null> => {
    setMobilePortalLoading(true);
    try {
      const next = await client.getMobilePortalStatus();
      setMobilePortalStatus(next);
      setMobilePortalError(null);
      return next;
    } catch (err: unknown) {
      setMobilePortalError(
        err instanceof Error ? err.message : "Failed to load mobile portal status",
      );
      return null;
    } finally {
      setMobilePortalLoading(false);
    }
  }, [client]);

  const setMobileAllowRemote = useCallback(
    async (allowRemoteClients: boolean): Promise<MobilePortalStatus | null> => {
      setMobilePortalLoading(true);
      setMobilePortalError(null);
      try {
        const next = await client.setMobileAllowRemote(allowRemoteClients);
        setMobilePortalStatus(next);
        return next;
      } catch (err: unknown) {
        setMobilePortalError(
          err instanceof Error ? err.message : "Failed to toggle LAN mobile access",
        );
        return null;
      } finally {
        setMobilePortalLoading(false);
      }
    },
    [client],
  );

  const refreshTerminalEnvBundle = useCallback(async (): Promise<TerminalEnvBundle | null> => {
    setTerminalEnvLoading(true);
    try {
      const next = await client.getTerminalEnvBundle();
      setTerminalEnvBundle(next);
      setTerminalEnvError(null);
      return next;
    } catch (err: unknown) {
      setTerminalEnvError(
        err instanceof Error ? err.message : "Failed to load terminal environment snippets",
      );
      return null;
    } finally {
      setTerminalEnvLoading(false);
    }
  }, [client]);

  const toggleMethodFilter = useCallback((method: string) => {
    const upper = method.toUpperCase();
    setSelectedMethods((prev) =>
      prev.includes(upper) ? prev.filter((m) => m !== upper) : [...prev, upper],
    );
  }, []);

  const toggleStatusGroupFilter = useCallback((group: StatusGroup) => {
    setSelectedStatusGroups((prev) =>
      prev.includes(group) ? prev.filter((g) => g !== group) : [...prev, group],
    );
  }, []);

  const toggleContentCategoryFilter = useCallback((category: ContentCategory) => {
    setSelectedContentCategories((prev) =>
      prev.includes(category) ? prev.filter((c) => c !== category) : [...prev, category],
    );
  }, []);

  const clearContentCategoryFilters = useCallback(() => {
    setSelectedContentCategories([]);
  }, []);

  const resetFilters = useCallback(() => {
    setSearchQuery("");
    setUseRegex(false);
    setSearchHeaders(false);
    setSearchBodies(false);
    setSelectedMethods([]);
    setSelectedStatusGroups([]);
    setSelectedContentCategories([]);
    setPinnedOnly(false);
    setMitmOnly(false);
    setBackendQueryFlows(null);
    setBackendQueryError(null);
    setFilterQueryLoading(false);
  }, []);

  const clients = useMemo(() => {
    return ledgerRef.current.getClientSummaries();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [revision]);

  const domains = useMemo(() => {
    return ledgerRef.current.getDomainSummaries();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [revision]);

  const pinnedFlowCount = useMemo(() => {
    let total = 0;
    for (const d of domains) {
      if (pinnedDomains.has(d.host)) {
        total += d.count;
      }
    }
    return total;
  }, [domains, pinnedDomains]);

  const effectiveFilterQuery = useMemo<FlowFilterQuery>(() => {
    const trimmedSearch = searchQuery.trim();
    return {
      search: trimmedSearch ? trimmedSearch : null,
      use_regex: useRegex,
      search_headers: searchHeaders,
      search_bodies: searchBodies,
      methods: selectedMethods,
      status_groups: selectedStatusGroups,
      content_categories: selectedContentCategories,
      host_glob: sourceFilter.kind === "domain" ? sourceFilter.host : null,
      client_ip: sourceFilter.kind === "client" ? sourceFilter.clientIp : null,
      pinned_only: pinnedOnly || sourceFilter.kind === "pinned",
      mitm_only: mitmOnly,
      limit: null,
    };
  }, [
    searchQuery,
    useRegex,
    searchHeaders,
    searchBodies,
    selectedMethods,
    selectedStatusGroups,
    selectedContentCategories,
    sourceFilter,
    pinnedOnly,
    mitmOnly,
  ]);

  const needsBackendQuery = Boolean(
    effectiveFilterQuery.search && (searchHeaders || searchBodies),
  );
  const effectiveFilterQueryRef = useRef(effectiveFilterQuery);
  effectiveFilterQueryRef.current = effectiveFilterQuery;

  const executeBackendQuery = useCallback(
    (query: FlowFilterQuery, showLoading: boolean) => {
      const reqId = ++queryReqIdRef.current;
      queryInFlightRef.current = true;
      lastQueryRunAtRef.current = Date.now();
      if (showLoading) {
        setFilterQueryLoading(true);
      }
      setBackendQueryError(null);

      client
        .queryFlows(query)
        .then((res) => {
          if (reqId !== queryReqIdRef.current) return;
          queryInFlightRef.current = false;
          setBackendQueryFlows(res.flows);
          setBackendQueryError(null);
          setFilterQueryLoading(false);
        })
        .catch((err: unknown) => {
          if (reqId !== queryReqIdRef.current) return;
          queryInFlightRef.current = false;
          setBackendQueryFlows([]);
          setBackendQueryError(
            err instanceof Error ? err.message : "Failed to query flows",
          );
          setFilterQueryLoading(false);
        })
        .finally(() => {
          if (reqId === queryReqIdRef.current) {
            queryInFlightRef.current = false;
          }
        });
    },
    [client],
  );

  // Debounced (150ms) backend query_flows execution ONLY when user filter query / pins change.
  // Intentionally excludes `revision` so 30Hz live traffic never cancels or starves user queries.
  useEffect(() => {
    if (liveRefreshTimerRef.current !== null) {
      window.clearTimeout(liveRefreshTimerRef.current);
      liveRefreshTimerRef.current = null;
    }

    if (!needsBackendQuery) {
      queryReqIdRef.current += 1;
      queryInFlightRef.current = false;
      lastQueryRunAtRef.current = 0;
      setBackendQueryFlows(null);
      setBackendQueryError(null);
      setFilterQueryLoading(false);
      return;
    }

    setFilterQueryLoading(true);
    setBackendQueryError(null);

    const timer = window.setTimeout(() => {
      executeBackendQuery(effectiveFilterQuery, true);
    }, queryDebounceMs);

    return () => {
      window.clearTimeout(timer);
    };
  }, [needsBackendQuery, effectiveFilterQuery, pinnedDomains, queryDebounceMs, executeBackendQuery]);

  // Throttled live-traffic refresh (at most once every 600ms) while backend search is active
  // and no query is currently in-flight.
  useEffect(() => {
    if (!needsBackendQuery || revision === 0) {
      return;
    }
    if (lastQueryRunAtRef.current === 0) {
      // Initial debounced user query hasn't fired yet; let Effect 1 run it cleanly.
      return;
    }
    if (queryInFlightRef.current || liveRefreshTimerRef.current !== null) {
      return;
    }

    const elapsed = Date.now() - lastQueryRunAtRef.current;
    const delay = Math.max(0, liveQueryThrottleMs - elapsed);
    liveRefreshTimerRef.current = window.setTimeout(() => {
      liveRefreshTimerRef.current = null;
      if (!queryInFlightRef.current) {
        executeBackendQuery(effectiveFilterQueryRef.current, false);
      }
    }, delay);
  }, [needsBackendQuery, revision, liveQueryThrottleMs, executeBackendQuery]);

  useEffect(() => {
    return () => {
      if (liveRefreshTimerRef.current !== null) {
        window.clearTimeout(liveRefreshTimerRef.current);
        liveRefreshTimerRef.current = null;
      }
    };
  }, []);

  const deferredSearchQuery = useDeferredValue(searchQuery);

  const clientFilterQuery = useMemo<FlowFilterQuery>(() => {
    const trimmedSearch = deferredSearchQuery.trim();
    return {
      ...effectiveFilterQuery,
      search: trimmedSearch ? trimmedSearch : null,
    };
  }, [effectiveFilterQuery, deferredSearchQuery]);

  const clientFiltered = useMemo(() => {
    if (needsBackendQuery) {
      return { flows: [] as FlowRowSummary[], error: null as string | null };
    }
    return filterFlowsByQueryClientSide(
      ledgerRef.current.flows,
      clientFilterQuery,
      pinnedDomains,
    );
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [revision, needsBackendQuery, clientFilterQuery, pinnedDomains]);

  // Avoid O(N) full-array cloning on every delta tick; expose the ledger slice reference directly.
  const allFlows = ledgerRef.current.flows;

  const filteredFlows = useMemo(() => {
    if (needsBackendQuery) {
      return backendQueryFlows ?? ledgerRef.current.flows;
    }
    return clientFiltered.flows;
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [needsBackendQuery, backendQueryFlows, clientFiltered.flows, revision]);

  const filterQueryError = needsBackendQuery ? backendQueryError : clientFiltered.error;

  const hasActiveFilters = Boolean(
    searchQuery.trim() ||
      useRegex ||
      searchHeaders ||
      searchBodies ||
      selectedMethods.length > 0 ||
      selectedStatusGroups.length > 0 ||
      selectedContentCategories.length > 0 ||
      pinnedOnly ||
      mitmOnly,
  );

  return {
    engineInfo,
    proxyStatus,
    connected,
    ipcMode: client.mode,
    totalFlows: ledgerRef.current.flows.length,
    totalBytes: ledgerRef.current.totalBytes,
    revision,
    allFlows,
    filteredFlows,
    clients,
    domains,
    pinnedDomains,
    pinnedFlowCount,
    sourceFilter,
    searchQuery,
    useRegex,
    searchHeaders,
    searchBodies,
    selectedMethods,
    selectedStatusGroups,
    selectedContentCategories,
    pinnedOnly,
    mitmOnly,
    hasActiveFilters,
    filterQueryLoading,
    filterQueryError,
    autoScroll,
    selectedFlowId,
    selectedSummary,
    selectedDetail,
    detailLoading,
    detailError,
    caCertStatus,
    caCertInstalling,
    caCertError,
    rulesSnapshot,
    rulesSaving,
    rulesError,
    systemProxyStatus,
    systemProxyLoading,
    systemProxyError,
    mcpStatus,
    mcpLoading,
    mcpError,
    simulatorStatus,
    simulatorLoading,
    simulatorError,
    breakpointsSnapshot,
    breakpointsSaving,
    breakpointsError,
    throttleProfile,
    throttleSaving,
    throttleError,
    scriptLogs,
    scriptLogsLoading,
    mobilePortalStatus,
    mobilePortalLoading,
    mobilePortalError,
    terminalEnvBundle,
    terminalEnvLoading,
    terminalEnvError,
    setSourceFilter,
    setSearchQuery,
    setUseRegex,
    setSearchHeaders,
    setSearchBodies,
    toggleMethodFilter,
    toggleStatusGroupFilter,
    toggleContentCategoryFilter,
    clearContentCategoryFilters,
    setPinnedOnly,
    setMitmOnly,
    resetFilters,
    setAutoScroll,
    togglePinDomain,
    selectFlow,
    togglePause,
    clearFlows,
    refreshCaCertStatus,
    installCaCert,
    exportCaCertPem,
    refreshRulesSnapshot,
    upsertRule,
    deleteRule,
    updateSslSettings,
    enableSslForHost,
    bypassSslForHost,
    blockHost,
    refreshSystemProxyStatus,
    setSystemProxy,
    toggleSystemProxy,
    refreshMcpStatus,
    clearMcpMocks,
    refreshSimulatorStatus,
    setupSimulator,
    sendComposedRequest,
    refreshBreakpointsSnapshot,
    updateBreakpointSettings,
    resolveBreakpoint,
    resumeAllBreakpoints,
    refreshThrottleProfile,
    setThrottleProfile,
    getStreamFrames,
    generateFlowCode,
    diffFlows,
    testScript,
    refreshScriptLogs,
    clearScriptLogs,
    exportHarJson,
    importHarJson,
    exportSessionBase64,
    importSessionBase64,
    refreshMobilePortalStatus,
    setMobileAllowRemote,
    refreshTerminalEnvBundle,
  };
}
