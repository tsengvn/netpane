import type {
  ContentCategory,
  FlowDetail,
  FlowFilterQuery,
  FlowQueryResponse,
  FlowRowSummary,
  StatusGroup,
} from "../types/netpane";
import { buildFlowDisplayUrl, extractClientIp, getFlowDomainHost } from "./httpParsers";

export function classifyStatusGroup(statusCode: number | null): StatusGroup | null {
  if (statusCode === null || !Number.isFinite(statusCode)) {
    return null;
  }
  if (statusCode >= 100 && statusCode < 200) return "s1xx";
  if (statusCode >= 200 && statusCode < 300) return "s2xx";
  if (statusCode >= 300 && statusCode < 400) return "s3xx";
  if (statusCode >= 400 && statusCode < 500) return "s4xx";
  if (statusCode >= 500 && statusCode < 600) return "s5xx";
  return null;
}

export function classifyContentCategory(
  flow: Pick<FlowRowSummary, "content_type" | "kind">,
): ContentCategory {
  if (flow.kind === "connect_tunnel") {
    return "other";
  }
  const raw = flow.content_type;
  if (!raw) {
    return "other";
  }
  const base = raw.split(";")[0]?.trim().toLowerCase() ?? "";
  if (!base) {
    return "other";
  }
  // Exact precedence order locked with crates/proxy-domain/src/filter.rs:
  // grpc -> media (including image/svg+xml) -> html (including xhtml+xml) -> json -> xml -> js -> css -> form -> other
  if (base.startsWith("application/grpc")) {
    return "grpc";
  }
  if (
    base.startsWith("image/") ||
    base.startsWith("video/") ||
    base.startsWith("audio/") ||
    base.startsWith("font/")
  ) {
    return "media";
  }
  if (base === "text/html" || base === "application/xhtml+xml") {
    return "html";
  }
  if (base.includes("json")) {
    return "json";
  }
  if (base.includes("xml")) {
    return "xml";
  }
  if (
    base.includes("javascript") ||
    base.includes("ecmascript") ||
    base === "application/x-javascript"
  ) {
    return "js";
  }
  if (base === "text/css") {
    return "css";
  }
  if (
    base === "application/x-www-form-urlencoded" ||
    base.startsWith("multipart/form-data")
  ) {
    return "form";
  }
  return "other";
}

function escapeRegExpChars(literal: string): string {
  return literal.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function compileHostGlobMatcher(glob: string): (host: string) => boolean {
  const normalizedGlob = glob.trim().toLowerCase();
  if (!normalizedGlob) {
    return () => true;
  }
  if (!normalizedGlob.includes("*") && !normalizedGlob.includes("?")) {
    return (host: string) => host.trim().toLowerCase() === normalizedGlob;
  }
  const pattern = normalizedGlob
    .split(/(\*|\?)/)
    .map((part) => {
      if (part === "*") return ".*";
      if (part === "?") return ".";
      return escapeRegExpChars(part);
    })
    .join("");
  const re = new RegExp(`^${pattern}$`, "i");
  return (host: string) => {
    const normalizedHost = host.trim();
    return normalizedHost.length > 0 && re.test(normalizedHost);
  };
}

export function matchesHostGlob(host: string, glob: string): boolean {
  return compileHostGlobMatcher(glob)(host);
}

export interface CompiledSearchPredicate {
  test: (haystack: string) => boolean;
  error: string | null;
}

export function compileSearchPredicate(
  search: string | null | undefined,
  useRegex: boolean,
): CompiledSearchPredicate {
  const trimmed = (search ?? "").trim();
  if (!trimmed) {
    return { test: () => true, error: null };
  }
  if (useRegex) {
    try {
      const re = new RegExp(trimmed, "i");
      return {
        test: (haystack: string) => re.test(haystack),
        error: null,
      };
    } catch (err: unknown) {
      return {
        test: () => false,
        error: err instanceof Error ? err.message : "Invalid regular expression",
      };
    }
  }
  const lower = trimmed.toLowerCase();
  return {
    test: (haystack: string) => haystack.toLowerCase().includes(lower),
    error: null,
  };
}

export function matchesSummaryText(
  flow: FlowRowSummary,
  predicate: (haystack: string) => boolean,
): boolean {
  if (predicate(buildFlowDisplayUrl(flow))) return true;
  if (predicate(flow.host)) return true;
  if (flow.sni && predicate(flow.sni)) return true;
  if (predicate(flow.path)) return true;
  if (predicate(flow.method)) return true;
  if (flow.status_code !== null && predicate(String(flow.status_code))) return true;
  if (flow.content_type && predicate(flow.content_type)) return true;
  if (flow.error && predicate(flow.error)) return true;
  if (flow.kind === "connect_tunnel" && predicate("tunnel")) return true;
  if (flow.http_version && predicate(flow.http_version)) return true;
  if (flow.passthrough_reason && predicate(flow.passthrough_reason)) return true;
  if (flow.matched_rule_action && predicate(flow.matched_rule_action)) return true;
  if (flow.matched_rule_id && predicate(flow.matched_rule_id)) return true;
  if (flow.stream_kind && predicate(flow.stream_kind)) return true;
  return false;
}

function hasPinnedHostIgnoreCase(
  pinnedDomains: ReadonlySet<string>,
  host: string,
  sni: string | null | undefined,
): boolean {
  if (pinnedDomains.size === 0) {
    return false;
  }
  const hostLower = host.trim().toLowerCase();
  const sniLower = sni ? sni.trim().toLowerCase() : "";
  for (const pinned of pinnedDomains) {
    const pinLower = pinned.trim().toLowerCase();
    if (!pinLower) continue;
    if (pinLower === hostLower || (sniLower !== "" && pinLower === sniLower)) {
      return true;
    }
  }
  return false;
}

export function matchesStructuredFilters(
  flow: FlowRowSummary,
  query: FlowFilterQuery,
  pinnedDomains: ReadonlySet<string>,
): boolean {
  if (query.methods && query.methods.length > 0) {
    const flowMethod = flow.method.toUpperCase();
    const matchedMethod = query.methods.some((m) => m.toUpperCase() === flowMethod);
    if (!matchedMethod) {
      return false;
    }
  }

  if (query.status_groups && query.status_groups.length > 0) {
    const group = classifyStatusGroup(flow.status_code);
    if (!group || !query.status_groups.includes(group)) {
      return false;
    }
  }

  if (query.content_categories && query.content_categories.length > 0) {
    const category = classifyContentCategory(flow);
    if (!query.content_categories.includes(category)) {
      return false;
    }
  }

  if (query.host_glob && query.host_glob.trim()) {
    const domainHost = getFlowDomainHost(flow);
    const matchedHost =
      matchesHostGlob(domainHost, query.host_glob) ||
      matchesHostGlob(flow.host, query.host_glob) ||
      (flow.sni ? matchesHostGlob(flow.sni, query.host_glob) : false);
    if (!matchedHost) {
      return false;
    }
  }

  if (query.client_ip && query.client_ip.trim()) {
    if (extractClientIp(flow.client_addr) !== query.client_ip.trim()) {
      return false;
    }
  }

  if (query.pinned_only) {
    if (!hasPinnedHostIgnoreCase(pinnedDomains, flow.host, flow.sni)) {
      return false;
    }
  }

  if (query.mitm_only) {
    if (flow.mitm_decrypted !== true) {
      return false;
    }
  }

  return true;
}

export interface CompiledStructuredFilter {
  methodsSet: Set<string> | null;
  statusGroupsSet: Set<StatusGroup> | null;
  contentCategoriesSet: Set<ContentCategory> | null;
  hostGlobMatcher: ((host: string) => boolean) | null;
  clientIp: string | null;
  pinnedOnly: boolean;
  lowerPinnedSet: Set<string> | null;
  mitmOnly: boolean;
  hasAny: boolean;
}

export function compileStructuredFilter(
  query: FlowFilterQuery,
  pinnedDomains: ReadonlySet<string>,
): CompiledStructuredFilter {
  const methodsSet =
    query.methods && query.methods.length > 0
      ? new Set(query.methods.map((m) => m.toUpperCase()))
      : null;
  const statusGroupsSet =
    query.status_groups && query.status_groups.length > 0
      ? new Set(query.status_groups)
      : null;
  const contentCategoriesSet =
    query.content_categories && query.content_categories.length > 0
      ? new Set(query.content_categories)
      : null;
  const trimmedHostGlob = query.host_glob?.trim() ?? "";
  const hostGlobMatcher = trimmedHostGlob ? compileHostGlobMatcher(trimmedHostGlob) : null;
  const trimmedClientIp = query.client_ip?.trim() ?? "";
  const clientIp = trimmedClientIp || null;
  const pinnedOnly = Boolean(query.pinned_only);
  let lowerPinnedSet: Set<string> | null = null;
  if (pinnedOnly) {
    lowerPinnedSet = new Set<string>();
    for (const pinned of pinnedDomains) {
      const lower = pinned.trim().toLowerCase();
      if (lower) lowerPinnedSet.add(lower);
    }
  }
  const mitmOnly = Boolean(query.mitm_only);
  const hasAny = Boolean(
    methodsSet ||
      statusGroupsSet ||
      contentCategoriesSet ||
      hostGlobMatcher ||
      clientIp ||
      pinnedOnly ||
      mitmOnly,
  );
  return {
    methodsSet,
    statusGroupsSet,
    contentCategoriesSet,
    hostGlobMatcher,
    clientIp,
    pinnedOnly,
    lowerPinnedSet,
    mitmOnly,
    hasAny,
  };
}

export function matchesCompiledStructuredFilter(
  flow: FlowRowSummary,
  compiled: CompiledStructuredFilter,
): boolean {
  if (compiled.methodsSet && !compiled.methodsSet.has(flow.method.toUpperCase())) {
    return false;
  }

  if (compiled.statusGroupsSet) {
    const group = classifyStatusGroup(flow.status_code);
    if (!group || !compiled.statusGroupsSet.has(group)) {
      return false;
    }
  }

  if (compiled.contentCategoriesSet) {
    const category = classifyContentCategory(flow);
    if (!compiled.contentCategoriesSet.has(category)) {
      return false;
    }
  }

  if (compiled.hostGlobMatcher) {
    const domainHost = getFlowDomainHost(flow);
    const matchedHost =
      compiled.hostGlobMatcher(domainHost) ||
      compiled.hostGlobMatcher(flow.host) ||
      (flow.sni ? compiled.hostGlobMatcher(flow.sni) : false);
    if (!matchedHost) {
      return false;
    }
  }

  if (compiled.clientIp) {
    if (extractClientIp(flow.client_addr) !== compiled.clientIp) {
      return false;
    }
  }

  if (compiled.pinnedOnly) {
    const set = compiled.lowerPinnedSet;
    if (!set || set.size === 0) {
      return false;
    }
    const hostLower = flow.host.trim().toLowerCase();
    const sniLower = flow.sni ? flow.sni.trim().toLowerCase() : "";
    if (!set.has(hostLower) && !(sniLower && set.has(sniLower))) {
      return false;
    }
  }

  if (compiled.mitmOnly && flow.mitm_decrypted !== true) {
    return false;
  }

  return true;
}

export function filterFlowsByQueryClientSide(
  flows: readonly FlowRowSummary[],
  query: FlowFilterQuery,
  pinnedDomains: ReadonlySet<string>,
): { flows: FlowRowSummary[]; error: string | null } {
  const hasSearch = Boolean(query.search && query.search.trim());
  const compiled = compileSearchPredicate(query.search, Boolean(query.use_regex));
  if (compiled.error) {
    return { flows: [], error: compiled.error };
  }

  const structured = compileStructuredFilter(query, pinnedDomains);

  if (!hasSearch && !structured.hasAny) {
    const limit = query.limit ?? null;
    if (limit !== null && limit > 0 && flows.length > limit) {
      return { flows: flows.slice(0, limit), error: null };
    }
    return { flows: flows as FlowRowSummary[], error: null };
  }

  const out: FlowRowSummary[] = [];
  for (let i = 0; i < flows.length; i += 1) {
    const flow = flows[i];
    if (structured.hasAny && !matchesCompiledStructuredFilter(flow, structured)) {
      continue;
    }
    if (hasSearch && !matchesSummaryText(flow, compiled.test)) {
      continue;
    }
    out.push(flow);
    if (query.limit && query.limit > 0 && out.length >= query.limit) {
      break;
    }
  }

  return { flows: out, error: null };
}

function matchesHeaderPairs(
  headers: readonly [string, string][] | undefined,
  predicate: (haystack: string) => boolean,
): boolean {
  if (!headers || headers.length === 0) {
    return false;
  }
  for (const [name, value] of headers) {
    if (predicate(name) || predicate(value) || predicate(`${name}: ${value}`)) {
      return true;
    }
  }
  return false;
}

export function evaluateMemoryFlowQuery(
  details: Iterable<FlowDetail>,
  query: FlowFilterQuery,
  pinnedDomains: ReadonlySet<string>,
): FlowQueryResponse {
  const allDetails = Array.from(details);
  const totalStore = allDetails.length;
  const hasSearch = Boolean(query.search && query.search.trim());
  const compiled = compileSearchPredicate(query.search, Boolean(query.use_regex));

  if (compiled.error) {
    throw new Error(`Invalid regex: ${compiled.error}`);
  }

  const matched: FlowRowSummary[] = [];

  for (const detail of allDetails) {
    const flow = detail.summary;
    if (!matchesStructuredFilters(flow, query, pinnedDomains)) {
      continue;
    }

    if (hasSearch) {
      let textMatched = matchesSummaryText(flow, compiled.test);

      if (!textMatched && query.search_headers) {
        textMatched =
          matchesHeaderPairs(detail.request_headers, compiled.test) ||
          matchesHeaderPairs(detail.response_headers, compiled.test) ||
          matchesHeaderPairs(detail.request_trailers, compiled.test) ||
          matchesHeaderPairs(detail.response_trailers, compiled.test);
      }

      if (!textMatched && query.search_bodies) {
        const reqBody = detail.request_body.preview_utf8 ?? "";
        const resBody = detail.response_body.preview_utf8 ?? "";
        textMatched =
          (reqBody.length > 0 && compiled.test(reqBody)) ||
          (resBody.length > 0 && compiled.test(resBody));
      }

      if (!textMatched) {
        continue;
      }
    }

    matched.push(flow);
  }

  const totalMatched = matched.length;
  const limited =
    query.limit && query.limit > 0 ? matched.slice(0, query.limit) : matched;

  return {
    flows: limited,
    total_matched: totalMatched,
    total_store: totalStore,
  };
}
