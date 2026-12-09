import type {
  BodySliceInfo,
  ComposeCookiePair,
  ComposeKeyValue,
  ComposeRequestSpec,
  ComposeResponseResult,
  FlowDetail,
  FlowRowSummary,
  SetCookieEntry,
} from "../types/netpane";
import { buildFlowDisplayUrl, parseQueryParams, parseRequestCookies } from "./httpParsers";

export type ComposerBodyMode = "none" | "json" | "form_urlencoded" | "raw";
export type ComposerAuthMode = "none" | "inherit" | "bearer" | "basic";

export const COMPOSER_HTTP_METHODS = [
  "GET",
  "POST",
  "PUT",
  "PATCH",
  "DELETE",
  "HEAD",
  "OPTIONS",
] as const;

export interface ComposerParamRow {
  id: string;
  key: string;
  value: string;
  enabled: boolean;
}

export interface ComposerCookieRow {
  id: string;
  name: string;
  value: string;
  enabled: boolean;
}

export interface ComposerTabState {
  id: string;
  title: string;
  parentFlowId: number | null;
  method: string;
  url: string;
  queryParams: ComposerParamRow[];
  cookies: ComposerCookieRow[];
  headers: ComposerParamRow[];
  authMode: ComposerAuthMode;
  bearerToken: string;
  basicUsername: string;
  basicPassword: string;
  bodyMode: ComposerBodyMode;
  bodyText: string;
  formFields: ComposerParamRow[];
  applyTrafficRules: boolean;
  followRedirects: boolean;
  timeoutMs: number;
  sending: boolean;
  error: string | null;
  response: ComposeResponseResult | null;
}

let idCounter = 0;

export function nextComposerId(prefix = "cmp"): string {
  idCounter += 1;
  return `${prefix}-${Date.now().toString(36)}-${idCounter}`;
}

export function deriveTabTitle(method: string, url: string, fallback = "New Request"): string {
  const trimmed = url.trim();
  if (!trimmed) {
    return fallback;
  }
  try {
    const normalized = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(trimmed)
      ? trimmed
      : `http://${trimmed}`;
    const parsed = new URL(normalized);
    const shortPath = parsed.pathname && parsed.pathname !== "/" ? parsed.pathname : parsed.host;
    return shortPath || fallback;
  } catch {
    return trimmed.slice(0, 32) || `${method} Request`;
  }
}

export function createBlankComposerTab(index = 1): ComposerTabState {
  return {
    id: nextComposerId("tab"),
    title: index <= 1 ? "New Request" : `Request ${index}`,
    parentFlowId: null,
    method: "GET",
    url: "",
    queryParams: [],
    cookies: [],
    headers: [],
    authMode: "none",
    bearerToken: "",
    basicUsername: "",
    basicPassword: "",
    bodyMode: "none",
    bodyText: "",
    formFields: [],
    applyTrafficRules: true,
    followRedirects: true,
    timeoutMs: 30_000,
    sending: false,
    error: null,
    response: null,
  };
}

export function duplicateComposerTab(tab: ComposerTabState): ComposerTabState {
  return {
    ...tab,
    id: nextComposerId("tab"),
    title: `${tab.title} (Copy)`,
    queryParams: tab.queryParams.map((row) => ({ ...row, id: nextComposerId("qp") })),
    cookies: tab.cookies.map((row) => ({ ...row, id: nextComposerId("ck") })),
    headers: tab.headers.map((row) => ({ ...row, id: nextComposerId("hdr") })),
    formFields: tab.formFields.map((row) => ({ ...row, id: nextComposerId("frm") })),
    sending: false,
    error: null,
    response: null,
  };
}

/**
 * Updates the URL bar from the Query Params table without removing disabled rows from the table.
 * Preserves the URL base (scheme/host/path) and any trailing `#fragment`.
 */
export function buildUrlWithQueryParams(
  currentUrl: string,
  params: readonly ComposerParamRow[],
): string {
  const hashIdx = currentUrl.indexOf("#");
  const fragment = hashIdx >= 0 ? currentUrl.slice(hashIdx) : "";
  const beforeHash = hashIdx >= 0 ? currentUrl.slice(0, hashIdx) : currentUrl;
  const queryIdx = beforeHash.indexOf("?");
  const base = queryIdx >= 0 ? beforeHash.slice(0, queryIdx) : beforeHash;

  const enabledRows = params.filter(
    (row) => row.enabled && (row.key.length > 0 || row.value.length > 0),
  );
  if (enabledRows.length === 0) {
    return `${base}${fragment}`;
  }

  const searchParams = new URLSearchParams();
  for (const row of enabledRows) {
    searchParams.append(row.key, row.value);
  }
  const encoded = searchParams.toString();
  return encoded ? `${base}?${encoded}${fragment}` : `${base}${fragment}`;
}

/**
 * Parses enabled query parameters from the edited URL while preserving any disabled rows
 * currently in the Query Params table so toggling/editing never loses disabled entries.
 */
export function syncQueryParamsFromUrl(
  nextUrl: string,
  existingRows: readonly ComposerParamRow[],
): ComposerParamRow[] {
  const parsed = parseQueryParams(nextUrl);
  const existingEnabled = existingRows.filter((r) => r.enabled);
  const disabledRows = existingRows.filter((r) => !r.enabled);

  const nextEnabled: ComposerParamRow[] = parsed.map((entry, idx) => {
    const reuse = existingEnabled[idx];
    return {
      id: reuse ? reuse.id : nextComposerId("qp"),
      key: entry.key,
      value: entry.value,
      enabled: true,
    };
  });

  // Preserve any blank enabled draft row the user just added via "+ Add Param"
  const trailingBlankEnabled = existingEnabled.filter(
    (row, idx) => idx >= parsed.length && row.key === "" && row.value === "",
  );

  return [...nextEnabled, ...trailingBlankEnabled, ...disabledRows];
}

function encodeBase64Utf8(input: string): string {
  if (typeof TextEncoder !== "undefined" && typeof btoa === "function") {
    const bytes = new TextEncoder().encode(input);
    let binary = "";
    for (let i = 0; i < bytes.length; i += 1) {
      binary += String.fromCharCode(bytes[i]);
    }
    return btoa(binary);
  }
  if (typeof btoa === "function") {
    return btoa(input);
  }
  return input;
}

function decodeBase64Utf8(encoded: string): string | null {
  try {
    if (typeof atob !== "function") {
      return null;
    }
    const binary = atob(encoded.trim());
    if (typeof TextDecoder !== "undefined") {
      const bytes = new Uint8Array(binary.length);
      for (let i = 0; i < binary.length; i += 1) {
        bytes[i] = binary.charCodeAt(i);
      }
      return new TextDecoder("utf-8", { fatal: false }).decode(bytes);
    }
    return binary;
  } catch {
    return null;
  }
}

export function parseFormUrlEncodedRows(body: string): ComposerParamRow[] {
  if (!body.trim()) {
    return [];
  }
  const params = new URLSearchParams(body);
  const rows: ComposerParamRow[] = [];
  params.forEach((value, key) => {
    rows.push({
      id: nextComposerId("frm"),
      key,
      value,
      enabled: true,
    });
  });
  return rows;
}

export function serializeFormUrlEncodedRows(rows: readonly ComposerParamRow[]): string {
  const params = new URLSearchParams();
  for (const row of rows) {
    if (row.enabled && (row.key.length > 0 || row.value.length > 0)) {
      params.append(row.key, row.value);
    }
  }
  return params.toString();
}

export function validateJsonText(text: string): { valid: boolean; error: string | null } {
  if (!text.trim()) {
    return { valid: true, error: null };
  }
  try {
    JSON.parse(text);
    return { valid: true, error: null };
  } catch (err: unknown) {
    return {
      valid: false,
      error: err instanceof Error ? err.message : "Invalid JSON",
    };
  }
}

export function formatJsonText(text: string): { formatted: string; error: string | null } {
  if (!text.trim()) {
    return { formatted: "", error: null };
  }
  try {
    const parsed: unknown = JSON.parse(text);
    return { formatted: JSON.stringify(parsed, null, 2), error: null };
  } catch (err: unknown) {
    return {
      formatted: text,
      error: err instanceof Error ? err.message : "Invalid JSON",
    };
  }
}

function findHeaderValue(headers: readonly [string, string][], headerName: string): string | null {
  const lower = headerName.toLowerCase();
  for (const [k, v] of headers) {
    if (k.toLowerCase() === lower) {
      return v;
    }
  }
  return null;
}

export function detectBodyModeAndContent(
  rawBody: string,
  contentType: string | null,
): {
  bodyMode: ComposerBodyMode;
  bodyText: string;
  formFields: ComposerParamRow[];
} {
  const ctLower = (contentType ?? "").toLowerCase();
  const trimmed = rawBody.trim();

  if (ctLower.includes("application/x-www-form-urlencoded")) {
    return {
      bodyMode: "form_urlencoded",
      bodyText: rawBody,
      formFields: parseFormUrlEncodedRows(rawBody),
    };
  }

  const looksLikeJson =
    ctLower.includes("json") ||
    ((trimmed.startsWith("{") || trimmed.startsWith("[")) && validateJsonText(trimmed).valid);

  if (looksLikeJson && (trimmed.length > 0 || ctLower.includes("json"))) {
    const formatted = trimmed.length > 0 ? formatJsonText(rawBody) : { formatted: "", error: null };
    return {
      bodyMode: "json",
      bodyText: formatted.error ? rawBody : formatted.formatted,
      formFields: [],
    };
  }

  if (rawBody.length > 0) {
    return {
      bodyMode: "raw",
      bodyText: rawBody,
      formFields: [],
    };
  }

  return {
    bodyMode: "none",
    bodyText: "",
    formFields: [],
  };
}

/**
 * Clones a captured flow into a fully populated Postman-style Composer tab:
 * - Method + URL (using `buildFlowDisplayUrl`)
 * - Query Params table
 * - Cookies table parsed from all `Cookie` headers
 * - Auth auto-detection (Bearer / Basic / Inherit / None)
 * - Clean Headers table (excluding `:pseudo`, `Cookie`, `Host`, `Content-Length`, and extracted `Authorization`)
 * - Decoded request body auto-typed as JSON / Form URL-Encoded / Raw / None
 */
export function cloneFlowToComposerTab(
  summary: FlowRowSummary,
  detail: FlowDetail | null,
  decodedBodyOverride?: string | null,
): ComposerTabState {
  const method =
    summary.method && summary.method.toUpperCase() !== "CONNECT"
      ? summary.method.toUpperCase()
      : "GET";

  const rawUrl =
    summary.kind === "connect_tunnel"
      ? `https://${summary.sni || summary.host}${summary.port && summary.port !== 443 ? `:${summary.port}` : ""}/`
      : buildFlowDisplayUrl(summary);

  const queryParams: ComposerParamRow[] = parseQueryParams(rawUrl).map((entry) => ({
    id: nextComposerId("qp"),
    key: entry.key,
    value: entry.value,
    enabled: true,
  }));

  const rawHeaders = detail?.request_headers ?? [];
  const cookies: ComposerCookieRow[] = parseRequestCookies(rawHeaders).map((cookie) => ({
    id: nextComposerId("ck"),
    name: cookie.name,
    value: cookie.value,
    enabled: true,
  }));

  let authMode: ComposerAuthMode = "none";
  let bearerToken = "";
  let basicUsername = "";
  let basicPassword = "";
  let extractedAuthHeader = false;

  const authHeaderVal = findHeaderValue(rawHeaders, "authorization");
  if (authHeaderVal) {
    const trimmedAuth = authHeaderVal.trim();
    if (/^bearer\s+/i.test(trimmedAuth)) {
      authMode = "bearer";
      bearerToken = trimmedAuth.replace(/^bearer\s+/i, "").trim();
      extractedAuthHeader = true;
    } else if (/^basic\s+/i.test(trimmedAuth)) {
      const encoded = trimmedAuth.replace(/^basic\s+/i, "").trim();
      const decoded = decodeBase64Utf8(encoded);
      if (decoded !== null) {
        const colonIdx = decoded.indexOf(":");
        authMode = "basic";
        basicUsername = colonIdx >= 0 ? decoded.slice(0, colonIdx) : decoded;
        basicPassword = colonIdx >= 0 ? decoded.slice(colonIdx + 1) : "";
        extractedAuthHeader = true;
      } else {
        authMode = "inherit";
      }
    } else {
      authMode = "inherit";
    }
  }

  const EXCLUDED_HEADERS = new Set(["cookie", "host", "content-length"]);
  const headers: ComposerParamRow[] = [];
  for (const [key, value] of rawHeaders) {
    if (key.startsWith(":")) {
      continue;
    }
    const lower = key.toLowerCase();
    if (EXCLUDED_HEADERS.has(lower)) {
      continue;
    }
    if (extractedAuthHeader && lower === "authorization") {
      continue;
    }
    headers.push({
      id: nextComposerId("hdr"),
      key,
      value,
      enabled: true,
    });
  }

  const rawBody =
    decodedBodyOverride !== undefined && decodedBodyOverride !== null
      ? decodedBodyOverride
      : (detail?.request_body.preview_utf8 ?? "");
  const contentType = findHeaderValue(rawHeaders, "content-type");
  const { bodyMode, bodyText, formFields } = detectBodyModeAndContent(rawBody, contentType);

  return {
    id: nextComposerId("tab"),
    title: deriveTabTitle(method, rawUrl, `Flow #${summary.id}`),
    parentFlowId: summary.id,
    method,
    url: rawUrl,
    queryParams,
    cookies,
    headers,
    authMode,
    bearerToken,
    basicUsername,
    basicPassword,
    bodyMode,
    bodyText,
    formFields,
    applyTrafficRules: true,
    followRedirects: true,
    timeoutMs: 30_000,
    sending: false,
    error: null,
    response: null,
  };
}

/**
 * Merges `Set-Cookie` response entries into the Composer tab's request `Cookies` table.
 * Existing cookies with matching names are updated in-place and re-enabled; new cookies are appended.
 */
export function mergeSetCookiesIntoRequestCookies(
  existing: readonly ComposerCookieRow[],
  setCookies: readonly SetCookieEntry[],
): ComposerCookieRow[] {
  const next = existing.map((row) => ({ ...row }));
  for (const entry of setCookies) {
    const name = entry.name.trim();
    if (!name) {
      continue;
    }
    const existingIdx = next.findIndex((row) => row.name === name);
    if (existingIdx >= 0) {
      next[existingIdx] = {
        ...next[existingIdx],
        value: entry.value,
        enabled: true,
      };
    } else {
      next.push({
        id: nextComposerId("ck"),
        name,
        value: entry.value,
        enabled: true,
      });
    }
  }
  return next;
}

/**
 * Builds the exact locked `ComposeRequestSpec` payload for `send_composed_request`.
 */
export function buildComposeRequestSpec(tab: ComposerTabState): ComposeRequestSpec {
  const headers: ComposeKeyValue[] = tab.headers
    .filter((row) => row.key.trim().length > 0)
    .map((row) => ({
      key: row.key.trim(),
      value: row.value,
      enabled: row.enabled,
    }));

  // Apply Auth helper selection
  if (tab.authMode === "bearer" && tab.bearerToken.trim().length > 0) {
    const filtered = headers.filter((h) => h.key.toLowerCase() !== "authorization");
    headers.length = 0;
    headers.push(...filtered, {
      key: "Authorization",
      value: `Bearer ${tab.bearerToken.trim()}`,
      enabled: true,
    });
  } else if (
    tab.authMode === "basic" &&
    (tab.basicUsername.length > 0 || tab.basicPassword.length > 0)
  ) {
    const filtered = headers.filter((h) => h.key.toLowerCase() !== "authorization");
    headers.length = 0;
    headers.push(...filtered, {
      key: "Authorization",
      value: `Basic ${encodeBase64Utf8(`${tab.basicUsername}:${tab.basicPassword}`)}`,
      enabled: true,
    });
  } else if (tab.authMode === "none") {
    const filtered = headers.filter((h) => h.key.toLowerCase() !== "authorization");
    headers.length = 0;
    headers.push(...filtered);
  }

  // Body & default Content-Type if none is explicitly provided
  let bodyText: string | null = null;
  const hasEnabledContentType = headers.some(
    (h) => h.enabled && h.key.toLowerCase() === "content-type",
  );

  if (tab.bodyMode === "json") {
    bodyText = tab.bodyText;
    if (!hasEnabledContentType) {
      headers.push({
        key: "Content-Type",
        value: "application/json",
        enabled: true,
      });
    }
  } else if (tab.bodyMode === "form_urlencoded") {
    bodyText = serializeFormUrlEncodedRows(tab.formFields);
    if (!hasEnabledContentType) {
      headers.push({
        key: "Content-Type",
        value: "application/x-www-form-urlencoded",
        enabled: true,
      });
    }
  } else if (tab.bodyMode === "raw") {
    bodyText = tab.bodyText;
  }

  const cookies: ComposeCookiePair[] = tab.cookies
    .filter((row) => row.name.trim().length > 0)
    .map((row) => ({
      name: row.name.trim(),
      value: row.value,
      enabled: row.enabled,
    }));

  return {
    parent_flow_id: tab.parentFlowId,
    source: "composer",
    method: tab.method.toUpperCase(),
    url: tab.url.trim(),
    headers,
    cookies,
    body_text: bodyText,
    body_base64: null,
    apply_traffic_rules: tab.applyTrafficRules,
    follow_redirects: tab.followRedirects,
    timeout_ms: Number.isFinite(tab.timeoutMs) && tab.timeoutMs > 0 ? tab.timeoutMs : 30_000,
  };
}

/**
 * Converts a `ComposeResponseResult` into a `BodySliceInfo` so we can reuse `BodyViewer`
 * (including Interactive JSON Tree, XML/HTML Formatter, Form Table, Raw, and Hex).
 */
export function buildResponseBodySlice(result: ComposeResponseResult): BodySliceInfo {
  const isBinary =
    result.body_decoded_utf8 == null && Boolean(result.body_base64) && result.body_bytes_len > 0;
  return {
    total_wire_bytes: result.body_bytes_len,
    captured_bytes: result.body_bytes_len,
    truncated: result.body_truncated,
    content_encoding: null,
    preview_utf8: result.body_decoded_utf8 ?? null,
    is_binary: isBinary,
    decoded_bytes: result.body_bytes_len,
  };
}

export function findResponseContentType(headers: readonly [string, string][]): string | null {
  return findHeaderValue(headers, "content-type");
}
