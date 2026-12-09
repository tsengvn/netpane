import type { FlowRowSummary, MatchedRuleAction } from "../types/netpane";

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) {
    return "0 B";
  }
  if (bytes < 1024) {
    return `${bytes} B`;
  }
  if (bytes < 1024 * 1024) {
    return `${(bytes / 1024).toFixed(bytes < 10 * 1024 ? 1 : 0)} KB`;
  }
  if (bytes < 1024 * 1024 * 1024) {
    return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  }
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

export function formatDuration(ms: number | null): string {
  if (ms === null || !Number.isFinite(ms)) {
    return "…";
  }
  if (ms < 1) {
    return "<1 ms";
  }
  if (ms < 1000) {
    return `${Math.round(ms)} ms`;
  }
  return `${(ms / 1000).toFixed(2)} s`;
}

export function formatShortContentType(flow: FlowRowSummary): string {
  if (flow.kind === "connect_tunnel") {
    return "TLS";
  }
  const streamKind = flow.stream_kind?.toLowerCase();
  if (streamKind === "websocket") {
    return "WS";
  }
  if (streamKind === "sse") {
    return "SSE";
  }
  const ct = flow.content_type;
  if (!ct) {
    return "—";
  }
  const base = ct.split(";")[0]?.trim().toLowerCase() ?? "";
  if (base.includes("json")) return "JSON";
  if (base.includes("html")) return "HTML";
  if (base.includes("javascript") || base.includes("ecmascript")) return "JS";
  if (base.includes("css")) return "CSS";
  if (base.includes("xml")) return "XML";
  if (base.startsWith("image/")) return "IMG";
  if (base.startsWith("text/plain")) return "TXT";
  if (base.includes("octet-stream")) return "BIN";
  if (base.includes("protobuf") || base.includes("grpc")) return "gRPC";
  if (base.includes("event-stream")) return "SSE";
  if (base.includes("form-urlencoded") || base.includes("multipart/form-data")) return "FORM";
  const slashIdx = base.indexOf("/");
  if (slashIdx >= 0 && slashIdx < base.length - 1) {
    return base.slice(slashIdx + 1, slashIdx + 9).toUpperCase();
  }
  return base.slice(0, 8).toUpperCase() || "—";
}

export interface StatusPresentation {
  label: string;
  tone:
    | "ok"
    | "redirect"
    | "client-err"
    | "server-err"
    | "tunnel"
    | "pending"
    | "paused"
    | "failed"
    | "aborted";
}

export function getStatusPresentation(flow: FlowRowSummary): StatusPresentation {
  if (flow.state === "paused") {
    return {
      label: "PAUSED",
      tone: "paused",
    };
  }
  if (flow.state === "aborted") {
    return {
      label: flow.status_code !== null ? String(flow.status_code) : "ABORT",
      tone: "aborted",
    };
  }
  if (flow.state === "failed") {
    return {
      label: flow.status_code !== null ? String(flow.status_code) : "ERR",
      tone: "failed",
    };
  }
  if (flow.kind === "connect_tunnel") {
    return {
      label: flow.state === "pending" ? "TUNNEL…" : "TUNNEL",
      tone: "tunnel",
    };
  }
  if (flow.state === "pending" || flow.status_code === null) {
    return {
      label: "PEND",
      tone: "pending",
    };
  }
  const code = flow.status_code;
  if (code >= 200 && code < 300) {
    return { label: String(code), tone: "ok" };
  }
  if (code >= 300 && code < 400) {
    return { label: String(code), tone: "redirect" };
  }
  if (code >= 400 && code < 500) {
    return { label: String(code), tone: "client-err" };
  }
  if (code >= 500) {
    return { label: String(code), tone: "server-err" };
  }
  return { label: String(code), tone: "ok" };
}

export function formatProtocolLabel(flow: FlowRowSummary): string {
  if (flow.kind === "connect_tunnel") {
    return "TUNNEL";
  }
  if (flow.http_version) {
    return flow.http_version;
  }
  return (flow.scheme || "http").toUpperCase();
}

export interface PassthroughReasonInfo {
  code: string;
  badge: string;
  explanation: string;
  tone: "muted" | "amber" | "blue" | "purple";
}

export function formatPassthroughReason(
  reason: string | null | undefined,
): PassthroughReasonInfo | null {
  if (!reason) {
    return null;
  }
  switch (reason) {
    case "ssl_disabled":
      return {
        code: reason,
        badge: "SSL Off",
        explanation:
          "Global SSL Proxying is disabled, so HTTPS traffic is tunneled untouched.",
        tone: "muted",
      };
    case "not_in_ssl_include":
      return {
        code: reason,
        badge: "Not Included",
        explanation:
          "Host does not match any enabled SSL Proxying Include rule.",
        tone: "blue",
      };
    case "ssl_excluded":
      return {
        code: reason,
        badge: "Excluded",
        explanation:
          "Host matches an explicit SSL Bypass (Exclude) rule.",
        tone: "amber",
      };
    case "system_bypass":
      return {
        code: reason,
        badge: "System Bypass",
        explanation:
          "Host matches the built-in OS & certificate-pinning bypass list.",
        tone: "purple",
      };
    case "non_tls_stream":
      return {
        code: reason,
        badge: "Non-TLS",
        explanation:
          "Tunnel payload is not a TLS ClientHello stream; spliced as raw TCP.",
        tone: "muted",
      };
    default:
      return {
        code: reason,
        badge: reason,
        explanation: `Connection bypassed SSL MITM (${reason}).`,
        tone: "muted",
      };
  }
}

export function formatSha256Fingerprint(raw: string): string {
  const hexOnly = raw.replace(/[^a-fA-F0-9]/g, "").toUpperCase();
  if (hexOnly.length === 0) {
    return raw || "—";
  }
  const pairs: string[] = [];
  for (let i = 0; i < hexOnly.length; i += 2) {
    pairs.push(hexOnly.slice(i, i + 2));
  }
  return pairs.join(":");
}

export function formatUnixDate(unixSeconds: number): string {
  if (!Number.isFinite(unixSeconds) || unixSeconds <= 0) {
    return "Unknown";
  }
  const date = new Date(unixSeconds * 1000);
  if (Number.isNaN(date.getTime())) {
    return "Unknown";
  }
  return date.toISOString().slice(0, 10);
}

export interface MatchedRuleActionInfo {
  action: MatchedRuleAction;
  badge: string;
  label: string;
  tone: "purple" | "cyan" | "red" | "amber" | "teal" | "orange" | "emerald";
}

export function formatMatchedRuleAction(
  action: MatchedRuleAction | null | undefined,
): MatchedRuleActionInfo | null {
  if (!action) {
    return null;
  }
  switch (action) {
    case "map_local":
      return { action, badge: "LOCAL", label: "Mapped Local", tone: "purple" };
    case "map_remote":
      return { action, badge: "REMOTE", label: "Mapped Remote", tone: "cyan" };
    case "block":
      return { action, badge: "BLOCKED", label: "Blocked", tone: "red" };
    case "dns_spoof":
      return { action, badge: "DNS", label: "DNS Spoofed", tone: "amber" };
    case "allow":
      return { action, badge: "ALLOW", label: "Allowed", tone: "teal" };
    case "breakpoint":
      return { action, badge: "BREAKPOINT", label: "Breakpoint", tone: "orange" };
    case "throttle":
      return { action, badge: "THROTTLED", label: "Throttled", tone: "amber" };
    case "script":
      return { action, badge: "SCRIPT", label: "Script Executed", tone: "emerald" };
    default:
      return null;
  }
}

export function isValidIpv4(value: string): boolean {
  const parts = value.split(".");
  if (parts.length !== 4) {
    return false;
  }
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) {
      return false;
    }
    if (part.length > 1 && part.startsWith("0")) {
      return false;
    }
    const n = Number(part);
    if (n < 0 || n > 255) {
      return false;
    }
  }
  return true;
}

export function isValidIpv6(value: string): boolean {
  const raw = value.startsWith("[") && value.endsWith("]") ? value.slice(1, -1) : value;
  if (!raw || !raw.includes(":")) {
    return false;
  }
  if (raw.includes(":::")) {
    return false;
  }
  const doubleColonParts = raw.split("::");
  if (doubleColonParts.length > 2) {
    return false;
  }

  const hasCompression = doubleColonParts.length === 2;
  const leftGroups = doubleColonParts[0] ? doubleColonParts[0].split(":") : [];
  const rightGroups = hasCompression && doubleColonParts[1] ? doubleColonParts[1].split(":") : [];

  // Support trailing IPv4-mapped suffix such as ::ffff:127.0.0.1
  let ipv4TailGroups = 0;
  if (rightGroups.length > 0 && rightGroups[rightGroups.length - 1].includes(".")) {
    const last = rightGroups.pop()!;
    if (!isValidIpv4(last)) {
      return false;
    }
    ipv4TailGroups = 2;
  } else if (!hasCompression && leftGroups.length > 0 && leftGroups[leftGroups.length - 1].includes(".")) {
    const last = leftGroups.pop()!;
    if (!isValidIpv4(last)) {
      return false;
    }
    ipv4TailGroups = 2;
  }

  const hexGroup = /^[0-9a-fA-F]{1,4}$/;
  for (const g of leftGroups) {
    if (!hexGroup.test(g)) return false;
  }
  for (const g of rightGroups) {
    if (!hexGroup.test(g)) return false;
  }

  const totalGroups = leftGroups.length + rightGroups.length + ipv4TailGroups;
  return hasCompression ? totalGroups < 8 : totalGroups === 8;
}

export function isValidIpAddress(input: string): boolean {
  const trimmed = input.trim();
  if (!trimmed) {
    return false;
  }
  return isValidIpv4(trimmed) || isValidIpv6(trimmed);
}

export interface ParsedHeadersResult {
  headers: [string, string][];
  error: string | null;
}

export function parseCustomHeadersText(raw: string): ParsedHeadersResult {
  const lines = raw.split(/\r?\n/);
  const headers: [string, string][] = [];
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i].trim();
    if (!line) {
      continue;
    }
    const colonIdx = line.indexOf(":");
    if (colonIdx <= 0) {
      return {
        headers: [],
        error: `Line ${i + 1} must be formatted as "Header-Name: Value".`,
      };
    }
    const name = line.slice(0, colonIdx).trim();
    const value = line.slice(colonIdx + 1).trim();
    if (!name) {
      return {
        headers: [],
        error: `Line ${i + 1} has an empty header name.`,
      };
    }
    headers.push([name, value]);
  }
  return { headers, error: null };
}

export function formatCustomHeadersText(headers?: [string, string][]): string {
  if (!headers || headers.length === 0) {
    return "";
  }
  return headers.map(([k, v]) => `${k}: ${v}`).join("\n");
}

export function formatFrameTimestamp(unixMs: number): string {
  if (!Number.isFinite(unixMs) || unixMs <= 0) {
    return "—";
  }
  const date = new Date(unixMs);
  if (Number.isNaN(date.getTime())) {
    return "—";
  }
  const hh = String(date.getHours()).padStart(2, "0");
  const mm = String(date.getMinutes()).padStart(2, "0");
  const ss = String(date.getSeconds()).padStart(2, "0");
  const ms = String(date.getMilliseconds()).padStart(3, "0");
  return `${hh}:${mm}:${ss}.${ms}`;
}

export function base64ToHexPreview(b64: string | null | undefined): string | null {
  if (!b64 || !b64.trim()) {
    return null;
  }
  try {
    const clean = b64.trim();
    if (typeof atob === "function") {
      const bin = atob(clean);
      const hexParts: string[] = [];
      for (let i = 0; i < bin.length; i += 1) {
        hexParts.push(bin.charCodeAt(i).toString(16).padStart(2, "0"));
      }
      return hexParts.join(" ");
    }
    return null;
  } catch {
    return null;
  }
}
