import type {
  FlowRowSummary,
  ParsedCookie,
  ParsedSetCookie,
  QueryParamEntry,
} from "../types/netpane";

/**
 * Strips the ephemeral source port from a client socket address so all
 * requests from the same host/simulator IP group under a single client node.
 *
 * Examples:
 * - "127.0.0.1:54321" -> "127.0.0.1"
 * - "[::1]:54321" -> "::1"
 * - "[2001:db8::1]:44321" -> "2001:db8::1"
 * - "::1" -> "::1"
 */
export function extractClientIp(clientAddr: string): string {
  const trimmed = clientAddr.trim();
  if (!trimmed) {
    return "unknown";
  }

  if (trimmed.startsWith("[")) {
    const closeIdx = trimmed.indexOf("]");
    if (closeIdx > 1) {
      return trimmed.slice(1, closeIdx);
    }
  }

  const firstColon = trimmed.indexOf(":");
  const lastColon = trimmed.lastIndexOf(":");
  if (firstColon !== -1 && firstColon === lastColon) {
    return trimmed.slice(0, firstColon) || "unknown";
  }

  return trimmed;
}

/**
 * Resolves the canonical domain label for sidebar grouping & pinning.
 */
export function getFlowDomainHost(flow: FlowRowSummary): string {
  const candidate = (flow.sni || flow.host || "").trim();
  return candidate || "(unknown)";
}

/**
 * Parses query string parameters from a flow path (or full URL) via URLSearchParams,
 * preserving duplicate keys in wire order.
 */
export function parseQueryParams(path: string): QueryParamEntry[] {
  if (!path) {
    return [];
  }

  const hashIdx = path.indexOf("#");
  const withoutFragment = hashIdx >= 0 ? path.slice(0, hashIdx) : path;
  const queryIdx = withoutFragment.indexOf("?");
  if (queryIdx < 0) {
    return [];
  }

  const rawQuery = withoutFragment.slice(queryIdx + 1);
  if (!rawQuery) {
    return [];
  }

  const params = new URLSearchParams(rawQuery);
  const result: QueryParamEntry[] = [];
  params.forEach((value, key) => {
    result.push({ key, value });
  });
  return result;
}

/**
 * Parses all `Cookie` request headers (supporting multiple `Cookie` header lines)
 * while preserving `=` characters inside cookie values (e.g. base64/JWT).
 */
export function parseRequestCookies(headers: [string, string][]): ParsedCookie[] {
  const cookies: ParsedCookie[] = [];

  for (const [headerName, headerValue] of headers) {
    if (headerName.toLowerCase() !== "cookie") {
      continue;
    }

    const parts = headerValue.split(";");
    for (const part of parts) {
      const trimmed = part.trim();
      if (!trimmed) {
        continue;
      }
      const eqIdx = trimmed.indexOf("=");
      const name = eqIdx >= 0 ? trimmed.slice(0, eqIdx).trim() : trimmed;
      const value = eqIdx >= 0 ? trimmed.slice(eqIdx + 1).trim() : "";
      if (!name) {
        continue;
      }
      cookies.push({ name, value });
    }
  }

  return cookies;
}

/**
 * Parses every `Set-Cookie` response header individually, preserving duplicate
 * `Set-Cookie` lines and extracting standard RFC 6265 attributes.
 */
export function parseResponseSetCookies(
  headers: [string, string][],
): ParsedSetCookie[] {
  const results: ParsedSetCookie[] = [];

  for (const [headerName, headerValue] of headers) {
    if (headerName.toLowerCase() !== "set-cookie") {
      continue;
    }

    const raw = headerValue.trim();
    if (!raw) {
      continue;
    }

    const segments = raw.split(";");
    const first = segments[0]?.trim() ?? "";
    const firstEq = first.indexOf("=");
    const name = firstEq >= 0 ? first.slice(0, firstEq).trim() : first;
    const value = firstEq >= 0 ? first.slice(firstEq + 1).trim() : "";
    if (!name) {
      continue;
    }

    let domain: string | null = null;
    let path: string | null = null;
    let expires: string | null = null;
    let maxAge: string | null = null;
    let sameSite: string | null = null;
    let httpOnly = false;
    let secure = false;

    for (let i = 1; i < segments.length; i += 1) {
      const seg = segments[i]?.trim();
      if (!seg) {
        continue;
      }
      const eqIdx = seg.indexOf("=");
      const attrName = (eqIdx >= 0 ? seg.slice(0, eqIdx) : seg).trim().toLowerCase();
      const attrVal = eqIdx >= 0 ? seg.slice(eqIdx + 1).trim() : "";

      switch (attrName) {
        case "domain":
          domain = attrVal || null;
          break;
        case "path":
          path = attrVal || null;
          break;
        case "expires":
          expires = attrVal || null;
          break;
        case "max-age":
          maxAge = attrVal || null;
          break;
        case "samesite":
          sameSite = attrVal || null;
          break;
        case "httponly":
          httpOnly = true;
          break;
        case "secure":
          secure = true;
          break;
        default:
          break;
      }
    }

    results.push({
      name,
      value,
      domain,
      path,
      expires,
      maxAge,
      sameSite,
      httpOnly,
      secure,
      raw,
    });
  }

  return results;
}

export function tryPrettyPrintJson(
  previewUtf8: string | null,
  contentType: string | null,
): { isJson: boolean; formatted: string | null } {
  if (!previewUtf8 || !contentType) {
    return { isJson: false, formatted: null };
  }
  if (!contentType.toLowerCase().includes("json")) {
    return { isJson: false, formatted: null };
  }

  try {
    const parsed: unknown = JSON.parse(previewUtf8);
    return {
      isJson: true,
      formatted: JSON.stringify(parsed, null, 2),
    };
  } catch {
    return { isJson: false, formatted: null };
  }
}

/**
 * Strips any query string (`?...`) and fragment (`#...`) from an HTTP path.
 */
export function stripQuery(path: string): string {
  if (!path) {
    return "";
  }
  const hashIdx = path.indexOf("#");
  const withoutFragment = hashIdx >= 0 ? path.slice(0, hashIdx) : path;
  const queryIdx = withoutFragment.indexOf("?");
  return queryIdx >= 0 ? withoutFragment.slice(0, queryIdx) : withoutFragment;
}

export function buildFlowDisplayUrl(summary: FlowRowSummary): string {
  if (summary.kind === "connect_tunnel") {
    const host = summary.sni || summary.host;
    return `${host}:${summary.port}`;
  }
  const scheme = summary.scheme || "http";
  const isDefaultPort =
    (scheme === "http" && summary.port === 80) ||
    (scheme === "https" && summary.port === 443) ||
    summary.port === 0;
  const portSuffix = isDefaultPort ? "" : `:${summary.port}`;
  return `${scheme}://${summary.host}${portSuffix}${summary.path}`;
}
