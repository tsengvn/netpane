export interface ParsedFormField {
  name: string;
  filename: string | null;
  contentType: string | null;
  value: string;
}

export interface ParsedFormBody {
  kind: "urlencoded" | "multipart" | "unknown";
  boundary: string | null;
  fields: ParsedFormField[];
}

export interface HexDumpRow {
  offset: string;
  hexLeft: string;
  hexRight: string;
  ascii: string;
  formattedLine: string;
}

const VALID_JS_IDENT = /^[A-Za-z_$][A-Za-z0-9_$]*$/;

/**
 * Builds canonical JSONPath for a child key/index under `parentPath`.
 * Examples:
 * - buildJsonPath("$", "data") -> "$.data"
 * - buildJsonPath("$.data.items", 1) -> "$.data.items[1]"
 * - buildJsonPath("$", "weird.key") -> "$['weird.key']"
 */
export function buildJsonPath(parentPath: string, key: string | number): string {
  if (typeof key === "number") {
    return `${parentPath}[${key}]`;
  }
  if (VALID_JS_IDENT.test(key)) {
    return `${parentPath}.${key}`;
  }
  const escaped = key.replace(/\\/g, "\\\\").replace(/'/g, "\\'");
  return `${parentPath}['${escaped}']`;
}

/**
 * Attempts to parse valid JSON regardless of Content-Type when explicitly needed,
 * or checks whether content is JSON.
 */
export function parseJsonSafe(
  text: string | null | undefined,
): { ok: true; value: unknown } | { ok: false; value: null } {
  if (!text) {
    return { ok: false, value: null };
  }
  const trimmed = text.trim();
  if (!trimmed) {
    return { ok: false, value: null };
  }
  try {
    return { ok: true, value: JSON.parse(trimmed) };
  } catch {
    return { ok: false, value: null };
  }
}

export function isImageContentType(contentType: string | null | undefined): boolean {
  if (!contentType) return false;
  return contentType.split(";")[0]?.trim().toLowerCase().startsWith("image/") ?? false;
}

export function isXmlOrHtmlContentType(contentType: string | null | undefined): boolean {
  if (!contentType) return false;
  const base = contentType.split(";")[0]?.trim().toLowerCase() ?? "";
  return base.includes("xml") || base.includes("html");
}

export function isFormContentType(contentType: string | null | undefined): boolean {
  if (!contentType) return false;
  const base = contentType.split(";")[0]?.trim().toLowerCase() ?? "";
  return base.includes("application/x-www-form-urlencoded") || base.includes("multipart/form-data");
}

const HTML_VOID_TAGS = new Set([
  "area",
  "base",
  "br",
  "col",
  "embed",
  "hr",
  "img",
  "input",
  "link",
  "meta",
  "param",
  "source",
  "track",
  "wbr",
]);

/**
 * Clean 2-space indented pretty-formatter for XML and HTML payloads.
 */
export function formatXmlHtml(source: string): string {
  const trimmed = source.trim();
  if (!trimmed) {
    return "";
  }

  // Tokenize into tags/comments/declarations/CDATA and text segments
  const tokenRegex =
    /(<!--[\s\S]*?-->|<!\[CDATA\[[\s\S]*?\]\]>|<\?[\s\S]*?\?>|<![A-Za-z][^>]*>|<\/?[^>]+>|[^<]+)/g;
  const rawTokens = trimmed.match(tokenRegex) ?? [trimmed];
  const tokens = rawTokens
    .map((t) => (t.startsWith("<") ? t.trim() : t.replace(/\s+/g, " ").trim()))
    .filter((t) => t.length > 0);

  const lines: string[] = [];
  let indent = 0;

  for (let i = 0; i < tokens.length; i += 1) {
    const token = tokens[i];
    const isCommentOrDecl =
      token.startsWith("<!--") ||
      token.startsWith("<?") ||
      token.startsWith("<!");

    if (isCommentOrDecl) {
      lines.push(`${"  ".repeat(indent)}${token}`);
      continue;
    }

    if (token.startsWith("</")) {
      indent = Math.max(0, indent - 1);
      lines.push(`${"  ".repeat(indent)}${token}`);
      continue;
    }

    if (token.startsWith("<")) {
      const tagMatch = /^<([A-Za-z0-9:_-]+)/.exec(token);
      const tagName = tagMatch ? tagMatch[1].toLowerCase() : "";
      const isSelfClosing = token.endsWith("/>") || HTML_VOID_TAGS.has(tagName);

      // Compact inline leaf: <tag>short text</tag>
      const next = tokens[i + 1];
      const afterNext = tokens[i + 2];
      if (
        !isSelfClosing &&
        next &&
        !next.startsWith("<") &&
        next.length <= 80 &&
        afterNext &&
        afterNext.toLowerCase() === `</${tagName}>`
      ) {
        lines.push(`${"  ".repeat(indent)}${token}${next}${afterNext}`);
        i += 2;
        continue;
      }

      lines.push(`${"  ".repeat(indent)}${token}`);
      if (!isSelfClosing) {
        indent += 1;
      }
      continue;
    }

    lines.push(`${"  ".repeat(indent)}${token}`);
  }

  return lines.join("\n");
}

function extractMultipartBoundary(
  contentType: string | null | undefined,
  text: string,
): string | null {
  if (contentType) {
    const match = /boundary\s*=\s*(?:"([^"]+)"|([^;\s]+))/i.exec(contentType);
    const extracted = match?.[1] ?? match?.[2];
    if (extracted) {
      return extracted;
    }
  }
  const firstLine = text.trimStart().split(/\r?\n/, 1)[0] ?? "";
  if (firstLine.startsWith("--") && firstLine.length > 2 && !firstLine.endsWith("--")) {
    return firstLine.slice(2).trim();
  }
  return null;
}

function parseContentDispositionParam(headerVal: string, param: string): string | null {
  const quoted = new RegExp(`(?:^|;)\\s*${param}\\s*=\\s*"([^"]*)"`, "i").exec(headerVal);
  if (quoted) {
    return quoted[1];
  }
  const unquoted = new RegExp(`(?:^|;)\\s*${param}\\s*=\\s*([^;\\s]+)`, "i").exec(headerVal);
  if (unquoted) {
    return unquoted[1];
  }
  return null;
}

/**
 * Parses both `application/x-www-form-urlencoded` and `multipart/form-data; boundary=...`
 * request/response text previews into structured table rows.
 */
export function parseFormBody(
  text: string | null | undefined,
  contentType: string | null | undefined,
): ParsedFormBody {
  if (!text) {
    return { kind: "unknown", boundary: null, fields: [] };
  }

  const ctLower = (contentType ?? "").toLowerCase();
  const isMultipart =
    ctLower.includes("multipart/form-data") ||
    (!ctLower.includes("form-urlencoded") && /^--[^\r\n]+\r?\nContent-Disposition:/im.test(text));

  if (isMultipart) {
    const boundary = extractMultipartBoundary(contentType, text);
    if (!boundary) {
      return { kind: "multipart", boundary: null, fields: [] };
    }

    const delimiter = `--${boundary}`;
    const rawParts = text.split(delimiter);
    const fields: ParsedFormField[] = [];

    for (let i = 1; i < rawParts.length; i += 1) {
      let part = rawParts[i];
      if (!part) continue;
      if (part.startsWith("--")) {
        break; // closing boundary
      }
      if (part.startsWith("\r\n")) {
        part = part.slice(2);
      } else if (part.startsWith("\n")) {
        part = part.slice(1);
      }

      // Trim trailing CRLF / LF preceding next boundary
      if (part.endsWith("\r\n")) {
        part = part.slice(0, -2);
      } else if (part.endsWith("\n")) {
        part = part.slice(0, -1);
      }

      const sepCrlf = part.indexOf("\r\n\r\n");
      const sepLf = part.indexOf("\n\n");
      let headerBlock = "";
      let value = part;

      if (sepCrlf >= 0 && (sepLf < 0 || sepCrlf < sepLf)) {
        headerBlock = part.slice(0, sepCrlf);
        value = part.slice(sepCrlf + 4);
      } else if (sepLf >= 0) {
        headerBlock = part.slice(0, sepLf);
        value = part.slice(sepLf + 2);
      }

      let name = "(unnamed)";
      let filename: string | null = null;
      let partContentType: string | null = null;

      for (const line of headerBlock.split(/\r?\n/)) {
        const colonIdx = line.indexOf(":");
        if (colonIdx <= 0) continue;
        const hName = line.slice(0, colonIdx).trim().toLowerCase();
        const hVal = line.slice(colonIdx + 1).trim();
        if (hName === "content-disposition") {
          name = parseContentDispositionParam(hVal, "name") ?? name;
          filename = parseContentDispositionParam(hVal, "filename");
        } else if (hName === "content-type") {
          partContentType = hVal;
        }
      }

      fields.push({
        name,
        filename,
        contentType: partContentType,
        value,
      });
    }

    return { kind: "multipart", boundary, fields };
  }

  const trimmed = text.trim();
  const looksUrlEncoded =
    ctLower.includes("application/x-www-form-urlencoded") ||
    (trimmed.length > 0 && trimmed.includes("=") && !trimmed.startsWith("{") && !trimmed.startsWith("<"));

  if (looksUrlEncoded) {
    const params = new URLSearchParams(trimmed);
    const fields: ParsedFormField[] = [];
    params.forEach((value, name) => {
      fields.push({
        name,
        filename: null,
        contentType: null,
        value,
      });
    });
    return { kind: "urlencoded", boundary: null, fields };
  }

  return { kind: "unknown", boundary: null, fields: [] };
}

/**
 * Parses lowercase/uppercase space-separated hex preview string (e.g. "47 45 54 20")
 * into a Uint8Array.
 */
export function parseHexPreview(hexPreview: string | null | undefined): Uint8Array {
  if (!hexPreview) {
    return new Uint8Array(0);
  }
  const tokens = hexPreview.trim().split(/\s+/).filter(Boolean);
  const bytes: number[] = [];
  for (const tok of tokens) {
    if (/^[0-9a-fA-F]{1,2}$/.test(tok)) {
      bytes.push(parseInt(tok, 16) & 0xff);
    } else if (/^[0-9a-fA-F]+$/.test(tok) && tok.length % 2 === 0) {
      for (let i = 0; i < tok.length; i += 2) {
        bytes.push(parseInt(tok.slice(i, i + 2), 16) & 0xff);
      }
    }
  }
  return new Uint8Array(bytes);
}

/**
 * Converts UTF-8 text to bytes as fallback when `hex_preview` is not provided.
 */
export function utf8ToBytes(text: string | null | undefined): Uint8Array {
  if (!text) {
    return new Uint8Array(0);
  }
  if (typeof TextEncoder !== "undefined") {
    return new TextEncoder().encode(text);
  }
  const out = new Uint8Array(text.length);
  for (let i = 0; i < text.length; i += 1) {
    out[i] = text.charCodeAt(i) & 0xff;
  }
  return out;
}

/**
 * Formats bytes into classic canonical 16-byte offset + hex (8 + 8) + ASCII rows:
 * `00000000  47 45 54 20 2f 76 31 20  48 54 54 50 2f 31 2e 31  |GET /v1 HTTP/1.1|`
 */
export function buildHexDumpRows(bytes: Uint8Array): HexDumpRow[] {
  const rows: HexDumpRow[] = [];
  for (let offset = 0; offset < bytes.length; offset += 16) {
    const slice = bytes.subarray(offset, Math.min(bytes.length, offset + 16));
    const offsetHex = offset.toString(16).padStart(8, "0");

    const leftParts: string[] = [];
    const rightParts: string[] = [];
    let ascii = "";

    for (let i = 0; i < 16; i += 1) {
      if (i < slice.length) {
        const b = slice[i];
        const hex = b.toString(16).padStart(2, "0");
        if (i < 8) {
          leftParts.push(hex);
        } else {
          rightParts.push(hex);
        }
        ascii += b >= 0x20 && b <= 0x7e ? String.fromCharCode(b) : ".";
      } else {
        if (i < 8) {
          leftParts.push("  ");
        } else {
          rightParts.push("  ");
        }
      }
    }

    const hexLeft = leftParts.join(" ");
    const hexRight = rightParts.join(" ");
    const formattedLine = `${offsetHex}  ${hexLeft}  ${hexRight}  |${ascii}|`;

    rows.push({
      offset: offsetHex,
      hexLeft,
      hexRight,
      ascii,
      formattedLine,
    });
  }
  return rows;
}
