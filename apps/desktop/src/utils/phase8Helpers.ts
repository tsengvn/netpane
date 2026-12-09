import type {
  CodegenTarget,
  DiffBodyLine,
  DiffFieldEntry,
  FlowDetail,
  FlowDiffReport,
  ScriptConsoleEntry,
  ScriptTestRequest,
  ScriptTestResponse,
  TerminalEnvBundle,
} from "../types/netpane";
import { buildFlowDisplayUrl, parseQueryParams } from "./httpParsers";

export interface CodegenTargetMeta {
  id: CodegenTarget;
  label: string;
  shortLabel: string;
}

export const CODEGEN_TARGETS: readonly CodegenTargetMeta[] = [
  { id: "curl_posix", label: "cURL (bash/zsh)", shortLabel: "cURL" },
  { id: "curl_powershell", label: "cURL (PowerShell)", shortLabel: "PowerShell" },
  { id: "python_requests", label: "Python (requests)", shortLabel: "Python" },
  { id: "js_fetch", label: "JavaScript (fetch)", shortLabel: "JS fetch" },
  { id: "node_axios", label: "Node.js (axios)", shortLabel: "Axios" },
  { id: "go_net_http", label: "Go (net/http)", shortLabel: "Go" },
  { id: "rust_reqwest", label: "Rust (reqwest)", shortLabel: "Rust" },
  { id: "swift_url_session", label: "Swift (URLSession)", shortLabel: "Swift" },
];

export interface ScriptTemplate {
  id: string;
  name: string;
  description: string;
  intercept_request: boolean;
  intercept_response: boolean;
  samplePhase: "request" | "response";
  sampleMethod: string;
  sampleUrl: string;
  sampleRequestBody: string;
  sampleResponseBody: string;
  code: string;
}

export const SCRIPT_TEMPLATES: readonly ScriptTemplate[] = [
  {
    id: "hmac",
    name: "Add Dynamic HMAC/Timestamp Header",
    description: "Injects X-Timestamp and a computed X-Signature header on outbound requests.",
    intercept_request: true,
    intercept_response: false,
    samplePhase: "request",
    sampleMethod: "POST",
    sampleUrl: "https://api.example.com/v1/orders",
    sampleRequestBody: '{"orderId":"ord_42","total":1999}',
    sampleResponseBody: '{"ok":true}',
    code: `function onRequest(ctx, req) {
  const ts = String(Date.now());
  const payload = req.method + ":" + req.url + ":" + ts;
  let hash = 2166136261;
  for (let i = 0; i < payload.length; i += 1) {
    hash ^= payload.charCodeAt(i);
    hash = Math.imul(hash, 16777619);
  }
  const sig = "sig_" + (hash >>> 0).toString(16);
  req.headers["X-Timestamp"] = ts;
  req.headers["X-Signature"] = sig;
  console.log("Signed request with X-Signature=" + sig);
}`,
  },
  {
    id: "redact",
    name: "Redact Sensitive JSON Fields",
    description: "Masks password, token, and ssn fields in JSON responses before returning to the client.",
    intercept_request: false,
    intercept_response: true,
    samplePhase: "response",
    sampleMethod: "GET",
    sampleUrl: "https://api.example.com/v1/profile",
    sampleRequestBody: "",
    sampleResponseBody: '{"user":"ada","email":"ada@example.com","token":"secret_tok_99","password":"hunter2"}',
    code: `function onResponse(ctx, req, res) {
  if (!res.body) return;
  try {
    const data = JSON.parse(res.body);
    const sensitive = ["password", "token", "secret", "ssn", "apiKey"];
    let redacted = 0;
    for (const key of sensitive) {
      if (Object.prototype.hasOwnProperty.call(data, key)) {
        data[key] = "[REDACTED]";
        redacted += 1;
      }
    }
    res.body = JSON.stringify(data, null, 2);
    res.headers["X-Netpane-Redacted"] = String(redacted);
    console.log("Redacted " + redacted + " sensitive field(s) from response");
  } catch (err) {
    console.warn("Skipped redaction (non-JSON body): " + err);
  }
}`,
  },
  {
    id: "mock",
    name: "Dynamic Programmatic Mock (req.respondWith)",
    description: "Short-circuits the upstream request and returns a generated JSON response.",
    intercept_request: true,
    intercept_response: false,
    samplePhase: "request",
    sampleMethod: "GET",
    sampleUrl: "https://api.example.com/v1/flags?env=staging",
    sampleRequestBody: "",
    sampleResponseBody: "",
    code: `function onRequest(ctx, req) {
  console.log("Short-circuiting " + req.method + " " + req.url);
  req.respondWith({
    status: 200,
    headers: {
      "Content-Type": "application/json",
      "X-Mocked-By": "netpane-script"
    },
    body: JSON.stringify({
      mocked: true,
      url: req.url,
      features: { darkMode: true, betaCheckout: true }
    })
  });
}`,
  },
];

function sanitizeSingleLine(value: string): string {
  return value.replace(/[\0\r\n]/g, "");
}

function sanitizeBody(value: string): string {
  return value.replace(/\0/g, "");
}

function isValidHttpMethodToken(method: string): boolean {
  return method.length > 0 && /^[A-Za-z0-9._+-]+$/.test(method);
}

function escapeSingleQuotePosix(value: string, stripCrlf = false): string {
  const cleaned = stripCrlf ? sanitizeSingleLine(value) : sanitizeBody(value);
  return cleaned.replace(/'/g, `'\\''`);
}

function escapePowerShellSingleQuote(value: string, stripCrlf = false): string {
  const cleaned = stripCrlf ? sanitizeSingleLine(value) : sanitizeBody(value);
  return cleaned.replace(/['\u2018\u2019\u201A\u201B]/g, (ch) => `${ch}${ch}`);
}

function sanitizeCmdValue(value: string): string {
  return value.replace(/[\0\r\n"]/g, "").replace(/%/g, "%%");
}

function escapeDoubleQuote(value: string): string {
  return value
    .replace(/\0/g, "")
    .replace(/\\/g, "\\\\")
    .replace(/"/g, '\\"')
    .replace(/\r/g, "\\r")
    .replace(/\n/g, "\\n");
}

function filterCodegenHeaders(headers: [string, string][]): [string, string][] {
  const out: [string, string][] = [];
  for (const [rawName, rawValue] of headers) {
    const cleanName = sanitizeSingleLine(rawName);
    if (!cleanName || cleanName.startsWith(":")) {
      continue;
    }
    const lower = cleanName.toLowerCase();
    if (lower === "host" || lower === "content-length") {
      continue;
    }
    out.push([cleanName, sanitizeSingleLine(rawValue)]);
  }
  return out;
}

export function generateFlowCodeInMemory(detail: FlowDetail, target: CodegenTarget): string {
  const rawMethod = sanitizeSingleLine((detail.summary.method || "GET").trim()).toUpperCase() || "GET";
  const url = sanitizeSingleLine(buildFlowDisplayUrl(detail.summary));
  const headers = filterCodegenHeaders(detail.request_headers);
  const body = sanitizeBody(detail.request_body.preview_utf8 ?? "");
  const hasBody = body.length > 0 && rawMethod !== "GET" && rawMethod !== "HEAD";

  switch (target) {
    case "curl_posix": {
      const methodExpr = isValidHttpMethodToken(rawMethod)
        ? rawMethod
        : `'${escapeSingleQuotePosix(rawMethod, true)}'`;
      const parts = [`curl -X ${methodExpr} '${escapeSingleQuotePosix(url, true)}'`];
      for (const [k, v] of headers) {
        parts.push(`  -H '${escapeSingleQuotePosix(`${k}: ${v}`, true)}'`);
      }
      if (hasBody) {
        parts.push(`  --data-raw '${escapeSingleQuotePosix(body, false)}'`);
      }
      return parts.join(" \\\n");
    }
    case "curl_powershell": {
      const methodExpr = isValidHttpMethodToken(rawMethod)
        ? rawMethod
        : `'${escapePowerShellSingleQuote(rawMethod, true)}'`;
      const parts = [`curl.exe -X ${methodExpr} '${escapePowerShellSingleQuote(url, true)}'`];
      for (const [k, v] of headers) {
        parts.push(` -H '${escapePowerShellSingleQuote(`${k}: ${v}`, true)}'`);
      }
      if (hasBody) {
        parts.push(` --data-raw '${escapePowerShellSingleQuote(body, false)}'`);
      }
      return parts.join("");
    }
    case "python_requests": {
      const lines = ["import requests", ""];
      lines.push(`url = "${escapeDoubleQuote(url)}"`);
      lines.push("headers = {");
      for (const [k, v] of headers) {
        lines.push(`    "${escapeDoubleQuote(k)}": "${escapeDoubleQuote(v)}",`);
      }
      lines.push("}");
      if (hasBody) {
        lines.push(`data = "${escapeDoubleQuote(body)}"`);
        lines.push(
          `response = requests.request("${escapeDoubleQuote(rawMethod)}", url, headers=headers, data=data)`,
        );
      } else {
        lines.push(`response = requests.request("${escapeDoubleQuote(rawMethod)}", url, headers=headers)`);
      }
      lines.push("print(response.status_code, response.text)");
      return lines.join("\n");
    }
    case "js_fetch": {
      const hdrObj: Record<string, string> = {};
      for (const [k, v] of headers) {
        hdrObj[k] = v;
      }
      const opts: Record<string, unknown> = {
        method: rawMethod,
        headers: hdrObj,
      };
      if (hasBody) {
        opts.body = body;
      }
      return `const response = await fetch("${escapeDoubleQuote(url)}", ${JSON.stringify(
        opts,
        null,
        2,
      )});\nconsole.log(response.status, await response.text());`;
    }
    case "node_axios": {
      const hdrObj: Record<string, string> = {};
      for (const [k, v] of headers) {
        hdrObj[k] = v;
      }
      const config: Record<string, unknown> = {
        method: rawMethod.toLowerCase(),
        url,
        headers: hdrObj,
      };
      if (hasBody) {
        config.data = body;
      }
      return `import axios from "axios";\n\nconst response = await axios(${JSON.stringify(
        config,
        null,
        2,
      )});\nconsole.log(response.status, response.data);`;
    }
    case "go_net_http": {
      const lines = [
        "package main",
        "",
        "import (",
        '\t"fmt"',
        '\t"io"',
        '\t"net/http"',
        ...(hasBody ? ['\t"strings"'] : []),
        ")",
        "",
        "func main() {",
      ];
      if (hasBody) {
        lines.push(`\tbody := strings.NewReader("${escapeDoubleQuote(body)}")`);
        lines.push(
          `\treq, err := http.NewRequest("${escapeDoubleQuote(rawMethod)}", "${escapeDoubleQuote(url)}", body)`,
        );
      } else {
        lines.push(
          `\treq, err := http.NewRequest("${escapeDoubleQuote(rawMethod)}", "${escapeDoubleQuote(url)}", nil)`,
        );
      }
      lines.push("\tif err != nil { panic(err) }");
      for (const [k, v] of headers) {
        lines.push(
          `\treq.Header.Add("${escapeDoubleQuote(k)}", "${escapeDoubleQuote(v)}")`,
        );
      }
      lines.push("\tresp, err := http.DefaultClient.Do(req)");
      lines.push("\tif err != nil { panic(err) }");
      lines.push("\tdefer resp.Body.Close()");
      lines.push("\traw, _ := io.ReadAll(resp.Body)");
      lines.push("\tfmt.Println(resp.StatusCode, string(raw))");
      lines.push("}");
      return lines.join("\n");
    }
    case "rust_reqwest": {
      const methodFn =
        ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD"].includes(rawMethod)
          ? rawMethod.toLowerCase()
          : null;
      const lines = [
        "#[tokio::main]",
        "async fn main() -> Result<(), reqwest::Error> {",
        "    let client = reqwest::Client::new();",
        methodFn
          ? `    let resp = client.${methodFn}("${escapeDoubleQuote(url)}")`
          : `    let resp = client.request(reqwest::Method::from_bytes(b"${escapeDoubleQuote(rawMethod)}").unwrap(), "${escapeDoubleQuote(url)}")`,
      ];
      for (const [k, v] of headers) {
        lines.push(
          `        .header("${escapeDoubleQuote(k)}", "${escapeDoubleQuote(v)}")`,
        );
      }
      if (hasBody) {
        lines.push(`        .body("${escapeDoubleQuote(body)}")`);
      }
      lines.push("        .send()");
      lines.push("        .await?;");
      lines.push('    println!("{} {}", resp.status(), resp.text().await?);');
      lines.push("    Ok(())");
      lines.push("}");
      return lines.join("\n");
    }
    case "swift_url_session": {
      const lines = [
        "import Foundation",
        "",
        `let url = URL(string: "${escapeDoubleQuote(url)}")!`,
        "var request = URLRequest(url: url)",
        `request.httpMethod = "${escapeDoubleQuote(rawMethod)}"`,
      ];
      for (const [k, v] of headers) {
        lines.push(
          `request.setValue("${escapeDoubleQuote(v)}", forHTTPHeaderField: "${escapeDoubleQuote(k)}")`,
        );
      }
      if (hasBody) {
        lines.push(`request.httpBody = "${escapeDoubleQuote(body)}".data(using: .utf8)`);
      }
      lines.push("let (data, response) = try await URLSession.shared.data(for: request)");
      lines.push('print((response as? HTTPURLResponse)?.statusCode ?? 0, String(data: data, encoding: .utf8) ?? "")');
      return lines.join("\n");
    }
  }
}

function canonicalizeJsonValue(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map(canonicalizeJsonValue);
  }
  if (value && typeof value === "object") {
    const sorted: Record<string, unknown> = {};
    for (const key of Object.keys(value as Record<string, unknown>).sort()) {
      sorted[key] = canonicalizeJsonValue((value as Record<string, unknown>)[key]);
    }
    return sorted;
  }
  return value;
}

function normalizeBodyForDiff(raw: string | null | undefined): string[] {
  if (!raw || raw.length === 0) return [];
  const trimmed = raw.trim();
  if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
    try {
      const parsed: unknown = JSON.parse(trimmed);
      return JSON.stringify(canonicalizeJsonValue(parsed), null, 2).split("\n");
    } catch {
      // Fall through to plain line split
    }
  }
  return raw.replace(/\r\n/g, "\n").split("\n");
}

function diffTextLines(leftLines: string[], rightLines: string[]): DiffBodyLine[] {
  if (leftLines.length === 0 && rightLines.length === 0) {
    return [];
  }
  const m = leftLines.length;
  const n = rightLines.length;
  // LCS dynamic programming table (bounded for safety)
  if (m * n > 200_000) {
    return [
      ...leftLines.map((text): DiffBodyLine => ({ kind: "remove", text })),
      ...rightLines.map((text): DiffBodyLine => ({ kind: "add", text })),
    ];
  }
  const dp: number[][] = Array.from({ length: m + 1 }, () => new Array<number>(n + 1).fill(0));
  for (let i = m - 1; i >= 0; i -= 1) {
    for (let j = n - 1; j >= 0; j -= 1) {
      if (leftLines[i] === rightLines[j]) {
        dp[i][j] = dp[i + 1][j + 1] + 1;
      } else {
        dp[i][j] = Math.max(dp[i + 1][j], dp[i][j + 1]);
      }
    }
  }
  const out: DiffBodyLine[] = [];
  let i = 0;
  let j = 0;
  while (i < m && j < n) {
    if (leftLines[i] === rightLines[j]) {
      out.push({ kind: "context", text: leftLines[i] });
      i += 1;
      j += 1;
    } else if (dp[i + 1][j] >= dp[i][j + 1]) {
      out.push({ kind: "remove", text: leftLines[i] });
      i += 1;
    } else {
      out.push({ kind: "add", text: rightLines[j] });
      j += 1;
    }
  }
  while (i < m) {
    out.push({ kind: "remove", text: leftLines[i] });
    i += 1;
  }
  while (j < n) {
    out.push({ kind: "add", text: rightLines[j] });
    j += 1;
  }
  return out;
}

function diffKeyValuePairs(
  leftPairs: [string, string][],
  rightPairs: [string, string][],
  caseInsensitiveKeys = false,
): DiffFieldEntry[] {
  const leftMap = new Map<string, { displayKey: string; values: string[] }>();
  const rightMap = new Map<string, { displayKey: string; values: string[] }>();

  for (const [k, v] of leftPairs) {
    const norm = caseInsensitiveKeys ? k.toLowerCase() : k;
    const entry = leftMap.get(norm);
    if (entry) {
      entry.values.push(v);
    } else {
      leftMap.set(norm, { displayKey: k, values: [v] });
    }
  }
  for (const [k, v] of rightPairs) {
    const norm = caseInsensitiveKeys ? k.toLowerCase() : k;
    const entry = rightMap.get(norm);
    if (entry) {
      entry.values.push(v);
    } else {
      rightMap.set(norm, { displayKey: k, values: [v] });
    }
  }

  const allKeys = Array.from(new Set([...leftMap.keys(), ...rightMap.keys()])).sort((a, b) =>
    a.localeCompare(b),
  );

  return allKeys.map((normKey): DiffFieldEntry => {
    const l = leftMap.get(normKey);
    const r = rightMap.get(normKey);
    const key = l?.displayKey ?? r?.displayKey ?? normKey;
    const leftVal = l ? l.values.join(", ") : null;
    const rightVal = r ? r.values.join(", ") : null;

    if (leftVal === null && rightVal !== null) {
      return { key, left: null, right: rightVal, change: "added" };
    }
    if (leftVal !== null && rightVal === null) {
      return { key, left: leftVal, right: null, change: "removed" };
    }
    if (leftVal !== rightVal) {
      return { key, left: leftVal, right: rightVal, change: "changed" };
    }
    return { key, left: leftVal, right: rightVal, change: "unchanged" };
  });
}

export function diffFlowsInMemory(left: FlowDetail, right: FlowDetail): FlowDiffReport {
  const leftSummaryPairs: [string, string][] = [
    ["Method", left.summary.method],
    ["URL", buildFlowDisplayUrl(left.summary)],
    ["Status", left.summary.status_code !== null ? String(left.summary.status_code) : "—"],
    ["HTTP Version", left.summary.http_version ?? "HTTP/1.1"],
    ["Content-Type", left.summary.content_type ?? "—"],
    ["Duration", left.summary.duration_ms !== null ? `${left.summary.duration_ms} ms` : "—"],
  ];
  const rightSummaryPairs: [string, string][] = [
    ["Method", right.summary.method],
    ["URL", buildFlowDisplayUrl(right.summary)],
    ["Status", right.summary.status_code !== null ? String(right.summary.status_code) : "—"],
    ["HTTP Version", right.summary.http_version ?? "HTTP/1.1"],
    ["Content-Type", right.summary.content_type ?? "—"],
    ["Duration", right.summary.duration_ms !== null ? `${right.summary.duration_ms} ms` : "—"],
  ];

  const summary_diffs: DiffFieldEntry[] = leftSummaryPairs.map(([key, lv], idx) => {
    const rv = rightSummaryPairs[idx][1];
    return {
      key,
      left: lv,
      right: rv,
      change: lv === rv ? "unchanged" : "changed",
    };
  });

  const leftQuery = parseQueryParams(left.summary.path).map(
    (p): [string, string] => [p.key, p.value],
  );
  const rightQuery = parseQueryParams(right.summary.path).map(
    (p): [string, string] => [p.key, p.value],
  );
  const query_diffs = diffKeyValuePairs(leftQuery, rightQuery, false);
  const request_header_diffs = diffKeyValuePairs(
    left.request_headers,
    right.request_headers,
    true,
  );
  const response_header_diffs = diffKeyValuePairs(
    left.response_headers,
    right.response_headers,
    true,
  );

  const request_body_lines = diffTextLines(
    normalizeBodyForDiff(left.request_body.preview_utf8),
    normalizeBodyForDiff(right.request_body.preview_utf8),
  );
  const response_body_lines = diffTextLines(
    normalizeBodyForDiff(left.response_body.preview_utf8),
    normalizeBodyForDiff(right.response_body.preview_utf8),
  );

  const hasFieldChanges = [
    ...summary_diffs.filter((d) => d.key !== "Duration"),
    ...query_diffs,
    ...request_header_diffs,
    ...response_header_diffs,
  ].some((d) => d.change !== "unchanged");

  const hasBodyChanges =
    request_body_lines.some((l) => l.kind !== "context") ||
    response_body_lines.some((l) => l.kind !== "context");

  return {
    identical: !hasFieldChanges && !hasBodyChanges,
    summary_diffs,
    query_diffs,
    request_header_diffs,
    response_header_diffs,
    request_body_lines,
    response_body_lines,
  };
}

export function runScriptInMemory(req: ScriptTestRequest): ScriptTestResponse {
  const startedAt = Date.now();
  const logs: ScriptConsoleEntry[] = [];

  const pushLog = (level: "log" | "warn" | "error", args: unknown[]) => {
    const message = args
      .map((arg) => {
        if (typeof arg === "string") return arg;
        try {
          return JSON.stringify(arg);
        } catch {
          return String(arg);
        }
      })
      .join(" ");
    logs.push({
      timestamp_unix_ms: Date.now(),
      flow_id: null,
      rule_id: "sandbox",
      level,
      message,
    });
  };

  const sandboxConsole = {
    log: (...args: unknown[]) => pushLog("log", args),
    warn: (...args: unknown[]) => pushLog("warn", args),
    error: (...args: unknown[]) => pushLog("error", args),
  };

  const reqHeadersObj: Record<string, string> = {};
  for (const [k, v] of req.request_headers) {
    reqHeadersObj[k] = v;
  }
  const resHeadersObj: Record<string, string> = {};
  for (const [k, v] of req.response_headers) {
    resHeadersObj[k] = v;
  }

  let shortCircuited = false;
  let statusCode: number | null = req.status_code ?? (req.phase === "response" ? 200 : null);
  let resBody: string | null = req.response_body ?? null;

  const reqObj = {
    method: req.method,
    url: req.url,
    headers: reqHeadersObj,
    body: req.request_body ?? "",
    respondWith(mock: { status?: number; headers?: Record<string, string>; body?: string }) {
      shortCircuited = true;
      statusCode = typeof mock.status === "number" ? mock.status : 200;
      if (mock.headers && typeof mock.headers === "object") {
        for (const key of Object.keys(resHeadersObj)) {
          delete resHeadersObj[key];
        }
        for (const [hk, hv] of Object.entries(mock.headers)) {
          resHeadersObj[hk] = String(hv);
        }
      }
      resBody = mock.body !== undefined ? String(mock.body) : "";
    },
  };

  const resObj = {
    status: statusCode ?? 200,
    headers: resHeadersObj,
    body: resBody ?? "",
  };

  const ctxObj = {
    phase: req.phase,
    sharedState: {} as Record<string, unknown>,
  };

  try {
    const runner = new Function(
      "ctx",
      "req",
      "res",
      "console",
      `"use strict";
${req.code}
if (ctx.phase === "request" && typeof onRequest === "function") {
  onRequest(ctx, req);
} else if (ctx.phase === "response" && typeof onResponse === "function") {
  onResponse(ctx, req, res);
}`,
    ) as (c: typeof ctxObj, rq: typeof reqObj, rs: typeof resObj, con: typeof sandboxConsole) => void;

    runner(ctxObj, reqObj, resObj, sandboxConsole);

    if (!shortCircuited && req.phase === "response") {
      statusCode = resObj.status;
      resBody = resObj.body;
    }

    const duration_ms = Math.max(1, Date.now() - startedAt);
    return {
      ok: true,
      error: null,
      duration_ms,
      short_circuited_response: shortCircuited,
      method: String(reqObj.method || req.method),
      url: String(reqObj.url || req.url),
      request_headers: Object.entries(reqObj.headers).map(([k, v]) => [k, String(v)]),
      request_body: reqObj.body ? String(reqObj.body) : null,
      status_code: statusCode,
      response_headers: Object.entries(resHeadersObj).map(([k, v]) => [k, String(v)]),
      response_body: resBody,
      logs,
    };
  } catch (err: unknown) {
    const message = err instanceof Error ? err.message : String(err);
    pushLog("error", [message]);
    return {
      ok: false,
      error: message,
      duration_ms: Math.max(1, Date.now() - startedAt),
      short_circuited_response: false,
      method: req.method,
      url: req.url,
      request_headers: req.request_headers,
      request_body: req.request_body ?? null,
      status_code: req.status_code ?? null,
      response_headers: req.response_headers,
      response_body: req.response_body ?? null,
      logs,
    };
  }
}

export function exportHarJsonInMemory(details: FlowDetail[], version: string): string {
  const entries = details.map((detail) => {
    const url = buildFlowDisplayUrl(detail.summary);
    const queryString = parseQueryParams(detail.summary.path).map((p) => ({
      name: p.key,
      value: p.value,
    }));
    return {
      startedDateTime: new Date(detail.summary.started_at_ms || Date.now()).toISOString(),
      time: detail.summary.duration_ms ?? 0,
      request: {
        method: detail.summary.method,
        url,
        httpVersion: detail.summary.http_version ?? "HTTP/1.1",
        headers: detail.request_headers.map(([name, value]) => ({ name, value })),
        queryString,
        cookies: [],
        headersSize: -1,
        bodySize: detail.summary.req_body_bytes,
        ...(detail.request_body.preview_utf8
          ? {
              postData: {
                mimeType:
                  detail.request_headers.find(([k]) => k.toLowerCase() === "content-type")?.[1] ??
                  "text/plain",
                text: detail.request_body.preview_utf8,
              },
            }
          : {}),
      },
      response: {
        status: detail.summary.status_code ?? 0,
        statusText: detail.summary.status_code === 200 ? "OK" : "",
        httpVersion: detail.summary.http_version ?? "HTTP/1.1",
        headers: detail.response_headers.map(([name, value]) => ({ name, value })),
        cookies: [],
        content: {
          size: detail.summary.res_body_bytes,
          mimeType: detail.summary.content_type ?? "application/octet-stream",
          ...(detail.response_body.preview_utf8 ? { text: detail.response_body.preview_utf8 } : {}),
        },
        redirectURL: "",
        headersSize: -1,
        bodySize: detail.summary.res_body_bytes,
      },
      cache: {},
      timings: {
        send: 0,
        wait: detail.timing.ttfb_ms ?? 0,
        receive: detail.timing.transfer_ms ?? 0,
      },
    };
  });

  return JSON.stringify(
    {
      log: {
        version: "1.2",
        creator: { name: "Netpane", version },
        entries,
      },
    },
    null,
    2,
  );
}

interface RawHarEntry {
  startedDateTime?: string;
  time?: number;
  request?: {
    method?: string;
    url?: string;
    httpVersion?: string;
    headers?: { name?: string; value?: string }[];
    postData?: { text?: string; mimeType?: string };
  };
  response?: {
    status?: number;
    httpVersion?: string;
    headers?: { name?: string; value?: string }[];
    content?: { text?: string; mimeType?: string; size?: number };
  };
}

export function parseHarJsonToDetails(harJson: string, startFlowId: number): FlowDetail[] {
  const parsed: unknown = JSON.parse(harJson);
  const log =
    parsed && typeof parsed === "object" && "log" in parsed
      ? (parsed as { log?: { entries?: RawHarEntry[] } }).log
      : null;
  if (!log || !Array.isArray(log.entries)) {
    throw new Error("Invalid HAR 1.2 payload: missing log.entries array.");
  }

  const out: FlowDetail[] = [];
  let nextId = startFlowId;
  for (const entry of log.entries) {
    const method = (entry.request?.method || "GET").toUpperCase();
    const rawUrl = entry.request?.url || "http://localhost/";
    let scheme = "http";
    let host = "localhost";
    let port = 80;
    let path = "/";
    try {
      const u = new URL(rawUrl);
      scheme = u.protocol.replace(/:$/, "") || "http";
      host = u.hostname || "localhost";
      port = u.port ? Number(u.port) : scheme === "https" ? 443 : 80;
      path = `${u.pathname || "/"}${u.search || ""}`;
    } catch {
      // Keep fallback parsed URL parts
    }

    const reqHeaders: [string, string][] = (entry.request?.headers ?? [])
      .filter((h) => typeof h?.name === "string")
      .map((h) => [h.name!, String(h.value ?? "")]);
    const resHeaders: [string, string][] = (entry.response?.headers ?? [])
      .filter((h) => typeof h?.name === "string")
      .map((h) => [h.name!, String(h.value ?? "")]);

    const reqText = entry.request?.postData?.text ?? null;
    const resText = entry.response?.content?.text ?? null;
    const contentType =
      entry.response?.content?.mimeType ??
      resHeaders.find(([k]) => k.toLowerCase() === "content-type")?.[1] ??
      null;
    const startedMs = entry.startedDateTime ? Date.parse(entry.startedDateTime) : Date.now();
    const durationMs =
      typeof entry.time === "number" && Number.isFinite(entry.time) ? Math.round(entry.time) : 0;

    out.push({
      summary: {
        id: nextId,
        kind: method === "CONNECT" ? "connect_tunnel" : "http",
        state: "completed",
        method,
        scheme,
        host,
        port,
        path,
        client_addr: "127.0.0.1:0",
        status_code: typeof entry.response?.status === "number" ? entry.response.status : 200,
        content_type: contentType,
        req_body_bytes: reqText ? reqText.length : 0,
        res_body_bytes: resText ? resText.length : entry.response?.content?.size ?? 0,
        started_at_ms: Number.isFinite(startedMs) ? startedMs : Date.now(),
        duration_ms: durationMs,
        sni: scheme === "https" ? host : null,
        error: null,
        http_version: entry.request?.httpVersion ?? "HTTP/1.1",
        mitm_decrypted: scheme === "https",
        source: "har_import",
      },
      request_headers: reqHeaders,
      response_headers: resHeaders,
      request_body: {
        total_wire_bytes: reqText ? reqText.length : 0,
        captured_bytes: reqText ? reqText.length : 0,
        truncated: false,
        content_encoding: null,
        preview_utf8: reqText,
        is_binary: false,
      },
      response_body: {
        total_wire_bytes: resText ? resText.length : 0,
        captured_bytes: resText ? resText.length : 0,
        truncated: false,
        content_encoding: null,
        preview_utf8: resText,
        is_binary: false,
      },
      timing: {
        dns_connect_ms: 0,
        ttfb_ms: durationMs,
        transfer_ms: 0,
        total_ms: durationMs,
      },
    });
    nextId += 1;
  }
  return out;
}

export function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    const chunk = bytes.subarray(i, i + chunkSize);
    binary += String.fromCharCode(...chunk);
  }
  return btoa(binary);
}

export function base64ToBytes(b64: string): Uint8Array {
  const binary = atob(b64.trim());
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

export function encodeUtf8ToBase64(text: string): string {
  const encoder = new TextEncoder();
  return bytesToBase64(encoder.encode(text));
}

export function decodeBase64ToUtf8(b64: string): string {
  const decoder = new TextDecoder();
  return decoder.decode(base64ToBytes(b64));
}

export function buildDefaultQrSvg(portalUrl: string): string {
  // Deterministic valid 21x21 QR-style SVG matrix seeded by portalUrl
  let seed = 0;
  for (let i = 0; i < portalUrl.length; i += 1) {
    seed = (seed * 31 + portalUrl.charCodeAt(i)) >>> 0;
  }
  const rects: string[] = [
    '<rect width="25" height="25" fill="#ffffff"/>',
    // Top-left finder
    '<rect x="2" y="2" width="7" height="7" fill="#0b0e14"/>',
    '<rect x="3" y="3" width="5" height="5" fill="#ffffff"/>',
    '<rect x="4" y="4" width="3" height="3" fill="#0b0e14"/>',
    // Top-right finder
    '<rect x="16" y="2" width="7" height="7" fill="#0b0e14"/>',
    '<rect x="17" y="3" width="5" height="5" fill="#ffffff"/>',
    '<rect x="18" y="4" width="3" height="3" fill="#0b0e14"/>',
    // Bottom-left finder
    '<rect x="2" y="16" width="7" height="7" fill="#0b0e14"/>',
    '<rect x="3" y="17" width="5" height="5" fill="#ffffff"/>',
    '<rect x="4" y="18" width="3" height="3" fill="#0b0e14"/>',
  ];
  for (let y = 2; y < 23; y += 1) {
    for (let x = 2; x < 23; x += 1) {
      const inFinder =
        (x < 10 && y < 10) || (x > 14 && y < 10) || (x < 10 && y > 14);
      if (inFinder) continue;
      seed = (seed * 1664525 + 1013904223) >>> 0;
      if ((seed >>> 28) % 2 === 0) {
        rects.push(`<rect x="${x}" y="${y}" width="1" height="1" fill="#0b0e14"/>`);
      }
    }
  }
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 25 25" shape-rendering="crispEdges">${rects.join("")}</svg>`;
}

export function buildMemoryTerminalEnvBundle(
  proxyUrl: string,
  caPemPath: string,
): TerminalEnvBundle {
  const psProxy = escapePowerShellSingleQuote(proxyUrl, true);
  const psCa = escapePowerShellSingleQuote(caPemPath, true);
  const cmdProxy = sanitizeCmdValue(proxyUrl);
  const cmdCa = sanitizeCmdValue(caPemPath);
  const shProxy = escapeSingleQuotePosix(proxyUrl, true);
  const shCa = escapeSingleQuotePosix(caPemPath, true);

  return {
    proxy_url: proxyUrl,
    ca_pem_path: caPemPath,
    powershell: [
      `$env:HTTP_PROXY = '${psProxy}'`,
      `$env:HTTPS_PROXY = '${psProxy}'`,
      `$env:NO_PROXY = 'localhost,127.0.0.1,::1'`,
      `$env:SSL_CERT_FILE = '${psCa}'`,
      `$env:REQUESTS_CA_BUNDLE = '${psCa}'`,
      `$env:NODE_EXTRA_CA_CERTS = '${psCa}'`,
      `$env:CARGO_HTTP_CAINFO = '${psCa}'`,
    ].join("\n"),
    cmd: [
      `set "HTTP_PROXY=${cmdProxy}"`,
      `set "HTTPS_PROXY=${cmdProxy}"`,
      `set "NO_PROXY=localhost,127.0.0.1,::1"`,
      `set "SSL_CERT_FILE=${cmdCa}"`,
      `set "REQUESTS_CA_BUNDLE=${cmdCa}"`,
      `set "NODE_EXTRA_CA_CERTS=${cmdCa}"`,
      `set "CARGO_HTTP_CAINFO=${cmdCa}"`,
    ].join("\n"),
    bash_zsh: [
      `export HTTP_PROXY='${shProxy}'`,
      `export HTTPS_PROXY='${shProxy}'`,
      `export NO_PROXY='localhost,127.0.0.1,::1'`,
      `export SSL_CERT_FILE='${shCa}'`,
      `export REQUESTS_CA_BUNDLE='${shCa}'`,
      `export NODE_EXTRA_CA_CERTS='${shCa}'`,
      `export CARGO_HTTP_CAINFO='${shCa}'`,
    ].join("\n"),
    wsl: [
      `WIN_HOST=$(ip route show | awk '/default/ {print $3; exit}')`,
      `export HTTP_PROXY="http://$WIN_HOST:9090"`,
      `export HTTPS_PROXY="http://$WIN_HOST:9090"`,
      `export NO_PROXY='localhost,127.0.0.1,::1'`,
      `export SSL_CERT_FILE='${shCa}'`,
      `export REQUESTS_CA_BUNDLE='${shCa}'`,
      `export NODE_EXTRA_CA_CERTS='${shCa}'`,
      `export CARGO_HTTP_CAINFO='${shCa}'`,
    ].join("\n"),
  };
}
