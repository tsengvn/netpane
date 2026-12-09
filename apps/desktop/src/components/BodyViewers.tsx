import { memo, useCallback, useDeferredValue, useEffect, useMemo, useState } from "react";
import { getFlowBodyUrl } from "../api/netpaneClient";
import type { BodySliceInfo, FlowBodyPart } from "../types/netpane";
import {
  buildHexDumpRows,
  buildJsonPath,
  formatXmlHtml,
  isFormContentType,
  isImageContentType,
  isXmlOrHtmlContentType,
  parseFormBody,
  parseHexPreview,
  parseJsonSafe,
  utf8ToBytes,
} from "../utils/bodyParsers";
import { formatBytes } from "../utils/format";
import {
  AlertTriangleIcon,
  CheckIcon,
  ChevronDownIcon,
  ChevronRightIcon,
  CloseIcon,
  CopyIcon,
  SearchIcon,
} from "./Icons";

export type BodyViewMode = "pretty" | "form" | "preview" | "raw" | "hex";

const MAX_INLINE_BODY_BYTES = 16 * 1024 * 1024;
const JSON_DEFAULT_EXPAND_DEPTH = 2;
const JSON_CHILDREN_PAGE_SIZE = 100;

function defaultCopyText(text: string): void {
  if (typeof navigator !== "undefined" && navigator.clipboard?.writeText) {
    void navigator.clipboard.writeText(text).catch(() => {});
  }
}

/* ============================================================================
 * 1. Interactive Collapsible JSON Tree Viewer (JsonTreeView)
 * ============================================================================ */

function isJsonContainer(value: unknown): value is Record<string, unknown> | unknown[] {
  return typeof value === "object" && value !== null;
}

function formatJsonPrimitiveForSearch(value: unknown): string {
  if (value === null) return "null";
  if (typeof value === "string") return value;
  return String(value);
}

function jsonNodeMatchesFilter(
  keyLabel: string | null,
  value: unknown,
  normalizedFilter: string,
  cache?: WeakMap<object, boolean>,
): boolean {
  if (!normalizedFilter) return true;
  if (keyLabel !== null && keyLabel.toLowerCase().includes(normalizedFilter)) {
    return true;
  }
  if (!isJsonContainer(value)) {
    return formatJsonPrimitiveForSearch(value).toLowerCase().includes(normalizedFilter);
  }
  if (cache && cache.has(value)) {
    return cache.get(value) === true;
  }
  let matched: boolean;
  if (Array.isArray(value)) {
    matched = value.some((item, idx) =>
      jsonNodeMatchesFilter(String(idx), item, normalizedFilter, cache),
    );
  } else {
    matched = Object.entries(value).some(([k, v]) =>
      jsonNodeMatchesFilter(k, v, normalizedFilter, cache),
    );
  }
  cache?.set(value, matched);
  return matched;
}

interface JsonTreeNodeProps {
  keyName: string | number | null;
  value: unknown;
  path: string;
  depth: number;
  normalizedFilter: string;
  filterMatchCache: WeakMap<object, boolean> | null;
  bulkExpandMode: "expanded" | "collapsed";
  bulkExpandVersion: number;
  copiedKey: string | null;
  onCopyItem: (copyId: string, text: string) => void;
}

const JsonTreeNode = memo(function JsonTreeNode({
  keyName,
  value,
  path,
  depth,
  normalizedFilter,
  filterMatchCache,
  bulkExpandMode,
  bulkExpandVersion,
  copiedKey,
  onCopyItem,
}: JsonTreeNodeProps) {
  const [localExpanded, setLocalExpanded] = useState<boolean>(depth < JSON_DEFAULT_EXPAND_DEPTH);
  const [visibleCount, setVisibleCount] = useState<number>(JSON_CHILDREN_PAGE_SIZE);

  useEffect(() => {
    if (bulkExpandVersion > 0) {
      setLocalExpanded(bulkExpandMode === "expanded");
    }
  }, [bulkExpandMode, bulkExpandVersion]);

  useEffect(() => {
    setVisibleCount(JSON_CHILDREN_PAGE_SIZE);
  }, [value, normalizedFilter]);

  const isContainer = isJsonContainer(value);
  const isArray = Array.isArray(value);
  const entries: [string | number, unknown][] = useMemo(() => {
    if (!isContainer) return [];
    if (isArray) {
      return value.map((item, idx) => [idx, item] as [number, unknown]);
    }
    return Object.entries(value);
  }, [isContainer, isArray, value]);

  const filteredEntries = useMemo(() => {
    if (!normalizedFilter) return entries;
    // If this node's own key matches the filter, show all its children so context isn't hidden
    if (keyName !== null && String(keyName).toLowerCase().includes(normalizedFilter)) {
      return entries;
    }
    return entries.filter(([childKey, childVal]) =>
      jsonNodeMatchesFilter(
        String(childKey),
        childVal,
        normalizedFilter,
        filterMatchCache ?? undefined,
      ),
    );
  }, [entries, normalizedFilter, keyName, filterMatchCache]);

  const isExpanded = normalizedFilter ? true : localExpanded;
  const countBadge = isArray ? `[${entries.length}]` : `{${entries.length}}`;
  const pathCopyId = `path:${path}`;
  const valCopyId = `val:${path}`;

  const handleCopyPath = () => {
    onCopyItem(pathCopyId, path);
  };

  const handleCopyValue = () => {
    const serialized =
      typeof value === "string" ? value : JSON.stringify(value, null, 2);
    onCopyItem(valCopyId, serialized);
  };

  const renderPrimitiveValue = (val: unknown) => {
    if (val === null) {
      return <span className="json-val json-val-null">null</span>;
    }
    if (typeof val === "string") {
      return <span className="json-val json-val-string">&quot;{val}&quot;</span>;
    }
    if (typeof val === "number") {
      return <span className="json-val json-val-number">{String(val)}</span>;
    }
    if (typeof val === "boolean") {
      return <span className="json-val json-val-boolean">{String(val)}</span>;
    }
    return <span className="json-val">{String(val)}</span>;
  };

  return (
    <div
      className="json-node"
      data-json-path={path}
      style={{ paddingLeft: depth === 0 ? 0 : 14 }}
    >
      <div className="json-row">
        {isContainer ? (
          <button
            type="button"
            className="json-chevron-btn"
            onClick={() => setLocalExpanded((prev) => !prev)}
            aria-expanded={isExpanded}
            aria-label={isExpanded ? `Collapse ${path}` : `Expand ${path}`}
            data-testid={`json-toggle-${path}`}
          >
            {isExpanded ? <ChevronDownIcon size={11} /> : <ChevronRightIcon size={11} />}
          </button>
        ) : (
          <span className="json-chevron-spacer" aria-hidden="true" />
        )}

        <div className="json-row-content mono">
          {keyName !== null && (
            <>
              <span className={typeof keyName === "number" ? "json-index" : "json-key"}>
                {typeof keyName === "number" ? `[${keyName}]` : `"${keyName}"`}
              </span>
              <span className="json-colon">: </span>
            </>
          )}

          {isContainer ? (
            <span className="json-container-summary">
              <span className="json-bracket">{isArray ? "[" : "{"}</span>
              <span className="json-count-badge" data-testid={`json-count-${path}`}>
                {countBadge}
              </span>
              {!isExpanded && (
                <span className="json-collapsed-ellipsis">
                  {entries.length > 0 ? " … " : ""}
                  {isArray ? "]" : "}"}
                </span>
              )}
            </span>
          ) : (
            renderPrimitiveValue(value)
          )}
        </div>

        <div className="json-row-actions">
          <button
            type="button"
            className="json-action-btn mono"
            onClick={handleCopyPath}
            title={`Copy JSONPath: ${path}`}
            aria-label={`Copy JSONPath ${path}`}
            data-testid={`json-copy-path-${path}`}
          >
            {copiedKey === pathCopyId ? <CheckIcon size={10} /> : null}
            <span>{copiedKey === pathCopyId ? "Copied Path" : "JSONPath"}</span>
          </button>
          <button
            type="button"
            className="json-action-btn"
            onClick={handleCopyValue}
            title={`Copy value at ${path}`}
            aria-label={`Copy value ${path}`}
            data-testid={`json-copy-val-${path}`}
          >
            {copiedKey === valCopyId ? <CheckIcon size={10} /> : <CopyIcon size={10} />}
            <span>{copiedKey === valCopyId ? "Copied" : "Value"}</span>
          </button>
        </div>
      </div>

      {isContainer && isExpanded && (
        <div className="json-children">
          {filteredEntries.slice(0, visibleCount).map(([childKey, childVal]) => {
            const childPath = buildJsonPath(path, childKey);
            return (
              <JsonTreeNode
                key={childPath}
                keyName={childKey}
                value={childVal}
                path={childPath}
                depth={depth + 1}
                normalizedFilter={normalizedFilter}
                filterMatchCache={filterMatchCache}
                bulkExpandMode={bulkExpandMode}
                bulkExpandVersion={bulkExpandVersion}
                copiedKey={copiedKey}
                onCopyItem={onCopyItem}
              />
            );
          })}
          {filteredEntries.length > visibleCount && (
            <div className="json-show-more-row" style={{ paddingLeft: 18 }}>
              <button
                type="button"
                className="btn-xs"
                onClick={() =>
                  setVisibleCount((prev) => prev + JSON_CHILDREN_PAGE_SIZE)
                }
                data-testid={`json-show-more-${path}`}
              >
                Show more ({filteredEntries.length - visibleCount} remaining)…
              </button>
            </div>
          )}
          <div className="json-closing-line mono" style={{ paddingLeft: 18 }}>
            <span className="json-bracket">{isArray ? "]" : "}"}</span>
          </div>
        </div>
      )}
    </div>
  );
});

export interface JsonTreeViewProps {
  data: unknown;
  onCopy?: (text: string) => void;
}

export function JsonTreeView({ data, onCopy = defaultCopyText }: JsonTreeViewProps) {
  const [filter, setFilter] = useState("");
  const deferredFilter = useDeferredValue(filter);
  const [bulkExpandMode, setBulkExpandMode] = useState<"expanded" | "collapsed">("expanded");
  const [bulkExpandVersion, setBulkExpandVersion] = useState(0);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const normalizedFilter = deferredFilter.trim().toLowerCase();
  const filterMatchCache = useMemo(
    () => (normalizedFilter ? new WeakMap<object, boolean>() : null),
    [data, normalizedFilter],
  );
  const rootMatches = useMemo(
    () => jsonNodeMatchesFilter(null, data, normalizedFilter, filterMatchCache ?? undefined),
    [data, normalizedFilter, filterMatchCache],
  );

  const handleCopyItem = useCallback(
    (copyId: string, text: string) => {
      onCopy(text);
      setCopiedKey(copyId);
      window.setTimeout(() => {
        setCopiedKey((prev) => (prev === copyId ? null : prev));
      }, 1200);
    },
    [onCopy],
  );

  return (
    <div className="json-tree-wrapper" data-testid="json-tree-view">
      <div className="json-tree-toolbar">
        <div className="json-filter-wrap">
          <SearchIcon size={11} className="search-icon" />
          <input
            type="text"
            className="json-filter-input"
            value={filter}
            onChange={(e) => setFilter(e.target.value)}
            placeholder="Filter JSON keys or values…"
            aria-label="Filter JSON tree"
            data-testid="json-tree-filter"
          />
          {filter && (
            <button
              type="button"
              className="search-clear-btn"
              onClick={() => setFilter("")}
              aria-label="Clear JSON filter"
            >
              <CloseIcon size={10} />
            </button>
          )}
        </div>

        <div className="json-tree-controls">
          <button
            type="button"
            className="btn-xs"
            onClick={() => {
              setBulkExpandMode("expanded");
              setBulkExpandVersion((v) => v + 1);
            }}
            data-testid="json-expand-all"
          >
            Expand All
          </button>
          <button
            type="button"
            className="btn-xs"
            onClick={() => {
              setBulkExpandMode("collapsed");
              setBulkExpandVersion((v) => v + 1);
            }}
            data-testid="json-collapse-all"
          >
            Collapse All
          </button>
        </div>
      </div>

      <div className="json-tree-scroll" role="tree" aria-label="JSON payload tree">
        {!rootMatches ? (
          <div className="inspector-empty-sub">
            No JSON keys or values match &ldquo;{filter.trim()}&rdquo;.
          </div>
        ) : (
          <JsonTreeNode
            keyName={null}
            value={data}
            path="$"
            depth={0}
            normalizedFilter={normalizedFilter}
            filterMatchCache={filterMatchCache}
            bulkExpandMode={bulkExpandMode}
            bulkExpandVersion={bulkExpandVersion}
            copiedKey={copiedKey}
            onCopyItem={handleCopyItem}
          />
        )}
      </div>
    </div>
  );
}

/* ============================================================================
 * 2. XML / HTML Pretty Formatter Viewer (XmlHtmlBodyView)
 * ============================================================================ */

export function XmlHtmlBodyView({
  source,
  contentType,
}: {
  source: string;
  contentType: string | null;
}) {
  const formatted = useMemo(() => formatXmlHtml(source), [source]);
  const label = (contentType ?? "").toLowerCase().includes("html") ? "HTML" : "XML";

  return (
    <div className="xml-viewer-wrap" data-testid="xml-html-viewer">
      <div className="viewer-caption mono">Formatted {label}</div>
      <pre className="code-viewer mono">{formatted}</pre>
    </div>
  );
}

/* ============================================================================
 * 3. Form & Multipart Table Viewer (FormBodyView)
 * ============================================================================ */

export interface FormBodyViewProps {
  text: string | null;
  contentType: string | null;
  onCopy?: (text: string) => void;
}

export function FormBodyView({
  text,
  contentType,
  onCopy = defaultCopyText,
}: FormBodyViewProps) {
  const parsed = useMemo(() => parseFormBody(text, contentType), [text, contentType]);

  if (parsed.fields.length === 0) {
    return (
      <div className="inspector-empty-sub" data-testid="form-body-empty">
        Payload is not a recognized URL-encoded or multipart/form-data body.
      </div>
    );
  }

  return (
    <div className="form-body-wrap" data-testid="form-body-view">
      <div className="form-body-header mono">
        <span className="meta-chip meta-chip-accent">
          {parsed.kind === "multipart" ? "Multipart Form-Data" : "URL-Encoded Form"}
        </span>
        <span className="meta-chip">
          {parsed.fields.length} {parsed.fields.length === 1 ? "field" : "fields"}
        </span>
        {parsed.boundary && (
          <span className="meta-chip" title={`Boundary: ${parsed.boundary}`}>
            boundary={parsed.boundary}
          </span>
        )}
      </div>

      <table className="kv-table form-body-table" data-testid="form-body-table">
        <thead>
          <tr>
            <th style={{ width: "26%" }}>Field</th>
            <th style={{ width: "28%" }}>Filename / Content-Type</th>
            <th>Value</th>
          </tr>
        </thead>
        <tbody>
          {parsed.fields.map((field, idx) => {
            const metaParts = [
              field.filename ? field.filename : null,
              field.contentType ? field.contentType : null,
            ].filter(Boolean);

            return (
              <tr key={`${idx}-${field.name}`}>
                <td className="kv-key mono">{field.name}</td>
                <td className="kv-val mono">
                  {metaParts.length > 0 ? (
                    <div className="form-meta-cell">
                      {field.filename && (
                        <span className="flag-chip form-filename-chip">{field.filename}</span>
                      )}
                      {field.contentType && (
                        <span className="form-ct-text">{field.contentType}</span>
                      )}
                    </div>
                  ) : (
                    <span className="text-muted">—</span>
                  )}
                </td>
                <td className="kv-val mono">
                  <div className="kv-val-wrap">
                    <span className="form-value-text">{field.value}</span>
                    <button
                      type="button"
                      className="kv-copy-btn"
                      onClick={() => onCopy(field.value)}
                      title={`Copy value for ${field.name}`}
                      aria-label={`Copy value for ${field.name}`}
                    >
                      <CopyIcon size={11} />
                    </button>
                  </div>
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

/* ============================================================================
 * 4. Media / Image Previewer (ImageBodyView)
 * ============================================================================ */

export interface ImageBodyViewProps {
  flowId: number;
  part: FlowBodyPart;
  body: BodySliceInfo;
  contentType: string | null;
}

export function ImageBodyView({ flowId, part, body, contentType }: ImageBodyViewProps) {
  const imageUrl = getFlowBodyUrl(flowId, part, true);
  const [dimensions, setDimensions] = useState<{ width: number; height: number } | null>(null);
  const [loadFailed, setLoadFailed] = useState(false);

  useEffect(() => {
    setDimensions(null);
    setLoadFailed(false);
  }, [imageUrl]);

  const mime = contentType?.split(";")[0]?.trim() || "image/*";

  return (
    <div className="image-preview-wrap" data-testid="image-body-view">
      <div className="image-preview-meta mono">
        <span className="meta-chip meta-chip-accent">{mime}</span>
        <span className="meta-chip">
          {formatBytes(body.decoded_bytes ?? body.total_wire_bytes)}
        </span>
        {dimensions && (
          <span className="meta-chip" data-testid="image-dimensions">
            {dimensions.width} × {dimensions.height} px
          </span>
        )}
      </div>

      <div className="image-preview-stage">
        {loadFailed ? (
          <div className="image-preview-fallback">
            <div>Image stream preview unavailable in this runtime.</div>
            <code className="inline-code">{imageUrl}</code>
          </div>
        ) : (
          <img
            src={imageUrl}
            alt={`${part} image preview (${mime})`}
            className="image-preview-img"
            data-testid="image-body-preview"
            onLoad={(e) => {
              const img = e.currentTarget;
              if (img.naturalWidth > 0 && img.naturalHeight > 0) {
                setDimensions({ width: img.naturalWidth, height: img.naturalHeight });
              }
            }}
            onError={() => setLoadFailed(true)}
          />
        )}
      </div>
    </div>
  );
}

/* ============================================================================
 * 5. Canonical 16-Byte Hex + ASCII Viewer (HexBodyView)
 * ============================================================================ */

export interface HexBodyViewProps {
  hexPreview?: string | null;
  previewUtf8?: string | null;
  totalWireBytes?: number;
  onCopy?: (text: string) => void;
}

const HEX_ROWS_PAGE_SIZE = 256;

export function HexBodyView({
  hexPreview,
  previewUtf8,
  totalWireBytes,
  onCopy = defaultCopyText,
}: HexBodyViewProps) {
  const [copied, setCopied] = useState(false);
  const [visibleRowLimit, setVisibleRowLimit] = useState(HEX_ROWS_PAGE_SIZE);

  const bytes = useMemo(() => {
    if (hexPreview && hexPreview.trim().length > 0) {
      return parseHexPreview(hexPreview);
    }
    if (previewUtf8 && previewUtf8.length > 0) {
      return utf8ToBytes(previewUtf8);
    }
    return new Uint8Array(0);
  }, [hexPreview, previewUtf8]);

  useEffect(() => {
    setVisibleRowLimit(HEX_ROWS_PAGE_SIZE);
  }, [bytes]);

  const rows = useMemo(() => buildHexDumpRows(bytes), [bytes]);

  if (rows.length === 0) {
    return (
      <div className="inspector-empty-sub" data-testid="hex-body-empty">
        No byte preview available for hex inspection.
      </div>
    );
  }

  const visibleRows = rows.length > visibleRowLimit ? rows.slice(0, visibleRowLimit) : rows;
  const remainingRows = Math.max(0, rows.length - visibleRows.length);

  const handleCopyDump = () => {
    onCopy(rows.map((r) => r.formattedLine).join("\n"));
    setCopied(true);
    window.setTimeout(() => setCopied(false), 1200);
  };

  return (
    <div className="hex-viewer-wrap" data-testid="hex-body-viewer">
      <div className="hex-viewer-header mono">
        <span>
          Showing {bytes.length.toLocaleString()} B
          {typeof totalWireBytes === "number" && totalWireBytes > bytes.length
            ? ` of ${totalWireBytes.toLocaleString()} B`
            : ""}
          {hexPreview ? " (wire/preview hex)" : " (UTF-8 bytes)"}
        </span>
        <button type="button" className="btn-xs" onClick={handleCopyDump}>
          <CopyIcon size={11} />
          <span>{copied ? "Copied" : "Copy Hex Dump"}</span>
        </button>
      </div>

      <div className="hex-table mono" role="region" aria-label="Hexadecimal payload dump">
        {visibleRows.map((row, idx) => (
          <div
            key={row.offset}
            className="hex-row"
            data-testid={`hex-row-${idx}`}
          >
            <span className="hex-offset">{row.offset}</span>
            <span className="hex-sep">{"  "}</span>
            <span className="hex-bytes-left">{row.hexLeft}</span>
            <span className="hex-sep">{"  "}</span>
            <span className="hex-bytes-right">{row.hexRight}</span>
            <span className="hex-sep">{"  "}</span>
            <span className="hex-ascii">|{row.ascii}|</span>
          </div>
        ))}
        {remainingRows > 0 && (
          <div className="hex-load-more">
            <button
              type="button"
              className="btn-xs"
              onClick={() => setVisibleRowLimit((prev) => prev + HEX_ROWS_PAGE_SIZE)}
            >
              Show {Math.min(remainingRows, HEX_ROWS_PAGE_SIZE)} more rows ({remainingRows.toLocaleString()} remaining)
            </button>
          </div>
        )}
      </div>
    </div>
  );
}

/* ============================================================================
 * 6. Unified BodyViewer with Mode Tabs + Compression Badge + Decode Warning
 * ============================================================================ */

export interface BodyViewerProps {
  flowId: number;
  part: FlowBodyPart;
  body: BodySliceInfo;
  contentType: string | null;
  onCopy?: (text: string) => void;
}

function selectDefaultViewMode(
  body: BodySliceInfo,
  contentType: string | null,
  hasValidJson: boolean,
): BodyViewMode {
  if (isImageContentType(contentType)) {
    return "preview";
  }
  if (body.is_binary) {
    return "hex";
  }
  if (isFormContentType(contentType)) {
    return "form";
  }
  if (hasValidJson || isXmlOrHtmlContentType(contentType)) {
    return "pretty";
  }
  return "raw";
}

export function BodyViewer({
  flowId,
  part,
  body,
  contentType,
  onCopy = defaultCopyText,
}: BodyViewerProps) {
  const [copied, setCopied] = useState(false);

  const jsonParsed = useMemo(() => {
    if (!body.preview_utf8) {
      return { ok: false as const, value: null };
    }
    const ctLower = (contentType ?? "").toLowerCase();
    const looksJson =
      ctLower.includes("json") ||
      body.preview_utf8.trimStart().startsWith("{") ||
      body.preview_utf8.trimStart().startsWith("[");
    if (!looksJson) {
      return { ok: false as const, value: null };
    }
    return parseJsonSafe(body.preview_utf8);
  }, [body.preview_utf8, contentType]);

  const isImage = isImageContentType(contentType);
  const isXmlOrHtml = isXmlOrHtmlContentType(contentType);
  const defaultMode = selectDefaultViewMode(body, contentType, jsonParsed.ok);

  const [viewMode, setViewMode] = useState<BodyViewMode>(defaultMode);

  // Reset mode to best default when switching flows or request/response part
  useEffect(() => {
    setViewMode(selectDefaultViewMode(body, contentType, jsonParsed.ok));
  }, [flowId, part, body.is_binary, contentType, jsonParsed.ok]);

  const rawBodyUrl = getFlowBodyUrl(flowId, part, false);
  const decodedBodyUrl = getFlowBodyUrl(flowId, part, true);
  const exceedsCap = body.total_wire_bytes > MAX_INLINE_BODY_BYTES;
  const showStreamBanner = body.truncated || body.is_binary || exceedsCap;

  const hasEncoding = Boolean(body.content_encoding && body.content_encoding.trim());
  const compressionLabel = useMemo(() => {
    if (!hasEncoding || !body.content_encoding) return null;
    if (typeof body.decoded_bytes === "number" && Number.isFinite(body.decoded_bytes)) {
      return `${body.content_encoding} · ${formatBytes(body.total_wire_bytes)} wire → ${formatBytes(body.decoded_bytes)} decoded`;
    }
    return `${body.content_encoding} · ${formatBytes(body.total_wire_bytes)} wire`;
  }, [hasEncoding, body.content_encoding, body.total_wire_bytes, body.decoded_bytes]);

  const canCopyPayload = Boolean(
    (viewMode === "pretty" && jsonParsed.ok) ||
      (viewMode === "pretty" && isXmlOrHtml && body.preview_utf8) ||
      body.preview_utf8 ||
      body.hex_preview,
  );

  const handleCopy = () => {
    let textToCopy: string | null = null;
    if (viewMode === "pretty" && jsonParsed.ok) {
      textToCopy = JSON.stringify(jsonParsed.value, null, 2);
    } else if (viewMode === "pretty" && isXmlOrHtml && body.preview_utf8) {
      textToCopy = formatXmlHtml(body.preview_utf8);
    } else {
      textToCopy = body.preview_utf8 ?? body.hex_preview ?? null;
    }
    if (!textToCopy) return;
    onCopy(textToCopy);
    setCopied(true);
    window.setTimeout(() => setCopied(false), 1200);
  };

  const modeTabs: readonly { id: BodyViewMode; label: string }[] = [
    { id: "pretty", label: "Pretty / Tree" },
    { id: "form", label: "Form" },
    { id: "preview", label: "Preview" },
    { id: "raw", label: "Raw" },
    { id: "hex", label: "Hex" },
  ];

  return (
    <div className="body-panel" data-testid={`body-viewer-${part}`}>
      <div className="subpanel-toolbar body-toolbar-wrap">
        <div className="body-mode-tabs" role="tablist" aria-label="Body view mode">
          {modeTabs.map((tab) => (
            <button
              key={tab.id}
              type="button"
              role="tab"
              aria-selected={viewMode === tab.id}
              className={`body-mode-tab ${viewMode === tab.id ? "body-mode-tab-active" : ""}`}
              onClick={() => setViewMode(tab.id)}
              data-testid={`body-mode-${tab.id}`}
            >
              {tab.label}
            </button>
          ))}
        </div>

        <div className="body-meta-right">
          <div className="body-meta-pills">
            {compressionLabel ? (
              <span
                className="meta-chip meta-chip-compression mono"
                data-testid="body-compression-badge"
                title={`Content-Encoding: ${body.content_encoding}`}
              >
                {compressionLabel}
              </span>
            ) : (
              <span className="meta-chip mono">
                Wire: {formatBytes(body.total_wire_bytes)} ({body.total_wire_bytes.toLocaleString()} B)
              </span>
            )}
            {jsonParsed.ok && <span className="meta-chip meta-chip-accent">JSON</span>}
            {body.is_binary && <span className="meta-chip">Binary</span>}
          </div>

          {canCopyPayload && (
            <button type="button" className="btn-xs" onClick={handleCopy}>
              <CopyIcon size={11} />
              <span>{copied ? "Copied" : "Copy"}</span>
            </button>
          )}
        </div>
      </div>

      {body.decode_error && (
        <div
          className="body-decode-error-banner"
          role="alert"
          data-testid="body-decode-error-banner"
        >
          <AlertTriangleIcon size={14} className="decode-err-icon" />
          <div className="decode-err-copy">
            <strong>
              Body decode error{body.content_encoding ? ` (${body.content_encoding})` : ""}:
            </strong>{" "}
            <span className="mono">{body.decode_error}</span>
          </div>
        </div>
      )}

      {showStreamBanner && (
        <div className="body-warning-banner" role="status">
          <AlertTriangleIcon size={15} className="warning-icon" />
          <div className="warning-content">
            <div className="warning-title">
              {body.truncated || exceedsCap
                ? `Body truncated at capture cap (${formatBytes(body.captured_bytes)} of ${formatBytes(body.total_wire_bytes)} raw wire bytes)`
                : `Binary payload (${formatBytes(body.total_wire_bytes)} · ${body.total_wire_bytes.toLocaleString()} bytes)`}
            </div>
            <div className="warning-link-row">
              <a
                href={rawBodyUrl}
                className="body-stream-link mono"
                download={`flow-${flowId}-${part}.bin`}
              >
                {rawBodyUrl}
              </a>
              <button
                type="button"
                className="btn-xs"
                onClick={() => onCopy(rawBodyUrl)}
              >
                Copy URI
              </button>
              {hasEncoding && !body.decode_error && (
                <a
                  href={decodedBodyUrl}
                  className="btn-xs"
                  download={`flow-${flowId}-${part}-decoded.bin`}
                >
                  Decoded Stream
                </a>
              )}
            </div>
          </div>
        </div>
      )}

      {body.total_wire_bytes === 0 && !body.preview_utf8 && !body.hex_preview ? (
        <div className="inspector-empty-sub">Empty {part} body (0 bytes).</div>
      ) : viewMode === "pretty" ? (
        jsonParsed.ok ? (
          <JsonTreeView data={jsonParsed.value} onCopy={onCopy} />
        ) : isXmlOrHtml && body.preview_utf8 ? (
          <XmlHtmlBodyView source={body.preview_utf8} contentType={contentType} />
        ) : body.preview_utf8 !== null ? (
          <pre className="code-viewer mono">{body.preview_utf8}</pre>
        ) : (
          <div className="inspector-empty-sub">
            No UTF-8 text preview available. Switch to <strong>Hex</strong> or stream bytes via{" "}
            <code className="inline-code">{rawBodyUrl}</code>.
          </div>
        )
      ) : viewMode === "form" ? (
        <FormBodyView text={body.preview_utf8} contentType={contentType} onCopy={onCopy} />
      ) : viewMode === "preview" ? (
        isImage ? (
          <ImageBodyView
            flowId={flowId}
            part={part}
            body={body}
            contentType={contentType}
          />
        ) : isXmlOrHtml && body.preview_utf8 ? (
          <XmlHtmlBodyView source={body.preview_utf8} contentType={contentType} />
        ) : (
          <div className="inspector-empty-sub" data-testid="preview-unsupported">
            Visual preview is available for image and HTML/XML payloads. Current type:{" "}
            <code className="inline-code">{contentType ?? "unknown"}</code>.
          </div>
        )
      ) : viewMode === "hex" ? (
        <HexBodyView
          hexPreview={body.hex_preview}
          previewUtf8={body.preview_utf8}
          totalWireBytes={body.total_wire_bytes}
          onCopy={onCopy}
        />
      ) : body.preview_utf8 !== null ? (
        <pre className="code-viewer mono" data-testid="raw-body-viewer">
          {body.preview_utf8}
        </pre>
      ) : (
        <div className="inspector-empty-sub">
          No UTF-8 raw preview available. Switch to <strong>Hex</strong> or stream bytes via{" "}
          <code className="inline-code">{rawBodyUrl}</code>.
        </div>
      )}
    </div>
  );
}
