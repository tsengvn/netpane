import { useEffect, useMemo, useState, type FormEvent } from "react";
import type {
  BlockMode,
  NetworkPresetId,
  RuleAction,
  RuleDraftPrefill,
  RuleEntry,
  RulesSnapshot,
  ScriptConsoleEntry,
  ScriptTestRequest,
  ScriptTestResponse,
  ThrottleProfile,
} from "../types/netpane";
import {
  formatCustomHeadersText,
  formatFrameTimestamp,
  isValidIpAddress,
  isValidIpv6,
  parseCustomHeadersText,
} from "../utils/format";
import { SCRIPT_TEMPLATES, type ScriptTemplate } from "../utils/phase8Helpers";
import {
  THROTTLE_PRESETS,
  createProfileForPreset,
  formatThrottleProfileSummary,
  getThrottlePresetLabel,
} from "../utils/throttlePresets";
import {
  AlertTriangleIcon,
  CheckIcon,
  ChevronDownIcon,
  CloseIcon,
  CodeIcon,
  EditIcon,
  PlayIcon,
  PlusIcon,
  RefreshIcon,
  SlidersIcon,
  TerminalIcon,
  TrashIcon,
} from "./Icons";

export type RuleCategoryTab =
  | "all"
  | "map_local"
  | "map_remote"
  | "block_allow"
  | "dns_spoof"
  | "breakpoint"
  | "throttle"
  | "script"
  | "ssl";

export interface RulesManagerDrawerProps {
  open: boolean;
  rulesSnapshot: RulesSnapshot | null;
  saving: boolean;
  error: string | null;
  draftPrefill?: RuleDraftPrefill | null;
  prefillNonce?: number;
  scriptLogs?: ScriptConsoleEntry[];
  scriptLogsLoading?: boolean;
  onClose: () => void;
  onUpsertRule: (rule: RuleEntry) => Promise<RulesSnapshot | null>;
  onDeleteRule: (ruleId: string) => Promise<RulesSnapshot | null>;
  onUpdateSslSettings: (
    sslProxyingEnabled?: boolean,
    honorSystemBypass?: boolean,
  ) => Promise<RulesSnapshot | null>;
  onTestScript?: (req: ScriptTestRequest) => Promise<ScriptTestResponse>;
  onRefreshScriptLogs?: () => Promise<ScriptConsoleEntry[]>;
  onClearScriptLogs?: () => Promise<void>;
}

const HTTP_METHOD_OPTIONS = ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"] as const;

const CATEGORY_TABS: { id: RuleCategoryTab; label: string }[] = [
  { id: "all", label: "All" },
  { id: "map_local", label: "Map Local" },
  { id: "map_remote", label: "Map Remote" },
  { id: "block_allow", label: "Block / Allow" },
  { id: "dns_spoof", label: "DNS Spoof" },
  { id: "breakpoint", label: "Breakpoints" },
  { id: "throttle", label: "Throttle" },
  { id: "script", label: "Scripting (JS)" },
  { id: "ssl", label: "SSL Proxying" },
];

export function defaultPriorityForAction(kind: RuleAction["kind"]): number {
  switch (kind) {
    case "allow":
      return 300;
    case "ssl_exclude":
      return 200;
    case "block":
      return 150;
    case "breakpoint":
      return 120;
    case "script":
      return 115;
    case "throttle":
      return 110;
    default:
      return 100;
  }
}

function categoryForAction(kind: RuleAction["kind"]): RuleCategoryTab {
  switch (kind) {
    case "map_local":
      return "map_local";
    case "map_remote":
      return "map_remote";
    case "block":
    case "allow":
      return "block_allow";
    case "dns_spoof":
      return "dns_spoof";
    case "breakpoint":
      return "breakpoint";
    case "throttle":
      return "throttle";
    case "script":
      return "script";
    case "ssl_include":
    case "ssl_exclude":
      return "ssl";
  }
}

function matchesCategory(rule: RuleEntry, category: RuleCategoryTab): boolean {
  if (category === "all") return true;
  return categoryForAction(rule.action.kind) === category;
}

function formatSourceBadge(source: RuleEntry["source"]): { label: string; className: string } {
  switch (source) {
    case "mcp":
      return { label: "[MCP]", className: "rule-source-badge rule-source-mcp" };
    case "builtin":
      return { label: "[Built-in]", className: "rule-source-badge rule-source-builtin" };
    default:
      return { label: "[User]", className: "rule-source-badge rule-source-user" };
  }
}

function formatRuleActionPill(action: RuleAction): { label: string; className: string } {
  switch (action.kind) {
    case "map_local": {
      const statusSuffix =
        action.status_code !== undefined && action.status_code !== 200
          ? ` (${action.status_code})`
          : "";
      return {
        label: `Map Local${statusSuffix}`,
        className: "rule-action-pill rule-action-map-local",
      };
    }
    case "map_remote":
      return {
        label: "Map Remote",
        className: "rule-action-pill rule-action-map-remote",
      };
    case "block": {
      const mode = action.mode ?? "status403";
      const label =
        mode === "drop_connection"
          ? "Block Drop"
          : mode === "status404"
            ? "Block 404"
            : "Block 403";
      return {
        label,
        className: "rule-action-pill rule-action-block",
      };
    }
    case "allow":
      return {
        label: "Allow",
        className: "rule-action-pill rule-action-allow",
      };
    case "dns_spoof":
      return {
        label: `DNS → ${action.target_ip}`,
        className: "rule-action-pill rule-action-dns",
      };
    case "breakpoint": {
      const req = action.intercept_request !== false;
      const res = action.intercept_response !== false;
      const label = req && res ? "BP Req+Res" : req ? "BP Req" : "BP Res";
      return {
        label,
        className: "rule-action-pill rule-action-breakpoint",
      };
    }
    case "throttle": {
      const p = action.profile;
      const label =
        p.preset === "offline"
          ? "Throttle: Offline"
          : p.preset === "custom"
            ? `Throttle (${p.latency_ms} ms)`
            : `Throttle: ${getThrottlePresetLabel(p.preset)}`;
      return {
        label,
        className: "rule-action-pill rule-action-throttle",
      };
    }
    case "script": {
      const req = action.intercept_request !== false;
      const res = action.intercept_response !== false;
      const label = req && res ? "JS Req+Res" : req ? "JS Req" : "JS Res";
      return {
        label,
        className: "rule-action-pill rule-action-script",
      };
    }
    case "ssl_include":
      return {
        label: "SSL Decrypt",
        className: "rule-action-pill rule-action-include",
      };
    case "ssl_exclude":
      return {
        label: "SSL Bypass",
        className: "rule-action-pill rule-action-exclude",
      };
  }
}

function formatRuleTargetDetail(action: RuleAction): string | null {
  switch (action.kind) {
    case "map_local": {
      const headerCount = action.headers?.length ?? 0;
      const suffix = headerCount > 0 ? ` · ${headerCount} hdr${headerCount === 1 ? "" : "s"}` : "";
      return `→ ${action.local_path}${suffix}`;
    }
    case "map_remote": {
      const schemePrefix = action.target_scheme ? `${action.target_scheme}://` : "";
      const rawHost =
        action.target_host.startsWith("[") && action.target_host.endsWith("]")
          ? action.target_host.slice(1, -1)
          : action.target_host;
      const displayHost = rawHost.includes(":") ? `[${rawHost}]` : rawHost;
      const portSuffix = action.target_port ? `:${action.target_port}` : "";
      const rewrite =
        action.path_prefix_from || action.path_prefix_to
          ? ` (${action.path_prefix_from ?? ""} → ${action.path_prefix_to ?? ""})`
          : "";
      return `→ ${schemePrefix}${displayHost}${portSuffix}${rewrite}`;
    }
    case "dns_spoof":
      return `→ ${action.target_ip}`;
    case "throttle":
      return `→ ${formatThrottleProfileSummary(action.profile)}`;
    case "script": {
      const firstLine =
        action.code
          .split(/\r?\n/)
          .map((l) => l.trim())
          .find((l) => l.length > 0) ?? "JS script";
      return `→ ${firstLine.slice(0, 56)}${firstLine.length > 56 ? "…" : ""}`;
    }
    default:
      return null;
  }
}

function makeRuleId(actionKind: RuleAction["kind"], seedText: string): string {
  const slug =
    seedText
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, "-")
      .replace(/^-+|-+$/g, "")
      .slice(0, 28) || "rule";
  return `user-${actionKind}-${slug}-${Date.now().toString(36)}`;
}

function buildDefaultRuleName(
  actionKind: RuleAction["kind"],
  hostGlob: string,
  pathGlob: string,
  targetHost: string,
  targetIp: string,
): string {
  const target = hostGlob || pathGlob || "*";
  switch (actionKind) {
    case "ssl_include":
      return `Decrypt ${target}`;
    case "ssl_exclude":
      return `Bypass ${target}`;
    case "map_local":
      return `Map Local ${hostGlob}${pathGlob}`;
    case "map_remote":
      return `Map Remote ${target} → ${targetHost || "target"}`;
    case "block":
      return `Block ${target}`;
    case "allow":
      return `Allow ${target}`;
    case "dns_spoof":
      return `DNS ${target} → ${targetIp}`;
    case "breakpoint":
      return `Breakpoint ${hostGlob}${pathGlob || ""}`.trim();
    case "throttle":
      return `Throttle ${target}`;
    case "script":
      return `Script ${target}`;
  }
}

function normalizeIpInput(raw: string): string {
  const trimmed = raw.trim();
  if (trimmed.startsWith("[") && trimmed.endsWith("]")) {
    return trimmed.slice(1, -1);
  }
  return trimmed;
}

export function RulesManagerDrawer({
  open,
  rulesSnapshot,
  saving,
  error,
  draftPrefill = null,
  prefillNonce = 0,
  scriptLogs = [],
  scriptLogsLoading = false,
  onClose,
  onUpsertRule,
  onDeleteRule,
  onUpdateSslSettings,
  onTestScript,
  onRefreshScriptLogs,
  onClearScriptLogs,
}: RulesManagerDrawerProps) {
  const [activeCategory, setActiveCategory] = useState<RuleCategoryTab>("all");
  const [showBuiltinHosts, setShowBuiltinHosts] = useState(false);

  // Edit tracking
  const [editingRuleId, setEditingRuleId] = useState<string | null>(null);
  const [editingRuleEnabled, setEditingRuleEnabled] = useState(true);
  const [editingRuleSource, setEditingRuleSource] = useState<RuleEntry["source"]>("user");

  // Common form fields
  const [actionKind, setActionKind] = useState<RuleAction["kind"]>("ssl_include");
  const [ruleName, setRuleName] = useState("");
  const [hostGlob, setHostGlob] = useState("");
  const [pathGlob, setPathGlob] = useState("");
  const [method, setMethod] = useState("");
  const [priorityText, setPriorityText] = useState("100");
  const [priorityDirty, setPriorityDirty] = useState(false);

  // Map Local fields
  const [localPath, setLocalPath] = useState("");
  const [statusCodeText, setStatusCodeText] = useState("200");
  const [customHeadersText, setCustomHeadersText] = useState("");

  // Map Remote fields
  const [targetScheme, setTargetScheme] = useState("");
  const [targetHost, setTargetHost] = useState("");
  const [targetPortText, setTargetPortText] = useState("");
  const [pathPrefixFrom, setPathPrefixFrom] = useState("");
  const [pathPrefixTo, setPathPrefixTo] = useState("");
  const [preserveOriginalHostHeader, setPreserveOriginalHostHeader] = useState(false);

  // Block fields
  const [blockMode, setBlockMode] = useState<BlockMode>("status403");

  // DNS Spoof fields
  const [targetIp, setTargetIp] = useState("");

  // Breakpoint fields
  const [interceptRequest, setInterceptRequest] = useState(true);
  const [interceptResponse, setInterceptResponse] = useState(true);

  // Throttle fields
  const [throttlePreset, setThrottlePreset] = useState<NetworkPresetId>("slow3g");
  const [throttleLatencyText, setThrottleLatencyText] = useState("400");
  const [throttleJitterText, setThrottleJitterText] = useState("60");
  const [throttleDownloadText, setThrottleDownloadText] = useState("400");
  const [throttleUploadText, setThrottleUploadText] = useState("400");
  const [throttlePacketLossText, setThrottlePacketLossText] = useState("0");

  // JS Scripting fields & sandbox tester state
  const [scriptCode, setScriptCode] = useState(SCRIPT_TEMPLATES[0].code);
  const [scriptInterceptRequest, setScriptInterceptRequest] = useState(true);
  const [scriptInterceptResponse, setScriptInterceptResponse] = useState(true);
  const [sandboxPhase, setSandboxPhase] = useState<"request" | "response">("request");
  const [sandboxMethod, setSandboxMethod] = useState("POST");
  const [sandboxUrl, setSandboxUrl] = useState("https://api.example.com/v1/orders");
  const [sandboxBody, setSandboxBody] = useState('{"orderId":"ord_42","total":1999}');
  const [sandboxRunning, setSandboxRunning] = useState(false);
  const [sandboxResult, setSandboxResult] = useState<ScriptTestResponse | null>(null);
  const [sandboxError, setSandboxError] = useState<string | null>(null);

  // Client-side validation error
  const [validationError, setValidationError] = useState<string | null>(null);

  const applyThrottleDraft = (profile: ThrottleProfile) => {
    setThrottlePreset(profile.preset);
    setThrottleLatencyText(String(profile.latency_ms));
    setThrottleJitterText(String(profile.jitter_ms));
    setThrottleDownloadText(String(profile.download_kbps));
    setThrottleUploadText(String(profile.upload_kbps));
    setThrottlePacketLossText(String(profile.packet_loss_pct));
  };

  const resetFormFields = (nextKind: RuleAction["kind"]) => {
    setEditingRuleId(null);
    setEditingRuleEnabled(true);
    setEditingRuleSource("user");
    setActionKind(nextKind);
    setRuleName("");
    setHostGlob("");
    setPathGlob("");
    setMethod("");
    setPriorityText(String(defaultPriorityForAction(nextKind)));
    setPriorityDirty(false);
    setLocalPath("");
    setStatusCodeText("200");
    setCustomHeadersText("");
    setTargetScheme("");
    setTargetHost("");
    setTargetPortText("");
    setPathPrefixFrom("");
    setPathPrefixTo("");
    setPreserveOriginalHostHeader(false);
    setBlockMode("status403");
    setTargetIp("");
    setInterceptRequest(true);
    setInterceptResponse(true);
    applyThrottleDraft(createProfileForPreset("slow3g"));
    setScriptCode(SCRIPT_TEMPLATES[0].code);
    setScriptInterceptRequest(true);
    setScriptInterceptResponse(true);
    setSandboxResult(null);
    setSandboxError(null);
    setValidationError(null);
  };

  // Apply external draft prefill from 1-click flow actions (Map Local… / Map Remote… / Breakpoint…)
  useEffect(() => {
    if (!open || !draftPrefill) {
      return;
    }
    setEditingRuleId(null);
    setEditingRuleEnabled(true);
    setEditingRuleSource("user");
    setActionKind(draftPrefill.actionKind);
    setActiveCategory(categoryForAction(draftPrefill.actionKind));
    setRuleName(draftPrefill.name ?? "");
    setHostGlob(draftPrefill.host_glob ?? "");
    setPathGlob(draftPrefill.path_glob ?? "");
    setMethod(draftPrefill.method ?? "");
    setPriorityText(String(defaultPriorityForAction(draftPrefill.actionKind)));
    setPriorityDirty(false);
    setLocalPath("");
    setStatusCodeText("200");
    setCustomHeadersText("");
    setTargetScheme("");
    setTargetHost("");
    setTargetPortText("");
    setPathPrefixFrom("");
    setPathPrefixTo("");
    setPreserveOriginalHostHeader(false);
    setBlockMode("status403");
    setTargetIp("");
    setInterceptRequest(draftPrefill.intercept_request ?? true);
    setInterceptResponse(draftPrefill.intercept_response ?? true);
    applyThrottleDraft(draftPrefill.throttle_profile ?? createProfileForPreset("slow3g"));
    setScriptCode(draftPrefill.code ?? SCRIPT_TEMPLATES[0].code);
    setScriptInterceptRequest(draftPrefill.intercept_request ?? true);
    setScriptInterceptResponse(draftPrefill.intercept_response ?? true);
    setSandboxResult(null);
    setSandboxError(null);
    setValidationError(null);
  }, [open, draftPrefill, prefillNonce]);

  useEffect(() => {
    if (open && (activeCategory === "script" || actionKind === "script") && onRefreshScriptLogs) {
      void onRefreshScriptLogs();
    }
  }, [open, activeCategory, actionKind, onRefreshScriptLogs]);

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

  const rules = useMemo(() => rulesSnapshot?.rules ?? [], [rulesSnapshot]);

  // Keep editingRuleEnabled synced if the edited rule is toggled while open in the editor.
  useEffect(() => {
    if (!editingRuleId) {
      return;
    }
    const current = rules.find((r) => r.id === editingRuleId);
    if (current) {
      setEditingRuleEnabled(current.enabled);
    }
  }, [editingRuleId, rules]);

  const categoryCounts = useMemo(() => {
    const counts: Record<RuleCategoryTab, number> = {
      all: rules.length,
      map_local: 0,
      map_remote: 0,
      block_allow: 0,
      dns_spoof: 0,
      breakpoint: 0,
      throttle: 0,
      script: 0,
      ssl: 0,
    };
    for (const rule of rules) {
      counts[categoryForAction(rule.action.kind)] += 1;
    }
    return counts;
  }, [rules]);

  const visibleRules = useMemo(
    () => rules.filter((r) => matchesCategory(r, activeCategory)),
    [rules, activeCategory],
  );

  if (!open) {
    return null;
  }

  const sslEnabled = rulesSnapshot?.ssl_proxying_enabled ?? false;
  const honorSystemBypass = rulesSnapshot?.honor_system_bypass ?? true;
  const builtinBypassHosts = rulesSnapshot?.builtin_bypass_hosts ?? [];
  const showSslSettings = activeCategory === "all" || activeCategory === "ssl";
  const supportsPathAndMethod =
    actionKind === "map_local" ||
    actionKind === "map_remote" ||
    actionKind === "block" ||
    actionKind === "allow" ||
    actionKind === "breakpoint" ||
    actionKind === "throttle" ||
    actionKind === "script";

  const handleActionKindChange = (nextKind: RuleAction["kind"]) => {
    setActionKind(nextKind);
    setValidationError(null);
    if (!priorityDirty && !editingRuleId) {
      setPriorityText(String(defaultPriorityForAction(nextKind)));
    }
  };

  const handleCategoryTabClick = (tab: RuleCategoryTab) => {
    setActiveCategory(tab);
    setValidationError(null);
    if (editingRuleId) {
      return;
    }
    if (tab === "map_local") {
      handleActionKindChange("map_local");
    } else if (tab === "map_remote") {
      handleActionKindChange("map_remote");
    } else if (tab === "block_allow") {
      if (actionKind !== "block" && actionKind !== "allow") {
        handleActionKindChange("block");
      }
    } else if (tab === "dns_spoof") {
      handleActionKindChange("dns_spoof");
    } else if (tab === "breakpoint") {
      handleActionKindChange("breakpoint");
    } else if (tab === "throttle") {
      handleActionKindChange("throttle");
    } else if (tab === "script") {
      handleActionKindChange("script");
    } else if (tab === "ssl") {
      if (actionKind !== "ssl_include" && actionKind !== "ssl_exclude") {
        handleActionKindChange("ssl_include");
      }
    }
  };

  const handleStartEdit = (rule: RuleEntry) => {
    setEditingRuleId(rule.id);
    setEditingRuleEnabled(rule.enabled);
    setEditingRuleSource(rule.source);
    setActionKind(rule.action.kind);
    setRuleName(rule.name);
    setHostGlob(rule.match_spec.host_glob ?? "");
    setPathGlob(rule.match_spec.path_glob ?? "");
    setMethod(rule.match_spec.method ?? "");
    setPriorityText(String(rule.priority));
    setPriorityDirty(true);
    setValidationError(null);

    // Reset all non-applicable action fields before populating the selected rule's action
    setLocalPath("");
    setStatusCodeText("200");
    setCustomHeadersText("");
    setTargetScheme("");
    setTargetHost("");
    setTargetPortText("");
    setPathPrefixFrom("");
    setPathPrefixTo("");
    setPreserveOriginalHostHeader(false);
    setBlockMode("status403");
    setTargetIp("");
    setInterceptRequest(true);
    setInterceptResponse(true);
    applyThrottleDraft(createProfileForPreset("slow3g"));

    if (rule.action.kind === "map_local") {
      setLocalPath(rule.action.local_path);
      setStatusCodeText(String(rule.action.status_code ?? 200));
      setCustomHeadersText(formatCustomHeadersText(rule.action.headers));
    } else if (rule.action.kind === "map_remote") {
      setTargetScheme(rule.action.target_scheme ?? "");
      setTargetHost(rule.action.target_host);
      setTargetPortText(
        rule.action.target_port !== null && rule.action.target_port !== undefined
          ? String(rule.action.target_port)
          : "",
      );
      setPathPrefixFrom(rule.action.path_prefix_from ?? "");
      setPathPrefixTo(rule.action.path_prefix_to ?? "");
      setPreserveOriginalHostHeader(Boolean(rule.action.preserve_original_host_header));
    } else if (rule.action.kind === "block") {
      setBlockMode(rule.action.mode ?? "status403");
    } else if (rule.action.kind === "dns_spoof") {
      setTargetIp(rule.action.target_ip);
    } else if (rule.action.kind === "breakpoint") {
      setInterceptRequest(rule.action.intercept_request !== false);
      setInterceptResponse(rule.action.intercept_response !== false);
    } else if (rule.action.kind === "throttle") {
      applyThrottleDraft(rule.action.profile);
    } else if (rule.action.kind === "script") {
      setScriptCode(rule.action.code);
      setScriptInterceptRequest(rule.action.intercept_request !== false);
      setScriptInterceptResponse(rule.action.intercept_response !== false);
      setSandboxResult(null);
      setSandboxError(null);
    }
  };

  const handleInsertTemplate = (template: ScriptTemplate) => {
    setScriptCode(template.code);
    setScriptInterceptRequest(template.intercept_request);
    setScriptInterceptResponse(template.intercept_response);
    setSandboxPhase(template.samplePhase);
    setSandboxMethod(template.sampleMethod);
    setSandboxUrl(template.sampleUrl);
    setSandboxBody(
      template.samplePhase === "response"
        ? template.sampleResponseBody
        : template.sampleRequestBody,
    );
    setSandboxResult(null);
    setSandboxError(null);
    setValidationError(null);
  };

  const handleRunSandboxTest = async () => {
    if (!onTestScript) return;
    if (!scriptCode.trim()) {
      setSandboxError("Enter JavaScript code before running a sandbox test.");
      return;
    }
    setSandboxRunning(true);
    setSandboxError(null);
    try {
      const req: ScriptTestRequest = {
        code: scriptCode,
        phase: sandboxPhase,
        method: sandboxMethod.trim().toUpperCase() || "GET",
        url: sandboxUrl.trim() || "https://api.example.com/v1/test",
        request_headers: [
          ["Host", "api.example.com"],
          ["Content-Type", "application/json"],
        ],
        request_body: sandboxPhase === "request" ? sandboxBody || null : null,
        status_code: sandboxPhase === "response" ? 200 : null,
        response_headers:
          sandboxPhase === "response" ? [["Content-Type", "application/json"]] : [],
        response_body: sandboxPhase === "response" ? sandboxBody || null : null,
      };
      const result = await onTestScript(req);
      setSandboxResult(result);
    } catch (err: unknown) {
      setSandboxError(err instanceof Error ? err.message : "Sandbox test failed.");
    } finally {
      setSandboxRunning(false);
    }
  };

  const canSubmit = (() => {
    if (saving) return false;
    const hasHost = Boolean(hostGlob.trim());
    const hasPath = Boolean(pathGlob.trim());

    switch (actionKind) {
      case "ssl_include":
      case "ssl_exclude":
        return hasHost;
      case "map_local":
        return (hasHost || hasPath) && Boolean(localPath.trim());
      case "map_remote":
        return (hasHost || hasPath) && Boolean(targetHost.trim());
      case "block":
      case "allow":
      case "breakpoint":
      case "throttle":
        return hasHost || hasPath;
      case "script":
        return (hasHost || hasPath) && Boolean(scriptCode.trim());
      case "dns_spoof":
        return hasHost && Boolean(targetIp.trim());
    }
  })();

  const handleSubmit = async (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    setValidationError(null);

    const trimmedHost = hostGlob.trim();
    const trimmedPath = pathGlob.trim();
    const trimmedMethod = method.trim().toUpperCase();

    if (
      (actionKind === "ssl_include" ||
        actionKind === "ssl_exclude" ||
        actionKind === "dns_spoof") &&
      !trimmedHost
    ) {
      setValidationError("Host Wildcard is required for this rule type.");
      return;
    }
    if (supportsPathAndMethod && !trimmedHost && !trimmedPath) {
      setValidationError("Provide at least a Host Wildcard or Path Wildcard.");
      return;
    }

    const parsedPriority = Number.parseInt(priorityText.trim(), 10);
    const priority = Number.isFinite(parsedPriority)
      ? parsedPriority
      : defaultPriorityForAction(actionKind);

    let action: RuleAction;

    if (actionKind === "ssl_include") {
      action = { kind: "ssl_include" };
    } else if (actionKind === "ssl_exclude") {
      action = { kind: "ssl_exclude" };
    } else if (actionKind === "allow") {
      action = { kind: "allow" };
    } else if (actionKind === "block") {
      action = { kind: "block", mode: blockMode };
    } else if (actionKind === "map_local") {
      const trimmedLocalPath = localPath.trim();
      if (!trimmedLocalPath) {
        setValidationError("Local File or Directory Path is required.");
        return;
      }
      const parsedStatus = statusCodeText.trim()
        ? Number.parseInt(statusCodeText.trim(), 10)
        : 200;
      if (!Number.isInteger(parsedStatus) || parsedStatus < 100 || parsedStatus > 599) {
        setValidationError("Status Code must be an integer between 100 and 599.");
        return;
      }
      const parsedHeaders = parseCustomHeadersText(customHeadersText);
      if (parsedHeaders.error) {
        setValidationError(parsedHeaders.error);
        return;
      }
      action = {
        kind: "map_local",
        local_path: trimmedLocalPath,
        status_code: parsedStatus,
        ...(parsedHeaders.headers.length > 0 ? { headers: parsedHeaders.headers } : {}),
      };
    } else if (actionKind === "map_remote") {
      const trimmedTargetHost = targetHost.trim();
      if (!trimmedTargetHost) {
        setValidationError("Target Host is required for Map Remote rules.");
        return;
      }
      if (/[\s/?#@]/.test(trimmedTargetHost)) {
        setValidationError("Target Host contains invalid characters (enter hostname or IP only).");
        return;
      }
      if (trimmedTargetHost.startsWith("[") || trimmedTargetHost.endsWith("]")) {
        if (
          !(trimmedTargetHost.startsWith("[") && trimmedTargetHost.endsWith("]")) ||
          !isValidIpv6(trimmedTargetHost)
        ) {
          setValidationError(
            "Target Host must not include ':port' — enter the port in Target Port (only bracketed IPv6 literals like [::1] are allowed).",
          );
          return;
        }
      } else if (trimmedTargetHost.includes(":") && !isValidIpv6(trimmedTargetHost)) {
        setValidationError(
          "Target Host must not include ':port' — put the port in the Target Port field instead.",
        );
        return;
      }
      let parsedPort: number | null = null;
      if (targetPortText.trim()) {
        const portNum = Number.parseInt(targetPortText.trim(), 10);
        if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
          setValidationError("Target Port must be an integer between 1 and 65535.");
          return;
        }
        parsedPort = portNum;
      }
      action = {
        kind: "map_remote",
        target_scheme: targetScheme.trim() || null,
        target_host: trimmedTargetHost,
        target_port: parsedPort,
        path_prefix_from: pathPrefixFrom.trim() || null,
        path_prefix_to: pathPrefixTo.trim() || null,
        preserve_original_host_header: preserveOriginalHostHeader,
      };
    } else if (actionKind === "breakpoint") {
      if (!interceptRequest && !interceptResponse) {
        setValidationError(
          "Select at least one phase to pause: Intercept Request and/or Intercept Response.",
        );
        return;
      }
      action = {
        kind: "breakpoint",
        intercept_request: interceptRequest,
        intercept_response: interceptResponse,
      };
    } else if (actionKind === "throttle") {
      const latencyMs = Number(throttleLatencyText.trim() || "0");
      const jitterMs = Number(throttleJitterText.trim() || "0");
      const downloadKbps = Number(throttleDownloadText.trim() || "0");
      const uploadKbps = Number(throttleUploadText.trim() || "0");
      const packetLossPct = Number(throttlePacketLossText.trim() || "0");
      if (
        !Number.isFinite(latencyMs) ||
        latencyMs < 0 ||
        !Number.isFinite(jitterMs) ||
        jitterMs < 0 ||
        !Number.isFinite(downloadKbps) ||
        downloadKbps < 0 ||
        !Number.isFinite(uploadKbps) ||
        uploadKbps < 0
      ) {
        setValidationError(
          "Throttle latency, jitter, download, and upload must be non-negative numbers.",
        );
        return;
      }
      if (!Number.isFinite(packetLossPct) || packetLossPct < 0 || packetLossPct > 100) {
        setValidationError("Throttle packet loss must be between 0 and 100%.");
        return;
      }
      action = {
        kind: "throttle",
        profile: {
          enabled: throttlePreset !== "none",
          preset: throttlePreset,
          latency_ms: Math.round(latencyMs),
          jitter_ms: Math.round(jitterMs),
          download_kbps: Math.round(downloadKbps),
          upload_kbps: Math.round(uploadKbps),
          packet_loss_pct: packetLossPct,
        },
      };
    } else if (actionKind === "script") {
      if (!scriptInterceptRequest && !scriptInterceptResponse) {
        setValidationError(
          "Select at least one script hook phase: Intercept Request and/or Intercept Response.",
        );
        return;
      }
      if (!scriptCode.trim()) {
        setValidationError("JavaScript code is required for Script rules.");
        return;
      }
      action = {
        kind: "script",
        code: scriptCode,
        intercept_request: scriptInterceptRequest,
        intercept_response: scriptInterceptResponse,
      };
    } else {
      const normalizedIp = normalizeIpInput(targetIp);
      if (!isValidIpAddress(normalizedIp)) {
        setValidationError("Enter a valid IPv4 or IPv6 address (e.g. 127.0.0.1 or ::1).");
        return;
      }
      action = {
        kind: "dns_spoof",
        target_ip: normalizedIp,
      };
    }

    const name =
      ruleName.trim() ||
      buildDefaultRuleName(
        actionKind,
        trimmedHost,
        supportsPathAndMethod ? trimmedPath : "",
        targetHost.trim(),
        normalizeIpInput(targetIp),
      );

    const ruleEntry: RuleEntry = {
      id: editingRuleId ?? makeRuleId(actionKind, trimmedHost || trimmedPath || name),
      name,
      enabled: editingRuleId ? editingRuleEnabled : true,
      source: editingRuleId ? editingRuleSource : "user",
      priority,
      match_spec: {
        host_glob: trimmedHost || null,
        path_glob: supportsPathAndMethod && trimmedPath ? trimmedPath : null,
        method: supportsPathAndMethod && trimmedMethod ? trimmedMethod : null,
      },
      action,
    };

    const updated = await onUpsertRule(ruleEntry);
    if (updated) {
      resetFormFields(actionKind);
    }
  };

  return (
    <div
      className="drawer-backdrop"
      role="presentation"
      onClick={onClose}
      data-testid="ssl-rules-backdrop"
    >
      <aside
        className="drawer-panel rules-manager-drawer ssl-rules-drawer"
        role="dialog"
        aria-modal="true"
        aria-labelledby="rules-manager-title"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="drawer-header">
          <div className="modal-title-group">
            <SlidersIcon size={16} className="drawer-title-icon" />
            <div>
              <h2 id="rules-manager-title" className="modal-title">
                Traffic &amp; SSL Proxying Rules
              </h2>
              <p className="modal-subtitle">
                Manage Map Local mocks, Map Remote redirects, Block/Allow lists, DNS spoofing, and
                SSL MITM decryption.
              </p>
            </div>
          </div>
          <button
            type="button"
            className="btn-icon-close"
            onClick={onClose}
            aria-label="Close rules manager drawer"
          >
            <CloseIcon size={12} />
          </button>
        </div>

        <div className="rules-category-bar" role="tablist" aria-label="Rule categories">
          {CATEGORY_TABS.map((tab) => {
            const active = activeCategory === tab.id;
            return (
              <button
                key={tab.id}
                type="button"
                role="tab"
                aria-selected={active}
                className={`rules-cat-tab ${active ? "rules-cat-tab-active" : ""}`}
                onClick={() => handleCategoryTabClick(tab.id)}
                data-testid={`rules-tab-${tab.id}`}
              >
                <span>{tab.label}</span>
                <span className="rules-cat-count mono">{categoryCounts[tab.id]}</span>
              </button>
            );
          })}
        </div>

        <div className="drawer-body">
          {error && (
            <div className="alert-banner alert-banner-error" role="alert">
              <AlertTriangleIcon size={14} />
              <span>{error}</span>
            </div>
          )}

          {showSslSettings && (
            <section className="drawer-section" aria-label="SSL Proxying Settings">
              <label className="setting-toggle-row">
                <div className="setting-toggle-copy">
                  <span className="setting-toggle-title">Enable SSL Proxying</span>
                  <span className="setting-toggle-desc">
                    Decrypt TLS traffic for hosts matching an enabled Include rule.
                  </span>
                </div>
                <input
                  type="checkbox"
                  className="toggle-checkbox"
                  checked={sslEnabled}
                  disabled={saving}
                  onChange={(e) => void onUpdateSslSettings(e.target.checked, undefined)}
                  aria-label="Enable SSL Proxying"
                />
              </label>

              <div className="setting-toggle-block">
                <label className="setting-toggle-row">
                  <div className="setting-toggle-copy">
                    <span className="setting-toggle-title">Honor OS &amp; Pinning Bypass List</span>
                    <span className="setting-toggle-desc">
                      Automatically tunnel system connectivity &amp; pinned update hosts.
                    </span>
                  </div>
                  <input
                    type="checkbox"
                    className="toggle-checkbox"
                    checked={honorSystemBypass}
                    disabled={saving}
                    onChange={(e) => void onUpdateSslSettings(undefined, e.target.checked)}
                    aria-label="Honor OS & Pinning Bypass List"
                  />
                </label>

                <button
                  type="button"
                  className="collapsible-trigger"
                  aria-expanded={showBuiltinHosts}
                  onClick={() => setShowBuiltinHosts((prev) => !prev)}
                >
                  <ChevronDownIcon
                    size={12}
                    className={`collapsible-chevron ${
                      showBuiltinHosts ? "collapsible-chevron-open" : ""
                    }`}
                  />
                  <span>Built-in bypass hosts ({builtinBypassHosts.length})</span>
                </button>

                {showBuiltinHosts && (
                  <div className="builtin-hosts-list" data-testid="builtin-bypass-list">
                    {builtinBypassHosts.length === 0 ? (
                      <span className="source-empty">No built-in bypass hosts configured.</span>
                    ) : (
                      builtinBypassHosts.map((host) => (
                        <span key={host} className="meta-chip mono">
                          {host}
                        </span>
                      ))
                    )}
                  </div>
                )}
              </div>
            </section>
          )}

          <section className="drawer-section" aria-label={editingRuleId ? "Edit Rule" : "Add Rule"}>
            <div className="drawer-section-heading">
              <span>{editingRuleId ? "Edit Rule" : "Create Rule"}</span>
              {editingRuleId && (
                <button
                  type="button"
                  className="btn-xs"
                  onClick={() => resetFormFields(actionKind)}
                >
                  Cancel Edit
                </button>
              )}
            </div>

            {validationError && (
              <div
                className="alert-banner alert-banner-error"
                role="alert"
                data-testid="rule-form-validation-error"
              >
                <AlertTriangleIcon size={14} />
                <span>{validationError}</span>
              </div>
            )}

            <form className="add-rule-form" onSubmit={(e) => void handleSubmit(e)}>
              <div className="rule-form-row">
                <div className="form-field form-field-grow">
                  <label htmlFor="ssl-rule-action" className="form-label">
                    Action
                  </label>
                  <select
                    id="ssl-rule-action"
                    className="select-input"
                    value={actionKind}
                    onChange={(e) => handleActionKindChange(e.target.value as RuleAction["kind"])}
                    aria-label="Rule Action"
                  >
                    <option value="map_local">Map Local (File / Directory)</option>
                    <option value="map_remote">Map Remote (Redirect)</option>
                    <option value="block">Block</option>
                    <option value="allow">Allow (Override Block)</option>
                    <option value="dns_spoof">DNS Spoof (Override IP)</option>
                    <option value="breakpoint">Breakpoint (Pause &amp; Edit)</option>
                    <option value="throttle">Throttle (Network Conditions)</option>
                    <option value="script">Scripting (JS)</option>
                    <option value="ssl_include">Decrypt (Include)</option>
                    <option value="ssl_exclude">Bypass (Exclude)</option>
                  </select>
                </div>

                {actionKind === "block" && (
                  <div className="form-field form-field-grow">
                    <label htmlFor="rule-block-mode" className="form-label">
                      Block Mode
                    </label>
                    <select
                      id="rule-block-mode"
                      className="select-input"
                      value={blockMode}
                      onChange={(e) => setBlockMode(e.target.value as BlockMode)}
                      aria-label="Block Mode"
                    >
                      <option value="status403">Block (403 Forbidden)</option>
                      <option value="status404">Block (404 Not Found)</option>
                      <option value="drop_connection">Block (Drop TCP)</option>
                    </select>
                  </div>
                )}

                <div className="form-field rule-priority-field">
                  <label htmlFor="rule-priority" className="form-label">
                    Priority
                  </label>
                  <input
                    id="rule-priority"
                    type="number"
                    className="text-input mono"
                    value={priorityText}
                    onChange={(e) => {
                      setPriorityText(e.target.value);
                      setPriorityDirty(true);
                    }}
                    aria-label="Priority"
                  />
                </div>
              </div>

              <div className="form-field">
                <label htmlFor="rule-name-input" className="form-label">
                  Rule Name
                </label>
                <input
                  id="rule-name-input"
                  type="text"
                  className="text-input"
                  value={ruleName}
                  onChange={(e) => setRuleName(e.target.value)}
                  placeholder="Optional descriptive name (auto-generated if blank)"
                  aria-label="Rule Name"
                />
              </div>

              <div className="rule-form-row">
                <div className="form-field form-field-grow">
                  <label htmlFor="ssl-host-wildcard" className="form-label">
                    Host Wildcard
                  </label>
                  <input
                    id="ssl-host-wildcard"
                    type="text"
                    className="text-input mono"
                    value={hostGlob}
                    onChange={(e) => setHostGlob(e.target.value)}
                    placeholder={
                      actionKind === "dns_spoof"
                        ? "staging.myapp.dev"
                        : "*.api.dev or api.example.com"
                    }
                    aria-label="Host Wildcard"
                  />
                </div>

                {supportsPathAndMethod && (
                  <div className="form-field rule-method-field">
                    <label htmlFor="rule-http-method" className="form-label">
                      Method
                    </label>
                    <select
                      id="rule-http-method"
                      className="select-input mono"
                      value={method}
                      onChange={(e) => setMethod(e.target.value)}
                      aria-label="HTTP Method"
                    >
                      <option value="">Any</option>
                      {HTTP_METHOD_OPTIONS.map((m) => (
                        <option key={m} value={m}>
                          {m}
                        </option>
                      ))}
                    </select>
                  </div>
                )}
              </div>

              {supportsPathAndMethod && (
                <div className="form-field">
                  <label htmlFor="rule-path-wildcard" className="form-label">
                    Path Wildcard
                  </label>
                  <input
                    id="rule-path-wildcard"
                    type="text"
                    className="text-input mono"
                    value={pathGlob}
                    onChange={(e) => setPathGlob(e.target.value)}
                    placeholder="/v1/users* (optional)"
                    aria-label="Path Wildcard"
                  />
                </div>
              )}

              {actionKind === "map_local" && (
                <div className="rule-action-fields" data-testid="map-local-fields">
                  <div className="rule-form-row">
                    <div className="form-field form-field-grow">
                      <label htmlFor="rule-local-path" className="form-label">
                        Local File or Directory Path
                      </label>
                      <input
                        id="rule-local-path"
                        type="text"
                        className="text-input mono"
                        value={localPath}
                        onChange={(e) => setLocalPath(e.target.value)}
                        placeholder="D:\mocks\users.json"
                        aria-label="Local File or Directory Path"
                      />
                    </div>
                    <div className="form-field rule-status-field">
                      <label htmlFor="rule-status-code" className="form-label">
                        Status Code
                      </label>
                      <input
                        id="rule-status-code"
                        type="number"
                        min={100}
                        max={599}
                        className="text-input mono"
                        value={statusCodeText}
                        onChange={(e) => setStatusCodeText(e.target.value)}
                        aria-label="Status Code"
                      />
                    </div>
                  </div>

                  <div className="form-field">
                    <label htmlFor="rule-custom-headers" className="form-label">
                      Custom Response Headers (one per line: Header-Name: Value)
                    </label>
                    <textarea
                      id="rule-custom-headers"
                      className="textarea-input mono"
                      rows={3}
                      value={customHeadersText}
                      onChange={(e) => setCustomHeadersText(e.target.value)}
                      placeholder={"X-Mock-Source: netpane\nCache-Control: no-store"}
                      aria-label="Custom Response Headers"
                    />
                  </div>
                </div>
              )}

              {actionKind === "map_remote" && (
                <div className="rule-action-fields" data-testid="map-remote-fields">
                  <div className="rule-form-row">
                    <div className="form-field rule-scheme-field">
                      <label htmlFor="rule-target-scheme" className="form-label">
                        Target Scheme
                      </label>
                      <select
                        id="rule-target-scheme"
                        className="select-input mono"
                        value={targetScheme}
                        onChange={(e) => setTargetScheme(e.target.value)}
                        aria-label="Target Scheme"
                      >
                        <option value="">Keep Original</option>
                        <option value="http">http</option>
                        <option value="https">https</option>
                      </select>
                    </div>
                    <div className="form-field form-field-grow">
                      <label htmlFor="rule-target-host" className="form-label">
                        Target Host
                      </label>
                      <input
                        id="rule-target-host"
                        type="text"
                        className="text-input mono"
                        value={targetHost}
                        onChange={(e) => setTargetHost(e.target.value)}
                        placeholder="127.0.0.1"
                        aria-label="Target Host"
                      />
                    </div>
                    <div className="form-field rule-port-field">
                      <label htmlFor="rule-target-port" className="form-label">
                        Target Port
                      </label>
                      <input
                        id="rule-target-port"
                        type="number"
                        min={1}
                        max={65535}
                        className="text-input mono"
                        value={targetPortText}
                        onChange={(e) => setTargetPortText(e.target.value)}
                        placeholder="4000"
                        aria-label="Target Port"
                      />
                    </div>
                  </div>

                  <div className="rule-form-row">
                    <div className="form-field form-field-grow">
                      <label htmlFor="rule-prefix-from" className="form-label">
                        Path Prefix From
                      </label>
                      <input
                        id="rule-prefix-from"
                        type="text"
                        className="text-input mono"
                        value={pathPrefixFrom}
                        onChange={(e) => setPathPrefixFrom(e.target.value)}
                        placeholder="/prod"
                        aria-label="Path Prefix From"
                      />
                    </div>
                    <div className="form-field form-field-grow">
                      <label htmlFor="rule-prefix-to" className="form-label">
                        Path Prefix To
                      </label>
                      <input
                        id="rule-prefix-to"
                        type="text"
                        className="text-input mono"
                        value={pathPrefixTo}
                        onChange={(e) => setPathPrefixTo(e.target.value)}
                        placeholder="/api"
                        aria-label="Path Prefix To"
                      />
                    </div>
                  </div>

                  <label className="rule-checkbox-row">
                    <input
                      type="checkbox"
                      className="toggle-checkbox"
                      checked={preserveOriginalHostHeader}
                      onChange={(e) => setPreserveOriginalHostHeader(e.target.checked)}
                      aria-label="Preserve Original Host Header"
                    />
                    <span>Preserve Original Host Header</span>
                  </label>
                </div>
              )}

              {actionKind === "dns_spoof" && (
                <div className="rule-action-fields" data-testid="dns-spoof-fields">
                  <div className="form-field">
                    <label htmlFor="rule-target-ip" className="form-label">
                      Target IPv4 / IPv6 Address
                    </label>
                    <input
                      id="rule-target-ip"
                      type="text"
                      className="text-input mono"
                      value={targetIp}
                      onChange={(e) => setTargetIp(e.target.value)}
                      placeholder="127.0.0.1 or ::1"
                      aria-label="Target IP Address"
                    />
                  </div>
                </div>
              )}

              {actionKind === "breakpoint" && (
                <div className="rule-action-fields" data-testid="breakpoint-fields">
                  <div className="rule-breakpoint-phases">
                    <label className="rule-checkbox-row">
                      <input
                        type="checkbox"
                        className="toggle-checkbox"
                        checked={interceptRequest}
                        onChange={(e) => {
                          setInterceptRequest(e.target.checked);
                          setValidationError(null);
                        }}
                        aria-label="Intercept Request"
                        data-testid="rule-bp-intercept-request"
                      />
                      <span>Intercept Request</span>
                    </label>
                    <label className="rule-checkbox-row">
                      <input
                        type="checkbox"
                        className="toggle-checkbox"
                        checked={interceptResponse}
                        onChange={(e) => {
                          setInterceptResponse(e.target.checked);
                          setValidationError(null);
                        }}
                        aria-label="Intercept Response"
                        data-testid="rule-bp-intercept-response"
                      />
                      <span>Intercept Response</span>
                    </label>
                  </div>
                </div>
              )}

              {actionKind === "throttle" && (
                <div className="rule-action-fields" data-testid="throttle-rule-fields">
                  <div className="form-field">
                    <label htmlFor="rule-throttle-preset" className="form-label">
                      Network Preset
                    </label>
                    <select
                      id="rule-throttle-preset"
                      className="select-input"
                      value={throttlePreset}
                      onChange={(e) => {
                        const nextPreset = e.target.value as NetworkPresetId;
                        setThrottlePreset(nextPreset);
                        setValidationError(null);
                        if (nextPreset !== "custom") {
                          applyThrottleDraft(createProfileForPreset(nextPreset));
                        }
                      }}
                      aria-label="Throttle Preset"
                      data-testid="rule-throttle-preset"
                    >
                      {THROTTLE_PRESETS.filter((p) => p.id !== "none").map((p) => (
                        <option key={p.id} value={p.id}>
                          {p.label} ({p.subtitle})
                        </option>
                      ))}
                    </select>
                  </div>

                  <div className="rule-throttle-grid">
                    <div className="form-field">
                      <label htmlFor="rule-throttle-latency" className="form-label">
                        Latency (ms)
                      </label>
                      <input
                        id="rule-throttle-latency"
                        type="number"
                        min={0}
                        className="text-input mono"
                        value={throttleLatencyText}
                        onChange={(e) => {
                          setThrottleLatencyText(e.target.value);
                          setThrottlePreset("custom");
                          setValidationError(null);
                        }}
                        aria-label="Throttle Latency (ms)"
                        data-testid="rule-throttle-latency"
                      />
                    </div>
                    <div className="form-field">
                      <label htmlFor="rule-throttle-jitter" className="form-label">
                        Jitter (ms)
                      </label>
                      <input
                        id="rule-throttle-jitter"
                        type="number"
                        min={0}
                        className="text-input mono"
                        value={throttleJitterText}
                        onChange={(e) => {
                          setThrottleJitterText(e.target.value);
                          setThrottlePreset("custom");
                          setValidationError(null);
                        }}
                        aria-label="Throttle Jitter (ms)"
                        data-testid="rule-throttle-jitter"
                      />
                    </div>
                    <div className="form-field">
                      <label htmlFor="rule-throttle-download" className="form-label">
                        Download (kbps)
                      </label>
                      <input
                        id="rule-throttle-download"
                        type="number"
                        min={0}
                        className="text-input mono"
                        value={throttleDownloadText}
                        onChange={(e) => {
                          setThrottleDownloadText(e.target.value);
                          setThrottlePreset("custom");
                          setValidationError(null);
                        }}
                        aria-label="Throttle Download (kbps)"
                        data-testid="rule-throttle-download"
                      />
                    </div>
                    <div className="form-field">
                      <label htmlFor="rule-throttle-upload" className="form-label">
                        Upload (kbps)
                      </label>
                      <input
                        id="rule-throttle-upload"
                        type="number"
                        min={0}
                        className="text-input mono"
                        value={throttleUploadText}
                        onChange={(e) => {
                          setThrottleUploadText(e.target.value);
                          setThrottlePreset("custom");
                          setValidationError(null);
                        }}
                        aria-label="Throttle Upload (kbps)"
                        data-testid="rule-throttle-upload"
                      />
                    </div>
                    <div className="form-field">
                      <label htmlFor="rule-throttle-packet-loss" className="form-label">
                        Packet Loss (%)
                      </label>
                      <input
                        id="rule-throttle-packet-loss"
                        type="number"
                        min={0}
                        max={100}
                        step="any"
                        className="text-input mono"
                        value={throttlePacketLossText}
                        onChange={(e) => {
                          setThrottlePacketLossText(e.target.value);
                          setThrottlePreset("custom");
                          setValidationError(null);
                        }}
                        aria-label="Throttle Packet Loss (%)"
                        data-testid="rule-throttle-packet-loss"
                      />
                    </div>
                  </div>
                </div>
              )}

              {actionKind === "script" && (
                <div className="rule-action-fields script-rule-fields" data-testid="script-rule-fields">
                  <div className="rule-breakpoint-phases">
                    <label className="rule-checkbox-row">
                      <input
                        type="checkbox"
                        className="toggle-checkbox"
                        checked={scriptInterceptRequest}
                        onChange={(e) => {
                          setScriptInterceptRequest(e.target.checked);
                          setValidationError(null);
                        }}
                        aria-label="Script Intercept Request"
                        data-testid="rule-script-intercept-request"
                      />
                      <span>Intercept Request (onRequest)</span>
                    </label>
                    <label className="rule-checkbox-row">
                      <input
                        type="checkbox"
                        className="toggle-checkbox"
                        checked={scriptInterceptResponse}
                        onChange={(e) => {
                          setScriptInterceptResponse(e.target.checked);
                          setValidationError(null);
                        }}
                        aria-label="Script Intercept Response"
                        data-testid="rule-script-intercept-response"
                      />
                      <span>Intercept Response (onResponse)</span>
                    </label>
                  </div>

                  <div className="script-templates-section">
                    <div className="form-label">Starter Templates (1-Click Insert)</div>
                    <div className="script-templates-grid">
                      {SCRIPT_TEMPLATES.map((tpl) => (
                        <button
                          key={tpl.id}
                          type="button"
                          className="script-template-btn"
                          onClick={() => handleInsertTemplate(tpl)}
                          title={tpl.description}
                          data-testid={`script-template-${tpl.id}`}
                        >
                          <CodeIcon size={11} />
                          <span>{tpl.name}</span>
                        </button>
                      ))}
                    </div>
                  </div>

                  <div className="form-field">
                    <label htmlFor="rule-script-code" className="form-label">
                      JavaScript Code (QuickJS Sandbox · 32 MB / 500 ms guard)
                    </label>
                    <textarea
                      id="rule-script-code"
                      className="textarea-input mono script-code-textarea"
                      rows={9}
                      spellCheck={false}
                      value={scriptCode}
                      onChange={(e) => {
                        setScriptCode(e.target.value);
                        setValidationError(null);
                      }}
                      placeholder={"function onRequest(ctx, req) {\n  req.headers[\"X-Debug\"] = \"1\";\n}"}
                      aria-label="JavaScript Script Code"
                      data-testid="rule-script-code-editor"
                    />
                  </div>

                  {onTestScript && (
                    <div className="script-sandbox-panel" data-testid="script-sandbox-panel">
                      <div className="script-sandbox-header">
                        <span className="script-sandbox-title">Live Sandbox Tester</span>
                        <button
                          type="button"
                          className="btn-xs btn-xs-emerald"
                          disabled={sandboxRunning}
                          onClick={() => void handleRunSandboxTest()}
                          data-testid="script-run-sandbox-btn"
                        >
                          <PlayIcon size={10} />
                          <span>{sandboxRunning ? "Running…" : "Run Sandbox Test"}</span>
                        </button>
                      </div>

                      <div className="script-sandbox-inputs">
                        <select
                          className="select-input mono script-sandbox-select"
                          value={sandboxPhase}
                          onChange={(e) => setSandboxPhase(e.target.value as "request" | "response")}
                          aria-label="Sandbox Phase"
                          data-testid="script-sandbox-phase"
                        >
                          <option value="request">onRequest</option>
                          <option value="response">onResponse</option>
                        </select>
                        <select
                          className="select-input mono script-sandbox-method"
                          value={sandboxMethod}
                          onChange={(e) => setSandboxMethod(e.target.value)}
                          aria-label="Sandbox HTTP Method"
                        >
                          {HTTP_METHOD_OPTIONS.map((m) => (
                            <option key={m} value={m}>
                              {m}
                            </option>
                          ))}
                        </select>
                        <input
                          type="text"
                          className="text-input mono script-sandbox-url"
                          value={sandboxUrl}
                          onChange={(e) => setSandboxUrl(e.target.value)}
                          aria-label="Sandbox Test URL"
                          data-testid="script-sandbox-url"
                        />
                      </div>

                      <textarea
                        className="textarea-input mono script-sandbox-body"
                        rows={2}
                        value={sandboxBody}
                        onChange={(e) => setSandboxBody(e.target.value)}
                        placeholder={
                          sandboxPhase === "response"
                            ? "Sample response JSON/text body"
                            : "Sample request JSON/text body"
                        }
                        aria-label="Sandbox Sample Body"
                        data-testid="script-sandbox-body"
                      />

                      {sandboxError && (
                        <div className="alert-banner alert-banner-error" role="alert">
                          <AlertTriangleIcon size={13} />
                          <span>{sandboxError}</span>
                        </div>
                      )}

                      {sandboxResult && (
                        <div
                          className={`script-sandbox-result ${
                            sandboxResult.ok
                              ? "script-sandbox-result-ok"
                              : "script-sandbox-result-err"
                          }`}
                          data-testid="script-sandbox-result"
                        >
                          <div className="script-sandbox-result-top mono">
                            <span
                              className={`status-pill ${
                                sandboxResult.ok ? "status-pill-ok" : "status-pill-failed"
                              }`}
                            >
                              {sandboxResult.ok ? "OK" : "ERROR"}
                            </span>
                            <span>{sandboxResult.duration_ms} ms</span>
                            {sandboxResult.short_circuited_response && (
                              <span className="meta-chip meta-chip-emerald">
                                Short-Circuited ({sandboxResult.status_code ?? 200})
                              </span>
                            )}
                            {sandboxResult.ok && (
                              <span className="script-sandbox-ok-check">
                                <CheckIcon size={11} />
                              </span>
                            )}
                          </div>
                          {sandboxResult.error && (
                            <div className="script-sandbox-err-msg mono">{sandboxResult.error}</div>
                          )}
                          <div className="script-sandbox-diff-grid mono">
                            <div>
                              <span className="script-sandbox-label">Request Headers:</span>{" "}
                              {sandboxResult.request_headers
                                .map(([k, v]) => `${k}: ${v}`)
                                .join(" · ") || "—"}
                            </div>
                            {(sandboxResult.short_circuited_response ||
                              sandboxPhase === "response") && (
                              <div>
                                <span className="script-sandbox-label">
                                  Response ({sandboxResult.status_code ?? 200}):
                                </span>{" "}
                                {sandboxResult.response_body ?? "—"}
                              </div>
                            )}
                          </div>
                        </div>
                      )}
                    </div>
                  )}
                </div>
              )}

              <div className="add-rule-controls">
                <button
                  type="submit"
                  className="btn btn-primary add-rule-submit"
                  disabled={!canSubmit}
                >
                  <PlusIcon size={12} />
                  <span>{editingRuleId ? "Save Rule" : "Add Rule"}</span>
                </button>
              </div>
            </form>
          </section>

          {(activeCategory === "script" || actionKind === "script") && (
            <section
              className="drawer-section script-console-section"
              aria-label="Live Script Console"
              data-testid="script-console-panel"
            >
              <div className="drawer-section-heading">
                <div className="script-console-heading-left">
                  <TerminalIcon size={12} />
                  <span>Live Script Console</span>
                  <span className="count-pill">{scriptLogs.length}</span>
                </div>
                <div className="script-console-actions">
                  {onRefreshScriptLogs && (
                    <button
                      type="button"
                      className="btn-xs"
                      disabled={scriptLogsLoading}
                      onClick={() => void onRefreshScriptLogs()}
                      data-testid="script-logs-refresh-btn"
                    >
                      <RefreshIcon size={11} />
                      <span>Refresh</span>
                    </button>
                  )}
                  {onClearScriptLogs && (
                    <button
                      type="button"
                      className="btn-xs"
                      disabled={scriptLogs.length === 0}
                      onClick={() => void onClearScriptLogs()}
                      data-testid="script-logs-clear-btn"
                    >
                      <TrashIcon size={11} />
                      <span>Clear Console</span>
                    </button>
                  )}
                </div>
              </div>

              {scriptLogs.length === 0 ? (
                <div className="drawer-empty-state">
                  No script console output yet. Run a Sandbox Test above or trigger a live Script
                  rule to inspect <code className="inline-code">console.log</code> output.
                </div>
              ) : (
                <div className="script-console-list mono" data-testid="script-console-list">
                  {scriptLogs.map((entry, idx) => {
                    const lvl = entry.level.toLowerCase();
                    const levelClass =
                      lvl === "error"
                        ? "script-log-error"
                        : lvl === "warn"
                          ? "script-log-warn"
                          : "script-log-info";
                    return (
                      <div
                        key={`${entry.timestamp_unix_ms}-${idx}`}
                        className={`script-console-row ${levelClass}`}
                        data-testid={`script-console-entry-${idx}`}
                      >
                        <span className="script-log-time tabular-nums">
                          {formatFrameTimestamp(entry.timestamp_unix_ms)}
                        </span>
                        <span className={`script-log-level ${levelClass}`}>
                          {lvl.toUpperCase()}
                        </span>
                        {entry.flow_id != null && (
                          <span className="script-log-meta">#{entry.flow_id}</span>
                        )}
                        {entry.rule_id && (
                          <span className="script-log-meta">[{entry.rule_id}]</span>
                        )}
                        <span className="script-log-message">{entry.message}</span>
                      </div>
                    );
                  })}
                </div>
              )}
            </section>
          )}

          <section className="drawer-section drawer-rules-section" aria-label="Configured Rules">
            <div className="drawer-section-heading">
              <span>Configured Rules</span>
              <span className="count-pill">{visibleRules.length}</span>
            </div>

            {visibleRules.length === 0 ? (
              <div className="drawer-empty-state">
                {rules.length === 0 ? (
                  <>
                    No rules configured yet. Create a rule above or use{" "}
                    <strong>Map Local…</strong>, <strong>Map Remote…</strong>, or{" "}
                    <strong>Block Host</strong> from any flow in the Inspector.
                  </>
                ) : (
                  <>No rules in this category yet. Switch tabs or add a rule above.</>
                )}
              </div>
            ) : (
              <table className="rules-table">
                <thead>
                  <tr>
                    <th style={{ width: "28px" }}>On</th>
                    <th style={{ width: "58px" }}>Source</th>
                    <th>Matcher / Target</th>
                    <th style={{ width: "42px" }}>Prio</th>
                    <th style={{ width: "124px" }}>Action</th>
                    <th style={{ width: "56px" }} aria-label="Actions" />
                  </tr>
                </thead>
                <tbody>
                  {visibleRules.map((rule) => {
                    const sourceMeta = formatSourceBadge(rule.source);
                    const hostLabel = rule.match_spec.host_glob ?? "*";
                    const actionPill = formatRuleActionPill(rule.action);
                    const targetDetail = formatRuleTargetDetail(rule.action);
                    return (
                      <tr
                        key={rule.id}
                        className={`${rule.enabled ? "" : "rule-row-disabled"} ${
                          editingRuleId === rule.id ? "rule-row-editing" : ""
                        }`}
                        data-rule-id={rule.id}
                      >
                        <td>
                          <input
                            type="checkbox"
                            checked={rule.enabled}
                            disabled={saving}
                            onChange={() => {
                              const nextEnabled = !rule.enabled;
                              if (editingRuleId === rule.id) {
                                setEditingRuleEnabled(nextEnabled);
                              }
                              void onUpsertRule({ ...rule, enabled: nextEnabled });
                            }}
                            aria-label={`Toggle rule ${hostLabel}`}
                          />
                        </td>
                        <td>
                          <span className={`mono ${sourceMeta.className}`}>{sourceMeta.label}</span>
                        </td>
                        <td className="mono rule-host-cell" title={rule.name}>
                          <div className="rule-matcher-line">
                            {rule.match_spec.method && (
                              <span
                                className={`method-tag method-${rule.match_spec.method.toLowerCase()} rule-method-chip`}
                              >
                                {rule.match_spec.method}
                              </span>
                            )}
                            <span>{hostLabel}</span>
                          </div>
                          {rule.match_spec.path_glob && (
                            <span className="rule-sub-spec">{rule.match_spec.path_glob}</span>
                          )}
                          {targetDetail && (
                            <span className="rule-target-spec" title={targetDetail}>
                              {targetDetail}
                            </span>
                          )}
                        </td>
                        <td className="mono tabular-nums rule-priority-cell">{rule.priority}</td>
                        <td>
                          <span className={actionPill.className}>{actionPill.label}</span>
                        </td>
                        <td>
                          <div className="rule-row-actions">
                            <button
                              type="button"
                              className="rule-edit-btn"
                              disabled={saving}
                              onClick={() => handleStartEdit(rule)}
                              aria-label={`Edit rule ${hostLabel}`}
                              title={`Edit rule ${rule.name}`}
                            >
                              <EditIcon size={12} />
                            </button>
                            <button
                              type="button"
                              className="rule-delete-btn"
                              disabled={saving}
                              onClick={() => {
                                if (editingRuleId === rule.id) {
                                  resetFormFields(actionKind);
                                }
                                void onDeleteRule(rule.id);
                              }}
                              aria-label={`Delete rule ${hostLabel}`}
                              title={`Delete rule ${hostLabel}`}
                            >
                              <TrashIcon size={12} />
                            </button>
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            )}
          </section>
        </div>
      </aside>
    </div>
  );
}
