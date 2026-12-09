import { useCallback, useEffect, useRef, useState, type PointerEvent as ReactPointerEvent } from "react";
import {
  defaultNetpaneClient,
  getFlowDecodedBody,
  isTauriRuntime,
  type NetpaneClient,
} from "./api/netpaneClient";
import { BreakpointPanel } from "./components/BreakpointPanel";
import { CertWizardModal } from "./components/CertWizardModal";
import { ComposerPanel } from "./components/ComposerPanel";
import { DevicesAndEnvModal } from "./components/DevicesAndEnvModal";
import { FilterBar } from "./components/FilterBar";
import { FlowDiffModal } from "./components/FlowDiffModal";
import { FlowTable } from "./components/FlowTable";
import { AlertTriangleIcon, CheckIcon, CloseIcon, OctagonPauseIcon, PlayIcon } from "./components/Icons";
import { InspectorPane } from "./components/InspectorPane";
import { McpModal } from "./components/McpModal";
import { NetworkThrottleModal } from "./components/NetworkThrottleModal";
import { RulesManagerDrawer } from "./components/RulesManagerDrawer";
import { Sidebar, type ActiveWorkspace } from "./components/Sidebar";
import { Toolbar, type InspectorDock } from "./components/Toolbar";
import { useFlowStore } from "./state/useFlowStore";
import type { FlowDetail, FlowRowSummary, RuleDraftPrefill } from "./types/netpane";
import {
  buildComposeRequestSpec,
  cloneFlowToComposerTab,
  createBlankComposerTab,
  detectBodyModeAndContent,
  duplicateComposerTab,
  type ComposerTabState,
} from "./utils/composerUtils";
import { base64ToBytes, bytesToBase64 } from "./utils/phase8Helpers";

export type { EngineInfo } from "./types/netpane";

export interface AppProps {
  client?: NetpaneClient;
  pollIntervalMs?: number;
}

function isEditableElement(target: EventTarget | null): boolean {
  if (!(target instanceof HTMLElement)) {
    return false;
  }
  const tag = target.tagName.toLowerCase();
  return (
    tag === "input" ||
    tag === "textarea" ||
    tag === "select" ||
    target.isContentEditable
  );
}

function isInteractiveControl(target: EventTarget | null): boolean {
  if (!(target instanceof HTMLElement)) {
    return false;
  }
  if (isEditableElement(target)) {
    return true;
  }
  const tag = target.tagName.toLowerCase();
  return tag === "button" || tag === "a";
}

export default function App({ client, pollIntervalMs }: AppProps = {}) {
  const storeClient = client ?? defaultNetpaneClient;
  const store = useFlowStore({ client: storeClient, pollIntervalMs });
  const searchInputRef = useRef<HTMLInputElement | null>(null);

  const [dock, setDock] = useState<InspectorDock>("right");
  const [sidebarWidth, setSidebarWidth] = useState(232);
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false);
  const [inspectorWidth, setInspectorWidth] = useState(460);
  const [inspectorHeight, setInspectorHeight] = useState(300);
  const [certWizardOpen, setCertWizardOpen] = useState(false);
  const [sslDrawerOpen, setSslDrawerOpen] = useState(false);
  const [mcpModalOpen, setMcpModalOpen] = useState(false);
  const [composerOpen, setComposerOpen] = useState(false);
  const [breakpointsOpen, setBreakpointsOpen] = useState(false);
  const [throttleModalOpen, setThrottleModalOpen] = useState(false);
  const [devicesModalOpen, setDevicesModalOpen] = useState(false);
  const [diffModalOpen, setDiffModalOpen] = useState(false);
  const [diffLeftFlowId, setDiffLeftFlowId] = useState<number | null>(null);
  const [diffModalLeftId, setDiffModalLeftId] = useState<number | null>(null);
  const [diffModalRightId, setDiffModalRightId] = useState<number | null>(null);
  const [sessionIoNotice, setSessionIoNotice] = useState<{
    tone: "success" | "error";
    message: string;
  } | null>(null);
  const [composerTabs, setComposerTabs] = useState<ComposerTabState[]>([]);
  const [activeComposerTabId, setActiveComposerTabId] = useState<string | null>(null);
  const [ruleDraftPrefill, setRuleDraftPrefill] = useState<RuleDraftPrefill | null>(null);
  const [rulePrefillNonce, setRulePrefillNonce] = useState(0);

  const triggerBlobDownload = useCallback((blob: Blob, filename: string) => {
    if (typeof URL === "undefined" || typeof URL.createObjectURL !== "function") {
      return;
    }
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = filename;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  }, []);

  const readFileAsText = useCallback((file: File): Promise<string> => {
    if (typeof file.text === "function") {
      return file.text();
    }
    return new Promise((resolve, reject) => {
      const reader = new FileReader();
      reader.onload = () => resolve(String(reader.result ?? ""));
      reader.onerror = () => reject(new Error("Failed to read file as text"));
      reader.readAsText(file);
    });
  }, []);

  const readFileAsBytes = useCallback(async (file: File): Promise<Uint8Array> => {
    if (typeof file.arrayBuffer === "function") {
      return new Uint8Array(await file.arrayBuffer());
    }
    return new Promise((resolve, reject) => {
      const reader = new FileReader();
      reader.onload = () => {
        if (reader.result instanceof ArrayBuffer) {
          resolve(new Uint8Array(reader.result));
        } else {
          reject(new Error("Failed to read file bytes"));
        }
      };
      reader.onerror = () => reject(new Error("Failed to read file bytes"));
      reader.readAsArrayBuffer(file);
    });
  }, []);

  const handleExportHar = useCallback(async () => {
    try {
      const harJson = await store.exportHarJson();
      const blob = new Blob([harJson], { type: "application/json;charset=utf-8" });
      triggerBlobDownload(blob, "netpane-capture.har");
      setSessionIoNotice({ tone: "success", message: "Exported HAR 1.2 capture (netpane-capture.har)." });
    } catch (err: unknown) {
      setSessionIoNotice({
        tone: "error",
        message: err instanceof Error ? err.message : "Failed to export HAR 1.2 file.",
      });
    }
  }, [store, triggerBlobDownload]);

  const handleImportHarFile = useCallback(
    async (file: File) => {
      try {
        const text = await readFileAsText(file);
        const importedCount = await store.importHarJson(text);
        setSessionIoNotice({
          tone: "success",
          message: `Imported ${importedCount} ${importedCount === 1 ? "flow" : "flows"} from ${file.name}.`,
        });
      } catch (err: unknown) {
        setSessionIoNotice({
          tone: "error",
          message: err instanceof Error ? err.message : "Failed to import HAR 1.2 file.",
        });
      }
    },
    [store, readFileAsText],
  );

  const handleExportSession = useCallback(async () => {
    try {
      const b64 = await store.exportSessionBase64();
      const bytes = base64ToBytes(b64);
      const buffer = bytes.buffer.slice(
        bytes.byteOffset,
        bytes.byteOffset + bytes.byteLength,
      ) as ArrayBuffer;
      const blob = new Blob([buffer], { type: "application/octet-stream" });
      triggerBlobDownload(blob, "session.netpane");
      setSessionIoNotice({ tone: "success", message: "Saved Netpane project (session.netpane)." });
    } catch (err: unknown) {
      setSessionIoNotice({
        tone: "error",
        message: err instanceof Error ? err.message : "Failed to save .netpane project.",
      });
    }
  }, [store, triggerBlobDownload]);

  const handleImportSessionFile = useCallback(
    async (file: File) => {
      try {
        const bytes = await readFileAsBytes(file);
        const b64 = bytesToBase64(bytes);
        const importedCount = await store.importSessionBase64(b64);
        setSessionIoNotice({
          tone: "success",
          message: `Opened ${file.name} (${importedCount} ${importedCount === 1 ? "flow" : "flows"} restored).`,
        });
      } catch (err: unknown) {
        setSessionIoNotice({
          tone: "error",
          message: err instanceof Error ? err.message : "Failed to open .netpane project.",
        });
      }
    },
    [store, readFileAsBytes],
  );

  const handleOpenDevicesEnvModal = useCallback(() => {
    setCertWizardOpen(false);
    setSslDrawerOpen(false);
    setComposerOpen(false);
    setMcpModalOpen(false);
    setBreakpointsOpen(false);
    setThrottleModalOpen(false);
    setDiffModalOpen(false);
    setDevicesModalOpen(true);
    void store.refreshMobilePortalStatus();
    void store.refreshTerminalEnvBundle();
  }, [store]);

  const handleOpenDiffModal = useCallback((leftId: number, rightId?: number | null) => {
    setCertWizardOpen(false);
    setSslDrawerOpen(false);
    setComposerOpen(false);
    setMcpModalOpen(false);
    setBreakpointsOpen(false);
    setThrottleModalOpen(false);
    setDevicesModalOpen(false);
    setDiffModalLeftId(leftId);
    setDiffModalRightId(rightId ?? null);
    setDiffModalOpen(true);
  }, []);

  const handleCreateRuleFromFlow = useCallback(
    (draft: RuleDraftPrefill) => {
      setCertWizardOpen(false);
      setMcpModalOpen(false);
      setComposerOpen(false);
      setBreakpointsOpen(false);
      setThrottleModalOpen(false);
      setDevicesModalOpen(false);
      setDiffModalOpen(false);
      setRuleDraftPrefill(draft);
      setRulePrefillNonce((prev) => prev + 1);
      setSslDrawerOpen(true);
      void store.refreshRulesSnapshot();
    },
    [store],
  );

  const handleSelectLiveTraffic = useCallback(() => {
    setCertWizardOpen(false);
    setSslDrawerOpen(false);
    setComposerOpen(false);
    setMcpModalOpen(false);
    setBreakpointsOpen(false);
    setThrottleModalOpen(false);
    setDevicesModalOpen(false);
    setDiffModalOpen(false);
  }, []);

  const handleOpenComposerToolbar = useCallback(() => {
    setCertWizardOpen(false);
    setSslDrawerOpen(false);
    setMcpModalOpen(false);
    setBreakpointsOpen(false);
    setThrottleModalOpen(false);
    setDevicesModalOpen(false);
    setDiffModalOpen(false);
    setComposerTabs((prev) => {
      if (prev.length === 0) {
        const blank = createBlankComposerTab(1);
        setActiveComposerTabId(blank.id);
        return [blank];
      }
      return prev;
    });
    setComposerOpen(true);
  }, []);

  const handleOpenInComposer = useCallback(
    (summary: FlowRowSummary, detail: FlowDetail | null) => {
      if (summary.kind === "connect_tunnel" || summary.state === "paused") {
        return;
      }
      setCertWizardOpen(false);
      setSslDrawerOpen(false);
      setMcpModalOpen(false);
      setBreakpointsOpen(false);
      setThrottleModalOpen(false);
      setDevicesModalOpen(false);
      setDiffModalOpen(false);

      const matchedDetail = detail && detail.summary.id === summary.id ? detail : null;
      const newTab = cloneFlowToComposerTab(summary, matchedDetail);
      setComposerTabs((prev) => [...prev, newTab]);
      setActiveComposerTabId(newTab.id);
      setComposerOpen(true);

      // Hydrate full decoded request body from netpanebody:// stream when running in Tauri
      // if body was truncated, compressed, or omitted from inline preview.
      const reqBody = matchedDetail?.request_body;
      const shouldHydrateDecoded =
        isTauriRuntime() &&
        reqBody &&
        reqBody.total_wire_bytes > 0 &&
        (reqBody.truncated || !reqBody.preview_utf8 || Boolean(reqBody.content_encoding));

      if (shouldHydrateDecoded) {
        const targetTabId = newTab.id;
        const contentType =
          matchedDetail?.request_headers.find(([k]) => k.toLowerCase() === "content-type")?.[1] ??
          null;
        void getFlowDecodedBody(summary.id, "request", reqBody.preview_utf8).then((decoded) => {
          if (!decoded) return;
          const detected = detectBodyModeAndContent(decoded, contentType);
          setComposerTabs((prev) =>
            prev.map((tab) =>
              tab.id === targetTabId
                ? {
                    ...tab,
                    bodyMode: detected.bodyMode,
                    bodyText: detected.bodyText,
                    formFields: detected.formFields,
                  }
                : tab,
            ),
          );
        });
      }
    },
    [],
  );

  const handleNewComposerTab = useCallback(() => {
    setComposerTabs((prev) => {
      const next = createBlankComposerTab(prev.length + 1);
      setActiveComposerTabId(next.id);
      return [...prev, next];
    });
  }, []);

  const handleDuplicateComposerTab = useCallback((tabId: string) => {
    setComposerTabs((prev) => {
      const idx = prev.findIndex((t) => t.id === tabId);
      if (idx < 0) return prev;
      const copy = duplicateComposerTab(prev[idx]);
      const next = [...prev.slice(0, idx + 1), copy, ...prev.slice(idx + 1)];
      setActiveComposerTabId(copy.id);
      return next;
    });
  }, []);

  const handleCloseComposerTab = useCallback((tabId: string) => {
    setComposerTabs((prev) => {
      const idx = prev.findIndex((t) => t.id === tabId);
      if (idx < 0) return prev;
      const next = prev.filter((t) => t.id !== tabId);
      if (next.length === 0) {
        setActiveComposerTabId(null);
        setComposerOpen(false);
        return [];
      }
      setActiveComposerTabId((curr) => {
        if (curr !== tabId) return curr;
        const fallbackIdx = Math.min(idx, next.length - 1);
        return next[fallbackIdx]?.id ?? null;
      });
      return next;
    });
  }, []);

  const handleUpdateComposerTab = useCallback(
    (tabId: string, updater: (prev: ComposerTabState) => ComposerTabState) => {
      setComposerTabs((prev) => prev.map((t) => (t.id === tabId ? updater(t) : t)));
    },
    [],
  );

  const handleJumpToRecordedFlow = useCallback(
    (flowId: number) => {
      store.selectFlow(flowId);
      setComposerOpen(false);
    },
    [store],
  );

  const handleOpenMcpModal = useCallback(() => {
    setCertWizardOpen(false);
    setSslDrawerOpen(false);
    setComposerOpen(false);
    setBreakpointsOpen(false);
    setThrottleModalOpen(false);
    setDevicesModalOpen(false);
    setDiffModalOpen(false);
    setMcpModalOpen(true);
    void store.refreshMcpStatus();
    void store.refreshSimulatorStatus();
  }, [store]);

  const handleOpenBreakpoints = useCallback(() => {
    setCertWizardOpen(false);
    setSslDrawerOpen(false);
    setComposerOpen(false);
    setMcpModalOpen(false);
    setThrottleModalOpen(false);
    setDevicesModalOpen(false);
    setDiffModalOpen(false);
    setBreakpointsOpen(true);
    void store.refreshBreakpointsSnapshot();
  }, [store]);

  const handleOpenThrottleModal = useCallback(() => {
    setCertWizardOpen(false);
    setSslDrawerOpen(false);
    setComposerOpen(false);
    setMcpModalOpen(false);
    setBreakpointsOpen(false);
    setDevicesModalOpen(false);
    setDiffModalOpen(false);
    setThrottleModalOpen(true);
    void store.refreshThrottleProfile();
  }, [store]);

  const handleQuickRepeat = useCallback(
    async (summary: FlowRowSummary, detail: FlowDetail | null) => {
      if (summary.kind === "connect_tunnel" || summary.state === "paused") {
        return;
      }
      const effectiveDetail =
        detail && detail.summary.id === summary.id
          ? detail
          : await storeClient.getFlowDetail(summary.id);
      const effectiveSummary = effectiveDetail?.summary ?? summary;
      let decodedBodyOverride: string | null | undefined;
      const reqBody = effectiveDetail?.request_body;
      if (
        isTauriRuntime() &&
        reqBody &&
        reqBody.total_wire_bytes > 0 &&
        (reqBody.truncated || !reqBody.preview_utf8 || Boolean(reqBody.content_encoding))
      ) {
        decodedBodyOverride = await getFlowDecodedBody(
          effectiveSummary.id,
          "request",
          reqBody.preview_utf8,
        );
      }
      const clonedTab = cloneFlowToComposerTab(
        effectiveSummary,
        effectiveDetail,
        decodedBodyOverride,
      );
      const spec = buildComposeRequestSpec(clonedTab);
      const result = await store.sendComposedRequest(spec);
      store.selectFlow(result.recorded_flow_id);
    },
    [store, storeClient],
  );

  // Global keyboard shortcuts: Space (Pause/Resume), Cmd/Ctrl+K (Clear), / (Search), ArrowUp/Down
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (
        e.defaultPrevented ||
        certWizardOpen ||
        sslDrawerOpen ||
        composerOpen ||
        mcpModalOpen ||
        breakpointsOpen ||
        throttleModalOpen ||
        devicesModalOpen ||
        diffModalOpen
      ) {
        return;
      }

      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        void store.clearFlows();
        return;
      }

      if (e.key === "/" && !e.metaKey && !e.ctrlKey && !e.altKey) {
        if (!isEditableElement(e.target)) {
          e.preventDefault();
          searchInputRef.current?.focus();
          searchInputRef.current?.select();
        }
        return;
      }

      if (e.code === "Space" && !e.metaKey && !e.ctrlKey && !e.altKey) {
        if (!isInteractiveControl(e.target)) {
          e.preventDefault();
          void store.togglePause();
        }
        return;
      }

      if (
        (e.key === "ArrowDown" || e.key === "ArrowUp") &&
        !e.metaKey &&
        !e.ctrlKey &&
        !e.altKey &&
        !isEditableElement(e.target) &&
        store.filteredFlows.length > 0
      ) {
        e.preventDefault();
        const currentIdx =
          store.selectedFlowId !== null
            ? store.filteredFlows.findIndex((f) => f.id === store.selectedFlowId)
            : -1;
        const nextIdx =
          e.key === "ArrowDown"
            ? currentIdx < 0
              ? 0
              : Math.min(store.filteredFlows.length - 1, currentIdx + 1)
            : currentIdx <= 0
              ? 0
              : currentIdx - 1;
        const targetFlow = store.filteredFlows[nextIdx];
        if (targetFlow) {
          store.selectFlow(targetFlow.id);
        }
      }
    };

    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [
    store,
    certWizardOpen,
    sslDrawerOpen,
    composerOpen,
    mcpModalOpen,
    breakpointsOpen,
    throttleModalOpen,
    devicesModalOpen,
    diffModalOpen,
  ]);

  const startSidebarResize = useCallback(
    (e: ReactPointerEvent<HTMLDivElement>) => {
      e.preventDefault();
      const startX = e.clientX;
      const startWidth = sidebarWidth;
      let rafId: number | null = null;
      let latestWidth = startWidth;

      const onMove = (moveEvt: PointerEvent) => {
        latestWidth = Math.min(380, Math.max(196, startWidth + (moveEvt.clientX - startX)));
        if (rafId === null) {
          rafId = window.requestAnimationFrame(() => {
            rafId = null;
            setSidebarWidth(latestWidth);
          });
        }
      };
      const onUp = () => {
        if (rafId !== null) {
          window.cancelAnimationFrame(rafId);
          rafId = null;
          setSidebarWidth(latestWidth);
        }
        window.removeEventListener("pointermove", onMove);
        window.removeEventListener("pointerup", onUp);
      };
      window.addEventListener("pointermove", onMove);
      window.addEventListener("pointerup", onUp);
    },
    [sidebarWidth],
  );

  const startInspectorResize = useCallback(
    (e: ReactPointerEvent<HTMLDivElement>) => {
      e.preventDefault();
      if (dock === "right") {
        const startX = e.clientX;
        const startWidth = inspectorWidth;
        let rafId: number | null = null;
        let latestWidth = startWidth;

        const onMove = (moveEvt: PointerEvent) => {
          latestWidth = Math.min(820, Math.max(300, startWidth - (moveEvt.clientX - startX)));
          if (rafId === null) {
            rafId = window.requestAnimationFrame(() => {
              rafId = null;
              setInspectorWidth(latestWidth);
            });
          }
        };
        const onUp = () => {
          if (rafId !== null) {
            window.cancelAnimationFrame(rafId);
            rafId = null;
            setInspectorWidth(latestWidth);
          }
          window.removeEventListener("pointermove", onMove);
          window.removeEventListener("pointerup", onUp);
        };
        window.addEventListener("pointermove", onMove);
        window.addEventListener("pointerup", onUp);
      } else {
        const startY = e.clientY;
        const startHeight = inspectorHeight;
        let rafId: number | null = null;
        let latestHeight = startHeight;

        const onMove = (moveEvt: PointerEvent) => {
          latestHeight = Math.min(560, Math.max(180, startHeight - (moveEvt.clientY - startY)));
          if (rafId === null) {
            rafId = window.requestAnimationFrame(() => {
              rafId = null;
              setInspectorHeight(latestHeight);
            });
          }
        };
        const onUp = () => {
          if (rafId !== null) {
            window.cancelAnimationFrame(rafId);
            rafId = null;
            setInspectorHeight(latestHeight);
          }
          window.removeEventListener("pointermove", onMove);
          window.removeEventListener("pointerup", onUp);
        };
        window.addEventListener("pointermove", onMove);
        window.addEventListener("pointerup", onUp);
      }
    },
    [dock, inspectorWidth, inspectorHeight],
  );

  const activeWorkspace: ActiveWorkspace = composerOpen
    ? "composer"
    : breakpointsOpen
      ? "breakpoints"
      : sslDrawerOpen
        ? "rules"
        : mcpModalOpen
          ? "mcp"
          : devicesModalOpen
            ? "devices"
            : certWizardOpen
              ? "certs"
              : "traffic";

  const handleOpenCertWizard = useCallback(() => {
    setSslDrawerOpen(false);
    setMcpModalOpen(false);
    setComposerOpen(false);
    setBreakpointsOpen(false);
    setThrottleModalOpen(false);
    setDevicesModalOpen(false);
    setDiffModalOpen(false);
    setCertWizardOpen(true);
    void store.refreshCaCertStatus();
  }, [store]);

  const handleOpenSslRules = useCallback(() => {
    setCertWizardOpen(false);
    setMcpModalOpen(false);
    setComposerOpen(false);
    setBreakpointsOpen(false);
    setThrottleModalOpen(false);
    setDevicesModalOpen(false);
    setDiffModalOpen(false);
    setRuleDraftPrefill(null);
    setSslDrawerOpen(true);
    void store.refreshRulesSnapshot();
  }, [store]);

  return (
    <div className="shell shell-e1-frame" data-testid="app-shell">
      <div
        className={`sidebar-slot ${sidebarCollapsed ? "sidebar-slot-collapsed" : ""}`}
        style={sidebarCollapsed ? undefined : { width: `${sidebarWidth}px` }}
        data-testid="sidebar-slot"
        data-collapsed={sidebarCollapsed ? "true" : "false"}
      >
        <Sidebar
          totalFlows={store.totalFlows}
          pinnedDomains={store.pinnedDomains}
          pinnedFlowCount={store.pinnedFlowCount}
          clients={store.clients}
          domains={store.domains}
          sourceFilter={store.sourceFilter}
          proxyStatus={store.proxyStatus}
          connected={store.connected}
          activeWorkspace={activeWorkspace}
          caCertStatus={store.caCertStatus}
          rulesSnapshot={store.rulesSnapshot}
          mcpStatus={store.mcpStatus}
          composerTabCount={composerTabs.length}
          breakpointsSnapshot={store.breakpointsSnapshot}
          mobilePortalStatus={store.mobilePortalStatus}
          onSelectFilter={store.setSourceFilter}
          onTogglePinDomain={store.togglePinDomain}
          onSelectLiveTraffic={handleSelectLiveTraffic}
          onOpenComposer={handleOpenComposerToolbar}
          onOpenBreakpoints={handleOpenBreakpoints}
          onOpenSslRules={handleOpenSslRules}
          onOpenMcpModal={handleOpenMcpModal}
          onOpenDevicesEnvModal={handleOpenDevicesEnvModal}
          onOpenCertWizard={handleOpenCertWizard}
        />
      </div>

      {!sidebarCollapsed && (
        <div
          className="splitter splitter-vertical splitter-e1-sidebar"
          role="separator"
          aria-orientation="vertical"
          aria-label="Resize sources sidebar"
          onPointerDown={startSidebarResize}
        />
      )}

      <div className="inset-workspace" data-testid="inset-workspace">
        <Toolbar
          proxyStatus={store.proxyStatus}
          connected={store.connected}
          ipcMode={store.ipcMode}
          totalFlows={store.totalFlows}
          visibleFlows={store.filteredFlows.length}
          totalBytes={store.totalBytes}
          autoScroll={store.autoScroll}
          dock={dock}
          sidebarCollapsed={sidebarCollapsed}
          systemProxyStatus={store.systemProxyStatus}
          systemProxyLoading={store.systemProxyLoading}
          systemProxyError={store.systemProxyError}
          throttleProfile={store.throttleProfile}
          onToggleSidebar={() => setSidebarCollapsed((prev) => !prev)}
          onTogglePause={() => void store.togglePause()}
          onClear={() => void store.clearFlows()}
          onToggleAutoScroll={() => store.setAutoScroll(!store.autoScroll)}
          onToggleDock={() => setDock((prev) => (prev === "right" ? "bottom" : "right"))}
          onToggleSystemProxy={() => void store.toggleSystemProxy()}
          onOpenThrottleModal={handleOpenThrottleModal}
          onExportHar={handleExportHar}
          onImportHarFile={handleImportHarFile}
          onExportSession={handleExportSession}
          onImportSessionFile={handleImportSessionFile}
        />

        {sessionIoNotice && (
          <div
            className={`session-io-toast ${
              sessionIoNotice.tone === "error" ? "session-io-toast-error" : "session-io-toast-ok"
            }`}
            role="status"
            data-testid="session-io-toast"
          >
            <div className="session-io-toast-main">
              {sessionIoNotice.tone === "error" ? (
                <AlertTriangleIcon size={13} />
              ) : (
                <CheckIcon size={13} />
              )}
              <span>{sessionIoNotice.message}</span>
            </div>
            <button
              type="button"
              className="btn-xs"
              onClick={() => setSessionIoNotice(null)}
              aria-label="Dismiss notification"
            >
              <CloseIcon size={10} />
            </button>
          </div>
        )}

        <FilterBar
          searchQuery={store.searchQuery}
          useRegex={store.useRegex}
          searchHeaders={store.searchHeaders}
          searchBodies={store.searchBodies}
          selectedMethods={store.selectedMethods}
          selectedStatusGroups={store.selectedStatusGroups}
          selectedContentCategories={store.selectedContentCategories}
          pinnedOnly={store.pinnedOnly}
          mitmOnly={store.mitmOnly}
          hasActiveFilters={store.hasActiveFilters}
          queryLoading={store.filterQueryLoading}
          queryError={store.filterQueryError}
          searchInputRef={searchInputRef}
          onSearchChange={store.setSearchQuery}
          onToggleRegex={() => store.setUseRegex(!store.useRegex)}
          onToggleSearchHeaders={() => store.setSearchHeaders(!store.searchHeaders)}
          onToggleSearchBodies={() => store.setSearchBodies(!store.searchBodies)}
          onToggleMethod={store.toggleMethodFilter}
          onToggleStatusGroup={store.toggleStatusGroupFilter}
          onToggleContentCategory={store.toggleContentCategoryFilter}
          onClearContentCategories={store.clearContentCategoryFilters}
          onTogglePinnedOnly={() => store.setPinnedOnly(!store.pinnedOnly)}
          onToggleMitmOnly={() => store.setMitmOnly(!store.mitmOnly)}
          onResetFilters={store.resetFilters}
        />

        {(store.breakpointsSnapshot?.paused.length ?? 0) > 0 && !breakpointsOpen && (
          <div
            className="bp-live-banner"
            role="status"
            aria-live="polite"
            data-testid="live-breakpoint-banner"
          >
            <div className="bp-live-banner-main">
              <span className="bp-pill-dot bp-pill-dot-paused" aria-hidden="true" />
              <OctagonPauseIcon size={13} className="bp-header-icon" />
              <strong>
                {store.breakpointsSnapshot!.paused.length}{" "}
                {store.breakpointsSnapshot!.paused.length === 1
                  ? "Paused Breakpoint"
                  : "Paused Breakpoints"}
              </strong>
              <span className="bp-live-banner-preview mono truncate">
                {store.breakpointsSnapshot!.paused[0].phase === "request" ? "REQ" : "RES"} #
                {store.breakpointsSnapshot!.paused[0].flow_id}{" "}
                {store.breakpointsSnapshot!.paused[0].method}{" "}
                {store.breakpointsSnapshot!.paused[0].url}
              </span>
            </div>
            <div className="bp-live-banner-actions">
              <button
                type="button"
                className="btn-xs btn-xs-amber"
                onClick={handleOpenBreakpoints}
                data-testid="banner-open-breakpoints-btn"
              >
                <span>Inspect &amp; Edit</span>
              </button>
              <button
                type="button"
                className="btn-xs"
                disabled={store.breakpointsSaving}
                onClick={() => void store.resumeAllBreakpoints("forward")}
                data-testid="banner-resume-all-btn"
              >
                <PlayIcon size={10} />
                <span>Resume All</span>
              </button>
            </div>
          </div>
        )}

        <main className="workspace-body">
          <div
            className={`main-stage ${dock === "bottom" ? "main-stage-bottom" : "main-stage-right"}`}
            data-testid="main-stage"
            data-dock={dock}
          >
            <div className="table-slot">
              <FlowTable
                flows={store.filteredFlows}
                revision={store.revision}
                selectedFlowId={store.selectedFlowId}
                pinnedDomains={store.pinnedDomains}
                autoScroll={store.autoScroll}
                proxyAddress={store.proxyStatus.proxy_ipv4}
                onSelectFlow={store.selectFlow}
                onTogglePinDomain={store.togglePinDomain}
                onAutoScrollChange={store.setAutoScroll}
              />
            </div>

            <div
              className={`splitter ${dock === "bottom" ? "splitter-horizontal" : "splitter-vertical"}`}
              role="separator"
              aria-orientation={dock === "bottom" ? "horizontal" : "vertical"}
              aria-label="Resize inspector pane"
              onPointerDown={startInspectorResize}
            />

            <div
              className="inspector-slot"
              style={
                dock === "right"
                  ? { width: `${inspectorWidth}px` }
                  : { height: `${inspectorHeight}px` }
              }
            >
              <InspectorPane
                summary={store.selectedSummary}
                detail={store.selectedDetail}
                loading={store.detailLoading}
                error={store.detailError}
                engineInfo={store.engineInfo}
                proxyStatus={store.proxyStatus}
                dock={dock}
                rulesSnapshot={store.rulesSnapshot}
                onEnableSslForHost={store.enableSslForHost}
                onBypassSslForHost={store.bypassSslForHost}
                onCreateRuleFromFlow={handleCreateRuleFromFlow}
                onBlockHost={store.blockHost}
                onOpenInComposer={handleOpenInComposer}
                onQuickRepeat={handleQuickRepeat}
                onSelectFlow={store.selectFlow}
                onFetchStreamFrames={store.getStreamFrames}
                onGenerateFlowCode={store.generateFlowCode}
                diffLeftFlowId={diffLeftFlowId}
                onMarkFlowForDiff={setDiffLeftFlowId}
                onOpenDiffModal={handleOpenDiffModal}
              />
            </div>
          </div>
        </main>
      </div>

      <CertWizardModal
        open={certWizardOpen}
        caCertStatus={store.caCertStatus}
        rulesSnapshot={store.rulesSnapshot}
        installing={store.caCertInstalling}
        error={store.caCertError}
        onClose={() => setCertWizardOpen(false)}
        onInstallCaCert={store.installCaCert}
        onExportCaCertPem={store.exportCaCertPem}
        onRefreshStatus={store.refreshCaCertStatus}
        onBypassHost={store.bypassSslForHost}
      />

      <RulesManagerDrawer
        open={sslDrawerOpen}
        rulesSnapshot={store.rulesSnapshot}
        saving={store.rulesSaving}
        error={store.rulesError}
        draftPrefill={ruleDraftPrefill}
        prefillNonce={rulePrefillNonce}
        scriptLogs={store.scriptLogs}
        scriptLogsLoading={store.scriptLogsLoading}
        onClose={() => setSslDrawerOpen(false)}
        onUpsertRule={store.upsertRule}
        onDeleteRule={store.deleteRule}
        onUpdateSslSettings={store.updateSslSettings}
        onTestScript={store.testScript}
        onRefreshScriptLogs={store.refreshScriptLogs}
        onClearScriptLogs={store.clearScriptLogs}
      />

      <ComposerPanel
        open={composerOpen}
        tabs={composerTabs}
        activeTabId={activeComposerTabId}
        onClose={() => setComposerOpen(false)}
        onSelectTab={setActiveComposerTabId}
        onNewTab={handleNewComposerTab}
        onDuplicateTab={handleDuplicateComposerTab}
        onCloseTab={handleCloseComposerTab}
        onUpdateTab={handleUpdateComposerTab}
        onSendRequest={store.sendComposedRequest}
        onJumpToFlow={handleJumpToRecordedFlow}
      />

      <McpModal
        open={mcpModalOpen}
        mcpStatus={store.mcpStatus}
        mcpLoading={store.mcpLoading}
        mcpError={store.mcpError}
        simulatorStatus={store.simulatorStatus}
        simulatorLoading={store.simulatorLoading}
        simulatorError={store.simulatorError}
        clearingMocks={store.rulesSaving}
        onClose={() => setMcpModalOpen(false)}
        onRefreshMcpStatus={store.refreshMcpStatus}
        onClearMcpMocks={store.clearMcpMocks}
        onRefreshSimulatorStatus={store.refreshSimulatorStatus}
        onSetupSimulator={store.setupSimulator}
      />

      <BreakpointPanel
        open={breakpointsOpen}
        snapshot={store.breakpointsSnapshot}
        saving={store.breakpointsSaving}
        error={store.breakpointsError}
        onClose={() => setBreakpointsOpen(false)}
        onRefresh={store.refreshBreakpointsSnapshot}
        onUpdateSettings={store.updateBreakpointSettings}
        onResolve={store.resolveBreakpoint}
        onResumeAll={store.resumeAllBreakpoints}
        onOpenBreakpointRules={() =>
          handleCreateRuleFromFlow({
            actionKind: "breakpoint",
            intercept_request: true,
            intercept_response: true,
          })
        }
      />

      <NetworkThrottleModal
        open={throttleModalOpen}
        profile={store.throttleProfile}
        saving={store.throttleSaving}
        error={store.throttleError}
        onClose={() => setThrottleModalOpen(false)}
        onApplyProfile={store.setThrottleProfile}
        onOpenThrottleRules={() =>
          handleCreateRuleFromFlow({
            actionKind: "throttle",
          })
        }
      />

      <FlowDiffModal
        open={diffModalOpen}
        flows={store.allFlows}
        initialLeftFlowId={diffModalLeftId}
        initialRightFlowId={diffModalRightId}
        onClose={() => setDiffModalOpen(false)}
        onDiffFlows={store.diffFlows}
      />

      <DevicesAndEnvModal
        open={devicesModalOpen}
        mobilePortalStatus={store.mobilePortalStatus}
        mobilePortalLoading={store.mobilePortalLoading}
        mobilePortalError={store.mobilePortalError}
        terminalEnvBundle={store.terminalEnvBundle}
        terminalEnvLoading={store.terminalEnvLoading}
        terminalEnvError={store.terminalEnvError}
        onClose={() => setDevicesModalOpen(false)}
        onRefreshMobilePortal={store.refreshMobilePortalStatus}
        onSetMobileAllowRemote={store.setMobileAllowRemote}
        onRefreshTerminalEnv={store.refreshTerminalEnvBundle}
      />
    </div>
  );
}
