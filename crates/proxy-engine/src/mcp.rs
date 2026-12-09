use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use bytes::Bytes;
use flow_store::BodyPart;
use flow_store::arena::create_private_dir;
use http::{Request as HttpRequest, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper::client::conn::http1 as client_h1;
use hyper_util::rt::TokioIo;
use proxy_domain::{
    BreakpointResolution, CodegenTarget, ComposeCookiePair, ComposeKeyValue, ComposeRequestSpec,
    FlowDetail, FlowFilterQuery, FlowRowSummary, FlowState, MatchSpec, McpServerStatus,
    NetworkPresetId, ResumeAllBreakpointsRequest, RuleAction, RuleEntry, RuleSource, RulesSnapshot,
    RuntimeDiscovery, SimulatorStatus, ThrottleProfile, WaitForFlowRequest, compute_flow_diff,
    contains_ignore_ascii_case, format_flow_display_url, generate_request_code,
    matches_flow_host_glob, matches_status_group, normalize_throttle_profile, parse_cookie_header,
    preset_profile,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::broadcast;

use crate::compose;
use crate::control::{build_flow_diff_side, build_request_snapshot, resolve_runtime_dir};
use crate::proxy::{ProxyRuntimeState, now_unix_ms};

const DEFAULT_LIST_LIMIT: usize = 30;
const MAX_LIST_LIMIT: usize = 200;
const DEFAULT_INSPECT_MAX_BODY_BYTES: usize = 32_768;
const MAX_INSPECT_MAX_BODY_BYTES: usize = 512 * 1024;
const WAIT_MIN_TIMEOUT_MS: u64 = 50;
const WAIT_MAX_TIMEOUT_MS: u64 = 60_000;
const WAIT_PREVIEW_CAP_BYTES: usize = 32_768;

#[derive(Debug, Default)]
pub struct McpRuntimeMetrics {
    total_requests: AtomicU64,
    last_client_name: Mutex<Option<String>>,
    last_request_unix_ms: AtomicU64,
}

impl McpRuntimeMetrics {
    pub fn record_request(&self, now_ms: u64) {
        self.total_requests.fetch_add(1, Ordering::Relaxed);
        self.last_request_unix_ms.store(now_ms, Ordering::Relaxed);
    }

    pub fn record_client_name(&self, name: String) {
        let trimmed = name.trim();
        if trimmed.is_empty() {
            return;
        }
        let mut guard = self
            .last_client_name
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        *guard = Some(trimmed.to_string());
    }

    #[must_use]
    pub fn snapshot(&self, state: &ProxyRuntimeState) -> McpServerStatus {
        let total_mcp_requests = self.total_requests.load(Ordering::Relaxed);
        let last_ts = self.last_request_unix_ms.load(Ordering::Relaxed);
        let last_client_name = self
            .last_client_name
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        McpServerStatus {
            control_mcp_url: format!("http://{}/mcp", state.control_addr),
            runtime_file_path: state.runtime_file.display().to_string(),
            cli_binary_hint: resolve_cli_binary_hint(),
            total_mcp_requests,
            last_client_name,
            last_request_unix_ms: (last_ts > 0).then_some(last_ts),
            active_mcp_mock_count: state.rules.active_mcp_mock_count(),
        }
    }
}

/// Resolve the MCP stdio launcher binary path hint.
///
/// If a standalone `netpane(.exe)` binary sits next to `current_exe()`, return it; otherwise fall
/// back to `current_exe()` itself (e.g. packaged `netpane-desktop(.exe)`, which embeds the
/// `netpane-desktop mcp [--runtime-file <path>]` stdio bridge subcommand).
#[must_use]
pub fn resolve_cli_binary_hint_for_exe(current_exe: Option<&Path>) -> String {
    let cli_name = if cfg!(windows) {
        "netpane.exe"
    } else {
        "netpane"
    };
    if let Some(exe) = current_exe {
        if let Some(dir) = exe.parent() {
            let sibling_cli = dir.join(cli_name);
            if sibling_cli.is_file() {
                return sibling_cli.display().to_string();
            }
        }
        return exe.display().to_string();
    }
    "netpane".to_string()
}

/// Resolve the MCP stdio launcher binary path hint for the currently running executable.
/// Cached once per process to avoid repeated `current_exe()` and `stat()` syscalls on status polls.
#[must_use]
pub fn resolve_cli_binary_hint() -> String {
    static CACHED_HINT: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    CACHED_HINT
        .get_or_init(|| {
            let exe = std::env::current_exe().ok();
            resolve_cli_binary_hint_for_exe(exe.as_deref())
        })
        .clone()
}

/// Resolve the `runtime.json` path used by live-attach MCP stdio bridges.
#[must_use]
pub fn resolve_mcp_runtime_file(
    explicit_runtime_file: Option<PathBuf>,
    data_dir: Option<PathBuf>,
) -> PathBuf {
    if let Some(path) = explicit_runtime_file {
        return path;
    }
    if let Some(env_file) = std::env::var_os("NETPANE_RUNTIME_FILE")
        && !env_file.is_empty()
    {
        return PathBuf::from(env_file);
    }
    resolve_runtime_dir(data_dir).join("runtime.json")
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WaitForFlowResponse {
    pub matched: Option<FlowRowSummary>,
    pub timed_out: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SimulatorSetupRequest {
    pub platform: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SimulatorSetupResponse {
    pub platform: String,
    pub status: SimulatorStatus,
    pub message: String,
}

#[must_use]
pub fn count_active_mcp_mocks(snapshot: &RulesSnapshot) -> usize {
    snapshot
        .rules
        .iter()
        .filter(|r| r.source == RuleSource::Mcp && r.enabled)
        .count()
}

fn mocks_dir(state: &ProxyRuntimeState) -> PathBuf {
    state.runtime_dir.join("mocks")
}

fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                if matches!(
                    out.components().next_back(),
                    Some(std::path::Component::Normal(_))
                ) {
                    out.pop();
                } else if !out.has_root() {
                    out.push(comp);
                }
            }
            other => out.push(other),
        }
    }
    out
}

fn canonicalize_best_effort(path: &Path) -> PathBuf {
    if let Ok(canon) = fs::canonicalize(path) {
        return canon;
    }
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else if let Ok(cwd) = std::env::current_dir() {
        cwd.join(path)
    } else {
        path.to_path_buf()
    };
    let normalized = normalize_lexical(&abs);
    if let Ok(canon) = fs::canonicalize(&normalized) {
        return canon;
    }
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    let mut cursor = normalized.as_path();
    while let Some(parent) = cursor.parent() {
        if let Some(name) = cursor.file_name() {
            tail.push(name.to_os_string());
        }
        if let Ok(canon_parent) = fs::canonicalize(parent) {
            let mut resolved = canon_parent;
            for part in tail.into_iter().rev() {
                resolved.push(part);
            }
            return resolved;
        }
        cursor = parent;
    }
    normalized
}

fn normalized_path_components(path: &Path) -> Vec<String> {
    let raw = path.to_string_lossy();
    #[cfg(windows)]
    let stripped = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
    #[cfg(not(windows))]
    let stripped = raw.as_ref();

    Path::new(stripped)
        .components()
        .filter_map(|c| match c {
            std::path::Component::CurDir => None,
            other => {
                let s = other.as_os_str().to_string_lossy();
                #[cfg(windows)]
                {
                    Some(s.to_ascii_lowercase())
                }
                #[cfg(not(windows))]
                {
                    Some(s.into_owned())
                }
            }
        })
        .collect()
}

fn path_is_within(candidate: &Path, root: &Path) -> bool {
    let cand_parts = normalized_path_components(candidate);
    let root_parts = normalized_path_components(root);
    !root_parts.is_empty()
        && cand_parts.len() >= root_parts.len()
        && cand_parts[..root_parts.len()] == root_parts[..]
}

fn paths_equal(a: &Path, b: &Path) -> bool {
    normalized_path_components(a) == normalized_path_components(b)
}

/// Reject any `RuleAction::MapLocal` `local_path` that resolves to Netpane's private
/// `<data_dir>/runtime.json` or Root CA private key (`ca-key.pem` / `netpane-root-ca-key.pem`).
pub(crate) fn validate_map_local_private_path(
    state: &ProxyRuntimeState,
    raw_path: &str,
) -> Result<(), &'static str> {
    let trimmed = raw_path.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return Err("map_local.local_path must not be empty");
    }
    let resolved = canonicalize_best_effort(Path::new(trimmed));
    let runtime_file_canon = canonicalize_best_effort(&state.runtime_file);
    let runtime_json_canon = canonicalize_best_effort(&state.runtime_dir.join("runtime.json"));
    let runtime_ca_key_canon = canonicalize_best_effort(&state.runtime_dir.join("ca-key.pem"));
    let runtime_root_ca_key_canon =
        canonicalize_best_effort(&state.runtime_dir.join(crate::tls::ROOT_CA_KEY_FILENAME));

    if paths_equal(&resolved, &runtime_file_canon)
        || paths_equal(&resolved, &runtime_json_canon)
        || paths_equal(&resolved, &runtime_ca_key_canon)
        || paths_equal(&resolved, &runtime_root_ca_key_canon)
    {
        return Err(
            "map_local.local_path must not target Netpane's private runtime.json or CA key",
        );
    }

    if let Some(ca_dir) = state.ca.cert_pem_path().parent() {
        let ca_key_short = canonicalize_best_effort(&ca_dir.join("ca-key.pem"));
        let ca_key_full = canonicalize_best_effort(&ca_dir.join(crate::tls::ROOT_CA_KEY_FILENAME));
        if paths_equal(&resolved, &ca_key_short) || paths_equal(&resolved, &ca_key_full) {
            return Err(
                "map_local.local_path must not target Netpane's private runtime.json or CA key",
            );
        }
    }

    Ok(())
}

fn validate_mcp_local_file_path(
    state: &ProxyRuntimeState,
    raw_path: &str,
) -> Result<String, String> {
    let trimmed = raw_path.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return Err("local_file_path must be a non-empty valid file path".to_string());
    }
    let candidate = Path::new(trimmed);
    if let Ok(meta) = fs::metadata(candidate)
        && meta.is_dir()
    {
        return Err("local_file_path must point to a file, not a directory".to_string());
    }

    let resolved = canonicalize_best_effort(candidate);
    if resolved.is_dir() {
        return Err("local_file_path must point to a file, not a directory".to_string());
    }

    let data_dir = canonicalize_best_effort(&state.runtime_dir);
    let mocks_root = canonicalize_best_effort(&mocks_dir(state));
    if path_is_within(&resolved, &data_dir) {
        let in_mocks =
            path_is_within(&resolved, &mocks_root) && !paths_equal(&resolved, &mocks_root);
        if !in_mocks {
            return Err(
                "local_file_path must not point inside Netpane's private data directory outside mocks/"
                    .to_string(),
            );
        }
    }

    if let Some(ca_dir) = state.ca.cert_pem_path().parent() {
        let resolved_ca = canonicalize_best_effort(ca_dir);
        if path_is_within(&resolved, &resolved_ca) {
            return Err(
                "local_file_path must not point inside Netpane's private CA directory".to_string(),
            );
        }
    }

    Ok(trimmed.to_string())
}

fn sanitize_filename_stem(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(96));
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
            out.push(ch);
        } else {
            out.push('_');
        }
        if out.len() >= 96 {
            break;
        }
    }
    let trimmed = out.trim_matches('_');
    if trimmed.is_empty() {
        "mock".to_string()
    } else {
        trimmed.to_string()
    }
}

fn generate_mock_rule_id(host_glob: &str, path_glob: Option<&str>) -> String {
    let mut slug = String::new();
    let mut last_dash = false;
    let combined = match path_glob {
        Some(p) if !p.trim().is_empty() => format!("{host_glob}-{p}"),
        _ => host_glob.to_string(),
    };
    for ch in combined.chars() {
        if ch.is_ascii_alphanumeric() {
            slug.push(ch.to_ascii_lowercase());
            last_dash = false;
        } else if !last_dash && !slug.is_empty() {
            slug.push('-');
            last_dash = true;
        }
        if slug.len() >= 64 {
            break;
        }
    }
    let clean = slug.trim_matches('-');
    if clean.is_empty() {
        "mcp-mock-default".to_string()
    } else {
        format!("mcp-mock-{clean}")
    }
}

fn write_managed_mock_file(
    dir: &Path,
    rule_id: &str,
    ext: &str,
    bytes: &[u8],
) -> Result<PathBuf, String> {
    create_private_dir(dir).map_err(|err| format!("failed to create mocks dir: {err}"))?;
    let stem = sanitize_filename_stem(rule_id);
    let target = dir.join(format!("{stem}.{ext}"));
    let tmp = dir.join(format!("{stem}.{ext}.tmp.{}", std::process::id()));

    {
        let mut opts = OpenOptions::new();
        opts.create(true).write(true).truncate(true);
        let mut file = opts
            .open(&tmp)
            .map_err(|err| format!("failed to create temp mock file: {err}"))?;
        file.write_all(bytes)
            .map_err(|err| format!("failed to write temp mock file: {err}"))?;
        file.sync_all()
            .map_err(|err| format!("failed to sync temp mock file: {err}"))?;
    }

    fs::rename(&tmp, &target)
        .map_err(|err| format!("failed to persist mock file {}: {err}", target.display()))?;
    Ok(target)
}

fn remove_managed_file_if_owned(mocks_root: &Path, local_path: &str) {
    let path = Path::new(local_path);
    if !path.exists() {
        return;
    }
    let Ok(canon_root) = fs::canonicalize(mocks_root) else {
        return;
    };
    let Ok(canon_file) = fs::canonicalize(path) else {
        return;
    };
    if canon_file.starts_with(&canon_root) && canon_file.is_file() {
        let _ = fs::remove_file(&canon_file);
    }
}

/// Remove all `RuleSource::Mcp` rules and delete managed files inside `<runtime_dir>/mocks/`.
pub fn clear_agent_mocks_internal(state: &ProxyRuntimeState) -> (usize, RulesSnapshot) {
    let (removed_rules, snap) = state.rules.delete_rules_by_source(RuleSource::Mcp);
    let root = mocks_dir(state);
    for rule in &removed_rules {
        if let RuleAction::MapLocal { local_path, .. } = &rule.action {
            remove_managed_file_if_owned(&root, local_path);
        }
    }
    if root.is_dir()
        && let Ok(entries) = fs::read_dir(&root)
    {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_file() {
                let _ = fs::remove_file(p);
            }
        }
    }
    (removed_rules.len(), snap)
}

fn flow_matches_wait(flow: &FlowRowSummary, req: &WaitForFlowRequest) -> bool {
    if matches!(flow.state, FlowState::Pending | FlowState::Paused) {
        return false;
    }
    if flow.id <= req.since_flow_id.unwrap_or(0) {
        return false;
    }
    if let Some(host_glob) = req
        .host_glob
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        && !matches_flow_host_glob(host_glob, &flow.host, flow.port, flow.sni.as_deref())
    {
        return false;
    }
    if let Some(method) = req
        .method
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        && !flow.method.eq_ignore_ascii_case(method)
    {
        return false;
    }
    if let Some(sg) = req.status_group
        && !matches_status_group(flow.status_code, sg)
    {
        return false;
    }
    if let Some(path_glob) = req
        .path_glob
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let spec = MatchSpec {
            host_glob: None,
            path_glob: Some(path_glob.to_string()),
            method: None,
        };
        let url =
            format_flow_display_url(flow.kind, &flow.scheme, &flow.host, flow.port, &flow.path);
        if !spec.matches_url(&url) {
            return false;
        }
    }
    true
}

fn scan_existing_matching_flow(
    state: &ProxyRuntimeState,
    req: &WaitForFlowRequest,
) -> Option<FlowRowSummary> {
    let since_id = req.since_flow_id.unwrap_or(0);
    let page = state
        .store
        .list_since_id(since_id, state.store.len().max(1));
    page.flows.into_iter().find(|f| flow_matches_wait(f, req))
}

/// Wait for an already-completed or upcoming flow matching `WaitForFlowRequest` up to `timeout_ms`.
pub async fn wait_for_flow(
    state: &Arc<ProxyRuntimeState>,
    req: WaitForFlowRequest,
) -> WaitForFlowResponse {
    // Subscribe BEFORE scanning so we never miss a flow completing concurrently with the scan.
    let mut rx = state.event_tx.subscribe();

    if let Some(existing) = scan_existing_matching_flow(state, &req) {
        return WaitForFlowResponse {
            matched: Some(existing),
            timed_out: false,
        };
    }

    let timeout_ms = req
        .timeout_ms
        .clamp(WAIT_MIN_TIMEOUT_MS, WAIT_MAX_TIMEOUT_MS);
    let deadline = tokio::time::Instant::now() + Duration::from_millis(timeout_ms);

    loop {
        match tokio::time::timeout_at(deadline, rx.recv()).await {
            Ok(Ok(summary)) => {
                if flow_matches_wait(&summary, &req) {
                    return WaitForFlowResponse {
                        matched: Some(summary),
                        timed_out: false,
                    };
                }
            }
            Ok(Err(broadcast::error::RecvError::Lagged(_))) => {
                if let Some(existing) = scan_existing_matching_flow(state, &req) {
                    return WaitForFlowResponse {
                        matched: Some(existing),
                        timed_out: false,
                    };
                }
            }
            Ok(Err(broadcast::error::RecvError::Closed)) | Err(_) => {
                return WaitForFlowResponse {
                    matched: None,
                    timed_out: true,
                };
            }
        }
    }
}

/// Run a simulator setup action (`status`, `ios`, `android_enable`, `android_disable`) off the async executor.
pub async fn run_simulator_setup(
    state: &Arc<ProxyRuntimeState>,
    platform: String,
) -> Result<(SimulatorSetupResponse, bool), String> {
    let normalized = platform.trim().to_ascii_lowercase();
    let ca_pem_path = state.ca.cert_pem_path().to_path_buf();
    let proxy_port = state.proxy_ipv4_addr.port();

    tokio::task::spawn_blocking(move || match normalized.as_str() {
        "status" => {
            let status = os_sys::detect_simulators();
            Ok((
                SimulatorSetupResponse {
                    platform: "status".to_string(),
                    status,
                    message: "Detected iOS Simulator and Android Emulator status".to_string(),
                },
                false,
            ))
        }
        "ios" => {
            let res = os_sys::setup_ios_simulator_ca(&ca_pem_path);
            let status = os_sys::detect_simulators();
            match res {
                Ok(message) => Ok((
                    SimulatorSetupResponse {
                        platform: "ios".to_string(),
                        status,
                        message,
                    },
                    false,
                )),
                Err(message) => Ok((
                    SimulatorSetupResponse {
                        platform: "ios".to_string(),
                        status,
                        message,
                    },
                    true,
                )),
            }
        }
        "android_enable" => {
            let res = os_sys::setup_android_emulator_proxy(proxy_port, true);
            let status = os_sys::detect_simulators();
            match res {
                Ok(message) => Ok((
                    SimulatorSetupResponse {
                        platform: "android_enable".to_string(),
                        status,
                        message,
                    },
                    false,
                )),
                Err(message) => Ok((
                    SimulatorSetupResponse {
                        platform: "android_enable".to_string(),
                        status,
                        message,
                    },
                    true,
                )),
            }
        }
        "android_disable" => {
            let res = os_sys::setup_android_emulator_proxy(proxy_port, false);
            let status = os_sys::detect_simulators();
            match res {
                Ok(message) => Ok((
                    SimulatorSetupResponse {
                        platform: "android_disable".to_string(),
                        status,
                        message,
                    },
                    false,
                )),
                Err(message) => Ok((
                    SimulatorSetupResponse {
                        platform: "android_disable".to_string(),
                        status,
                        message,
                    },
                    true,
                )),
            }
        }
        other => Err(format!(
            "invalid simulator platform '{other}': expected status, ios, android_enable, or android_disable"
        )),
    })
    .await
    .map_err(|err| format!("simulator task failed: {err}"))?
}

fn jsonrpc_ok(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result,
    })
}

fn jsonrpc_err(id: Value, code: i64, message: impl Into<String>) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message.into(),
        },
    })
}

fn mcp_tool_ok(payload: &impl Serialize) -> Value {
    let text = serde_json::to_string_pretty(payload).unwrap_or_else(|_| "{}".to_string());
    json!({
        "content": [{ "type": "text", "text": text }],
        "isError": false,
    })
}

fn mcp_tool_error(message: impl Into<String>) -> Value {
    let msg = message.into();
    let text = serde_json::to_string_pretty(&json!({ "error": msg })).unwrap_or(msg);
    json!({
        "content": [{ "type": "text", "text": text }],
        "isError": true,
    })
}

fn mcp_tool_error_payload(payload: &impl Serialize) -> Value {
    let text = serde_json::to_string_pretty(payload).unwrap_or_else(|_| "{}".to_string());
    json!({
        "content": [{ "type": "text", "text": text }],
        "isError": true,
    })
}

/// Parse raw JSON bytes and handle an MCP JSON-RPC 2.0 message.
/// Returns `None` for JSON-RPC notifications (no `"id"` field).
pub async fn handle_mcp_raw_json(
    state: &Arc<ProxyRuntimeState>,
    raw_bytes: &[u8],
) -> Option<Value> {
    let parsed: Value = match serde_json::from_slice(raw_bytes) {
        Ok(v) => v,
        Err(err) => {
            return Some(jsonrpc_err(
                Value::Null,
                -32700,
                format!("Parse error: {err}"),
            ));
        }
    };
    handle_mcp_jsonrpc(state, parsed).await
}

/// Handle a parsed MCP JSON-RPC 2.0 message against `ProxyRuntimeState`.
/// Returns `None` for JSON-RPC notifications (messages without an `"id"` property).
pub async fn handle_mcp_jsonrpc(state: &Arc<ProxyRuntimeState>, message: Value) -> Option<Value> {
    let Some(obj) = message.as_object() else {
        return Some(jsonrpc_err(
            Value::Null,
            -32600,
            "Invalid Request: expected JSON object",
        ));
    };

    let has_id = obj.contains_key("id");
    let id = obj.get("id").cloned().unwrap_or(Value::Null);
    let Some(method) = obj.get("method").and_then(Value::as_str) else {
        if !has_id {
            return None;
        }
        return Some(jsonrpc_err(
            id,
            -32600,
            "Invalid Request: missing string 'method'",
        ));
    };
    let params = obj.get("params").cloned().unwrap_or_else(|| json!({}));

    state.mcp_metrics.record_request(now_unix_ms());

    if !has_id {
        // JSON-RPC 2.0 notification (e.g. `notifications/initialized`, `notifications/cancelled`):
        // must never emit a response payload.
        return None;
    }

    match method {
        "initialize" => {
            let requested_version = params
                .get("protocolVersion")
                .and_then(Value::as_str)
                .unwrap_or("2024-11-05");
            let negotiated = match requested_version {
                "2024-11-05" | "2025-03-26" => requested_version,
                _ => "2024-11-05",
            };
            if let Some(client_name) = params
                .get("clientInfo")
                .and_then(|ci| ci.get("name"))
                .and_then(Value::as_str)
            {
                state
                    .mcp_metrics
                    .record_client_name(client_name.to_string());
            }
            Some(jsonrpc_ok(
                id,
                json!({
                    "protocolVersion": negotiated,
                    "capabilities": {
                        "tools": {
                            "listChanged": true
                        }
                    },
                    "serverInfo": {
                        "name": "netpane-mcp",
                        "version": env!("CARGO_PKG_VERSION")
                    }
                }),
            ))
        }
        "notifications/initialized" => None,
        "ping" => Some(jsonrpc_ok(id, json!({}))),
        "tools/list" => Some(jsonrpc_ok(id, json!({ "tools": mcp_tool_definitions() }))),
        "tools/call" => {
            let Some(tool_name) = params.get("name").and_then(Value::as_str) else {
                return Some(jsonrpc_err(
                    id,
                    -32602,
                    "Invalid params: missing tool 'name'",
                ));
            };
            let arguments = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            match dispatch_tool_call(state, tool_name, arguments).await {
                Ok(tool_result) => Some(jsonrpc_ok(id, tool_result)),
                Err((code, msg)) => Some(jsonrpc_err(id, code, msg)),
            }
        }
        _ => Some(jsonrpc_err(
            id,
            -32601,
            format!("Method not found: {method}"),
        )),
    }
}

fn mcp_tool_definitions() -> Value {
    json!([
        {
            "name": "proxy_status",
            "description": "Inspect live Netpane proxy status, listen addresses, SSL MITM and Root CA state, flow count, active MCP mocks, and connected simulators/emulators.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }
        },
        {
            "name": "list_flows",
            "description": "List captured HTTP/HTTPS flows with compact summaries, optionally filtered by host glob, since_flow_id, or client_filter ('ios_simulator', 'android', or User-Agent/IP substring).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "limit": { "type": "integer", "minimum": 1, "maximum": 200 },
                    "since_flow_id": { "type": "integer", "minimum": 0 },
                    "host_glob": { "type": "string" },
                    "client_filter": { "type": "string" }
                }
            }
        },
        {
            "name": "search_flows",
            "description": "Search captured flows using Netpane's multi-layer FlowFilterQuery (text/regex across URL, headers, and decoded bodies, methods, status_groups, content_categories, host_glob, client_ip, pinned_only, mitm_only).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "search": { "type": "string" },
                    "use_regex": { "type": "boolean" },
                    "search_headers": { "type": "boolean" },
                    "search_bodies": { "type": "boolean" },
                    "methods": { "type": "array", "items": { "type": "string" } },
                    "status_groups": { "type": "array", "items": { "type": "string" } },
                    "content_categories": { "type": "array", "items": { "type": "string" } },
                    "host_glob": { "type": "string" },
                    "client_ip": { "type": "string" },
                    "pinned_only": { "type": "boolean" },
                    "mitm_only": { "type": "boolean" },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 200 }
                }
            }
        },
        {
            "name": "inspect_flow",
            "description": "Inspect full decrypted request/response headers, decoded UTF-8 bodies (with paging), timing, rule match trace, and optional JSON Pointer extraction (e.g. '/data/items/0').",
            "inputSchema": {
                "type": "object",
                "required": ["flow_id"],
                "properties": {
                    "flow_id": { "type": "integer", "minimum": 1 },
                    "max_body_bytes": { "type": "integer", "minimum": 1, "maximum": 524288 },
                    "body_offset": { "type": "integer", "minimum": 0 },
                    "json_pointer": { "type": "string" }
                }
            }
        },
        {
            "name": "wait_for_flow",
            "description": "Live sniff: wait up to timeout_ms for a completed flow matching host_glob, path_glob, method, status_group, and since_flow_id, returning the summary and response preview immediately.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "host_glob": { "type": "string" },
                    "path_glob": { "type": "string" },
                    "method": { "type": "string" },
                    "status_group": { "type": "string" },
                    "since_flow_id": { "type": "integer", "minimum": 0 },
                    "timeout_ms": { "type": "integer", "minimum": 50, "maximum": 60000 }
                }
            }
        },
        {
            "name": "send_request",
            "description": "Send a fresh HTTP/HTTPS request or clone an existing flow (clone_flow_id) with optional overrides for method, url, headers, cookies, body_json/body_text, and traffic rule evaluation.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "clone_flow_id": { "type": "integer", "minimum": 1 },
                    "method": { "type": "string" },
                    "url": { "type": "string" },
                    "headers": { "type": "array", "items": { "type": "object" } },
                    "cookies": { "type": "array", "items": { "type": "object" } },
                    "body_json": {},
                    "body_text": { "type": "string" },
                    "apply_traffic_rules": { "type": "boolean" },
                    "follow_redirects": { "type": "boolean" },
                    "timeout_ms": { "type": "integer", "minimum": 100, "maximum": 120000 }
                }
            }
        },
        {
            "name": "upsert_map_local_mock",
            "description": "Create or update a zero-restart Map Local mock rule backed by an existing local_file_path or inline body_json / body_text written to Netpane's managed mocks directory.",
            "inputSchema": {
                "type": "object",
                "required": ["host_glob"],
                "properties": {
                    "rule_id": { "type": "string" },
                    "name": { "type": "string" },
                    "host_glob": { "type": "string" },
                    "path_glob": { "type": "string" },
                    "method": { "type": "string" },
                    "status_code": { "type": "integer", "minimum": 100, "maximum": 599 },
                    "headers": { "type": "array", "items": { "type": "array", "items": { "type": "string" } } },
                    "local_file_path": { "type": "string" },
                    "body_json": {},
                    "body_text": { "type": "string" },
                    "priority": { "type": "integer" }
                }
            }
        },
        {
            "name": "list_mocks",
            "description": "List active MCP-created mock rules (or all traffic rules when include_user_rules is true).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "include_user_rules": { "type": "boolean" }
                }
            }
        },
        {
            "name": "toggle_mock",
            "description": "Enable or disable an existing mock/rule by rule_id.",
            "inputSchema": {
                "type": "object",
                "required": ["rule_id", "enabled"],
                "properties": {
                    "rule_id": { "type": "string" },
                    "enabled": { "type": "boolean" }
                }
            }
        },
        {
            "name": "remove_mock",
            "description": "Delete a mock rule by rule_id and clean up its managed mock fixture file if present.",
            "inputSchema": {
                "type": "object",
                "required": ["rule_id"],
                "properties": {
                    "rule_id": { "type": "string" }
                }
            }
        },
        {
            "name": "clear_agent_mocks",
            "description": "Remove all MCP-created mock rules and delete managed files in Netpane's mocks directory.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }
        },
        {
            "name": "setup_simulator",
            "description": "Detect or configure iOS Simulator Root CA trust (macOS) or Android Emulator adb reverse + http_proxy.",
            "inputSchema": {
                "type": "object",
                "required": ["platform"],
                "properties": {
                    "platform": {
                        "type": "string",
                        "enum": ["status", "ios", "android_enable", "android_disable"]
                    }
                }
            }
        },
        {
            "name": "list_paused_breakpoints",
            "description": "List all currently paused mid-flight HTTP/HTTPS request and response breakpoints along with global breakpoint settings.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }
        },
        {
            "name": "resolve_breakpoint",
            "description": "Resolve a paused breakpoint by breakpoint_id with action 'forward', 'modify' (method/url/headers/cookies/status_code/body_text/body_base64), or 'abort' (optional status_code).",
            "inputSchema": {
                "type": "object",
                "required": ["breakpoint_id", "resolution"],
                "properties": {
                    "breakpoint_id": { "type": "string" },
                    "resolution": {
                        "type": "object",
                        "required": ["action"],
                        "properties": {
                            "action": { "type": "string", "enum": ["forward", "modify", "abort"] },
                            "method": { "type": "string" },
                            "url": { "type": "string" },
                            "headers": { "type": "array", "items": { "type": "object" } },
                            "cookies": { "type": "array", "items": { "type": "object" } },
                            "status_code": { "type": "integer", "minimum": 100, "maximum": 599 },
                            "body_text": { "type": "string" },
                            "body_base64": { "type": "string" }
                        }
                    }
                }
            }
        },
        {
            "name": "resume_all_breakpoints",
            "description": "Flush all currently paused breakpoints with action 'forward' (default) or 'abort'.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": { "type": "string", "enum": ["forward", "abort"] }
                }
            }
        },
        {
            "name": "list_stream_frames",
            "description": "Inspect live or completed WebSocket (ws://, wss://) and Server-Sent Events (text/event-stream) frames captured for a flow, supporting incremental since_seq paging.",
            "inputSchema": {
                "type": "object",
                "required": ["flow_id"],
                "properties": {
                    "flow_id": { "type": "integer", "minimum": 1 },
                    "since_seq": { "type": "integer", "minimum": 0 },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 10000 }
                }
            }
        },
        {
            "name": "set_network_throttle",
            "description": "Configure global network throttling / conditions (latency, jitter, download/upload kbps, packet loss, or preset such as offline, slow3g, fast3g, slow4g, lossy_wifi, satellite, custom, none) without throttling Netpane's loopback control plane.",
            "inputSchema": {
                "type": "object",
                "required": ["enabled"],
                "properties": {
                    "enabled": { "type": "boolean" },
                    "preset": {
                        "type": "string",
                        "enum": ["none", "offline", "slow3g", "fast3g", "slow4g", "lossy_wifi", "satellite", "custom"]
                    },
                    "latency_ms": { "type": "integer", "minimum": 0, "maximum": 60000 },
                    "jitter_ms": { "type": "integer", "minimum": 0, "maximum": 30000 },
                    "download_kbps": { "type": "integer", "minimum": 0 },
                    "upload_kbps": { "type": "integer", "minimum": 0 },
                    "packet_loss_pct": { "type": "integer", "minimum": 0, "maximum": 100 }
                }
            }
        },
        {
            "name": "generate_request_code",
            "description": "Generate an executable client code snippet for a captured flow in curl_posix, curl_powershell, python_requests, js_fetch, node_axios, go_net_http, rust_reqwest, or swift_url_session.",
            "inputSchema": {
                "type": "object",
                "required": ["flow_id", "target"],
                "properties": {
                    "flow_id": { "type": "integer", "minimum": 1 },
                    "target": {
                        "type": "string",
                        "enum": [
                            "curl_posix",
                            "curl_powershell",
                            "python_requests",
                            "js_fetch",
                            "node_axios",
                            "go_net_http",
                            "rust_reqwest",
                            "swift_url_session"
                        ]
                    }
                }
            }
        },
        {
            "name": "diff_flows",
            "description": "Compute a structural diff between two captured flows across method, base URL, status code, query parameters, normalized headers, and JSON-canonicalized request/response bodies.",
            "inputSchema": {
                "type": "object",
                "required": ["left_flow_id", "right_flow_id"],
                "properties": {
                    "left_flow_id": { "type": "integer", "minimum": 1 },
                    "right_flow_id": { "type": "integer", "minimum": 1 }
                }
            }
        },
        {
            "name": "export_har",
            "description": "Export captured flows as a HAR 1.2 JSON document, optionally restricted to specific flow_ids or the most recent limit flows.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "flow_ids": { "type": "array", "items": { "type": "integer", "minimum": 1 } },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 10000 }
                }
            }
        }
    ])
}

async fn dispatch_tool_call(
    state: &Arc<ProxyRuntimeState>,
    tool_name: &str,
    arguments: Value,
) -> Result<Value, (i64, String)> {
    match tool_name {
        "proxy_status" => Ok(tool_proxy_status(state).await),
        "list_flows" => Ok(tool_list_flows(state, arguments)),
        "search_flows" => Ok(tool_search_flows(state, arguments).await),
        "inspect_flow" => Ok(tool_inspect_flow(state, arguments).await),
        "wait_for_flow" => Ok(tool_wait_for_flow(state, arguments).await),
        "send_request" => Ok(tool_send_request(state, arguments).await),
        "upsert_map_local_mock" => Ok(tool_upsert_map_local_mock(state, arguments)),
        "list_mocks" => Ok(tool_list_mocks(state, arguments)),
        "toggle_mock" => Ok(tool_toggle_mock(state, arguments)),
        "remove_mock" => Ok(tool_remove_mock(state, arguments)),
        "clear_agent_mocks" => Ok(tool_clear_agent_mocks(state)),
        "setup_simulator" => Ok(tool_setup_simulator(state, arguments).await),
        "list_paused_breakpoints" => Ok(tool_list_paused_breakpoints(state)),
        "resolve_breakpoint" => Ok(tool_resolve_breakpoint(state, arguments)),
        "resume_all_breakpoints" => Ok(tool_resume_all_breakpoints(state, arguments)),
        "list_stream_frames" => Ok(tool_list_stream_frames(state, arguments)),
        "set_network_throttle" => Ok(tool_set_network_throttle(state, arguments)),
        "generate_request_code" => Ok(tool_generate_request_code(state, arguments).await),
        "diff_flows" => Ok(tool_diff_flows(state, arguments).await),
        "export_har" => Ok(tool_export_har(state, arguments).await),
        other => Err((-32602, format!("Invalid params: unknown tool '{other}'"))),
    }
}

async fn tool_proxy_status(state: &Arc<ProxyRuntimeState>) -> Value {
    let st = Arc::clone(state);
    let (sys_proxy_enabled, simulators) = tokio::task::spawn_blocking(move || {
        let sys_enabled = st.system_proxy_status().is_ok_and(|s| s.enabled);
        let sims = os_sys::detect_simulators();
        (sys_enabled, sims)
    })
    .await
    .unwrap_or_else(|_| {
        (
            false,
            SimulatorStatus {
                ios_simctl_available: false,
                booted_ios_simulators: Vec::new(),
                android_adb_available: false,
                connected_android_devices: Vec::new(),
            },
        )
    });

    let rules_snap = state.rules.snapshot();
    let cert_status = state.cert_status();
    let mut listen_addrs = vec![state.proxy_ipv4_addr.to_string()];
    if let Some(v6) = state.proxy_ipv6_addr {
        listen_addrs.push(v6.to_string());
    }

    let payload = json!({
        "capturing": !state.capture_paused.load(Ordering::Relaxed),
        "listen_addrs": listen_addrs,
        "ssl_proxying_enabled": rules_snap.ssl_proxying_enabled,
        "ca_trusted": cert_status.trusted_in_os,
        "system_proxy_enabled": sys_proxy_enabled,
        "total_flows": state.store.len(),
        "active_mcp_mock_count": count_active_mcp_mocks(&rules_snap),
        "simulators": simulators,
    });
    mcp_tool_ok(&payload)
}

#[derive(Debug, Default, Deserialize)]
struct ListFlowsArgs {
    #[serde(default)]
    limit: Option<usize>,
    #[serde(default)]
    since_flow_id: Option<u64>,
    #[serde(default)]
    host_glob: Option<String>,
    #[serde(default)]
    client_filter: Option<String>,
}

fn matches_client_filter(state: &ProxyRuntimeState, flow: &FlowRowSummary, filter: &str) -> bool {
    let trimmed = filter.trim();
    if trimmed.is_empty() {
        return true;
    }

    let (stored_client_addr, user_agent) = state
        .store
        .flow_client_and_user_agent(flow.id)
        .unwrap_or((None, None));
    let client_addr = stored_client_addr
        .as_deref()
        .unwrap_or(flow.client_addr.as_str());

    if trimmed.eq_ignore_ascii_case("ios_simulator") {
        return user_agent.as_deref().is_some_and(|ua| {
            contains_ignore_ascii_case(ua, "cfnetwork") || contains_ignore_ascii_case(ua, "darwin")
        });
    }
    if trimmed.eq_ignore_ascii_case("android") {
        return user_agent.as_deref().is_some_and(|ua| {
            contains_ignore_ascii_case(ua, "okhttp") || contains_ignore_ascii_case(ua, "dalvik")
        });
    }

    contains_ignore_ascii_case(client_addr, trimmed)
        || user_agent
            .as_deref()
            .is_some_and(|ua| contains_ignore_ascii_case(ua, trimmed))
}

fn tool_list_flows(state: &Arc<ProxyRuntimeState>, arguments: Value) -> Value {
    let args: ListFlowsArgs = match serde_json::from_value(arguments) {
        Ok(a) => a,
        Err(err) => return mcp_tool_error(format!("invalid list_flows arguments: {err}")),
    };

    let limit = args
        .limit
        .unwrap_or(DEFAULT_LIST_LIMIT)
        .clamp(1, MAX_LIST_LIMIT);
    let since_id = args.since_flow_id.unwrap_or(0);
    let host_glob = args
        .host_glob
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let client_filter = args
        .client_filter
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let total_in_store = state.store.len().max(1);
    let page = state.store.list_since_id(since_id, total_in_store);

    let mut matched: Vec<FlowRowSummary> = page
        .flows
        .into_iter()
        .filter(|flow| {
            if let Some(glob) = host_glob
                && !matches_flow_host_glob(glob, &flow.host, flow.port, flow.sni.as_deref())
            {
                return false;
            }
            if let Some(cf) = client_filter
                && !matches_client_filter(state, flow, cf)
            {
                return false;
            }
            true
        })
        .collect();

    let total_matched = matched.len();
    if matched.len() > limit {
        let start = matched.len() - limit;
        matched.drain(0..start);
    }

    mcp_tool_ok(&json!({
        "flows": matched,
        "total_matched": total_matched,
    }))
}

async fn tool_search_flows(state: &Arc<ProxyRuntimeState>, arguments: Value) -> Value {
    let mut filter: FlowFilterQuery = match serde_json::from_value(arguments) {
        Ok(q) => q,
        Err(err) => return mcp_tool_error(format!("invalid search_flows arguments: {err}")),
    };
    let effective_limit = filter
        .limit
        .unwrap_or(DEFAULT_LIST_LIMIT)
        .clamp(1, MAX_LIST_LIMIT);
    filter.limit = Some(effective_limit);

    let pins = state.pins.list();
    let store = Arc::clone(&state.store);
    match tokio::task::spawn_blocking(move || store.query_flows(&filter, &pins)).await {
        Ok(Ok(res)) => mcp_tool_ok(&json!({
            "flows": res.flows,
            "total_matched": res.total_matched,
        })),
        Ok(Err(err)) => mcp_tool_error(err),
        Err(err) => mcp_tool_error(format!("search_flows task failed: {err}")),
    }
}

#[derive(Debug, Deserialize)]
struct InspectFlowArgs {
    flow_id: u64,
    #[serde(default)]
    max_body_bytes: Option<usize>,
    #[serde(default)]
    body_offset: Option<usize>,
    #[serde(default)]
    json_pointer: Option<String>,
}

fn slice_utf8_window(bytes: &[u8], offset: usize, max_bytes: usize) -> (Option<String>, bool) {
    if bytes.is_empty() {
        return (None, false);
    }
    if offset >= bytes.len() {
        return (Some(String::new()), false);
    }
    let end = offset.saturating_add(max_bytes).min(bytes.len());
    let truncated = end < bytes.len();
    let window = &bytes[offset..end];
    if window.contains(&0) {
        return (None, truncated);
    }
    let text = match std::str::from_utf8(window) {
        Ok(s) => s.to_string(),
        Err(err) if err.error_len().is_none() && truncated => {
            match std::str::from_utf8(&window[..err.valid_up_to()]) {
                Ok(s) => s.to_string(),
                Err(_) => return (None, truncated),
            }
        }
        Err(_) => return (None, truncated),
    };
    (Some(text), truncated)
}

async fn tool_inspect_flow(state: &Arc<ProxyRuntimeState>, arguments: Value) -> Value {
    let args: InspectFlowArgs = match serde_json::from_value(arguments) {
        Ok(a) => a,
        Err(err) => return mcp_tool_error(format!("invalid inspect_flow arguments: {err}")),
    };

    let store = Arc::clone(&state.store);
    let max_body_bytes = args
        .max_body_bytes
        .unwrap_or(DEFAULT_INSPECT_MAX_BODY_BYTES)
        .clamp(1, MAX_INSPECT_MAX_BODY_BYTES);
    let body_offset = args.body_offset.unwrap_or(0);
    let flow_id = args.flow_id;
    let json_pointer = args.json_pointer;

    match tokio::task::spawn_blocking(move || -> Result<Value, String> {
        let detail: FlowDetail = store.get_detail(flow_id).map_err(|err| err.to_string())?;

        let req_bytes = store
            .read_body_bytes_decoded(flow_id, BodyPart::Request, true)
            .or_else(|_| store.read_body_bytes(flow_id, BodyPart::Request))
            .unwrap_or_default();
        let (request_body_utf8, _) = slice_utf8_window(&req_bytes, 0, max_body_bytes);

        let res_bytes = store
            .read_body_bytes_decoded(flow_id, BodyPart::Response, true)
            .or_else(|_| store.read_body_bytes(flow_id, BodyPart::Response))
            .unwrap_or_default();
        let (response_body_utf8, response_body_truncated) =
            slice_utf8_window(&res_bytes, body_offset, max_body_bytes);

        let json_pointer_value = if let Some(ptr) = json_pointer.as_deref() {
            serde_json::from_slice::<Value>(&res_bytes)
                .ok()
                .and_then(|doc| doc.pointer(ptr).cloned())
                .unwrap_or(Value::Null)
        } else {
            Value::Null
        };

        let summary = detail.summary.clone();
        Ok(json!({
            "summary": summary,
            "detail": detail,
            "request_body_utf8": request_body_utf8,
            "response_body_utf8": response_body_utf8,
            "response_body_truncated": response_body_truncated,
            "json_pointer_value": json_pointer_value,
        }))
    })
    .await
    {
        Ok(Ok(payload)) => mcp_tool_ok(&payload),
        Ok(Err(err)) => mcp_tool_error(err),
        Err(err) => mcp_tool_error(format!("inspect_flow task failed: {err}")),
    }
}

async fn tool_wait_for_flow(state: &Arc<ProxyRuntimeState>, arguments: Value) -> Value {
    let req: WaitForFlowRequest = match serde_json::from_value(arguments) {
        Ok(r) => r,
        Err(err) => return mcp_tool_error(format!("invalid wait_for_flow arguments: {err}")),
    };

    let result = wait_for_flow(state, req).await;
    let response_body_preview_utf8 = if let Some(flow) = result.matched.as_ref() {
        let store = Arc::clone(&state.store);
        let flow_id = flow.id;
        tokio::task::spawn_blocking(move || {
            let bytes = store
                .read_body_bytes_decoded(flow_id, BodyPart::Response, true)
                .or_else(|_| store.read_body_bytes(flow_id, BodyPart::Response))
                .ok()?;
            let (preview, _) = slice_utf8_window(&bytes, 0, WAIT_PREVIEW_CAP_BYTES);
            preview
        })
        .await
        .ok()
        .flatten()
    } else {
        None
    };

    mcp_tool_ok(&json!({
        "matched": result.matched,
        "timed_out": result.timed_out,
        "response_body_preview_utf8": response_body_preview_utf8,
    }))
}

#[derive(Debug, Default, Deserialize)]
struct SendRequestArgs {
    #[serde(default)]
    clone_flow_id: Option<u64>,
    #[serde(default)]
    method: Option<String>,
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    headers: Option<Vec<ComposeKeyValue>>,
    #[serde(default)]
    cookies: Option<Vec<ComposeCookiePair>>,
    #[serde(default)]
    body_json: Option<Value>,
    #[serde(default)]
    body_text: Option<String>,
    #[serde(default)]
    body_base64: Option<String>,
    #[serde(default)]
    apply_traffic_rules: Option<bool>,
    #[serde(default)]
    follow_redirects: Option<bool>,
    #[serde(default)]
    timeout_ms: Option<u64>,
}

fn merge_headers(
    mut base: Vec<ComposeKeyValue>,
    overrides: Vec<ComposeKeyValue>,
) -> Vec<ComposeKeyValue> {
    let override_keys: Vec<String> = overrides
        .iter()
        .map(|h| h.key.trim().to_ascii_lowercase())
        .filter(|k| !k.is_empty())
        .collect();
    base.retain(|h| !override_keys.contains(&h.key.trim().to_ascii_lowercase()));
    base.extend(overrides);
    base
}

fn merge_cookies(
    mut base: Vec<ComposeCookiePair>,
    overrides: Vec<ComposeCookiePair>,
) -> Vec<ComposeCookiePair> {
    for ov in overrides {
        if let Some(existing) = base.iter_mut().find(|c| c.name == ov.name) {
            existing.value = ov.value;
            existing.enabled = ov.enabled;
        } else {
            base.push(ov);
        }
    }
    base
}

async fn tool_send_request(state: &Arc<ProxyRuntimeState>, arguments: Value) -> Value {
    let args: SendRequestArgs = match serde_json::from_value(arguments) {
        Ok(a) => a,
        Err(err) => return mcp_tool_error(format!("invalid send_request arguments: {err}")),
    };

    let (mut method, mut url, mut headers, mut cookies, mut body_text, mut body_base64) =
        if let Some(fid) = args.clone_flow_id {
            let store = Arc::clone(&state.store);
            let (detail, req_bytes) = match tokio::task::spawn_blocking(move || {
                let detail = store.get_detail(fid).map_err(|err| err.to_string())?;
                let req_bytes = store
                    .read_body_bytes_decoded(fid, BodyPart::Request, true)
                    .or_else(|_| store.read_body_bytes(fid, BodyPart::Request))
                    .unwrap_or_default();
                Ok::<_, String>((detail, req_bytes))
            })
            .await
            {
                Ok(Ok(pair)) => pair,
                Ok(Err(err)) => {
                    return mcp_tool_error(format!("clone_flow_id {fid} not found: {err}"));
                }
                Err(err) => {
                    return mcp_tool_error(format!("clone_flow_id {fid} read failed: {err}"));
                }
            };
            let base_url = format_flow_display_url(
                detail.summary.kind,
                &detail.summary.scheme,
                &detail.summary.host,
                detail.summary.port,
                &detail.summary.path,
            );
            let raw_cookie_vals: Vec<String> = detail
                .request_headers
                .iter()
                .filter(|(k, _)| k.eq_ignore_ascii_case("cookie"))
                .map(|(_, v)| v.clone())
                .collect();
            let base_cookies = parse_cookie_header(&raw_cookie_vals);
            let base_headers: Vec<ComposeKeyValue> = detail
                .request_headers
                .into_iter()
                .map(|(key, value)| ComposeKeyValue {
                    key,
                    value,
                    enabled: true,
                })
                .collect();

            let (bt, bb) = if req_bytes.is_empty() {
                (None, None)
            } else if let Ok(txt) = String::from_utf8(req_bytes.clone()) {
                (Some(txt), None)
            } else {
                (None, Some(BASE64_STANDARD.encode(&req_bytes)))
            };

            (
                detail.summary.method,
                base_url,
                base_headers,
                base_cookies,
                bt,
                bb,
            )
        } else {
            let Some(u) = args.url.clone().filter(|s| !s.trim().is_empty()) else {
                return mcp_tool_error(
                    "send_request requires either 'clone_flow_id' or a non-empty 'url'",
                );
            };
            ("GET".to_string(), u, Vec::new(), Vec::new(), None, None)
        };

    if let Some(m) = args.method.filter(|s| !s.trim().is_empty()) {
        method = m;
    }
    if let Some(u) = args.url.filter(|s| !s.trim().is_empty()) {
        url = u;
    }
    if let Some(hdrs) = args.headers {
        if args.clone_flow_id.is_some() {
            headers = merge_headers(headers, hdrs);
        } else {
            headers = hdrs;
        }
    }
    if let Some(cks) = args.cookies {
        if args.clone_flow_id.is_some() {
            cookies = merge_cookies(cookies, cks);
        } else {
            cookies = cks;
        }
    }

    if let Some(json_val) = args.body_json {
        match serde_json::to_string(&json_val) {
            Ok(serialized) => {
                body_text = Some(serialized);
                body_base64 = None;
                let has_ct = headers
                    .iter()
                    .any(|h| h.enabled && h.key.trim().eq_ignore_ascii_case("content-type"));
                if !has_ct {
                    headers.push(ComposeKeyValue {
                        key: "Content-Type".to_string(),
                        value: "application/json".to_string(),
                        enabled: true,
                    });
                }
            }
            Err(err) => return mcp_tool_error(format!("failed to serialize body_json: {err}")),
        }
    } else if let Some(txt) = args.body_text {
        body_text = Some(txt);
        body_base64 = None;
    } else if let Some(b64) = args.body_base64 {
        body_base64 = Some(b64);
        body_text = None;
    }

    let spec = ComposeRequestSpec {
        parent_flow_id: args.clone_flow_id,
        source: Some("mcp".to_string()),
        method,
        url,
        headers,
        cookies,
        body_text,
        body_base64,
        apply_traffic_rules: args.apply_traffic_rules.unwrap_or(true),
        follow_redirects: args.follow_redirects.unwrap_or(false),
        timeout_ms: args.timeout_ms.unwrap_or(30_000),
    };

    match compose::execute_composed_request(state, spec).await {
        Ok(res) => mcp_tool_ok(&res),
        Err(err) => mcp_tool_error(err.to_string()),
    }
}

#[derive(Debug, Deserialize)]
struct UpsertMockArgs {
    #[serde(default)]
    rule_id: Option<String>,
    #[serde(default)]
    name: Option<String>,
    host_glob: String,
    #[serde(default)]
    path_glob: Option<String>,
    #[serde(default)]
    method: Option<String>,
    #[serde(default)]
    status_code: Option<u16>,
    #[serde(default)]
    headers: Option<Vec<(String, String)>>,
    #[serde(default)]
    local_file_path: Option<String>,
    #[serde(default)]
    body_json: Option<Value>,
    #[serde(default)]
    body_text: Option<String>,
    #[serde(default)]
    priority: Option<i32>,
}

fn tool_upsert_map_local_mock(state: &Arc<ProxyRuntimeState>, arguments: Value) -> Value {
    let args: UpsertMockArgs = match serde_json::from_value(arguments) {
        Ok(a) => a,
        Err(err) => {
            return mcp_tool_error(format!("invalid upsert_map_local_mock arguments: {err}"));
        }
    };

    let host_glob = args.host_glob.trim().to_string();
    if host_glob.is_empty() {
        return mcp_tool_error("host_glob must not be empty");
    }
    let path_glob = args
        .path_glob
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    let method = args
        .method
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_uppercase);

    let rule_id = args
        .rule_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map_or_else(
            || generate_mock_rule_id(&host_glob, path_glob.as_deref()),
            ToString::to_string,
        );

    // Reject attempts to overwrite a User or Builtin rule before touching disk.
    if let Some(existing) = state
        .rules
        .snapshot()
        .rules
        .into_iter()
        .find(|r| r.id == rule_id)
        && existing.source != RuleSource::Mcp
    {
        return mcp_tool_error(format!(
            "refusing to overwrite non-MCP rule '{rule_id}' (only MCP-created rules may be modified via MCP)"
        ));
    }

    let mut headers = args.headers.unwrap_or_default();
    let local_path = if let Some(json_val) = args.body_json {
        let bytes = match serde_json::to_vec_pretty(&json_val) {
            Ok(b) => b,
            Err(err) => return mcp_tool_error(format!("failed to serialize body_json: {err}")),
        };
        let has_ct = headers
            .iter()
            .any(|(k, _)| k.trim().eq_ignore_ascii_case("content-type"));
        if !has_ct {
            headers.push(("Content-Type".to_string(), "application/json".to_string()));
        }
        match write_managed_mock_file(&mocks_dir(state), &rule_id, "json", &bytes) {
            Ok(p) => p.display().to_string(),
            Err(err) => return mcp_tool_error(err),
        }
    } else if let Some(text) = args.body_text {
        match write_managed_mock_file(&mocks_dir(state), &rule_id, "txt", text.as_bytes()) {
            Ok(p) => p.display().to_string(),
            Err(err) => return mcp_tool_error(err),
        }
    } else if let Some(path) = args
        .local_file_path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        match validate_mcp_local_file_path(state, path) {
            Ok(valid) => valid,
            Err(err) => return mcp_tool_error(err),
        }
    } else {
        return mcp_tool_error(
            "upsert_map_local_mock requires one of local_file_path, body_json, or body_text",
        );
    };

    let name = args
        .name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map_or_else(
            || {
                format!(
                    "MCP Mock: {host_glob}{}",
                    path_glob.as_deref().unwrap_or("")
                )
            },
            ToString::to_string,
        );

    let rule = RuleEntry {
        id: rule_id,
        name,
        enabled: true,
        source: RuleSource::Mcp,
        priority: args.priority.unwrap_or(250),
        match_spec: MatchSpec {
            host_glob: Some(host_glob),
            path_glob,
            method,
        },
        action: RuleAction::MapLocal {
            local_path,
            status_code: args.status_code.unwrap_or(200),
            headers,
        },
    };

    match state
        .rules
        .try_upsert_rule_for_source(rule.clone(), RuleSource::Mcp)
    {
        Ok(snap) => mcp_tool_ok(&json!({
            "rule": rule,
            "active_mcp_mock_count": count_active_mcp_mocks(&snap),
        })),
        Err(err) => mcp_tool_error(err),
    }
}

#[derive(Debug, Default, Deserialize)]
struct ListMocksArgs {
    #[serde(default)]
    include_user_rules: bool,
}

fn tool_list_mocks(state: &Arc<ProxyRuntimeState>, arguments: Value) -> Value {
    let args: ListMocksArgs = match serde_json::from_value(arguments) {
        Ok(a) => a,
        Err(err) => return mcp_tool_error(format!("invalid list_mocks arguments: {err}")),
    };
    let snap = state.rules.snapshot();
    let active_mcp_mock_count = count_active_mcp_mocks(&snap);
    let rules: Vec<RuleEntry> = if args.include_user_rules {
        snap.rules
    } else {
        snap.rules
            .into_iter()
            .filter(|r| r.source == RuleSource::Mcp)
            .collect()
    };

    mcp_tool_ok(&json!({
        "rules": rules,
        "active_mcp_mock_count": active_mcp_mock_count,
    }))
}

#[derive(Debug, Deserialize)]
struct ToggleMockArgs {
    rule_id: String,
    enabled: bool,
}

fn tool_toggle_mock(state: &Arc<ProxyRuntimeState>, arguments: Value) -> Value {
    let args: ToggleMockArgs = match serde_json::from_value(arguments) {
        Ok(a) => a,
        Err(err) => return mcp_tool_error(format!("invalid toggle_mock arguments: {err}")),
    };

    match state
        .rules
        .try_set_rule_enabled_for_source(&args.rule_id, args.enabled, RuleSource::Mcp)
    {
        Ok(rule) => mcp_tool_ok(&json!({ "rule": rule })),
        Err("rule not found") => mcp_tool_error(format!("rule '{}' not found", args.rule_id)),
        Err(_) => mcp_tool_error(format!(
            "refusing to toggle non-MCP rule '{}' (only MCP-created rules may be modified via MCP)",
            args.rule_id
        )),
    }
}

#[derive(Debug, Deserialize)]
struct RemoveMockArgs {
    rule_id: String,
}

fn tool_remove_mock(state: &Arc<ProxyRuntimeState>, arguments: Value) -> Value {
    let args: RemoveMockArgs = match serde_json::from_value(arguments) {
        Ok(a) => a,
        Err(err) => return mcp_tool_error(format!("invalid remove_mock arguments: {err}")),
    };

    match state
        .rules
        .try_delete_rule_for_source(&args.rule_id, RuleSource::Mcp)
    {
        Ok((Some(rule), next_snap)) => {
            if let RuleAction::MapLocal { local_path, .. } = &rule.action {
                remove_managed_file_if_owned(&mocks_dir(state), local_path);
            }
            mcp_tool_ok(&json!({
                "removed": true,
                "rule_id": args.rule_id,
                "active_mcp_mock_count": count_active_mcp_mocks(&next_snap),
            }))
        }
        Ok((None, current_snap)) => mcp_tool_ok(&json!({
            "removed": false,
            "rule_id": args.rule_id,
            "active_mcp_mock_count": count_active_mcp_mocks(&current_snap),
        })),
        Err(_) => mcp_tool_error(format!(
            "refusing to delete non-MCP rule '{}' (only MCP-created rules may be deleted via MCP)",
            args.rule_id
        )),
    }
}

fn tool_clear_agent_mocks(state: &Arc<ProxyRuntimeState>) -> Value {
    let (removed_count, _snap) = clear_agent_mocks_internal(state);
    mcp_tool_ok(&json!({
        "removed_count": removed_count,
        "active_mcp_mock_count": 0,
    }))
}

async fn tool_setup_simulator(state: &Arc<ProxyRuntimeState>, arguments: Value) -> Value {
    let args: SimulatorSetupRequest = match serde_json::from_value(arguments) {
        Ok(a) => a,
        Err(err) => return mcp_tool_error(format!("invalid setup_simulator arguments: {err}")),
    };

    match run_simulator_setup(state, args.platform).await {
        Ok((resp, is_err)) => {
            if is_err {
                mcp_tool_error_payload(&resp)
            } else {
                mcp_tool_ok(&resp)
            }
        }
        Err(err) => mcp_tool_error(err),
    }
}

fn tool_list_paused_breakpoints(state: &Arc<ProxyRuntimeState>) -> Value {
    let snap = state.breakpoints.snapshot();
    mcp_tool_ok(&snap)
}

#[derive(Debug, Deserialize)]
struct ResolveBreakpointArgs {
    breakpoint_id: String,
    resolution: BreakpointResolution,
}

fn tool_resolve_breakpoint(state: &Arc<ProxyRuntimeState>, arguments: Value) -> Value {
    let args: ResolveBreakpointArgs = match serde_json::from_value(arguments) {
        Ok(a) => a,
        Err(err) => {
            return mcp_tool_error(format!("invalid resolve_breakpoint arguments: {err}"));
        }
    };
    match state
        .breakpoints
        .resolve(&args.breakpoint_id, args.resolution)
    {
        Ok(snap) => mcp_tool_ok(&snap),
        Err(err) => mcp_tool_error(err.to_string()),
    }
}

fn tool_resume_all_breakpoints(state: &Arc<ProxyRuntimeState>, arguments: Value) -> Value {
    let args: ResumeAllBreakpointsRequest = if arguments.is_null() {
        ResumeAllBreakpointsRequest {
            action: "forward".to_string(),
        }
    } else {
        match serde_json::from_value(arguments) {
            Ok(a) => a,
            Err(err) => {
                return mcp_tool_error(format!("invalid resume_all_breakpoints arguments: {err}"));
            }
        }
    };
    match state.breakpoints.resume_all(&args.action) {
        Ok(snap) => mcp_tool_ok(&snap),
        Err(err) => mcp_tool_error(err),
    }
}

#[derive(Debug, Deserialize)]
struct ListStreamFramesArgs {
    flow_id: u64,
    #[serde(default)]
    since_seq: Option<u32>,
    #[serde(default)]
    limit: Option<usize>,
}

fn tool_list_stream_frames(state: &Arc<ProxyRuntimeState>, arguments: Value) -> Value {
    let args: ListStreamFramesArgs = match serde_json::from_value(arguments) {
        Ok(a) => a,
        Err(err) => {
            return mcp_tool_error(format!("invalid list_stream_frames arguments: {err}"));
        }
    };
    let since_seq = args.since_seq.unwrap_or(0);
    let limit = args
        .limit
        .unwrap_or(500)
        .clamp(1, flow_store::MAX_FRAMES_PER_FLOW);
    match state
        .store
        .get_stream_frames(args.flow_id, since_seq, limit)
    {
        Some(resp) => mcp_tool_ok(&resp),
        None => mcp_tool_error(format!("flow {} not found", args.flow_id)),
    }
}

#[derive(Debug, Deserialize)]
struct SetNetworkThrottleArgs {
    enabled: bool,
    #[serde(default)]
    preset: Option<NetworkPresetId>,
    #[serde(default)]
    latency_ms: Option<u64>,
    #[serde(default)]
    jitter_ms: Option<u64>,
    #[serde(default)]
    download_kbps: Option<u64>,
    #[serde(default)]
    upload_kbps: Option<u64>,
    #[serde(default)]
    packet_loss_pct: Option<u8>,
}

fn tool_set_network_throttle(state: &Arc<ProxyRuntimeState>, arguments: Value) -> Value {
    let args: SetNetworkThrottleArgs = match serde_json::from_value(arguments) {
        Ok(a) => a,
        Err(err) => {
            return mcp_tool_error(format!("invalid set_network_throttle arguments: {err}"));
        }
    };

    let mut profile = match args.preset {
        Some(NetworkPresetId::Custom) => ThrottleProfile {
            enabled: args.enabled,
            preset: NetworkPresetId::Custom,
            latency_ms: 0,
            jitter_ms: 0,
            download_kbps: 0,
            upload_kbps: 0,
            packet_loss_pct: 0,
        },
        Some(preset) => {
            let mut p = preset_profile(preset);
            p.enabled = args.enabled;
            p
        }
        None => ThrottleProfile {
            enabled: args.enabled,
            preset: if args.enabled {
                NetworkPresetId::Custom
            } else {
                NetworkPresetId::None
            },
            latency_ms: 0,
            jitter_ms: 0,
            download_kbps: 0,
            upload_kbps: 0,
            packet_loss_pct: 0,
        },
    };

    if let Some(v) = args.latency_ms {
        profile.latency_ms = v;
    }
    if let Some(v) = args.jitter_ms {
        profile.jitter_ms = v;
    }
    if let Some(v) = args.download_kbps {
        profile.download_kbps = v;
    }
    if let Some(v) = args.upload_kbps {
        profile.upload_kbps = v;
    }
    if let Some(v) = args.packet_loss_pct {
        profile.packet_loss_pct = v;
    }

    let profile = normalize_throttle_profile(profile);

    match state.set_throttle_profile(profile) {
        Ok(updated) => mcp_tool_ok(&updated),
        Err(err) => mcp_tool_error(err),
    }
}

#[derive(Debug, Deserialize)]
struct GenerateRequestCodeArgs {
    flow_id: u64,
    target: CodegenTarget,
}

async fn tool_generate_request_code(state: &Arc<ProxyRuntimeState>, arguments: Value) -> Value {
    let args: GenerateRequestCodeArgs = match serde_json::from_value(arguments) {
        Ok(a) => a,
        Err(err) => {
            return mcp_tool_error(format!("invalid generate_request_code arguments: {err}"));
        }
    };
    let store = Arc::clone(&state.store);
    match tokio::task::spawn_blocking(move || build_request_snapshot(&store, args.flow_id)).await {
        Ok(Ok(snapshot)) => {
            let code = generate_request_code(args.target, &snapshot);
            mcp_tool_ok(&json!({
                "flow_id": args.flow_id,
                "target": args.target,
                "code": code,
            }))
        }
        Ok(Err(flow_store::FlowStoreError::NotFound(id))) => {
            mcp_tool_error(format!("flow {id} not found"))
        }
        Ok(Err(err)) => mcp_tool_error(format!("failed to inspect flow for codegen: {err}")),
        Err(err) => mcp_tool_error(format!("generate_request_code task failed: {err}")),
    }
}

#[derive(Debug, Deserialize)]
struct DiffFlowsArgs {
    left_flow_id: u64,
    right_flow_id: u64,
}

async fn tool_diff_flows(state: &Arc<ProxyRuntimeState>, arguments: Value) -> Value {
    let args: DiffFlowsArgs = match serde_json::from_value(arguments) {
        Ok(a) => a,
        Err(err) => return mcp_tool_error(format!("invalid diff_flows arguments: {err}")),
    };
    let store = Arc::clone(&state.store);
    match tokio::task::spawn_blocking(move || {
        let left = build_flow_diff_side(&store, args.left_flow_id)?;
        let right = build_flow_diff_side(&store, args.right_flow_id)?;
        Ok::<_, flow_store::FlowStoreError>(compute_flow_diff(&left, &right))
    })
    .await
    {
        Ok(Ok(report)) => mcp_tool_ok(&report),
        Ok(Err(flow_store::FlowStoreError::NotFound(id))) => {
            mcp_tool_error(format!("flow {id} not found"))
        }
        Ok(Err(err)) => mcp_tool_error(format!("failed to diff flows: {err}")),
        Err(err) => mcp_tool_error(format!("diff_flows task failed: {err}")),
    }
}

#[derive(Debug, Default, Deserialize)]
struct ExportHarArgs {
    #[serde(default)]
    flow_ids: Option<Vec<u64>>,
    #[serde(default)]
    limit: Option<usize>,
}

async fn tool_export_har(state: &Arc<ProxyRuntimeState>, arguments: Value) -> Value {
    let args: ExportHarArgs = match serde_json::from_value(arguments) {
        Ok(a) => a,
        Err(err) => return mcp_tool_error(format!("invalid export_har arguments: {err}")),
    };
    let store = Arc::clone(&state.store);
    match tokio::task::spawn_blocking(move || {
        let selected_ids: Option<Vec<u64>> = if let Some(mut ids) = args.flow_ids {
            if let Some(limit) = args.limit {
                ids.truncate(limit.clamp(1, 10_000));
            }
            Some(ids)
        } else if let Some(limit) = args.limit {
            let cap = limit.clamp(1, 10_000);
            let total = store.len().max(1);
            let page = store.list_since_id(0, total);
            let len = page.flows.len();
            let start = len.saturating_sub(cap);
            Some(page.flows[start..].iter().map(|f| f.id).collect())
        } else {
            None
        };
        flow_store::export_har_document(&store, selected_ids.as_deref())
    })
    .await
    {
        Ok(Ok(doc)) => {
            let entry_count = doc.log.entries.len();
            match serde_json::to_value(&doc) {
                Ok(har) => mcp_tool_ok(&json!({
                    "entry_count": entry_count,
                    "har": har,
                })),
                Err(err) => mcp_tool_error(format!("failed to serialize HAR document: {err}")),
            }
        }
        Ok(Err(err)) => mcp_tool_error(err),
        Err(err) => mcp_tool_error(format!("export_har task failed: {err}")),
    }
}

const MAX_MCP_STDIO_LINE_BYTES: usize = 4 * 1024 * 1024;

enum BoundedLineRead {
    Line(String),
    Eof,
    TooLong,
}

async fn read_bounded_stdio_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> io::Result<BoundedLineRead> {
    let mut buf = Vec::new();
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            if buf.is_empty() {
                return Ok(BoundedLineRead::Eof);
            }
            break;
        }
        if let Some(nl_pos) = available.iter().position(|&b| b == b'\n') {
            let line_slice = &available[..nl_pos];
            let effective_len = if line_slice.ends_with(b"\r") {
                line_slice.len().saturating_sub(1)
            } else {
                line_slice.len()
            };
            if buf.len().saturating_add(effective_len) > max_bytes {
                reader.consume(nl_pos + 1);
                return Ok(BoundedLineRead::TooLong);
            }
            buf.extend_from_slice(&line_slice[..effective_len]);
            reader.consume(nl_pos + 1);
            break;
        }
        let chunk_len = available.len();
        if buf.len().saturating_add(chunk_len) > max_bytes {
            reader.consume(chunk_len);
            return Ok(BoundedLineRead::TooLong);
        }
        buf.extend_from_slice(available);
        reader.consume(chunk_len);
    }
    if buf.ends_with(b"\r") {
        buf.pop();
    }
    String::from_utf8(buf)
        .map(BoundedLineRead::Line)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))
}

enum ControlBridgeError {
    ConnectFailed(String),
    RequestFailed(String),
}

impl ControlBridgeError {
    fn into_message(self) -> String {
        match self {
            Self::ConnectFailed(m) | Self::RequestFailed(m) => m,
        }
    }
}

async fn bridge_control_http_call(
    control_addr: &str,
    auth_token: &str,
    method: &str,
    path: &str,
    body: Option<Vec<u8>>,
    timeout: Duration,
) -> Result<(StatusCode, Vec<u8>), ControlBridgeError> {
    let started = std::time::Instant::now();
    let connect_timeout = timeout.min(Duration::from_secs(5));
    let stream = match tokio::time::timeout(connect_timeout, TcpStream::connect(control_addr)).await
    {
        Ok(Ok(s)) => s,
        Ok(Err(err)) => {
            return Err(ControlBridgeError::ConnectFailed(format!(
                "connect to {control_addr} failed: {err}"
            )));
        }
        Err(_) => {
            return Err(ControlBridgeError::ConnectFailed(format!(
                "connect to {control_addr} timed out"
            )));
        }
    };

    let remaining = timeout.saturating_sub(started.elapsed());
    tokio::time::timeout(remaining, async move {
        let (mut sender, conn) = client_h1::Builder::new()
            .handshake(TokioIo::new(stream))
            .await
            .map_err(|err| {
                ControlBridgeError::RequestFailed(format!(
                    "HTTP handshake to {control_addr} failed: {err}"
                ))
            })?;
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let mut builder = HttpRequest::builder()
            .method(method)
            .uri(path)
            .header(header::HOST, control_addr)
            .header(header::AUTHORIZATION, format!("Bearer {auth_token}"));
        if body.is_some() {
            builder = builder.header(header::CONTENT_TYPE, "application/json");
        }
        let req = builder
            .body(Full::new(Bytes::from(body.unwrap_or_default())))
            .map_err(|err| {
                ControlBridgeError::RequestFailed(format!("failed to build control request: {err}"))
            })?;

        let resp = sender.send_request(req).await.map_err(|err| {
            ControlBridgeError::RequestFailed(format!(
                "control request {method} {path} failed: {err}"
            ))
        })?;
        let status = resp.status();
        let bytes = resp
            .into_body()
            .collect()
            .await
            .map_err(|err| {
                ControlBridgeError::RequestFailed(format!("failed to read control response: {err}"))
            })?
            .to_bytes()
            .to_vec();
        Ok((status, bytes))
    })
    .await
    .map_err(|_| {
        ControlBridgeError::RequestFailed(format!("control request {method} {path} timed out"))
    })?
}

async fn discover_live_session(runtime_file: &Path) -> Option<RuntimeDiscovery> {
    let raw = fs::read_to_string(runtime_file).ok()?;
    let disc: RuntimeDiscovery = serde_json::from_str(&raw).ok()?;
    let (status, _) = bridge_control_http_call(
        &disc.control_addr,
        &disc.auth_token,
        "GET",
        "/api/v1/health",
        None,
        Duration::from_secs(2),
    )
    .await
    .ok()?;
    (status == StatusCode::OK).then_some(disc)
}

async fn forward_mcp_payload(
    runtime_file: &Path,
    cached: &mut Option<RuntimeDiscovery>,
    raw_body: &[u8],
    timeout: Duration,
) -> Option<Result<(StatusCode, Vec<u8>), String>> {
    let mut outcome: Option<Result<(StatusCode, Vec<u8>), String>> = None;
    for attempt in 0..2 {
        if cached.is_none() || attempt == 1 {
            *cached = discover_live_session(runtime_file).await;
        }
        let Some(ref disc) = *cached else {
            break;
        };
        match bridge_control_http_call(
            &disc.control_addr,
            &disc.auth_token,
            "POST",
            "/mcp",
            Some(raw_body.to_vec()),
            timeout,
        )
        .await
        {
            Ok((status, bytes)) if status != StatusCode::UNAUTHORIZED => {
                outcome = Some(Ok((status, bytes)));
                break;
            }
            Ok((status, _)) => {
                *cached = None;
                outcome = Some(Err(format!("control plane returned {status}")));
            }
            Err(ControlBridgeError::ConnectFailed(err)) => {
                *cached = None;
                outcome = Some(Err(err));
            }
            Err(err @ ControlBridgeError::RequestFailed(_)) => {
                outcome = Some(Err(err.into_message()));
                break;
            }
        }
    }
    outcome
}

async fn write_json_line<W: AsyncWrite + Unpin>(writer: &mut W, value: &Value) -> io::Result<()> {
    let line = serde_json::to_string(value)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
    writer.write_all(line.as_bytes()).await?;
    writer.write_all(b"\n").await?;
    writer.flush().await
}

/// Run the live-attach MCP JSON-RPC 2.0 `stdio -> POST http://<control_addr>/mcp` bridge over
/// arbitrary async reader/writer streams (used by `netpane-desktop mcp` and integration tests).
pub async fn run_mcp_stdio_bridge_io<R, W>(
    runtime_file: PathBuf,
    reader: R,
    mut writer: W,
) -> Result<(), String>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut reader = reader;
    let mut cached = discover_live_session(&runtime_file).await;

    loop {
        let next_line = match read_bounded_stdio_line(&mut reader, MAX_MCP_STDIO_LINE_BYTES).await {
            Ok(BoundedLineRead::Line(line)) => line,
            Ok(BoundedLineRead::Eof) => break,
            Ok(BoundedLineRead::TooLong) => {
                let err_resp = jsonrpc_err(
                    Value::Null,
                    -32600,
                    format!(
                        "Invalid Request: stdin JSON-RPC line exceeds maximum size of {MAX_MCP_STDIO_LINE_BYTES} bytes"
                    ),
                );
                let _ = write_json_line(&mut writer, &err_resp).await;
                break;
            }
            Err(err) if err.kind() == io::ErrorKind::InvalidData => {
                let err_resp = jsonrpc_err(
                    Value::Null,
                    -32700,
                    format!("Parse error: invalid UTF-8 input: {err}"),
                );
                if write_json_line(&mut writer, &err_resp).await.is_err() {
                    break;
                }
                continue;
            }
            Err(err) => {
                return Err(format!("MCP stdio read error: {err}"));
            }
        };

        let trimmed = next_line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let parsed: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(err) => {
                let err_resp = jsonrpc_err(Value::Null, -32700, format!("Parse error: {err}"));
                if write_json_line(&mut writer, &err_resp).await.is_err() {
                    break;
                }
                continue;
            }
        };

        let has_id = parsed.as_object().is_some_and(|o| o.contains_key("id"));
        let req_id = parsed
            .as_object()
            .and_then(|o| o.get("id"))
            .cloned()
            .unwrap_or(Value::Null);

        match forward_mcp_payload(
            &runtime_file,
            &mut cached,
            trimmed.as_bytes(),
            Duration::from_secs(75),
        )
        .await
        {
            Some(Ok((StatusCode::ACCEPTED, _))) => {}
            Some(Ok((StatusCode::OK, resp_bytes))) => {
                if !resp_bytes.is_empty() {
                    match serde_json::from_slice::<Value>(&resp_bytes) {
                        Ok(val) => {
                            if write_json_line(&mut writer, &val).await.is_err() {
                                break;
                            }
                        }
                        Err(err) => {
                            if has_id {
                                let err_resp = jsonrpc_err(
                                    req_id,
                                    -32603,
                                    format!("Invalid JSON from Netpane control plane: {err}"),
                                );
                                if write_json_line(&mut writer, &err_resp).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                }
            }
            Some(Ok((status, resp_bytes))) => {
                if has_id {
                    let detail = String::from_utf8_lossy(&resp_bytes);
                    let err_resp = jsonrpc_err(
                        req_id,
                        -32000,
                        format!("Netpane control plane error ({status}): {detail}"),
                    );
                    if write_json_line(&mut writer, &err_resp).await.is_err() {
                        break;
                    }
                }
            }
            Some(Err(err)) => {
                if has_id {
                    let err_resp = jsonrpc_err(
                        req_id,
                        -32000,
                        format!("Failed to reach Netpane control plane: {err}"),
                    );
                    if write_json_line(&mut writer, &err_resp).await.is_err() {
                        break;
                    }
                }
            }
            None => {
                if has_id {
                    let err_resp = jsonrpc_err(
                        req_id,
                        -32000,
                        format!(
                            "No live Netpane session found at {}. Start Netpane Desktop or `netpane run`.",
                            runtime_file.display()
                        ),
                    );
                    if write_json_line(&mut writer, &err_resp).await.is_err() {
                        break;
                    }
                }
            }
        }
    }

    Ok(())
}

/// Run the live-attach MCP JSON-RPC 2.0 `stdio -> POST http://<control_addr>/mcp` bridge
/// connected to process `stdin` and `stdout`.
pub async fn run_mcp_stdio_bridge(runtime_file: PathBuf) -> Result<(), String> {
    let stdin_reader = BufReader::new(tokio::io::stdin());
    let stdout = tokio::io::stdout();
    run_mcp_stdio_bridge_io(runtime_file, stdin_reader, stdout).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_cli_binary_hint_prefers_sibling_cli_and_falls_back_to_current_exe()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir =
            std::env::temp_dir().join(format!("netpane-cli-hint-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir)?;

        let desktop_exe_name = if cfg!(windows) {
            "netpane-desktop.exe"
        } else {
            "netpane-desktop"
        };
        let cli_exe_name = if cfg!(windows) {
            "netpane.exe"
        } else {
            "netpane"
        };
        let desktop_exe = dir.join(desktop_exe_name);
        fs::write(&desktop_exe, b"")?;

        // 1. No sibling `netpane(.exe)` -> falls back to `netpane-desktop(.exe)`!
        let fallback_hint = resolve_cli_binary_hint_for_exe(Some(&desktop_exe));
        assert_eq!(fallback_hint, desktop_exe.display().to_string());
        assert!(!fallback_hint.ends_with(" mcp"));

        // 2. Sibling `netpane(.exe)` exists -> prefers `netpane(.exe)`!
        let sibling_cli = dir.join(cli_exe_name);
        fs::write(&sibling_cli, b"")?;
        let cli_hint = resolve_cli_binary_hint_for_exe(Some(&desktop_exe));
        assert_eq!(cli_hint, sibling_cli.display().to_string());

        // 3. None -> falls back to "netpane".
        assert_eq!(resolve_cli_binary_hint_for_exe(None), "netpane");

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }
}
