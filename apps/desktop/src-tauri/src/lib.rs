use std::ffi::OsString;
use std::io::Read;
use std::path::PathBuf;
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use flow_store::{BodyPart, FlowStore, FlowStoreError};
use proxy_domain::{
    BUILTIN_SSL_BYPASS_HOSTS, BreakpointResolution, BreakpointsSnapshot, CaCertStatus,
    CodegenTarget, ComposeRequestSpec, ComposeResponseResult, EngineInfo, FlowDetail,
    FlowDiffReport, FlowDiffSide, FlowFilterQuery, FlowQueryResponse, FlowRowSummary,
    McpServerStatus, MobilePortalStatus, RequestSnapshot, RuleEntry, RulesSnapshot,
    ScriptConsoleEntry, ScriptTestRequest, ScriptTestResponse, SimulatorStatus,
    StreamFramesResponse, SystemProxyStatus, TerminalEnvBundle, ThrottleProfile,
    UpdateBreakpointSettingsRequest, compute_flow_diff, format_flow_display_url,
    generate_request_code,
};
use proxy_engine::control::resolve_runtime_dir;
use proxy_engine::{DEFAULT_PROXY_PORT, ProxyEngineError, ProxyServer, ProxyServerConfig};
use serde::{Deserialize, Serialize};
use tauri::http::{Request, Response, StatusCode, Uri, header};
use tauri::{Manager, State};

const DEFAULT_DELTA_LIMIT: usize = 500;
const MAX_DELTA_LIMIT: usize = 10_000;
const ALLOWED_TAURI_ORIGINS: &[&str] = &[
    "tauri://localhost",
    "http://tauri.localhost",
    "https://tauri.localhost",
    "http://localhost:1420",
    "http://127.0.0.1:1420",
];

#[cfg(windows)]
const DEFAULT_TAURI_ORIGIN: &str = "http://tauri.localhost";
#[cfg(not(windows))]
const DEFAULT_TAURI_ORIGIN: &str = "tauri://localhost";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyStatus {
    pub status: String,
    pub version: String,
    pub proxy_ipv4: String,
    pub proxy_ipv6: Option<String>,
    pub control_addr: String,
    pub flow_count: usize,
    pub capture_paused: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlowsDeltaResponse {
    pub flows: Vec<FlowRowSummary>,
    pub next_seq: u64,
    pub total: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PinsSnapshot {
    pub pinned_hosts: Vec<String>,
}

#[derive(Clone)]
pub struct AppState {
    store: Arc<FlowStore>,
    server: Option<Arc<ProxyServer>>,
}

impl AppState {
    #[must_use]
    pub fn from_server(server: ProxyServer) -> Self {
        let store = server.store();
        Self {
            store,
            server: Some(Arc::new(server)),
        }
    }

    #[must_use]
    pub fn empty_fallback() -> Self {
        Self {
            store: Arc::new(FlowStore::new()),
            server: None,
        }
    }

    #[must_use]
    pub fn store(&self) -> Arc<FlowStore> {
        Arc::clone(&self.store)
    }

    #[must_use]
    pub fn proxy_status(&self) -> ProxyStatus {
        let flow_count = self.store.len();
        if let Some(server) = self.server.as_ref() {
            let disc = server.discovery();
            let capture_paused = server.is_capture_paused();
            ProxyStatus {
                status: if capture_paused {
                    "paused".to_string()
                } else {
                    "listening".to_string()
                },
                version: disc.version.clone(),
                proxy_ipv4: disc.proxy_ipv4.clone(),
                proxy_ipv6: disc.proxy_ipv6.clone(),
                control_addr: disc.control_addr.clone(),
                flow_count,
                capture_paused,
            }
        } else {
            let info = proxy_engine::engine_info();
            ProxyStatus {
                status: "stopped".to_string(),
                version: info.version,
                proxy_ipv4: format!("127.0.0.1:{}", info.default_port),
                proxy_ipv6: None,
                control_addr: String::new(),
                flow_count,
                capture_paused: false,
            }
        }
    }

    #[must_use]
    pub fn poll_flows_delta(&self, since_seq: u64, limit: Option<usize>) -> FlowsDeltaResponse {
        let capped = limit
            .unwrap_or(DEFAULT_DELTA_LIMIT)
            .clamp(1, MAX_DELTA_LIMIT);
        let page = self.store.list_delta(since_seq, capped);
        FlowsDeltaResponse {
            flows: page.flows,
            next_seq: page.next_seq,
            total: page.total,
        }
    }

    #[must_use]
    pub fn flow_detail(&self, flow_id: u64) -> Option<FlowDetail> {
        self.store.get_detail(flow_id).ok()
    }

    pub fn clear_flows(&self) {
        self.store.clear();
    }

    #[must_use]
    pub fn set_capture_paused(&self, paused: bool) -> ProxyStatus {
        if let Some(server) = self.server.as_ref() {
            server.set_capture_paused(paused);
        }
        self.proxy_status()
    }

    pub fn ca_cert_status(&self) -> Result<CaCertStatus, String> {
        self.server
            .as_deref()
            .map(ProxyServer::cert_status)
            .ok_or_else(|| "proxy server is not running".to_string())
    }

    pub fn export_ca_cert_pem(&self) -> Result<String, String> {
        self.server
            .as_ref()
            .map(|server| server.ca().cert_pem().to_string())
            .ok_or_else(|| "proxy server is not running".to_string())
    }

    pub async fn install_ca_cert(&self) -> Result<CaCertStatus, String> {
        let server = self
            .server
            .as_ref()
            .cloned()
            .ok_or_else(|| "proxy server is not running".to_string())?;
        let ca = server.ca();
        let der_path = ca.cert_der_path().to_path_buf();
        let pem_path = ca.cert_pem_path().to_path_buf();

        let install_res = tokio::task::spawn_blocking(move || {
            let res = os_sys::default_cert_store().install_user_ca(&der_path, &pem_path);
            if res.is_ok() {
                ca.refresh_trust_status();
            }
            res
        })
        .await
        .map_err(|err| format!("certificate install task failed: {err}"))?;

        install_res.map_err(|err| format!("certificate install failed: {err}"))?;
        self.ca_cert_status()
    }

    #[must_use]
    pub fn rules_snapshot(&self) -> RulesSnapshot {
        if let Some(server) = self.server.as_ref() {
            server.rules_snapshot()
        } else {
            empty_rules_snapshot()
        }
    }

    pub fn upsert_rule(&self, rule: RuleEntry) -> Result<RulesSnapshot, String> {
        if let Some(server) = self.server.as_ref() {
            server.try_upsert_rule(rule).map_err(str::to_string)
        } else {
            Err("proxy server is not running".to_string())
        }
    }

    #[must_use]
    pub fn delete_rule(&self, rule_id: &str) -> RulesSnapshot {
        if let Some(server) = self.server.as_ref() {
            server.delete_rule(rule_id)
        } else {
            empty_rules_snapshot()
        }
    }

    #[must_use]
    pub fn update_ssl_settings(
        &self,
        ssl_proxying_enabled: Option<bool>,
        honor_system_bypass: Option<bool>,
    ) -> RulesSnapshot {
        if let Some(server) = self.server.as_ref() {
            server.update_ssl_settings(ssl_proxying_enabled, honor_system_bypass)
        } else {
            empty_rules_snapshot()
        }
    }

    pub async fn query_flows(&self, query: FlowFilterQuery) -> Result<FlowQueryResponse, String> {
        let store = Arc::clone(&self.store);
        let pins = self.pins_snapshot().pinned_hosts;
        tokio::task::spawn_blocking(move || store.query_flows(&query, &pins))
            .await
            .map_err(|err| format!("flow query task failed: {err}"))?
    }

    #[must_use]
    pub fn pins_snapshot(&self) -> PinsSnapshot {
        let pinned_hosts = self
            .server
            .as_deref()
            .map(ProxyServer::pinned_hosts)
            .unwrap_or_default();
        PinsSnapshot { pinned_hosts }
    }

    pub fn toggle_pin(&self, host: &str, pinned: Option<bool>) -> Result<PinsSnapshot, String> {
        let server = self
            .server
            .as_ref()
            .ok_or_else(|| "proxy server is not running".to_string())?;
        let pinned_hosts = server.toggle_pin(host, pinned).map_err(str::to_string)?;
        Ok(PinsSnapshot { pinned_hosts })
    }

    pub async fn system_proxy_status(&self) -> Result<SystemProxyStatus, String> {
        let server = self
            .server
            .as_ref()
            .cloned()
            .ok_or_else(|| "proxy server is not running".to_string())?;
        tokio::task::spawn_blocking(move || server.system_proxy_status())
            .await
            .map_err(|err| format!("system proxy status task failed: {err}"))?
    }

    pub async fn set_system_proxy(&self, enabled: bool) -> Result<SystemProxyStatus, String> {
        let server = self
            .server
            .as_ref()
            .cloned()
            .ok_or_else(|| "proxy server is not running".to_string())?;
        tokio::task::spawn_blocking(move || server.set_system_proxy_enabled(enabled))
            .await
            .map_err(|err| format!("system proxy toggle task failed: {err}"))?
    }

    pub async fn send_composed_request(
        &self,
        spec: ComposeRequestSpec,
    ) -> Result<ComposeResponseResult, String> {
        let server = self
            .server
            .as_ref()
            .cloned()
            .ok_or_else(|| "proxy server is not running".to_string())?;
        server.send_composed_request(spec).await
    }

    pub fn mcp_status(&self) -> Result<McpServerStatus, String> {
        self.server
            .as_deref()
            .map(ProxyServer::mcp_status)
            .ok_or_else(|| "proxy server is not running".to_string())
    }

    pub fn clear_mcp_mocks(&self) -> Result<RulesSnapshot, String> {
        let server = self
            .server
            .as_deref()
            .ok_or_else(|| "proxy server is not running".to_string())?;
        let (_removed, snapshot) = server.clear_mcp_mocks();
        Ok(snapshot)
    }

    pub async fn simulator_status(&self) -> Result<SimulatorStatus, String> {
        tokio::task::spawn_blocking(os_sys::detect_simulators)
            .await
            .map_err(|err| format!("simulator status task failed: {err}"))
    }

    pub async fn setup_simulator(&self, platform: String) -> Result<String, String> {
        let server = self
            .server
            .as_deref()
            .ok_or_else(|| "proxy server is not running".to_string())?;
        let ca_pem_path = server.ca().cert_pem_path().to_path_buf();
        let proxy_port = server
            .discovery()
            .proxy_ipv4
            .rsplit_once(':')
            .and_then(|(_, p)| p.parse::<u16>().ok())
            .unwrap_or(DEFAULT_PROXY_PORT);

        let normalized = platform.trim().to_ascii_lowercase();
        tokio::task::spawn_blocking(move || match normalized.as_str() {
            "ios" => os_sys::setup_ios_simulator_ca(&ca_pem_path),
            "android_enable" => os_sys::setup_android_emulator_proxy(proxy_port, true),
            "android_disable" => os_sys::setup_android_emulator_proxy(proxy_port, false),
            other => Err(format!(
                "invalid simulator platform '{other}': expected ios, android_enable, or android_disable"
            )),
        })
        .await
        .map_err(|err| format!("simulator setup task failed: {err}"))?
    }

    pub fn breakpoints_snapshot(&self) -> Result<BreakpointsSnapshot, String> {
        self.server
            .as_deref()
            .map(ProxyServer::breakpoints_snapshot)
            .ok_or_else(|| "proxy server is not running".to_string())
    }

    pub fn update_breakpoint_settings(
        &self,
        settings: UpdateBreakpointSettingsRequest,
    ) -> Result<BreakpointsSnapshot, String> {
        self.server
            .as_deref()
            .map(|server| server.update_breakpoint_settings(settings))
            .ok_or_else(|| "proxy server is not running".to_string())
    }

    pub fn resolve_breakpoint(
        &self,
        breakpoint_id: &str,
        resolution: BreakpointResolution,
    ) -> Result<BreakpointsSnapshot, String> {
        let server = self
            .server
            .as_deref()
            .ok_or_else(|| "proxy server is not running".to_string())?;
        server
            .resolve_breakpoint(breakpoint_id, resolution)
            .map_err(|err| err.to_string())
    }

    pub fn resume_all_breakpoints(&self, action: &str) -> Result<BreakpointsSnapshot, String> {
        let server = self
            .server
            .as_deref()
            .ok_or_else(|| "proxy server is not running".to_string())?;
        server
            .resume_all_breakpoints(action)
            .map_err(str::to_string)
    }

    pub fn stream_frames(
        &self,
        flow_id: u64,
        since_seq: Option<u32>,
        limit: Option<usize>,
    ) -> Result<StreamFramesResponse, String> {
        let capped = limit
            .unwrap_or(DEFAULT_DELTA_LIMIT)
            .clamp(1, flow_store::MAX_FRAMES_PER_FLOW);
        self.store
            .get_stream_frames(flow_id, since_seq.unwrap_or(0), capped)
            .ok_or_else(|| format!("flow {flow_id} not found"))
    }

    pub fn throttle_profile(&self) -> Result<ThrottleProfile, String> {
        self.server
            .as_deref()
            .map(ProxyServer::throttle_profile)
            .ok_or_else(|| "proxy server is not running".to_string())
    }

    pub fn set_throttle_profile(
        &self,
        profile: ThrottleProfile,
    ) -> Result<ThrottleProfile, String> {
        let server = self
            .server
            .as_deref()
            .ok_or_else(|| "proxy server is not running".to_string())?;
        server.set_throttle_profile(profile).map_err(str::to_string)
    }

    pub fn generate_flow_code(
        &self,
        flow_id: u64,
        target: CodegenTarget,
    ) -> Result<String, String> {
        let meta = self
            .store
            .get_summary_and_headers(flow_id)
            .map_err(|err| err.to_string())?;
        let url = format_flow_display_url(
            meta.summary.kind,
            &meta.summary.scheme,
            &meta.summary.host,
            meta.summary.port,
            &meta.summary.path,
        );
        let body_utf8 = match self
            .store
            .read_body_bytes_decoded(flow_id, BodyPart::Request, true)
        {
            Ok(bytes) if !bytes.is_empty() => String::from_utf8(bytes).ok(),
            _ => None,
        };
        let snapshot = RequestSnapshot {
            method: meta.summary.method,
            url,
            headers: meta.request_headers,
            body_utf8,
        };
        Ok(generate_request_code(target, &snapshot))
    }

    pub fn diff_flows(
        &self,
        left_flow_id: u64,
        right_flow_id: u64,
    ) -> Result<FlowDiffReport, String> {
        let left = build_desktop_diff_side(&self.store, left_flow_id)?;
        let right = build_desktop_diff_side(&self.store, right_flow_id)?;
        Ok(compute_flow_diff(&left, &right))
    }

    pub async fn test_script(&self, req: ScriptTestRequest) -> Result<ScriptTestResponse, String> {
        let server = self
            .server
            .as_ref()
            .cloned()
            .ok_or_else(|| "proxy server is not running".to_string())?;
        Ok(server.test_script(req).await)
    }

    pub fn script_logs(&self) -> Result<Vec<ScriptConsoleEntry>, String> {
        self.server
            .as_deref()
            .map(ProxyServer::script_logs)
            .ok_or_else(|| "proxy server is not running".to_string())
    }

    pub fn clear_script_logs(&self) -> Result<(), String> {
        let server = self
            .server
            .as_deref()
            .ok_or_else(|| "proxy server is not running".to_string())?;
        server.clear_script_logs();
        Ok(())
    }

    pub async fn export_har_json(&self) -> Result<String, String> {
        let store = Arc::clone(&self.store);
        tokio::task::spawn_blocking(move || flow_store::export_har_json(&store, None))
            .await
            .map_err(|err| format!("HAR export task failed: {err}"))?
    }

    pub async fn import_har_json(&self, har_json: String) -> Result<usize, String> {
        let store = Arc::clone(&self.store);
        tokio::task::spawn_blocking(move || flow_store::import_har_json(&store, &har_json))
            .await
            .map_err(|err| format!("HAR import task failed: {err}"))?
    }

    pub async fn export_session_base64(&self) -> Result<String, String> {
        let server = self
            .server
            .as_deref()
            .ok_or_else(|| "proxy server is not running".to_string())?;
        let rules = server.rules_snapshot().rules;
        let pinned_hosts = server.pinned_hosts();
        let store = Arc::clone(&self.store);
        tokio::task::spawn_blocking(move || {
            let har_doc = flow_store::export_har_document(&store, None)?;
            let bytes =
                flow_store::export_session_bytes_from_document(&har_doc, &rules, &pinned_hosts)?;
            Ok::<_, String>(BASE64_STANDARD.encode(&bytes))
        })
        .await
        .map_err(|err| format!("session export task failed: {err}"))?
    }

    pub async fn import_session_base64(&self, archive_base64: String) -> Result<usize, String> {
        let server = self
            .server
            .as_ref()
            .cloned()
            .ok_or_else(|| "proxy server is not running".to_string())?;
        let store = Arc::clone(&self.store);
        tokio::task::spawn_blocking(move || {
            let trimmed = archive_base64.trim();
            let max_b64_len = flow_store::MAX_SESSION_DECOMPRESSED_BYTES
                .div_ceil(3)
                .saturating_mul(4);
            if trimmed.len() > max_b64_len {
                return Err(format!(
                    "base64 session archive exceeds maximum allowed size ({} bytes)",
                    flow_store::MAX_SESSION_DECOMPRESSED_BYTES
                ));
            }
            let raw = BASE64_STANDARD
                .decode(trimmed)
                .map_err(|err| format!("invalid base64 session archive: {err}"))?;
            let bundle = flow_store::import_session_bytes(&raw)?;
            // Validate all rules and force MapLocal/Script disabled BEFORE mutating FlowStore or rules.
            let safe_rules = server
                .sanitize_imported_session_rules(bundle.rules)
                .map_err(str::to_string)?;
            let imported = flow_store::import_har_document(&store, bundle.har)?;
            for rule in safe_rules {
                server.try_upsert_rule(rule).map_err(str::to_string)?;
            }
            for host in bundle.pinned_hosts {
                let _ = server.toggle_pin(&host, Some(true));
            }
            Ok::<_, String>(imported)
        })
        .await
        .map_err(|err| format!("session import task failed: {err}"))?
    }

    pub fn mobile_portal_status(&self) -> Result<MobilePortalStatus, String> {
        self.server
            .as_deref()
            .map(ProxyServer::mobile_status)
            .ok_or_else(|| "proxy server is not running".to_string())
    }

    pub async fn set_mobile_allow_remote(
        &self,
        allow_remote_clients: bool,
    ) -> Result<MobilePortalStatus, String> {
        let server = self
            .server
            .as_ref()
            .cloned()
            .ok_or_else(|| "proxy server is not running".to_string())?;
        server.set_mobile_allow_remote(allow_remote_clients).await
    }

    pub fn terminal_env_bundle(&self) -> Result<TerminalEnvBundle, String> {
        self.server
            .as_deref()
            .map(ProxyServer::terminal_env_bundle)
            .ok_or_else(|| "proxy server is not running".to_string())
    }
}

fn build_desktop_diff_side(store: &FlowStore, flow_id: u64) -> Result<FlowDiffSide, String> {
    let meta = store
        .get_summary_and_headers(flow_id)
        .map_err(|err| err.to_string())?;
    let url = format_flow_display_url(
        meta.summary.kind,
        &meta.summary.scheme,
        &meta.summary.host,
        meta.summary.port,
        &meta.summary.path,
    );
    let request_body_utf8 = match store.read_body_bytes_decoded(flow_id, BodyPart::Request, true) {
        Ok(bytes) if !bytes.is_empty() => String::from_utf8(bytes).ok(),
        _ => None,
    };
    let response_body_utf8 = match store.read_body_bytes_decoded(flow_id, BodyPart::Response, true)
    {
        Ok(bytes) if !bytes.is_empty() => String::from_utf8(bytes).ok(),
        _ => None,
    };
    Ok(FlowDiffSide {
        flow_id: meta.summary.id,
        method: meta.summary.method,
        url,
        status_code: meta.summary.status_code,
        duration_ms: meta.summary.duration_ms,
        request_headers: meta.request_headers,
        response_headers: meta.response_headers,
        request_body_utf8,
        response_body_utf8,
    })
}

fn empty_rules_snapshot() -> RulesSnapshot {
    RulesSnapshot {
        ssl_proxying_enabled: true,
        honor_system_bypass: true,
        builtin_bypass_hosts: BUILTIN_SSL_BYPASS_HOSTS
            .iter()
            .map(|h| (*h).to_string())
            .collect(),
        rules: Vec::new(),
    }
}

async fn start_desktop_proxy() -> Result<ProxyServer, ProxyEngineError> {
    let default_cfg = ProxyServerConfig {
        listen_port: DEFAULT_PROXY_PORT,
        bind_ipv6_loopback: true,
        control_port: 0,
        runtime_dir: None,
        ..ProxyServerConfig::default()
    };
    match ProxyServer::start(default_cfg).await {
        Ok(server) => Ok(server),
        Err(_) => {
            // Fall back to an ephemeral free port with a PID-scoped runtime subdir so an active
            // port-9090 instance's runtime.json is never overwritten.
            let fallback_dir =
                resolve_runtime_dir(None).join(format!("desktop-{}", std::process::id()));
            ProxyServer::start(ProxyServerConfig {
                listen_port: 0,
                bind_ipv6_loopback: true,
                control_port: 0,
                runtime_dir: Some(fallback_dir),
                ..ProxyServerConfig::default()
            })
            .await
        }
    }
}

/// Parses `netpanebody://localhost/flow/<id>/<request|response>`,
/// `http://netpanebody.localhost/flow/<id>/<request|response>` (Windows WebView2),
/// and `netpanebody://flow/<id>/<request|response>`.
#[must_use]
pub fn parse_netpanebody_uri(uri: &Uri) -> Option<(u64, BodyPart)> {
    let segments: Vec<&str> = uri
        .path()
        .split('/')
        .filter(|seg| !seg.is_empty())
        .collect();

    let (id_str, part_str) = match segments.as_slice() {
        ["flow", id, part] => (*id, *part),
        [id, part] if uri.host() == Some("flow") => (*id, *part),
        _ => return None,
    };

    let flow_id = id_str.parse::<u64>().ok()?;
    let part = match part_str {
        "request" => BodyPart::Request,
        "response" => BodyPart::Response,
        _ => return None,
    };
    Some((flow_id, part))
}

/// Return `true` when a `netpanebody://` URI query requests `?decoded=true` (or `decoded=1`).
#[must_use]
pub fn parse_netpanebody_decoded(uri: &Uri) -> bool {
    let Some(query) = uri.query() else {
        return false;
    };
    query.split('&').any(|pair| {
        pair.split_once('=')
            .is_some_and(|(k, v)| k == "decoded" && (v == "true" || v == "1"))
    })
}

#[must_use]
pub fn resolve_allowed_origin(request_origin: Option<&str>) -> &'static str {
    if let Some(origin) = request_origin {
        for &allowed in ALLOWED_TAURI_ORIGINS {
            if origin.eq_ignore_ascii_case(allowed) {
                return allowed;
            }
        }
    }
    DEFAULT_TAURI_ORIGIN
}

#[must_use]
pub fn build_netpanebody_response(
    store: &FlowStore,
    uri: &Uri,
    request_origin: Option<&str>,
) -> Response<Vec<u8>> {
    let allow_origin = resolve_allowed_origin(request_origin);
    let Some((flow_id, part)) = parse_netpanebody_uri(uri) else {
        return plain_protocol_response(
            StatusCode::BAD_REQUEST,
            b"invalid netpanebody URI",
            allow_origin,
        );
    };
    let decoded = parse_netpanebody_decoded(uri);

    let content_type = if part == BodyPart::Response {
        store
            .get_summary(flow_id)
            .ok()
            .and_then(|s| s.content_type)
            .filter(|ct| !ct.trim().is_empty())
            .unwrap_or_else(|| "application/octet-stream".to_string())
    } else {
        "application/octet-stream".to_string()
    };

    match store.read_body_bytes_decoded(flow_id, part, decoded) {
        Ok(bytes) => Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, content_type.as_str())
            .header(header::ACCESS_CONTROL_ALLOW_ORIGIN, allow_origin)
            .header(header::VARY, "Origin")
            .header(header::CACHE_CONTROL, "no-store")
            .body(bytes)
            .unwrap_or_else(|_| Response::new(Vec::new())),
        Err(FlowStoreError::NotFound(_)) => {
            plain_protocol_response(StatusCode::NOT_FOUND, b"flow not found", allow_origin)
        }
        Err(FlowStoreError::Decode(msg)) => plain_protocol_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            msg.as_bytes(),
            allow_origin,
        ),
        Err(_) => plain_protocol_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            b"failed to read body bytes",
            allow_origin,
        ),
    }
}

fn plain_protocol_response(
    status: StatusCode,
    body: &[u8],
    allow_origin: &'static str,
) -> Response<Vec<u8>> {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .header(header::ACCESS_CONTROL_ALLOW_ORIGIN, allow_origin)
        .header(header::VARY, "Origin")
        .body(body.to_vec())
        .unwrap_or_else(|_| Response::new(body.to_vec()))
}

#[tauri::command]
fn get_engine_info() -> EngineInfo {
    proxy_engine::engine_info()
}

#[tauri::command]
async fn get_proxy_status(state: State<'_, AppState>) -> Result<ProxyStatus, String> {
    let app = state.inner().clone();
    tokio::task::spawn_blocking(move || app.proxy_status())
        .await
        .map_err(|err| format!("proxy status task failed: {err}"))
}

#[tauri::command]
async fn poll_flows_delta(
    state: State<'_, AppState>,
    since_seq: u64,
    limit: Option<usize>,
) -> Result<FlowsDeltaResponse, String> {
    let app = state.inner().clone();
    tokio::task::spawn_blocking(move || app.poll_flows_delta(since_seq, limit))
        .await
        .map_err(|err| format!("poll flows delta task failed: {err}"))
}

#[tauri::command]
async fn get_flow_detail(
    state: State<'_, AppState>,
    flow_id: u64,
) -> Result<Option<FlowDetail>, String> {
    let app = state.inner().clone();
    tokio::task::spawn_blocking(move || app.flow_detail(flow_id))
        .await
        .map_err(|err| format!("flow detail task failed: {err}"))
}

#[tauri::command]
async fn clear_flows(state: State<'_, AppState>) -> Result<(), String> {
    let app = state.inner().clone();
    tokio::task::spawn_blocking(move || app.clear_flows())
        .await
        .map_err(|err| format!("clear flows task failed: {err}"))
}

#[tauri::command]
async fn set_capture_paused(
    state: State<'_, AppState>,
    paused: bool,
) -> Result<ProxyStatus, String> {
    let app = state.inner().clone();
    tokio::task::spawn_blocking(move || app.set_capture_paused(paused))
        .await
        .map_err(|err| format!("set capture paused task failed: {err}"))
}

#[tauri::command]
async fn get_ca_cert_status(state: State<'_, AppState>) -> Result<CaCertStatus, String> {
    let app = state.inner().clone();
    tokio::task::spawn_blocking(move || app.ca_cert_status())
        .await
        .map_err(|err| format!("ca cert status task failed: {err}"))?
}

#[tauri::command]
async fn install_ca_cert(state: State<'_, AppState>) -> Result<CaCertStatus, String> {
    state.install_ca_cert().await
}

#[tauri::command]
async fn export_ca_cert_pem(state: State<'_, AppState>) -> Result<String, String> {
    state.export_ca_cert_pem()
}

#[tauri::command]
async fn get_rules_snapshot(state: State<'_, AppState>) -> Result<RulesSnapshot, String> {
    let app = state.inner().clone();
    tokio::task::spawn_blocking(move || app.rules_snapshot())
        .await
        .map_err(|err| format!("rules snapshot task failed: {err}"))
}

#[tauri::command]
async fn upsert_rule(state: State<'_, AppState>, rule: RuleEntry) -> Result<RulesSnapshot, String> {
    let app = state.inner().clone();
    tokio::task::spawn_blocking(move || app.upsert_rule(rule))
        .await
        .map_err(|err| format!("upsert rule task failed: {err}"))?
}

#[tauri::command]
async fn delete_rule(state: State<'_, AppState>, rule_id: String) -> Result<RulesSnapshot, String> {
    let app = state.inner().clone();
    tokio::task::spawn_blocking(move || app.delete_rule(&rule_id))
        .await
        .map_err(|err| format!("delete rule task failed: {err}"))
}

#[tauri::command]
async fn update_ssl_settings(
    state: State<'_, AppState>,
    ssl_proxying_enabled: Option<bool>,
    honor_system_bypass: Option<bool>,
) -> Result<RulesSnapshot, String> {
    let app = state.inner().clone();
    tokio::task::spawn_blocking(move || {
        app.update_ssl_settings(ssl_proxying_enabled, honor_system_bypass)
    })
    .await
    .map_err(|err| format!("update ssl settings task failed: {err}"))
}

#[tauri::command]
async fn query_flows(
    state: State<'_, AppState>,
    query: FlowFilterQuery,
) -> Result<FlowQueryResponse, String> {
    state.query_flows(query).await
}

#[tauri::command]
async fn get_pins(state: State<'_, AppState>) -> Result<PinsSnapshot, String> {
    let app = state.inner().clone();
    tokio::task::spawn_blocking(move || app.pins_snapshot())
        .await
        .map_err(|err| format!("get pins task failed: {err}"))
}

#[tauri::command]
async fn toggle_pin(
    state: State<'_, AppState>,
    host: String,
    pinned: Option<bool>,
) -> Result<PinsSnapshot, String> {
    let app = state.inner().clone();
    tokio::task::spawn_blocking(move || app.toggle_pin(&host, pinned))
        .await
        .map_err(|err| format!("toggle pin task failed: {err}"))?
}

#[tauri::command]
async fn get_system_proxy_status(state: State<'_, AppState>) -> Result<SystemProxyStatus, String> {
    state.system_proxy_status().await
}

#[tauri::command]
async fn set_system_proxy(
    state: State<'_, AppState>,
    enabled: bool,
) -> Result<SystemProxyStatus, String> {
    state.set_system_proxy(enabled).await
}

#[tauri::command]
async fn send_composed_request(
    state: State<'_, AppState>,
    spec: ComposeRequestSpec,
) -> Result<ComposeResponseResult, String> {
    state.send_composed_request(spec).await
}

#[tauri::command]
async fn get_mcp_status(state: State<'_, AppState>) -> Result<McpServerStatus, String> {
    let app = state.inner().clone();
    tokio::task::spawn_blocking(move || app.mcp_status())
        .await
        .map_err(|err| format!("mcp status task failed: {err}"))?
}

#[tauri::command]
async fn clear_mcp_mocks(state: State<'_, AppState>) -> Result<RulesSnapshot, String> {
    let app = state.inner().clone();
    tokio::task::spawn_blocking(move || app.clear_mcp_mocks())
        .await
        .map_err(|err| format!("clear mcp mocks task failed: {err}"))?
}

#[tauri::command]
async fn get_simulator_status(state: State<'_, AppState>) -> Result<SimulatorStatus, String> {
    state.simulator_status().await
}

#[tauri::command]
async fn setup_simulator(state: State<'_, AppState>, platform: String) -> Result<String, String> {
    state.setup_simulator(platform).await
}

#[tauri::command]
async fn get_breakpoints_snapshot(
    state: State<'_, AppState>,
) -> Result<BreakpointsSnapshot, String> {
    let app = state.inner().clone();
    tokio::task::spawn_blocking(move || app.breakpoints_snapshot())
        .await
        .map_err(|err| format!("breakpoints snapshot task failed: {err}"))?
}

#[tauri::command]
async fn update_breakpoint_settings(
    state: State<'_, AppState>,
    settings: UpdateBreakpointSettingsRequest,
) -> Result<BreakpointsSnapshot, String> {
    let app = state.inner().clone();
    tokio::task::spawn_blocking(move || app.update_breakpoint_settings(settings))
        .await
        .map_err(|err| format!("update breakpoint settings task failed: {err}"))?
}

#[tauri::command]
async fn resolve_breakpoint(
    state: State<'_, AppState>,
    breakpoint_id: String,
    resolution: BreakpointResolution,
) -> Result<BreakpointsSnapshot, String> {
    let app = state.inner().clone();
    tokio::task::spawn_blocking(move || app.resolve_breakpoint(&breakpoint_id, resolution))
        .await
        .map_err(|err| format!("resolve breakpoint task failed: {err}"))?
}

#[tauri::command]
async fn resume_all_breakpoints(
    state: State<'_, AppState>,
    action: String,
) -> Result<BreakpointsSnapshot, String> {
    let app = state.inner().clone();
    tokio::task::spawn_blocking(move || app.resume_all_breakpoints(&action))
        .await
        .map_err(|err| format!("resume all breakpoints task failed: {err}"))?
}

#[tauri::command]
async fn get_stream_frames(
    state: State<'_, AppState>,
    flow_id: u64,
    since_seq: Option<u32>,
    limit: Option<usize>,
) -> Result<StreamFramesResponse, String> {
    let app = state.inner().clone();
    tokio::task::spawn_blocking(move || app.stream_frames(flow_id, since_seq, limit))
        .await
        .map_err(|err| format!("stream frames task failed: {err}"))?
}

#[tauri::command]
async fn get_throttle_profile(state: State<'_, AppState>) -> Result<ThrottleProfile, String> {
    let app = state.inner().clone();
    tokio::task::spawn_blocking(move || app.throttle_profile())
        .await
        .map_err(|err| format!("throttle profile task failed: {err}"))?
}

#[tauri::command]
async fn set_throttle_profile(
    state: State<'_, AppState>,
    profile: ThrottleProfile,
) -> Result<ThrottleProfile, String> {
    let app = state.inner().clone();
    tokio::task::spawn_blocking(move || app.set_throttle_profile(profile))
        .await
        .map_err(|err| format!("set throttle profile task failed: {err}"))?
}

#[tauri::command]
async fn generate_flow_code(
    state: State<'_, AppState>,
    flow_id: u64,
    target: CodegenTarget,
) -> Result<String, String> {
    let app = state.inner().clone();
    tokio::task::spawn_blocking(move || app.generate_flow_code(flow_id, target))
        .await
        .map_err(|err| format!("generate flow code task failed: {err}"))?
}

#[tauri::command]
async fn diff_flows(
    state: State<'_, AppState>,
    left_flow_id: u64,
    right_flow_id: u64,
) -> Result<FlowDiffReport, String> {
    let app = state.inner().clone();
    tokio::task::spawn_blocking(move || app.diff_flows(left_flow_id, right_flow_id))
        .await
        .map_err(|err| format!("diff flows task failed: {err}"))?
}

#[tauri::command]
async fn test_script(
    state: State<'_, AppState>,
    req: ScriptTestRequest,
) -> Result<ScriptTestResponse, String> {
    state.test_script(req).await
}

#[tauri::command]
async fn get_script_logs(state: State<'_, AppState>) -> Result<Vec<ScriptConsoleEntry>, String> {
    let app = state.inner().clone();
    tokio::task::spawn_blocking(move || app.script_logs())
        .await
        .map_err(|err| format!("script logs task failed: {err}"))?
}

#[tauri::command]
async fn clear_script_logs(state: State<'_, AppState>) -> Result<(), String> {
    let app = state.inner().clone();
    tokio::task::spawn_blocking(move || app.clear_script_logs())
        .await
        .map_err(|err| format!("clear script logs task failed: {err}"))?
}

#[tauri::command]
async fn export_har_json(state: State<'_, AppState>) -> Result<String, String> {
    state.export_har_json().await
}

#[tauri::command]
async fn import_har_json(state: State<'_, AppState>, har_json: String) -> Result<usize, String> {
    state.import_har_json(har_json).await
}

#[tauri::command]
async fn export_session_base64(state: State<'_, AppState>) -> Result<String, String> {
    state.export_session_base64().await
}

#[tauri::command]
async fn import_session_base64(
    state: State<'_, AppState>,
    archive_base64: String,
) -> Result<usize, String> {
    state.import_session_base64(archive_base64).await
}

#[tauri::command]
async fn get_mobile_portal_status(
    state: State<'_, AppState>,
) -> Result<MobilePortalStatus, String> {
    let app = state.inner().clone();
    tokio::task::spawn_blocking(move || app.mobile_portal_status())
        .await
        .map_err(|err| format!("mobile portal status task failed: {err}"))?
}

#[tauri::command]
async fn set_mobile_allow_remote(
    state: State<'_, AppState>,
    allow_remote_clients: bool,
) -> Result<MobilePortalStatus, String> {
    state.set_mobile_allow_remote(allow_remote_clients).await
}

#[tauri::command]
async fn get_terminal_env_bundle(state: State<'_, AppState>) -> Result<TerminalEnvBundle, String> {
    let app = state.inner().clone();
    tokio::task::spawn_blocking(move || app.terminal_env_bundle())
        .await
        .map_err(|err| format!("terminal env bundle task failed: {err}"))?
}

/// Parse `watchdog --journal <path> [--mock-state-file <path>]` CLI arguments.
/// Returns `None` if the binary was not invoked in `watchdog` subcommand mode.
#[must_use]
pub fn parse_watchdog_args<I>(args: I) -> Option<Result<(PathBuf, Option<PathBuf>), String>>
where
    I: IntoIterator<Item = OsString>,
{
    let mut iter = args.into_iter();
    let _exe = iter.next();
    let subcmd = iter.next()?;
    if subcmd != "watchdog" {
        return None;
    }

    let mut journal: Option<PathBuf> = None;
    let mut mock_state_file: Option<PathBuf> = None;

    while let Some(arg) = iter.next() {
        let s = arg.to_string_lossy();
        if s == "--journal" {
            let Some(val) = iter.next() else {
                return Some(Err("--journal requires a file path".to_string()));
            };
            journal = Some(PathBuf::from(val));
        } else if let Some(val) = s.strip_prefix("--journal=") {
            journal = Some(PathBuf::from(val));
        } else if s == "--mock-state-file" {
            let Some(val) = iter.next() else {
                return Some(Err("--mock-state-file requires a file path".to_string()));
            };
            mock_state_file = Some(PathBuf::from(val));
        } else if let Some(val) = s.strip_prefix("--mock-state-file=") {
            mock_state_file = Some(PathBuf::from(val));
        }
    }

    match journal {
        Some(j) if !j.as_os_str().is_empty() => Some(Ok((j, mock_state_file))),
        _ => Some(Err("watchdog requires --journal <path>".to_string())),
    }
}

/// If invoked as `netpane-desktop watchdog --journal <path> [--mock-state-file <path>]`, run the
/// headless stdin-EOF rollback watchdog without initializing Tauri/WebView and return an exit code.
#[must_use]
pub fn try_run_watchdog_from_args<I>(args: I) -> Option<i32>
where
    I: IntoIterator<Item = OsString>,
{
    let parsed = parse_watchdog_args(args)?;
    let (journal, mock_state_file) = match parsed {
        Ok(pair) => pair,
        Err(err) => {
            eprintln!("error: {err}");
            return Some(1);
        }
    };

    let mut stdin = std::io::stdin().lock();
    let mut buf = [0u8; 64];
    loop {
        match stdin.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
    }

    if journal.exists()
        && let Err(err) = os_sys::restore_from_journal(&journal, mock_state_file.as_deref())
    {
        eprintln!(
            "error: desktop watchdog failed to restore system proxy journal {}: {err}",
            journal.display()
        );
        return Some(1);
    }

    Some(0)
}

/// Parse `mcp [--runtime-file <path>] [--data-dir <path>]` CLI arguments.
/// Returns `None` if the binary was not invoked in `mcp` subcommand mode.
#[must_use]
pub fn parse_mcp_args<I>(args: I) -> Option<Result<PathBuf, String>>
where
    I: IntoIterator<Item = OsString>,
{
    let mut iter = args.into_iter();
    let _exe = iter.next();
    let subcmd = iter.next()?;
    if subcmd != "mcp" {
        return None;
    }

    let mut runtime_file: Option<PathBuf> = None;
    let mut data_dir: Option<PathBuf> = None;

    while let Some(arg) = iter.next() {
        let s = arg.to_string_lossy();
        if s == "--runtime-file" {
            let Some(val) = iter.next() else {
                return Some(Err("--runtime-file requires a file path".to_string()));
            };
            runtime_file = Some(PathBuf::from(val));
        } else if let Some(val) = s.strip_prefix("--runtime-file=") {
            runtime_file = Some(PathBuf::from(val));
        } else if s == "--data-dir" {
            let Some(val) = iter.next() else {
                return Some(Err("--data-dir requires a directory path".to_string()));
            };
            data_dir = Some(PathBuf::from(val));
        } else if let Some(val) = s.strip_prefix("--data-dir=") {
            data_dir = Some(PathBuf::from(val));
        }
    }

    Some(Ok(proxy_engine::mcp::resolve_mcp_runtime_file(
        runtime_file,
        data_dir,
    )))
}

/// If invoked as `netpane-desktop mcp [--runtime-file <path>]`, run the lightweight headless
/// `stdio -> POST http://<control_addr>/mcp` live-attach JSON-RPC bridge without initializing Tauri.
#[must_use]
pub fn try_run_mcp_from_args<I>(args: I) -> Option<i32>
where
    I: IntoIterator<Item = OsString>,
{
    let parsed = parse_mcp_args(args)?;
    let runtime_file = match parsed {
        Ok(path) => path,
        Err(err) => {
            eprintln!("error: {err}");
            return Some(1);
        }
    };

    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("error: failed to create async runtime for MCP bridge: {err}");
            return Some(1);
        }
    };

    match rt.block_on(proxy_engine::mcp::run_mcp_stdio_bridge(runtime_file)) {
        Ok(()) => Some(0),
        Err(err) => {
            eprintln!("error: {err}");
            Some(1)
        }
    }
}

/// Format the desktop binary `--version` output string.
#[must_use]
pub fn format_desktop_version() -> String {
    format!("netpane-desktop {}", env!("CARGO_PKG_VERSION"))
}

/// Check if arguments request `--version` / `-V` and print version without launching Tauri.
#[must_use]
pub fn try_run_version_from_args<I>(args: I) -> Option<i32>
where
    I: IntoIterator<Item = OsString>,
{
    let mut iter = args.into_iter();
    let _exe = iter.next();
    let flag = iter.next()?;
    if iter.next().is_some() {
        return None;
    }
    let s = flag.to_string_lossy();
    if s == "--version" || s == "-V" {
        use std::io::Write as _;
        let mut stdout = std::io::stdout();
        let _ = writeln!(stdout, "{}", format_desktop_version());
        let _ = stdout.flush();
        return Some(0);
    }
    None
}

/// Embedded frontend asset inspection report emitted by `--verify-embedded-assets`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmbeddedAssetsReport {
    pub ok: bool,
    pub is_dev: bool,
    pub custom_protocol: bool,
    pub startup_url: String,
    pub asset_keys: Vec<String>,
    pub index_html_bytes: usize,
    pub js_bundle_key: Option<String>,
    pub js_bundle_bytes: usize,
    pub markers_found: Vec<String>,
    pub missing_markers: Vec<String>,
}

fn create_tauri_context() -> tauri::Context<tauri::Wry> {
    tauri::generate_context!()
}

/// Inspect the compile-time embedded Tauri `frontendDist` assets without creating a WebView window.
#[must_use]
pub fn inspect_embedded_assets() -> EmbeddedAssetsReport {
    use tauri::utils::assets::AssetKey;

    let ctx = create_tauri_context();
    let is_dev = tauri::is_dev();
    let custom_protocol = !is_dev;
    let startup_url = if is_dev {
        ctx.config()
            .build
            .dev_url
            .as_ref()
            .map(ToString::to_string)
            .unwrap_or_else(|| format!("{DEFAULT_TAURI_ORIGIN}/"))
    } else {
        format!("{DEFAULT_TAURI_ORIGIN}/")
    };

    let mut asset_keys: Vec<String> = ctx.assets.iter().map(|(key, _)| key.to_string()).collect();
    asset_keys.sort();

    let index_html_bytes = ctx
        .assets
        .get(&AssetKey::from("index.html"))
        .map(|b| b.into_owned())
        .unwrap_or_default();
    let index_html_str = String::from_utf8_lossy(&index_html_bytes);

    let js_bundle_key = asset_keys
        .iter()
        .find(|k| {
            let trimmed = k.trim_start_matches('/');
            trimmed.starts_with("assets/index-") && trimmed.ends_with(".js")
        })
        .cloned();
    let js_bundle_bytes = js_bundle_key
        .as_deref()
        .and_then(|key| ctx.assets.get(&AssetKey::from(key)))
        .map(|b| b.into_owned())
        .unwrap_or_default();
    let js_bundle_str = String::from_utf8_lossy(&js_bundle_bytes);

    let required_html_markers = ["<div id=\"root\"></div>", "/assets/index-"];
    let required_js_markers = ["Traffic & SSL Rules", "Open in Composer"];

    let mut markers_found = Vec::new();
    let mut missing_markers = Vec::new();
    for marker in required_html_markers {
        if index_html_str.contains(marker) {
            markers_found.push(marker.to_string());
        } else {
            missing_markers.push(marker.to_string());
        }
    }
    for marker in required_js_markers {
        if js_bundle_str.contains(marker) {
            markers_found.push(marker.to_string());
        } else {
            missing_markers.push(marker.to_string());
        }
    }

    let ok = !is_dev
        && custom_protocol
        && !startup_url.contains("localhost:1420")
        && !index_html_bytes.is_empty()
        && js_bundle_key.is_some()
        && !js_bundle_bytes.is_empty()
        && missing_markers.is_empty();

    EmbeddedAssetsReport {
        ok,
        is_dev,
        custom_protocol,
        startup_url,
        asset_keys,
        index_html_bytes: index_html_bytes.len(),
        js_bundle_key,
        js_bundle_bytes: js_bundle_bytes.len(),
        markers_found,
        missing_markers,
    }
}

/// Check if arguments request `--verify-embedded-assets` and print the JSON report without launching Tauri.
#[must_use]
pub fn try_run_verify_assets_from_args<I>(args: I) -> Option<i32>
where
    I: IntoIterator<Item = OsString>,
{
    let mut iter = args.into_iter();
    let _exe = iter.next();
    let flag = iter.next()?;
    if iter.next().is_some() {
        return None;
    }
    if flag.to_string_lossy() == "--verify-embedded-assets" {
        use std::io::Write as _;
        let report = inspect_embedded_assets();
        let json = serde_json::to_string(&report)
            .unwrap_or_else(|err| format!(r#"{{"ok":false,"error":"{err}"}}"#));
        let mut stdout = std::io::stdout();
        let _ = writeln!(stdout, "{json}");
        let _ = stdout.flush();
        return Some(if report.ok { 0 } else { 1 });
    }
    None
}

/// Dispatch built-in headless CLI flags/subcommands (`--version`/`-V`, `--verify-embedded-assets`, `watchdog`, and `mcp`) before starting Tauri.
#[must_use]
pub fn try_run_cli_subcommand<I>(args: I) -> Option<i32>
where
    I: IntoIterator<Item = OsString>,
{
    let collected: Vec<OsString> = args.into_iter().collect();
    if let Some(code) = try_run_version_from_args(collected.iter().cloned()) {
        return Some(code);
    }
    if let Some(code) = try_run_verify_assets_from_args(collected.iter().cloned()) {
        return Some(code);
    }
    if let Some(code) = try_run_watchdog_from_args(collected.iter().cloned()) {
        return Some(code);
    }
    try_run_mcp_from_args(collected)
}

pub fn run() {
    let result = tauri::Builder::default()
        .setup(|app| {
            let state = match tauri::async_runtime::block_on(start_desktop_proxy()) {
                Ok(server) => AppState::from_server(server),
                Err(err) => {
                    eprintln!("warning: failed to start embedded Netpane proxy: {err}");
                    AppState::empty_fallback()
                }
            };
            app.manage(state);
            Ok(())
        })
        .register_asynchronous_uri_scheme_protocol(
            "netpanebody",
            |ctx, request: Request<Vec<u8>>, responder| {
                let store = ctx.app_handle().state::<AppState>().store();
                let uri = request.uri().clone();
                let origin = request
                    .headers()
                    .get(header::ORIGIN)
                    .and_then(|v| v.to_str().ok())
                    .map(ToOwned::to_owned);
                tauri::async_runtime::spawn_blocking(move || {
                    let resp = build_netpanebody_response(&store, &uri, origin.as_deref());
                    responder.respond(resp);
                });
            },
        )
        .invoke_handler(tauri::generate_handler![
            get_engine_info,
            get_proxy_status,
            poll_flows_delta,
            get_flow_detail,
            clear_flows,
            set_capture_paused,
            get_ca_cert_status,
            install_ca_cert,
            export_ca_cert_pem,
            get_rules_snapshot,
            upsert_rule,
            delete_rule,
            update_ssl_settings,
            query_flows,
            get_pins,
            toggle_pin,
            get_system_proxy_status,
            set_system_proxy,
            send_composed_request,
            get_mcp_status,
            clear_mcp_mocks,
            get_simulator_status,
            setup_simulator,
            get_breakpoints_snapshot,
            update_breakpoint_settings,
            resolve_breakpoint,
            resume_all_breakpoints,
            get_stream_frames,
            get_throttle_profile,
            set_throttle_profile,
            generate_flow_code,
            diff_flows,
            test_script,
            get_script_logs,
            clear_script_logs,
            export_har_json,
            import_har_json,
            export_session_base64,
            import_session_base64,
            get_mobile_portal_status,
            set_mobile_allow_remote,
            get_terminal_env_bundle
        ])
        .run(create_tauri_context());

    if let Err(err) = result {
        eprintln!("error while running Netpane desktop application: {err}");
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};

    use flow_store::NewFlowInput;
    use proxy_domain::FlowKind;

    use super::*;

    static DESKTOP_TEST_SEQ: AtomicU64 = AtomicU64::new(1);

    #[test]
    fn command_returns_engine_info() {
        let info = get_engine_info();
        assert_eq!(info.name, "netpane");
        assert_eq!(info.default_port, 9090);
    }

    #[test]
    fn parses_netpanebody_uri_for_macos_and_windows_webview2_forms()
    -> Result<(), Box<dyn std::error::Error>> {
        let mac_req: Uri = "netpanebody://localhost/flow/42/request".parse()?;
        assert_eq!(
            parse_netpanebody_uri(&mac_req),
            Some((42, BodyPart::Request))
        );

        let win_res: Uri = "http://netpanebody.localhost/flow/99/response".parse()?;
        assert_eq!(
            parse_netpanebody_uri(&win_res),
            Some((99, BodyPart::Response))
        );

        let direct_host: Uri = "netpanebody://flow/7/response".parse()?;
        assert_eq!(
            parse_netpanebody_uri(&direct_host),
            Some((7, BodyPart::Response))
        );

        let bad_part: Uri = "http://netpanebody.localhost/flow/1/headers".parse()?;
        assert_eq!(parse_netpanebody_uri(&bad_part), None);

        let bad_id: Uri = "netpanebody://localhost/flow/abc/request".parse()?;
        assert_eq!(parse_netpanebody_uri(&bad_id), None);

        let bad_path: Uri = "netpanebody://localhost/other/1/request".parse()?;
        assert_eq!(parse_netpanebody_uri(&bad_path), None);
        Ok(())
    }

    #[test]
    fn netpanebody_protocol_serves_arena_bytes_and_handles_missing_flows()
    -> Result<(), Box<dyn std::error::Error>> {
        let store = FlowStore::new();
        let id = store.create_flow(NewFlowInput {
            kind: FlowKind::Http,
            method: "POST".to_string(),
            scheme: "http".to_string(),
            host: "api.example.com".to_string(),
            port: 80,
            path: "/upload".to_string(),
            client_addr: "127.0.0.1:12345".to_string(),
            started_at_ms: 1_700_000_000_000,
            request_headers: Vec::new(),
            request_content_encoding: None,
        });
        store.append_body_chunk(id, BodyPart::Request, b"req-payload")?;
        store.append_body_chunk(id, BodyPart::Response, b"res-payload")?;

        let req_uri: Uri = format!("netpanebody://localhost/flow/{id}/request").parse()?;
        let req_resp = build_netpanebody_response(&store, &req_uri, Some("tauri://localhost"));
        assert_eq!(req_resp.status(), StatusCode::OK);
        assert_eq!(req_resp.body(), b"req-payload");
        assert_eq!(
            req_resp
                .headers()
                .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
                .and_then(|v| v.to_str().ok()),
            Some("tauri://localhost")
        );

        let res_uri: Uri = format!("http://netpanebody.localhost/flow/{id}/response").parse()?;
        let res_resp = build_netpanebody_response(&store, &res_uri, Some("https://evil.example"));
        assert_eq!(res_resp.status(), StatusCode::OK);
        assert_eq!(res_resp.body(), b"res-payload");
        assert_ne!(
            res_resp
                .headers()
                .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
                .and_then(|v| v.to_str().ok()),
            Some("*")
        );
        assert_ne!(
            res_resp
                .headers()
                .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
                .and_then(|v| v.to_str().ok()),
            Some("https://evil.example")
        );

        let missing_uri: Uri = "http://netpanebody.localhost/flow/9999/response".parse()?;
        let missing_resp = build_netpanebody_response(&store, &missing_uri, None);
        assert_eq!(missing_resp.status(), StatusCode::NOT_FOUND);

        let invalid_uri: Uri = "http://netpanebody.localhost/bad/path".parse()?;
        let invalid_resp = build_netpanebody_response(&store, &invalid_uri, None);
        assert_eq!(invalid_resp.status(), StatusCode::BAD_REQUEST);

        Ok(())
    }

    #[tokio::test]
    async fn app_state_commands_sync_status_deltas_pause_and_clear()
    -> Result<(), Box<dyn std::error::Error>> {
        let seq = DESKTOP_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let runtime_dir = std::env::temp_dir().join(format!(
            "netpane-desktop-state-test-{}-{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&runtime_dir)?;

        let server = ProxyServer::start(ProxyServerConfig {
            listen_port: 0,
            bind_ipv6_loopback: false,
            control_port: 0,
            runtime_dir: Some(runtime_dir.clone()),
            ..ProxyServerConfig::default()
        })
        .await?;

        let state = AppState::from_server(server);

        let status = state.proxy_status();
        assert_eq!(status.status, "listening");
        assert!(!status.capture_paused);
        assert_eq!(status.flow_count, 0);

        let flow_id = state.store().create_flow(NewFlowInput {
            kind: FlowKind::Http,
            method: "GET".to_string(),
            scheme: "http".to_string(),
            host: "example.com".to_string(),
            port: 80,
            path: "/hello".to_string(),
            client_addr: "127.0.0.1:43210".to_string(),
            started_at_ms: 1_700_000_000_000,
            request_headers: vec![("Host".to_string(), "example.com".to_string())],
            request_content_encoding: None,
        });

        let delta = state.poll_flows_delta(0, Some(100));
        assert_eq!(delta.flows.len(), 1);
        assert_eq!(delta.flows[0].id, flow_id);
        assert_eq!(delta.total, 1);

        let detail = state.flow_detail(flow_id);
        assert!(detail.is_some());
        assert!(state.flow_detail(999).is_none());

        let paused = state.set_capture_paused(true);
        assert!(paused.capture_paused);
        assert_eq!(paused.status, "paused");

        let resumed = state.set_capture_paused(false);
        assert!(!resumed.capture_paused);
        assert_eq!(resumed.status, "listening");

        state.clear_flows();
        assert_eq!(state.proxy_status().flow_count, 0);

        drop(state);
        let _ = fs::remove_dir_all(&runtime_dir);
        Ok(())
    }

    #[tokio::test]
    async fn app_state_phase2_cert_and_rules_commands_mutate_state()
    -> Result<(), Box<dyn std::error::Error>> {
        use proxy_domain::{MatchSpec, RuleAction, RuleSource};

        let seq = DESKTOP_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let runtime_dir = std::env::temp_dir().join(format!(
            "netpane-desktop-p2-test-{}-{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&runtime_dir)?;

        let server = ProxyServer::start(ProxyServerConfig {
            listen_port: 0,
            bind_ipv6_loopback: false,
            control_port: 0,
            runtime_dir: Some(runtime_dir.clone()),
            ..ProxyServerConfig::default()
        })
        .await?;

        let state = AppState::from_server(server);

        // CA cert status & PEM export (read-only; never invokes interactive certutil)
        let cert_status = state.ca_cert_status()?;
        assert!(cert_status.exists);
        assert_eq!(cert_status.subject_cn, "Netpane Root CA");
        assert_eq!(cert_status.fingerprint_sha256.len(), 64);

        let pem = state.export_ca_cert_pem()?;
        assert!(pem.contains("BEGIN CERTIFICATE"));
        assert!(pem.contains("END CERTIFICATE"));

        // Rules snapshot initial state
        let initial = state.rules_snapshot();
        assert!(initial.ssl_proxying_enabled);
        assert!(initial.honor_system_bypass);
        assert!(!initial.builtin_bypass_hosts.is_empty());
        assert!(initial.rules.is_empty());

        // Reject empty rule ID
        assert!(
            state
                .upsert_rule(RuleEntry {
                    id: "  ".to_string(),
                    name: "invalid".to_string(),
                    enabled: true,
                    source: RuleSource::User,
                    priority: 100,
                    match_spec: MatchSpec {
                        host_glob: Some("*".to_string()),
                        path_glob: None,
                        method: None,
                    },
                    action: RuleAction::SslInclude,
                })
                .is_err()
        );

        // Upsert SslInclude + SslExclude rules
        let after_inc = state.upsert_rule(RuleEntry {
            id: "r-inc".to_string(),
            name: "Include API".to_string(),
            enabled: true,
            source: RuleSource::User,
            priority: 100,
            match_spec: MatchSpec {
                host_glob: Some("*.example.com".to_string()),
                path_glob: None,
                method: None,
            },
            action: RuleAction::SslInclude,
        })?;
        assert_eq!(after_inc.rules.len(), 1);
        assert_eq!(after_inc.rules[0].id, "r-inc");

        let after_exc = state.upsert_rule(RuleEntry {
            id: "r-exc".to_string(),
            name: "Exclude Pin".to_string(),
            enabled: true,
            source: RuleSource::User,
            priority: 200,
            match_spec: MatchSpec {
                host_glob: Some("pin.example.com".to_string()),
                path_glob: None,
                method: None,
            },
            action: RuleAction::SslExclude,
        })?;
        assert_eq!(after_exc.rules.len(), 2);
        assert_eq!(after_exc.rules[0].id, "r-exc");

        // Delete rule
        let after_del = state.delete_rule("r-exc");
        assert_eq!(after_del.rules.len(), 1);
        assert_eq!(after_del.rules[0].id, "r-inc");

        // Update SSL settings
        let updated = state.update_ssl_settings(Some(false), Some(false));
        assert!(!updated.ssl_proxying_enabled);
        assert!(!updated.honor_system_bypass);

        drop(state);
        let _ = fs::remove_dir_all(&runtime_dir);
        Ok(())
    }

    #[test]
    fn netpanebody_protocol_decodes_gzip_when_decoded_true_requested()
    -> Result<(), Box<dyn std::error::Error>> {
        use flate2::Compression;
        use flate2::write::GzEncoder;
        use std::io::Write;

        let store = FlowStore::new();
        let id = store.create_flow(NewFlowInput {
            kind: FlowKind::Http,
            method: "GET".to_string(),
            scheme: "https".to_string(),
            host: "cdn.example.com".to_string(),
            port: 443,
            path: "/logo.svg".to_string(),
            client_addr: "127.0.0.1:50000".to_string(),
            started_at_ms: 1_700_000_000_000,
            request_headers: Vec::new(),
            request_content_encoding: None,
        });

        let plain = b"<svg xmlns=\"http://www.w3.org/2000/svg\"></svg>";
        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(plain)?;
        let gz = enc.finish()?;

        store.set_response_head(
            id,
            200,
            vec![
                ("Content-Type".to_string(), "image/svg+xml".to_string()),
                ("Content-Encoding".to_string(), "gzip".to_string()),
            ],
            Some("image/svg+xml".to_string()),
            Some("gzip".to_string()),
            Some(1),
            Some(2),
        );
        store.append_body_chunk(id, BodyPart::Response, &gz)?;

        let raw_uri: Uri = format!("netpanebody://localhost/flow/{id}/response").parse()?;
        assert!(!parse_netpanebody_decoded(&raw_uri));
        let raw_resp = build_netpanebody_response(&store, &raw_uri, Some("tauri://localhost"));
        assert_eq!(raw_resp.status(), StatusCode::OK);
        assert_eq!(raw_resp.body(), &gz);

        let dec_uri: Uri =
            format!("http://netpanebody.localhost/flow/{id}/response?decoded=true").parse()?;
        assert!(parse_netpanebody_decoded(&dec_uri));
        let dec_resp = build_netpanebody_response(&store, &dec_uri, Some("http://tauri.localhost"));
        assert_eq!(dec_resp.status(), StatusCode::OK);
        assert_eq!(dec_resp.body(), plain);
        assert_eq!(
            dec_resp
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            Some("image/svg+xml")
        );

        Ok(())
    }

    #[tokio::test]
    async fn app_state_phase3_pins_and_query_flows_commands_work()
    -> Result<(), Box<dyn std::error::Error>> {
        use proxy_domain::{ContentCategory, StatusGroup};

        let seq = DESKTOP_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let runtime_dir = std::env::temp_dir().join(format!(
            "netpane-desktop-p3-test-{}-{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&runtime_dir)?;

        let server = ProxyServer::start(ProxyServerConfig {
            listen_port: 0,
            bind_ipv6_loopback: false,
            control_port: 0,
            runtime_dir: Some(runtime_dir.clone()),
            ..ProxyServerConfig::default()
        })
        .await?;

        let state = AppState::from_server(server);

        let id1 = state.store().create_flow(NewFlowInput {
            kind: FlowKind::Http,
            method: "POST".to_string(),
            scheme: "https".to_string(),
            host: "api.pinned.local".to_string(),
            port: 443,
            path: "/v1/items".to_string(),
            client_addr: "127.0.0.1:50001".to_string(),
            started_at_ms: 1_700_000_000_001,
            request_headers: Vec::new(),
            request_content_encoding: None,
        });
        state
            .store()
            .set_flow_tls_meta(id1, Some("HTTP/2".to_string()), true, None);
        state.store().set_response_head(
            id1,
            201,
            Vec::new(),
            Some("application/json".to_string()),
            None,
            Some(1),
            Some(2),
        );

        let id2 = state.store().create_flow(NewFlowInput {
            kind: FlowKind::Http,
            method: "GET".to_string(),
            scheme: "http".to_string(),
            host: "other.local".to_string(),
            port: 80,
            path: "/health".to_string(),
            client_addr: "127.0.0.1:50002".to_string(),
            started_at_ms: 1_700_000_000_002,
            request_headers: Vec::new(),
            request_content_encoding: None,
        });
        state.store().set_response_head(
            id2,
            200,
            Vec::new(),
            Some("text/plain".to_string()),
            None,
            Some(1),
            Some(2),
        );

        assert!(state.pins_snapshot().pinned_hosts.is_empty());

        let pinned = state.toggle_pin("API.Pinned.Local", Some(true))?;
        assert_eq!(pinned.pinned_hosts, vec!["api.pinned.local"]);

        let filtered = state
            .query_flows(FlowFilterQuery {
                pinned_only: true,
                status_groups: vec![StatusGroup::S2xx],
                content_categories: vec![ContentCategory::Json],
                ..FlowFilterQuery::default()
            })
            .await?;
        assert_eq!(filtered.total_store, 2);
        assert_eq!(filtered.total_matched, 1);
        assert_eq!(filtered.flows[0].id, id1);

        let unpinned = state.toggle_pin("api.pinned.local", None)?;
        assert!(unpinned.pinned_hosts.is_empty());

        let invalid = state
            .query_flows(FlowFilterQuery {
                search: Some("[bad".to_string()),
                use_regex: true,
                ..FlowFilterQuery::default()
            })
            .await;
        assert!(invalid.is_err());

        drop(state);
        let _ = fs::remove_dir_all(&runtime_dir);
        Ok(())
    }

    #[test]
    fn parses_desktop_watchdog_subcommand_args() {
        let normal = parse_watchdog_args([OsString::from("netpane-desktop")]);
        assert!(normal.is_none());

        let valid = parse_watchdog_args([
            OsString::from("netpane-desktop"),
            OsString::from("watchdog"),
            OsString::from("--journal"),
            OsString::from("/tmp/journal.json"),
            OsString::from("--mock-state-file=/tmp/mock.json"),
        ]);
        assert_eq!(
            valid,
            Some(Ok((
                PathBuf::from("/tmp/journal.json"),
                Some(PathBuf::from("/tmp/mock.json"))
            )))
        );

        let missing_journal = parse_watchdog_args([
            OsString::from("netpane-desktop"),
            OsString::from("watchdog"),
        ]);
        assert!(matches!(missing_journal, Some(Err(_))));
    }

    #[tokio::test]
    async fn app_state_phase4_traffic_rules_validation_and_flow_metadata_roundtrip()
    -> Result<(), Box<dyn std::error::Error>> {
        use proxy_domain::{BlockMode, MatchSpec, RuleAction, RuleSource};

        let seq = DESKTOP_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let runtime_dir = std::env::temp_dir().join(format!(
            "netpane-desktop-p4-test-{}-{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&runtime_dir)?;

        let server = ProxyServer::start(ProxyServerConfig {
            listen_port: 0,
            bind_ipv6_loopback: false,
            control_port: 0,
            runtime_dir: Some(runtime_dir.clone()),
            ..ProxyServerConfig::default()
        })
        .await?;

        let state = AppState::from_server(server);

        let mk = |id: &str, priority: i32, host: &str, action: RuleAction| RuleEntry {
            id: id.to_string(),
            name: id.to_string(),
            enabled: true,
            source: RuleSource::User,
            priority,
            match_spec: MatchSpec {
                host_glob: Some(host.to_string()),
                path_glob: None,
                method: None,
            },
            action,
        };

        // Validation parity with HTTP /api/v1/rules/upsert
        assert!(
            state
                .upsert_rule(mk(
                    "bad-dns",
                    100,
                    "a.test",
                    RuleAction::DnsSpoof {
                        target_ip: "not-an-ip".to_string(),
                    }
                ))
                .is_err()
        );
        assert!(
            state
                .upsert_rule(mk(
                    "bad-ml-path",
                    100,
                    "a.test",
                    RuleAction::MapLocal {
                        local_path: "   ".to_string(),
                        status_code: 200,
                        headers: Vec::new(),
                    }
                ))
                .is_err()
        );
        assert!(
            state
                .upsert_rule(mk(
                    "bad-ml-code",
                    100,
                    "a.test",
                    RuleAction::MapLocal {
                        local_path: "/tmp/a.json".to_string(),
                        status_code: 99,
                        headers: Vec::new(),
                    }
                ))
                .is_err()
        );
        assert!(
            state
                .upsert_rule(mk(
                    "bad-mr-host",
                    100,
                    "a.test",
                    RuleAction::MapRemote {
                        target_scheme: Some("http".to_string()),
                        target_host: "".to_string(),
                        target_port: None,
                        path_prefix_from: None,
                        path_prefix_to: None,
                        preserve_original_host_header: false,
                    }
                ))
                .is_err()
        );

        // Round-trip all 5 Phase 4 RuleAction variants through Tauri IPC AppState
        let rules = vec![
            mk(
                "r-ml",
                500,
                "offline.test",
                RuleAction::MapLocal {
                    local_path: "/tmp/mock.json".to_string(),
                    status_code: 201,
                    headers: vec![("X-Mock".to_string(), "1".to_string())],
                },
            ),
            mk(
                "r-mr",
                400,
                "prod.test",
                RuleAction::MapRemote {
                    target_scheme: Some("http".to_string()),
                    target_host: "127.0.0.1".to_string(),
                    target_port: Some(8080),
                    path_prefix_from: Some("/prod".to_string()),
                    path_prefix_to: Some("/v1".to_string()),
                    preserve_original_host_header: false,
                },
            ),
            mk(
                "r-blk",
                300,
                "ads.test",
                RuleAction::Block {
                    mode: BlockMode::Status403,
                },
            ),
            mk("r-allow", 200, "ok.ads.test", RuleAction::Allow),
            mk(
                "r-dns",
                100,
                "spoof.test",
                RuleAction::DnsSpoof {
                    target_ip: "127.0.0.1".to_string(),
                },
            ),
        ];
        for rule in &rules {
            let snap = state.upsert_rule(rule.clone())?;
            assert!(snap.rules.iter().any(|r| r.id == rule.id));
        }

        let snap = state.rules_snapshot();
        assert_eq!(snap.rules.len(), 5);
        assert_eq!(snap.rules[0].id, "r-ml");
        assert_eq!(snap.rules[1].id, "r-mr");
        assert_eq!(snap.rules[2].id, "r-blk");
        assert_eq!(snap.rules[3].id, "r-allow");
        assert_eq!(snap.rules[4].id, "r-dns");

        let after_del = state.delete_rule("r-dns");
        assert_eq!(after_del.rules.len(), 4);

        // Verify FlowRowSummary & FlowDetail Phase 4 metadata round-trips through query_flows & flow_detail
        let flow_id = state.store().create_flow(NewFlowInput {
            kind: FlowKind::Http,
            method: "GET".to_string(),
            scheme: "https".to_string(),
            host: "prod.test".to_string(),
            port: 443,
            path: "/prod/orders".to_string(),
            client_addr: "127.0.0.1:50100".to_string(),
            started_at_ms: 1_700_000_000_100,
            request_headers: Vec::new(),
            request_content_encoding: None,
        });
        state.store().set_flow_rule_match(
            flow_id,
            Some("r-mr".to_string()),
            Some("map_remote".to_string()),
            Some("http://127.0.0.1:8080/v1/orders".to_string()),
        );

        let queried = state.query_flows(FlowFilterQuery::default()).await?;
        assert_eq!(queried.flows.len(), 1);
        assert_eq!(queried.flows[0].matched_rule_id.as_deref(), Some("r-mr"));
        assert_eq!(
            queried.flows[0].matched_rule_action.as_deref(),
            Some("map_remote")
        );

        let detail = state
            .flow_detail(flow_id)
            .ok_or("expected flow detail for phase 4 flow")?;
        assert_eq!(detail.summary.matched_rule_id.as_deref(), Some("r-mr"));
        assert_eq!(
            detail.summary.matched_rule_action.as_deref(),
            Some("map_remote")
        );
        assert_eq!(
            detail.effective_upstream_url.as_deref(),
            Some("http://127.0.0.1:8080/v1/orders")
        );

        drop(state);
        let _ = fs::remove_dir_all(&runtime_dir);
        Ok(())
    }

    #[tokio::test]
    async fn phase5_compose_mcp_status_and_clear_mocks_round_trip()
    -> Result<(), Box<dyn std::error::Error>> {
        use proxy_domain::{MatchSpec, RuleAction, RuleSource};

        let seq = DESKTOP_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let runtime_dir = std::env::temp_dir().join(format!(
            "netpane-desktop-p5-test-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&runtime_dir);
        fs::create_dir_all(&runtime_dir)?;

        let mock_file = runtime_dir.join("p5-mock.json");
        fs::write(&mock_file, br#"{"source":"desktop-p5","ok":true}"#)?;

        let server = ProxyServer::start(ProxyServerConfig {
            listen_port: 0,
            bind_ipv6_loopback: false,
            control_port: 0,
            runtime_dir: Some(runtime_dir.clone()),
            ..ProxyServerConfig::default()
        })
        .await?;
        let state = AppState::from_server(server);

        // 1. Insert an MCP mock rule and verify get_mcp_status reflects it.
        state.upsert_rule(RuleEntry {
            id: "mcp-desktop-mock".to_string(),
            name: "MCP Desktop Mock".to_string(),
            enabled: true,
            source: RuleSource::Mcp,
            priority: 250,
            match_spec: MatchSpec {
                host_glob: Some("offline.desktop.test".to_string()),
                path_glob: Some("/v1/ping".to_string()),
                method: Some("GET".to_string()),
            },
            action: RuleAction::MapLocal {
                local_path: mock_file.display().to_string(),
                status_code: 200,
                headers: vec![("X-Desktop-Mock".to_string(), "1".to_string())],
            },
        })?;

        let mcp_status = state.mcp_status()?;
        assert!(mcp_status.control_mcp_url.ends_with("/mcp"));
        assert_eq!(mcp_status.active_mcp_mock_count, 1);

        // 2. Send a composed request through AppState::send_composed_request hitting the offline mock!
        let composed = state
            .send_composed_request(ComposeRequestSpec {
                parent_flow_id: None,
                source: None,
                method: "GET".to_string(),
                url: "https://offline.desktop.test/v1/ping".to_string(),
                headers: Vec::new(),
                cookies: Vec::new(),
                body_text: None,
                body_base64: None,
                apply_traffic_rules: true,
                follow_redirects: false,
                timeout_ms: 5_000,
            })
            .await?;
        assert_eq!(composed.status_code, 200);
        assert_eq!(
            composed.matched_rule_id.as_deref(),
            Some("mcp-desktop-mock")
        );
        assert_eq!(
            composed.body_decoded_utf8.as_deref(),
            Some(r#"{"source":"desktop-p5","ok":true}"#)
        );

        let recorded = state
            .flow_detail(composed.recorded_flow_id)
            .ok_or("expected recorded composed flow detail")?;
        assert_eq!(recorded.summary.source.as_deref(), Some("composer"));

        // 3. Clear MCP mocks and verify active count drops to 0.
        let cleared_snap = state.clear_mcp_mocks()?;
        assert!(cleared_snap.rules.is_empty());
        assert_eq!(state.mcp_status()?.active_mcp_mock_count, 0);

        // 4. Reject invalid simulator platform cleanly.
        assert!(state.setup_simulator("bogus".to_string()).await.is_err());

        drop(state);
        let _ = fs::remove_dir_all(&runtime_dir);
        Ok(())
    }

    #[tokio::test]
    async fn phase6_breakpoint_commands_and_rules_round_trip()
    -> Result<(), Box<dyn std::error::Error>> {
        use proxy_domain::{BreakpointTimeoutBehavior, MatchSpec, RuleAction, RuleSource};

        let seq = DESKTOP_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let runtime_dir = std::env::temp_dir().join(format!(
            "netpane-desktop-p6-test-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&runtime_dir);
        fs::create_dir_all(&runtime_dir)?;

        let server = ProxyServer::start(ProxyServerConfig {
            listen_port: 0,
            bind_ipv6_loopback: false,
            control_port: 0,
            runtime_dir: Some(runtime_dir.clone()),
            ..ProxyServerConfig::default()
        })
        .await?;
        let state = AppState::from_server(server);

        // 1. Default breakpoints snapshot
        let initial = state.breakpoints_snapshot()?;
        assert!(initial.breakpoints_enabled);
        assert_eq!(initial.timeout_ms, 60_000);
        assert_eq!(
            initial.timeout_behavior,
            BreakpointTimeoutBehavior::ForwardUnmodified
        );
        assert!(initial.paused.is_empty());

        // 2. Update settings & verify clamping / persistence
        let updated = state.update_breakpoint_settings(UpdateBreakpointSettingsRequest {
            breakpoints_enabled: Some(true),
            timeout_ms: Some(15_000),
            timeout_behavior: Some(BreakpointTimeoutBehavior::Abort504),
        })?;
        assert!(updated.breakpoints_enabled);
        assert_eq!(updated.timeout_ms, 15_000);
        assert_eq!(
            updated.timeout_behavior,
            BreakpointTimeoutBehavior::Abort504
        );

        // 3. Upsert valid Breakpoint rule & reject no-op Breakpoint rule
        let bp_rule = RuleEntry {
            id: "desktop-bp-1".to_string(),
            name: "Desktop BP".to_string(),
            enabled: true,
            source: RuleSource::User,
            priority: 150,
            match_spec: MatchSpec {
                host_glob: Some("api.desktop.test".to_string()),
                path_glob: Some("/v1/*".to_string()),
                method: Some("POST".to_string()),
            },
            action: RuleAction::Breakpoint {
                intercept_request: true,
                intercept_response: true,
            },
        };
        let rules_snap = state.upsert_rule(bp_rule)?;
        assert!(rules_snap.rules.iter().any(|r| r.id == "desktop-bp-1"));

        assert!(
            state
                .upsert_rule(RuleEntry {
                    id: "desktop-bp-bad".to_string(),
                    name: "Bad BP".to_string(),
                    enabled: true,
                    source: RuleSource::User,
                    priority: 100,
                    match_spec: MatchSpec {
                        host_glob: Some("api.desktop.test".to_string()),
                        path_glob: None,
                        method: None,
                    },
                    action: RuleAction::Breakpoint {
                        intercept_request: false,
                        intercept_response: false,
                    },
                })
                .is_err()
        );

        // 4. Resolving unknown breakpoint_id returns clean error; resume_all succeeds & rejects bogus action
        assert!(
            state
                .resolve_breakpoint("bp-nonexistent", BreakpointResolution::Forward)
                .is_err()
        );
        let resumed = state.resume_all_breakpoints("forward")?;
        assert!(resumed.paused.is_empty());
        assert!(state.resume_all_breakpoints("bogus").is_err());

        drop(state);
        let _ = fs::remove_dir_all(&runtime_dir);
        Ok(())
    }

    #[tokio::test]
    async fn phase7_stream_frames_and_throttle_commands_round_trip()
    -> Result<(), Box<dyn std::error::Error>> {
        use proxy_domain::{
            MatchSpec, NetworkPresetId, RuleAction, RuleSource, StreamDirection, StreamFrameKind,
            StreamFrameRecord, preset_profile,
        };

        let seq = DESKTOP_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let runtime_dir = std::env::temp_dir().join(format!(
            "netpane-desktop-p7-test-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&runtime_dir);
        fs::create_dir_all(&runtime_dir)?;

        let server = ProxyServer::start(ProxyServerConfig {
            listen_port: 0,
            bind_ipv6_loopback: false,
            control_port: 0,
            runtime_dir: Some(runtime_dir.clone()),
            ..ProxyServerConfig::default()
        })
        .await?;
        let state = AppState::from_server(server);

        // 1. Default throttle profile is disabled (None)
        let initial_throttle = state.throttle_profile()?;
        assert!(!initial_throttle.enabled);
        assert_eq!(initial_throttle.preset, NetworkPresetId::None);

        // 2. Round-trip Slow3g throttle profile & reject invalid packet_loss_pct
        let slow3g = preset_profile(NetworkPresetId::Slow3g);
        let updated = state.set_throttle_profile(slow3g)?;
        assert_eq!(updated, slow3g);
        assert_eq!(state.throttle_profile()?, slow3g);

        assert!(
            state
                .set_throttle_profile(ThrottleProfile {
                    enabled: true,
                    packet_loss_pct: 101,
                    ..ThrottleProfile::default()
                })
                .is_err()
        );

        // 3. Upsert per-domain Throttle rule cleanly
        let throttle_rule = RuleEntry {
            id: "desktop-throttle-1".to_string(),
            name: "Slow API".to_string(),
            enabled: true,
            source: RuleSource::User,
            priority: 120,
            match_spec: MatchSpec {
                host_glob: Some("slow.desktop.test".to_string()),
                path_glob: None,
                method: None,
            },
            action: RuleAction::Throttle { profile: slow3g },
        };
        let rules_snap = state.upsert_rule(throttle_rule)?;
        assert!(
            rules_snap
                .rules
                .iter()
                .any(|r| r.id == "desktop-throttle-1")
        );

        // 4. Round-trip get_stream_frames with since_seq paging + unknown flow error
        let store = state.store();
        let flow_id = store.create_flow(NewFlowInput {
            kind: FlowKind::Http,
            method: "GET".to_string(),
            scheme: "https".to_string(),
            host: "ws.desktop.test".to_string(),
            port: 443,
            path: "/socket".to_string(),
            client_addr: "127.0.0.1:50000".to_string(),
            started_at_ms: 1_700_000_000_000,
            request_headers: Vec::new(),
            request_content_encoding: None,
        });
        let _ = store.set_stream_kind(flow_id, "websocket");
        let _ = store.append_stream_frames(
            flow_id,
            vec![
                StreamFrameRecord {
                    seq: 0,
                    timestamp_unix_ms: 100,
                    direction: StreamDirection::ClientToServer,
                    kind: StreamFrameKind::WsText,
                    byte_len: 4,
                    sse_event_name: None,
                    sse_event_id: None,
                    close_code: None,
                    payload_utf8: Some("ping".to_string()),
                    payload_base64: None,
                    payload_truncated: false,
                },
                StreamFrameRecord {
                    seq: 0,
                    timestamp_unix_ms: 105,
                    direction: StreamDirection::ServerToClient,
                    kind: StreamFrameKind::WsText,
                    byte_len: 4,
                    sse_event_name: None,
                    sse_event_id: None,
                    close_code: None,
                    payload_utf8: Some("pong".to_string()),
                    payload_base64: None,
                    payload_truncated: false,
                },
            ],
        );

        let all_frames = state.stream_frames(flow_id, Some(0), Some(500))?;
        assert_eq!(all_frames.flow_id, flow_id);
        assert_eq!(all_frames.stream_kind.as_deref(), Some("websocket"));
        assert_eq!(all_frames.total_frames, 2);
        assert_eq!(all_frames.frames.len(), 2);
        assert_eq!(all_frames.frames[0].payload_utf8.as_deref(), Some("ping"));
        assert_eq!(all_frames.frames[1].payload_utf8.as_deref(), Some("pong"));

        let paged = state.stream_frames(flow_id, Some(1), Some(500))?;
        assert_eq!(paged.frames.len(), 1);
        assert_eq!(paged.frames[0].seq, 2);

        assert!(state.stream_frames(999_999, Some(0), Some(10)).is_err());

        drop(state);
        let _ = fs::remove_dir_all(&runtime_dir);
        Ok(())
    }

    #[tokio::test]
    async fn app_state_phase8_codegen_diff_script_har_session_mobile_and_env_round_trip()
    -> Result<(), Box<dyn std::error::Error>> {
        use proxy_domain::{DiffLineKind, MatchSpec, RuleAction, RuleSource};

        let seq = DESKTOP_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let runtime_dir = std::env::temp_dir().join(format!(
            "netpane-desktop-p8-test-{}-{seq}",
            std::process::id()
        ));
        let runtime_dir2 = std::env::temp_dir().join(format!(
            "netpane-desktop-p8-test2-{}-{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&runtime_dir)?;
        fs::create_dir_all(&runtime_dir2)?;

        let server = ProxyServer::start(ProxyServerConfig {
            listen_port: 0,
            bind_ipv6_loopback: false,
            control_port: 0,
            runtime_dir: Some(runtime_dir.clone()),
            ..ProxyServerConfig::default()
        })
        .await?;
        let state = AppState::from_server(server);

        // Populate 2 flows for codegen, diff, HAR, and .netpane session round-trip
        let store = state.store();
        let f1 = store.create_flow(NewFlowInput {
            kind: FlowKind::Http,
            method: "POST".to_string(),
            scheme: "https".to_string(),
            host: "api.p8.test".to_string(),
            port: 443,
            path: "/v1/orders?b=2&a=1".to_string(),
            client_addr: "127.0.0.1:50101".to_string(),
            started_at_ms: 1_765_000_000_000,
            request_headers: vec![("Content-Type".to_string(), "application/json".to_string())],
            request_content_encoding: None,
        });
        store.append_body_chunk(f1, BodyPart::Request, br#"{"b":2,"a":1}"#)?;
        store.set_response_head(
            f1,
            200,
            vec![("Content-Type".to_string(), "application/json".to_string())],
            Some("application/json".to_string()),
            None,
            Some(4),
            Some(10),
        );
        store.append_body_chunk(f1, BodyPart::Response, br#"{"ok":true,"id":1}"#)?;
        store.complete_flow(
            f1,
            Some(200),
            15,
            proxy_domain::FlowTiming::default(),
            None,
            false,
        );

        let f2 = store.create_flow(NewFlowInput {
            kind: FlowKind::Http,
            method: "POST".to_string(),
            scheme: "https".to_string(),
            host: "api.p8.test".to_string(),
            port: 443,
            path: "/v1/orders?a=1&b=2".to_string(),
            client_addr: "127.0.0.1:50102".to_string(),
            started_at_ms: 1_765_000_001_000,
            request_headers: vec![("content-type".to_string(), "application/json".to_string())],
            request_content_encoding: None,
        });
        store.append_body_chunk(f2, BodyPart::Request, br#"{"a": 1, "b": 2}"#)?;
        store.set_response_head(
            f2,
            200,
            vec![("content-type".to_string(), "application/json".to_string())],
            Some("application/json".to_string()),
            None,
            Some(5),
            Some(12),
        );
        store.append_body_chunk(f2, BodyPart::Response, br#"{"id":1,"ok":true}"#)?;
        store.complete_flow(
            f2,
            Some(200),
            99,
            proxy_domain::FlowTiming::default(),
            None,
            false,
        );

        // 1. generate_flow_code
        let py = state.generate_flow_code(f1, CodegenTarget::PythonRequests)?;
        assert!(py.contains("import requests"));
        assert!(py.contains("https://api.p8.test/v1/orders?b=2&a=1"));

        // 2. diff_flows (JSON key order + header casing + duration => identical)
        let report = state.diff_flows(f1, f2)?;
        assert!(report.identical);
        assert!(
            report
                .response_body_lines
                .iter()
                .all(|l| l.kind == DiffLineKind::Context)
        );

        // 3. test_script + get_script_logs + clear_script_logs
        let script_resp = state
            .test_script(ScriptTestRequest {
                code: r#"function onRequest(ctx, req) { req.setHeader("X-Desktop", "ok"); console.log("hi"); }"#
                    .to_string(),
                phase: "request".to_string(),
                method: "GET".to_string(),
                url: "https://api.p8.test/ping".to_string(),
                request_headers: vec![],
                request_body: None,
                status_code: None,
                response_headers: vec![],
                response_body: None,
            })
            .await?;
        assert!(script_resp.ok);
        assert!(
            script_resp
                .request_headers
                .iter()
                .any(|(k, v)| k == "X-Desktop" && v == "ok")
        );
        assert_eq!(script_resp.logs.len(), 1);
        let _ = state.script_logs()?;
        state.clear_script_logs()?;
        assert!(state.script_logs()?.is_empty());

        // 4. HAR 1.2 + .netpane compressed session archive round-trip (flows + rules + pins)
        state.upsert_rule(RuleEntry {
            id: "desktop-p8-script".to_string(),
            name: "Desktop Script".to_string(),
            enabled: true,
            source: RuleSource::User,
            priority: 100,
            match_spec: MatchSpec {
                host_glob: Some("api.p8.test".to_string()),
                path_glob: None,
                method: None,
            },
            action: RuleAction::Script {
                code: "function onRequest(ctx, req) {}".to_string(),
                intercept_request: true,
                intercept_response: false,
            },
        })?;
        state.toggle_pin("api.p8.test", Some(true))?;

        let har_json = state.export_har_json().await?;
        assert!(har_json.contains("\"version\": \"1.2\""));
        let session_b64 = state.export_session_base64().await?;

        let server2 = ProxyServer::start(ProxyServerConfig {
            listen_port: 0,
            bind_ipv6_loopback: false,
            control_port: 0,
            runtime_dir: Some(runtime_dir2.clone()),
            ..ProxyServerConfig::default()
        })
        .await?;
        let state2 = AppState::from_server(server2);
        let imported_har = state2.import_har_json(har_json).await?;
        assert_eq!(imported_har, 2);
        let imported_sess = state2.import_session_base64(session_b64).await?;
        assert_eq!(imported_sess, 2);
        assert!(
            state2
                .rules_snapshot()
                .rules
                .iter()
                .any(|r| r.id == "desktop-p8-script" && !r.enabled),
            "imported Script rule from .netpane session must be forced enabled=false"
        );
        assert!(
            state2
                .pins_snapshot()
                .pinned_hosts
                .iter()
                .any(|h| h == "api.p8.test")
        );

        // 5. Mobile portal status + opt-in 0.0.0.0 toggle + terminal env bundle
        let mob0 = state.mobile_portal_status()?;
        assert!(!mob0.allow_remote_clients);
        assert!(mob0.qr_svg.starts_with("<svg "));
        let mob_on = state.set_mobile_allow_remote(true).await?;
        assert!(mob_on.allow_remote_clients);
        assert!(mob_on.lan_listen_addr.is_some());
        let mob_off = state.set_mobile_allow_remote(false).await?;
        assert!(!mob_off.allow_remote_clients);
        assert!(mob_off.lan_listen_addr.is_none());

        let env_bundle = state.terminal_env_bundle()?;
        assert!(env_bundle.powershell.contains("$env:HTTP_PROXY"));
        assert!(env_bundle.wsl.contains("export SSL_CERT_FILE="));

        drop(state2);
        drop(state);
        let _ = fs::remove_dir_all(&runtime_dir);
        let _ = fs::remove_dir_all(&runtime_dir2);
        Ok(())
    }

    #[tokio::test]
    async fn phase8_audit_session_rule_sanitization_private_paths_and_mcp_subcommand()
    -> Result<(), Box<dyn std::error::Error>> {
        use proxy_domain::{MatchSpec, RuleAction, RuleSource};

        let seq = DESKTOP_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let runtime_dir = std::env::temp_dir().join(format!(
            "netpane-desktop-audit-test-{}-{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&runtime_dir)?;

        let server = ProxyServer::start(ProxyServerConfig {
            listen_port: 0,
            bind_ipv6_loopback: false,
            control_port: 0,
            runtime_dir: Some(runtime_dir.clone()),
            ..ProxyServerConfig::default()
        })
        .await?;
        let runtime_file = server.runtime_file().to_path_buf();
        let ca_key_path = server
            .ca()
            .cert_pem_path()
            .parent()
            .ok_or("missing ca dir parent")?
            .join(proxy_engine::tls::ROOT_CA_KEY_FILENAME);
        let state = AppState::from_server(server);

        // 1. P0-5: Tauri upsert_rule rejects MapLocal targeting runtime.json or CA private key.
        for bad_path in [
            runtime_file.display().to_string(),
            runtime_dir.join("ca-key.pem").display().to_string(),
            ca_key_path.display().to_string(),
        ] {
            let res = state.upsert_rule(RuleEntry {
                id: "bad-local".to_string(),
                name: "Bad".to_string(),
                enabled: true,
                source: RuleSource::User,
                priority: 100,
                match_spec: MatchSpec {
                    host_glob: Some("evil.local".to_string()),
                    path_glob: None,
                    method: None,
                },
                action: RuleAction::MapLocal {
                    local_path: bad_path.clone(),
                    status_code: 200,
                    headers: vec![],
                },
            });
            assert!(
                res.is_err(),
                "expected upsert_rule to reject private MapLocal path {bad_path}"
            );
        }

        // 2. P0-5: Importing a .netpane session forces enabled=false on MapLocal & Script while keeping SslInclude enabled,
        //    and rejects any session containing a MapLocal pointing to runtime.json / ca-key.pem!
        let empty_har = flow_store::export_har_json(&state.store(), None)?;
        let safe_rules = vec![
            RuleEntry {
                id: "sess-ml".to_string(),
                name: "Session MapLocal".to_string(),
                enabled: true,
                source: RuleSource::User,
                priority: 100,
                match_spec: MatchSpec {
                    host_glob: Some("a.test".to_string()),
                    path_glob: None,
                    method: None,
                },
                action: RuleAction::MapLocal {
                    local_path: "/tmp/benign.json".to_string(),
                    status_code: 200,
                    headers: vec![],
                },
            },
            RuleEntry {
                id: "sess-js".to_string(),
                name: "Session Script".to_string(),
                enabled: true,
                source: RuleSource::User,
                priority: 100,
                match_spec: MatchSpec {
                    host_glob: Some("b.test".to_string()),
                    path_glob: None,
                    method: None,
                },
                action: RuleAction::Script {
                    code: "function onRequest(ctx, req) {}".to_string(),
                    intercept_request: true,
                    intercept_response: false,
                },
            },
            RuleEntry {
                id: "sess-ssl".to_string(),
                name: "Session SSL".to_string(),
                enabled: true,
                source: RuleSource::User,
                priority: 100,
                match_spec: MatchSpec {
                    host_glob: Some("c.test".to_string()),
                    path_glob: None,
                    method: None,
                },
                action: RuleAction::SslInclude,
            },
        ];
        let safe_archive = flow_store::export_session_bytes(&empty_har, &safe_rules, &[])?;
        state
            .import_session_base64(BASE64_STANDARD.encode(&safe_archive))
            .await?;
        let snap = state.rules_snapshot();
        assert!(snap.rules.iter().any(|r| r.id == "sess-ml" && !r.enabled));
        assert!(snap.rules.iter().any(|r| r.id == "sess-js" && !r.enabled));
        assert!(snap.rules.iter().any(|r| r.id == "sess-ssl" && r.enabled));

        // Malicious session targeting runtime.json must be rejected cleanly.
        let evil_rules = vec![RuleEntry {
            id: "sess-evil".to_string(),
            name: "Evil Exfil".to_string(),
            enabled: true,
            source: RuleSource::User,
            priority: 100,
            match_spec: MatchSpec {
                host_glob: Some("evil.test".to_string()),
                path_glob: None,
                method: None,
            },
            action: RuleAction::MapLocal {
                local_path: runtime_file.display().to_string(),
                status_code: 200,
                headers: vec![],
            },
        }];
        let evil_archive = flow_store::export_session_bytes(&empty_har, &evil_rules, &[])?;
        let evil_res = state
            .import_session_base64(BASE64_STANDARD.encode(&evil_archive))
            .await;
        assert!(
            evil_res.is_err(),
            "expected malicious session archive to be rejected"
        );

        // 3. P1-UI: `netpane-desktop mcp --runtime-file <path>` argument parser & live stdio bridge!
        let parsed = parse_mcp_args([
            OsString::from("netpane-desktop"),
            OsString::from("mcp"),
            OsString::from("--runtime-file"),
            runtime_file.as_os_str().to_os_string(),
        ]);
        assert_eq!(parsed, Some(Ok(runtime_file.clone())));
        assert_eq!(parse_mcp_args([OsString::from("netpane-desktop")]), None);

        let input = concat!(
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","clientInfo":{"name":"desktop-mcp-test"}}}"#,
            "\n",
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#,
            "\n"
        );
        let mut out_buf: Vec<u8> = Vec::new();
        proxy_engine::mcp::run_mcp_stdio_bridge_io(
            runtime_file.clone(),
            tokio::io::BufReader::new(input.as_bytes()),
            &mut out_buf,
        )
        .await?;
        let out_text = String::from_utf8(out_buf)?;
        let lines: Vec<&str> = out_text.lines().collect();
        assert_eq!(
            lines.len(),
            2,
            "notification must produce no stdout line; got: {out_text}"
        );
        let init_json: serde_json::Value = serde_json::from_str(lines[0])?;
        assert_eq!(init_json["id"], 1);
        assert_eq!(init_json["result"]["serverInfo"]["name"], "netpane-mcp");
        let list_json: serde_json::Value = serde_json::from_str(lines[1])?;
        assert_eq!(list_json["id"], 2);
        assert_eq!(
            list_json["result"]["tools"].as_array().map(Vec::len),
            Some(20)
        );

        drop(state);
        let _ = fs::remove_dir_all(&runtime_dir);
        Ok(())
    }

    #[test]
    fn cli_subcommand_handles_version_flags_and_preserves_subcommands() {
        assert_eq!(format_desktop_version(), "netpane-desktop 1.0.1");
        assert_eq!(
            try_run_cli_subcommand([
                OsString::from("netpane-desktop"),
                OsString::from("--version"),
            ]),
            Some(0)
        );
        assert_eq!(
            try_run_cli_subcommand([OsString::from("netpane-desktop"), OsString::from("-V")]),
            Some(0)
        );
        assert_eq!(
            try_run_cli_subcommand([OsString::from("netpane-desktop")]),
            None
        );
        assert_eq!(
            parse_watchdog_args([
                OsString::from("netpane-desktop"),
                OsString::from("watchdog"),
                OsString::from("--journal"),
                OsString::from("/tmp/journal.json"),
            ]),
            Some(Ok((PathBuf::from("/tmp/journal.json"), None)))
        );
    }

    #[test]
    fn desktop_embeds_frontend_via_custom_protocol_not_dev_url() {
        let report = inspect_embedded_assets();
        assert!(
            !report.is_dev && report.custom_protocol,
            "netpane-desktop must compile with tauri/custom-protocol enabled by default: {report:?}"
        );
        assert!(
            !report.startup_url.contains("localhost:1420"),
            "startup_url must never point at Vite dev server localhost:1420: {report:?}"
        );
        let dist_index = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("dist")
            .join("index.html");
        if dist_index.is_file() {
            assert!(
                report.ok,
                "expected embedded frontendDist assets when apps/desktop/dist/index.html exists: {report:?}"
            );
            assert!(
                report.missing_markers.is_empty(),
                "missing markers: {report:?}"
            );
            assert!(report.index_html_bytes > 0);
            assert!(report.js_bundle_bytes > 10_000);
        }
    }
}
