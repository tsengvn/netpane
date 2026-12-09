use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::SocketAddr;
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use bytes::Bytes;
use flow_store::arena::create_private_dir;
use flow_store::{BodyPart, FlowStore, FlowStoreError};
use http::{HeaderValue, Method, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use proxy_domain::{
    BreakpointResolution, CodegenTarget, ComposeRequestSpec, FlowDiffSide, FlowFilterQuery,
    FlowRowSummary, RequestSnapshot, ResumeAllBreakpointsRequest, RuleEntry, RuntimeDiscovery,
    ScriptConsoleEntry, ScriptTestRequest, ThrottleProfile, UpdateBreakpointSettingsRequest,
    WaitForFlowRequest, compute_flow_diff, format_flow_display_url, generate_request_code,
};
use serde::{Deserialize, Serialize};
use tokio::net::TcpListener;
use tokio::sync::watch;

use crate::compose;
use crate::interceptors::breakpoints::BreakpointResolveError;
use crate::mcp::{self, SimulatorSetupRequest};
use crate::proxy::ProxyRuntimeState;

const DEFAULT_FLOWS_LIMIT: usize = 500;
const MAX_FLOWS_LIMIT: usize = 10_000;
const MAX_CONTROL_BODY_BYTES: usize = 4 * 1024 * 1024;
const MAX_HAR_IMPORT_BODY_BYTES: usize = 32 * 1024 * 1024;

#[derive(Debug, Serialize)]
struct HealthResponse<'a> {
    status: &'static str,
    version: &'a str,
}

#[derive(Debug, Serialize)]
struct StatusResponse<'a> {
    status: &'static str,
    version: &'a str,
    proxy_ipv4: String,
    proxy_ipv6: Option<String>,
    control_addr: String,
    flow_count: usize,
    capture_paused: bool,
}

#[derive(Debug, Serialize)]
struct FlowsListResponse {
    flows: Vec<FlowRowSummary>,
    next_seq: u64,
    next_since_id: u64,
    total: usize,
}

#[derive(Debug, Serialize)]
struct ErrorBody<'a> {
    error: &'a str,
}

#[derive(Debug, Deserialize)]
struct SslSettingsPatch {
    ssl_proxying_enabled: Option<bool>,
    honor_system_bypass: Option<bool>,
}

#[derive(Debug, Serialize)]
struct PinsResponse {
    pinned_hosts: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct PinToggleRequest {
    host: String,
    #[serde(default)]
    pinned: Option<bool>,
}

#[derive(Debug, Deserialize)]
struct SystemProxyToggleRequest {
    enabled: bool,
}

#[derive(Debug, Serialize)]
struct CodegenResponse {
    flow_id: u64,
    target: CodegenTarget,
    code: String,
}

#[derive(Debug, Deserialize)]
struct FlowDiffRequest {
    left_flow_id: u64,
    right_flow_id: u64,
}

#[derive(Debug, Serialize)]
struct ScriptLogsResponse {
    logs: Vec<ScriptConsoleEntry>,
}

#[derive(Debug, Serialize)]
struct HarImportResponse {
    imported_count: usize,
}

#[derive(Debug, Deserialize)]
struct MobileSettingsRequest {
    allow_remote_clients: bool,
}

pub fn generate_auth_token() -> Result<String, std::io::Error> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|err| std::io::Error::other(err.to_string()))?;
    Ok(hex::encode(bytes))
}

#[must_use]
pub fn resolve_runtime_dir(explicit: Option<PathBuf>) -> PathBuf {
    if let Some(dir) = explicit {
        return dir;
    }
    if let Some(env_dir) = std::env::var_os("NETPANE_RUNTIME_DIR")
        && !env_dir.is_empty()
    {
        return PathBuf::from(env_dir);
    }
    if let Some(home) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE"))
        && !home.is_empty()
    {
        return PathBuf::from(home).join(".netpane");
    }
    std::env::temp_dir().join("netpane")
}

#[must_use]
pub fn resolve_ca_dir(explicit: Option<PathBuf>, runtime_dir: &Path) -> PathBuf {
    explicit.unwrap_or_else(|| runtime_dir.join("ca"))
}

pub fn write_runtime_discovery_atomic(
    runtime_dir: &Path,
    discovery: &RuntimeDiscovery,
) -> std::io::Result<PathBuf> {
    create_private_dir(runtime_dir)?;
    let target_path = runtime_dir.join("runtime.json");
    let tmp_path = runtime_dir.join(format!("runtime.json.tmp.{}", std::process::id()));
    let payload = serde_json::to_vec_pretty(discovery)
        .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidData, err))?;

    {
        let mut opts = OpenOptions::new();
        opts.create(true).write(true).truncate(true);
        #[cfg(unix)]
        opts.mode(0o600);
        let mut file = opts.open(&tmp_path)?;
        file.write_all(&payload)?;
        file.sync_all()?;
    }

    fs::rename(&tmp_path, &target_path)?;
    Ok(target_path)
}

pub fn remove_runtime_discovery(path: &Path) {
    let _ = fs::remove_file(path);
}

#[must_use]
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub async fn run_control_listener(
    listener: TcpListener,
    state: Arc<ProxyRuntimeState>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    loop {
        tokio::select! {
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                let Ok((stream, _peer)) = accepted else {
                    continue;
                };
                let _ = stream.set_nodelay(true);
                let state_clone = Arc::clone(&state);
                let mut conn_shutdown = shutdown_rx.clone();
                tokio::spawn(async move {
                    let io = TokioIo::new(stream);
                    let service = service_fn(move |req| {
                        let st = Arc::clone(&state_clone);
                        async move {
                            Ok::<_, std::convert::Infallible>(
                                handle_control_request(req, st).await,
                            )
                        }
                    });
                    let conn = http1::Builder::new().serve_connection(io, service);
                    tokio::pin!(conn);
                    tokio::select! {
                        _ = &mut conn => {}
                        _ = conn_shutdown.changed() => {
                            conn.as_mut().graceful_shutdown();
                            let _ = tokio::time::timeout(Duration::from_millis(250), conn).await;
                        }
                    }
                });
            }
        }
    }
}

async fn handle_control_request(
    req: Request<Incoming>,
    state: Arc<ProxyRuntimeState>,
) -> Response<Full<Bytes>> {
    // Reject cross-origin browser requests (DNS rebinding / CSRF defense)
    if req.headers().contains_key(header::ORIGIN) {
        return json_response(
            StatusCode::FORBIDDEN,
            &ErrorBody {
                error: "forbidden origin",
            },
        );
    }

    if !is_authorized(&req, &state.auth_token) {
        return json_response(
            StatusCode::UNAUTHORIZED,
            &ErrorBody {
                error: "unauthorized",
            },
        );
    }

    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let query = req.uri().query().unwrap_or("").to_string();

    match (method, path.as_str()) {
        (Method::GET, "/api/v1/health") => {
            let body = HealthResponse {
                status: "ok",
                version: &state.version,
            };
            json_response(StatusCode::OK, &body)
        }
        (Method::GET, "/api/v1/status") => {
            let body = StatusResponse {
                status: "ok",
                version: &state.version,
                proxy_ipv4: state.proxy_ipv4_addr.to_string(),
                proxy_ipv6: state.proxy_ipv6_addr.map(|a| a.to_string()),
                control_addr: state.control_addr.to_string(),
                flow_count: state.store.len(),
                capture_paused: state.capture_paused.load(Ordering::Relaxed),
            };
            json_response(StatusCode::OK, &body)
        }
        (Method::GET, "/api/v1/flows") => {
            let since_seq = parse_query_u64(&query, "since_seq").unwrap_or(0);
            let since_id = parse_query_u64(&query, "since_id").unwrap_or(0);
            let limit = parse_query_usize(&query, "limit")
                .unwrap_or(DEFAULT_FLOWS_LIMIT)
                .clamp(1, MAX_FLOWS_LIMIT);

            let page = state.store.list_flows(since_seq, since_id, limit);
            let body = FlowsListResponse {
                flows: page.flows,
                next_seq: page.next_seq,
                next_since_id: page.next_since_id,
                total: page.total,
            };
            json_response(StatusCode::OK, &body)
        }
        (Method::POST, "/api/v1/flows/query") => {
            let body_bytes = match read_limited_body(req.into_body()).await {
                Ok(b) => b,
                Err(err_resp) => return err_resp,
            };
            let filter: FlowFilterQuery = match serde_json::from_slice(&body_bytes) {
                Ok(q) => q,
                Err(err) => {
                    let msg = format!("invalid flow filter JSON: {err}");
                    return json_response(StatusCode::BAD_REQUEST, &ErrorBody { error: &msg });
                }
            };
            let pins = state.pins.list();
            let store = Arc::clone(&state.store);
            match tokio::task::spawn_blocking(move || store.query_flows(&filter, &pins)).await {
                Ok(Ok(result)) => json_response(StatusCode::OK, &result),
                Ok(Err(msg)) => json_response(StatusCode::BAD_REQUEST, &ErrorBody { error: &msg }),
                Err(err) => {
                    let msg = format!("flow query task failed: {err}");
                    json_response(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        &ErrorBody { error: &msg },
                    )
                }
            }
        }
        (Method::GET, "/api/v1/pins") => {
            let pinned_hosts = state.pins.list();
            json_response(StatusCode::OK, &PinsResponse { pinned_hosts })
        }
        (Method::POST, "/api/v1/pins/toggle") => {
            let body_bytes = match read_limited_body(req.into_body()).await {
                Ok(b) => b,
                Err(err_resp) => return err_resp,
            };
            let payload: PinToggleRequest = match serde_json::from_slice(&body_bytes) {
                Ok(p) => p,
                Err(err) => {
                    let msg = format!("invalid pin toggle JSON: {err}");
                    return json_response(StatusCode::BAD_REQUEST, &ErrorBody { error: &msg });
                }
            };
            match state.pins.toggle(&payload.host, payload.pinned) {
                Ok(pinned_hosts) => json_response(StatusCode::OK, &PinsResponse { pinned_hosts }),
                Err(msg) => json_response(StatusCode::BAD_REQUEST, &ErrorBody { error: msg }),
            }
        }
        (Method::GET, "/api/v1/system-proxy") => {
            let st = Arc::clone(&state);
            match tokio::task::spawn_blocking(move || st.system_proxy_status()).await {
                Ok(Ok(status)) => json_response(StatusCode::OK, &status),
                Ok(Err(msg)) => json_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &ErrorBody { error: &msg },
                ),
                Err(err) => {
                    let msg = format!("system-proxy status task failed: {err}");
                    json_response(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        &ErrorBody { error: &msg },
                    )
                }
            }
        }
        (Method::POST, "/api/v1/system-proxy") => {
            let body_bytes = match read_limited_body(req.into_body()).await {
                Ok(b) => b,
                Err(err_resp) => return err_resp,
            };
            let payload: SystemProxyToggleRequest = match serde_json::from_slice(&body_bytes) {
                Ok(p) => p,
                Err(err) => {
                    let msg = format!("invalid system-proxy JSON: {err}");
                    return json_response(StatusCode::BAD_REQUEST, &ErrorBody { error: &msg });
                }
            };
            let st = Arc::clone(&state);
            match tokio::task::spawn_blocking(move || st.set_system_proxy_enabled(payload.enabled))
                .await
            {
                Ok(Ok(status)) => json_response(StatusCode::OK, &status),
                Ok(Err(msg)) => json_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &ErrorBody { error: &msg },
                ),
                Err(err) => {
                    let msg = format!("system-proxy toggle task failed: {err}");
                    json_response(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        &ErrorBody { error: &msg },
                    )
                }
            }
        }
        (Method::POST, "/api/v1/flows/wait") => {
            let body_bytes = match read_limited_body(req.into_body()).await {
                Ok(b) => b,
                Err(err_resp) => return err_resp,
            };
            let wait_req: WaitForFlowRequest = match serde_json::from_slice(&body_bytes) {
                Ok(w) => w,
                Err(err) => {
                    let msg = format!("invalid wait_for_flow JSON: {err}");
                    return json_response(StatusCode::BAD_REQUEST, &ErrorBody { error: &msg });
                }
            };
            let result = mcp::wait_for_flow(&state, wait_req).await;
            json_response(StatusCode::OK, &result)
        }
        (Method::POST, "/api/v1/compose/send") => {
            let body_bytes = match read_limited_body(req.into_body()).await {
                Ok(b) => b,
                Err(err_resp) => return err_resp,
            };
            let spec: ComposeRequestSpec = match serde_json::from_slice(&body_bytes) {
                Ok(s) => s,
                Err(err) => {
                    let msg = format!("invalid compose request JSON: {err}");
                    return json_response(StatusCode::BAD_REQUEST, &ErrorBody { error: &msg });
                }
            };
            match compose::execute_composed_request(&state, spec).await {
                Ok(res) => json_response(StatusCode::OK, &res),
                Err(err) => json_response(
                    err.status_code(),
                    &ErrorBody {
                        error: err.message(),
                    },
                ),
            }
        }
        (Method::GET, "/api/v1/mcp/status") => {
            let status = state.mcp_metrics.snapshot(&state);
            json_response(StatusCode::OK, &status)
        }
        (Method::DELETE, "/api/v1/mcp/mocks") => {
            let (_removed, snap) = mcp::clear_agent_mocks_internal(&state);
            json_response(StatusCode::OK, &snap)
        }
        (Method::GET, "/api/v1/simulators") => {
            match tokio::task::spawn_blocking(os_sys::detect_simulators).await {
                Ok(status) => json_response(StatusCode::OK, &status),
                Err(err) => {
                    let msg = format!("simulator detection task failed: {err}");
                    json_response(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        &ErrorBody { error: &msg },
                    )
                }
            }
        }
        (Method::POST, "/api/v1/simulators/setup") => {
            let body_bytes = match read_limited_body(req.into_body()).await {
                Ok(b) => b,
                Err(err_resp) => return err_resp,
            };
            let payload: SimulatorSetupRequest = match serde_json::from_slice(&body_bytes) {
                Ok(p) => p,
                Err(err) => {
                    let msg = format!("invalid simulator setup JSON: {err}");
                    return json_response(StatusCode::BAD_REQUEST, &ErrorBody { error: &msg });
                }
            };
            match mcp::run_simulator_setup(&state, payload.platform).await {
                Ok((resp, false)) => json_response(StatusCode::OK, &resp),
                Ok((resp, true)) => {
                    let body = serde_json::json!({
                        "error": resp.message,
                        "platform": resp.platform,
                        "status": resp.status,
                        "message": resp.message,
                    });
                    json_response(StatusCode::BAD_REQUEST, &body)
                }
                Err(msg) => json_response(StatusCode::BAD_REQUEST, &ErrorBody { error: &msg }),
            }
        }
        (Method::POST, "/mcp") => {
            let body_bytes = match read_limited_body(req.into_body()).await {
                Ok(b) => b,
                Err(err_resp) => return err_resp,
            };
            match mcp::handle_mcp_raw_json(&state, &body_bytes).await {
                Some(val) => json_response(StatusCode::OK, &val),
                None => {
                    let mut resp = Response::new(Full::new(Bytes::new()));
                    *resp.status_mut() = StatusCode::ACCEPTED;
                    resp
                }
            }
        }
        (Method::POST, "/api/v1/flows/clear") => {
            state.store.clear();
            raw_json_response(StatusCode::OK, r#"{"cleared":true}"#)
        }
        (Method::POST, "/api/v1/flows/diff") => {
            let body_bytes = match read_limited_body(req.into_body()).await {
                Ok(b) => b,
                Err(err_resp) => return err_resp,
            };
            let payload: FlowDiffRequest = match serde_json::from_slice(&body_bytes) {
                Ok(p) => p,
                Err(err) => {
                    let msg = format!("invalid flow diff JSON: {err}");
                    return json_response(StatusCode::BAD_REQUEST, &ErrorBody { error: &msg });
                }
            };
            let store = Arc::clone(&state.store);
            match tokio::task::spawn_blocking(move || {
                let left = build_flow_diff_side(&store, payload.left_flow_id)?;
                let right = build_flow_diff_side(&store, payload.right_flow_id)?;
                Ok::<_, FlowStoreError>(compute_flow_diff(&left, &right))
            })
            .await
            {
                Ok(Ok(report)) => json_response(StatusCode::OK, &report),
                Ok(Err(FlowStoreError::NotFound(id))) => {
                    let msg = format!("flow {id} not found");
                    json_response(StatusCode::NOT_FOUND, &ErrorBody { error: &msg })
                }
                Ok(Err(err)) => {
                    let msg = format!("failed to diff flows: {err}");
                    json_response(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        &ErrorBody { error: &msg },
                    )
                }
                Err(err) => {
                    let msg = format!("flow diff task failed: {err}");
                    json_response(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        &ErrorBody { error: &msg },
                    )
                }
            }
        }
        (Method::GET, "/api/v1/scripts/logs") => {
            let logs = state.scripts.logs.snapshot();
            json_response(StatusCode::OK, &ScriptLogsResponse { logs })
        }
        (Method::DELETE, "/api/v1/scripts/logs") => {
            state.scripts.logs.clear();
            json_response(StatusCode::OK, &ScriptLogsResponse { logs: Vec::new() })
        }
        (Method::POST, "/api/v1/scripts/test") => {
            let body_bytes = match read_limited_body(req.into_body()).await {
                Ok(b) => b,
                Err(err_resp) => return err_resp,
            };
            let payload: ScriptTestRequest = match serde_json::from_slice(&body_bytes) {
                Ok(p) => p,
                Err(err) => {
                    let msg = format!("invalid script test JSON: {err}");
                    return json_response(StatusCode::BAD_REQUEST, &ErrorBody { error: &msg });
                }
            };
            let result = state.scripts.test_script(payload).await;
            json_response(StatusCode::OK, &result)
        }
        (Method::GET, "/api/v1/har/export") => {
            let flow_ids: Option<Vec<u64>> = parse_query_str(&query, "flow_ids").map(|raw| {
                raw.split(',')
                    .filter_map(|s| s.trim().parse::<u64>().ok())
                    .collect()
            });
            let store = Arc::clone(&state.store);
            match tokio::task::spawn_blocking(move || {
                flow_store::export_har_json(&store, flow_ids.as_deref())
            })
            .await
            {
                Ok(Ok(har_json)) => {
                    let mut resp = Response::new(Full::new(Bytes::from(har_json.into_bytes())));
                    *resp.status_mut() = StatusCode::OK;
                    resp.headers_mut().insert(
                        header::CONTENT_TYPE,
                        HeaderValue::from_static("application/json"),
                    );
                    resp
                }
                Ok(Err(msg)) => json_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &ErrorBody { error: &msg },
                ),
                Err(err) => {
                    let msg = format!("HAR export task failed: {err}");
                    json_response(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        &ErrorBody { error: &msg },
                    )
                }
            }
        }
        (Method::POST, "/api/v1/har/import") => {
            let body_bytes = match read_limited_body_with_cap(
                req.into_body(),
                MAX_HAR_IMPORT_BODY_BYTES,
            )
            .await
            {
                Ok(b) => b,
                Err(err_resp) => return err_resp,
            };
            let har_str = match String::from_utf8(body_bytes.to_vec()) {
                Ok(s) => s,
                Err(_) => {
                    return json_response(
                        StatusCode::BAD_REQUEST,
                        &ErrorBody {
                            error: "HAR payload must be valid UTF-8 JSON",
                        },
                    );
                }
            };
            let store = Arc::clone(&state.store);
            match tokio::task::spawn_blocking(move || flow_store::import_har_json(&store, &har_str))
                .await
            {
                Ok(Ok(imported_count)) => {
                    json_response(StatusCode::OK, &HarImportResponse { imported_count })
                }
                Ok(Err(msg)) => json_response(StatusCode::BAD_REQUEST, &ErrorBody { error: &msg }),
                Err(err) => {
                    let msg = format!("HAR import task failed: {err}");
                    json_response(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        &ErrorBody { error: &msg },
                    )
                }
            }
        }
        (Method::GET, "/api/v1/mobile/status") => {
            let status = state.mobile_status();
            json_response(StatusCode::OK, &status)
        }
        (Method::POST, "/api/v1/mobile/settings") => {
            let body_bytes = match read_limited_body(req.into_body()).await {
                Ok(b) => b,
                Err(err_resp) => return err_resp,
            };
            let payload: MobileSettingsRequest = match serde_json::from_slice(&body_bytes) {
                Ok(p) => p,
                Err(err) => {
                    let msg = format!("invalid mobile settings JSON: {err}");
                    return json_response(StatusCode::BAD_REQUEST, &ErrorBody { error: &msg });
                }
            };
            match state
                .set_mobile_allow_remote(payload.allow_remote_clients)
                .await
            {
                Ok(status) => json_response(StatusCode::OK, &status),
                Err(msg) => json_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &ErrorBody { error: &msg },
                ),
            }
        }
        (Method::GET, "/api/v1/env") => {
            let bundle = state.terminal_env_bundle();
            json_response(StatusCode::OK, &bundle)
        }
        (Method::POST, "/api/v1/capture/pause") => {
            state.capture_paused.store(true, Ordering::Relaxed);
            raw_json_response(StatusCode::OK, r#"{"capture_paused":true}"#)
        }
        (Method::POST, "/api/v1/capture/resume") => {
            state.capture_paused.store(false, Ordering::Relaxed);
            raw_json_response(StatusCode::OK, r#"{"capture_paused":false}"#)
        }
        (Method::POST, "/api/v1/shutdown") => {
            let shutdown_tx = state.shutdown_tx.clone();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(25)).await;
                let _ = shutdown_tx.send(true);
            });
            raw_json_response(StatusCode::OK, r#"{"shutting_down":true}"#)
        }
        (Method::GET, "/api/v1/cert") => {
            let status = state.cert_status();
            json_response(StatusCode::OK, &status)
        }
        (Method::GET, "/api/v1/cert/pem") => {
            let mut resp = Response::new(Full::new(Bytes::from(
                state.ca.cert_pem().as_bytes().to_vec(),
            )));
            *resp.status_mut() = StatusCode::OK;
            resp.headers_mut().insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/x-pem-file"),
            );
            resp
        }
        (Method::POST, "/api/v1/cert/install") => {
            let der_path = state.ca.cert_der_path().to_path_buf();
            let pem_path = state.ca.cert_pem_path().to_path_buf();
            let result = tokio::task::spawn_blocking(move || {
                os_sys::default_cert_store().install_user_ca(&der_path, &pem_path)
            })
            .await;

            match result {
                Ok(Ok(_)) => {
                    let ca = Arc::clone(&state.ca);
                    let _ = tokio::task::spawn_blocking(move || ca.refresh_trust_status()).await;
                    let status = state.cert_status();
                    json_response(StatusCode::OK, &status)
                }
                Ok(Err(err)) => {
                    let msg = format!("certificate install failed: {err}");
                    json_response(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        &ErrorBody { error: &msg },
                    )
                }
                Err(err) => {
                    let msg = format!("certificate install task failed: {err}");
                    json_response(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        &ErrorBody { error: &msg },
                    )
                }
            }
        }
        (Method::GET, "/api/v1/rules") => {
            let snap = state.rules.snapshot();
            json_response(StatusCode::OK, &snap)
        }
        (Method::POST, "/api/v1/rules/upsert") => {
            let body_bytes = match read_limited_body(req.into_body()).await {
                Ok(b) => b,
                Err(err_resp) => return err_resp,
            };
            let rule: RuleEntry = match serde_json::from_slice(&body_bytes) {
                Ok(r) => r,
                Err(err) => {
                    let msg = format!("invalid rule JSON: {err}");
                    return json_response(StatusCode::BAD_REQUEST, &ErrorBody { error: &msg });
                }
            };
            match state.try_upsert_rule(rule) {
                Ok(snap) => json_response(StatusCode::OK, &snap),
                Err(msg) => json_response(StatusCode::BAD_REQUEST, &ErrorBody { error: msg }),
            }
        }
        (Method::POST, "/api/v1/rules/ssl-settings") => {
            let body_bytes = match read_limited_body(req.into_body()).await {
                Ok(b) => b,
                Err(err_resp) => return err_resp,
            };
            let patch: SslSettingsPatch = match serde_json::from_slice(&body_bytes) {
                Ok(p) => p,
                Err(err) => {
                    let msg = format!("invalid ssl-settings JSON: {err}");
                    return json_response(StatusCode::BAD_REQUEST, &ErrorBody { error: &msg });
                }
            };
            let snap = state
                .rules
                .update_ssl_settings(patch.ssl_proxying_enabled, patch.honor_system_bypass);
            json_response(StatusCode::OK, &snap)
        }
        (Method::GET, "/api/v1/throttle") => {
            let profile = state.throttle_profile();
            json_response(StatusCode::OK, &profile)
        }
        (Method::POST, "/api/v1/throttle") => {
            let body_bytes = match read_limited_body(req.into_body()).await {
                Ok(b) => b,
                Err(err_resp) => return err_resp,
            };
            let profile: ThrottleProfile = match serde_json::from_slice(&body_bytes) {
                Ok(p) => p,
                Err(err) => {
                    let msg = format!("invalid throttle profile JSON: {err}");
                    return json_response(StatusCode::BAD_REQUEST, &ErrorBody { error: &msg });
                }
            };
            match state.set_throttle_profile(profile) {
                Ok(updated) => json_response(StatusCode::OK, &updated),
                Err(msg) => json_response(StatusCode::BAD_REQUEST, &ErrorBody { error: msg }),
            }
        }
        (Method::GET, "/api/v1/breakpoints") => {
            let snap = state.breakpoints.snapshot();
            json_response(StatusCode::OK, &snap)
        }
        (Method::POST, "/api/v1/breakpoints/settings") => {
            let body_bytes = match read_limited_body(req.into_body()).await {
                Ok(b) => b,
                Err(err_resp) => return err_resp,
            };
            let payload: UpdateBreakpointSettingsRequest = match serde_json::from_slice(&body_bytes)
            {
                Ok(p) => p,
                Err(err) => {
                    let msg = format!("invalid breakpoint settings JSON: {err}");
                    return json_response(StatusCode::BAD_REQUEST, &ErrorBody { error: &msg });
                }
            };
            let snap = state.breakpoints.update_settings(payload);
            json_response(StatusCode::OK, &snap)
        }
        (Method::POST, "/api/v1/breakpoints/resume-all") => {
            let body_bytes = match read_limited_body(req.into_body()).await {
                Ok(b) => b,
                Err(err_resp) => return err_resp,
            };
            let payload: ResumeAllBreakpointsRequest = if body_bytes.is_empty() {
                ResumeAllBreakpointsRequest {
                    action: "forward".to_string(),
                }
            } else {
                match serde_json::from_slice(&body_bytes) {
                    Ok(p) => p,
                    Err(err) => {
                        let msg = format!("invalid resume-all JSON: {err}");
                        return json_response(StatusCode::BAD_REQUEST, &ErrorBody { error: &msg });
                    }
                }
            };
            match state.breakpoints.resume_all(&payload.action) {
                Ok(snap) => json_response(StatusCode::OK, &snap),
                Err(msg) => json_response(StatusCode::BAD_REQUEST, &ErrorBody { error: msg }),
            }
        }
        (Method::POST, other) => {
            if let Some(rest) = other.strip_prefix("/api/v1/breakpoints/")
                && let Some(raw_id) = rest.strip_suffix("/resolve")
                && !raw_id.is_empty()
                && !raw_id.contains('/')
            {
                let id = percent_decode(raw_id);
                let body_bytes = match read_limited_body(req.into_body()).await {
                    Ok(b) => b,
                    Err(err_resp) => return err_resp,
                };
                let resolution: BreakpointResolution = match serde_json::from_slice(&body_bytes) {
                    Ok(r) => r,
                    Err(err) => {
                        let msg = format!("invalid breakpoint resolution JSON: {err}");
                        return json_response(StatusCode::BAD_REQUEST, &ErrorBody { error: &msg });
                    }
                };
                return match state.breakpoints.resolve(&id, resolution) {
                    Ok(snap) => json_response(StatusCode::OK, &snap),
                    Err(BreakpointResolveError::NotFound) => json_response(
                        StatusCode::NOT_FOUND,
                        &ErrorBody {
                            error: "breakpoint not found or already resolved",
                        },
                    ),
                    Err(BreakpointResolveError::InvalidResolution(msg)) => {
                        json_response(StatusCode::BAD_REQUEST, &ErrorBody { error: &msg })
                    }
                };
            }
            json_response(StatusCode::NOT_FOUND, &ErrorBody { error: "not found" })
        }
        (Method::DELETE, other) => {
            if let Some(raw_id) = other.strip_prefix("/api/v1/rules/")
                && !raw_id.is_empty()
                && !raw_id.contains('/')
            {
                let id = percent_decode(raw_id);
                let snap = state.rules.delete_rule(&id);
                return json_response(StatusCode::OK, &snap);
            }
            json_response(StatusCode::NOT_FOUND, &ErrorBody { error: "not found" })
        }
        (Method::GET, other) => {
            if let Some(rest) = other.strip_prefix("/api/v1/flows/") {
                if let Some(id_str) = rest.strip_suffix("/body") {
                    return handle_flow_body(id_str, &query, &state);
                }
                if let Some(id_str) = rest.strip_suffix("/frames") {
                    return handle_flow_frames(id_str, &query, &state);
                }
                if let Some(id_str) = rest.strip_suffix("/codegen") {
                    return handle_flow_codegen(id_str, &query, &state);
                }
                if !rest.contains('/') {
                    return handle_flow_detail(rest, &state);
                }
            }
            json_response(StatusCode::NOT_FOUND, &ErrorBody { error: "not found" })
        }
        _ => json_response(StatusCode::NOT_FOUND, &ErrorBody { error: "not found" }),
    }
}

async fn read_limited_body(body: Incoming) -> Result<Bytes, Response<Full<Bytes>>> {
    read_limited_body_with_cap(body, MAX_CONTROL_BODY_BYTES).await
}

async fn read_limited_body_with_cap(
    body: Incoming,
    cap: usize,
) -> Result<Bytes, Response<Full<Bytes>>> {
    let limited = Limited::new(body, cap);
    match limited.collect().await {
        Ok(collected) => Ok(collected.to_bytes()),
        Err(_) => Err(json_response(
            StatusCode::BAD_REQUEST,
            &ErrorBody {
                error: "failed to read request body or body exceeds size limit",
            },
        )),
    }
}

pub(crate) fn build_request_snapshot(
    store: &FlowStore,
    id: u64,
) -> Result<RequestSnapshot, FlowStoreError> {
    let detail = store.get_detail(id)?;
    let url = format_flow_display_url(
        detail.summary.kind,
        &detail.summary.scheme,
        &detail.summary.host,
        detail.summary.port,
        &detail.summary.path,
    );
    let body_utf8 = match store.read_body_bytes_decoded(id, BodyPart::Request, true) {
        Ok(bytes) if !bytes.is_empty() => String::from_utf8(bytes).ok(),
        _ => detail.request_body.preview_utf8,
    };
    Ok(RequestSnapshot {
        method: detail.summary.method,
        url,
        headers: detail.request_headers,
        body_utf8,
    })
}

pub(crate) fn build_flow_diff_side(
    store: &FlowStore,
    id: u64,
) -> Result<FlowDiffSide, FlowStoreError> {
    let detail = store.get_detail(id)?;
    let url = format_flow_display_url(
        detail.summary.kind,
        &detail.summary.scheme,
        &detail.summary.host,
        detail.summary.port,
        &detail.summary.path,
    );
    let request_body_utf8 = match store.read_body_bytes_decoded(id, BodyPart::Request, true) {
        Ok(bytes) if !bytes.is_empty() => String::from_utf8(bytes).ok(),
        _ => detail.request_body.preview_utf8,
    };
    let response_body_utf8 = match store.read_body_bytes_decoded(id, BodyPart::Response, true) {
        Ok(bytes) if !bytes.is_empty() => String::from_utf8(bytes).ok(),
        _ => detail.response_body.preview_utf8,
    };
    Ok(FlowDiffSide {
        flow_id: detail.summary.id,
        method: detail.summary.method,
        url,
        status_code: detail.summary.status_code,
        duration_ms: detail.summary.duration_ms,
        request_headers: detail.request_headers,
        response_headers: detail.response_headers,
        request_body_utf8,
        response_body_utf8,
    })
}

fn handle_flow_codegen(
    id_str: &str,
    query: &str,
    state: &ProxyRuntimeState,
) -> Response<Full<Bytes>> {
    let Ok(id) = id_str.parse::<u64>() else {
        return json_response(
            StatusCode::BAD_REQUEST,
            &ErrorBody {
                error: "invalid flow id",
            },
        );
    };
    let target = match parse_query_str(query, "target") {
        None => CodegenTarget::CurlPosix,
        Some(raw) => {
            let decoded = percent_decode(raw);
            match serde_json::from_value::<CodegenTarget>(serde_json::Value::String(decoded)) {
                Ok(t) => t,
                Err(_) => {
                    return json_response(
                        StatusCode::BAD_REQUEST,
                        &ErrorBody {
                            error: "invalid codegen target",
                        },
                    );
                }
            }
        }
    };
    match build_request_snapshot(&state.store, id) {
        Ok(snapshot) => {
            let code = generate_request_code(target, &snapshot);
            json_response(
                StatusCode::OK,
                &CodegenResponse {
                    flow_id: id,
                    target,
                    code,
                },
            )
        }
        Err(FlowStoreError::NotFound(_)) => json_response(
            StatusCode::NOT_FOUND,
            &ErrorBody {
                error: "flow not found",
            },
        ),
        Err(_) => json_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            &ErrorBody {
                error: "failed to read flow for codegen",
            },
        ),
    }
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn handle_flow_frames(
    id_str: &str,
    query: &str,
    state: &ProxyRuntimeState,
) -> Response<Full<Bytes>> {
    let Ok(id) = id_str.parse::<u64>() else {
        return json_response(
            StatusCode::BAD_REQUEST,
            &ErrorBody {
                error: "invalid flow id",
            },
        );
    };
    let since_seq = parse_query_u64(query, "since_seq")
        .and_then(|v| u32::try_from(v).ok())
        .unwrap_or(0);
    let limit = parse_query_usize(query, "limit")
        .unwrap_or(DEFAULT_FLOWS_LIMIT)
        .clamp(1, flow_store::MAX_FRAMES_PER_FLOW);

    match state.store.get_stream_frames(id, since_seq, limit) {
        Some(resp) => json_response(StatusCode::OK, &resp),
        None => json_response(
            StatusCode::NOT_FOUND,
            &ErrorBody {
                error: "flow not found",
            },
        ),
    }
}

fn handle_flow_detail(id_str: &str, state: &ProxyRuntimeState) -> Response<Full<Bytes>> {
    let Ok(id) = id_str.parse::<u64>() else {
        return json_response(
            StatusCode::BAD_REQUEST,
            &ErrorBody {
                error: "invalid flow id",
            },
        );
    };
    match state.store.get_detail(id) {
        Ok(detail) => json_response(StatusCode::OK, &detail),
        Err(FlowStoreError::NotFound(_)) => json_response(
            StatusCode::NOT_FOUND,
            &ErrorBody {
                error: "flow not found",
            },
        ),
        Err(_) => json_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            &ErrorBody {
                error: "failed to read flow detail",
            },
        ),
    }
}

fn handle_flow_body(id_str: &str, query: &str, state: &ProxyRuntimeState) -> Response<Full<Bytes>> {
    let Ok(id) = id_str.parse::<u64>() else {
        return json_response(
            StatusCode::BAD_REQUEST,
            &ErrorBody {
                error: "invalid flow id",
            },
        );
    };
    let part = match parse_query_str(query, "part") {
        Some("request") => BodyPart::Request,
        Some("response") | None => BodyPart::Response,
        Some(_) => {
            return json_response(
                StatusCode::BAD_REQUEST,
                &ErrorBody {
                    error: "invalid part parameter; expected request or response",
                },
            );
        }
    };

    let decoded = match parse_query_str(query, "decoded") {
        Some("true") | Some("1") => true,
        Some("false") | Some("0") | None => false,
        Some(_) => {
            return json_response(
                StatusCode::BAD_REQUEST,
                &ErrorBody {
                    error: "invalid decoded parameter; expected true or false",
                },
            );
        }
    };

    match state.store.read_body_bytes_decoded(id, part, decoded) {
        Ok(bytes) => {
            let mut resp = Response::new(Full::new(Bytes::from(bytes)));
            *resp.status_mut() = StatusCode::OK;
            resp.headers_mut().insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/octet-stream"),
            );
            resp
        }
        Err(FlowStoreError::NotFound(_)) => json_response(
            StatusCode::NOT_FOUND,
            &ErrorBody {
                error: "flow not found",
            },
        ),
        Err(FlowStoreError::Decode(msg)) => {
            json_response(StatusCode::UNPROCESSABLE_ENTITY, &ErrorBody { error: &msg })
        }
        Err(_) => json_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            &ErrorBody {
                error: "failed to read body bytes",
            },
        ),
    }
}

fn is_authorized(req: &Request<Incoming>, expected_token: &str) -> bool {
    let Some(header_val) = req.headers().get(header::AUTHORIZATION) else {
        return false;
    };
    let Ok(header_str) = header_val.to_str() else {
        return false;
    };
    let Some(provided) = header_str.strip_prefix("Bearer ") else {
        return false;
    };
    constant_time_eq(provided.as_bytes(), expected_token.as_bytes())
}

fn parse_query_str<'a>(query: &'a str, key: &str) -> Option<&'a str> {
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && k == key
        {
            return Some(v);
        }
    }
    None
}

fn parse_query_u64(query: &str, key: &str) -> Option<u64> {
    parse_query_str(query, key)?.parse::<u64>().ok()
}

fn parse_query_usize(query: &str, key: &str) -> Option<usize> {
    parse_query_str(query, key)?.parse::<usize>().ok()
}

fn json_response<T: Serialize>(status: StatusCode, value: &T) -> Response<Full<Bytes>> {
    match serde_json::to_vec(value) {
        Ok(bytes) => {
            let mut resp = Response::new(Full::new(Bytes::from(bytes)));
            *resp.status_mut() = status;
            resp.headers_mut().insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            );
            resp
        }
        Err(_) => raw_json_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            r#"{"error":"serialization failure"}"#,
        ),
    }
}

fn raw_json_response(status: StatusCode, body: &'static str) -> Response<Full<Bytes>> {
    let mut resp = Response::new(Full::new(Bytes::from_static(body.as_bytes())));
    *resp.status_mut() = status;
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    resp
}

pub async fn bind_control_listener(port: u16) -> std::io::Result<(TcpListener, SocketAddr)> {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let listener = TcpListener::bind(addr).await?;
    let local = listener.local_addr()?;
    Ok((listener, local))
}
