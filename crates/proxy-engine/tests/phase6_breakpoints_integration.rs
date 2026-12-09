use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use bytes::Bytes;
use flate2::Compression;
use flate2::write::GzEncoder;
use http::{HeaderMap, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::client::conn::http1 as client_h1;
use hyper::server::conn::http1 as server_h1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use proxy_domain::{
    BreakpointPhase, BreakpointResolution, BreakpointTimeoutBehavior, BreakpointsSnapshot,
    ComposeCookiePair, ComposeKeyValue, FlowDetail, FlowState, MatchSpec, RuleAction, RuleEntry,
    RuleSource, UpdateBreakpointSettingsRequest,
};
use proxy_engine::{ProxyServer, ProxyServerConfig};
use rcgen::{CertificateParams, KeyPair, SanType};
use rustls::RootCertStore;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};

static TEST_COUNTER: AtomicU64 = AtomicU64::new(1);

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(label: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("netpane-p6-{label}-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path)?;
        Ok(Self { path })
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn build_client_tls_config(
    ca_der: CertificateDer<'static>,
) -> Result<Arc<rustls::ClientConfig>, Box<dyn std::error::Error>> {
    proxy_engine::tls::ensure_crypto_provider();
    let mut roots = RootCertStore::empty();
    roots.add(ca_der)?;
    let mut cfg = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(cfg))
}

fn generate_self_signed_tls_server_config(
    dns_names: &[&str],
) -> Result<Arc<rustls::ServerConfig>, Box<dyn std::error::Error>> {
    proxy_engine::tls::ensure_crypto_provider();
    let mut params = CertificateParams::new(Vec::new())?;
    for &name in dns_names {
        params
            .subject_alt_names
            .push(SanType::DnsName(name.try_into()?));
    }
    params
        .subject_alt_names
        .push(SanType::IpAddress("127.0.0.1".parse()?));
    let key_pair = KeyPair::generate()?;
    let cert = params.self_signed(&key_pair)?;
    let cert_der = CertificateDer::from(cert.der().to_vec());
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pair.serialize_der()));
    let mut cfg = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)?;
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(cfg))
}

async fn connect_200(
    proxy_addr: &str,
    authority: &str,
) -> Result<TcpStream, Box<dyn std::error::Error + Send + Sync>> {
    let mut tcp = TcpStream::connect(proxy_addr).await?;
    let req = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n");
    tcp.write_all(req.as_bytes()).await?;
    tcp.flush().await?;

    let mut buf = Vec::with_capacity(256);
    let mut byte = [0u8; 1];
    loop {
        let n = tcp.read(&mut byte).await?;
        if n == 0 {
            break;
        }
        buf.push(byte[0]);
        if buf.len() >= 4 && &buf[buf.len() - 4..] == b"\r\n\r\n" {
            break;
        }
    }
    let head = String::from_utf8_lossy(&buf);
    if !head.starts_with("HTTP/1.1 200") {
        return Err(format!("CONNECT {authority} failed: {head}").into());
    }
    Ok(tcp)
}

async fn send_https_via_proxy(
    proxy_addr: &str,
    ca_der: CertificateDer<'static>,
    authority: &str,
    sni_name: &str,
    req: Request<Full<Bytes>>,
) -> Result<(StatusCode, HeaderMap, Vec<u8>), Box<dyn std::error::Error + Send + Sync>> {
    let tcp = connect_200(proxy_addr, authority).await?;
    let tls_cfg = build_client_tls_config(ca_der).map_err(|e| e.to_string())?;
    let connector = TlsConnector::from(tls_cfg);
    let server_name = ServerName::try_from(sni_name.to_string())?;
    let tls = connector.connect(server_name, tcp).await?;

    let (mut sender, conn) = client_h1::Builder::new()
        .handshake(TokioIo::new(tls))
        .await?;
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let resp = sender.send_request(req).await?;
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = resp.into_body().collect().await?.to_bytes().to_vec();
    Ok((status, headers, bytes))
}

async fn send_http_via_proxy(
    proxy_addr: &str,
    req: Request<Full<Bytes>>,
) -> Result<(StatusCode, HeaderMap, Vec<u8>), Box<dyn std::error::Error + Send + Sync>> {
    let tcp = TcpStream::connect(proxy_addr).await?;
    let (mut sender, conn) = client_h1::Builder::new()
        .handshake(TokioIo::new(tcp))
        .await?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let resp = sender.send_request(req).await?;
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = resp.into_body().collect().await?.to_bytes().to_vec();
    Ok((status, headers, bytes))
}

async fn control_request(
    control_addr: &str,
    token: &str,
    method: &str,
    path: &str,
    body: Option<Vec<u8>>,
) -> Result<(StatusCode, Vec<u8>), Box<dyn std::error::Error>> {
    let stream = TcpStream::connect(control_addr).await?;
    let (mut sender, conn) = client_h1::Builder::new()
        .handshake(TokioIo::new(stream))
        .await?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let mut builder = Request::builder()
        .method(method)
        .uri(path)
        .header(header::HOST, control_addr)
        .header(header::AUTHORIZATION, format!("Bearer {token}"));
    if body.is_some() {
        builder = builder.header(header::CONTENT_TYPE, "application/json");
    }
    let req = builder.body(Full::new(Bytes::from(body.unwrap_or_default())))?;
    let resp = sender.send_request(req).await?;
    let status = resp.status();
    let bytes = resp.into_body().collect().await?.to_bytes().to_vec();
    Ok((status, bytes))
}

async fn mcp_call_http(
    control_addr: &str,
    token: &str,
    rpc_body: Value,
) -> Result<(StatusCode, Option<Value>), Box<dyn std::error::Error>> {
    let payload = serde_json::to_vec(&rpc_body)?;
    let (status, bytes) =
        control_request(control_addr, token, "POST", "/mcp", Some(payload)).await?;
    if bytes.is_empty() {
        return Ok((status, None));
    }
    let parsed: Value = serde_json::from_slice(&bytes)?;
    Ok((status, Some(parsed)))
}

fn parse_mcp_tool_text(rpc_resp: &Value) -> Result<(bool, Value), Box<dyn std::error::Error>> {
    let result = rpc_resp
        .get("result")
        .ok_or_else(|| format!("missing result in MCP response: {rpc_resp}"))?;
    let is_error = result
        .get("isError")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let text = result
        .get("content")
        .and_then(Value::as_array)
        .and_then(|arr| arr.first())
        .and_then(|item| item.get("text"))
        .and_then(Value::as_str)
        .ok_or_else(|| format!("missing text content in MCP tool result: {rpc_resp}"))?;
    let parsed: Value = serde_json::from_str(text)?;
    Ok((is_error, parsed))
}

async fn wait_for_paused_count(
    control_addr: &str,
    token: &str,
    expected: usize,
    timeout: Duration,
) -> Result<BreakpointsSnapshot, Box<dyn std::error::Error>> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let (st, bytes) =
            control_request(control_addr, token, "GET", "/api/v1/breakpoints", None).await?;
        assert_eq!(st, StatusCode::OK);
        let snap: BreakpointsSnapshot = serde_json::from_slice(&bytes)?;
        if snap.paused.len() == expected {
            return Ok(snap);
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(format!(
                "timed out waiting for {expected} paused breakpoints; last count={}",
                snap.paused.len()
            )
            .into());
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
}

async fn start_gzip_https_echo_upstream(
    dns_name: &str,
) -> Result<(u16, tokio::task::JoinHandle<()>), Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let server_cfg = generate_self_signed_tls_server_config(&[dns_name])?;
    let acceptor = TlsAcceptor::from(server_cfg);

    let handle = tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let acc = acceptor.clone();
            tokio::spawn(async move {
                let Ok(tls) = acc.accept(tcp).await else {
                    return;
                };
                let service = service_fn(|req: Request<Incoming>| async move {
                    let method = req.method().as_str().to_string();
                    let path = req
                        .uri()
                        .path_and_query()
                        .map_or_else(|| "/".to_string(), |pq| pq.as_str().to_string());
                    let x_mutated = req
                        .headers()
                        .get("x-mutated")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_string();
                    let cookie = req
                        .headers()
                        .get(header::COOKIE)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_string();
                    let body_bytes = req
                        .into_body()
                        .collect()
                        .await
                        .map(|c| c.to_bytes())
                        .unwrap_or_default();
                    let body_str = String::from_utf8_lossy(&body_bytes).into_owned();

                    let payload = json!({
                        "upstream_received": true,
                        "method": method,
                        "path": path,
                        "x_mutated": x_mutated,
                        "cookie": cookie,
                        "body": body_str,
                    });
                    let json_bytes = serde_json::to_vec(&payload).unwrap_or_default();
                    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
                    let _ = gz.write_all(&json_bytes);
                    let compressed = gz.finish().unwrap_or_default();

                    let mut resp = Response::new(Full::new(Bytes::from(compressed)));
                    *resp.status_mut() = StatusCode::OK;
                    resp.headers_mut().insert(
                        header::CONTENT_TYPE,
                        http::HeaderValue::from_static("application/json"),
                    );
                    resp.headers_mut().insert(
                        header::CONTENT_ENCODING,
                        http::HeaderValue::from_static("gzip"),
                    );
                    Ok::<_, std::convert::Infallible>(resp)
                });
                let _ = server_h1::Builder::new()
                    .serve_connection(TokioIo::new(tls), service)
                    .await;
            });
        }
    });

    Ok((port, handle))
}

async fn start_plain_http_echo_upstream()
-> Result<(u16, tokio::task::JoinHandle<()>), Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();

    let handle = tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let service = service_fn(|req: Request<Incoming>| async move {
                    let path = req
                        .uri()
                        .path_and_query()
                        .map_or_else(|| "/".to_string(), |pq| pq.as_str().to_string());
                    let body = format!(r#"{{"ok":true,"path":"{path}"}}"#);
                    let mut resp = Response::new(Full::new(Bytes::from(body)));
                    *resp.status_mut() = StatusCode::OK;
                    resp.headers_mut().insert(
                        header::CONTENT_TYPE,
                        http::HeaderValue::from_static("application/json"),
                    );
                    Ok::<_, std::convert::Infallible>(resp)
                });
                let _ = server_h1::Builder::new()
                    .serve_connection(TokioIo::new(tcp), service)
                    .await;
            });
        }
    });

    Ok((port, handle))
}

#[tokio::test]
async fn https_post_request_and_gzipped_response_mid_flight_mutation()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = TempDirGuard::new("https-gzip-mutate")?;
    let (upstream_port, upstream_handle) = start_gzip_https_echo_upstream("api.bp.test").await?;

    // Note: NO explicit SslInclude rule! The explicit non-"*" Breakpoint host_glob must
    // trigger auto-SSL-MITM automatically, and DnsSpoof routes api.bp.test -> 127.0.0.1.
    let server = ProxyServer::start(ProxyServerConfig {
        listen_port: 0,
        bind_ipv6_loopback: false,
        control_port: 0,
        runtime_dir: Some(tmp.path.clone()),
        ca_dir: Some(tmp.path.join("ca")),
        ssl_proxying_enabled: true,
        honor_system_bypass: true,
        insecure_upstream: true,
        initial_rules: vec![
            RuleEntry {
                id: "dns-api-bp".to_string(),
                name: "DNS Spoof api.bp.test".to_string(),
                enabled: true,
                source: RuleSource::User,
                priority: 100,
                match_spec: MatchSpec {
                    host_glob: Some("api.bp.test".to_string()),
                    path_glob: None,
                    method: None,
                },
                action: RuleAction::DnsSpoof {
                    target_ip: "127.0.0.1".to_string(),
                },
            },
            RuleEntry {
                id: "bp-orders".to_string(),
                name: "Breakpoint POST /v1/*".to_string(),
                enabled: true,
                source: RuleSource::User,
                priority: 200,
                match_spec: MatchSpec {
                    host_glob: Some("api.bp.test".to_string()),
                    path_glob: Some("/v1/*".to_string()),
                    method: Some("POST".to_string()),
                },
                action: RuleAction::Breakpoint {
                    intercept_request: true,
                    intercept_response: true,
                },
            },
        ],
        ..ProxyServerConfig::default()
    })
    .await?;

    let proxy_addr = server.discovery().proxy_ipv4.clone();
    let control_addr = server.discovery().control_addr.clone();
    let token = server.discovery().auth_token.clone();
    let ca_der = CertificateDer::from(fs::read(server.ca().cert_der_path())?);
    let mut flow_rx = server.subscribe_flows();

    // Validation check: Breakpoint with both false must be rejected with 400 Bad Request
    let invalid_rule = RuleEntry {
        id: "bp-invalid".to_string(),
        name: "Invalid BP".to_string(),
        enabled: true,
        source: RuleSource::User,
        priority: 10,
        match_spec: MatchSpec {
            host_glob: Some("api.bp.test".to_string()),
            path_glob: None,
            method: None,
        },
        action: RuleAction::Breakpoint {
            intercept_request: false,
            intercept_response: false,
        },
    };
    let (bad_st, _) = control_request(
        &control_addr,
        &token,
        "POST",
        "/api/v1/rules/upsert",
        Some(serde_json::to_vec(&invalid_rule)?),
    )
    .await?;
    assert_eq!(bad_st, StatusCode::BAD_REQUEST);

    // Spawn live HTTPS POST through proxy
    let authority = format!("api.bp.test:{upstream_port}");
    let req = Request::builder()
        .method("POST")
        .uri("/v1/orders")
        .header(header::HOST, &authority)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::COOKIE, "old=0")
        .body(Full::new(Bytes::from_static(br#"{"item":"original"}"#)))?;

    let client_task = tokio::spawn(async move {
        send_https_via_proxy(&proxy_addr, ca_der, &authority, "api.bp.test", req).await
    });

    // 1. Wait for Request-phase breakpoint
    let snap_req = wait_for_paused_count(&control_addr, &token, 1, Duration::from_secs(5)).await?;
    let req_bp = &snap_req.paused[0];
    assert_eq!(req_bp.phase, BreakpointPhase::Request);
    assert_eq!(req_bp.rule_id, "bp-orders");
    assert_eq!(req_bp.method, "POST");
    assert_eq!(
        req_bp.request_body_utf8.as_deref(),
        Some(r#"{"item":"original"}"#)
    );
    let flow_id = req_bp.flow_id;
    assert!(flow_id > 0);

    // Confirm FlowStore state is Paused and event_tx emitted a Paused summary
    assert_eq!(
        server.store().get_summary(flow_id)?.state,
        FlowState::Paused
    );
    let mut saw_paused_event = false;
    while let Ok(ev) = flow_rx.try_recv() {
        if ev.id == flow_id && ev.state == FlowState::Paused {
            saw_paused_event = true;
        }
    }
    assert!(
        saw_paused_event,
        "expected FlowState::Paused event on event_tx"
    );

    // Verify MCP list_paused_breakpoints returns the same paused item
    let (mcp_st, mcp_list_val) = mcp_call_http(
        &control_addr,
        &token,
        json!({
            "jsonrpc": "2.0",
            "id": 101,
            "method": "tools/call",
            "params": {
                "name": "list_paused_breakpoints",
                "arguments": {}
            }
        }),
    )
    .await?;
    assert_eq!(mcp_st, StatusCode::OK);
    let (is_err, list_json) =
        parse_mcp_tool_text(mcp_list_val.as_ref().ok_or("missing mcp list resp")?)?;
    assert!(!is_err);
    let mcp_snap: BreakpointsSnapshot = serde_json::from_value(list_json)?;
    assert_eq!(mcp_snap.paused.len(), 1);
    assert_eq!(mcp_snap.paused[0].breakpoint_id, req_bp.breakpoint_id);

    // Resolve Request-phase breakpoint with mutated JSON body + custom header + cookie
    let req_resolution = BreakpointResolution::Modify {
        method: None,
        url: None,
        headers: Some(vec![
            ComposeKeyValue {
                key: "Content-Type".to_string(),
                value: "application/json".to_string(),
                enabled: true,
            },
            ComposeKeyValue {
                key: "X-Mutated".to_string(),
                value: "yes-from-bp".to_string(),
                enabled: true,
            },
        ]),
        cookies: Some(vec![ComposeCookiePair {
            name: "session".to_string(),
            value: "xyz123".to_string(),
            enabled: true,
        }]),
        status_code: None,
        body_text: Some(r#"{"item":"mutated","qty":2}"#.to_string()),
        body_base64: None,
    };
    let resolve_path = format!("/api/v1/breakpoints/{}/resolve", req_bp.breakpoint_id);
    let (res_st, _) = control_request(
        &control_addr,
        &token,
        "POST",
        &resolve_path,
        Some(serde_json::to_vec(&req_resolution)?),
    )
    .await?;
    assert_eq!(res_st, StatusCode::OK);

    // Resolving an already-resolved breakpoint returns 404
    let (dup_st, _) = control_request(
        &control_addr,
        &token,
        "POST",
        &resolve_path,
        Some(serde_json::to_vec(&BreakpointResolution::Forward)?),
    )
    .await?;
    assert_eq!(dup_st, StatusCode::NOT_FOUND);

    // 2. Wait for Response-phase breakpoint (upstream sent gzipped 200 JSON)
    let snap_res = loop {
        let snap = wait_for_paused_count(&control_addr, &token, 1, Duration::from_secs(5)).await?;
        if snap.paused[0].phase == BreakpointPhase::Response {
            break snap;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    };
    let res_bp = &snap_res.paused[0];
    assert_eq!(res_bp.flow_id, flow_id);
    assert_eq!(res_bp.status_code, Some(200));
    assert!(
        res_bp
            .response_headers
            .iter()
            .any(|(k, v)| k.eq_ignore_ascii_case("content-encoding") && v.contains("gzip"))
    );

    // Verify response_body_utf8 was lazily decompressed from gzip AND upstream saw mutated request!
    let decoded_upstream_str = res_bp
        .response_body_utf8
        .as_deref()
        .ok_or("expected auto-decompressed response_body_utf8")?;
    let upstream_echo: Value = serde_json::from_str(decoded_upstream_str)?;
    assert_eq!(upstream_echo["upstream_received"], true);
    assert_eq!(upstream_echo["x_mutated"], "yes-from-bp");
    assert_eq!(upstream_echo["cookie"], "session=xyz123");
    assert_eq!(upstream_echo["body"], r#"{"item":"mutated","qty":2}"#);

    // Resolve Response-phase breakpoint via MCP `resolve_breakpoint`: 200 -> 418 + mutated JSON body
    let (mcp_res_st, mcp_res_val) = mcp_call_http(
        &control_addr,
        &token,
        json!({
            "jsonrpc": "2.0",
            "id": 102,
            "method": "tools/call",
            "params": {
                "name": "resolve_breakpoint",
                "arguments": {
                    "breakpoint_id": res_bp.breakpoint_id,
                    "resolution": {
                        "action": "modify",
                        "status_code": 418,
                        "body_text": "{\"intercepted\":true}"
                    }
                }
            }
        }),
    )
    .await?;
    assert_eq!(mcp_res_st, StatusCode::OK);
    let (res_is_err, res_snap_val) =
        parse_mcp_tool_text(mcp_res_val.as_ref().ok_or("missing mcp resolve resp")?)?;
    assert!(!res_is_err);
    let after_res_snap: BreakpointsSnapshot = serde_json::from_value(res_snap_val)?;
    assert!(after_res_snap.paused.is_empty());

    // 3. Verify HTTPS client received clean 418 JSON without Content-Encoding mismatch!
    let (client_status, client_headers, client_body) = client_task
        .await?
        .map_err(|e| format!("client https failed: {e}"))?;
    assert_eq!(client_status, StatusCode::IM_A_TEAPOT);
    assert!(
        client_headers.get(header::CONTENT_ENCODING).is_none(),
        "Content-Encoding must be stripped when response body is mutated"
    );
    assert_eq!(
        client_headers
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok()),
        Some("20")
    );
    assert_eq!(client_body, br#"{"intercepted":true}"#);

    // 4. Verify FlowStore reflects final mutated request and 418 mutated response!
    let detail_path = format!("/api/v1/flows/{flow_id}");
    let (det_st, det_bytes) =
        control_request(&control_addr, &token, "GET", &detail_path, None).await?;
    assert_eq!(det_st, StatusCode::OK);
    let detail: FlowDetail = serde_json::from_slice(&det_bytes)?;
    assert_eq!(detail.summary.state, FlowState::Completed);
    assert_eq!(detail.summary.status_code, Some(418));
    assert_eq!(
        detail.request_body.preview_utf8.as_deref(),
        Some(r#"{"item":"mutated","qty":2}"#)
    );
    assert_eq!(
        detail.response_body.preview_utf8.as_deref(),
        Some(r#"{"intercepted":true}"#)
    );
    assert!(detail.response_body.content_encoding.is_none());

    upstream_handle.abort();
    server.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn timeout_forward_abort504_disconnect_cleanup_resume_all_and_508_self_loop()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = TempDirGuard::new("timeout-cleanup-loop")?;
    let (upstream_port, upstream_handle) = start_plain_http_echo_upstream().await?;

    let mock_file = tmp.path.join("local.json");
    fs::write(&mock_file, br#"{"source":"map_local"}"#)?;

    let server = ProxyServer::start(ProxyServerConfig {
        listen_port: 0,
        bind_ipv6_loopback: false,
        control_port: 0,
        runtime_dir: Some(tmp.path.clone()),
        ca_dir: Some(tmp.path.join("ca")),
        ssl_proxying_enabled: true,
        honor_system_bypass: true,
        initial_rules: vec![
            RuleEntry {
                id: "bp-http".to_string(),
                name: "Breakpoint 127.0.0.1".to_string(),
                enabled: true,
                source: RuleSource::User,
                priority: 100,
                match_spec: MatchSpec {
                    host_glob: Some("127.0.0.1".to_string()),
                    path_glob: Some("/bp/*".to_string()),
                    method: None,
                },
                action: RuleAction::Breakpoint {
                    intercept_request: true,
                    intercept_response: false,
                },
            },
            RuleEntry {
                id: "ml-local".to_string(),
                name: "Map Local".to_string(),
                enabled: true,
                source: RuleSource::User,
                priority: 120,
                match_spec: MatchSpec {
                    host_glob: Some("mock.bp.test".to_string()),
                    path_glob: Some("/mock".to_string()),
                    method: None,
                },
                action: RuleAction::MapLocal {
                    local_path: mock_file.display().to_string(),
                    status_code: 200,
                    headers: Vec::new(),
                },
            },
            RuleEntry {
                id: "bp-ml-resp".to_string(),
                name: "Response BP on MapLocal".to_string(),
                enabled: true,
                source: RuleSource::User,
                priority: 110,
                match_spec: MatchSpec {
                    host_glob: Some("mock.bp.test".to_string()),
                    path_glob: Some("/mock".to_string()),
                    method: None,
                },
                action: RuleAction::Breakpoint {
                    intercept_request: false,
                    intercept_response: true,
                },
            },
        ],
        ..ProxyServerConfig::default()
    })
    .await?;

    let proxy_addr = server.discovery().proxy_ipv4.clone();
    let control_addr = server.discovery().control_addr.clone();
    let token = server.discovery().auth_token.clone();

    // A. Timeout 300ms + ForwardUnmodified -> auto-resumes cleanly with upstream 200
    let (set_st, set_bytes) = control_request(
        &control_addr,
        &token,
        "POST",
        "/api/v1/breakpoints/settings",
        Some(serde_json::to_vec(&UpdateBreakpointSettingsRequest {
            breakpoints_enabled: Some(true),
            timeout_ms: Some(300),
            timeout_behavior: Some(BreakpointTimeoutBehavior::ForwardUnmodified),
        })?),
    )
    .await?;
    assert_eq!(set_st, StatusCode::OK);
    let set_snap: BreakpointsSnapshot = serde_json::from_slice(&set_bytes)?;
    assert_eq!(set_snap.timeout_ms, 300);
    assert_eq!(
        set_snap.timeout_behavior,
        BreakpointTimeoutBehavior::ForwardUnmodified
    );

    let req_fwd = Request::builder()
        .method("GET")
        .uri(format!("http://127.0.0.1:{upstream_port}/bp/auto-fwd"))
        .header(header::HOST, format!("127.0.0.1:{upstream_port}"))
        .body(Full::new(Bytes::new()))?;
    let (st_fwd, _, body_fwd) = send_http_via_proxy(&proxy_addr, req_fwd)
        .await
        .map_err(|e| format!("auto-fwd request failed: {e}"))?;
    assert_eq!(st_fwd, StatusCode::OK);
    assert!(String::from_utf8_lossy(&body_fwd).contains("/bp/auto-fwd"));

    // B. Timeout 300ms + Abort504 -> returns 504 Gateway Timeout
    let (set_st2, _) = control_request(
        &control_addr,
        &token,
        "POST",
        "/api/v1/breakpoints/settings",
        Some(serde_json::to_vec(&UpdateBreakpointSettingsRequest {
            breakpoints_enabled: Some(true),
            timeout_ms: Some(300),
            timeout_behavior: Some(BreakpointTimeoutBehavior::Abort504),
        })?),
    )
    .await?;
    assert_eq!(set_st2, StatusCode::OK);

    let req_504 = Request::builder()
        .method("GET")
        .uri(format!("http://127.0.0.1:{upstream_port}/bp/auto-504"))
        .header(header::HOST, format!("127.0.0.1:{upstream_port}"))
        .body(Full::new(Bytes::new()))?;
    let (st_504, _, _) = send_http_via_proxy(&proxy_addr, req_504)
        .await
        .map_err(|e| format!("auto-504 request failed: {e}"))?;
    assert_eq!(st_504, StatusCode::GATEWAY_TIMEOUT);

    // Raise timeout to 30s for interactive tests C, D, E, F
    let _ = control_request(
        &control_addr,
        &token,
        "POST",
        "/api/v1/breakpoints/settings",
        Some(serde_json::to_vec(&UpdateBreakpointSettingsRequest {
            breakpoints_enabled: Some(true),
            timeout_ms: Some(30_000),
            timeout_behavior: Some(BreakpointTimeoutBehavior::ForwardUnmodified),
        })?),
    )
    .await?;

    // C. Client disconnect cleanup: dropping TCP socket while paused cleans up BreakpointManager!
    {
        let mut raw_client = TcpStream::connect(&proxy_addr).await?;
        let raw_req = format!(
            "GET http://127.0.0.1:{upstream_port}/bp/disconnect HTTP/1.1\r\nHost: 127.0.0.1:{upstream_port}\r\n\r\n"
        );
        raw_client.write_all(raw_req.as_bytes()).await?;
        raw_client.flush().await?;

        let snap_dc =
            wait_for_paused_count(&control_addr, &token, 1, Duration::from_secs(5)).await?;
        let dc_flow_id = snap_dc.paused[0].flow_id;
        drop(raw_client);

        let cleared =
            wait_for_paused_count(&control_addr, &token, 0, Duration::from_secs(5)).await?;
        assert!(cleared.paused.is_empty());
        assert_eq!(
            server.store().get_summary(dc_flow_id)?.state,
            FlowState::Aborted
        );
    }

    // D. Concurrent paused requests flushed via `POST /api/v1/breakpoints/resume-all`
    let mut handles = Vec::new();
    for idx in 0..3 {
        let p_addr = proxy_addr.clone();
        let req = Request::builder()
            .method("GET")
            .uri(format!("http://127.0.0.1:{upstream_port}/bp/batch-{idx}"))
            .header(header::HOST, format!("127.0.0.1:{upstream_port}"))
            .body(Full::new(Bytes::new()))?;
        handles.push(tokio::spawn(async move {
            send_http_via_proxy(&p_addr, req).await
        }));
    }

    let snap_batch =
        wait_for_paused_count(&control_addr, &token, 3, Duration::from_secs(5)).await?;
    assert_eq!(snap_batch.paused.len(), 3);

    let (ra_st, ra_bytes) = control_request(
        &control_addr,
        &token,
        "POST",
        "/api/v1/breakpoints/resume-all",
        Some(br#"{"action":"forward"}"#.to_vec()),
    )
    .await?;
    assert_eq!(ra_st, StatusCode::OK);
    let ra_snap: BreakpointsSnapshot = serde_json::from_slice(&ra_bytes)?;
    assert!(ra_snap.paused.is_empty());

    for handle in handles {
        let (st, _, _) = handle
            .await?
            .map_err(|e| format!("batch request failed: {e}"))?;
        assert_eq!(st, StatusCode::OK);
    }

    // Also test MCP `resume_all_breakpoints` with `action: "abort"`
    let p_addr_abort = proxy_addr.clone();
    let abort_req = Request::builder()
        .method("GET")
        .uri(format!("http://127.0.0.1:{upstream_port}/bp/mcp-abort"))
        .header(header::HOST, format!("127.0.0.1:{upstream_port}"))
        .body(Full::new(Bytes::new()))?;
    let abort_client =
        tokio::spawn(async move { send_http_via_proxy(&p_addr_abort, abort_req).await });
    let snap_abort =
        wait_for_paused_count(&control_addr, &token, 1, Duration::from_secs(5)).await?;
    let abort_flow_id = snap_abort.paused[0].flow_id;

    let (mcp_ra_st, mcp_ra_val) = mcp_call_http(
        &control_addr,
        &token,
        json!({
            "jsonrpc": "2.0",
            "id": 201,
            "method": "tools/call",
            "params": {
                "name": "resume_all_breakpoints",
                "arguments": { "action": "abort" }
            }
        }),
    )
    .await?;
    assert_eq!(mcp_ra_st, StatusCode::OK);
    let (ra_is_err, _) =
        parse_mcp_tool_text(mcp_ra_val.as_ref().ok_or("missing mcp resume_all resp")?)?;
    assert!(!ra_is_err);
    assert!(
        abort_client.await?.is_err(),
        "aborted request with status_code=None must drop connection"
    );
    assert_eq!(
        server.store().get_summary(abort_flow_id)?.state,
        FlowState::Aborted
    );

    // E. Self-loop guard: mutating paused request URL to proxy_addr or control_addr -> 508 Loop Detected!
    for target_addr in [&proxy_addr, &control_addr] {
        let p_addr = proxy_addr.clone();
        let req_loop = Request::builder()
            .method("GET")
            .uri(format!("http://127.0.0.1:{upstream_port}/bp/loop-test"))
            .header(header::HOST, format!("127.0.0.1:{upstream_port}"))
            .body(Full::new(Bytes::new()))?;
        let loop_task = tokio::spawn(async move { send_http_via_proxy(&p_addr, req_loop).await });

        let snap_loop =
            wait_for_paused_count(&control_addr, &token, 1, Duration::from_secs(5)).await?;
        let bp_id = snap_loop.paused[0].breakpoint_id.clone();
        let loop_flow_id = snap_loop.paused[0].flow_id;

        let resolve_body = serde_json::to_vec(&BreakpointResolution::Modify {
            method: None,
            url: Some(format!("http://{target_addr}/api/v1/health")),
            headers: None,
            cookies: None,
            status_code: None,
            body_text: None,
            body_base64: None,
        })?;
        let (res_st, _) = control_request(
            &control_addr,
            &token,
            "POST",
            &format!("/api/v1/breakpoints/{bp_id}/resolve"),
            Some(resolve_body),
        )
        .await?;
        assert_eq!(res_st, StatusCode::OK);

        let (client_st, _, _) = loop_task
            .await?
            .map_err(|e| format!("self-loop client failed: {e}"))?;
        assert_eq!(client_st, StatusCode::LOOP_DETECTED);
        assert_eq!(
            server.store().get_summary(loop_flow_id)?.status_code,
            Some(508)
        );
    }

    // F. MapLocal response-phase breakpoint mutation (200 -> 201)
    let p_addr_ml = proxy_addr.clone();
    let req_ml = Request::builder()
        .method("GET")
        .uri("http://mock.bp.test/mock")
        .header(header::HOST, "mock.bp.test")
        .body(Full::new(Bytes::new()))?;
    let ml_task = tokio::spawn(async move { send_http_via_proxy(&p_addr_ml, req_ml).await });

    let snap_ml = wait_for_paused_count(&control_addr, &token, 1, Duration::from_secs(5)).await?;
    assert_eq!(snap_ml.paused[0].phase, BreakpointPhase::Response);
    assert_eq!(
        snap_ml.paused[0].response_body_utf8.as_deref(),
        Some(r#"{"source":"map_local"}"#)
    );
    let ml_bp_id = snap_ml.paused[0].breakpoint_id.clone();
    let (ml_res_st, _) = control_request(
        &control_addr,
        &token,
        "POST",
        &format!("/api/v1/breakpoints/{ml_bp_id}/resolve"),
        Some(serde_json::to_vec(&BreakpointResolution::Modify {
            method: None,
            url: None,
            headers: None,
            cookies: None,
            status_code: Some(201),
            body_text: Some(r#"{"source":"map_local_edited"}"#.to_string()),
            body_base64: None,
        })?),
    )
    .await?;
    assert_eq!(ml_res_st, StatusCode::OK);

    let (ml_st, _, ml_body) = ml_task
        .await?
        .map_err(|e| format!("map_local client failed: {e}"))?;
    assert_eq!(ml_st, StatusCode::CREATED);
    assert_eq!(ml_body, br#"{"source":"map_local_edited"}"#);

    upstream_handle.abort();
    server.shutdown().await;
    Ok(())
}

struct ChunkedByteStream {
    chunks: std::collections::VecDeque<Bytes>,
}

impl ChunkedByteStream {
    fn from_chunks(chunks: Vec<Bytes>) -> Self {
        Self {
            chunks: chunks.into_iter().collect(),
        }
    }
}

impl http_body::Body for ChunkedByteStream {
    type Data = Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        match self.chunks.pop_front() {
            Some(chunk) => std::task::Poll::Ready(Some(Ok(http_body::Frame::data(chunk)))),
            None => std::task::Poll::Ready(None),
        }
    }
}

async fn send_chunked_http_via_proxy(
    proxy_addr: &str,
    req: Request<ChunkedByteStream>,
) -> Result<(StatusCode, HeaderMap, Vec<u8>), Box<dyn std::error::Error + Send + Sync>> {
    let tcp = TcpStream::connect(proxy_addr).await?;
    let (mut sender, conn) = client_h1::Builder::new()
        .handshake(TokioIo::new(tcp))
        .await?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let resp = sender.send_request(req).await?;
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = resp.into_body().collect().await?.to_bytes().to_vec();
    Ok((status, headers, bytes))
}

#[tokio::test]
async fn p0_1_over_16mib_chunked_and_declared_bodies_bypass_breakpoint_without_truncation()
-> Result<(), Box<dyn std::error::Error>> {
    const TOTAL_LEN: usize = 17 * 1024 * 1024;
    const CHUNK_LEN: usize = 1024 * 1024;

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let upstream_port = listener.local_addr()?.port();

    let upstream_handle = tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let service = service_fn(|req: Request<Incoming>| async move {
                    let path = req.uri().path().to_string();
                    if path == "/big-req" {
                        let mut total = 0usize;
                        let mut first_byte = None;
                        let mut last_byte = None;
                        let mut body = req.into_body();
                        while let Some(Ok(frame)) = body.frame().await {
                            if let Some(data) = frame.data_ref() {
                                if first_byte.is_none() && !data.is_empty() {
                                    first_byte = Some(data[0]);
                                }
                                if !data.is_empty() {
                                    last_byte = Some(data[data.len() - 1]);
                                }
                                total += data.len();
                            }
                        }
                        let payload = json!({
                            "received_len": total,
                            "first": first_byte,
                            "last": last_byte,
                        });
                        let resp =
                            Response::new(ChunkedByteStream::from_chunks(vec![Bytes::from(
                                serde_json::to_vec(&payload).unwrap_or_default(),
                            )]));
                        return Ok::<_, std::convert::Infallible>(resp);
                    }

                    if path == "/big-res-chunked" {
                        let mut chunks = Vec::with_capacity(17);
                        for i in 0..17u8 {
                            let mut buf = vec![b'A' + i; CHUNK_LEN];
                            if i == 0 {
                                buf[0] = b'S';
                            }
                            if i == 16 {
                                buf[CHUNK_LEN - 1] = b'Z';
                            }
                            chunks.push(Bytes::from(buf));
                        }
                        let mut resp = Response::new(ChunkedByteStream::from_chunks(chunks));
                        resp.headers_mut().insert(
                            header::CONTENT_TYPE,
                            http::HeaderValue::from_static("application/octet-stream"),
                        );
                        return Ok::<_, std::convert::Infallible>(resp);
                    }

                    // /big-res-cl: declared Content-Length > 16 MiB
                    let mut buf = vec![b'C'; TOTAL_LEN];
                    buf[0] = b'X';
                    buf[TOTAL_LEN - 1] = b'Y';
                    let mut resp =
                        Response::new(ChunkedByteStream::from_chunks(vec![Bytes::from(buf)]));
                    resp.headers_mut().insert(
                        header::CONTENT_LENGTH,
                        http::HeaderValue::from_str(&TOTAL_LEN.to_string())
                            .unwrap_or_else(|_| http::HeaderValue::from_static("0")),
                    );
                    Ok::<_, std::convert::Infallible>(resp)
                });
                let _ = server_h1::Builder::new()
                    .serve_connection(TokioIo::new(tcp), service)
                    .await;
            });
        }
    });

    let dir = TempDirGuard::new("p01-overflow")?;
    let server = ProxyServer::start(ProxyServerConfig {
        listen_port: 0,
        bind_ipv6_loopback: false,
        control_port: 0,
        runtime_dir: Some(dir.path.clone()),
        ca_dir: Some(dir.path.join("ca")),
        ssl_proxying_enabled: true,
        honor_system_bypass: true,
        ..ProxyServerConfig::default()
    })
    .await?;

    let proxy_addr = server.discovery().proxy_ipv4.clone();
    let control_addr = server.discovery().control_addr.clone();
    let token = server.discovery().auth_token.clone();

    // Arm request-only breakpoint for /big-req and response-only breakpoint for /big-res-*
    for (id, path_glob, intercept_req, intercept_res) in [
        ("bp-big-req", "/big-req", true, false),
        ("bp-big-res", "/big-res-*", false, true),
    ] {
        let rule = RuleEntry {
            id: id.to_string(),
            name: id.to_string(),
            enabled: true,
            source: RuleSource::User,
            priority: 200,
            match_spec: MatchSpec {
                host_glob: Some("127.0.0.1".to_string()),
                path_glob: Some(path_glob.to_string()),
                method: None,
            },
            action: RuleAction::Breakpoint {
                intercept_request: intercept_req,
                intercept_response: intercept_res,
            },
        };
        let (st, _) = control_request(
            &control_addr,
            &token,
            "POST",
            "/api/v1/rules/upsert",
            Some(serde_json::to_vec(&rule)?),
        )
        .await?;
        assert_eq!(st, StatusCode::OK);
    }

    // 1. Chunked 17 MiB POST request: must NOT pause and must NOT truncate!
    let mut req_chunks = Vec::with_capacity(17);
    for i in 0..17u8 {
        let mut buf = vec![b'a' + i; CHUNK_LEN];
        if i == 0 {
            buf[0] = b'B';
        }
        if i == 16 {
            buf[CHUNK_LEN - 1] = b'E';
        }
        req_chunks.push(Bytes::from(buf));
    }
    let chunked_req = Request::builder()
        .method("POST")
        .uri(format!("http://127.0.0.1:{upstream_port}/big-req"))
        .header(header::HOST, format!("127.0.0.1:{upstream_port}"))
        .body(ChunkedByteStream::from_chunks(req_chunks))?;
    let (st1, _, body1) = send_chunked_http_via_proxy(&proxy_addr, chunked_req)
        .await
        .map_err(|e| format!("chunked 17MiB req failed: {e}"))?;
    assert_eq!(st1, StatusCode::OK);
    let parsed1: Value = serde_json::from_slice(&body1)?;
    assert_eq!(parsed1["received_len"], TOTAL_LEN);
    assert_eq!(parsed1["first"], u64::from(b'B'));
    assert_eq!(parsed1["last"], u64::from(b'E'));

    // Verify FlowStore captured prefix (16 MiB) with truncated=true and exact 17 MiB wire length
    let flows1 = server.store().list_flows(0, 0, 10);
    let flow1_id = flows1.flows.last().ok_or("missing flow1")?.id;
    let detail1 = server.store().get_detail(flow1_id)?;
    assert_eq!(detail1.summary.req_body_bytes, TOTAL_LEN as u64);
    assert!(detail1.request_body.truncated);
    assert_eq!(detail1.request_body.captured_bytes, 16 * 1024 * 1024);

    // 2. Declared Content-Length 17 MiB POST request: skips buffering immediately and delivers intact
    let mut cl_buf = vec![b'M'; TOTAL_LEN];
    cl_buf[0] = b'1';
    cl_buf[TOTAL_LEN - 1] = b'9';
    let cl_req = Request::builder()
        .method("POST")
        .uri(format!("http://127.0.0.1:{upstream_port}/big-req"))
        .header(header::HOST, format!("127.0.0.1:{upstream_port}"))
        .body(Full::new(Bytes::from(cl_buf)))?;
    let (st2, _, body2) = send_http_via_proxy(&proxy_addr, cl_req)
        .await
        .map_err(|e| format!("CL 17MiB req failed: {e}"))?;
    assert_eq!(st2, StatusCode::OK);
    let parsed2: Value = serde_json::from_slice(&body2)?;
    assert_eq!(parsed2["received_len"], TOTAL_LEN);
    assert_eq!(parsed2["first"], u64::from(b'1'));
    assert_eq!(parsed2["last"], u64::from(b'9'));

    // 3. Chunked 17 MiB response: must NOT pause and must NOT truncate!
    let res_chunked_req = Request::builder()
        .method("GET")
        .uri(format!("http://127.0.0.1:{upstream_port}/big-res-chunked"))
        .header(header::HOST, format!("127.0.0.1:{upstream_port}"))
        .body(Full::new(Bytes::new()))?;
    let (st3, _, body3) = send_http_via_proxy(&proxy_addr, res_chunked_req)
        .await
        .map_err(|e| format!("chunked 17MiB res failed: {e}"))?;
    assert_eq!(st3, StatusCode::OK);
    assert_eq!(body3.len(), TOTAL_LEN);
    assert_eq!(body3[0], b'S');
    assert_eq!(body3[TOTAL_LEN - 1], b'Z');

    let flows3 = server.store().list_flows(0, 0, 10);
    let flow3_id = flows3.flows.last().ok_or("missing flow3")?.id;
    let detail3 = server.store().get_detail(flow3_id)?;
    assert_eq!(detail3.summary.res_body_bytes, TOTAL_LEN as u64);
    assert!(detail3.response_body.truncated);
    assert_eq!(detail3.response_body.captured_bytes, 16 * 1024 * 1024);

    // 4. Declared Content-Length 17 MiB response: skips buffering immediately and delivers intact
    let res_cl_req = Request::builder()
        .method("GET")
        .uri(format!("http://127.0.0.1:{upstream_port}/big-res-cl"))
        .header(header::HOST, format!("127.0.0.1:{upstream_port}"))
        .body(Full::new(Bytes::new()))?;
    let (st4, _, body4) = send_http_via_proxy(&proxy_addr, res_cl_req)
        .await
        .map_err(|e| format!("CL 17MiB res failed: {e}"))?;
    assert_eq!(st4, StatusCode::OK);
    assert_eq!(body4.len(), TOTAL_LEN);
    assert_eq!(body4[0], b'X');
    assert_eq!(body4[TOTAL_LEN - 1], b'Y');

    // Confirm zero breakpoints were left paused
    let (snap_st, snap_bytes) =
        control_request(&control_addr, &token, "GET", "/api/v1/breakpoints", None).await?;
    assert_eq!(snap_st, StatusCode::OK);
    let snap: BreakpointsSnapshot = serde_json::from_slice(&snap_bytes)?;
    assert!(snap.paused.is_empty());

    upstream_handle.abort();
    server.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn p0_2_rejects_crlf_and_unescaped_space_urls_with_400_on_breakpoint_and_compose()
-> Result<(), Box<dyn std::error::Error>> {
    let (upstream_port, upstream_handle) = start_plain_http_echo_upstream().await?;
    let dir = TempDirGuard::new("p02-url-validation")?;
    let server = ProxyServer::start(ProxyServerConfig {
        listen_port: 0,
        bind_ipv6_loopback: false,
        control_port: 0,
        runtime_dir: Some(dir.path.clone()),
        ca_dir: Some(dir.path.join("ca")),
        ssl_proxying_enabled: true,
        honor_system_bypass: true,
        ..ProxyServerConfig::default()
    })
    .await?;

    let proxy_addr = server.discovery().proxy_ipv4.clone();
    let control_addr = server.discovery().control_addr.clone();
    let token = server.discovery().auth_token.clone();

    let rule = RuleEntry {
        id: "bp-p02".to_string(),
        name: "BP P0-2".to_string(),
        enabled: true,
        source: RuleSource::User,
        priority: 200,
        match_spec: MatchSpec {
            host_glob: Some("127.0.0.1".to_string()),
            path_glob: Some("/p02*".to_string()),
            method: None,
        },
        action: RuleAction::Breakpoint {
            intercept_request: true,
            intercept_response: false,
        },
    };
    let (st, _) = control_request(
        &control_addr,
        &token,
        "POST",
        "/api/v1/rules/upsert",
        Some(serde_json::to_vec(&rule)?),
    )
    .await?;
    assert_eq!(st, StatusCode::OK);

    // Pause a request and attempt invalid URL mutations -> must return 400 Bad Request
    let p_addr = proxy_addr.clone();
    let req = Request::builder()
        .method("GET")
        .uri(format!("http://127.0.0.1:{upstream_port}/p02"))
        .header(header::HOST, format!("127.0.0.1:{upstream_port}"))
        .body(Full::new(Bytes::new()))?;
    let client_task = tokio::spawn(async move { send_http_via_proxy(&p_addr, req).await });

    let snap = wait_for_paused_count(&control_addr, &token, 1, Duration::from_secs(5)).await?;
    let bp_id = snap.paused[0].breakpoint_id.clone();

    for bad_url in [
        "https://evil.test\r\nX-Injected: yes\r\n/path",
        "http://127.0.0.1/path with spaces",
        "http://::1:8080/unbracketed",
    ] {
        let body = serde_json::to_vec(&BreakpointResolution::Modify {
            method: None,
            url: Some(bad_url.to_string()),
            headers: None,
            cookies: None,
            status_code: None,
            body_text: None,
            body_base64: None,
        })?;
        let (res_st, _) = control_request(
            &control_addr,
            &token,
            "POST",
            &format!("/api/v1/breakpoints/{bp_id}/resolve"),
            Some(body),
        )
        .await?;
        assert_eq!(
            res_st,
            StatusCode::BAD_REQUEST,
            "expected 400 for invalid breakpoint URL '{bad_url}'"
        );
    }

    // Forward cleanly after rejected mutations
    let (fwd_st, _) = control_request(
        &control_addr,
        &token,
        "POST",
        &format!("/api/v1/breakpoints/{bp_id}/resolve"),
        Some(serde_json::to_vec(&BreakpointResolution::Forward)?),
    )
    .await?;
    assert_eq!(fwd_st, StatusCode::OK);
    let (client_st, _, _) = client_task
        .await?
        .map_err(|e| format!("client failed: {e}"))?;
    assert_eq!(client_st, StatusCode::OK);

    // Compose API must also reject CRLF & unescaped-space URLs with 400 Bad Request
    for bad_url in [
        "https://evil.test\r\nX-Injected: 1\r\n/path",
        "http://127.0.0.1/unescaped space",
    ] {
        let compose_payload = serde_json::to_vec(&json!({
            "method": "GET",
            "url": bad_url,
            "headers": [],
            "cookies": [],
        }))?;
        let (comp_st, _) = control_request(
            &control_addr,
            &token,
            "POST",
            "/api/v1/compose/send",
            Some(compose_payload),
        )
        .await?;
        assert_eq!(
            comp_st,
            StatusCode::BAD_REQUEST,
            "expected 400 for invalid compose URL '{bad_url}'"
        );
    }

    upstream_handle.abort();
    server.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn p1_4_chunked_request_forward_reframes_to_content_length_and_cross_host_updates_sni()
-> Result<(), Box<dyn std::error::Error>> {
    // 1. Plain HTTP upstream that inspects Transfer-Encoding & Content-Length headers on wire
    let http_listener = TcpListener::bind("127.0.0.1:0").await?;
    let http_port = http_listener.local_addr()?.port();
    let http_upstream = tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = http_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let service = service_fn(|req: Request<Incoming>| async move {
                    let has_te = req.headers().contains_key(header::TRANSFER_ENCODING);
                    let cl = req
                        .headers()
                        .get(header::CONTENT_LENGTH)
                        .and_then(|v| v.to_str().ok())
                        .map(ToString::to_string);
                    let x_tag = req
                        .headers()
                        .get("x-tag")
                        .and_then(|v| v.to_str().ok())
                        .map(ToString::to_string);
                    let body = req
                        .into_body()
                        .collect()
                        .await
                        .map(|c| c.to_bytes())
                        .unwrap_or_default();
                    let payload = json!({
                        "has_te": has_te,
                        "content_length": cl,
                        "x_tag": x_tag,
                        "body": String::from_utf8_lossy(&body),
                    });
                    Ok::<_, std::convert::Infallible>(Response::new(Full::new(Bytes::from(
                        serde_json::to_vec(&payload).unwrap_or_default(),
                    ))))
                });
                let _ = server_h1::Builder::new()
                    .serve_connection(TokioIo::new(tcp), service)
                    .await;
            });
        }
    });

    // 2. HTTPS upstream supporting both orig.sni.test and rewritten.sni.test
    let tls_listener = TcpListener::bind("127.0.0.1:0").await?;
    let tls_port = tls_listener.local_addr()?.port();
    let tls_cfg = generate_self_signed_tls_server_config(&["orig.sni.test", "rewritten.sni.test"])?;
    let acceptor = TlsAcceptor::from(tls_cfg);
    let tls_upstream = tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = tls_listener.accept().await else {
                break;
            };
            let acc = acceptor.clone();
            tokio::spawn(async move {
                let Ok(tls) = acc.accept(tcp).await else {
                    return;
                };
                let service = service_fn(|req: Request<Incoming>| async move {
                    let host = req
                        .headers()
                        .get(header::HOST)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_string();
                    let path = req.uri().path().to_string();
                    let payload = json!({ "host": host, "path": path });
                    Ok::<_, std::convert::Infallible>(Response::new(Full::new(Bytes::from(
                        serde_json::to_vec(&payload).unwrap_or_default(),
                    ))))
                });
                let _ = server_h1::Builder::new()
                    .serve_connection(TokioIo::new(tls), service)
                    .await;
            });
        }
    });

    let dir = TempDirGuard::new("p14-framing-sni")?;
    let server = ProxyServer::start(ProxyServerConfig {
        listen_port: 0,
        bind_ipv6_loopback: false,
        control_port: 0,
        runtime_dir: Some(dir.path.clone()),
        ca_dir: Some(dir.path.join("ca")),
        ssl_proxying_enabled: true,
        honor_system_bypass: true,
        insecure_upstream: true,
        ..ProxyServerConfig::default()
    })
    .await?;

    let proxy_addr = server.discovery().proxy_ipv4.clone();
    let control_addr = server.discovery().control_addr.clone();
    let token = server.discovery().auth_token.clone();
    let ca_der = CertificateDer::from(fs::read(server.ca().cert_der_path())?);

    for rule in [
        RuleEntry {
            id: "ssl-sni".to_string(),
            name: "SSL SNI".to_string(),
            enabled: true,
            source: RuleSource::User,
            priority: 300,
            match_spec: MatchSpec {
                host_glob: Some("*.sni.test".to_string()),
                path_glob: None,
                method: None,
            },
            action: RuleAction::SslInclude,
        },
        RuleEntry {
            id: "dns-sni".to_string(),
            name: "DNS SNI".to_string(),
            enabled: true,
            source: RuleSource::User,
            priority: 250,
            match_spec: MatchSpec {
                host_glob: Some("*.sni.test".to_string()),
                path_glob: None,
                method: None,
            },
            action: RuleAction::DnsSpoof {
                target_ip: "127.0.0.1".to_string(),
            },
        },
        RuleEntry {
            id: "bp-chunked".to_string(),
            name: "BP Chunked".to_string(),
            enabled: true,
            source: RuleSource::User,
            priority: 200,
            match_spec: MatchSpec {
                host_glob: Some("127.0.0.1".to_string()),
                path_glob: Some("/chunked*".to_string()),
                method: Some("POST".to_string()),
            },
            action: RuleAction::Breakpoint {
                intercept_request: true,
                intercept_response: false,
            },
        },
        RuleEntry {
            id: "bp-cross-host".to_string(),
            name: "BP Cross Host".to_string(),
            enabled: true,
            source: RuleSource::User,
            priority: 200,
            match_spec: MatchSpec {
                host_glob: Some("orig.sni.test".to_string()),
                path_glob: Some("/move".to_string()),
                method: None,
            },
            action: RuleAction::Breakpoint {
                intercept_request: true,
                intercept_response: false,
            },
        },
    ] {
        let (st, _) = control_request(
            &control_addr,
            &token,
            "POST",
            "/api/v1/rules/upsert",
            Some(serde_json::to_vec(&rule)?),
        )
        .await?;
        assert_eq!(st, StatusCode::OK);
    }

    // A. Chunked POST resolved with Forward -> TE stripped, Content-Length synced to exact len!
    let p_addr1 = proxy_addr.clone();
    let req1 = Request::builder()
        .method("POST")
        .uri(format!("http://127.0.0.1:{http_port}/chunked-fwd"))
        .header(header::HOST, format!("127.0.0.1:{http_port}"))
        .body(ChunkedByteStream::from_chunks(vec![
            Bytes::from_static(b"hello-"),
            Bytes::from_static(b"chunked-world"),
        ]))?;
    let task1 = tokio::spawn(async move { send_chunked_http_via_proxy(&p_addr1, req1).await });

    let snap1 = wait_for_paused_count(&control_addr, &token, 1, Duration::from_secs(5)).await?;
    let bp1_id = snap1.paused[0].breakpoint_id.clone();
    let (r1_st, _) = control_request(
        &control_addr,
        &token,
        "POST",
        &format!("/api/v1/breakpoints/{bp1_id}/resolve"),
        Some(serde_json::to_vec(&BreakpointResolution::Forward)?),
    )
    .await?;
    assert_eq!(r1_st, StatusCode::OK);

    let (c1_st, _, c1_body) = task1.await?.map_err(|e| format!("task1 failed: {e}"))?;
    assert_eq!(c1_st, StatusCode::OK);
    let echo1: Value = serde_json::from_slice(&c1_body)?;
    assert_eq!(echo1["has_te"], false);
    assert_eq!(echo1["content_length"], "19");
    assert_eq!(echo1["body"], "hello-chunked-world");

    // B. Chunked POST resolved with Modify (header only, body_text=None) -> TE stripped, CL synced!
    let p_addr2 = proxy_addr.clone();
    let req2 = Request::builder()
        .method("POST")
        .uri(format!("http://127.0.0.1:{http_port}/chunked-mod"))
        .header(header::HOST, format!("127.0.0.1:{http_port}"))
        .body(ChunkedByteStream::from_chunks(vec![
            Bytes::from_static(b"part1-"),
            Bytes::from_static(b"part2"),
        ]))?;
    let task2 = tokio::spawn(async move { send_chunked_http_via_proxy(&p_addr2, req2).await });

    let snap2 = wait_for_paused_count(&control_addr, &token, 1, Duration::from_secs(5)).await?;
    let bp2_id = snap2.paused[0].breakpoint_id.clone();
    let (r2_st, _) = control_request(
        &control_addr,
        &token,
        "POST",
        &format!("/api/v1/breakpoints/{bp2_id}/resolve"),
        Some(serde_json::to_vec(&BreakpointResolution::Modify {
            method: None,
            url: None,
            headers: Some(vec![ComposeKeyValue {
                key: "X-Tag".to_string(),
                value: "hdr-only".to_string(),
                enabled: true,
            }]),
            cookies: None,
            status_code: None,
            body_text: None,
            body_base64: None,
        })?),
    )
    .await?;
    assert_eq!(r2_st, StatusCode::OK);

    let (c2_st, _, c2_body) = task2.await?.map_err(|e| format!("task2 failed: {e}"))?;
    assert_eq!(c2_st, StatusCode::OK);
    let echo2: Value = serde_json::from_slice(&c2_body)?;
    assert_eq!(echo2["has_te"], false);
    assert_eq!(echo2["content_length"], "11");
    assert_eq!(echo2["x_tag"], "hdr-only");
    assert_eq!(echo2["body"], "part1-part2");

    // C. Cross-host HTTPS breakpoint rewrite updates FlowStore host AND sni!
    let p_addr3 = proxy_addr.clone();
    let auth = format!("orig.sni.test:{tls_port}");
    let req3 = Request::builder()
        .method("GET")
        .uri("/move")
        .header(header::HOST, &auth)
        .body(Full::new(Bytes::new()))?;
    let task3 = tokio::spawn(async move {
        send_https_via_proxy(&p_addr3, ca_der, &auth, "orig.sni.test", req3).await
    });

    let snap3 = wait_for_paused_count(&control_addr, &token, 1, Duration::from_secs(5)).await?;
    let bp3_id = snap3.paused[0].breakpoint_id.clone();
    let bp3_flow_id = snap3.paused[0].flow_id;
    let (r3_st, _) = control_request(
        &control_addr,
        &token,
        "POST",
        &format!("/api/v1/breakpoints/{bp3_id}/resolve"),
        Some(serde_json::to_vec(&BreakpointResolution::Modify {
            method: None,
            url: Some(format!("https://rewritten.sni.test:{tls_port}/v2/moved")),
            headers: None,
            cookies: None,
            status_code: None,
            body_text: None,
            body_base64: None,
        })?),
    )
    .await?;
    assert_eq!(r3_st, StatusCode::OK);

    let (c3_st, _, c3_body) = task3.await?.map_err(|e| format!("task3 failed: {e}"))?;
    assert_eq!(c3_st, StatusCode::OK);
    let echo3: Value = serde_json::from_slice(&c3_body)?;
    assert_eq!(echo3["path"], "/v2/moved");

    let summary3 = server.store().get_summary(bp3_flow_id)?;
    assert_eq!(summary3.host, "rewritten.sni.test");
    assert_eq!(summary3.sni.as_deref(), Some("rewritten.sni.test"));

    http_upstream.abort();
    tls_upstream.abort();
    server.shutdown().await;
    Ok(())
}
