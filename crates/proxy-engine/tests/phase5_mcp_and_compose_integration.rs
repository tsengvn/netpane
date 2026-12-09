use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use flate2::Compression;
use flate2::write::GzEncoder;
use http::{Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::client::conn::http1 as client_h1;
use hyper::server::conn::http1 as server_h1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use proxy_domain::{
    ComposeCookiePair, ComposeKeyValue, ComposeRequestSpec, ComposeResponseResult, FlowFilterQuery,
    MatchSpec, McpServerStatus, RuleAction, RuleEntry, RuleSource, sync_url_query_params,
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
            std::env::temp_dir().join(format!("netpane-p5-{label}-{}-{id}", std::process::id()));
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
) -> Result<TcpStream, Box<dyn std::error::Error>> {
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
) -> Result<(StatusCode, Vec<u8>), Box<dyn std::error::Error>> {
    let tcp = connect_200(proxy_addr, authority).await?;
    let tls_cfg = build_client_tls_config(ca_der)?;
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
    let bytes = resp.into_body().collect().await?.to_bytes().to_vec();
    Ok((status, bytes))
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
        .and_then(|c| c.get("text"))
        .and_then(Value::as_str)
        .ok_or_else(|| format!("missing content[0].text in MCP result: {result}"))?;
    let parsed: Value = serde_json::from_str(text)?;
    Ok((is_error, parsed))
}

fn ssl_include_rule(id: &str, host_glob: &str) -> RuleEntry {
    RuleEntry {
        id: id.to_string(),
        name: id.to_string(),
        enabled: true,
        source: RuleSource::User,
        priority: 100,
        match_spec: MatchSpec {
            host_glob: Some(host_glob.to_string()),
            path_glob: None,
            method: None,
        },
        action: RuleAction::SslInclude,
    }
}

fn compress_gzip(data: &[u8]) -> Result<Vec<u8>, std::io::Error> {
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    enc.write_all(data)?;
    enc.finish()
}

#[tokio::test]
async fn postman_clone_mutate_cookies_query_gzip_body_and_send()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDirGuard::new("compose-clone")?;
    let server_tls = generate_self_signed_tls_server_config(&["localhost"])?;
    let acceptor = TlsAcceptor::from(server_tls);
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await?;
    let upstream_port = upstream_listener.local_addr()?.port();

    let recorded_cookies: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let cookies_clone = Arc::clone(&recorded_cookies);
    let upstream_task = tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = upstream_listener.accept().await else {
                break;
            };
            let acc = acceptor.clone();
            let cookies_ref = Arc::clone(&cookies_clone);
            tokio::spawn(async move {
                let Ok(tls) = acc.accept(tcp).await else {
                    return;
                };
                let service = service_fn(move |req: Request<Incoming>| {
                    let cookies_inner = Arc::clone(&cookies_ref);
                    async move {
                        let method = req.method().as_str().to_string();
                        let path_and_query = req
                            .uri()
                            .path_and_query()
                            .map_or_else(|| "/".to_string(), |pq| pq.as_str().to_string());
                        let cookie = req
                            .headers()
                            .get(header::COOKIE)
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_string();
                        if let Ok(mut guard) = cookies_inner.lock() {
                            guard.push(cookie.clone());
                        }
                        let auth = req
                            .headers()
                            .get(header::AUTHORIZATION)
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_string();
                        let req_body = req
                            .into_body()
                            .collect()
                            .await
                            .map(|c| c.to_bytes())
                            .unwrap_or_default();
                        let body_json: Value =
                            serde_json::from_slice(&req_body).unwrap_or(Value::Null);

                        let payload = json!({
                            "echo_method": method,
                            "echo_pq": path_and_query,
                            "echo_cookie": cookie,
                            "echo_auth": auth,
                            "echo_body": body_json,
                        });
                        let raw = serde_json::to_vec(&payload).unwrap_or_default();
                        let gz = compress_gzip(&raw).unwrap_or_default();

                        let mut resp = Response::new(Full::new(Bytes::from(gz)));
                        *resp.status_mut() = StatusCode::OK;
                        resp.headers_mut().insert(
                            header::CONTENT_TYPE,
                            header::HeaderValue::from_static("application/json"),
                        );
                        resp.headers_mut().insert(
                            header::CONTENT_ENCODING,
                            header::HeaderValue::from_static("gzip"),
                        );
                        resp.headers_mut().append(
                            header::SET_COOKIE,
                            header::HeaderValue::from_static("refreshed=tok_999; HttpOnly; Path=/"),
                        );
                        resp.headers_mut().append(
                            header::SET_COOKIE,
                            header::HeaderValue::from_static("theme=dark"),
                        );
                        Ok::<_, std::convert::Infallible>(resp)
                    }
                });
                let _ = server_h1::Builder::new()
                    .serve_connection(TokioIo::new(tls), service)
                    .await;
            });
        }
    });

    let server = ProxyServer::start(ProxyServerConfig {
        listen_port: 0,
        runtime_dir: Some(dir.path.clone()),
        ssl_proxying_enabled: true,
        initial_rules: vec![ssl_include_rule("ssl-local", "127.0.0.1")],
        insecure_upstream: true,
        ..ProxyServerConfig::default()
    })
    .await?;

    let proxy_addr = server.discovery().proxy_ipv4.clone();
    let control_addr = server.discovery().control_addr.clone();
    let token = server.discovery().auth_token.clone();
    let ca_der = CertificateDer::from(fs::read(server.ca().cert_der_path())?);

    // 1. Capture an authenticated HTTPS request with multiple cookies, query params, and JSON body.
    let orig_req = Request::builder()
        .method("POST")
        .uri("/v1/orders?page=1&env=dev")
        .header(header::HOST, format!("127.0.0.1:{upstream_port}"))
        .header(header::AUTHORIZATION, "Bearer orig-jwt")
        .header(header::COOKIE, "sid=orig; tier=free")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from_static(br#"{"sku":"OLD-1"}"#)))?;
    let (status, _) = send_https_via_proxy(
        &proxy_addr,
        ca_der,
        &format!("127.0.0.1:{upstream_port}"),
        "127.0.0.1",
        orig_req,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);

    tokio::time::sleep(Duration::from_millis(50)).await;
    let flows = server.store().list_since_id(0, 10).flows;
    let parent_flow = flows
        .iter()
        .find(|f| f.path.starts_with("/v1/orders"))
        .ok_or("expected initial captured order flow")?;
    let parent_flow_id = parent_flow.id;
    assert_eq!(parent_flow.source, None);
    assert_eq!(parent_flow.parent_flow_id, None);

    // 2. Clone & mutate query params, cookies, and body via POST /api/v1/compose/send.
    let mutated_url = sync_url_query_params(
        &format!("https://127.0.0.1:{upstream_port}/v1/orders?page=1&env=dev"),
        &[
            ComposeKeyValue {
                key: "page".to_string(),
                value: "2".to_string(),
                enabled: true,
            },
            ComposeKeyValue {
                key: "env".to_string(),
                value: "prod".to_string(),
                enabled: true,
            },
            ComposeKeyValue {
                key: "disabled".to_string(),
                value: "skip".to_string(),
                enabled: false,
            },
        ],
    )?;

    let spec = ComposeRequestSpec {
        parent_flow_id: Some(parent_flow_id),
        source: None,
        method: "POST".to_string(),
        url: mutated_url,
        headers: vec![
            ComposeKeyValue {
                key: "Authorization".to_string(),
                value: "Bearer mutated-jwt".to_string(),
                enabled: true,
            },
            ComposeKeyValue {
                key: "Content-Type".to_string(),
                value: "application/json".to_string(),
                enabled: true,
            },
            ComposeKeyValue {
                key: "Cookie".to_string(),
                value: "stale=should-be-replaced".to_string(),
                enabled: true,
            },
        ],
        cookies: vec![
            ComposeCookiePair {
                name: "sid".to_string(),
                value: "mutated".to_string(),
                enabled: true,
            },
            ComposeCookiePair {
                name: "tier".to_string(),
                value: "free".to_string(),
                enabled: false,
            },
            ComposeCookiePair {
                name: "vip".to_string(),
                value: "true".to_string(),
                enabled: true,
            },
        ],
        body_text: Some(r#"{"sku":"NEW-2"}"#.to_string()),
        body_base64: None,
        apply_traffic_rules: true,
        follow_redirects: false,
        timeout_ms: 10_000,
    };

    let (send_status, send_bytes) = control_request(
        &control_addr,
        &token,
        "POST",
        "/api/v1/compose/send",
        Some(serde_json::to_vec(&spec)?),
    )
    .await?;
    assert_eq!(send_status, StatusCode::OK);
    let compose_res: ComposeResponseResult = serde_json::from_slice(&send_bytes)?;
    assert_eq!(compose_res.status_code, 200);
    assert!(!compose_res.body_truncated);
    assert_eq!(compose_res.set_cookies.len(), 2);
    assert_eq!(compose_res.set_cookies[0].name, "refreshed");
    assert_eq!(compose_res.set_cookies[0].value, "tok_999");
    assert_eq!(compose_res.set_cookies[1].name, "theme");
    assert_eq!(compose_res.set_cookies[1].value, "dark");

    let decoded_text = compose_res
        .body_decoded_utf8
        .as_deref()
        .ok_or("expected lazily decoded gzip JSON body")?;
    let echoed: Value = serde_json::from_str(decoded_text)?;
    assert_eq!(echoed["echo_pq"], "/v1/orders?page=2&env=prod");
    assert_eq!(echoed["echo_cookie"], "sid=mutated; vip=true");
    assert_eq!(echoed["echo_auth"], "Bearer mutated-jwt");
    assert_eq!(echoed["echo_body"]["sku"], "NEW-2");

    // 3. Verify FlowStore records source == Some("composer") and parent_flow_id, and text search matches "composer".
    let composed_summary = server.store().get_summary(compose_res.recorded_flow_id)?;
    assert_eq!(composed_summary.source.as_deref(), Some("composer"));
    assert_eq!(composed_summary.parent_flow_id, Some(parent_flow_id));

    let query_res = server.query_flows(&FlowFilterQuery {
        search: Some("composer".to_string()),
        ..FlowFilterQuery::default()
    })?;
    assert_eq!(query_res.total_matched, 1);
    assert_eq!(query_res.flows[0].id, compose_res.recorded_flow_id);

    // 4. Verify 508 Loop Detected self-loop guard on both proxy port and control port.
    for loop_url in [
        format!("http://{proxy_addr}/self-test"),
        format!("http://{control_addr}/api/v1/status"),
    ] {
        let loop_spec = ComposeRequestSpec {
            parent_flow_id: None,
            source: None,
            method: "GET".to_string(),
            url: loop_url,
            headers: Vec::new(),
            cookies: Vec::new(),
            body_text: None,
            body_base64: None,
            apply_traffic_rules: true,
            follow_redirects: false,
            timeout_ms: 5_000,
        };
        let (st, body) = control_request(
            &control_addr,
            &token,
            "POST",
            "/api/v1/compose/send",
            Some(serde_json::to_vec(&loop_spec)?),
        )
        .await?;
        assert_eq!(st, StatusCode::LOOP_DETECTED);
        let err_json: Value = serde_json::from_slice(&body)?;
        assert!(
            err_json["error"]
                .as_str()
                .is_some_and(|e| e.contains("508 Loop Detected")),
            "unexpected loop error: {err_json}"
        );
    }

    // 5. Verify invalid scheme returns 400 Bad Request.
    let bad_spec = ComposeRequestSpec {
        parent_flow_id: None,
        source: None,
        method: "GET".to_string(),
        url: "ftp://example.com/file".to_string(),
        headers: Vec::new(),
        cookies: Vec::new(),
        body_text: None,
        body_base64: None,
        apply_traffic_rules: true,
        follow_redirects: false,
        timeout_ms: 5_000,
    };
    let (bad_st, _) = control_request(
        &control_addr,
        &token,
        "POST",
        "/api/v1/compose/send",
        Some(serde_json::to_vec(&bad_spec)?),
    )
    .await?;
    assert_eq!(bad_st, StatusCode::BAD_REQUEST);

    server.shutdown().await;
    upstream_task.abort();
    Ok(())
}

#[tokio::test]
async fn composer_respects_apply_traffic_rules_and_cross_origin_redirect_stripping()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDirGuard::new("compose-rules")?;
    let mock_file = dir.path.join("offline-config.json");
    fs::write(&mock_file, br#"{"mocked":true,"source":"map-local"}"#)?;

    // Upstream A: real HTTP endpoint + 303 cross-origin redirector to Upstream B
    let listener_b = TcpListener::bind("127.0.0.1:0").await?;
    let port_b = listener_b.local_addr()?.port();
    let task_b = tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener_b.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let svc = service_fn(|req: Request<Incoming>| async move {
                    let payload = json!({
                        "origin": "upstream-b",
                        "method": req.method().as_str(),
                        "path": req.uri().path(),
                        "has_auth": req.headers().contains_key(header::AUTHORIZATION),
                        "has_cookie": req.headers().contains_key(header::COOKIE),
                        "x_keep": req.headers().get("x-keep").and_then(|v| v.to_str().ok()).unwrap_or(""),
                    });
                    let mut resp = Response::new(Full::new(Bytes::from(
                        serde_json::to_vec(&payload).unwrap_or_default(),
                    )));
                    resp.headers_mut().insert(
                        header::CONTENT_TYPE,
                        header::HeaderValue::from_static("application/json"),
                    );
                    Ok::<_, std::convert::Infallible>(resp)
                });
                let _ = server_h1::Builder::new()
                    .serve_connection(TokioIo::new(tcp), svc)
                    .await;
            });
        }
    });

    let listener_a = TcpListener::bind("127.0.0.1:0").await?;
    let port_a = listener_a.local_addr()?.port();
    let task_a = tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener_a.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| async move {
                    if req.uri().path() == "/redir" {
                        let mut resp = Response::new(Full::new(Bytes::new()));
                        *resp.status_mut() = StatusCode::SEE_OTHER;
                        if let Ok(loc) = header::HeaderValue::from_str(&format!(
                            "http://127.0.0.1:{port_b}/final"
                        )) {
                            resp.headers_mut().insert(header::LOCATION, loc);
                        }
                        return Ok::<_, std::convert::Infallible>(resp);
                    }
                    let mut resp = Response::new(Full::new(Bytes::from_static(
                        br#"{"origin":"real-upstream-a"}"#,
                    )));
                    resp.headers_mut().insert(
                        header::CONTENT_TYPE,
                        header::HeaderValue::from_static("application/json"),
                    );
                    Ok::<_, std::convert::Infallible>(resp)
                });
                let _ = server_h1::Builder::new()
                    .serve_connection(TokioIo::new(tcp), svc)
                    .await;
            });
        }
    });

    let server = ProxyServer::start(ProxyServerConfig {
        listen_port: 0,
        runtime_dir: Some(dir.path.clone()),
        initial_rules: vec![
            RuleEntry {
                id: "ml-offline".to_string(),
                name: "Offline Mock".to_string(),
                enabled: true,
                source: RuleSource::User,
                priority: 200,
                match_spec: MatchSpec {
                    host_glob: Some("offline.phase5.test".to_string()),
                    path_glob: Some("/api/config".to_string()),
                    method: Some("GET".to_string()),
                },
                action: RuleAction::MapLocal {
                    local_path: mock_file.display().to_string(),
                    status_code: 200,
                    headers: vec![("X-Mock-Hit".to_string(), "1".to_string())],
                },
            },
            RuleEntry {
                id: "ml-live".to_string(),
                name: "Live Override Mock".to_string(),
                enabled: true,
                source: RuleSource::User,
                priority: 200,
                match_spec: MatchSpec {
                    host_glob: Some("127.0.0.1".to_string()),
                    path_glob: Some("/real-endpoint".to_string()),
                    method: Some("GET".to_string()),
                },
                action: RuleAction::MapLocal {
                    local_path: mock_file.display().to_string(),
                    status_code: 200,
                    headers: Vec::new(),
                },
            },
            RuleEntry {
                id: "mr-redirect".to_string(),
                name: "Map Remote to Upstream A".to_string(),
                enabled: true,
                source: RuleSource::User,
                priority: 150,
                match_spec: MatchSpec {
                    host_glob: Some("staging.phase5.test".to_string()),
                    path_glob: Some("/v1/*".to_string()),
                    method: None,
                },
                action: RuleAction::MapRemote {
                    target_scheme: Some("http".to_string()),
                    target_host: "127.0.0.1".to_string(),
                    target_port: Some(port_a),
                    path_prefix_from: Some("/v1".to_string()),
                    path_prefix_to: Some(String::new()),
                    preserve_original_host_header: false,
                },
            },
        ],
        ..ProxyServerConfig::default()
    })
    .await?;

    // 1. Offline HTTPS Map Local succeeds with apply_traffic_rules: true
    let ml_hit = server
        .send_composed_request(ComposeRequestSpec {
            parent_flow_id: None,
            source: None,
            method: "GET".to_string(),
            url: "https://offline.phase5.test/api/config".to_string(),
            headers: Vec::new(),
            cookies: Vec::new(),
            body_text: None,
            body_base64: None,
            apply_traffic_rules: true,
            follow_redirects: false,
            timeout_ms: 5_000,
        })
        .await?;
    assert_eq!(ml_hit.status_code, 200);
    assert_eq!(ml_hit.matched_rule_id.as_deref(), Some("ml-offline"));
    assert_eq!(ml_hit.matched_rule_action.as_deref(), Some("map_local"));
    assert_eq!(
        ml_hit.body_decoded_utf8.as_deref(),
        Some(r#"{"mocked":true,"source":"map-local"}"#)
    );

    // 2. apply_traffic_rules: false bypasses Map Local and hits the real upstream!
    let live_bypass = server
        .send_composed_request(ComposeRequestSpec {
            parent_flow_id: None,
            source: None,
            method: "GET".to_string(),
            url: format!("http://127.0.0.1:{port_a}/real-endpoint"),
            headers: Vec::new(),
            cookies: Vec::new(),
            body_text: None,
            body_base64: None,
            apply_traffic_rules: false,
            follow_redirects: false,
            timeout_ms: 5_000,
        })
        .await?;
    assert_eq!(live_bypass.status_code, 200);
    assert_eq!(live_bypass.matched_rule_id, None);
    assert_eq!(
        live_bypass.body_decoded_utf8.as_deref(),
        Some(r#"{"origin":"real-upstream-a"}"#)
    );

    // 3. Map Remote redirects offline staging host to local upstream A
    let mr_hit = server
        .send_composed_request(ComposeRequestSpec {
            parent_flow_id: None,
            source: None,
            method: "GET".to_string(),
            url: "https://staging.phase5.test/v1/health".to_string(),
            headers: Vec::new(),
            cookies: Vec::new(),
            body_text: None,
            body_base64: None,
            apply_traffic_rules: true,
            follow_redirects: false,
            timeout_ms: 5_000,
        })
        .await?;
    assert_eq!(mr_hit.status_code, 200);
    assert_eq!(mr_hit.matched_rule_id.as_deref(), Some("mr-redirect"));
    assert_eq!(mr_hit.matched_rule_action.as_deref(), Some("map_remote"));
    assert_eq!(
        mr_hit.body_decoded_utf8.as_deref(),
        Some(r#"{"origin":"real-upstream-a"}"#)
    );

    // 4. Cross-origin 303 redirect converts POST->GET and strips Authorization & Cookie!
    let redir_res = server
        .send_composed_request(ComposeRequestSpec {
            parent_flow_id: None,
            source: None,
            method: "POST".to_string(),
            url: format!("http://127.0.0.1:{port_a}/redir"),
            headers: vec![
                ComposeKeyValue {
                    key: "Authorization".to_string(),
                    value: "Bearer top-secret".to_string(),
                    enabled: true,
                },
                ComposeKeyValue {
                    key: "X-Keep".to_string(),
                    value: "preserved".to_string(),
                    enabled: true,
                },
            ],
            cookies: vec![ComposeCookiePair {
                name: "session".to_string(),
                value: "secret-cookie".to_string(),
                enabled: true,
            }],
            body_text: Some("post-body".to_string()),
            body_base64: None,
            apply_traffic_rules: false,
            follow_redirects: true,
            timeout_ms: 5_000,
        })
        .await?;
    assert_eq!(redir_res.status_code, 200);
    let redir_json: Value = serde_json::from_str(
        redir_res
            .body_decoded_utf8
            .as_deref()
            .ok_or("missing redirect response body")?,
    )?;
    assert_eq!(redir_json["origin"], "upstream-b");
    assert_eq!(redir_json["method"], "GET");
    assert_eq!(redir_json["path"], "/final");
    assert_eq!(redir_json["has_auth"], false);
    assert_eq!(redir_json["has_cookie"], false);
    assert_eq!(redir_json["x_keep"], "preserved");

    server.shutdown().await;
    task_a.abort();
    task_b.abort();
    Ok(())
}

#[tokio::test]
async fn live_mcp_http_sniff_mock_replay_and_cleanup() -> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDirGuard::new("mcp-e2e")?;
    let server_tls = generate_self_signed_tls_server_config(&["localhost"])?;
    let acceptor = TlsAcceptor::from(server_tls);
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await?;
    let upstream_port = upstream_listener.local_addr()?.port();

    let upstream_task = tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = upstream_listener.accept().await else {
                break;
            };
            let acc = acceptor.clone();
            tokio::spawn(async move {
                let Ok(tls) = acc.accept(tcp).await else {
                    return;
                };
                let svc = service_fn(|_req: Request<Incoming>| async move {
                    let body = json!({
                        "data": {
                            "items": [
                                { "sku": "IPHONE-16", "price": 999 }
                            ]
                        }
                    });
                    let mut resp = Response::new(Full::new(Bytes::from(
                        serde_json::to_vec(&body).unwrap_or_default(),
                    )));
                    resp.headers_mut().insert(
                        header::CONTENT_TYPE,
                        header::HeaderValue::from_static("application/json"),
                    );
                    Ok::<_, std::convert::Infallible>(resp)
                });
                let _ = server_h1::Builder::new()
                    .serve_connection(TokioIo::new(tls), svc)
                    .await;
            });
        }
    });

    let server = ProxyServer::start(ProxyServerConfig {
        listen_port: 0,
        runtime_dir: Some(dir.path.clone()),
        ssl_proxying_enabled: true,
        initial_rules: vec![ssl_include_rule("ssl-local", "127.0.0.1")],
        insecure_upstream: true,
        ..ProxyServerConfig::default()
    })
    .await?;

    let proxy_addr = server.discovery().proxy_ipv4.clone();
    let control_addr = server.discovery().control_addr.clone();
    let token = server.discovery().auth_token.clone();
    let ca_der = CertificateDer::from(fs::read(server.ca().cert_der_path())?);

    // 1. Initialize MCP session + notification + tools/list + GET /api/v1/mcp/status
    let (init_st, init_val) = mcp_call_http(
        &control_addr,
        &token,
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "clientInfo": { "name": "antigravity-e2e", "version": "1.0" }
            }
        }),
    )
    .await?;
    assert_eq!(init_st, StatusCode::OK);
    let init_resp = init_val.ok_or("missing initialize response")?;
    assert_eq!(init_resp["result"]["protocolVersion"], "2025-03-26");
    assert_eq!(init_resp["result"]["serverInfo"]["name"], "netpane-mcp");

    let (notif_st, notif_val) = mcp_call_http(
        &control_addr,
        &token,
        json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        }),
    )
    .await?;
    assert_eq!(notif_st, StatusCode::ACCEPTED);
    assert!(notif_val.is_none());

    let (list_st, list_val) = mcp_call_http(
        &control_addr,
        &token,
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/list",
            "params": {}
        }),
    )
    .await?;
    assert_eq!(list_st, StatusCode::OK);
    let tools = list_val
        .as_ref()
        .and_then(|v| v["result"]["tools"].as_array())
        .ok_or("missing tools array")?;
    assert_eq!(tools.len(), 20);

    let (mcp_st_code, mcp_st_bytes) =
        control_request(&control_addr, &token, "GET", "/api/v1/mcp/status", None).await?;
    assert_eq!(mcp_st_code, StatusCode::OK);
    let mcp_status: McpServerStatus = serde_json::from_slice(&mcp_st_bytes)?;
    assert_eq!(
        mcp_status.cli_binary_hint,
        proxy_engine::mcp::resolve_cli_binary_hint()
    );
    assert!(!mcp_status.cli_binary_hint.is_empty());
    assert!(!mcp_status.cli_binary_hint.ends_with(" mcp"));
    assert_eq!(
        mcp_status.last_client_name.as_deref(),
        Some("antigravity-e2e")
    );
    assert!(mcp_status.total_mcp_requests >= 3);

    // 2. Concurrent simulated iOS CFNetwork HTTPS request sniffed via wait_for_flow!
    let proxy_for_ios = proxy_addr.clone();
    let ca_for_ios = ca_der.clone();
    let ios_req_task = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(80)).await;
        let req = Request::builder()
            .method("GET")
            .uri("/api/catalog")
            .header(header::HOST, format!("127.0.0.1:{upstream_port}"))
            .header(
                header::USER_AGENT,
                "ShopApp/4.2 CFNetwork/1496.0.7 Darwin/23.5.0",
            )
            .body(Full::new(Bytes::new()))
            .map_err(|e| e.to_string())?;
        send_https_via_proxy(
            &proxy_for_ios,
            ca_for_ios,
            &format!("127.0.0.1:{upstream_port}"),
            "127.0.0.1",
            req,
        )
        .await
        .map_err(|e| e.to_string())
    });

    let (_, wait_rpc) = mcp_call_http(
        &control_addr,
        &token,
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "wait_for_flow",
                "arguments": {
                    "host_glob": "127.0.0.1",
                    "path_glob": "/api/catalog",
                    "method": "GET",
                    "timeout_ms": 5000
                }
            }
        }),
    )
    .await?;
    let (wait_err, wait_payload) = parse_mcp_tool_text(wait_rpc.as_ref().ok_or("missing wait")?)?;
    assert!(!wait_err);
    assert_eq!(wait_payload["timed_out"], false);
    let sniffed_id = wait_payload["matched"]["id"]
        .as_u64()
        .ok_or("missing matched.id")?;
    assert!(
        wait_payload["response_body_preview_utf8"]
            .as_str()
            .is_some_and(|s| s.contains("IPHONE-16"))
    );
    let _ = ios_req_task.await?;

    // 3. list_flows with client_filter = "ios_simulator" + inspect_flow with json_pointer
    let (_, list_flows_rpc) = mcp_call_http(
        &control_addr,
        &token,
        json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "list_flows",
                "arguments": { "client_filter": "ios_simulator" }
            }
        }),
    )
    .await?;
    let (lf_err, lf_payload) =
        parse_mcp_tool_text(list_flows_rpc.as_ref().ok_or("missing list_flows")?)?;
    assert!(!lf_err);
    assert_eq!(lf_payload["total_matched"], 1);
    assert_eq!(lf_payload["flows"][0]["id"], sniffed_id);

    let (_, inspect_rpc) = mcp_call_http(
        &control_addr,
        &token,
        json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "inspect_flow",
                "arguments": {
                    "flow_id": sniffed_id,
                    "json_pointer": "/data/items/0/sku"
                }
            }
        }),
    )
    .await?;
    let (ins_err, ins_payload) =
        parse_mcp_tool_text(inspect_rpc.as_ref().ok_or("missing inspect_flow")?)?;
    assert!(!ins_err);
    assert_eq!(ins_payload["json_pointer_value"], "IPHONE-16");

    // 4. Inject inline JSON Map Local mock via upsert_map_local_mock
    let (_, upsert_rpc) = mcp_call_http(
        &control_addr,
        &token,
        json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {
                "name": "upsert_map_local_mock",
                "arguments": {
                    "rule_id": "mcp-catalog-mock",
                    "host_glob": "127.0.0.1",
                    "path_glob": "/api/catalog",
                    "method": "GET",
                    "status_code": 200,
                    "body_json": {
                        "data": {
                            "items": [
                                { "sku": "MOCKED-PRO", "price": 1 }
                            ]
                        }
                    }
                }
            }
        }),
    )
    .await?;
    let (up_err, up_payload) = parse_mcp_tool_text(upsert_rpc.as_ref().ok_or("missing upsert")?)?;
    assert!(!up_err);
    assert_eq!(up_payload["rule"]["source"], "mcp");
    assert_eq!(up_payload["active_mcp_mock_count"], 1);
    let mock_file_path = up_payload["rule"]["action"]["local_path"]
        .as_str()
        .ok_or("missing local_path")?
        .to_string();
    assert!(PathBuf::from(&mock_file_path).exists());

    // 5. Next live HTTPS request immediately receives mocked JSON with zero restart!
    let mocked_req = Request::builder()
        .method("GET")
        .uri("/api/catalog")
        .header(header::HOST, format!("127.0.0.1:{upstream_port}"))
        .body(Full::new(Bytes::new()))?;
    let (mocked_st, mocked_bytes) = send_https_via_proxy(
        &proxy_addr,
        ca_der,
        &format!("127.0.0.1:{upstream_port}"),
        "127.0.0.1",
        mocked_req,
    )
    .await?;
    assert_eq!(mocked_st, StatusCode::OK);
    let mocked_json: Value = serde_json::from_slice(&mocked_bytes)?;
    assert_eq!(mocked_json["data"]["items"][0]["sku"], "MOCKED-PRO");

    // 6. Replay with MCP send_request (clone_flow_id) -> hits mock and tags source == "mcp"
    let (_, replay_rpc) = mcp_call_http(
        &control_addr,
        &token,
        json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {
                "name": "send_request",
                "arguments": {
                    "clone_flow_id": sniffed_id,
                    "apply_traffic_rules": true
                }
            }
        }),
    )
    .await?;
    let (rep_err, rep_payload) =
        parse_mcp_tool_text(replay_rpc.as_ref().ok_or("missing send_request")?)?;
    assert!(!rep_err);
    assert_eq!(rep_payload["status_code"], 200);
    assert_eq!(rep_payload["matched_rule_id"], "mcp-catalog-mock");
    let replayed_flow_id = rep_payload["recorded_flow_id"]
        .as_u64()
        .ok_or("missing recorded_flow_id")?;
    let replayed_summary = server.store().get_summary(replayed_flow_id)?;
    assert_eq!(replayed_summary.source.as_deref(), Some("mcp"));
    assert_eq!(replayed_summary.parent_flow_id, Some(sniffed_id));

    // 7. toggle_mock and clear_agent_mocks wipe rule + managed mock file
    let (_, tog_rpc) = mcp_call_http(
        &control_addr,
        &token,
        json!({
            "jsonrpc": "2.0",
            "id": 8,
            "method": "tools/call",
            "params": {
                "name": "toggle_mock",
                "arguments": { "rule_id": "mcp-catalog-mock", "enabled": false }
            }
        }),
    )
    .await?;
    let (tog_err, tog_payload) =
        parse_mcp_tool_text(tog_rpc.as_ref().ok_or("missing toggle_mock")?)?;
    assert!(!tog_err);
    assert_eq!(tog_payload["rule"]["enabled"], false);

    let (_, clear_rpc) = mcp_call_http(
        &control_addr,
        &token,
        json!({
            "jsonrpc": "2.0",
            "id": 9,
            "method": "tools/call",
            "params": { "name": "clear_agent_mocks", "arguments": {} }
        }),
    )
    .await?;
    let (clr_err, clr_payload) =
        parse_mcp_tool_text(clear_rpc.as_ref().ok_or("missing clear_agent_mocks")?)?;
    assert!(!clr_err);
    assert_eq!(clr_payload["removed_count"], 1);
    assert_eq!(clr_payload["active_mcp_mock_count"], 0);
    assert!(!PathBuf::from(&mock_file_path).exists());

    server.shutdown().await;
    upstream_task.abort();
    Ok(())
}

#[tokio::test]
async fn p5_audit_bounded_stream_early_drop_and_truncation_flags()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDirGuard::new("audit-p0-4")?;

    // Infinite chunked stream server: sends 2 KiB chunks every 10ms forever until client drops.
    let stream_listener = TcpListener::bind("127.0.0.1:0").await?;
    let stream_port = stream_listener.local_addr()?.port();
    let stream_task = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = stream_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut req_buf = [0u8; 1024];
                let _ = sock.read(&mut req_buf).await;
                let head = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\n\r\n";
                if sock.write_all(head).await.is_err() {
                    return;
                }
                let chunk_data = vec![b'X'; 2048];
                let chunk_header = format!("{:x}\r\n", chunk_data.len());
                loop {
                    if sock.write_all(chunk_header.as_bytes()).await.is_err()
                        || sock.write_all(&chunk_data).await.is_err()
                        || sock.write_all(b"\r\n").await.is_err()
                    {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            });
        }
    });

    // 1. Small capture cap (4 KiB): infinite stream must terminate promptly and mark truncated in BOTH result and FlowStore!
    let server_cap = ProxyServer::start(ProxyServerConfig {
        listen_port: 0,
        runtime_dir: Some(dir.path.join("cap")),
        max_body_capture_bytes: 4096,
        ..ProxyServerConfig::default()
    })
    .await?;

    let started = std::time::Instant::now();
    let res = server_cap
        .send_composed_request(ComposeRequestSpec {
            parent_flow_id: None,
            source: None,
            method: "GET".to_string(),
            url: format!("http://127.0.0.1:{stream_port}/infinite"),
            headers: Vec::new(),
            cookies: Vec::new(),
            body_text: None,
            body_base64: None,
            apply_traffic_rules: false,
            follow_redirects: false,
            timeout_ms: 5_000,
        })
        .await?;
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_secs(2),
        "infinite stream should drop immediately at capture cap, took {elapsed:?}"
    );
    assert_eq!(res.status_code, 200);
    assert!(
        res.body_truncated,
        "ComposeResponseResult.body_truncated must be true"
    );
    assert_eq!(res.body_bytes_len, 4096);

    let detail = server_cap.store().get_detail(res.recorded_flow_id)?;
    assert!(
        detail.response_body.truncated,
        "FlowStore response_body.truncated must be true when capture cap truncates"
    );
    assert!(detail.response_body.total_wire_bytes > 4096);
    server_cap.shutdown().await;
    stream_task.abort();

    // 2. 600 KiB body under 16 MiB capture cap triggers 512 KiB inline preview cap -> truncated=true in both!
    let big_listener = TcpListener::bind("127.0.0.1:0").await?;
    let big_port = big_listener.local_addr()?.port();
    let big_task = tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = big_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let svc = service_fn(|_req: Request<Incoming>| async move {
                    let body = vec![b'Z'; 600 * 1024];
                    let mut resp = Response::new(Full::new(Bytes::from(body)));
                    resp.headers_mut().insert(
                        header::CONTENT_TYPE,
                        header::HeaderValue::from_static("text/plain"),
                    );
                    Ok::<_, std::convert::Infallible>(resp)
                });
                let _ = server_h1::Builder::new()
                    .serve_connection(TokioIo::new(tcp), svc)
                    .await;
            });
        }
    });

    let server_preview = ProxyServer::start(ProxyServerConfig {
        listen_port: 0,
        runtime_dir: Some(dir.path.join("preview")),
        ..ProxyServerConfig::default()
    })
    .await?;

    let big_res = server_preview
        .send_composed_request(ComposeRequestSpec {
            parent_flow_id: None,
            source: None,
            method: "GET".to_string(),
            url: format!("http://127.0.0.1:{big_port}/big"),
            headers: Vec::new(),
            cookies: Vec::new(),
            body_text: None,
            body_base64: None,
            apply_traffic_rules: false,
            follow_redirects: false,
            timeout_ms: 5_000,
        })
        .await?;
    assert!(big_res.body_truncated);
    assert_eq!(big_res.body_bytes_len, 600 * 1024);
    let big_detail = server_preview
        .store()
        .get_detail(big_res.recorded_flow_id)?;
    assert!(big_detail.response_body.truncated);

    server_preview.shutdown().await;
    big_task.abort();
    Ok(())
}

#[tokio::test]
async fn p5_audit_mcp_rule_isolation_private_path_guard_and_fast_client_filter()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDirGuard::new("audit-mcp-sec")?;
    let runtime_dir = dir.path.join("data");
    let external_dir = dir.path.join("external");
    fs::create_dir_all(&external_dir)?;
    let external_fixture = external_dir.join("ok-fixture.json");
    fs::write(&external_fixture, br#"{"external":true}"#)?;

    let user_rule = RuleEntry {
        id: "user-protected-rule".to_string(),
        name: "User Protected Rule".to_string(),
        enabled: true,
        source: RuleSource::User,
        priority: 300,
        match_spec: MatchSpec {
            host_glob: Some("protected.test".to_string()),
            path_glob: Some("/v1/*".to_string()),
            method: Some("GET".to_string()),
        },
        action: RuleAction::MapLocal {
            local_path: external_fixture.display().to_string(),
            status_code: 200,
            headers: Vec::new(),
        },
    };

    let server = ProxyServer::start(ProxyServerConfig {
        listen_port: 0,
        runtime_dir: Some(runtime_dir.clone()),
        initial_rules: vec![user_rule],
        ..ProxyServerConfig::default()
    })
    .await?;

    let control_addr = server.discovery().control_addr.clone();
    let token = server.discovery().auth_token.clone();

    // 1. P0-3 / P1-UI: cli_binary_hint must resolve cleanly without trailing " mcp".
    let hint = server.mcp_status().cli_binary_hint;
    assert_eq!(hint, proxy_engine::mcp::resolve_cli_binary_hint());
    assert!(!hint.ends_with(" mcp"));

    // 2. P1-2: MCP cannot overwrite, toggle, or delete a User rule!
    let (_, ov_rpc) = mcp_call_http(
        &control_addr,
        &token,
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "upsert_map_local_mock",
                "arguments": {
                    "rule_id": "user-protected-rule",
                    "host_glob": "protected.test",
                    "body_json": { "hijacked": true }
                }
            }
        }),
    )
    .await?;
    let (ov_err, _) = parse_mcp_tool_text(ov_rpc.as_ref().ok_or("missing ov")?)?;
    assert!(
        ov_err,
        "MCP must refuse to overwrite a RuleSource::User rule"
    );

    let (_, tog_rpc) = mcp_call_http(
        &control_addr,
        &token,
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "toggle_mock",
                "arguments": { "rule_id": "user-protected-rule", "enabled": false }
            }
        }),
    )
    .await?;
    let (tog_err, _) = parse_mcp_tool_text(tog_rpc.as_ref().ok_or("missing tog")?)?;
    assert!(tog_err, "MCP must refuse to toggle a RuleSource::User rule");

    let (_, rem_rpc) = mcp_call_http(
        &control_addr,
        &token,
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "remove_mock",
                "arguments": { "rule_id": "user-protected-rule" }
            }
        }),
    )
    .await?;
    let (rem_err, _) = parse_mcp_tool_text(rem_rpc.as_ref().ok_or("missing rem")?)?;
    assert!(rem_err, "MCP must refuse to remove a RuleSource::User rule");

    // User rule is completely untouched and still enabled!
    let snap = server.rules_snapshot();
    let kept_user = snap
        .rules
        .iter()
        .find(|r| r.id == "user-protected-rule")
        .ok_or("user rule must still exist")?;
    assert!(kept_user.enabled);
    assert_eq!(kept_user.source, RuleSource::User);

    // 3. P1-2: MCP cannot map runtime.json, ca-key.pem, traversal out of mocks/, or a directory!
    let forbidden_paths = [
        runtime_dir.join("runtime.json"),
        runtime_dir.join("ca").join("ca-key.pem"),
        runtime_dir.join("mocks").join("..").join("runtime.json"),
        external_dir.clone(),
        runtime_dir.join("mocks"),
    ];
    for (idx, bad_path) in forbidden_paths.iter().enumerate() {
        let (_, rpc) = mcp_call_http(
            &control_addr,
            &token,
            json!({
                "jsonrpc": "2.0",
                "id": 10 + idx,
                "method": "tools/call",
                "params": {
                    "name": "upsert_map_local_mock",
                    "arguments": {
                        "rule_id": format!("mcp-bad-path-{idx}"),
                        "host_glob": "leak.test",
                        "local_file_path": bad_path.display().to_string()
                    }
                }
            }),
        )
        .await?;
        let (is_err, payload) = parse_mcp_tool_text(rpc.as_ref().ok_or("missing bad path rpc")?)?;
        assert!(
            is_err,
            "MCP must reject forbidden local_file_path {}: {payload}",
            bad_path.display()
        );
    }

    // Valid external fixture file IS allowed.
    let (_, ok_rpc) = mcp_call_http(
        &control_addr,
        &token,
        json!({
            "jsonrpc": "2.0",
            "id": 20,
            "method": "tools/call",
            "params": {
                "name": "upsert_map_local_mock",
                "arguments": {
                    "rule_id": "mcp-external-ok",
                    "host_glob": "allowed.test",
                    "local_file_path": external_fixture.display().to_string()
                }
            }
        }),
    )
    .await?;
    let (ok_err, _) = parse_mcp_tool_text(ok_rpc.as_ref().ok_or("missing ok rpc")?)?;
    assert!(!ok_err, "external fixture file should be allowed");

    // 4. P0-2: list_flows with client_filter reads only in-memory client_addr + User-Agent (zero decompression).
    let flow_id = server.store().create_flow(flow_store::NewFlowInput {
        kind: proxy_domain::FlowKind::Http,
        method: "GET".to_string(),
        scheme: "https".to_string(),
        host: "mobile.fast.test".to_string(),
        port: 443,
        path: "/v1/feed".to_string(),
        client_addr: "10.0.2.2:50123".to_string(),
        started_at_ms: 1_700_000_000_000,
        request_headers: vec![("User-Agent".to_string(), "okhttp/4.12.0".to_string())],
        request_content_encoding: None,
    });
    server.store().set_response_head(
        flow_id,
        200,
        vec![("Content-Encoding".to_string(), "gzip".to_string())],
        Some("application/json".to_string()),
        Some("gzip".to_string()),
        None,
        None,
    );
    // Deliberately write corrupt gzip bytes to the arena; fast path never touches or decompresses them.
    server
        .store()
        .append_body_chunk(flow_id, flow_store::BodyPart::Response, b"corrupt-gzip")?;

    let (_, lf_rpc) = mcp_call_http(
        &control_addr,
        &token,
        json!({
            "jsonrpc": "2.0",
            "id": 30,
            "method": "tools/call",
            "params": {
                "name": "list_flows",
                "arguments": { "client_filter": "android" }
            }
        }),
    )
    .await?;
    let (lf_err, lf_payload) = parse_mcp_tool_text(lf_rpc.as_ref().ok_or("missing lf")?)?;
    assert!(!lf_err);
    assert_eq!(lf_payload["total_matched"], 1);
    assert_eq!(lf_payload["flows"][0]["id"], flow_id);

    server.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn p5_audit_compose_control_char_sanitization_and_redirect_hop_rule_reset()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDirGuard::new("audit-compose-sec")?;

    // Upstream B (final target, matches NO rules)
    let listener_b = TcpListener::bind("127.0.0.1:0").await?;
    let port_b = listener_b.local_addr()?.port();
    let task_b = tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener_b.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let svc = service_fn(|_req: Request<Incoming>| async move {
                    Ok::<_, std::convert::Infallible>(Response::new(Full::new(Bytes::from_static(
                        b"final-ok",
                    ))))
                });
                let _ = server_h1::Builder::new()
                    .serve_connection(TokioIo::new(tcp), svc)
                    .await;
            });
        }
    });

    // Upstream A (redirect source hit via MapRemote on hop 0)
    let listener_a = TcpListener::bind("127.0.0.1:0").await?;
    let port_a = listener_a.local_addr()?.port();
    let task_a = tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener_a.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let svc = service_fn(move |_req: Request<Incoming>| async move {
                    let mut resp = Response::new(Full::new(Bytes::new()));
                    *resp.status_mut() = StatusCode::SEE_OTHER;
                    if let Ok(loc) =
                        header::HeaderValue::from_str(&format!("http://127.0.0.1:{port_b}/done"))
                    {
                        resp.headers_mut().insert(header::LOCATION, loc);
                    }
                    Ok::<_, std::convert::Infallible>(resp)
                });
                let _ = server_h1::Builder::new()
                    .serve_connection(TokioIo::new(tcp), svc)
                    .await;
            });
        }
    });

    let server = ProxyServer::start(ProxyServerConfig {
        listen_port: 0,
        runtime_dir: Some(dir.path.clone()),
        initial_rules: vec![RuleEntry {
            id: "mr-hop0".to_string(),
            name: "Map Remote Hop 0".to_string(),
            enabled: true,
            source: RuleSource::User,
            priority: 200,
            match_spec: MatchSpec {
                host_glob: Some("hop0.phase5.test".to_string()),
                path_glob: Some("/start".to_string()),
                method: None,
            },
            action: RuleAction::MapRemote {
                target_scheme: Some("http".to_string()),
                target_host: "127.0.0.1".to_string(),
                target_port: Some(port_a),
                path_prefix_from: None,
                path_prefix_to: None,
                preserve_original_host_header: false,
            },
        }],
        ..ProxyServerConfig::default()
    })
    .await?;

    let control_addr = server.discovery().control_addr.clone();
    let token = server.discovery().auth_token.clone();

    // 1. P1-3: CR/LF/NUL in header/cookie and ';' in cookie name return 400 Bad Request!
    let bad_specs = [
        ComposeRequestSpec {
            parent_flow_id: None,
            source: None,
            method: "GET".to_string(),
            url: format!("http://127.0.0.1:{port_b}/ok"),
            headers: vec![ComposeKeyValue {
                key: "X-Bad\r\nName".to_string(),
                value: "1".to_string(),
                enabled: true,
            }],
            cookies: Vec::new(),
            body_text: None,
            body_base64: None,
            apply_traffic_rules: false,
            follow_redirects: false,
            timeout_ms: 5_000,
        },
        ComposeRequestSpec {
            parent_flow_id: None,
            source: None,
            method: "GET".to_string(),
            url: format!("http://127.0.0.1:{port_b}/ok"),
            headers: vec![ComposeKeyValue {
                key: "X-Ok".to_string(),
                value: "val\nInjected: 1".to_string(),
                enabled: true,
            }],
            cookies: Vec::new(),
            body_text: None,
            body_base64: None,
            apply_traffic_rules: false,
            follow_redirects: false,
            timeout_ms: 5_000,
        },
        ComposeRequestSpec {
            parent_flow_id: None,
            source: None,
            method: "GET".to_string(),
            url: format!("http://127.0.0.1:{port_b}/ok"),
            headers: Vec::new(),
            cookies: vec![ComposeCookiePair {
                name: "sid; admin=true".to_string(),
                value: "1".to_string(),
                enabled: true,
            }],
            body_text: None,
            body_base64: None,
            apply_traffic_rules: false,
            follow_redirects: false,
            timeout_ms: 5_000,
        },
        ComposeRequestSpec {
            parent_flow_id: None,
            source: None,
            method: "GET".to_string(),
            url: format!("http://127.0.0.1:{port_b}/ok"),
            headers: Vec::new(),
            cookies: vec![ComposeCookiePair {
                name: "sid".to_string(),
                value: "abc\0def".to_string(),
                enabled: true,
            }],
            body_text: None,
            body_base64: None,
            apply_traffic_rules: false,
            follow_redirects: false,
            timeout_ms: 5_000,
        },
    ];

    for bad_spec in bad_specs {
        let (st, _) = control_request(
            &control_addr,
            &token,
            "POST",
            "/api/v1/compose/send",
            Some(serde_json::to_vec(&bad_spec)?),
        )
        .await?;
        assert_eq!(
            st,
            StatusCode::BAD_REQUEST,
            "control chars or ';' in cookie name must return 400 Bad Request"
        );
    }

    // 2. P1-5: Hop 0 matches mr-hop0, redirects to hop 1 (no rule match) -> rule metadata MUST reset to None!
    let res = server
        .send_composed_request(ComposeRequestSpec {
            parent_flow_id: None,
            source: None,
            method: "GET".to_string(),
            url: "http://hop0.phase5.test/start".to_string(),
            headers: Vec::new(),
            cookies: Vec::new(),
            body_text: None,
            body_base64: None,
            apply_traffic_rules: true,
            follow_redirects: true,
            timeout_ms: 5_000,
        })
        .await?;
    assert_eq!(res.status_code, 200);
    assert_eq!(res.body_decoded_utf8.as_deref(), Some("final-ok"));
    assert_eq!(
        res.matched_rule_id, None,
        "hop-0 matched_rule_id must not leak onto non-matching redirect hop"
    );
    assert_eq!(
        res.matched_rule_action, None,
        "hop-0 matched_rule_action must not leak onto non-matching redirect hop"
    );
    let summary = server.store().get_summary(res.recorded_flow_id)?;
    assert_eq!(summary.matched_rule_id, None);
    assert_eq!(summary.matched_rule_action, None);

    server.shutdown().await;
    task_a.abort();
    task_b.abort();
    Ok(())
}
