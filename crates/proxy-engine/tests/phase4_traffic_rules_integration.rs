use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use http::{Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::client::conn::http1 as client_h1;
use hyper::server::conn::http1 as server_h1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use proxy_domain::{BlockMode, FlowDetail, FlowKind, MatchSpec, RuleAction, RuleEntry, RuleSource};
use proxy_engine::{ProxyServer, ProxyServerConfig};
use rcgen::{CertificateParams, KeyPair, SanType};
use rustls::RootCertStore;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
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
            std::env::temp_dir().join(format!("netpane-p4-{label}-{}-{id}", std::process::id()));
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
    alpn: Vec<Vec<u8>>,
) -> Result<Arc<rustls::ClientConfig>, Box<dyn std::error::Error>> {
    proxy_engine::tls::ensure_crypto_provider();
    let mut roots = RootCertStore::empty();
    roots.add(ca_der)?;
    let mut cfg = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = alpn;
    Ok(Arc::new(cfg))
}

fn generate_self_signed_tls_server_config(
    dns_names: &[&str],
) -> Result<(Arc<rustls::ServerConfig>, CertificateDer<'static>), Box<dyn std::error::Error>> {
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
        .with_single_cert(vec![cert_der.clone()], key_der)?;
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok((Arc::new(cfg), cert_der))
}

async fn raw_connect(
    proxy_addr: &str,
    authority: &str,
) -> Result<(TcpStream, String), Box<dyn std::error::Error>> {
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
    let head = String::from_utf8_lossy(&buf).into_owned();
    Ok((tcp, head))
}

async fn connect_200(
    proxy_addr: &str,
    authority: &str,
) -> Result<TcpStream, Box<dyn std::error::Error>> {
    let (tcp, head) = raw_connect(proxy_addr, authority).await?;
    if !head.starts_with("HTTP/1.1 200") {
        return Err(format!("CONNECT {authority} did not return 200: {head}").into());
    }
    Ok(tcp)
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

fn make_rule(
    id: &str,
    priority: i32,
    host_glob: Option<&str>,
    path_glob: Option<&str>,
    method: Option<&str>,
    action: RuleAction,
) -> RuleEntry {
    RuleEntry {
        id: id.to_string(),
        name: id.to_string(),
        enabled: true,
        source: RuleSource::User,
        priority,
        match_spec: MatchSpec {
            host_glob: host_glob.map(ToString::to_string),
            path_glob: path_glob.map(ToString::to_string),
            method: method.map(ToString::to_string),
        },
        action,
    }
}

#[tokio::test]
async fn offline_https_map_local_serves_files_directories_and_blocks_traversal()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = TempDirGuard::new("map-local")?;
    let mock_json_path = tmp.path.join("profile.json");
    fs::write(&mock_json_path, r#"{"user":"leonard","offline":true}"#)?;

    let static_dir = tmp.path.join("static");
    fs::create_dir_all(static_dir.join("js"))?;
    fs::write(static_dir.join("index.html"), "<h1>Offline Index</h1>")?;
    fs::write(static_dir.join("js").join("app.js"), "console.log('ok');")?;
    fs::write(tmp.path.join("secret.txt"), "TOP-SECRET-DO-NOT-LEAK")?;

    // Notice: NO SslInclude rule at all! Auto-SSL-MITM + Lazy MITM must work completely offline!
    let rules = vec![
        make_rule(
            "ml-profile",
            200,
            Some("offline.netpane.invalid"),
            Some("/api/profile.json"),
            None,
            RuleAction::MapLocal {
                local_path: mock_json_path.to_string_lossy().into_owned(),
                status_code: 200,
                headers: vec![("X-Netpane-Mock".to_string(), "profile-v1".to_string())],
            },
        ),
        make_rule(
            "ml-static-dir",
            100,
            Some("offline.netpane.invalid"),
            Some("/static/*"),
            Some("GET"),
            RuleAction::MapLocal {
                local_path: static_dir.to_string_lossy().into_owned(),
                status_code: 200,
                headers: Vec::new(),
            },
        ),
    ];

    let server = ProxyServer::start(ProxyServerConfig {
        listen_port: 0,
        bind_ipv6_loopback: false,
        control_port: 0,
        runtime_dir: Some(tmp.path.join("runtime")),
        initial_rules: rules,
        ..ProxyServerConfig::default()
    })
    .await?;

    let ca_der = CertificateDer::from(server.ca().ca_der().to_vec());
    let client_tls = build_client_tls_config(ca_der, vec![b"http/1.1".to_vec()])?;
    let connector = TlsConnector::from(client_tls);

    let mut flow_rx = server.subscribe_flows();

    // 1. Offline HTTPS file mapping (POST with request body -> verifies both req & res body captured!)
    let tcp = connect_200(
        &server.discovery().proxy_ipv4,
        "offline.netpane.invalid:443",
    )
    .await?;
    let tls = connector
        .connect(
            ServerName::try_from("offline.netpane.invalid".to_string())?,
            tcp,
        )
        .await?;
    let (mut sender, conn) = client_h1::Builder::new()
        .handshake(TokioIo::new(tls))
        .await?;
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let req1 = Request::builder()
        .method("POST")
        .uri("/api/profile.json")
        .header(header::HOST, "offline.netpane.invalid")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from_static(br#"{"ping":"hello"}"#)))?;
    let resp1 = sender.send_request(req1).await?;
    assert_eq!(resp1.status(), StatusCode::OK);
    assert_eq!(
        resp1
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some("application/json")
    );
    assert_eq!(
        resp1
            .headers()
            .get("x-netpane-mock")
            .and_then(|v| v.to_str().ok()),
        Some("profile-v1")
    );
    let body1 = resp1.into_body().collect().await?.to_bytes();
    assert_eq!(body1.as_ref(), br#"{"user":"leonard","offline":true}"#);

    let flow1 = tokio::time::timeout(Duration::from_secs(3), flow_rx.recv()).await??;
    assert!(flow1.mitm_decrypted);
    assert_eq!(flow1.matched_rule_id.as_deref(), Some("ml-profile"));
    assert_eq!(flow1.matched_rule_action.as_deref(), Some("map_local"));
    let detail1: FlowDetail = server.store().get_detail(flow1.id)?;
    assert_eq!(
        detail1.request_body.preview_utf8.as_deref(),
        Some(r#"{"ping":"hello"}"#)
    );
    assert_eq!(
        detail1.response_body.preview_utf8.as_deref(),
        Some(r#"{"user":"leonard","offline":true}"#)
    );
    assert!(
        detail1
            .effective_upstream_url
            .as_deref()
            .is_some_and(|u| u.starts_with("file://") && u.ends_with("profile.json")),
        "unexpected effective_upstream_url: {:?}",
        detail1.effective_upstream_url
    );

    // 2. Directory mapping: `/static/js/app.js`
    let req2 = Request::builder()
        .method("GET")
        .uri("/static/js/app.js")
        .header(header::HOST, "offline.netpane.invalid")
        .body(Full::new(Bytes::new()))?;
    let resp2 = sender.send_request(req2).await?;
    assert_eq!(resp2.status(), StatusCode::OK);
    assert_eq!(
        resp2
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some("application/javascript")
    );
    let body2 = resp2.into_body().collect().await?.to_bytes();
    assert_eq!(body2.as_ref(), b"console.log('ok');");
    let _ = tokio::time::timeout(Duration::from_secs(3), flow_rx.recv()).await??;

    // 3. Directory default index: `/static/`
    let req3 = Request::builder()
        .method("GET")
        .uri("/static/")
        .header(header::HOST, "offline.netpane.invalid")
        .body(Full::new(Bytes::new()))?;
    let resp3 = sender.send_request(req3).await?;
    assert_eq!(resp3.status(), StatusCode::OK);
    assert_eq!(
        resp3
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some("text/html; charset=utf-8")
    );
    let body3 = resp3.into_body().collect().await?.to_bytes();
    assert_eq!(body3.as_ref(), b"<h1>Offline Index</h1>");
    let _ = tokio::time::timeout(Duration::from_secs(3), flow_rx.recv()).await??;

    // 4. Path traversal guard: `/static/../../secret.txt` -> 403 Forbidden!
    let req4 = Request::builder()
        .method("GET")
        .uri("/static/../../secret.txt")
        .header(header::HOST, "offline.netpane.invalid")
        .body(Full::new(Bytes::new()))?;
    let resp4 = sender.send_request(req4).await?;
    assert_eq!(resp4.status(), StatusCode::FORBIDDEN);
    let body4 = resp4.into_body().collect().await?.to_bytes();
    assert!(
        !String::from_utf8_lossy(&body4).contains("TOP-SECRET"),
        "secret file content leaked!"
    );
    let _ = tokio::time::timeout(Duration::from_secs(3), flow_rx.recv()).await??;

    // 5. Missing file in directory -> 404 Not Found
    let req5 = Request::builder()
        .method("GET")
        .uri("/static/does-not-exist.txt")
        .header(header::HOST, "offline.netpane.invalid")
        .header(header::CONNECTION, "close")
        .body(Full::new(Bytes::new()))?;
    let resp5 = sender.send_request(req5).await?;
    assert_eq!(resp5.status(), StatusCode::NOT_FOUND);
    let _ = resp5.into_body().collect().await?;

    server.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn cross_scheme_map_remote_rewrites_path_query_host_and_blocks_self_loop()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = TempDirGuard::new("map-remote")?;

    // Start local plain HTTP upstream recording received (path_and_query, host_header)
    let seen_plain = Arc::new(Mutex::new(Vec::<(String, String)>::new()));
    let seen_plain_bg = Arc::clone(&seen_plain);
    let plain_listener = TcpListener::bind("127.0.0.1:0").await?;
    let plain_addr = plain_listener.local_addr()?;

    tokio::spawn(async move {
        while let Ok((tcp, _)) = plain_listener.accept().await {
            let log = Arc::clone(&seen_plain_bg);
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let log = Arc::clone(&log);
                    async move {
                        let pq = req
                            .uri()
                            .path_and_query()
                            .map_or_else(|| "/".to_string(), |v| v.as_str().to_string());
                        let host = req
                            .headers()
                            .get(header::HOST)
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_string();
                        if let Ok(mut guard) = log.lock() {
                            guard.push((pq.clone(), host.clone()));
                        }
                        let payload = format!("local-http path={pq} host={host}");
                        let mut resp = Response::new(Full::new(Bytes::from(payload)));
                        *resp.status_mut() = StatusCode::OK;
                        Ok::<_, std::convert::Infallible>(resp)
                    }
                });
                let _ = server_h1::Builder::new()
                    .serve_connection(TokioIo::new(tcp), svc)
                    .await;
            });
        }
    });

    // Also start local HTTPS upstream to test plain HTTP -> HTTPS MapRemote!
    let (tls_cfg, _) = generate_self_signed_tls_server_config(&["local-tls.internal"])?;
    let tls_listener = TcpListener::bind("127.0.0.1:0").await?;
    let tls_addr = tls_listener.local_addr()?;
    tokio::spawn(async move {
        let acceptor = TlsAcceptor::from(tls_cfg);
        while let Ok((tcp, _)) = tls_listener.accept().await {
            let acc = acceptor.clone();
            tokio::spawn(async move {
                let Ok(tls) = acc.accept(tcp).await else {
                    return;
                };
                let svc = service_fn(|req: Request<Incoming>| async move {
                    let body = format!("local-https path={}", req.uri().path());
                    let mut resp = Response::new(Full::new(Bytes::from(body)));
                    *resp.status_mut() = StatusCode::OK;
                    Ok::<_, std::convert::Infallible>(resp)
                });
                let _ = server_h1::Builder::new()
                    .serve_connection(TokioIo::new(tls), svc)
                    .await;
            });
        }
    });

    let rules = vec![
        make_rule(
            "mr-https-to-http",
            200,
            Some("prod.netpane.invalid"),
            Some("/prod/*"),
            None,
            RuleAction::MapRemote {
                target_scheme: Some("http".to_string()),
                target_host: "127.0.0.1".to_string(),
                target_port: Some(plain_addr.port()),
                path_prefix_from: Some("/prod".to_string()),
                path_prefix_to: Some("".to_string()),
                preserve_original_host_header: false,
            },
        ),
        make_rule(
            "mr-http-to-https",
            150,
            Some("plain.netpane.invalid"),
            Some("/legacy/*"),
            None,
            RuleAction::MapRemote {
                target_scheme: Some("https".to_string()),
                target_host: "127.0.0.1".to_string(),
                target_port: Some(tls_addr.port()),
                path_prefix_from: Some("/legacy".to_string()),
                path_prefix_to: Some("/modern".to_string()),
                preserve_original_host_header: false,
            },
        ),
    ];

    let server = ProxyServer::start(ProxyServerConfig {
        listen_port: 0,
        bind_ipv6_loopback: false,
        control_port: 0,
        runtime_dir: Some(tmp.path.join("runtime")),
        initial_rules: rules,
        insecure_upstream: true,
        ..ProxyServerConfig::default()
    })
    .await?;

    // Upsert a self-loop MapRemote rule pointing at Netpane's own listen port!
    let proxy_port: u16 = server
        .discovery()
        .proxy_ipv4
        .rsplit_once(':')
        .ok_or("missing proxy port")?
        .1
        .parse()?;
    server.upsert_rule(make_rule(
        "mr-self-loop",
        300,
        Some("loop.netpane.invalid"),
        None,
        None,
        RuleAction::MapRemote {
            target_scheme: Some("http".to_string()),
            target_host: "127.0.0.1".to_string(),
            target_port: Some(proxy_port),
            path_prefix_from: None,
            path_prefix_to: None,
            preserve_original_host_header: false,
        },
    ));

    let ca_der = CertificateDer::from(server.ca().ca_der().to_vec());
    let client_tls = build_client_tls_config(ca_der, vec![b"http/1.1".to_vec()])?;
    let connector = TlsConnector::from(client_tls);
    let mut flow_rx = server.subscribe_flows();

    // 1. HTTPS -> plain HTTP MapRemote (domain `prod.netpane.invalid` does not even exist in DNS!)
    let tcp = connect_200(&server.discovery().proxy_ipv4, "prod.netpane.invalid:443").await?;
    let tls = connector
        .connect(
            ServerName::try_from("prod.netpane.invalid".to_string())?,
            tcp,
        )
        .await?;
    let (mut sender, conn) = client_h1::Builder::new()
        .handshake(TokioIo::new(tls))
        .await?;
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let req = Request::builder()
        .method("GET")
        .uri("/prod/v1/orders?page=2")
        .header(header::HOST, "prod.netpane.invalid")
        .header(header::CONNECTION, "close")
        .body(Full::new(Bytes::new()))?;
    let resp = sender.send_request(req).await?;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = String::from_utf8(resp.into_body().collect().await?.to_bytes().to_vec())?;
    assert_eq!(
        body,
        format!(
            "local-http path=/v1/orders?page=2 host=127.0.0.1:{}",
            plain_addr.port()
        )
    );

    let flow = tokio::time::timeout(Duration::from_secs(3), flow_rx.recv()).await??;
    assert_eq!(flow.matched_rule_id.as_deref(), Some("mr-https-to-http"));
    assert_eq!(flow.matched_rule_action.as_deref(), Some("map_remote"));
    let detail = server.store().get_detail(flow.id)?;
    assert_eq!(
        detail.effective_upstream_url.as_deref(),
        Some(format!("http://127.0.0.1:{}/v1/orders?page=2", plain_addr.port()).as_str())
    );

    // 2. Plain HTTP -> HTTPS MapRemote
    let http_stream = TcpStream::connect(&server.discovery().proxy_ipv4).await?;
    let (mut http_sender, http_conn) = client_h1::Builder::new()
        .handshake(TokioIo::new(http_stream))
        .await?;
    tokio::spawn(async move {
        let _ = http_conn.await;
    });
    let req2 = Request::builder()
        .method("GET")
        .uri("http://plain.netpane.invalid/legacy/status")
        .header(header::HOST, "plain.netpane.invalid")
        .body(Full::new(Bytes::new()))?;
    let resp2 = http_sender.send_request(req2).await?;
    assert_eq!(resp2.status(), StatusCode::OK);
    let body2 = String::from_utf8(resp2.into_body().collect().await?.to_bytes().to_vec())?;
    assert_eq!(body2, "local-https path=/modern/status");
    let _ = tokio::time::timeout(Duration::from_secs(3), flow_rx.recv()).await??;

    // 3. Misconfigured MapRemote targeting proxy's own port -> 508 Loop Detected!
    let req3 = Request::builder()
        .method("GET")
        .uri("http://loop.netpane.invalid/boom")
        .header(header::HOST, "loop.netpane.invalid")
        .header(header::CONNECTION, "close")
        .body(Full::new(Bytes::new()))?;
    let resp3 = http_sender.send_request(req3).await?;
    assert_eq!(resp3.status(), StatusCode::LOOP_DETECTED);
    let _ = resp3.into_body().collect().await?;

    server.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn block_modes_and_higher_priority_allow_override_work_end_to_end()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = TempDirGuard::new("block-allow")?;
    let ok_file = tmp.path.join("health.txt");
    fs::write(&ok_file, "healthy")?;

    let rules = vec![
        // Host-wide CONNECT fast blocks:
        make_rule(
            "blk-403-host",
            100,
            Some("blocked403.netpane.invalid"),
            None,
            None,
            RuleAction::Block {
                mode: BlockMode::Status403,
            },
        ),
        make_rule(
            "blk-drop-host",
            100,
            Some("drop.netpane.invalid"),
            None,
            None,
            RuleAction::Block {
                mode: BlockMode::DropConnection,
            },
        ),
        // Mixed host: higher-priority Allow + path-specific 404 + path-specific Drop + lower-priority catch-all 403
        make_rule(
            "allow-health",
            300,
            Some("mixed.netpane.invalid"),
            Some("/health"),
            Some("GET"),
            RuleAction::Allow,
        ),
        make_rule(
            "ml-health",
            100,
            Some("mixed.netpane.invalid"),
            Some("/health"),
            Some("GET"),
            RuleAction::MapLocal {
                local_path: ok_file.to_string_lossy().into_owned(),
                status_code: 200,
                headers: Vec::new(),
            },
        ),
        make_rule(
            "blk-404-secret",
            250,
            Some("mixed.netpane.invalid"),
            Some("/secret/*"),
            None,
            RuleAction::Block {
                mode: BlockMode::Status404,
            },
        ),
        make_rule(
            "blk-drop-path",
            250,
            Some("mixed.netpane.invalid"),
            Some("/drop"),
            None,
            RuleAction::Block {
                mode: BlockMode::DropConnection,
            },
        ),
        make_rule(
            "blk-403-fallback",
            100,
            Some("mixed.netpane.invalid"),
            None,
            None,
            RuleAction::Block {
                mode: BlockMode::Status403,
            },
        ),
    ];

    let server = ProxyServer::start(ProxyServerConfig {
        listen_port: 0,
        bind_ipv6_loopback: false,
        control_port: 0,
        runtime_dir: Some(tmp.path.join("runtime")),
        initial_rules: rules,
        ..ProxyServerConfig::default()
    })
    .await?;

    let mut flow_rx = server.subscribe_flows();

    // 1. CONNECT fast-block 403
    let (_tcp1, head1) = raw_connect(
        &server.discovery().proxy_ipv4,
        "blocked403.netpane.invalid:443",
    )
    .await?;
    assert!(
        head1.starts_with("HTTP/1.1 403"),
        "expected 403 on blocked CONNECT, got: {head1}"
    );
    let flow_blk1 = tokio::time::timeout(Duration::from_secs(3), flow_rx.recv()).await??;
    assert_eq!(flow_blk1.kind, FlowKind::ConnectTunnel);
    assert_eq!(flow_blk1.status_code, Some(403));
    assert_eq!(flow_blk1.matched_rule_id.as_deref(), Some("blk-403-host"));
    assert_eq!(flow_blk1.matched_rule_action.as_deref(), Some("block"));

    // 2. CONNECT fast-block DropConnection -> immediate EOF (0 response bytes)
    let (_tcp2, head2) =
        raw_connect(&server.discovery().proxy_ipv4, "drop.netpane.invalid:443").await?;
    assert!(
        head2.is_empty(),
        "expected empty response (dropped TCP) on DropConnection, got: {head2:?}"
    );
    let flow_blk2 = tokio::time::timeout(Duration::from_secs(3), flow_rx.recv()).await??;
    assert_eq!(flow_blk2.matched_rule_id.as_deref(), Some("blk-drop-host"));
    assert_eq!(flow_blk2.matched_rule_action.as_deref(), Some("block"));

    // 3. Mixed HTTPS host: Allow overrides catch-all Block, /secret/* -> 404, /other -> 403, /drop -> dropped!
    let ca_der = CertificateDer::from(server.ca().ca_der().to_vec());
    let client_tls = build_client_tls_config(ca_der, vec![b"http/1.1".to_vec()])?;
    let connector = TlsConnector::from(client_tls);

    let tcp3 = connect_200(&server.discovery().proxy_ipv4, "mixed.netpane.invalid:443").await?;
    let tls3 = connector
        .connect(
            ServerName::try_from("mixed.netpane.invalid".to_string())?,
            tcp3,
        )
        .await?;
    let (mut sender, conn) = client_h1::Builder::new()
        .handshake(TokioIo::new(tls3))
        .await?;
    tokio::spawn(async move {
        let _ = conn.await;
    });

    // /health is Allowed (priority 300 > catch-all Block priority 100) and served by MapLocal!
    let resp_ok = sender
        .send_request(
            Request::builder()
                .method("GET")
                .uri("/health")
                .header(header::HOST, "mixed.netpane.invalid")
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(resp_ok.status(), StatusCode::OK);
    let ok_body = resp_ok.into_body().collect().await?.to_bytes();
    assert_eq!(ok_body.as_ref(), b"healthy");
    let _ = tokio::time::timeout(Duration::from_secs(3), flow_rx.recv()).await??;

    // /secret/vault -> 404 Not Found
    let resp_404 = sender
        .send_request(
            Request::builder()
                .method("GET")
                .uri("/secret/vault")
                .header(header::HOST, "mixed.netpane.invalid")
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(resp_404.status(), StatusCode::NOT_FOUND);
    let _ = resp_404.into_body().collect().await?;
    let flow_404 = tokio::time::timeout(Duration::from_secs(3), flow_rx.recv()).await??;
    assert_eq!(flow_404.matched_rule_id.as_deref(), Some("blk-404-secret"));
    assert_eq!(flow_404.matched_rule_action.as_deref(), Some("block"));

    // /other -> 403 Forbidden (catch-all)
    let resp_403 = sender
        .send_request(
            Request::builder()
                .method("GET")
                .uri("/other")
                .header(header::HOST, "mixed.netpane.invalid")
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(resp_403.status(), StatusCode::FORBIDDEN);
    let _ = resp_403.into_body().collect().await?;
    let flow_403 = tokio::time::timeout(Duration::from_secs(3), flow_rx.recv()).await??;
    assert_eq!(
        flow_403.matched_rule_id.as_deref(),
        Some("blk-403-fallback")
    );

    // /drop -> DropConnection causes send_request to error with closed connection!
    let drop_res = sender
        .send_request(
            Request::builder()
                .method("GET")
                .uri("/drop")
                .header(header::HOST, "mixed.netpane.invalid")
                .body(Full::new(Bytes::new()))?,
        )
        .await;
    assert!(
        drop_res.is_err(),
        "expected DropConnection to close stream with error"
    );
    let flow_drop = tokio::time::timeout(Duration::from_secs(3), flow_rx.recv()).await??;
    assert_eq!(flow_drop.matched_rule_id.as_deref(), Some("blk-drop-path"));
    assert_eq!(flow_drop.matched_rule_action.as_deref(), Some("block"));

    server.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn dns_spoof_dials_target_ip_while_preserving_original_host_and_tls_sni()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = TempDirGuard::new("dns-spoof")?;

    let (upstream_tls_cfg, upstream_ca_der) =
        generate_self_signed_tls_server_config(&["spoofed.netpane.invalid"])?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let upstream_addr = listener.local_addr()?;

    let recorded_sni_and_host = Arc::new(Mutex::new(Vec::<(Option<String>, String)>::new()));
    let log_bg = Arc::clone(&recorded_sni_and_host);

    tokio::spawn(async move {
        let acceptor = TlsAcceptor::from(upstream_tls_cfg);
        while let Ok((tcp, _)) = listener.accept().await {
            let acc = acceptor.clone();
            let log = Arc::clone(&log_bg);
            tokio::spawn(async move {
                let Ok(tls) = acc.accept(tcp).await else {
                    return;
                };
                let sni = tls.get_ref().1.server_name().map(ToString::to_string);
                let svc = service_fn(move |req: Request<Incoming>| {
                    let sni = sni.clone();
                    let log = Arc::clone(&log);
                    async move {
                        let host = req
                            .headers()
                            .get(header::HOST)
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_string();
                        if let Ok(mut guard) = log.lock() {
                            guard.push((sni.clone(), host.clone()));
                        }
                        let body = format!(
                            "sni={} host={} path={}",
                            sni.as_deref().unwrap_or(""),
                            host,
                            req.uri().path()
                        );
                        let mut resp = Response::new(Full::new(Bytes::from(body)));
                        *resp.status_mut() = StatusCode::OK;
                        Ok::<_, std::convert::Infallible>(resp)
                    }
                });
                let _ = server_h1::Builder::new()
                    .serve_connection(TokioIo::new(tls), svc)
                    .await;
            });
        }
    });

    // 1. Test DNS Spoof WITH SSL MITM (`SslInclude` + `DnsSpoof`)
    let server = ProxyServer::start(ProxyServerConfig {
        listen_port: 0,
        bind_ipv6_loopback: false,
        control_port: 0,
        runtime_dir: Some(tmp.path.join("runtime")),
        initial_rules: vec![
            make_rule(
                "inc-spoof",
                100,
                Some("spoofed.netpane.invalid"),
                None,
                None,
                RuleAction::SslInclude,
            ),
            make_rule(
                "spoof-rule",
                100,
                Some("spoofed.netpane.invalid"),
                None,
                None,
                RuleAction::DnsSpoof {
                    target_ip: "127.0.0.1".to_string(),
                },
            ),
        ],
        insecure_upstream: true,
        ..ProxyServerConfig::default()
    })
    .await?;

    let ca_der = CertificateDer::from(server.ca().ca_der().to_vec());
    let client_tls = build_client_tls_config(ca_der, vec![b"http/1.1".to_vec()])?;
    let connector = TlsConnector::from(client_tls);
    let mut flow_rx = server.subscribe_flows();

    let authority = format!("spoofed.netpane.invalid:{}", upstream_addr.port());
    let tcp = connect_200(&server.discovery().proxy_ipv4, &authority).await?;
    let tls = connector
        .connect(
            ServerName::try_from("spoofed.netpane.invalid".to_string())?,
            tcp,
        )
        .await?;
    let (mut sender, conn) = client_h1::Builder::new()
        .handshake(TokioIo::new(tls))
        .await?;
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let req = Request::builder()
        .method("GET")
        .uri("/whoami")
        .header(header::HOST, "spoofed.netpane.invalid")
        .header(header::CONNECTION, "close")
        .body(Full::new(Bytes::new()))?;
    let resp = sender.send_request(req).await?;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = String::from_utf8(resp.into_body().collect().await?.to_bytes().to_vec())?;
    assert_eq!(
        body,
        "sni=spoofed.netpane.invalid host=spoofed.netpane.invalid path=/whoami"
    );

    let flow = tokio::time::timeout(Duration::from_secs(3), flow_rx.recv()).await??;
    assert!(flow.mitm_decrypted);
    assert_eq!(flow.matched_rule_id.as_deref(), Some("spoof-rule"));
    assert_eq!(flow.matched_rule_action.as_deref(), Some("dns_spoof"));
    let detail = server.store().get_detail(flow.id)?;
    assert_eq!(
        detail.effective_upstream_url.as_deref(),
        Some(format!("https://127.0.0.1:{}/whoami", upstream_addr.port()).as_str())
    );

    // 2. Test DNS Spoof WITHOUT SSL MITM (blind passthrough tunnel still spoofs TCP IP!)
    server.delete_rule("inc-spoof");
    let direct_tls_cfg = build_client_tls_config(upstream_ca_der, vec![b"http/1.1".to_vec()])?;
    let direct_connector = TlsConnector::from(direct_tls_cfg);

    let tcp2 = connect_200(&server.discovery().proxy_ipv4, &authority).await?;
    let tls2 = direct_connector
        .connect(
            ServerName::try_from("spoofed.netpane.invalid".to_string())?,
            tcp2,
        )
        .await?;
    let (mut sender2, conn2) = client_h1::Builder::new()
        .handshake(TokioIo::new(tls2))
        .await?;
    tokio::spawn(async move {
        let _ = conn2.await;
    });
    let req2 = Request::builder()
        .method("GET")
        .uri("/whoami-passthrough")
        .header(header::HOST, "spoofed.netpane.invalid")
        .header(header::CONNECTION, "close")
        .body(Full::new(Bytes::new()))?;
    let resp2 = sender2.send_request(req2).await?;
    assert_eq!(resp2.status(), StatusCode::OK);
    let body2 = String::from_utf8(resp2.into_body().collect().await?.to_bytes().to_vec())?;
    assert_eq!(
        body2,
        "sni=spoofed.netpane.invalid host=spoofed.netpane.invalid path=/whoami-passthrough"
    );

    let flow2 = tokio::time::timeout(Duration::from_secs(3), flow_rx.recv()).await??;
    assert_eq!(flow2.kind, FlowKind::ConnectTunnel);
    assert_eq!(flow2.matched_rule_id.as_deref(), Some("spoof-rule"));
    assert_eq!(flow2.matched_rule_action.as_deref(), Some("dns_spoof"));

    let recorded = recorded_sni_and_host
        .lock()
        .map_err(|_| "mutex poisoned")?
        .clone();
    assert_eq!(
        recorded,
        vec![
            (
                Some("spoofed.netpane.invalid".to_string()),
                "spoofed.netpane.invalid".to_string()
            ),
            (
                Some("spoofed.netpane.invalid".to_string()),
                "spoofed.netpane.invalid".to_string()
            ),
        ]
    );

    server.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn control_api_validates_phase4_rules_on_upsert() -> Result<(), Box<dyn std::error::Error>> {
    let tmp = TempDirGuard::new("ctrl-validate")?;
    let server = ProxyServer::start(ProxyServerConfig {
        listen_port: 0,
        bind_ipv6_loopback: false,
        control_port: 0,
        runtime_dir: Some(tmp.path.join("runtime")),
        ..ProxyServerConfig::default()
    })
    .await?;

    let ctrl = server.discovery().control_addr.clone();
    let tok = server.discovery().auth_token.clone();

    let invalid_cases = vec![
        make_rule(
            "bad-dns",
            100,
            Some("a.test"),
            None,
            None,
            RuleAction::DnsSpoof {
                target_ip: "not-an-ip".to_string(),
            },
        ),
        make_rule(
            "bad-ml-path",
            100,
            Some("a.test"),
            None,
            None,
            RuleAction::MapLocal {
                local_path: "   ".to_string(),
                status_code: 200,
                headers: Vec::new(),
            },
        ),
        make_rule(
            "bad-ml-status",
            100,
            Some("a.test"),
            None,
            None,
            RuleAction::MapLocal {
                local_path: "/tmp/a.json".to_string(),
                status_code: 999,
                headers: Vec::new(),
            },
        ),
        make_rule(
            "bad-mr-host",
            100,
            Some("a.test"),
            None,
            None,
            RuleAction::MapRemote {
                target_scheme: Some("http".to_string()),
                target_host: "".to_string(),
                target_port: None,
                path_prefix_from: None,
                path_prefix_to: None,
                preserve_original_host_header: false,
            },
        ),
        make_rule(
            "bad-mr-host-port",
            100,
            Some("a.test"),
            None,
            None,
            RuleAction::MapRemote {
                target_scheme: Some("http".to_string()),
                target_host: "127.0.0.1:4000".to_string(),
                target_port: None,
                path_prefix_from: None,
                path_prefix_to: None,
                preserve_original_host_header: false,
            },
        ),
    ];

    for bad in invalid_cases {
        let payload = serde_json::to_vec(&bad)?;
        let (status, _body) =
            control_request(&ctrl, &tok, "POST", "/api/v1/rules/upsert", Some(payload)).await?;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "expected 400 Bad Request for invalid rule {}",
            bad.id
        );
    }

    // Valid DNS spoof rule succeeds with 200 OK
    let good = make_rule(
        "good-dns",
        100,
        Some("a.test"),
        None,
        None,
        RuleAction::DnsSpoof {
            target_ip: "::1".to_string(),
        },
    );
    let (status, _body) = control_request(
        &ctrl,
        &tok,
        "POST",
        "/api/v1/rules/upsert",
        Some(serde_json::to_vec(&good)?),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);

    server.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn audit_p0_1_and_p1_3_head_oversized_413_and_percent_decoded_map_local()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = TempDirGuard::new("audit-p0-1-p1-3")?;
    let static_dir = tmp.path.join("static");
    fs::create_dir_all(&static_dir)?;
    fs::write(static_dir.join("hello world.txt"), b"hello spaced world")?;
    fs::write(tmp.path.join("secret.txt"), b"TOP-SECRET")?;

    let huge_file = tmp.path.join("huge.iso");
    let f = fs::File::create(&huge_file)?;
    f.set_len(proxy_engine::interceptors::map_local::MAX_MAP_LOCAL_FILE_BYTES + 1)?;
    drop(f);

    let rules = vec![
        make_rule(
            "ml-static",
            100,
            Some("audit-local.netpane.invalid"),
            Some("/static/*"),
            None,
            RuleAction::MapLocal {
                local_path: static_dir.to_string_lossy().into_owned(),
                status_code: 200,
                headers: Vec::new(),
            },
        ),
        make_rule(
            "ml-huge",
            200,
            Some("audit-local.netpane.invalid"),
            Some("/huge.iso"),
            None,
            RuleAction::MapLocal {
                local_path: huge_file.to_string_lossy().into_owned(),
                status_code: 200,
                headers: Vec::new(),
            },
        ),
    ];

    let server = ProxyServer::start(ProxyServerConfig {
        listen_port: 0,
        bind_ipv6_loopback: false,
        control_port: 0,
        runtime_dir: Some(tmp.path.join("runtime")),
        initial_rules: rules,
        ..ProxyServerConfig::default()
    })
    .await?;

    let ca_der = CertificateDer::from(server.ca().ca_der().to_vec());
    let client_tls = build_client_tls_config(ca_der, vec![b"http/1.1".to_vec()])?;
    let connector = TlsConnector::from(client_tls);
    let mut flow_rx = server.subscribe_flows();

    let tcp = connect_200(
        &server.discovery().proxy_ipv4,
        "audit-local.netpane.invalid:443",
    )
    .await?;
    let tls = connector
        .connect(
            ServerName::try_from("audit-local.netpane.invalid".to_string())?,
            tcp,
        )
        .await?;
    let (mut sender, conn) = client_h1::Builder::new()
        .handshake(TokioIo::new(tls))
        .await?;
    tokio::spawn(async move {
        let _ = conn.await;
    });

    // 1. HEAD request returns Content-Length without reading body bytes
    let head_resp = sender
        .send_request(
            Request::builder()
                .method("HEAD")
                .uri("/static/hello%20world.txt")
                .header(header::HOST, "audit-local.netpane.invalid")
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(head_resp.status(), StatusCode::OK);
    assert_eq!(
        head_resp
            .headers()
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok()),
        Some("18")
    );
    let head_body = head_resp.into_body().collect().await?.to_bytes();
    assert!(head_body.is_empty());
    let head_flow = tokio::time::timeout(Duration::from_secs(3), flow_rx.recv()).await??;
    assert_eq!(head_flow.method, "HEAD");
    assert_eq!(head_flow.status_code, Some(200));

    // 2. GET with %20 decodes cleanly and serves `hello world.txt`
    let get_resp = sender
        .send_request(
            Request::builder()
                .method("GET")
                .uri("/static/hello%20world.txt")
                .header(header::HOST, "audit-local.netpane.invalid")
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(get_resp.status(), StatusCode::OK);
    let get_body = get_resp.into_body().collect().await?.to_bytes();
    assert_eq!(get_body.as_ref(), b"hello spaced world");
    let _ = tokio::time::timeout(Duration::from_secs(3), flow_rx.recv()).await??;

    // 3. Percent-encoded traversal (%2e%2e & %2f) -> 403 Forbidden
    for bad_uri in ["/static/%2e%2e/secret.txt", "/static/sub%2fsecret.txt"] {
        let bad_resp = sender
            .send_request(
                Request::builder()
                    .method("GET")
                    .uri(bad_uri)
                    .header(header::HOST, "audit-local.netpane.invalid")
                    .body(Full::new(Bytes::new()))?,
            )
            .await?;
        assert_eq!(
            bad_resp.status(),
            StatusCode::FORBIDDEN,
            "expected 403 for {bad_uri}"
        );
        let _ = bad_resp.into_body().collect().await?;
        let _ = tokio::time::timeout(Duration::from_secs(3), flow_rx.recv()).await??;
    }

    // 4. >64 MiB file -> 413 Payload Too Large without OOM
    let huge_resp = sender
        .send_request(
            Request::builder()
                .method("GET")
                .uri("/huge.iso")
                .header(header::HOST, "audit-local.netpane.invalid")
                .header(header::CONNECTION, "close")
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(huge_resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
    let _ = huge_resp.into_body().collect().await?;

    server.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn audit_p0_2_blocks_ipv4_mapped_sub_localhost_and_control_port_with_508()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = TempDirGuard::new("audit-p0-2")?;
    let server = ProxyServer::start(ProxyServerConfig {
        listen_port: 0,
        bind_ipv6_loopback: false,
        control_port: 0,
        runtime_dir: Some(tmp.path.join("runtime")),
        ..ProxyServerConfig::default()
    })
    .await?;

    let proxy_port: u16 = server
        .discovery()
        .proxy_ipv4
        .rsplit_once(':')
        .ok_or("missing proxy port")?
        .1
        .parse()?;
    let control_port: u16 = server
        .discovery()
        .control_addr
        .rsplit_once(':')
        .ok_or("missing control port")?
        .1
        .parse()?;

    server.upsert_rule(make_rule(
        "mr-v4mapped",
        200,
        Some("v4mapped.netpane.invalid"),
        None,
        None,
        RuleAction::MapRemote {
            target_scheme: Some("http".to_string()),
            target_host: "::ffff:127.0.0.1".to_string(),
            target_port: Some(proxy_port),
            path_prefix_from: None,
            path_prefix_to: None,
            preserve_original_host_header: false,
        },
    ));
    server.upsert_rule(make_rule(
        "mr-sub-localhost-ctrl",
        200,
        Some("sublocal.netpane.invalid"),
        None,
        None,
        RuleAction::MapRemote {
            target_scheme: Some("http".to_string()),
            target_host: "evil.localhost".to_string(),
            target_port: Some(control_port),
            path_prefix_from: None,
            path_prefix_to: None,
            preserve_original_host_header: false,
        },
    ));
    server.upsert_rule(make_rule(
        "dns-v4mapped-ctrl",
        200,
        Some("spoof-ctrl.netpane.invalid"),
        None,
        None,
        RuleAction::DnsSpoof {
            target_ip: "::ffff:127.0.0.1".to_string(),
        },
    ));

    let http_stream = TcpStream::connect(&server.discovery().proxy_ipv4).await?;
    let (mut sender, conn) = client_h1::Builder::new()
        .handshake(TokioIo::new(http_stream))
        .await?;
    tokio::spawn(async move {
        let _ = conn.await;
    });

    for (uri, host) in [
        (
            format!("http://sub.localhost:{proxy_port}/direct-proxy"),
            format!("sub.localhost:{proxy_port}"),
        ),
        (
            format!("http://127.0.0.1:{control_port}/api/v1/health"),
            format!("127.0.0.1:{control_port}"),
        ),
        (
            format!("http://[::ffff:127.0.0.1]:{control_port}/api/v1/health"),
            format!("[::ffff:127.0.0.1]:{control_port}"),
        ),
        (
            "http://v4mapped.netpane.invalid/loop".to_string(),
            "v4mapped.netpane.invalid".to_string(),
        ),
        (
            "http://sublocal.netpane.invalid/ctrl".to_string(),
            "sublocal.netpane.invalid".to_string(),
        ),
        (
            format!("http://spoof-ctrl.netpane.invalid:{control_port}/api/v1/health"),
            format!("spoof-ctrl.netpane.invalid:{control_port}"),
        ),
    ] {
        let resp = sender
            .send_request(
                Request::builder()
                    .method("GET")
                    .uri(&uri)
                    .header(header::HOST, &host)
                    .body(Full::new(Bytes::new()))?,
            )
            .await?;
        assert_eq!(
            resp.status(),
            StatusCode::LOOP_DETECTED,
            "expected 508 Loop Detected for {uri}"
        );
        let _ = resp.into_body().collect().await?;
    }

    server.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn audit_p1_2_passthrough_tunnel_enforces_host_block_when_ssl_disabled_or_excluded()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = TempDirGuard::new("audit-p1-2")?;
    let rules = vec![
        make_rule(
            "allow-health",
            200,
            Some("excluded-blk.netpane.invalid"),
            Some("/health"),
            None,
            RuleAction::Allow,
        ),
        make_rule(
            "blk-host",
            100,
            Some("excluded-blk.netpane.invalid"),
            None,
            None,
            RuleAction::Block {
                mode: BlockMode::Status403,
            },
        ),
        make_rule(
            "exc-ssl",
            300,
            Some("excluded-blk.netpane.invalid"),
            None,
            None,
            RuleAction::SslExclude,
        ),
    ];

    let server = ProxyServer::start(ProxyServerConfig {
        listen_port: 0,
        bind_ipv6_loopback: false,
        control_port: 0,
        runtime_dir: Some(tmp.path.join("runtime")),
        ssl_proxying_enabled: true,
        initial_rules: rules,
        ..ProxyServerConfig::default()
    })
    .await?;

    // 1. With SslExclude + higher-priority path Allow + lower-priority host Block -> 403 (not bypassed!)
    let (_tcp1, head1) = raw_connect(
        &server.discovery().proxy_ipv4,
        "excluded-blk.netpane.invalid:443",
    )
    .await?;
    assert!(
        head1.starts_with("HTTP/1.1 403"),
        "expected 403 on SslExclude passthrough host block, got: {head1}"
    );

    // 2. Remove SslExclude, disable SSL globally -> still 403 (not bypassed!)
    server.delete_rule("exc-ssl");
    server.update_ssl_settings(Some(false), None);
    let (_tcp2, head2) = raw_connect(
        &server.discovery().proxy_ipv4,
        "excluded-blk.netpane.invalid:443",
    )
    .await?;
    assert!(
        head2.starts_with("HTTP/1.1 403"),
        "expected 403 when ssl_proxying_enabled=false on host block, got: {head2}"
    );

    server.shutdown().await;
    Ok(())
}
