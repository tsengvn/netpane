use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use http::header::{HeaderName, HeaderValue};
use http::{HeaderMap, Request, Response, StatusCode, Version, header};
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::body::{Frame, Incoming};
use hyper::client::conn::{http1 as client_h1, http2 as client_h2};
use hyper::server::conn::{http1 as server_h1, http2 as server_h2};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use proxy_domain::{
    CaCertStatus, FlowDetail, FlowKind, FlowState, MatchSpec, RuleAction, RuleEntry, RuleSource,
    RulesSnapshot,
};
use proxy_engine::tls::{ensure_crypto_provider, ring_crypto_provider};
use proxy_engine::{ProxyServer, ProxyServerConfig};
use rcgen::{CertificateParams, DnType, KeyPair, PKCS_ECDSA_P256_SHA256, SanType};
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};

static MITM_TEST_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(prefix: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let seq = MITM_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "netpane-p2-test-{prefix}-{}-{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&path)?;
        Ok(Self { path })
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn generate_self_signed_upstream_tls(
    alpn_protocols: Vec<Vec<u8>>,
) -> Result<(Arc<ServerConfig>, CertificateDer<'static>), Box<dyn std::error::Error>> {
    ensure_crypto_provider();
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
    let mut params = CertificateParams::default();
    params
        .distinguished_name
        .push(DnType::CommonName, "127.0.0.1");
    params.subject_alt_names = vec![
        SanType::IpAddress("127.0.0.1".parse()?),
        SanType::DnsName("localhost".try_into()?),
        SanType::DnsName("api.local.test".try_into()?),
        SanType::DnsName("msftconnecttest.com".try_into()?),
    ];
    let cert = params.self_signed(&key)?;
    let cert_der = cert.der().clone();
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));

    let mut cfg = ServerConfig::builder_with_provider(Arc::new(ring_crypto_provider()))
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(vec![cert_der.clone()], key_der)?;
    cfg.alpn_protocols = alpn_protocols;
    Ok((Arc::new(cfg), cert_der))
}

fn build_client_tls_config(
    trusted_cert_der: CertificateDer<'static>,
    alpn_protocols: Vec<Vec<u8>>,
) -> Result<Arc<ClientConfig>, Box<dyn std::error::Error>> {
    ensure_crypto_provider();
    let mut roots = RootCertStore::empty();
    roots.add(trusted_cert_der)?;
    let mut cfg = ClientConfig::builder_with_provider(Arc::new(ring_crypto_provider()))
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = alpn_protocols;
    Ok(Arc::new(cfg))
}

async fn connect_through_proxy(
    proxy_addr: &str,
    authority: &str,
) -> Result<TcpStream, Box<dyn std::error::Error>> {
    let mut stream = TcpStream::connect(proxy_addr).await?;
    let _ = stream.set_nodelay(true);
    let req = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n");
    stream.write_all(req.as_bytes()).await?;
    stream.flush().await?;

    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        let n = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut byte)).await??;
        if n == 0 {
            return Err("EOF before CONNECT response".into());
        }
        head.push(byte[0]);
    }
    let head_str = String::from_utf8_lossy(&head);
    if !head_str.starts_with("HTTP/1.1 200") {
        return Err(format!("CONNECT failed: {head_str}").into());
    }
    Ok(stream)
}

async fn send_control_request(
    ctrl_addr: &str,
    token: &str,
    method: &str,
    path: &str,
    body: Option<&[u8]>,
) -> Result<(u16, String, Vec<u8>), Box<dyn std::error::Error>> {
    let mut stream = TcpStream::connect(ctrl_addr).await?;
    let payload = body.unwrap_or(&[]);
    let req = format!(
        "{method} {path} HTTP/1.1\r\n\
         Host: localhost\r\n\
         Authorization: Bearer {token}\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\
         \r\n",
        payload.len()
    );
    stream.write_all(req.as_bytes()).await?;
    if !payload.is_empty() {
        stream.write_all(payload).await?;
    }
    stream.flush().await?;

    let mut raw = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut raw)).await??;
    let sep = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or("missing control response separator")?;
    let head = String::from_utf8_lossy(&raw[..sep]).into_owned();
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .ok_or("missing status code")?
        .parse::<u16>()?;
    Ok((status, head, raw[sep + 4..].to_vec()))
}

async fn spawn_https_h1_upstream()
-> Result<(SocketAddr, CertificateDer<'static>, Arc<AtomicUsize>), Box<dyn std::error::Error>> {
    let (tls_cfg, cert_der) = generate_self_signed_upstream_tls(vec![b"http/1.1".to_vec()])?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let accept_count = Arc::new(AtomicUsize::new(0));
    let accept_count_clone = Arc::clone(&accept_count);

    tokio::spawn(async move {
        let acceptor = TlsAcceptor::from(tls_cfg);
        while let Ok((tcp, _)) = listener.accept().await {
            accept_count_clone.fetch_add(1, Ordering::Relaxed);
            let acc = acceptor.clone();
            tokio::spawn(async move {
                let Ok(tls) = acc.accept(tcp).await else {
                    return;
                };
                let service = service_fn(|req: Request<Incoming>| async move {
                    let path = req.uri().path().to_string();
                    let body_bytes = req
                        .into_body()
                        .collect()
                        .await
                        .map(|c| c.to_bytes())
                        .unwrap_or_default();
                    let reply = format!(
                        "h1-ok path={path} req={}",
                        String::from_utf8_lossy(&body_bytes)
                    );
                    let mut resp = Response::new(Full::new(Bytes::from(reply)));
                    *resp.status_mut() = StatusCode::OK;
                    resp.headers_mut()
                        .insert(header::CONTENT_TYPE, HeaderValue::from_static("text/plain"));
                    resp.headers_mut().insert(
                        HeaderName::from_static("x-upstream-proto"),
                        HeaderValue::from_static("http1"),
                    );
                    Ok::<_, std::convert::Infallible>(resp)
                });
                let _ = server_h1::Builder::new()
                    .keep_alive(true)
                    .serve_connection(TokioIo::new(tls), service)
                    .await;
            });
        }
    });

    Ok((addr, cert_der, accept_count))
}

async fn spawn_https_h2_trailers_upstream()
-> Result<(SocketAddr, CertificateDer<'static>), Box<dyn std::error::Error>> {
    let (tls_cfg, cert_der) =
        generate_self_signed_upstream_tls(vec![b"h2".to_vec(), b"http/1.1".to_vec()])?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;

    tokio::spawn(async move {
        let acceptor = TlsAcceptor::from(tls_cfg);
        while let Ok((tcp, _)) = listener.accept().await {
            let acc = acceptor.clone();
            tokio::spawn(async move {
                let Ok(tls) = acc.accept(tcp).await else {
                    return;
                };
                let service = service_fn(|req: Request<Incoming>| async move {
                    let path = req.uri().path().to_string();
                    let req_body = req
                        .into_body()
                        .collect()
                        .await
                        .map(|c| c.to_bytes())
                        .unwrap_or_default();
                    let mut trailers = HeaderMap::new();
                    trailers.insert(
                        HeaderName::from_static("grpc-status"),
                        HeaderValue::from_static("0"),
                    );
                    trailers.insert(
                        HeaderName::from_static("grpc-message"),
                        HeaderValue::from_static("all-good"),
                    );

                    let payload = format!(
                        "h2-ok path={path} req={}",
                        String::from_utf8_lossy(&req_body)
                    );
                    let frames: Vec<Result<Frame<Bytes>, std::convert::Infallible>> = vec![
                        Ok(Frame::data(Bytes::from(payload))),
                        Ok(Frame::trailers(trailers)),
                    ];
                    let body = StreamBody::new(futures_stream_from_vec(frames));
                    let mut resp = Response::new(body);
                    *resp.status_mut() = StatusCode::OK;
                    resp.headers_mut().insert(
                        header::CONTENT_TYPE,
                        HeaderValue::from_static("application/grpc"),
                    );
                    Ok::<_, std::convert::Infallible>(resp)
                });
                let _ = server_h2::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(tls), service)
                    .await;
            });
        }
    });

    Ok((addr, cert_der))
}

struct VecFrameStream<T> {
    items: std::collections::VecDeque<T>,
}

fn futures_stream_from_vec<T>(items: Vec<T>) -> VecFrameStream<T> {
    VecFrameStream {
        items: items.into(),
    }
}

impl<T: Unpin> futures_core::Stream for VecFrameStream<T> {
    type Item = T;

    fn poll_next(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        std::task::Poll::Ready(self.items.pop_front())
    }
}

fn ssl_rule(id: &str, host_glob: &str, action: RuleAction, priority: i32) -> RuleEntry {
    RuleEntry {
        id: id.to_string(),
        name: id.to_string(),
        enabled: true,
        source: RuleSource::User,
        priority,
        match_spec: MatchSpec {
            host_glob: Some(host_glob.to_string()),
            path_glob: None,
            method: None,
        },
        action,
    }
}

#[tokio::test]
async fn unincluded_host_and_system_bypass_tunnel_blindly() -> Result<(), Box<dyn std::error::Error>>
{
    let runtime_dir = TempDirGuard::new("blind-and-bypass")?;
    let (upstream_addr, upstream_cert_der, _) = spawn_https_h1_upstream().await?;

    // 1. Default config has no SslInclude rules -> not_in_ssl_include
    let server = ProxyServer::start(ProxyServerConfig {
        listen_port: 0,
        bind_ipv6_loopback: false,
        control_port: 0,
        runtime_dir: Some(runtime_dir.path.clone()),
        insecure_upstream: true,
        ..ProxyServerConfig::default()
    })
    .await?;

    let mut flow_rx = server.subscribe_flows();
    let client_cfg =
        build_client_tls_config(upstream_cert_der.clone(), vec![b"http/1.1".to_vec()])?;
    let connector = TlsConnector::from(client_cfg);

    let tcp =
        connect_through_proxy(&server.discovery().proxy_ipv4, &upstream_addr.to_string()).await?;
    let tls = connector
        .connect(ServerName::try_from("api.local.test".to_string())?, tcp)
        .await?;
    let (mut sender, conn) = client_h1::Builder::new()
        .handshake(TokioIo::new(tls))
        .await?;
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let req = Request::builder()
        .method("GET")
        .uri("/blind")
        .header(header::HOST, "api.local.test")
        .header(header::CONNECTION, "close")
        .body(Full::new(Bytes::new()))?;
    let resp = sender.send_request(req).await?;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await?.to_bytes();
    assert_eq!(body.as_ref(), b"h1-ok path=/blind req=");
    drop(sender);

    let flow1 = tokio::time::timeout(Duration::from_secs(3), flow_rx.recv()).await??;
    assert_eq!(flow1.kind, FlowKind::ConnectTunnel);
    assert!(!flow1.mitm_decrypted);
    assert_eq!(flow1.http_version, None);
    assert_eq!(
        flow1.passthrough_reason.as_deref(),
        Some("not_in_ssl_include")
    );
    assert_eq!(flow1.sni.as_deref(), Some("api.local.test"));

    // 2. Add wildcard SslInclude `*`, then connect with SNI `msftconnecttest.com` -> system_bypass!
    server.upsert_rule(ssl_rule("inc-all", "*", RuleAction::SslInclude, 100));

    let tcp2 =
        connect_through_proxy(&server.discovery().proxy_ipv4, &upstream_addr.to_string()).await?;
    let tls2 = connector
        .connect(
            ServerName::try_from("msftconnecttest.com".to_string())?,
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
        .uri("/connecttest.txt")
        .header(header::HOST, "msftconnecttest.com")
        .header(header::CONNECTION, "close")
        .body(Full::new(Bytes::new()))?;
    let resp2 = sender2.send_request(req2).await?;
    assert_eq!(resp2.status(), StatusCode::OK);
    let _ = resp2.into_body().collect().await?;
    drop(sender2);

    let flow2 = tokio::time::timeout(Duration::from_secs(3), flow_rx.recv()).await??;
    assert_eq!(flow2.kind, FlowKind::ConnectTunnel);
    assert!(!flow2.mitm_decrypted);
    assert_eq!(flow2.passthrough_reason.as_deref(), Some("system_bypass"));
    assert_eq!(flow2.sni.as_deref(), Some("msftconnecttest.com"));

    server.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn mitm_decrypts_https_http1_and_reuses_pooled_upstream_connection()
-> Result<(), Box<dyn std::error::Error>> {
    let runtime_dir = TempDirGuard::new("mitm-h1")?;
    let keylog_path = runtime_dir.path.join("sslkeylog.txt");
    let (upstream_addr, _, accept_count) = spawn_https_h1_upstream().await?;

    let server = ProxyServer::start(ProxyServerConfig {
        listen_port: 0,
        bind_ipv6_loopback: false,
        control_port: 0,
        runtime_dir: Some(runtime_dir.path.clone()),
        initial_rules: vec![ssl_rule(
            "inc-local",
            "api.local.test",
            RuleAction::SslInclude,
            100,
        )],
        ssl_keylog_file: Some(keylog_path.clone()),
        insecure_upstream: true,
        ..ProxyServerConfig::default()
    })
    .await?;

    let ca_der = CertificateDer::from(server.ca().ca_der().to_vec());
    let client_cfg = build_client_tls_config(ca_der, vec![b"http/1.1".to_vec()])?;
    let connector = TlsConnector::from(client_cfg);

    let mut flow_rx = server.subscribe_flows();
    let tcp =
        connect_through_proxy(&server.discovery().proxy_ipv4, &upstream_addr.to_string()).await?;
    let tls = connector
        .connect(ServerName::try_from("api.local.test".to_string())?, tcp)
        .await?;
    let (mut sender, conn) = client_h1::Builder::new()
        .handshake(TokioIo::new(tls))
        .await?;
    tokio::spawn(async move {
        let _ = conn.await;
    });

    // Request 1 over decrypted HTTPS/1.1
    let req1 = Request::builder()
        .method("POST")
        .uri("/v1/secret")
        .header(header::HOST, "api.local.test")
        .header("X-Client-Token", "top-secret-1")
        .body(Full::new(Bytes::from_static(b"hello-mitm-1")))?;
    let resp1 = sender.send_request(req1).await?;
    assert_eq!(resp1.status(), StatusCode::OK);
    let body1 = resp1.into_body().collect().await?.to_bytes();
    assert_eq!(body1.as_ref(), b"h1-ok path=/v1/secret req=hello-mitm-1");

    let flow1 = tokio::time::timeout(Duration::from_secs(3), flow_rx.recv()).await??;
    assert_eq!(flow1.kind, FlowKind::Http);
    assert_eq!(flow1.scheme, "https");
    assert_eq!(flow1.host, "api.local.test");
    assert_eq!(flow1.http_version.as_deref(), Some("HTTP/1.1"));
    assert!(flow1.mitm_decrypted);
    assert_eq!(flow1.passthrough_reason, None);
    assert_eq!(flow1.status_code, Some(200));

    let detail1 = server.store().get_detail(flow1.id)?;
    assert_eq!(
        detail1.request_body.preview_utf8.as_deref(),
        Some("hello-mitm-1")
    );
    assert_eq!(
        detail1.response_body.preview_utf8.as_deref(),
        Some("h1-ok path=/v1/secret req=hello-mitm-1")
    );

    // Allow pooled H1 connection readiness waiter to return sender to pool
    tokio::time::sleep(Duration::from_millis(30)).await;

    // Request 2 on same keep-alive MITM tunnel should reuse the pooled upstream TLS connection!
    let req2 = Request::builder()
        .method("POST")
        .uri("/v1/second")
        .header(header::HOST, "api.local.test")
        .body(Full::new(Bytes::from_static(b"hello-mitm-2")))?;
    let resp2 = sender.send_request(req2).await?;
    assert_eq!(resp2.status(), StatusCode::OK);
    let body2 = resp2.into_body().collect().await?.to_bytes();
    assert_eq!(body2.as_ref(), b"h1-ok path=/v1/second req=hello-mitm-2");

    let flow2 = tokio::time::timeout(Duration::from_secs(3), flow_rx.recv()).await??;
    assert!(flow2.mitm_decrypted);
    assert_eq!(flow2.path, "/v1/second");
    assert_eq!(
        accept_count.load(Ordering::Relaxed),
        1,
        "expected upstream TLS connection to be pooled and reused across sequential MITM requests"
    );

    // Verify SSLKEYLOGFILE was written with NSS secrets
    let keylog_contents = fs::read_to_string(&keylog_path)?;
    assert!(
        !keylog_contents.trim().is_empty(),
        "expected non-empty SSLKEYLOGFILE"
    );
    assert!(
        keylog_contents.contains("TRAFFIC_SECRET") || keylog_contents.contains("CLIENT_RANDOM"),
        "unexpected keylog contents: {keylog_contents}"
    );

    server.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn mitm_decrypts_https_http2_and_preserves_grpc_response_trailers()
-> Result<(), Box<dyn std::error::Error>> {
    let runtime_dir = TempDirGuard::new("mitm-h2")?;
    let (upstream_addr, _) = spawn_https_h2_trailers_upstream().await?;

    let server = ProxyServer::start(ProxyServerConfig {
        listen_port: 0,
        bind_ipv6_loopback: false,
        control_port: 0,
        runtime_dir: Some(runtime_dir.path.clone()),
        initial_rules: vec![ssl_rule(
            "inc-h2",
            "api.local.test",
            RuleAction::SslInclude,
            100,
        )],
        insecure_upstream: true,
        ..ProxyServerConfig::default()
    })
    .await?;

    let ca_der = CertificateDer::from(server.ca().ca_der().to_vec());
    let client_cfg = build_client_tls_config(ca_der, vec![b"h2".to_vec(), b"http/1.1".to_vec()])?;
    let connector = TlsConnector::from(client_cfg);

    let mut flow_rx = server.subscribe_flows();
    let tcp =
        connect_through_proxy(&server.discovery().proxy_ipv4, &upstream_addr.to_string()).await?;
    let tls = connector
        .connect(ServerName::try_from("api.local.test".to_string())?, tcp)
        .await?;
    assert_eq!(
        tls.get_ref().1.alpn_protocol(),
        Some(b"h2".as_slice()),
        "expected downstream MITM connection to negotiate h2 ALPN"
    );

    let (mut sender, conn) = client_h2::Builder::new(TokioExecutor::new())
        .handshake(TokioIo::new(tls))
        .await?;
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let req = Request::builder()
        .method("POST")
        .version(Version::HTTP_2)
        .uri("https://api.local.test/pkg.Service/Unary")
        .header(header::CONTENT_TYPE, "application/grpc")
        .header(header::TE, "trailers")
        .body(Full::new(Bytes::from_static(b"grpc-request-payload")))?;

    let resp = sender.send_request(req).await?;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.version(), Version::HTTP_2);

    let collected = resp.into_body().collect().await?;
    let client_trailers = collected
        .trailers()
        .cloned()
        .ok_or("expected HTTP/2 response trailers at client")?;
    assert_eq!(
        client_trailers
            .get("grpc-status")
            .and_then(|v| v.to_str().ok()),
        Some("0")
    );
    assert_eq!(
        client_trailers
            .get("grpc-message")
            .and_then(|v| v.to_str().ok()),
        Some("all-good")
    );
    assert_eq!(
        collected.to_bytes().as_ref(),
        b"h2-ok path=/pkg.Service/Unary req=grpc-request-payload"
    );

    let flow = tokio::time::timeout(Duration::from_secs(3), flow_rx.recv()).await??;
    assert_eq!(flow.kind, FlowKind::Http);
    assert_eq!(flow.scheme, "https");
    assert!(flow.mitm_decrypted);
    assert_eq!(flow.http_version.as_deref(), Some("HTTP/2"));
    assert_eq!(flow.path, "/pkg.Service/Unary");

    let detail: FlowDetail = server.store().get_detail(flow.id)?;
    assert!(
        detail
            .request_headers
            .iter()
            .any(|(k, v)| k == "host" && v == "api.local.test"),
        "expected HTTP/2 :authority recorded as host header in FlowDetail.request_headers: {:?}",
        detail.request_headers
    );
    assert_eq!(
        detail.request_body.preview_utf8.as_deref(),
        Some("grpc-request-payload")
    );
    assert_eq!(
        detail.response_body.preview_utf8.as_deref(),
        Some("h2-ok path=/pkg.Service/Unary req=grpc-request-payload")
    );
    assert!(
        detail
            .response_trailers
            .contains(&("grpc-status".to_string(), "0".to_string())),
        "expected grpc-status: 0 in FlowDetail.response_trailers: {:?}",
        detail.response_trailers
    );
    assert!(
        detail
            .response_trailers
            .contains(&("grpc-message".to_string(), "all-good".to_string())),
        "expected grpc-message: all-good in FlowDetail.response_trailers: {:?}",
        detail.response_trailers
    );

    server.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn control_plane_rules_hot_swap_cert_endpoints_and_unknown_ca_tracking()
-> Result<(), Box<dyn std::error::Error>> {
    let runtime_dir = TempDirGuard::new("ctrl-rules-cert")?;
    let (upstream_addr, upstream_cert_der, _) = spawn_https_h1_upstream().await?;

    let server = ProxyServer::start(ProxyServerConfig {
        listen_port: 0,
        bind_ipv6_loopback: false,
        control_port: 0,
        runtime_dir: Some(runtime_dir.path.clone()),
        initial_rules: vec![ssl_rule(
            "inc-api",
            "api.local.test",
            RuleAction::SslInclude,
            100,
        )],
        insecure_upstream: true,
        ..ProxyServerConfig::default()
    })
    .await?;

    let ctrl = server.discovery().control_addr.clone();
    let token = server.discovery().auth_token.clone();

    // 1. GET /api/v1/cert & GET /api/v1/cert/pem
    let (code, _, body) = send_control_request(&ctrl, &token, "GET", "/api/v1/cert", None).await?;
    assert_eq!(code, 200);
    let cert_status: CaCertStatus = serde_json::from_slice(&body)?;
    assert!(cert_status.exists);
    assert_eq!(cert_status.subject_cn, "Netpane Root CA");
    assert_eq!(cert_status.fingerprint_sha256.len(), 64);

    let (pem_code, pem_head, pem_body) =
        send_control_request(&ctrl, &token, "GET", "/api/v1/cert/pem", None).await?;
    assert_eq!(pem_code, 200);
    assert!(
        pem_head
            .to_ascii_lowercase()
            .contains("application/x-pem-file")
    );
    let parsed_pem_der = CertificateDer::from_pem_slice(&pem_body)?;
    assert_eq!(parsed_pem_der.as_ref(), server.ca().ca_der());

    // 2. Client that does NOT trust Netpane CA -> triggers unknown_ca alert recorded in GET /api/v1/cert!
    let mut flow_rx = server.subscribe_flows();
    let untrusted_client =
        build_client_tls_config(upstream_cert_der.clone(), vec![b"http/1.1".to_vec()])?;
    let untrusted_connector = TlsConnector::from(untrusted_client);
    let tcp_untrusted =
        connect_through_proxy(&server.discovery().proxy_ipv4, &upstream_addr.to_string()).await?;
    let hs_res = untrusted_connector
        .connect(
            ServerName::try_from("api.local.test".to_string())?,
            tcp_untrusted,
        )
        .await;
    assert!(
        hs_res.is_err(),
        "untrusted client must reject Netpane leaf cert"
    );

    let failed_flow = tokio::time::timeout(Duration::from_secs(3), flow_rx.recv()).await??;
    assert_eq!(failed_flow.kind, FlowKind::ConnectTunnel);
    assert_eq!(failed_flow.state, FlowState::Failed);

    let (code2, _, body2) =
        send_control_request(&ctrl, &token, "GET", "/api/v1/cert", None).await?;
    assert_eq!(code2, 200);
    let cert_status2: CaCertStatus = serde_json::from_slice(&body2)?;
    assert!(
        cert_status2
            .unknown_ca_hosts
            .contains(&"api.local.test".to_string()),
        "expected api.local.test in unknown_ca_hosts: {:?}",
        cert_status2.unknown_ca_hosts
    );

    // 3. Hot-swap in SslExclude via POST /api/v1/rules/upsert -> SslExclude overrides SslInclude!
    let exc_rule = ssl_rule("exc-api", "api.local.test", RuleAction::SslExclude, 200);
    let exc_json = serde_json::to_vec(&exc_rule)?;
    let (up_code, _, up_body) = send_control_request(
        &ctrl,
        &token,
        "POST",
        "/api/v1/rules/upsert",
        Some(&exc_json),
    )
    .await?;
    assert_eq!(up_code, 200);
    let snap: RulesSnapshot = serde_json::from_slice(&up_body)?;
    assert_eq!(snap.rules.len(), 2);

    // Now the client trusting ONLY upstream_cert_der succeeds via blind tunnel!
    let tcp_exc =
        connect_through_proxy(&server.discovery().proxy_ipv4, &upstream_addr.to_string()).await?;
    let tls_exc = untrusted_connector
        .connect(ServerName::try_from("api.local.test".to_string())?, tcp_exc)
        .await?;
    let (mut sender_exc, conn_exc) = client_h1::Builder::new()
        .handshake(TokioIo::new(tls_exc))
        .await?;
    tokio::spawn(async move {
        let _ = conn_exc.await;
    });
    let req_exc = Request::builder()
        .method("GET")
        .uri("/excluded")
        .header(header::HOST, "api.local.test")
        .header(header::CONNECTION, "close")
        .body(Full::new(Bytes::new()))?;
    let resp_exc = sender_exc.send_request(req_exc).await?;
    assert_eq!(resp_exc.status(), StatusCode::OK);
    let _ = resp_exc.into_body().collect().await?;
    drop(sender_exc);

    let exc_flow = tokio::time::timeout(Duration::from_secs(3), flow_rx.recv()).await??;
    assert_eq!(exc_flow.kind, FlowKind::ConnectTunnel);
    assert_eq!(exc_flow.passthrough_reason.as_deref(), Some("ssl_excluded"));

    // 4. Delete SslExclude via DELETE /api/v1/rules/exc-api
    let (del_code, _, del_body) =
        send_control_request(&ctrl, &token, "DELETE", "/api/v1/rules/exc-api", None).await?;
    assert_eq!(del_code, 200);
    let snap_after_del: RulesSnapshot = serde_json::from_slice(&del_body)?;
    assert_eq!(snap_after_del.rules.len(), 1);

    // 5. Disable ssl_proxying_enabled via POST /api/v1/rules/ssl-settings
    let patch = br#"{"ssl_proxying_enabled":false}"#;
    let (set_code, _, set_body) = send_control_request(
        &ctrl,
        &token,
        "POST",
        "/api/v1/rules/ssl-settings",
        Some(patch),
    )
    .await?;
    assert_eq!(set_code, 200);
    let snap_disabled: RulesSnapshot = serde_json::from_slice(&set_body)?;
    assert!(!snap_disabled.ssl_proxying_enabled);

    // Verify GET /api/v1/rules reflects disabled state
    let (get_code, _, get_body) =
        send_control_request(&ctrl, &token, "GET", "/api/v1/rules", None).await?;
    assert_eq!(get_code, 200);
    let snap_get: RulesSnapshot = serde_json::from_slice(&get_body)?;
    assert!(!snap_get.ssl_proxying_enabled);
    assert!(!snap_get.builtin_bypass_hosts.is_empty());

    // 6. Invalid rule IDs (containing '/' or >128 bytes) must be rejected with 400 Bad Request
    let slash_rule = serde_json::to_vec(&ssl_rule("bad/id", "*", RuleAction::SslInclude, 100))?;
    let (slash_code, _, _) = send_control_request(
        &ctrl,
        &token,
        "POST",
        "/api/v1/rules/upsert",
        Some(&slash_rule),
    )
    .await?;
    assert_eq!(slash_code, 400);

    let long_id = "a".repeat(129);
    let long_rule = serde_json::to_vec(&ssl_rule(&long_id, "*", RuleAction::SslInclude, 100))?;
    let (long_code, _, _) = send_control_request(
        &ctrl,
        &token,
        "POST",
        "/api/v1/rules/upsert",
        Some(&long_rule),
    )
    .await?;
    assert_eq!(long_code, 400);

    server.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn h1_client_to_h2_upstream_stays_http1_and_dual_host_ip_include_mints_both_sans()
-> Result<(), Box<dyn std::error::Error>> {
    let runtime_dir = TempDirGuard::new("alpn-and-dual-san")?;

    // Upstream supports BOTH h2 and http/1.1 ALPN
    let (tls_cfg, _) =
        generate_self_signed_upstream_tls(vec![b"h2".to_vec(), b"http/1.1".to_vec()])?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let upstream_addr = listener.local_addr()?;
    let upstream_negotiated_alpn = Arc::new(std::sync::Mutex::new(Vec::<Option<Vec<u8>>>::new()));
    let alpn_log = Arc::clone(&upstream_negotiated_alpn);

    tokio::spawn(async move {
        let acceptor = TlsAcceptor::from(tls_cfg);
        while let Ok((tcp, _)) = listener.accept().await {
            let acc = acceptor.clone();
            let log = Arc::clone(&alpn_log);
            tokio::spawn(async move {
                let Ok(tls) = acc.accept(tcp).await else {
                    return;
                };
                let alpn = tls.get_ref().1.alpn_protocol().map(<[u8]>::to_vec);
                if let Ok(mut guard) = log.lock() {
                    guard.push(alpn.clone());
                }
                let service = service_fn(|req: Request<Incoming>| async move {
                    let reply = format!("ok path={}", req.uri().path());
                    let mut resp = Response::new(Full::new(Bytes::from(reply)));
                    *resp.status_mut() = StatusCode::OK;
                    Ok::<_, std::convert::Infallible>(resp)
                });
                if alpn.as_deref() == Some(b"h2") {
                    let _ = server_h2::Builder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(tls), service)
                        .await;
                } else {
                    let _ = server_h1::Builder::new()
                        .serve_connection(TokioIo::new(tls), service)
                        .await;
                }
            });
        }
    });

    // Include rule matches CONNECT authority IP `127.0.0.1`, NOT SNI `local.test`!
    let server = ProxyServer::start(ProxyServerConfig {
        listen_port: 0,
        bind_ipv6_loopback: false,
        control_port: 0,
        runtime_dir: Some(runtime_dir.path.clone()),
        initial_rules: vec![ssl_rule("inc-ip", "127.0.0.1", RuleAction::SslInclude, 100)],
        insecure_upstream: true,
        ..ProxyServerConfig::default()
    })
    .await?;

    let ca_der = CertificateDer::from(server.ca().ca_der().to_vec());
    // Client advertises ONLY http/1.1 (not h2)
    let client_cfg = build_client_tls_config(ca_der, vec![b"http/1.1".to_vec()])?;
    let connector = TlsConnector::from(client_cfg);

    let mut flow_rx = server.subscribe_flows();
    let tcp =
        connect_through_proxy(&server.discovery().proxy_ipv4, &upstream_addr.to_string()).await?;
    let tls = connector
        .connect(ServerName::try_from("local.test".to_string())?, tcp)
        .await?;
    assert_eq!(
        tls.get_ref().1.alpn_protocol(),
        Some(b"http/1.1".as_slice())
    );

    // Verify minted leaf cert presented to client covers BOTH `local.test` and `127.0.0.1` SANs!
    let peer_certs = tls
        .get_ref()
        .1
        .peer_certificates()
        .ok_or("missing peer certificate")?;
    let parsed_leaf = CertificateParams::from_ca_cert_der(&peer_certs[0])?;
    assert!(
        parsed_leaf
            .subject_alt_names
            .contains(&SanType::DnsName("local.test".try_into()?)),
        "expected local.test SAN in {:?}",
        parsed_leaf.subject_alt_names
    );
    assert!(
        parsed_leaf
            .subject_alt_names
            .contains(&SanType::IpAddress("127.0.0.1".parse()?)),
        "expected 127.0.0.1 SAN in {:?}",
        parsed_leaf.subject_alt_names
    );

    let (mut sender, conn) = client_h1::Builder::new()
        .handshake(TokioIo::new(tls))
        .await?;
    tokio::spawn(async move {
        let _ = conn.await;
    });

    // Send an inner Host header different from SNI (domain-fronting check)
    let req = Request::builder()
        .method("GET")
        .uri("/front-check")
        .header(header::HOST, "inner-target.local")
        .header(header::CONNECTION, "close")
        .body(Full::new(Bytes::new()))?;
    let resp = sender.send_request(req).await?;
    assert_eq!(resp.status(), StatusCode::OK);
    let _ = resp.into_body().collect().await?;

    let flow = tokio::time::timeout(Duration::from_secs(3), flow_rx.recv()).await??;
    assert!(flow.mitm_decrypted);
    assert_eq!(flow.http_version.as_deref(), Some("HTTP/1.1"));
    assert_eq!(flow.host, "inner-target.local");
    assert_eq!(flow.sni.as_deref(), Some("local.test"));

    // Confirm upstream did NOT negotiate h2 when client only offered http/1.1!
    let recorded_alpns = upstream_negotiated_alpn
        .lock()
        .map_err(|_| "alpn mutex poisoned")?
        .clone();
    assert_eq!(recorded_alpns, vec![Some(b"http/1.1".to_vec())]);

    server.shutdown().await;
    Ok(())
}
