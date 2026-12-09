use std::fs;
use std::io::Write;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use flate2::Compression;
use flate2::write::GzEncoder;
use http::{Method, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::client::conn::http1 as client_h1;
use hyper::server::conn::http1 as server_h1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use proxy_domain::{
    ContentCategory, FlowDetail, FlowFilterQuery, FlowQueryResponse, MatchSpec, RuleAction,
    RuleEntry, RuleSource, StatusGroup, UpstreamProxyConfig,
};
use proxy_engine::tls::{ensure_crypto_provider, ring_crypto_provider};
use proxy_engine::{ProxyServer, ProxyServerConfig};
use rcgen::{CertificateParams, DnType, KeyPair, PKCS_ECDSA_P256_SHA256, SanType};
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use serde::Deserialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt, copy_bidirectional};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};

static P3_TEST_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(prefix: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let seq = P3_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "netpane-p3-test-{prefix}-{}-{seq}",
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

#[derive(Debug, Deserialize)]
struct PinsApiResponse {
    pinned_hosts: Vec<String>,
}

fn generate_upstream_tls() -> Result<Arc<ServerConfig>, Box<dyn std::error::Error>> {
    ensure_crypto_provider();
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
    let mut params = CertificateParams::default();
    params
        .distinguished_name
        .push(DnType::CommonName, "chained.local.test");
    params.subject_alt_names = vec![
        SanType::IpAddress("127.0.0.1".parse()?),
        SanType::DnsName("chained.local.test".try_into()?),
    ];
    let cert = params.self_signed(&key)?;
    let cert_der = cert.der().clone();
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
    let mut cfg = ServerConfig::builder_with_provider(Arc::new(ring_crypto_provider()))
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)?;
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(cfg))
}

fn build_client_tls_config(
    trusted_ca_pem: &str,
) -> Result<Arc<ClientConfig>, Box<dyn std::error::Error>> {
    ensure_crypto_provider();
    let mut roots = RootCertStore::empty();
    let cert_der = CertificateDer::from_pem_slice(trusted_ca_pem.as_bytes())?;
    roots.add(cert_der)?;
    let mut cfg = ClientConfig::builder_with_provider(Arc::new(ring_crypto_provider()))
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(cfg))
}

/// Start a minimal local corporate upstream HTTP/CONNECT proxy that counts both absolute-form
/// plain HTTP requests and CONNECT tunnels.
async fn start_mock_corporate_proxy()
-> Result<(SocketAddr, Arc<AtomicUsize>, Arc<AtomicUsize>), Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let http_hits = Arc::new(AtomicUsize::new(0));
    let connect_hits = Arc::new(AtomicUsize::new(0));

    let http_hits_bg = Arc::clone(&http_hits);
    let connect_hits_bg = Arc::clone(&connect_hits);

    tokio::spawn(async move {
        while let Ok((stream, _peer)) = listener.accept().await {
            let h_hits = Arc::clone(&http_hits_bg);
            let c_hits = Arc::clone(&connect_hits_bg);
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let svc = service_fn(move |req: Request<Incoming>| {
                    let h = Arc::clone(&h_hits);
                    let c = Arc::clone(&c_hits);
                    async move {
                        if req.method() == Method::CONNECT {
                            c.fetch_add(1, Ordering::SeqCst);
                            let target = req.uri().authority().map(|a| a.as_str().to_string());
                            let Some(target_auth) = target else {
                                let mut r = Response::new(Full::new(Bytes::from_static(b"bad")));
                                *r.status_mut() = StatusCode::BAD_REQUEST;
                                return Ok::<_, std::convert::Infallible>(r);
                            };
                            let Ok(mut upstream) = TcpStream::connect(&target_auth).await else {
                                let mut r = Response::new(Full::new(Bytes::from_static(b"err")));
                                *r.status_mut() = StatusCode::BAD_GATEWAY;
                                return Ok::<_, std::convert::Infallible>(r);
                            };
                            tokio::spawn(async move {
                                if let Ok(upgraded) = hyper::upgrade::on(req).await {
                                    let mut client = TokioIo::new(upgraded);
                                    let _ = copy_bidirectional(&mut client, &mut upstream).await;
                                }
                            });
                            let mut r = Response::new(Full::new(Bytes::new()));
                            *r.status_mut() = StatusCode::OK;
                            return Ok::<_, std::convert::Infallible>(r);
                        }

                        // Plain HTTP forward: verify absolute-form URI was sent!
                        if req.uri().scheme_str() == Some("http")
                            && let Some(auth) = req.uri().authority()
                        {
                            h.fetch_add(1, Ordering::SeqCst);
                            let host = auth.host().to_string();
                            let port = auth.port_u16().unwrap_or(80);
                            let path_q = req
                                .uri()
                                .path_and_query()
                                .map_or_else(|| "/".to_string(), |pq| pq.as_str().to_string());
                            if let Ok(stream) = TcpStream::connect((host.as_str(), port)).await
                                && let Ok((mut sender, conn)) = client_h1::Builder::new()
                                    .handshake(TokioIo::new(stream))
                                    .await
                            {
                                tokio::spawn(async move {
                                    let _ = conn.await;
                                });
                                let mut builder =
                                    Request::builder().method(req.method().clone()).uri(path_q);
                                if let Some(hval) = req.headers().get(header::HOST) {
                                    builder = builder.header(header::HOST, hval.clone());
                                }
                                if let Ok(body_bytes) = req.into_body().collect().await
                                    && let Ok(out_req) =
                                        builder.body(Full::new(body_bytes.to_bytes()))
                                    && let Ok(up_res) = sender.send_request(out_req).await
                                {
                                    let status = up_res.status();
                                    let headers = up_res.headers().clone();
                                    let bytes = up_res
                                        .into_body()
                                        .collect()
                                        .await
                                        .map(|c| c.to_bytes())
                                        .unwrap_or_default();
                                    let mut resp = Response::new(Full::new(bytes));
                                    *resp.status_mut() = status;
                                    *resp.headers_mut() = headers;
                                    return Ok::<_, std::convert::Infallible>(resp);
                                }
                            }
                        }

                        let mut r = Response::new(Full::new(Bytes::from_static(b"bad proxy req")));
                        *r.status_mut() = StatusCode::BAD_GATEWAY;
                        Ok::<_, std::convert::Infallible>(r)
                    }
                });
                let _ = server_h1::Builder::new()
                    .serve_connection(io, svc)
                    .with_upgrades()
                    .await;
            });
        }
    });

    Ok((addr, http_hits, connect_hits))
}

async fn send_control_request(
    control_addr: &str,
    auth_token: &str,
    method: Method,
    path: &str,
    body: Option<&str>,
) -> Result<(StatusCode, Bytes), Box<dyn std::error::Error>> {
    let stream = TcpStream::connect(control_addr).await?;
    let (mut sender, conn) = client_h1::Builder::new()
        .handshake(TokioIo::new(stream))
        .await?;
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let payload = body.map_or_else(Bytes::new, |s| Bytes::from(s.as_bytes().to_vec()));
    let mut builder = Request::builder()
        .method(method)
        .uri(path)
        .header(header::HOST, "localhost")
        .header(header::AUTHORIZATION, format!("Bearer {auth_token}"));
    if body.is_some() {
        builder = builder.header(header::CONTENT_TYPE, "application/json");
    }
    let req = builder.body(Full::new(payload))?;
    let res = sender.send_request(req).await?;
    let status = res.status();
    let bytes = res.into_body().collect().await?.to_bytes();
    Ok((status, bytes))
}

#[tokio::test]
async fn chains_http_and_mitm_https_through_corporate_upstream_proxy_and_decodes_gzip()
-> Result<(), Box<dyn std::error::Error>> {
    let runtime_dir = TempDirGuard::new("chain-and-decode")?;

    // 1. Start mock corporate upstream proxy
    let (corp_proxy_addr, corp_http_hits, corp_connect_hits) = start_mock_corporate_proxy().await?;

    // 2. Start plain HTTP origin serving a gzip-compressed JSON response
    let plain_origin = TcpListener::bind("127.0.0.1:0").await?;
    let plain_origin_addr = plain_origin.local_addr()?;
    let json_plain = br#"{"chained":"http-ok","secret":"gzip-decoded-payload-9001"}"#;
    let mut gz_enc = GzEncoder::new(Vec::new(), Compression::default());
    gz_enc.write_all(json_plain)?;
    let gz_body = Arc::new(gz_enc.finish()?);
    let gz_body_origin = Arc::clone(&gz_body);

    tokio::spawn(async move {
        while let Ok((stream, _)) = plain_origin.accept().await {
            let gz = Arc::clone(&gz_body_origin);
            tokio::spawn(async move {
                let svc = service_fn(move |_req: Request<Incoming>| {
                    let payload = Arc::clone(&gz);
                    async move {
                        let mut resp = Response::new(Full::new(Bytes::from((*payload).clone())));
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
                    }
                });
                let _ = server_h1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    // 3. Start HTTPS origin serving plaintext JSON over TLS
    let tls_cfg = generate_upstream_tls()?;
    let tls_acceptor = TlsAcceptor::from(tls_cfg);
    let tls_origin = TcpListener::bind("127.0.0.1:0").await?;
    let tls_origin_addr = tls_origin.local_addr()?;

    tokio::spawn(async move {
        while let Ok((stream, _)) = tls_origin.accept().await {
            let acc = tls_acceptor.clone();
            tokio::spawn(async move {
                if let Ok(tls_stream) = acc.accept(stream).await {
                    let svc = service_fn(|_req: Request<Incoming>| async {
                        let mut resp = Response::new(Full::new(Bytes::from_static(
                            br#"{"chained":"https-mitm-ok"}"#,
                        )));
                        *resp.status_mut() = StatusCode::CREATED;
                        resp.headers_mut().insert(
                            header::CONTENT_TYPE,
                            http::HeaderValue::from_static("application/json"),
                        );
                        Ok::<_, std::convert::Infallible>(resp)
                    });
                    let _ = server_h1::Builder::new()
                        .serve_connection(TokioIo::new(tls_stream), svc)
                        .await;
                }
            });
        }
    });

    // 4. Start Netpane chained through the corporate upstream proxy, with SSL MITM enabled
    let server = ProxyServer::start(ProxyServerConfig {
        listen_port: 0,
        bind_ipv6_loopback: false,
        control_port: 0,
        runtime_dir: Some(runtime_dir.path.clone()),
        ssl_proxying_enabled: true,
        honor_system_bypass: true,
        initial_rules: vec![RuleEntry {
            id: "mitm-all-local".to_string(),
            name: "MITM test hosts".to_string(),
            enabled: true,
            source: RuleSource::User,
            priority: 100,
            match_spec: MatchSpec {
                host_glob: Some("*".to_string()),
                path_glob: None,
                method: None,
            },
            action: RuleAction::SslInclude,
        }],
        insecure_upstream: true,
        upstream_proxy: Some(UpstreamProxyConfig {
            host: "127.0.0.1".to_string(),
            port: corp_proxy_addr.port(),
        }),
        ..ProxyServerConfig::default()
    })
    .await?;

    let disc = server.discovery().clone();
    let mut flow_rx = server.subscribe_flows();

    // 5. Send plain HTTP request through Netpane -> Corporate Proxy -> Plain Origin
    {
        let mut conn = TcpStream::connect(&disc.proxy_ipv4).await?;
        let raw_req = format!(
            "GET http://{plain_origin_addr}/v1/gzip-test HTTP/1.1\r\nHost: {plain_origin_addr}\r\nConnection: close\r\n\r\n"
        );
        conn.write_all(raw_req.as_bytes()).await?;
        let mut buf = Vec::new();
        conn.read_to_end(&mut buf).await?;
        let text = String::from_utf8_lossy(&buf);
        assert!(text.starts_with("HTTP/1.1 200"), "unexpected resp: {text}");
    }
    let http_flow = tokio::time::timeout(Duration::from_secs(5), flow_rx.recv()).await??;
    assert_eq!(http_flow.path, "/v1/gzip-test");
    assert_eq!(corp_http_hits.load(Ordering::SeqCst), 1);

    // 6. Send HTTPS MITM request through Netpane -> Corporate Proxy (CONNECT) -> TLS Origin
    {
        let mut conn = TcpStream::connect(&disc.proxy_ipv4).await?;
        let connect_req = format!(
            "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
            tls_origin_addr.port(),
            tls_origin_addr.port()
        );
        conn.write_all(connect_req.as_bytes()).await?;
        let mut head = Vec::new();
        let mut b = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            let n = conn.read(&mut b).await?;
            assert!(n > 0, "unexpected EOF waiting for CONNECT 200");
            head.push(b[0]);
        }
        let head_str = String::from_utf8_lossy(&head);
        assert!(
            head_str.starts_with("HTTP/1.1 200"),
            "CONNECT failed: {head_str}"
        );

        let client_tls_cfg = build_client_tls_config(server.ca().cert_pem())?;
        let connector = TlsConnector::from(client_tls_cfg);
        let server_name = ServerName::try_from("chained.local.test".to_string())?;
        let tls_stream = connector.connect(server_name, conn).await?;

        let (mut sender, h1_conn) = client_h1::Builder::new()
            .handshake(TokioIo::new(tls_stream))
            .await?;
        tokio::spawn(async move {
            let _ = h1_conn.await;
        });

        let req = Request::builder()
            .method(Method::POST)
            .uri("/v2/mitm-chained")
            .header(header::HOST, "chained.local.test")
            .body(Full::new(Bytes::from_static(b"hello-mitm")))?;
        let res = sender.send_request(req).await?;
        assert_eq!(res.status(), StatusCode::CREATED);
        let body = res.into_body().collect().await?.to_bytes();
        assert_eq!(&body[..], br#"{"chained":"https-mitm-ok"}"#);
    }
    let mitm_flow = tokio::time::timeout(Duration::from_secs(5), flow_rx.recv()).await??;
    assert_eq!(mitm_flow.path, "/v2/mitm-chained");
    assert!(mitm_flow.mitm_decrypted);
    assert_eq!(corp_connect_hits.load(Ordering::SeqCst), 1);

    // 7. Verify control API: flow detail decoded preview + hex_preview + decoded=true|false body endpoint
    let (st_detail, detail_bytes) = send_control_request(
        &disc.control_addr,
        &disc.auth_token,
        Method::GET,
        &format!("/api/v1/flows/{}", http_flow.id),
        None,
    )
    .await?;
    assert_eq!(st_detail, StatusCode::OK);
    let detail: FlowDetail = serde_json::from_slice(&detail_bytes)?;
    assert_eq!(detail.response_body.decoded_bytes, Some(json_plain.len()));
    assert!(detail.response_body.decode_error.is_none());
    assert!(!detail.response_body.is_binary);
    assert_eq!(
        detail.response_body.preview_utf8.as_deref(),
        Some(std::str::from_utf8(json_plain)?)
    );
    assert!(detail.response_body.hex_preview.is_some());

    let (st_raw, raw_bytes) = send_control_request(
        &disc.control_addr,
        &disc.auth_token,
        Method::GET,
        &format!(
            "/api/v1/flows/{}/body?part=response&decoded=false",
            http_flow.id
        ),
        None,
    )
    .await?;
    assert_eq!(st_raw, StatusCode::OK);
    assert_eq!(&raw_bytes[..], &gz_body[..]);

    let (st_dec, dec_bytes) = send_control_request(
        &disc.control_addr,
        &disc.auth_token,
        Method::GET,
        &format!(
            "/api/v1/flows/{}/body?part=response&decoded=true",
            http_flow.id
        ),
        None,
    )
    .await?;
    assert_eq!(st_dec, StatusCode::OK);
    assert_eq!(&dec_bytes[..], json_plain);

    // 8. Verify pins API + POST /api/v1/flows/query (including decoded gzip body search & invalid regex 400)
    let (st_pin, pin_bytes) = send_control_request(
        &disc.control_addr,
        &disc.auth_token,
        Method::POST,
        "/api/v1/pins/toggle",
        Some(r#"{"host":"chained.local.test","pinned":true}"#),
    )
    .await?;
    assert_eq!(st_pin, StatusCode::OK);
    let pins_resp: PinsApiResponse = serde_json::from_slice(&pin_bytes)?;
    assert_eq!(pins_resp.pinned_hosts, vec!["chained.local.test"]);

    let (st_pins_get, pins_get_bytes) = send_control_request(
        &disc.control_addr,
        &disc.auth_token,
        Method::GET,
        "/api/v1/pins",
        None,
    )
    .await?;
    assert_eq!(st_pins_get, StatusCode::OK);
    let pins_get: PinsApiResponse = serde_json::from_slice(&pins_get_bytes)?;
    assert_eq!(pins_get.pinned_hosts, vec!["chained.local.test"]);

    // Query decoded gzip body via regex
    let gzip_query = serde_json::to_string(&FlowFilterQuery {
        search: Some(r"gzip-decoded-payload-\d+".to_string()),
        use_regex: true,
        search_bodies: true,
        status_groups: vec![StatusGroup::S2xx],
        content_categories: vec![ContentCategory::Json],
        ..FlowFilterQuery::default()
    })?;
    let (st_q, q_bytes) = send_control_request(
        &disc.control_addr,
        &disc.auth_token,
        Method::POST,
        "/api/v1/flows/query",
        Some(&gzip_query),
    )
    .await?;
    assert_eq!(st_q, StatusCode::OK);
    let q_resp: FlowQueryResponse = serde_json::from_slice(&q_bytes)?;
    assert_eq!(q_resp.total_store, 2);
    assert_eq!(q_resp.total_matched, 1);
    assert_eq!(q_resp.flows[0].id, http_flow.id);

    // Query pinned_only + mitm_only
    let pin_query = serde_json::to_string(&FlowFilterQuery {
        pinned_only: true,
        mitm_only: true,
        ..FlowFilterQuery::default()
    })?;
    let (st_pq, pq_bytes) = send_control_request(
        &disc.control_addr,
        &disc.auth_token,
        Method::POST,
        "/api/v1/flows/query",
        Some(&pin_query),
    )
    .await?;
    assert_eq!(st_pq, StatusCode::OK);
    let pq_resp: FlowQueryResponse = serde_json::from_slice(&pq_bytes)?;
    assert_eq!(pq_resp.total_matched, 1);
    assert_eq!(pq_resp.flows[0].id, mitm_flow.id);

    // Invalid regex returns 400 Bad Request
    let bad_query = serde_json::to_string(&FlowFilterQuery {
        search: Some("[invalid-regex".to_string()),
        use_regex: true,
        ..FlowFilterQuery::default()
    })?;
    let (st_bad, _) = send_control_request(
        &disc.control_addr,
        &disc.auth_token,
        Method::POST,
        "/api/v1/flows/query",
        Some(&bad_query),
    )
    .await?;
    assert_eq!(st_bad, StatusCode::BAD_REQUEST);

    server.shutdown().await;
    Ok(())
}
