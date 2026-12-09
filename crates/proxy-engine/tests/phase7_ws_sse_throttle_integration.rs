use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::{HeaderMap, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper::client::conn::http1 as client_h1;
use hyper::server::conn::http1 as server_h1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use proxy_domain::{
    FlowFilterQuery, FlowQueryResponse, FlowRowSummary, FlowState, MatchSpec, NetworkPresetId,
    RuleAction, RuleEntry, RuleSource, StreamDirection, StreamFrameKind, StreamFramesResponse,
    ThrottleProfile,
};
use proxy_engine::{ProxyServer, ProxyServerConfig};
use rcgen::{CertificateParams, KeyPair, SanType};
use rustls::RootCertStore;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio_rustls::{TlsAcceptor, TlsConnector};

static TEST_COUNTER: AtomicU64 = AtomicU64::new(1);

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(label: &str) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        let id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("netpane-p7-{label}-{}-{id}", std::process::id()));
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
) -> Result<Arc<rustls::ClientConfig>, Box<dyn std::error::Error + Send + Sync>> {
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
) -> Result<Arc<rustls::ServerConfig>, Box<dyn std::error::Error + Send + Sync>> {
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

async fn control_request(
    control_addr: &str,
    token: &str,
    method: &str,
    path: &str,
    body: Option<Vec<u8>>,
) -> Result<(StatusCode, Vec<u8>), Box<dyn std::error::Error + Send + Sync>> {
    let tcp = TcpStream::connect(control_addr).await?;
    let (mut sender, conn) = client_h1::Builder::new()
        .handshake(TokioIo::new(tcp))
        .await?;
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let req = Request::builder()
        .method(method)
        .uri(path)
        .header(header::HOST, control_addr)
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from(body.unwrap_or_default())))?;

    let resp = sender.send_request(req).await?;
    let status = resp.status();
    let bytes = resp.into_body().collect().await?.to_bytes().to_vec();
    Ok((status, bytes))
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

fn encode_ws_frame(fin: bool, opcode: u8, mask: Option<[u8; 4]>, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let b0 = (if fin { 0x80 } else { 0x00 }) | (opcode & 0x0F);
    out.push(b0);
    let mask_bit = if mask.is_some() { 0x80 } else { 0x00 };
    if payload.len() <= 125 {
        out.push(mask_bit | (payload.len() as u8));
    } else if payload.len() <= u16::MAX as usize {
        out.push(mask_bit | 126);
        out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    } else {
        out.push(mask_bit | 127);
        out.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    }
    if let Some(m) = mask {
        out.extend_from_slice(&m);
        for (i, &b) in payload.iter().enumerate() {
            out.push(b ^ m[i & 3]);
        }
    } else {
        out.extend_from_slice(payload);
    }
    out
}

async fn read_ws_frame<S: AsyncRead + Unpin>(
    stream: &mut S,
) -> Result<(bool, u8, Vec<u8>), Box<dyn std::error::Error + Send + Sync>> {
    let mut hdr = [0u8; 2];
    stream.read_exact(&mut hdr).await?;
    let fin = (hdr[0] & 0x80) != 0;
    let opcode = hdr[0] & 0x0F;
    let masked = (hdr[1] & 0x80) != 0;
    let len7 = hdr[1] & 0x7F;
    let payload_len = match len7 {
        126 => {
            let mut ext = [0u8; 2];
            stream.read_exact(&mut ext).await?;
            usize::from(u16::from_be_bytes(ext))
        }
        127 => {
            let mut ext = [0u8; 8];
            stream.read_exact(&mut ext).await?;
            usize::try_from(u64::from_be_bytes(ext))?
        }
        n => usize::from(n),
    };
    let mask = if masked {
        let mut m = [0u8; 4];
        stream.read_exact(&mut m).await?;
        Some(m)
    } else {
        None
    };
    let mut payload = vec![0u8; payload_len];
    stream.read_exact(&mut payload).await?;
    if let Some(m) = mask {
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= m[i & 3];
        }
    }
    Ok((fin, opcode, payload))
}

async fn read_http_head<S: AsyncRead + Unpin>(
    stream: &mut S,
) -> Result<String, Box<dyn std::error::Error + Send + Sync>> {
    let mut head = Vec::with_capacity(256);
    let mut byte = [0u8; 1];
    loop {
        let n = stream.read(&mut byte).await?;
        if n == 0 {
            return Err("EOF while reading HTTP response head".into());
        }
        head.push(byte[0]);
        if head.len() >= 4 && &head[head.len() - 4..] == b"\r\n\r\n" {
            break;
        }
    }
    Ok(String::from_utf8_lossy(&head).into_owned())
}

async fn serve_ws_echo_connection<S: AsyncRead + AsyncWrite + Unpin>(mut io: S) {
    let Ok(head) = read_http_head(&mut io).await else {
        return;
    };
    if !head.to_ascii_lowercase().contains("upgrade: websocket") {
        let _ = io
            .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
            .await;
        return;
    }

    let resp = concat!(
        "HTTP/1.1 101 Switching Protocols\r\n",
        "Upgrade: websocket\r\n",
        "Connection: Upgrade\r\n",
        "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n",
        "\r\n"
    );
    if io.write_all(resp.as_bytes()).await.is_err() || io.flush().await.is_err() {
        return;
    }

    let mut frag_opcode: Option<u8> = None;
    let mut frag_buf: Vec<u8> = Vec::new();

    while let Ok((fin, opcode, payload)) = read_ws_frame(&mut io).await {
        match opcode {
            0x9 => {
                // Ping -> Pong
                let pong = encode_ws_frame(true, 0xA, None, &payload);
                if io.write_all(&pong).await.is_err() || io.flush().await.is_err() {
                    break;
                }
            }
            0x8 => {
                // Close -> Echo Close and finish
                let close = encode_ws_frame(true, 0x8, None, &payload);
                let _ = io.write_all(&close).await;
                let _ = io.flush().await;
                let _ = io.shutdown().await;
                break;
            }
            0x1 | 0x2 => {
                if fin {
                    let echo = encode_ws_frame(true, opcode, None, &payload);
                    if io.write_all(&echo).await.is_err() || io.flush().await.is_err() {
                        break;
                    }
                } else {
                    frag_opcode = Some(opcode);
                    frag_buf = payload;
                }
            }
            0x0 => {
                frag_buf.extend_from_slice(&payload);
                if fin && let Some(orig_op) = frag_opcode.take() {
                    let msg = std::mem::take(&mut frag_buf);
                    let echo = encode_ws_frame(true, orig_op, None, &msg);
                    if io.write_all(&echo).await.is_err() || io.flush().await.is_err() {
                        break;
                    }
                }
            }
            _ => {}
        }
    }
}

async fn run_ws_client_script<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    request_line: &str,
    host_header: &str,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let upgrade_req = format!(
        "{request_line}\r\n\
         Host: {host_header}\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
         Sec-WebSocket-Version: 13\r\n\r\n"
    );
    stream.write_all(upgrade_req.as_bytes()).await?;
    stream.flush().await?;

    let head = read_http_head(&mut stream).await?;
    assert!(
        head.starts_with("HTTP/1.1 101"),
        "expected 101 Switching Protocols, got: {head}"
    );

    let mask = Some([0x11, 0x22, 0x33, 0x44]);

    // 1. Text frame
    stream
        .write_all(&encode_ws_frame(true, 0x1, mask, b"hello websocket"))
        .await?;
    stream.flush().await?;
    let (fin, op, body) = read_ws_frame(&mut stream).await?;
    assert!(fin && op == 0x1 && body == b"hello websocket");

    // 2. Binary frame
    stream
        .write_all(&encode_ws_frame(true, 0x2, mask, &[0x01, 0x02, 0xFE, 0xFF]))
        .await?;
    stream.flush().await?;
    let (fin, op, body) = read_ws_frame(&mut stream).await?;
    assert!(fin && op == 0x2 && body == [0x01, 0x02, 0xFE, 0xFF]);

    // 3. Fragmented Text with interleaved Ping -> Pong
    stream
        .write_all(&encode_ws_frame(false, 0x1, mask, b"frag-one-"))
        .await?;
    stream
        .write_all(&encode_ws_frame(true, 0x9, mask, b"hb-ping"))
        .await?;
    stream.flush().await?;
    let (fin, op, body) = read_ws_frame(&mut stream).await?;
    assert!(fin && op == 0xA && body == b"hb-ping");

    stream
        .write_all(&encode_ws_frame(true, 0x0, mask, b"frag-two"))
        .await?;
    stream.flush().await?;
    let (fin, op, body) = read_ws_frame(&mut stream).await?;
    assert!(fin && op == 0x1 && body == b"frag-one-frag-two");

    // 4. Close (1000 "normal")
    let mut close_payload = vec![0x03, 0xE8];
    close_payload.extend_from_slice(b"normal");
    stream
        .write_all(&encode_ws_frame(true, 0x8, mask, &close_payload))
        .await?;
    stream.flush().await?;
    let (fin, op, body) = read_ws_frame(&mut stream).await?;
    assert!(fin && op == 0x8 && body == close_payload);

    let _ = stream.shutdown().await;
    Ok(())
}

fn verify_ws_frames_sequence(resp: &StreamFramesResponse) {
    assert_eq!(resp.stream_kind.as_deref(), Some("websocket"));
    assert_eq!(resp.total_frames, 10);
    assert_eq!(resp.frames.len(), 10);

    // Exact causal order:
    // 1: c2s WsText "hello websocket"
    // 2: s2c WsText "hello websocket"
    // 3: c2s WsBinary [01,02,FE,FF]
    // 4: s2c WsBinary [01,02,FE,FF]
    // 5: c2s WsPing "hb-ping" (interleaved during fragmentation!)
    // 6: s2c WsPong "hb-ping"
    // 7: c2s WsText "frag-one-frag-two" (reassembled!)
    // 8: s2c WsText "frag-one-frag-two"
    // 9: c2s WsClose (1000, "normal")
    // 10: s2c WsClose (1000, "normal")
    let expected = [
        (
            1u32,
            StreamDirection::ClientToServer,
            StreamFrameKind::WsText,
            Some("hello websocket"),
            None,
            None,
        ),
        (
            2,
            StreamDirection::ServerToClient,
            StreamFrameKind::WsText,
            Some("hello websocket"),
            None,
            None,
        ),
        (
            3,
            StreamDirection::ClientToServer,
            StreamFrameKind::WsBinary,
            None,
            Some("AQL+/w=="),
            None,
        ),
        (
            4,
            StreamDirection::ServerToClient,
            StreamFrameKind::WsBinary,
            None,
            Some("AQL+/w=="),
            None,
        ),
        (
            5,
            StreamDirection::ClientToServer,
            StreamFrameKind::WsPing,
            Some("hb-ping"),
            None,
            None,
        ),
        (
            6,
            StreamDirection::ServerToClient,
            StreamFrameKind::WsPong,
            Some("hb-ping"),
            None,
            None,
        ),
        (
            7,
            StreamDirection::ClientToServer,
            StreamFrameKind::WsText,
            Some("frag-one-frag-two"),
            None,
            None,
        ),
        (
            8,
            StreamDirection::ServerToClient,
            StreamFrameKind::WsText,
            Some("frag-one-frag-two"),
            None,
            None,
        ),
        (
            9,
            StreamDirection::ClientToServer,
            StreamFrameKind::WsClose,
            Some("normal"),
            None,
            Some(1000u16),
        ),
        (
            10,
            StreamDirection::ServerToClient,
            StreamFrameKind::WsClose,
            Some("normal"),
            None,
            Some(1000u16),
        ),
    ];

    for (frame, (seq, dir, kind, utf8, b64, close_code)) in resp.frames.iter().zip(expected) {
        assert_eq!(frame.seq, seq);
        assert_eq!(frame.direction, dir);
        assert_eq!(frame.kind, kind);
        assert_eq!(frame.payload_utf8.as_deref(), utf8);
        assert_eq!(frame.payload_base64.as_deref(), b64);
        assert_eq!(frame.close_code, close_code);
        assert!(!frame.payload_truncated);
    }
}

#[tokio::test]
async fn ws_and_wss_bidirectional_frame_capture_and_mcp_listing()
-> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let dir = TempDirGuard::new("ws-wss")?;

    // 1. Plain WS upstream server
    let ws_listener = TcpListener::bind("127.0.0.1:0").await?;
    let ws_port = ws_listener.local_addr()?.port();
    let ws_task = tokio::spawn(async move {
        while let Ok((stream, _)) = ws_listener.accept().await {
            tokio::spawn(serve_ws_echo_connection(stream));
        }
    });

    // 2. TLS WSS upstream server
    let tls_cfg = generate_self_signed_tls_server_config(&["ws.local.test"])?;
    let tls_acceptor = TlsAcceptor::from(tls_cfg);
    let wss_listener = TcpListener::bind("127.0.0.1:0").await?;
    let wss_port = wss_listener.local_addr()?.port();
    let wss_task = tokio::spawn(async move {
        while let Ok((stream, _)) = wss_listener.accept().await {
            let acceptor = tls_acceptor.clone();
            tokio::spawn(async move {
                if let Ok(tls) = acceptor.accept(stream).await {
                    serve_ws_echo_connection(tls).await;
                }
            });
        }
    });

    let server = ProxyServer::start(ProxyServerConfig {
        listen_port: 0,
        bind_ipv6_loopback: false,
        control_port: 0,
        runtime_dir: Some(dir.path.clone()),
        ca_dir: Some(dir.path.join("ca")),
        ssl_proxying_enabled: true,
        honor_system_bypass: true,
        insecure_upstream: true,
        initial_rules: vec![RuleEntry {
            id: "inc-ws-local".to_string(),
            name: "Include ws.local.test".to_string(),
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
        ..ProxyServerConfig::default()
    })
    .await?;

    let disc = server.discovery().clone();
    let ca_der = CertificateDer::from(fs::read(server.ca().cert_der_path())?);

    // Run plain ws:// test through forward HTTP proxy
    {
        let tcp = TcpStream::connect(&disc.proxy_ipv4).await?;
        let req_line = format!("GET http://127.0.0.1:{ws_port}/echo HTTP/1.1");
        let host = format!("127.0.0.1:{ws_port}");
        run_ws_client_script(tcp, &req_line, &host).await?;
    }

    // Run wss:// test through CONNECT + MITM TLS
    {
        let authority = format!("127.0.0.1:{wss_port}");
        let tcp = connect_200(&disc.proxy_ipv4, &authority).await?;
        let connector = TlsConnector::from(build_client_tls_config(ca_der)?);
        let tls = connector
            .connect(ServerName::try_from("ws.local.test".to_string())?, tcp)
            .await?;
        run_ws_client_script(tls, "GET /secure-echo HTTP/1.1", "ws.local.test").await?;
    }

    // Wait briefly for both flows to settle as Completed
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        let flows = server.store().list_since_id(0, 100).flows;
        if flows.len() >= 2 && flows.iter().all(|f| f.state == FlowState::Completed) {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for WS flows to complete: {flows:?}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let flows = server.store().list_since_id(0, 100).flows;
    assert_eq!(flows.len(), 2);

    for flow in &flows {
        assert_eq!(flow.status_code, Some(101));
        assert_eq!(flow.stream_kind.as_deref(), Some("websocket"));
        assert_eq!(flow.stream_frame_count, 10);

        // Verify Control Plane GET /api/v1/flows/{id}/frames
        let (status, body) = control_request(
            &disc.control_addr,
            &disc.auth_token,
            "GET",
            &format!("/api/v1/flows/{}/frames?since_seq=0&limit=500", flow.id),
            None,
        )
        .await?;
        assert_eq!(status, StatusCode::OK);
        let parsed: StreamFramesResponse = serde_json::from_slice(&body)?;
        assert_eq!(parsed.flow_id, flow.id);
        verify_ws_frames_sequence(&parsed);

        // Verify incremental since_seq paging
        let (status2, body2) = control_request(
            &disc.control_addr,
            &disc.auth_token,
            "GET",
            &format!("/api/v1/flows/{}/frames?since_seq=8&limit=500", flow.id),
            None,
        )
        .await?;
        assert_eq!(status2, StatusCode::OK);
        let paged: StreamFramesResponse = serde_json::from_slice(&body2)?;
        assert_eq!(paged.total_frames, 10);
        assert_eq!(paged.frames.len(), 2);
        assert_eq!(paged.frames[0].seq, 9);
        assert_eq!(paged.frames[1].seq, 10);
    }

    // Verify 404 on unknown flow_id
    let (not_found_status, _) = control_request(
        &disc.control_addr,
        &disc.auth_token,
        "GET",
        "/api/v1/flows/99999/frames",
        None,
    )
    .await?;
    assert_eq!(not_found_status, StatusCode::NOT_FOUND);

    // Verify text search recognizes stream_kind == "websocket"
    let q_res: FlowQueryResponse = server.query_flows(&FlowFilterQuery {
        search: Some("websocket".to_string()),
        ..FlowFilterQuery::default()
    })?;
    assert_eq!(q_res.total_matched, 2);

    // Verify MCP tools/list exposes all 20 tools including list_stream_frames & set_network_throttle
    let list_res = server
        .handle_mcp_jsonrpc(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/list",
            "params": {}
        }))
        .await
        .ok_or("missing tools/list response")?;
    let tools = list_res["result"]["tools"]
        .as_array()
        .ok_or("tools array missing")?;
    assert_eq!(tools.len(), 20);
    assert!(tools.iter().any(|t| t["name"] == "list_stream_frames"));
    assert!(tools.iter().any(|t| t["name"] == "set_network_throttle"));

    // Verify MCP list_stream_frames returns exact StreamFramesResponse
    let ws_flow_id = flows[1].id;
    let mcp_frames_res = server
        .handle_mcp_jsonrpc(json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "list_stream_frames",
                "arguments": {
                    "flow_id": ws_flow_id,
                    "since_seq": 0,
                    "limit": 100
                }
            }
        }))
        .await
        .ok_or("missing list_stream_frames response")?;
    assert_eq!(mcp_frames_res["result"]["isError"], Value::Bool(false));
    let text = mcp_frames_res["result"]["content"][0]["text"]
        .as_str()
        .ok_or("missing text content")?;
    let mcp_parsed: StreamFramesResponse = serde_json::from_str(text)?;
    verify_ws_frames_sequence(&mcp_parsed);

    ws_task.abort();
    wss_task.abort();
    server.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn sse_live_streaming_capture_over_https_before_eof()
-> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let dir = TempDirGuard::new("sse-live")?;

    let tls_cfg = generate_self_signed_tls_server_config(&["sse.local.test"])?;
    let tls_acceptor = TlsAcceptor::from(tls_cfg);
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let sse_port = listener.local_addr()?.port();

    let (chunk_tx, mut chunk_rx) = mpsc::channel::<Vec<u8>>(8);
    let server_task = tokio::spawn(async move {
        let Ok((tcp, _)) = listener.accept().await else {
            return;
        };
        let Ok(mut tls) = tls_acceptor.accept(tcp).await else {
            return;
        };
        if read_http_head(&mut tls).await.is_err() {
            return;
        }
        let head = concat!(
            "HTTP/1.1 200 OK\r\n",
            "Content-Type: text/event-stream; charset=utf-8\r\n",
            "Cache-Control: no-cache\r\n",
            "Transfer-Encoding: chunked\r\n",
            "\r\n"
        );
        if tls.write_all(head.as_bytes()).await.is_err() || tls.flush().await.is_err() {
            return;
        }
        while let Some(chunk) = chunk_rx.recv().await {
            let chunk_hdr = format!("{:x}\r\n", chunk.len());
            if tls.write_all(chunk_hdr.as_bytes()).await.is_err()
                || tls.write_all(&chunk).await.is_err()
                || tls.write_all(b"\r\n").await.is_err()
                || tls.flush().await.is_err()
            {
                return;
            }
        }
        let _ = tls.write_all(b"0\r\n\r\n").await;
        let _ = tls.flush().await;
    });

    let server = ProxyServer::start(ProxyServerConfig {
        listen_port: 0,
        bind_ipv6_loopback: false,
        control_port: 0,
        runtime_dir: Some(dir.path.clone()),
        ca_dir: Some(dir.path.join("ca")),
        ssl_proxying_enabled: true,
        honor_system_bypass: true,
        insecure_upstream: true,
        initial_rules: vec![RuleEntry {
            id: "inc-sse".to_string(),
            name: "Include SSE".to_string(),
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
        ..ProxyServerConfig::default()
    })
    .await?;

    let disc = server.discovery().clone();
    let ca_der = CertificateDer::from(fs::read(server.ca().cert_der_path())?);

    let authority = format!("127.0.0.1:{sse_port}");
    let tcp = connect_200(&disc.proxy_ipv4, &authority).await?;
    let connector = TlsConnector::from(build_client_tls_config(ca_der)?);
    let tls = connector
        .connect(ServerName::try_from("sse.local.test".to_string())?, tcp)
        .await?;

    let (mut sender, conn) = client_h1::Builder::new()
        .handshake(TokioIo::new(tls))
        .await?;
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let req = Request::builder()
        .method("GET")
        .uri("/v1/chat/stream")
        .header(header::HOST, "sse.local.test")
        .header(header::ACCEPT, "text/event-stream")
        .body(Full::new(Bytes::new()))?;

    let mut resp = sender.send_request(req).await?;
    assert_eq!(resp.status(), StatusCode::OK);

    // Send 2 SSE events while keeping the upstream connection OPEN!
    chunk_tx
        .send(b": comment\nevent: token\nid: ev-1\ndata: {\"delta\":\"Hello\"}\n\n".to_vec())
        .await?;
    chunk_tx
        .send(b"data: line A\ndata: line B\n\n".to_vec())
        .await?;

    // Read until client receives both SSE events (still before EOF!)
    let mut client_received = Vec::new();
    while !String::from_utf8_lossy(&client_received).contains("line B\n\n") {
        let frame = tokio::time::timeout(Duration::from_secs(3), resp.body_mut().frame())
            .await?
            .ok_or("SSE stream ended prematurely")??;
        if let Some(data) = frame.data_ref() {
            client_received.extend_from_slice(data);
        }
    }

    // Verify frames are ALREADY visible in GET /api/v1/flows/{id}/frames WHILE STILL OPEN!
    let live_flows = server.store().list_since_id(0, 50).flows;
    assert_eq!(live_flows.len(), 1);
    let sse_flow_id = live_flows[0].id;
    assert_eq!(live_flows[0].state, FlowState::Pending);
    assert_eq!(live_flows[0].stream_kind.as_deref(), Some("sse"));
    assert_eq!(live_flows[0].stream_frame_count, 2);

    let (status, body) = control_request(
        &disc.control_addr,
        &disc.auth_token,
        "GET",
        &format!("/api/v1/flows/{sse_flow_id}/frames"),
        None,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    let live_frames: StreamFramesResponse = serde_json::from_slice(&body)?;
    assert_eq!(live_frames.stream_kind.as_deref(), Some("sse"));
    assert_eq!(live_frames.total_frames, 2);
    assert_eq!(live_frames.frames.len(), 2);
    assert_eq!(live_frames.frames[0].seq, 1);
    assert_eq!(live_frames.frames[0].kind, StreamFrameKind::SseEvent);
    assert_eq!(
        live_frames.frames[0].sse_event_name.as_deref(),
        Some("token")
    );
    assert_eq!(live_frames.frames[0].sse_event_id.as_deref(), Some("ev-1"));
    assert_eq!(
        live_frames.frames[0].payload_utf8.as_deref(),
        Some("{\"delta\":\"Hello\"}")
    );
    assert_eq!(live_frames.frames[1].seq, 2);
    assert_eq!(live_frames.frames[1].sse_event_name, None);
    assert_eq!(live_frames.frames[1].sse_event_id, None);
    assert_eq!(
        live_frames.frames[1].payload_utf8.as_deref(),
        Some("line A\nline B")
    );

    // Send final event and close stream
    chunk_tx
        .send(b"event: done\ndata: [DONE]\n\n".to_vec())
        .await?;
    drop(chunk_tx);

    // Drain to EOF
    while let Some(frame) = resp.body_mut().frame().await {
        let _ = frame?;
    }
    let _ = server_task.await;

    // Wait briefly for TeeBody completion
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        let summary = server.store().get_summary(sse_flow_id)?;
        if summary.state == FlowState::Completed {
            assert_eq!(summary.stream_frame_count, 3);
            break;
        }
        assert!(tokio::time::Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(15)).await;
    }

    // Verify incremental since_seq=2 returns only event 3
    let (status2, body2) = control_request(
        &disc.control_addr,
        &disc.auth_token,
        "GET",
        &format!("/api/v1/flows/{sse_flow_id}/frames?since_seq=2"),
        None,
    )
    .await?;
    assert_eq!(status2, StatusCode::OK);
    let tail: StreamFramesResponse = serde_json::from_slice(&body2)?;
    assert_eq!(tail.total_frames, 3);
    assert_eq!(tail.frames.len(), 1);
    assert_eq!(tail.frames[0].seq, 3);
    assert_eq!(tail.frames[0].sse_event_name.as_deref(), Some("done"));
    assert_eq!(tail.frames[0].payload_utf8.as_deref(), Some("[DONE]"));

    server.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn token_bucket_500kbps_shaping_offline_preset_and_per_rule_throttle()
-> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let dir = TempDirGuard::new("throttle")?;

    // Fast upstream HTTP server serving 125,000 bytes on /blob and "ok" on /ping & /slow
    let blob = Arc::new(vec![0x42u8; 125_000]);
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let upstream_port = listener.local_addr()?.port();
    let blob_srv = Arc::clone(&blob);
    let upstream_task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let b = Arc::clone(&blob_srv);
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let b = Arc::clone(&b);
                    async move {
                        let resp = if req.uri().path() == "/blob" {
                            Response::builder()
                                .status(StatusCode::OK)
                                .header(header::CONTENT_TYPE, "application/octet-stream")
                                .header(header::CONTENT_LENGTH, b.len())
                                .body(Full::new(Bytes::from((*b).clone())))
                        } else {
                            Response::builder()
                                .status(StatusCode::OK)
                                .header(header::CONTENT_TYPE, "text/plain")
                                .body(Full::new(Bytes::from_static(b"ok")))
                        };
                        Ok::<_, http::Error>(
                            resp.unwrap_or_else(|_| Response::new(Full::new(Bytes::new()))),
                        )
                    }
                });
                let _ = server_h1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    let server = ProxyServer::start(ProxyServerConfig {
        listen_port: 0,
        bind_ipv6_loopback: false,
        control_port: 0,
        runtime_dir: Some(dir.path.clone()),
        ca_dir: Some(dir.path.join("ca")),
        ..ProxyServerConfig::default()
    })
    .await?;

    let disc = server.discovery().clone();

    // 1. Reject invalid packet_loss_pct > 100 via POST /api/v1/throttle
    let bad_profile = ThrottleProfile {
        enabled: true,
        preset: NetworkPresetId::Custom,
        packet_loss_pct: 101,
        ..ThrottleProfile::default()
    };
    let (bad_status, _) = control_request(
        &disc.control_addr,
        &disc.auth_token,
        "POST",
        "/api/v1/throttle",
        Some(serde_json::to_vec(&bad_profile)?),
    )
    .await?;
    assert_eq!(bad_status, StatusCode::BAD_REQUEST);

    // 2. Enable 500 kbps download shaping (62,500 B/s -> 125,000 B in ~2.00s ± 8%)
    let cap_500 = ThrottleProfile {
        enabled: true,
        preset: NetworkPresetId::Custom,
        latency_ms: 0,
        jitter_ms: 0,
        download_kbps: 500,
        upload_kbps: 0,
        packet_loss_pct: 0,
    };
    let (set_status, set_body) = control_request(
        &disc.control_addr,
        &disc.auth_token,
        "POST",
        "/api/v1/throttle",
        Some(serde_json::to_vec(&cap_500)?),
    )
    .await?;
    assert_eq!(set_status, StatusCode::OK);
    let stored: ThrottleProfile = serde_json::from_slice(&set_body)?;
    assert_eq!(stored, cap_500);

    let (get_status, get_body) = control_request(
        &disc.control_addr,
        &disc.auth_token,
        "GET",
        "/api/v1/throttle",
        None,
    )
    .await?;
    assert_eq!(get_status, StatusCode::OK);
    assert_eq!(
        serde_json::from_slice::<ThrottleProfile>(&get_body)?,
        cap_500
    );

    let req = Request::builder()
        .method("GET")
        .uri(format!("http://127.0.0.1:{upstream_port}/blob"))
        .header(header::HOST, format!("127.0.0.1:{upstream_port}"))
        .body(Full::new(Bytes::new()))?;
    let started = Instant::now();
    let (status, _hdrs, body) = send_http_via_proxy(&disc.proxy_ipv4, req).await?;
    let elapsed = started.elapsed().as_secs_f64();
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body.len(), 125_000);
    assert_eq!(body, *blob);
    assert!(
        (1.84..=2.16).contains(&elapsed),
        "expected 500 kbps download of 125,000 bytes in 1.84..=2.16s (±8%), got {elapsed:.3}s"
    );

    // 3. Switch to Offline preset via MCP set_network_throttle
    let mcp_offline = server
        .handle_mcp_jsonrpc(json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {
                "name": "set_network_throttle",
                "arguments": {
                    "enabled": true,
                    "preset": "offline"
                }
            }
        }))
        .await
        .ok_or("missing set_network_throttle response")?;
    assert_eq!(mcp_offline["result"]["isError"], Value::Bool(false));
    let offline_text = mcp_offline["result"]["content"][0]["text"]
        .as_str()
        .ok_or("missing offline text")?;
    let offline_prof: ThrottleProfile = serde_json::from_str(offline_text)?;
    assert!(offline_prof.enabled);
    assert_eq!(offline_prof.preset, NetworkPresetId::Offline);
    assert_eq!(offline_prof.packet_loss_pct, 100);

    // Proxied request must return immediate 503 with X-Netpane-Throttle: offline
    let req_off = Request::builder()
        .method("GET")
        .uri(format!("http://127.0.0.1:{upstream_port}/ping"))
        .header(header::HOST, format!("127.0.0.1:{upstream_port}"))
        .body(Full::new(Bytes::new()))?;
    let (off_status, off_hdrs, _) = send_http_via_proxy(&disc.proxy_ipv4, req_off).await?;
    assert_eq!(off_status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        off_hdrs
            .get("x-netpane-throttle")
            .and_then(|v| v.to_str().ok()),
        Some("offline")
    );

    // Loopback Control Plane MUST NOT be throttled even when Offline is enabled!
    let (health_status, _) = control_request(
        &disc.control_addr,
        &disc.auth_token,
        "GET",
        "/api/v1/health",
        None,
    )
    .await?;
    assert_eq!(health_status, StatusCode::OK);

    // 4. Disable global throttle and test per-rule RuleAction::Throttle (latency + matched_rule_action)
    let _ = server.set_throttle_profile(ThrottleProfile::default())?;
    server.try_upsert_rule(RuleEntry {
        id: "r-slow-path".to_string(),
        name: "Slow /slow".to_string(),
        enabled: true,
        source: RuleSource::User,
        priority: 200,
        match_spec: MatchSpec {
            host_glob: Some("127.0.0.1".to_string()),
            path_glob: Some("/slow".to_string()),
            method: Some("GET".to_string()),
        },
        action: RuleAction::Throttle {
            profile: ThrottleProfile {
                enabled: true,
                preset: NetworkPresetId::Custom,
                latency_ms: 120,
                jitter_ms: 0,
                download_kbps: 0,
                upload_kbps: 0,
                packet_loss_pct: 0,
            },
        },
    })?;

    let req_slow = Request::builder()
        .method("GET")
        .uri(format!("http://127.0.0.1:{upstream_port}/slow"))
        .header(header::HOST, format!("127.0.0.1:{upstream_port}"))
        .body(Full::new(Bytes::new()))?;
    let slow_started = Instant::now();
    let (slow_status, _, slow_body) = send_http_via_proxy(&disc.proxy_ipv4, req_slow).await?;
    let slow_elapsed_ms = slow_started.elapsed().as_millis();
    assert_eq!(slow_status, StatusCode::OK);
    assert_eq!(slow_body, b"ok");
    assert!(
        slow_elapsed_ms >= 100,
        "expected per-rule 120ms latency, got {slow_elapsed_ms}ms"
    );

    // Verify FlowRowSummary recorded matched_rule_id = "r-slow-path", matched_rule_action = "throttle"
    let all_flows: Vec<FlowRowSummary> = server.store().list_since_id(0, 50).flows;
    let slow_flow = all_flows
        .iter()
        .find(|f| f.path == "/slow")
        .ok_or("missing /slow flow")?;
    assert_eq!(slow_flow.matched_rule_id.as_deref(), Some("r-slow-path"));
    assert_eq!(slow_flow.matched_rule_action.as_deref(), Some("throttle"));

    upstream_task.abort();
    server.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn audit_p0_2_hot_disable_1kbps_mid_transfer_and_none_preset_normalization()
-> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let dir = TempDirGuard::new("p0-2-hot-disable")?;

    let blob = Arc::new(vec![0x7Au8; 64 * 1024]);
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let upstream_port = listener.local_addr()?.port();
    let blob_srv = Arc::clone(&blob);
    let upstream_task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let b = Arc::clone(&blob_srv);
            tokio::spawn(async move {
                let svc = service_fn(move |_req: Request<hyper::body::Incoming>| {
                    let b = Arc::clone(&b);
                    async move {
                        let resp = Response::builder()
                            .status(StatusCode::OK)
                            .header(header::CONTENT_TYPE, "application/octet-stream")
                            .header(header::CONTENT_LENGTH, b.len())
                            .body(Full::new(Bytes::from((*b).clone())));
                        Ok::<_, http::Error>(
                            resp.unwrap_or_else(|_| Response::new(Full::new(Bytes::new()))),
                        )
                    }
                });
                let _ = server_h1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    let server = ProxyServer::start(ProxyServerConfig {
        listen_port: 0,
        bind_ipv6_loopback: false,
        control_port: 0,
        runtime_dir: Some(dir.path.clone()),
        ca_dir: Some(dir.path.join("ca")),
        ..ProxyServerConfig::default()
    })
    .await?;

    let disc = server.discovery().clone();

    // 1. Verify MCP set_network_throttle with preset="none" & enabled=true coerces enabled=false
    let mcp_none = server
        .handle_mcp_jsonrpc(json!({
            "jsonrpc": "2.0",
            "id": 99,
            "method": "tools/call",
            "params": {
                "name": "set_network_throttle",
                "arguments": {
                    "enabled": true,
                    "preset": "none"
                }
            }
        }))
        .await
        .ok_or("missing set_network_throttle response")?;
    assert_eq!(mcp_none["result"]["isError"], Value::Bool(false));
    let none_text = mcp_none["result"]["content"][0]["text"]
        .as_str()
        .ok_or("missing text")?;
    let none_prof: ThrottleProfile = serde_json::from_str(none_text)?;
    assert!(!none_prof.enabled);
    assert_eq!(none_prof.preset, NetworkPresetId::None);

    // 2. Enable 1 kbps global download cap, start a 64 KiB transfer, then hot-disable mid-transfer!
    let _ = server.set_throttle_profile(ThrottleProfile {
        enabled: true,
        preset: NetworkPresetId::Custom,
        latency_ms: 0,
        jitter_ms: 0,
        download_kbps: 1,
        upload_kbps: 0,
        packet_loss_pct: 0,
    })?;

    let proxy_addr = disc.proxy_ipv4.clone();
    let transfer_task = tokio::spawn(async move {
        let req = Request::builder()
            .method("GET")
            .uri(format!("http://127.0.0.1:{upstream_port}/blob"))
            .header(header::HOST, format!("127.0.0.1:{upstream_port}"))
            .body(Full::new(Bytes::new()))?;
        send_http_via_proxy(&proxy_addr, req).await
    });

    // Give the transfer enough time to connect, receive initial slice, and park on 1 kbps bucket
    tokio::time::sleep(Duration::from_millis(80)).await;
    let disabled_at = Instant::now();
    let _ = server.set_throttle_profile(ThrottleProfile::default())?;

    let (status, _hdrs, body) = tokio::time::timeout(Duration::from_secs(2), transfer_task)
        .await?
        .map_err(std::io::Error::other)??;
    let finish_after_disable = disabled_at.elapsed();

    assert_eq!(status, StatusCode::OK);
    assert_eq!(body.len(), blob.len());
    assert_eq!(body, *blob);
    assert!(
        finish_after_disable < Duration::from_millis(250),
        "expected active 1 kbps download to finish in <250ms after hot-disable, took {finish_after_disable:?}"
    );

    upstream_task.abort();
    server.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn audit_p1_1_p1_2_p1_3_ws_extensions_stripped_gzip_sse_decoded_and_no_pending_events()
-> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    use std::io::Write;

    use flate2::Compression;
    use flate2::write::GzEncoder;

    let dir = TempDirGuard::new("p1-audit")?;

    // 1. WS upstream server that verifies Sec-WebSocket-Extensions was stripped
    let ws_listener = TcpListener::bind("127.0.0.1:0").await?;
    let ws_port = ws_listener.local_addr()?.port();
    let (ws_head_tx, ws_head_rx) = tokio::sync::oneshot::channel::<String>();
    let ws_task = tokio::spawn(async move {
        let Ok((mut stream, _)) = ws_listener.accept().await else {
            return;
        };
        let Ok(head) = read_http_head(&mut stream).await else {
            return;
        };
        let _ = ws_head_tx.send(head);
        let resp = concat!(
            "HTTP/1.1 101 Switching Protocols\r\n",
            "Upgrade: websocket\r\n",
            "Connection: Upgrade\r\n",
            "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n",
            "\r\n"
        );
        if stream.write_all(resp.as_bytes()).await.is_err() || stream.flush().await.is_err() {
            return;
        }
        while let Ok((_fin, opcode, payload)) = read_ws_frame(&mut stream).await {
            if opcode == 0x8 {
                let close = encode_ws_frame(true, 0x8, None, &payload);
                let _ = stream.write_all(&close).await;
                let _ = stream.flush().await;
                let _ = stream.shutdown().await;
                break;
            }
            let echo = encode_ws_frame(true, opcode, None, &payload);
            if stream.write_all(&echo).await.is_err() || stream.flush().await.is_err() {
                break;
            }
        }
    });

    // 2. Gzipped SSE upstream server that verifies Accept-Encoding was stripped AND still forces gzip
    let sse_listener = TcpListener::bind("127.0.0.1:0").await?;
    let sse_port = sse_listener.local_addr()?.port();
    let (sse_head_tx, sse_head_rx) = tokio::sync::oneshot::channel::<String>();
    let (sse_go_tx, sse_go_rx) = tokio::sync::oneshot::channel::<()>();
    let sse_task = tokio::spawn(async move {
        let Ok((mut stream, _)) = sse_listener.accept().await else {
            return;
        };
        let Ok(head) = read_http_head(&mut stream).await else {
            return;
        };
        let _ = sse_head_tx.send(head);
        let resp_head = concat!(
            "HTTP/1.1 200 OK\r\n",
            "Content-Type: text/event-stream; charset=utf-8\r\n",
            "Content-Encoding: gzip\r\n",
            "Transfer-Encoding: chunked\r\n",
            "\r\n"
        );
        if stream.write_all(resp_head.as_bytes()).await.is_err() || stream.flush().await.is_err() {
            return;
        }

        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        let _ = gz.write_all(b"event: compressed\nid: gz-1\ndata: hello-gzip\n\n");
        let _ = gz.flush();
        let chunk1 = std::mem::take(gz.get_mut());
        let hdr1 = format!("{:x}\r\n", chunk1.len());
        if stream.write_all(hdr1.as_bytes()).await.is_err()
            || stream.write_all(&chunk1).await.is_err()
            || stream.write_all(b"\r\n").await.is_err()
            || stream.flush().await.is_err()
        {
            return;
        }

        // Hold open until test verifies live capture & zero Pending events on subscribe_flows()!
        let _ = sse_go_rx.await;

        let _ = gz.write_all(b"data: final-gzip\n\n");
        if let Ok(chunk2) = gz.finish() {
            let hdr2 = format!("{:x}\r\n", chunk2.len());
            let _ = stream.write_all(hdr2.as_bytes()).await;
            let _ = stream.write_all(&chunk2).await;
            let _ = stream.write_all(b"\r\n").await;
        }
        let _ = stream.write_all(b"0\r\n\r\n").await;
        let _ = stream.flush().await;
    });

    let server = ProxyServer::start(ProxyServerConfig {
        listen_port: 0,
        bind_ipv6_loopback: false,
        control_port: 0,
        runtime_dir: Some(dir.path.clone()),
        ca_dir: Some(dir.path.join("ca")),
        ..ProxyServerConfig::default()
    })
    .await?;

    let disc = server.discovery().clone();
    let mut flow_rx = server.subscribe_flows();

    // A. Run WebSocket request WITH Sec-WebSocket-Extensions: permessage-deflate
    {
        let mut tcp = TcpStream::connect(&disc.proxy_ipv4).await?;
        let upgrade_req = format!(
            "GET http://127.0.0.1:{ws_port}/ext-test HTTP/1.1\r\n\
             Host: 127.0.0.1:{ws_port}\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
             Sec-WebSocket-Version: 13\r\n\
             Sec-WebSocket-Extensions: permessage-deflate; client_max_window_bits\r\n\r\n"
        );
        tcp.write_all(upgrade_req.as_bytes()).await?;
        tcp.flush().await?;
        let head = read_http_head(&mut tcp).await?;
        assert!(head.starts_with("HTTP/1.1 101"));

        let upstream_ws_head = ws_head_rx.await?;
        assert!(
            !upstream_ws_head
                .to_ascii_lowercase()
                .contains("sec-websocket-extensions"),
            "Sec-WebSocket-Extensions must be stripped from outbound WS upgrade: {upstream_ws_head}"
        );

        let mask = Some([0x11, 0x22, 0x33, 0x44]);
        tcp.write_all(&encode_ws_frame(true, 0x1, mask, b"plain-utf8"))
            .await?;
        tcp.flush().await?;
        let (_fin, op, body) = read_ws_frame(&mut tcp).await?;
        assert_eq!(op, 0x1);
        assert_eq!(body, b"plain-utf8");

        // While WS is still open, subscribe_flows() MUST NOT have received any Pending event!
        assert!(
            flow_rx.try_recv().is_err(),
            "subscribe_flows() must not emit Pending stream events while WS is open"
        );

        tcp.write_all(&encode_ws_frame(true, 0x8, mask, &[0x03, 0xE8]))
            .await?;
        tcp.flush().await?;
        let _ = read_ws_frame(&mut tcp).await?;
        let _ = tcp.shutdown().await;
    }

    // Now WS completed -> exactly one Completed event arrives on subscribe_flows()
    let ws_completed = tokio::time::timeout(Duration::from_secs(2), flow_rx.recv()).await??;
    assert_eq!(ws_completed.state, FlowState::Completed);
    assert_eq!(ws_completed.stream_kind.as_deref(), Some("websocket"));
    assert_eq!(ws_completed.stream_frame_count, 4);

    // B. Run SSE request with Accept: text/event-stream and Accept-Encoding: gzip, deflate
    {
        let tcp = TcpStream::connect(&disc.proxy_ipv4).await?;
        let (mut sender, conn) = client_h1::Builder::new()
            .handshake(TokioIo::new(tcp))
            .await?;
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let req = Request::builder()
            .method("GET")
            .uri(format!("http://127.0.0.1:{sse_port}/events"))
            .header(header::HOST, format!("127.0.0.1:{sse_port}"))
            .header(header::ACCEPT, "text/event-stream")
            .header(header::ACCEPT_ENCODING, "gzip, deflate")
            .body(Full::new(Bytes::new()))?;
        let mut resp = sender.send_request(req).await?;
        assert_eq!(resp.status(), StatusCode::OK);

        let upstream_sse_head = sse_head_rx.await?;
        assert!(
            !upstream_sse_head
                .to_ascii_lowercase()
                .contains("accept-encoding"),
            "Accept-Encoding must be stripped when Accept contains text/event-stream: {upstream_sse_head}"
        );

        // Read first gzipped chunk from proxy so TeeBody::poll_frame decodes it live
        let first_frame = tokio::time::timeout(Duration::from_secs(2), resp.body_mut().frame())
            .await?
            .ok_or("missing first SSE chunk")??;
        assert!(first_frame.data_ref().is_some());

        // Still Pending -> subscribe_flows() MUST NOT emit a Pending event!
        assert!(
            flow_rx.try_recv().is_err(),
            "subscribe_flows() must not emit Pending stream events while SSE is open"
        );

        // Verify live inflated SSE event #1 is ALREADY in FlowStore!
        let all = server.store().list_since_id(0, 50).flows;
        let sse_flow = all
            .iter()
            .find(|f| f.path == "/events")
            .ok_or("missing SSE flow")?;
        assert_eq!(sse_flow.state, FlowState::Pending);
        assert_eq!(sse_flow.stream_kind.as_deref(), Some("sse"));
        assert_eq!(sse_flow.stream_frame_count, 1);

        let live = server
            .store()
            .get_stream_frames(sse_flow.id, 0, 50)
            .ok_or("missing frames")?;
        assert_eq!(live.frames.len(), 1);
        assert_eq!(live.frames[0].sse_event_name.as_deref(), Some("compressed"));
        assert_eq!(live.frames[0].sse_event_id.as_deref(), Some("gz-1"));
        assert_eq!(live.frames[0].payload_utf8.as_deref(), Some("hello-gzip"));

        // Release upstream to send second event and close
        let _ = sse_go_tx.send(());
        while let Some(frame) = resp.body_mut().frame().await {
            let _ = frame?;
        }

        let sse_completed = tokio::time::timeout(Duration::from_secs(2), flow_rx.recv()).await??;
        assert_eq!(sse_completed.state, FlowState::Completed);
        assert_eq!(sse_completed.stream_kind.as_deref(), Some("sse"));
        assert_eq!(sse_completed.stream_frame_count, 2);

        let all_sse_frames = server
            .store()
            .get_stream_frames(sse_flow.id, 0, 50)
            .ok_or("missing final frames")?;
        assert_eq!(all_sse_frames.frames.len(), 2);
        assert_eq!(
            all_sse_frames.frames[1].payload_utf8.as_deref(),
            Some("final-gzip")
        );
    }

    let _ = ws_task.await;
    let _ = sse_task.await;
    server.shutdown().await;
    Ok(())
}
