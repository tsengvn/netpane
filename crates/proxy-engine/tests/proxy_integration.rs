use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use proxy_domain::{FlowDetail, FlowKind, FlowRowSummary, FlowState, RuntimeDiscovery};
use proxy_engine::{ProxyServer, ProxyServerConfig};
use serde::Deserialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(prefix: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "netpane-p1-test-{prefix}-{}-{seq}",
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
struct StatusApiResp {
    status: String,
    proxy_ipv4: String,
    control_addr: String,
    flow_count: usize,
    capture_paused: bool,
}

#[derive(Debug, Deserialize)]
struct FlowsApiResp {
    flows: Vec<FlowRowSummary>,
    next_seq: u64,
    next_since_id: u64,
    total: usize,
}

async fn send_raw_http(
    addr: &str,
    raw_request: &[u8],
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut stream = TcpStream::connect(addr).await?;
    stream.write_all(raw_request).await?;
    stream.flush().await?;

    let mut resp = Vec::new();
    let mut buf = [0u8; 4096];
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            break;
        }
        match tokio::time::timeout(remaining, stream.read(&mut buf)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => {
                resp.extend_from_slice(&buf[..n]);
                if http_response_complete(&resp) {
                    break;
                }
            }
            Ok(Err(err)) => return Err(Box::new(err)),
            Err(_) => break,
        }
    }
    Ok(resp)
}

fn http_response_complete(buf: &[u8]) -> bool {
    let Some(header_end) = find_bytes(buf, b"\r\n\r\n") else {
        return false;
    };
    let head = String::from_utf8_lossy(&buf[..header_end]);
    let body = &buf[header_end + 4..];

    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    for line in head.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().to_ascii_lowercase();
            if key == "content-length" {
                content_length = val.parse::<usize>().ok();
            } else if key == "transfer-encoding" && val.contains("chunked") {
                chunked = true;
            }
        }
    }

    if let Some(len) = content_length {
        return body.len() >= len;
    }
    if chunked {
        return find_bytes(body, b"0\r\n\r\n").is_some();
    }
    false
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn split_http_response(raw: &[u8]) -> Result<(u16, String, Vec<u8>), Box<dyn std::error::Error>> {
    let sep = find_bytes(raw, b"\r\n\r\n").ok_or("missing HTTP header terminator")?;
    let head = String::from_utf8_lossy(&raw[..sep]).into_owned();
    let status_line = head.lines().next().ok_or("missing HTTP status line")?;
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .ok_or("missing status code")?
        .parse::<u16>()?;
    let body = raw[sep + 4..].to_vec();
    Ok((status_code, head, body))
}

fn build_tls_client_hello(sni: &str) -> Vec<u8> {
    let host = sni.as_bytes();
    let name_len = host.len() as u16;
    let list_len = (3 + host.len()) as u16;
    let ext_len = (2 + 3 + host.len()) as u16;

    let mut exts = Vec::new();
    exts.extend_from_slice(&0x0000u16.to_be_bytes());
    exts.extend_from_slice(&ext_len.to_be_bytes());
    exts.extend_from_slice(&list_len.to_be_bytes());
    exts.push(0x00);
    exts.extend_from_slice(&name_len.to_be_bytes());
    exts.extend_from_slice(host);

    let mut ch = Vec::new();
    ch.extend_from_slice(&[0x03, 0x03]);
    ch.extend_from_slice(&[0x55; 32]);
    ch.push(0x00);
    ch.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]);
    ch.extend_from_slice(&[0x01, 0x00]);
    ch.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    ch.extend_from_slice(&exts);

    let hs_len = ch.len();
    let mut hs = Vec::with_capacity(4 + hs_len);
    hs.push(0x01);
    hs.push(((hs_len >> 16) & 0xff) as u8);
    hs.push(((hs_len >> 8) & 0xff) as u8);
    hs.push((hs_len & 0xff) as u8);
    hs.extend_from_slice(&ch);

    let mut record = Vec::with_capacity(5 + hs.len());
    record.extend_from_slice(&[0x16, 0x03, 0x01]);
    record.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    record.extend_from_slice(&hs);
    record
}

#[tokio::test]
async fn http_forward_preserves_header_case_duplicates_and_captures_bodies()
-> Result<(), Box<dyn std::error::Error>> {
    let runtime_dir = TempDirGuard::new("http-case")?;

    // Raw TCP upstream so we can verify exact wire header casing received from the proxy
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await?;
    let upstream_addr = upstream_listener.local_addr()?;

    let upstream_task = tokio::spawn(async move {
        let Ok((mut sock, _)) = upstream_listener.accept().await else {
            return String::new();
        };
        let mut req_buf = Vec::new();
        let mut tmp = [0u8; 4096];
        while let Ok(n) = sock.read(&mut tmp).await {
            if n == 0 {
                break;
            }
            req_buf.extend_from_slice(&tmp[..n]);
            if let Some(sep) = find_bytes(&req_buf, b"\r\n\r\n") {
                let head = String::from_utf8_lossy(&req_buf[..sep]);
                let cl = head
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.trim()
                            .eq_ignore_ascii_case("content-length")
                            .then(|| v.trim().parse::<usize>().ok())
                            .flatten()
                    })
                    .unwrap_or(0);
                if req_buf.len() >= sep + 4 + cl {
                    break;
                }
            }
        }
        let response = concat!(
            "HTTP/1.1 201 Created\r\n",
            "X-UpStReAm-CaSe: preserved\r\n",
            "Set-Cookie: sid=alpha; Path=/\r\n",
            "Set-Cookie: pref=dark; HttpOnly\r\n",
            "Content-Type: application/json\r\n",
            "Content-Length: 17\r\n",
            "Connection: close\r\n",
            "\r\n",
            r#"{"created": true}"#
        );
        let _ = sock.write_all(response.as_bytes()).await;
        let _ = sock.shutdown().await;
        String::from_utf8_lossy(&req_buf).into_owned()
    });

    let server = ProxyServer::start(ProxyServerConfig {
        listen_port: 0,
        bind_ipv6_loopback: true,
        control_port: 0,
        runtime_dir: Some(runtime_dir.path.clone()),
        ..ProxyServerConfig::default()
    })
    .await?;

    let proxy_addr = server.discovery().proxy_ipv4.clone();
    let req_body = r#"{"hello":"world"}"#;
    let raw_req = format!(
        "POST http://{upstream_addr}/v1/items?a=1 HTTP/1.1\r\n\
         Host: {upstream_addr}\r\n\
         X-CuStOm-CaSe: keep-me\r\n\
         Proxy-Connection: keep-alive\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\
         \r\n\
         {req_body}",
        req_body.len()
    );

    let raw_resp = send_raw_http(&proxy_addr, raw_req.as_bytes()).await?;
    let (status, resp_head, resp_body) = split_http_response(&raw_resp)?;

    assert_eq!(status, 201);
    assert!(resp_head.contains("X-UpStReAm-CaSe: preserved"));
    assert!(resp_head.contains("Set-Cookie: sid=alpha; Path=/"));
    assert!(resp_head.contains("Set-Cookie: pref=dark; HttpOnly"));
    assert_eq!(resp_body, br#"{"created": true}"#);

    let upstream_received = upstream_task.await?;
    assert!(upstream_received.contains("X-CuStOm-CaSe: keep-me"));
    assert!(
        !upstream_received
            .to_ascii_lowercase()
            .contains("proxy-connection")
    );
    assert!(upstream_received.ends_with(req_body));

    // Wait briefly for response tee completion callback
    tokio::time::sleep(Duration::from_millis(30)).await;

    let store = server.store();
    assert_eq!(store.len(), 1);
    let detail = store.get_detail(1)?;
    assert_eq!(detail.summary.state, FlowState::Completed);
    assert_eq!(detail.summary.status_code, Some(201));
    assert_eq!(detail.summary.method, "POST");
    assert_eq!(detail.summary.path, "/v1/items?a=1");
    assert_eq!(detail.request_body.preview_utf8.as_deref(), Some(req_body));
    assert_eq!(
        detail.response_body.preview_utf8.as_deref(),
        Some(r#"{"created": true}"#)
    );
    assert!(
        detail
            .request_headers
            .contains(&("X-CuStOm-CaSe".to_string(), "keep-me".to_string())),
        "expected exact mixed-case request header in FlowDetail: {:?}",
        detail.request_headers
    );
    assert!(
        detail
            .response_headers
            .contains(&("X-UpStReAm-CaSe".to_string(), "preserved".to_string())),
        "expected exact mixed-case response header in FlowDetail: {:?}",
        detail.response_headers
    );
    let set_cookies: Vec<&str> = detail
        .response_headers
        .iter()
        .filter(|(k, _)| k == "Set-Cookie")
        .map(|(_, v)| v.as_str())
        .collect();
    assert_eq!(
        set_cookies,
        vec!["sid=alpha; Path=/", "pref=dark; HttpOnly"]
    );

    server.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn chunked_response_streams_without_buffering_stall() -> Result<(), Box<dyn std::error::Error>>
{
    let runtime_dir = TempDirGuard::new("chunked-stream")?;
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await?;
    let upstream_addr = upstream_listener.local_addr()?;

    let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();

    tokio::spawn(async move {
        let Ok((mut sock, _)) = upstream_listener.accept().await else {
            return;
        };
        let mut tmp = [0u8; 2048];
        let _ = sock.read(&mut tmp).await;

        let head_and_chunk1 = concat!(
            "HTTP/1.1 200 OK\r\n",
            "Transfer-Encoding: chunked\r\n",
            "Content-Type: text/plain\r\n",
            "\r\n",
            "7\r\n",
            "chunk-1\r\n"
        );
        let _ = sock.write_all(head_and_chunk1.as_bytes()).await;
        let _ = sock.flush().await;

        // Wait until the client confirms it ALREADY received chunk-1!
        let _ = release_rx.await;

        let chunk2_and_end = "7\r\nchunk-2\r\n0\r\n\r\n";
        let _ = sock.write_all(chunk2_and_end.as_bytes()).await;
        let _ = sock.flush().await;
    });

    let server = ProxyServer::start(ProxyServerConfig {
        listen_port: 0,
        bind_ipv6_loopback: false,
        control_port: 0,
        runtime_dir: Some(runtime_dir.path.clone()),
        ..ProxyServerConfig::default()
    })
    .await?;

    let mut client = TcpStream::connect(&server.discovery().proxy_ipv4).await?;
    let req = format!(
        "GET http://{upstream_addr}/stream HTTP/1.1\r\nHost: {upstream_addr}\r\nConnection: close\r\n\r\n"
    );
    client.write_all(req.as_bytes()).await?;

    // Read until chunk-1 arrives while upstream is still blocked waiting on release_tx!
    let mut received = Vec::new();
    let mut buf = [0u8; 1024];
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while find_bytes(&received, b"chunk-1").is_none() {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        assert!(!rem.is_zero(), "timed out waiting for first streamed chunk");
        let n = tokio::time::timeout(rem, client.read(&mut buf)).await??;
        assert!(n > 0, "unexpected EOF before chunk-1");
        received.extend_from_slice(&buf[..n]);
    }

    // Prove zero-stall: chunk-1 arrived BEFORE we released chunk-2!
    let _ = release_tx.send(());

    while find_bytes(&received, b"0\r\n\r\n").is_none() {
        let n = tokio::time::timeout(Duration::from_secs(3), client.read(&mut buf)).await??;
        if n == 0 {
            break;
        }
        received.extend_from_slice(&buf[..n]);
    }
    assert!(find_bytes(&received, b"chunk-2").is_some());

    tokio::time::sleep(Duration::from_millis(30)).await;
    let body = server
        .store()
        .read_body_bytes(1, flow_store::BodyPart::Response)?;
    assert_eq!(body, b"chunk-1chunk-2");

    server.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn connect_tunnel_extracts_tls_sni_and_counts_bytes() -> Result<(), Box<dyn std::error::Error>>
{
    let runtime_dir = TempDirGuard::new("connect-sni")?;
    let echo_listener = TcpListener::bind("127.0.0.1:0").await?;
    let echo_addr = echo_listener.local_addr()?;

    tokio::spawn(async move {
        let Ok((mut sock, _)) = echo_listener.accept().await else {
            return;
        };
        let mut buf = [0u8; 4096];
        if let Ok(n) = sock.read(&mut buf).await
            && n > 0
        {
            let _ = sock.write_all(b"SERVER_HELLO_ACK").await;
            let _ = sock.shutdown().await;
        }
    });

    let server = ProxyServer::start(ProxyServerConfig {
        listen_port: 0,
        bind_ipv6_loopback: false,
        control_port: 0,
        runtime_dir: Some(runtime_dir.path.clone()),
        ..ProxyServerConfig::default()
    })
    .await?;

    let mut flow_events = server.subscribe_flows();

    let mut client = TcpStream::connect(&server.discovery().proxy_ipv4).await?;
    let connect_req = format!("CONNECT {echo_addr} HTTP/1.1\r\nHost: {echo_addr}\r\n\r\n");
    client.write_all(connect_req.as_bytes()).await?;

    // Read 200 response head
    let mut head_buf = Vec::new();
    let mut byte = [0u8; 1];
    while find_bytes(&head_buf, b"\r\n\r\n").is_none() {
        let n = client.read(&mut byte).await?;
        assert!(n > 0);
        head_buf.push(byte[0]);
    }
    let head_str = String::from_utf8_lossy(&head_buf);
    assert!(head_str.starts_with("HTTP/1.1 200"));

    let client_hello = build_tls_client_hello("Secure.API.Example.COM");
    client.write_all(&client_hello).await?;

    let mut server_reply = Vec::new();
    client.read_to_end(&mut server_reply).await?;
    assert_eq!(server_reply, b"SERVER_HELLO_ACK");
    drop(client);

    let completed = tokio::time::timeout(Duration::from_secs(3), flow_events.recv()).await??;
    assert_eq!(completed.kind, FlowKind::ConnectTunnel);
    assert_eq!(completed.state, FlowState::Completed);
    assert_eq!(completed.status_code, Some(200));
    assert_eq!(completed.sni.as_deref(), Some("secure.api.example.com"));
    assert_eq!(completed.host, "secure.api.example.com");
    assert_eq!(completed.req_body_bytes, client_hello.len() as u64);
    assert_eq!(completed.res_body_bytes, b"SERVER_HELLO_ACK".len() as u64);
    assert!(completed.duration_ms.is_some());

    server.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn self_loop_guard_returns_508_for_loopback_and_hop_limit()
-> Result<(), Box<dyn std::error::Error>> {
    let runtime_dir = TempDirGuard::new("loop-guard")?;
    let server = ProxyServer::start(ProxyServerConfig {
        listen_port: 0,
        bind_ipv6_loopback: false,
        control_port: 0,
        runtime_dir: Some(runtime_dir.path.clone()),
        ..ProxyServerConfig::default()
    })
    .await?;

    let proxy_addr = server.discovery().proxy_ipv4.clone();

    // Case 1: Request targeting proxy's own IPv4 loopback address
    let loop_req = format!(
        "GET http://{proxy_addr}/self HTTP/1.1\r\nHost: {proxy_addr}\r\nConnection: close\r\n\r\n"
    );
    let raw_resp = send_raw_http(&proxy_addr, loop_req.as_bytes()).await?;
    let (status, _, _) = split_http_response(&raw_resp)?;
    assert_eq!(status, 508);

    // Case 2: Incoming x-netpane-hop >= 2
    let hop_req = "GET http://example.com/hop HTTP/1.1\r\nHost: example.com\r\nx-netpane-hop: 2\r\nConnection: close\r\n\r\n";
    let raw_resp2 = send_raw_http(&proxy_addr, hop_req.as_bytes()).await?;
    let (status2, _, _) = split_http_response(&raw_resp2)?;
    assert_eq!(status2, 508);

    let store = server.store();
    assert_eq!(store.len(), 2);
    assert_eq!(store.get_summary(1)?.status_code, Some(508));
    assert_eq!(store.get_summary(2)?.status_code, Some(508));

    server.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn control_plane_auth_routes_pause_clear_and_shutdown()
-> Result<(), Box<dyn std::error::Error>> {
    let runtime_dir = TempDirGuard::new("control-plane")?;

    let upstream_listener = TcpListener::bind("127.0.0.1:0").await?;
    let upstream_addr = upstream_listener.local_addr()?;
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = upstream_listener.accept().await {
            tokio::spawn(async move {
                let mut tmp = [0u8; 2048];
                let _ = sock.read(&mut tmp).await;
                let resp = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 4\r\nConnection: close\r\n\r\npong";
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            });
        }
    });

    let server = ProxyServer::start(ProxyServerConfig {
        listen_port: 0,
        bind_ipv6_loopback: true,
        control_port: 0,
        runtime_dir: Some(runtime_dir.path.clone()),
        ..ProxyServerConfig::default()
    })
    .await?;

    // Verify runtime.json exists and deserializes cleanly
    let runtime_json_path = runtime_dir.path.join("runtime.json");
    let raw_disc = fs::read_to_string(&runtime_json_path)?;
    let disc: RuntimeDiscovery = serde_json::from_str(&raw_disc)?;
    assert_eq!(disc, *server.discovery());
    assert_eq!(disc.auth_token.len(), 64);

    let ctrl = &disc.control_addr;
    let token = &disc.auth_token;

    // 1. Unauthorized without token -> 401
    let unauth = send_raw_http(
        ctrl,
        b"GET /api/v1/status HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await?;
    let (unauth_status, _, _) = split_http_response(&unauth)?;
    assert_eq!(unauth_status, 401);

    // 2. Wrong token -> 401
    let wrong_auth = send_raw_http(
        ctrl,
        b"GET /api/v1/status HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer deadbeef\r\nConnection: close\r\n\r\n",
    )
    .await?;
    let (wrong_status, _, _) = split_http_response(&wrong_auth)?;
    assert_eq!(wrong_status, 401);

    // 3. Fire one proxied request
    let ping_req = format!(
        "POST http://{upstream_addr}/ping HTTP/1.1\r\nHost: {upstream_addr}\r\nContent-Length: 4\r\nConnection: close\r\n\r\nping"
    );
    let ping_resp = send_raw_http(&disc.proxy_ipv4, ping_req.as_bytes()).await?;
    let (ping_code, _, ping_body) = split_http_response(&ping_resp)?;
    assert_eq!(ping_code, 200);
    assert_eq!(ping_body, b"pong");

    tokio::time::sleep(Duration::from_millis(30)).await;

    // 4. GET /api/v1/status
    let status_raw = send_raw_http(
        ctrl,
        format!("GET /api/v1/status HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n").as_bytes(),
    )
    .await?;
    let (code, _, body) = split_http_response(&status_raw)?;
    assert_eq!(code, 200);
    let status_json: StatusApiResp = serde_json::from_slice(&body)?;
    assert_eq!(status_json.status, "ok");
    assert_eq!(status_json.flow_count, 1);
    assert!(!status_json.capture_paused);
    assert_eq!(status_json.proxy_ipv4, disc.proxy_ipv4);
    assert_eq!(status_json.control_addr, disc.control_addr);

    // 5. GET /api/v1/flows
    let flows_raw = send_raw_http(
        ctrl,
        format!("GET /api/v1/flows?since_seq=0&limit=500 HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n").as_bytes(),
    )
    .await?;
    let (code, _, body) = split_http_response(&flows_raw)?;
    assert_eq!(code, 200);
    let flows_json: FlowsApiResp = serde_json::from_slice(&body)?;
    assert_eq!(flows_json.flows.len(), 1);
    assert_eq!(flows_json.total, 1);
    assert!(flows_json.next_seq > 0);
    assert_eq!(flows_json.next_since_id, 1);

    // 6. GET /api/v1/flows/1 and /body?part=request|response
    let detail_raw = send_raw_http(
        ctrl,
        format!("GET /api/v1/flows/1 HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n").as_bytes(),
    )
    .await?;
    let (code, _, body) = split_http_response(&detail_raw)?;
    assert_eq!(code, 200);
    let detail: FlowDetail = serde_json::from_slice(&body)?;
    assert_eq!(detail.summary.id, 1);
    assert_eq!(detail.request_body.preview_utf8.as_deref(), Some("ping"));
    assert_eq!(detail.response_body.preview_utf8.as_deref(), Some("pong"));

    let req_body_raw = send_raw_http(
        ctrl,
        format!("GET /api/v1/flows/1/body?part=request HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n").as_bytes(),
    )
    .await?;
    let (code, _, body) = split_http_response(&req_body_raw)?;
    assert_eq!(code, 200);
    assert_eq!(body, b"ping");

    let res_body_raw = send_raw_http(
        ctrl,
        format!("GET /api/v1/flows/1/body?part=response HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n").as_bytes(),
    )
    .await?;
    let (code, _, body) = split_http_response(&res_body_raw)?;
    assert_eq!(code, 200);
    assert_eq!(body, b"pong");

    // 7. Pause capture: traffic still proxies transparently, flow count unchanged
    let pause_raw = send_raw_http(
        ctrl,
        format!("POST /api/v1/capture/pause HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").as_bytes(),
    )
    .await?;
    let (code, _, body) = split_http_response(&pause_raw)?;
    assert_eq!(code, 200);
    assert_eq!(body, br#"{"capture_paused":true}"#);

    let paused_resp = send_raw_http(&disc.proxy_ipv4, ping_req.as_bytes()).await?;
    let (paused_code, _, paused_body) = split_http_response(&paused_resp)?;
    assert_eq!(paused_code, 200);
    assert_eq!(paused_body, b"pong");
    assert_eq!(server.store().len(), 1);

    // 8. Resume capture + clear flows
    let resume_raw = send_raw_http(
        ctrl,
        format!("POST /api/v1/capture/resume HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").as_bytes(),
    )
    .await?;
    let (code, _, body) = split_http_response(&resume_raw)?;
    assert_eq!(code, 200);
    assert_eq!(body, br#"{"capture_paused":false}"#);

    let clear_raw = send_raw_http(
        ctrl,
        format!("POST /api/v1/flows/clear HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").as_bytes(),
    )
    .await?;
    let (code, _, body) = split_http_response(&clear_raw)?;
    assert_eq!(code, 200);
    assert_eq!(body, br#"{"cleared":true}"#);
    assert!(server.store().is_empty());

    // 9. Graceful shutdown via POST /api/v1/shutdown removes runtime.json
    let shutdown_raw = send_raw_http(
        ctrl,
        format!("POST /api/v1/shutdown HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").as_bytes(),
    )
    .await?;
    let (code, _, body) = split_http_response(&shutdown_raw)?;
    assert_eq!(code, 200);
    assert_eq!(body, br#"{"shutting_down":true}"#);

    tokio::time::timeout(Duration::from_secs(3), server.wait_for_shutdown()).await?;
    assert!(!runtime_json_path.exists());

    Ok(())
}

#[tokio::test]
async fn connect_tunnel_extracts_sni_from_segmented_two_chunk_client_hello()
-> Result<(), Box<dyn std::error::Error>> {
    let runtime_dir = TempDirGuard::new("connect-sni-segmented")?;
    let echo_listener = TcpListener::bind("127.0.0.1:0").await?;
    let echo_addr = echo_listener.local_addr()?;

    let client_hello = build_tls_client_hello("PQ-Segmented.API.Example.COM");
    let expected_len = client_hello.len();

    tokio::spawn(async move {
        let Ok((mut sock, _)) = echo_listener.accept().await else {
            return;
        };
        let mut received = Vec::new();
        let mut buf = [0u8; 4096];
        while received.len() < expected_len {
            match sock.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => received.extend_from_slice(&buf[..n]),
            }
        }
        let _ = sock.write_all(&received).await;
        let _ = sock.shutdown().await;
    });

    let server = ProxyServer::start(ProxyServerConfig {
        listen_port: 0,
        bind_ipv6_loopback: false,
        control_port: 0,
        runtime_dir: Some(runtime_dir.path.clone()),
        ..ProxyServerConfig::default()
    })
    .await?;

    let mut flow_events = server.subscribe_flows();

    let mut client = TcpStream::connect(&server.discovery().proxy_ipv4).await?;
    let _ = client.set_nodelay(true);
    let connect_req = format!("CONNECT {echo_addr} HTTP/1.1\r\nHost: {echo_addr}\r\n\r\n");
    client.write_all(connect_req.as_bytes()).await?;

    let mut head_buf = Vec::new();
    let mut byte = [0u8; 1];
    while find_bytes(&head_buf, b"\r\n\r\n").is_none() {
        let n = client.read(&mut byte).await?;
        assert!(n > 0);
        head_buf.push(byte[0]);
    }
    assert!(String::from_utf8_lossy(&head_buf).starts_with("HTTP/1.1 200"));

    // Send TLS ClientHello split across 2 TCP segments separated by 20ms
    let split_at = 18;
    client.write_all(&client_hello[..split_at]).await?;
    client.flush().await?;
    tokio::time::sleep(Duration::from_millis(20)).await;
    client.write_all(&client_hello[split_at..]).await?;
    client.flush().await?;

    let mut echoed = Vec::new();
    client.read_to_end(&mut echoed).await?;
    assert_eq!(echoed, client_hello);
    drop(client);

    let completed = tokio::time::timeout(Duration::from_secs(3), flow_events.recv()).await??;
    assert_eq!(
        completed.sni.as_deref(),
        Some("pq-segmented.api.example.com")
    );
    assert_eq!(completed.host, "pq-segmented.api.example.com");

    server.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn chunked_response_records_http_trailers_in_flow_detail()
-> Result<(), Box<dyn std::error::Error>> {
    let runtime_dir = TempDirGuard::new("http-trailers")?;
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await?;
    let upstream_addr = upstream_listener.local_addr()?;

    tokio::spawn(async move {
        let Ok((mut sock, _)) = upstream_listener.accept().await else {
            return;
        };
        let mut tmp = [0u8; 2048];
        let _ = sock.read(&mut tmp).await;
        let resp = concat!(
            "HTTP/1.1 200 OK\r\n",
            "Transfer-Encoding: chunked\r\n",
            "Trailer: grpc-status, x-stream-digest\r\n",
            "Content-Type: text/plain\r\n",
            "\r\n",
            "5\r\n",
            "hello\r\n",
            "0\r\n",
            "grpc-status: 0\r\n",
            "x-stream-digest: sha256-ok\r\n",
            "\r\n"
        );
        let _ = sock.write_all(resp.as_bytes()).await;
        let _ = sock.shutdown().await;
    });

    let server = ProxyServer::start(ProxyServerConfig {
        listen_port: 0,
        bind_ipv6_loopback: false,
        control_port: 0,
        runtime_dir: Some(runtime_dir.path.clone()),
        ..ProxyServerConfig::default()
    })
    .await?;

    let mut flow_events = server.subscribe_flows();
    let req = format!(
        "GET http://{upstream_addr}/grpc-like HTTP/1.1\r\nHost: {upstream_addr}\r\nTE: trailers\r\nConnection: close\r\n\r\n"
    );
    let mut client = TcpStream::connect(&server.discovery().proxy_ipv4).await?;
    client.write_all(req.as_bytes()).await?;
    let mut raw_resp = Vec::new();
    client.read_to_end(&mut raw_resp).await?;
    let resp_str = String::from_utf8_lossy(&raw_resp);
    assert!(resp_str.starts_with("HTTP/1.1 200"));
    assert!(resp_str.contains("hello"));
    assert!(resp_str.to_ascii_lowercase().contains("grpc-status: 0"));

    let _ = tokio::time::timeout(Duration::from_secs(3), flow_events.recv()).await??;
    let detail = server.store().get_detail(1)?;
    assert_eq!(detail.summary.state, FlowState::Completed);
    assert!(
        detail
            .response_trailers
            .contains(&("grpc-status".to_string(), "0".to_string())),
        "expected grpc-status trailer in FlowDetail: {:?}",
        detail.response_trailers
    );
    assert!(
        detail
            .response_trailers
            .contains(&("x-stream-digest".to_string(), "sha256-ok".to_string())),
        "expected x-stream-digest trailer in FlowDetail: {:?}",
        detail.response_trailers
    );

    server.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn pre_bind_failure_does_not_clobber_active_runtime_and_control_rejects_origin()
-> Result<(), Box<dyn std::error::Error>> {
    let runtime_dir = TempDirGuard::new("prebind-origin")?;
    let server = ProxyServer::start(ProxyServerConfig {
        listen_port: 0,
        bind_ipv6_loopback: false,
        control_port: 0,
        runtime_dir: Some(runtime_dir.path.clone()),
        ..ProxyServerConfig::default()
    })
    .await?;

    let active_port = server
        .discovery()
        .proxy_ipv4
        .rsplit_once(':')
        .ok_or("missing port")?
        .1
        .parse::<u16>()?;
    let runtime_json_path = runtime_dir.path.join("runtime.json");
    let before_json = fs::read_to_string(&runtime_json_path)?;

    // Attempt to start a second server on the exact same port & runtime_dir -> must fail BEFORE touching files!
    let second = ProxyServer::start(ProxyServerConfig {
        listen_port: active_port,
        bind_ipv6_loopback: false,
        control_port: 0,
        runtime_dir: Some(runtime_dir.path.clone()),
        ..ProxyServerConfig::default()
    })
    .await;
    assert!(second.is_err());
    let after_json = fs::read_to_string(&runtime_json_path)?;
    assert_eq!(before_json, after_json);

    // Control plane rejects browser Origin header with 403 Forbidden (DNS rebinding / CSRF defense)
    let origin_req = format!(
        "GET /api/v1/status HTTP/1.1\r\nHost: localhost\r\nOrigin: https://evil.example\r\nAuthorization: Bearer {}\r\nConnection: close\r\n\r\n",
        server.discovery().auth_token
    );
    let origin_resp =
        send_raw_http(&server.discovery().control_addr, origin_req.as_bytes()).await?;
    let (origin_code, _, _) = split_http_response(&origin_resp)?;
    assert_eq!(origin_code, 403);

    // Self-loop guard also blocks targeting the control plane port!
    let ctrl_loop_req = format!(
        "GET http://{}/api/v1/status HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
        server.discovery().control_addr,
        server.discovery().control_addr
    );
    let ctrl_loop_resp =
        send_raw_http(&server.discovery().proxy_ipv4, ctrl_loop_req.as_bytes()).await?;
    let (ctrl_loop_code, _, _) = split_http_response(&ctrl_loop_resp)?;
    assert_eq!(ctrl_loop_code, 508);

    server.shutdown().await;
    Ok(())
}
