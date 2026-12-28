use std::sync::{
    Arc,
    atomic::{AtomicU8, Ordering},
};

use proxy_domain::{
    FlowFilterQuery, MatchSpec, RuleAction, RuleEntry, RuleSource, UpstreamProxyConfig,
    UpstreamScheme,
};
use proxy_engine::probe::{ProbeOptions, probe_proxy};
use proxy_engine::upstream::UpstreamErrorKind;
use proxy_engine::{ProxyServer, ProxyServerConfig, rules_persist};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// Spawn a minimal RFC 1928/1929 SOCKS5 server that records the received `ATYP` byte
/// and proxies HTTP traffic to a local target address (proving `Socks5h` sends `ATYP=0x03`).
async fn spawn_mock_socks5_server(
    expected_auth: Option<(String, String)>,
    route_domain_to: std::net::SocketAddr,
    observed_atyp: Arc<AtomicU8>,
) -> Result<std::net::SocketAddr, Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;

    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let auth = expected_auth.clone();
            let atyp_slot = Arc::clone(&observed_atyp);
            tokio::spawn(async move {
                let mut hdr = [0u8; 2];
                if sock.read_exact(&mut hdr).await.is_err() || hdr[0] != 0x05 {
                    return;
                }
                let mut methods = vec![0u8; hdr[1] as usize];
                if sock.read_exact(&mut methods).await.is_err() {
                    return;
                }

                if let Some((want_user, want_pass)) = auth {
                    if !methods.contains(&0x02) {
                        let _ = sock.write_all(&[0x05, 0xFF]).await;
                        return;
                    }
                    if sock.write_all(&[0x05, 0x02]).await.is_err() {
                        return;
                    }
                    let mut ver_ulen = [0u8; 2];
                    if sock.read_exact(&mut ver_ulen).await.is_err() {
                        return;
                    }
                    let mut user = vec![0u8; ver_ulen[1] as usize];
                    if sock.read_exact(&mut user).await.is_err() {
                        return;
                    }
                    let mut plen = [0u8; 1];
                    if sock.read_exact(&mut plen).await.is_err() {
                        return;
                    }
                    let mut pass = vec![0u8; plen[0] as usize];
                    if sock.read_exact(&mut pass).await.is_err() {
                        return;
                    }
                    if user == want_user.as_bytes() && pass == want_pass.as_bytes() {
                        let _ = sock.write_all(&[0x01, 0x00]).await;
                    } else {
                        let _ = sock.write_all(&[0x01, 0x01]).await;
                        return;
                    }
                } else if sock.write_all(&[0x05, 0x00]).await.is_err() {
                    return;
                }

                // Read CONNECT request
                let mut req_hdr = [0u8; 4];
                if sock.read_exact(&mut req_hdr).await.is_err() || req_hdr[1] != 0x01 {
                    return;
                }
                atyp_slot.store(req_hdr[3], Ordering::SeqCst);

                let target_addr: std::net::SocketAddr = match req_hdr[3] {
                    0x01 => {
                        let mut ip = [0u8; 4];
                        let mut port = [0u8; 2];
                        if sock.read_exact(&mut ip).await.is_err()
                            || sock.read_exact(&mut port).await.is_err()
                        {
                            return;
                        }
                        std::net::SocketAddr::from((ip, u16::from_be_bytes(port)))
                    }
                    0x03 => {
                        let mut len = [0u8; 1];
                        if sock.read_exact(&mut len).await.is_err() {
                            return;
                        }
                        let mut dom = vec![0u8; len[0] as usize];
                        let mut port = [0u8; 2];
                        if sock.read_exact(&mut dom).await.is_err()
                            || sock.read_exact(&mut port).await.is_err()
                        {
                            return;
                        }
                        route_domain_to
                    }
                    0x04 => {
                        let mut ip = [0u8; 16];
                        let mut port = [0u8; 2];
                        if sock.read_exact(&mut ip).await.is_err()
                            || sock.read_exact(&mut port).await.is_err()
                        {
                            return;
                        }
                        std::net::SocketAddr::from((ip, u16::from_be_bytes(port)))
                    }
                    _ => return,
                };

                let Ok(mut upstream) = TcpStream::connect(target_addr).await else {
                    let _ = sock
                        .write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                        .await;
                    return;
                };
                // Reply with a domain-type BND.ADDR (0x03) to verify client consumes variable length!
                let _ = sock
                    .write_all(&[
                        0x05, 0x00, 0x00, 0x03, 0x05, b'p', b'r', b'o', b'x', b'y', 0, 80,
                    ])
                    .await;
                let _ = tokio::io::copy_bidirectional(&mut sock, &mut upstream).await;
            });
        }
    });

    Ok(addr)
}

async fn spawn_echo_http_origin() -> Result<std::net::SocketAddr, Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    return;
                }
                let body = r#"{"ip":"203.0.113.42","country":"SG","org":"TestNet"}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });
    Ok(addr)
}

#[tokio::test]
async fn socks5h_uses_atyp_domain_with_auth_and_probe_reports_typed_errors()
-> Result<(), Box<dyn std::error::Error>> {
    let origin_addr = spawn_echo_http_origin().await?;
    let observed_atyp = Arc::new(AtomicU8::new(0));
    let socks_addr = spawn_mock_socks5_server(
        Some(("alice".to_string(), "secret".to_string())),
        origin_addr,
        Arc::clone(&observed_atyp),
    )
    .await?;

    // 1. Healthy SOCKS5h probe with domain name (non-existent locally!) proves remote DNS ATYP=0x03!
    let good_cfg = UpstreamProxyConfig {
        scheme: UpstreamScheme::Socks5h,
        host: "127.0.0.1".to_string(),
        port: socks_addr.port(),
        username: Some("alice".to_string()),
        password: Some("secret".to_string()),
    };
    let ok_res = probe_proxy(
        &good_cfg,
        &ProbeOptions {
            test_url_override: Some("http://remote-only.invalid/echo".to_string()),
            timeout_ms: 4000,
            insecure_tls: true,
        },
    )
    .await;
    assert!(ok_res.ok, "expected healthy probe, got: {ok_res:?}");
    assert_eq!(observed_atyp.load(Ordering::SeqCst), 0x03);
    assert!(ok_res.remote_dns_leak_free);
    assert_eq!(ok_res.exit_ip.as_deref(), Some("203.0.113.42"));
    assert_eq!(ok_res.country.as_deref(), Some("SG"));
    assert!(ok_res.tcp_connect_ms.is_some());

    // 2. Bad password -> typed AuthFailed
    let bad_cfg = UpstreamProxyConfig {
        password: Some("wrong".to_string()),
        ..good_cfg.clone()
    };
    let auth_res = probe_proxy(
        &bad_cfg,
        &ProbeOptions {
            test_url_override: Some("http://remote-only.invalid/echo".to_string()),
            timeout_ms: 3000,
            insecure_tls: true,
        },
    )
    .await;
    assert!(!auth_res.ok);
    assert_eq!(auth_res.error_kind, Some(UpstreamErrorKind::AuthFailed));

    // 3. Closed port -> typed ConnectionRefused
    let dead_listener = TcpListener::bind("127.0.0.1:0").await?;
    let dead_port = dead_listener.local_addr()?.port();
    drop(dead_listener);
    let dead_cfg = UpstreamProxyConfig::new_http("127.0.0.1", dead_port);
    let refused_res = probe_proxy(
        &dead_cfg,
        &ProbeOptions {
            test_url_override: Some("http://127.0.0.1:80/".to_string()),
            timeout_ms: 2000,
            insecure_tls: true,
        },
    )
    .await;
    assert!(!refused_res.ok);
    assert_eq!(
        refused_res.error_kind,
        Some(UpstreamErrorKind::ConnectionRefused)
    );
    Ok(())
}

#[tokio::test]
async fn map_response_master_bypass_hot_swap_and_app_radar_work_end_to_end()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp_dir = std::env::temp_dir().join(format!("netpane-v1-test-{}", std::process::id()));
    let mock_proxy = tmp_dir.join("mock-sysproxy.json");
    let _ = std::fs::create_dir_all(&tmp_dir);

    let origin_addr = spawn_echo_http_origin().await?;
    let server = ProxyServer::start(ProxyServerConfig {
        listen_port: 0,
        bind_ipv6_loopback: false,
        control_port: 0,
        runtime_dir: Some(tmp_dir.clone()),
        enable_control_listener: false,
        ..ProxyServerConfig::default()
    })
    .await?;

    // Enable MapResponse rule for /v2/rooms*
    let rule = RuleEntry {
        id: "mock-rooms".to_string(),
        name: "Mock Rooms".to_string(),
        enabled: true,
        source: RuleSource::User,
        priority: 100,
        match_spec: MatchSpec {
            host_glob: Some("127.0.0.1".to_string()),
            path_glob: Some("/v2/rooms*".to_string()),
            method: None,
        },
        action: RuleAction::MapResponse {
            status_code: 201,
            headers: vec![],
            body: br#"{"_mocked":true,"code":"SAIGON99"}"#.to_vec(),
        },
    };
    server.try_upsert_rule(rule)?;
    server.persist_rules()?;
    let reloaded = rules_persist::load_rules(&tmp_dir);
    assert_eq!(reloaded.len(), 1);

    let proxy_addr = server.discovery().proxy_ipv4.clone();

    // Helper to send a raw HTTP request through Netpane
    async fn send_via_proxy(proxy_addr: &str, url: &str) -> Result<String, std::io::Error> {
        let mut conn = TcpStream::connect(proxy_addr).await?;
        let req = format!("GET {url} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
        conn.write_all(req.as_bytes()).await?;
        let mut buf = Vec::new();
        conn.read_to_end(&mut buf).await?;
        Ok(String::from_utf8_lossy(&buf).into_owned())
    }

    // 1. With map_rules_enabled == true -> mocked 201 JSON!
    let mapped_resp =
        send_via_proxy(&proxy_addr, &format!("http://{origin_addr}/v2/rooms")).await?;
    assert!(
        mapped_resp.starts_with("HTTP/1.1 201"),
        "got: {mapped_resp}"
    );
    assert!(mapped_resp.contains("SAIGON99"));

    // 2. Flip master bypass -> hits real origin (200) without deleting rule!
    server.set_map_rules_enabled(false);
    assert_eq!(server.active_map_rule_count(), 1);
    let real_resp = send_via_proxy(&proxy_addr, &format!("http://{origin_addr}/v2/rooms")).await?;
    assert!(real_resp.starts_with("HTTP/1.1 200"), "got: {real_resp}");
    assert!(real_resp.contains("203.0.113.42"));

    // 3. Hot-swap upstream proxy & verify set_system_proxy_enabled preserves user_upstream_proxy (P0-2)
    let custom_up = UpstreamProxyConfig {
        scheme: UpstreamScheme::Socks5h,
        host: "198.51.100.7".to_string(),
        port: 1080,
        username: Some("u".to_string()),
        password: Some("p".to_string()),
    };
    server.set_upstream_proxy(Some(custom_up.clone()));
    assert_eq!(server.active_upstream_proxy(), Some(custom_up.clone()));

    // Use mock file for sysproxy so live Wi-Fi is never touched!
    let _ = os_sys::enable_system_proxy(&tmp_dir, "127.0.0.1", 9090, Some(&mock_proxy))?;
    assert_eq!(server.active_upstream_proxy(), Some(custom_up.clone()));
    let _ = os_sys::disable_system_proxy(&tmp_dir, "127.0.0.1:9090", Some(&mock_proxy))?;
    assert_eq!(server.active_upstream_proxy(), Some(custom_up));
    server.set_upstream_proxy(None);

    // 4. AppRadar OFF -> client_pid == None; AppRadar ON -> client_pid == current process ID!
    server.set_app_radar_enabled(false);
    let _ = send_via_proxy(&proxy_addr, &format!("http://{origin_addr}/off")).await?;
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    let off_flows = server.query_flows(&FlowFilterQuery::default())?.flows;
    assert!(
        off_flows
            .iter()
            .find(|f| f.path == "/off")
            .is_some_and(|f| f.client_pid.is_none())
    );

    server.set_app_radar_enabled(true);
    let _ = send_via_proxy(&proxy_addr, &format!("http://{origin_addr}/on")).await?;
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    let on_flows = server.query_flows(&FlowFilterQuery::default())?.flows;
    assert_eq!(
        on_flows
            .iter()
            .find(|f| f.path == "/on")
            .and_then(|f| f.client_pid),
        Some(std::process::id())
    );
    let radar_on = server.app_radar_snapshot();
    let self_entry = radar_on
        .iter()
        .find(|e| e.pid == std::process::id())
        .ok_or("app_radar_snapshot must contain owning PID for HTTP flow")?;
    assert!(self_entry.total_rx_bytes > 0);
    assert!(self_entry.total_tx_bytes > 0);
    assert!(self_entry.active_flows >= 1);

    server.set_app_radar_enabled(false);
    assert!(server.app_radar_snapshot().is_empty());

    server.shutdown().await;
    let _ = std::fs::remove_dir_all(&tmp_dir);
    Ok(())
}
