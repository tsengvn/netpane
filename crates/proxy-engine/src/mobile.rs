use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::Duration;

use arc_swap::ArcSwap;
use bytes::Bytes;
use http::header::HeaderValue;
use http::{Response, StatusCode, header};
use proxy_domain::{MOBILE_PORTAL_URL, MobilePortalStatus, generate_qr_svg};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::proxy::{ProxyRuntimeState, run_proxy_listener};
use crate::tee_body::ProxyBody;

const DEFAULT_MOBILE_LAN_PORT: u16 = 9091;

static PORTAL_QR_SVG: OnceLock<String> = OnceLock::new();

fn cached_portal_qr_svg() -> String {
    PORTAL_QR_SVG
        .get_or_init(|| generate_qr_svg(MOBILE_PORTAL_URL))
        .clone()
}

/// Detect local non-loopback IPv4 LAN candidates using a non-transmitting UDP route probe.
#[must_use]
pub fn detect_lan_ipv4_candidates() -> Vec<String> {
    let mut candidates = Vec::new();
    for probe_target in ["1.1.1.1:80", "8.8.8.8:80", "192.0.2.1:80"] {
        if let Ok(sock) = UdpSocket::bind("0.0.0.0:0")
            && sock.connect(probe_target).is_ok()
            && let Ok(local) = sock.local_addr()
            && let IpAddr::V4(v4) = local.ip()
            && !v4.is_loopback()
            && !v4.is_unspecified()
        {
            let ip_str = v4.to_string();
            if !candidates.contains(&ip_str) {
                candidates.push(ip_str);
            }
        }
    }
    candidates
}

fn parse_lan_ip_candidates(candidates: &[String]) -> Vec<IpAddr> {
    candidates
        .iter()
        .filter_map(|s| s.parse::<IpAddr>().ok().map(|ip| ip.to_canonical()))
        .collect()
}

#[derive(Debug, Default)]
struct MobileLanInner {
    allow_remote_clients: bool,
    lan_listen_addr: Option<SocketAddr>,
    shutdown_tx: Option<watch::Sender<bool>>,
    task: Option<JoinHandle<()>>,
}

#[derive(Debug)]
pub struct MobileLanManager {
    state_lock: Mutex<MobileLanInner>,
    toggle_mutex: tokio::sync::Mutex<()>,
    cached_lan_ips: ArcSwap<Vec<IpAddr>>,
}

impl Default for MobileLanManager {
    fn default() -> Self {
        Self::new()
    }
}

impl MobileLanManager {
    #[must_use]
    pub fn new() -> Self {
        let initial_ips = parse_lan_ip_candidates(&detect_lan_ipv4_candidates());
        Self {
            state_lock: Mutex::new(MobileLanInner::default()),
            toggle_mutex: tokio::sync::Mutex::new(()),
            cached_lan_ips: ArcSwap::from_pointee(initial_ips),
        }
    }

    #[must_use]
    pub fn lan_listen_port(&self) -> Option<u16> {
        let guard = self
            .state_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        guard.lan_listen_addr.map(|a| a.port())
    }

    #[must_use]
    pub fn lan_ip_addrs(&self) -> Arc<Vec<IpAddr>> {
        self.cached_lan_ips.load_full()
    }

    pub fn refresh_lan_ip_candidates(&self) -> Vec<String> {
        let candidates = detect_lan_ipv4_candidates();
        let parsed = parse_lan_ip_candidates(&candidates);
        self.cached_lan_ips.store(Arc::new(parsed));
        candidates
    }

    #[must_use]
    pub fn status(&self, default_proxy_port: u16) -> MobilePortalStatus {
        let (allow_remote_clients, lan_listen_addr) = {
            let guard = self
                .state_lock
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            (guard.allow_remote_clients, guard.lan_listen_addr)
        };
        let proxy_port_for_mobile = lan_listen_addr.map_or(default_proxy_port, |a| a.port());
        let lan_ip_candidates = self.refresh_lan_ip_candidates();
        MobilePortalStatus {
            allow_remote_clients,
            lan_listen_addr: lan_listen_addr.map(|a| a.to_string()),
            lan_ip_candidates,
            proxy_port_for_mobile,
            portal_url: MOBILE_PORTAL_URL.to_string(),
            qr_svg: cached_portal_qr_svg(),
        }
    }

    /// Enable or disable the opt-in `0.0.0.0` auxiliary LAN proxy listener without interrupting
    /// the primary `127.0.0.1` / `[::1]` loopback listeners.
    pub async fn set_allow_remote(
        &self,
        state: &Arc<ProxyRuntimeState>,
        allow: bool,
    ) -> Result<MobilePortalStatus, String> {
        let _toggle_guard = self.toggle_mutex.lock().await;

        if allow {
            let already_enabled = {
                let guard = self
                    .state_lock
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                guard.allow_remote_clients && guard.lan_listen_addr.is_some()
            };
            if already_enabled {
                return Ok(self.status(state.proxy_ipv4_addr.port()));
            }

            let _ = self.refresh_lan_ip_candidates();

            let listener = match TcpListener::bind(SocketAddr::V4(SocketAddrV4::new(
                Ipv4Addr::UNSPECIFIED,
                DEFAULT_MOBILE_LAN_PORT,
            )))
            .await
            {
                Ok(l) => l,
                Err(_) => {
                    TcpListener::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)))
                        .await
                        .map_err(|err| {
                            format!("failed to bind mobile LAN listener on 0.0.0.0: {err}")
                        })?
                }
            };
            let local_addr = listener
                .local_addr()
                .map_err(|err| format!("failed to query mobile LAN listener address: {err}"))?;

            let (tx, rx) = watch::channel(false);
            let task = tokio::spawn(run_proxy_listener(listener, Arc::clone(state), rx));

            {
                let mut guard = self
                    .state_lock
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                guard.allow_remote_clients = true;
                guard.lan_listen_addr = Some(local_addr);
                guard.shutdown_tx = Some(tx);
                guard.task = Some(task);
            }
            Ok(self.status(state.proxy_ipv4_addr.port()))
        } else {
            let (tx, task) = {
                let mut guard = self
                    .state_lock
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                guard.allow_remote_clients = false;
                guard.lan_listen_addr = None;
                (guard.shutdown_tx.take(), guard.task.take())
            };
            if let Some(sender) = tx {
                // Signal all spawned LAN listener connections, CONNECT tunnels, and WebSockets to terminate.
                let _ = sender.send(true);
            }
            if let Some(mut handle) = task
                && tokio::time::timeout(Duration::from_millis(500), &mut handle)
                    .await
                    .is_err()
            {
                handle.abort();
                let _ = handle.await;
            }
            Ok(self.status(state.proxy_ipv4_addr.port()))
        }
    }

    pub fn shutdown_sync(&self) {
        let (tx, task) = {
            let mut guard = self
                .state_lock
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            guard.allow_remote_clients = false;
            guard.lan_listen_addr = None;
            (guard.shutdown_tx.take(), guard.task.take())
        };
        if let Some(sender) = tx {
            let _ = sender.send(true);
        }
        if let Some(handle) = task {
            handle.abort();
        }
    }
}

/// Check if an HTTP request host targets Netpane's captive mobile CA onboarding portal.
#[must_use]
pub fn is_captive_portal_host(host: &str) -> bool {
    host.eq_ignore_ascii_case("proxy.netpane") || host.eq_ignore_ascii_case("netpane.info")
}

/// Build the HTTP response for `http://proxy.netpane` (`/` / `/setup` HTML onboarding page or
/// `/ssl`, `/ca.crt`, `/ca.cer`, `/ca.pem` Root CA download).
#[must_use]
pub fn build_captive_portal_response(path_and_query: &str, ca_pem: &str) -> Response<ProxyBody> {
    let path = path_and_query
        .split_once('?')
        .map_or(path_and_query, |(p, _)| p)
        .trim_end_matches('/');
    let lower = path.to_ascii_lowercase();

    match lower.as_str() {
        "/ssl" | "/ca.crt" | "/ca.cer" | "/ca.pem" => {
            let body = Bytes::from(ca_pem.as_bytes().to_vec());
            let len = body.len().to_string();
            let mut resp = Response::new(ProxyBody::full(body));
            *resp.status_mut() = StatusCode::OK;
            resp.headers_mut().insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/x-x509-ca-cert"),
            );
            resp.headers_mut().insert(
                header::CONTENT_DISPOSITION,
                HeaderValue::from_static("attachment; filename=\"netpane-root-ca.cer\""),
            );
            resp.headers_mut()
                .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            if let Ok(len_val) = HeaderValue::from_str(&len) {
                resp.headers_mut().insert(header::CONTENT_LENGTH, len_val);
            }
            resp
        }
        "" | "/setup" | "/index.html" => {
            let html = r#"<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Netpane Mobile SSL Setup</title>
  <style>
    body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; max-width: 640px; margin: 2rem auto; padding: 0 1rem; color: #0f172a; line-height: 1.5; }
    .btn { display: inline-block; background: #2563eb; color: #fff; text-decoration: none; font-weight: 600; padding: 0.85rem 1.25rem; border-radius: 8px; margin: 1rem 0; }
    .card { border: 1px solid #e2e8f0; border-radius: 10px; padding: 1rem 1.25rem; margin: 1rem 0; background: #f8fafc; }
    h1 { font-size: 1.5rem; margin-bottom: 0.25rem; }
    h2 { font-size: 1.1rem; margin-top: 0; }
  </style>
</head>
<body>
  <h1>Netpane Root CA Setup</h1>
  <p>Install and trust the Netpane Root CA certificate to inspect HTTPS traffic from this mobile device.</p>
  <a class="btn" href="/ssl">Download Netpane Root CA Certificate</a>
  <div class="card">
    <h2>iOS / iPadOS Instructions</h2>
    <ol>
      <li>Tap <strong>Download Netpane Root CA Certificate</strong> above and allow profile download.</li>
      <li>Open <strong>Settings &rarr; General &rarr; VPN &amp; Device Management</strong> and install the <strong>Netpane Root CA</strong> profile.</li>
      <li>Open <strong>Settings &rarr; General &rarr; About &rarr; Certificate Trust Settings</strong> and enable Full Trust for <strong>Netpane Root CA</strong>.</li>
    </ol>
  </div>
  <div class="card">
    <h2>Android Instructions</h2>
    <ol>
      <li>Tap <strong>Download Netpane Root CA Certificate</strong> above.</li>
      <li>Open <strong>Settings &rarr; Security &rarr; Encryption &amp; Credentials &rarr; Install a certificate &rarr; CA certificate</strong>.</li>
      <li>Select the downloaded <code>netpane-root-ca.cer</code> file and confirm trust.</li>
    </ol>
  </div>
</body>
</html>
"#;
            let body = Bytes::from_static(html.as_bytes());
            let len = body.len().to_string();
            let mut resp = Response::new(ProxyBody::full(body));
            *resp.status_mut() = StatusCode::OK;
            resp.headers_mut().insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/html; charset=utf-8"),
            );
            resp.headers_mut()
                .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            if let Ok(len_val) = HeaderValue::from_str(&len) {
                resp.headers_mut().insert(header::CONTENT_LENGTH, len_val);
            }
            resp
        }
        _ => {
            let body = Bytes::from_static(
                b"Not Found. Visit http://proxy.netpane/ or http://proxy.netpane/ssl",
            );
            let mut resp = Response::new(ProxyBody::full(body));
            *resp.status_mut() = StatusCode::NOT_FOUND;
            resp.headers_mut().insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/plain; charset=utf-8"),
            );
            resp
        }
    }
}
