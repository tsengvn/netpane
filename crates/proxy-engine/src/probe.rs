use std::sync::Arc;
use std::time::{Duration, Instant};

use http_body_util::{BodyExt, Empty};
use hyper::client::conn::http1 as client_h1;
use hyper::{Request, Uri};
use hyper_util::rt::TokioIo;
use proxy_domain::{UpstreamProxyConfig, UpstreamScheme};
use rustls_pki_types::ServerName;
use serde::{Deserialize, Serialize};
use tokio_rustls::TlsConnector;

use crate::tls::{build_upstream_tls_config_with_alpn, normalize_cert_host};
use crate::upstream::{UpstreamErrorKind, dial_proxy_transport, establish_proxy_tunnel};

pub const DEFAULT_PROBE_URL: &str = "https://1.1.1.1/cdn-cgi/trace";
pub const DEFAULT_PROBE_TIMEOUT_MS: u64 = 8_000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProbeOptions {
    #[serde(default)]
    pub test_url_override: Option<String>,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
    #[serde(default)]
    pub insecure_tls: bool,
}

const fn default_timeout_ms() -> u64 {
    DEFAULT_PROBE_TIMEOUT_MS
}

impl Default for ProbeOptions {
    fn default() -> Self {
        Self {
            test_url_override: None,
            timeout_ms: DEFAULT_PROBE_TIMEOUT_MS,
            insecure_tls: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProbeResult {
    pub ok: bool,
    pub tcp_connect_ms: Option<u64>,
    pub tls_handshake_ms: Option<u64>,
    pub total_ms: u64,
    pub tls_version: Option<String>,
    pub exit_ip: Option<String>,
    pub country: Option<String>,
    pub org: Option<String>,
    pub remote_dns_leak_free: bool,
    pub error_kind: Option<UpstreamErrorKind>,
    pub error: Option<String>,
}

struct ParsedProbeTarget {
    is_https: bool,
    host: String,
    port: u16,
    path_and_query: String,
    host_header: String,
}

fn parse_probe_url(raw: &str) -> Result<ParsedProbeTarget, String> {
    let uri = raw
        .trim()
        .parse::<Uri>()
        .map_err(|e| format!("invalid probe URL '{raw}': {e}"))?;
    let scheme = uri.scheme_str().unwrap_or("https");
    let is_https = if scheme.eq_ignore_ascii_case("https") {
        true
    } else if scheme.eq_ignore_ascii_case("http") {
        false
    } else {
        return Err(format!("unsupported probe URL scheme '{scheme}'"));
    };
    let host = uri
        .host()
        .ok_or_else(|| format!("probe URL missing host: '{raw}'"))?
        .trim_matches(['[', ']'])
        .to_string();
    let default_port = if is_https { 443 } else { 80 };
    let port = uri.port_u16().unwrap_or(default_port);
    let path_and_query = uri
        .path_and_query()
        .map_or("/", http::uri::PathAndQuery::as_str)
        .to_string();
    let host_header = if port == default_port {
        if host.contains(':') {
            format!("[{host}]")
        } else {
            host.clone()
        }
    } else if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    Ok(ParsedProbeTarget {
        is_https,
        host,
        port,
        path_and_query,
        host_header,
    })
}

fn parse_echo_body(body: &str) -> (Option<String>, Option<String>, Option<String>) {
    let trimmed = body.trim();
    if trimmed.is_empty() {
        return (None, None, None);
    }

    // 1. JSON (`ipinfo.io/json` or local test echo server)
    if trimmed.starts_with('{')
        && let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed)
    {
        let ip = val
            .get("ip")
            .or_else(|| val.get("origin"))
            .and_then(|v| v.as_str())
            .map(ToString::to_string);
        let country = val
            .get("country")
            .or_else(|| val.get("loc"))
            .or_else(|| val.get("country_code"))
            .and_then(|v| v.as_str())
            .map(ToString::to_string);
        let org = val
            .get("org")
            .or_else(|| val.get("isp"))
            .and_then(|v| v.as_str())
            .map(ToString::to_string);
        return (ip, country, org);
    }

    // 2. Cloudflare `/cdn-cgi/trace` key=value lines
    if trimmed.contains("ip=") {
        let mut ip = None;
        let mut country = None;
        let mut org = None;
        for line in trimmed.lines() {
            if let Some((k, v)) = line.split_once('=') {
                match k.trim() {
                    "ip" => ip = Some(v.trim().to_string()),
                    "loc" => country = Some(v.trim().to_string()),
                    "colo" if org.is_none() => org = Some(v.trim().to_string()),
                    _ => {}
                }
            }
        }
        if ip.is_some() {
            return (ip, country, org);
        }
    }

    // 3. Plain text IP line
    let first_line = trimmed.lines().next().unwrap_or("").trim();
    if !first_line.is_empty() && first_line.len() <= 64 {
        return (Some(first_line.to_string()), None, None);
    }
    (None, None, None)
}

fn tls_version_string(proto: Option<rustls::ProtocolVersion>) -> Option<String> {
    match proto {
        Some(rustls::ProtocolVersion::TLSv1_3) => Some("TLS 1.3".to_string()),
        Some(rustls::ProtocolVersion::TLSv1_2) => Some("TLS 1.2".to_string()),
        Some(other) => Some(format!("{other:?}")),
        None => None,
    }
}

/// Probe any candidate `UpstreamProxyConfig` directly without touching OS system proxy settings.
/// Measures separate TCP connect and TLS handshake latency, inspects the real negotiated TLS
/// protocol version, and parses exit IP / country / org from the echo response.
pub async fn probe_proxy(config: &UpstreamProxyConfig, opts: &ProbeOptions) -> ProbeResult {
    let total_started = Instant::now();
    let timeout = Duration::from_millis(opts.timeout_ms.clamp(200, 60_000));
    let remote_dns_leak_free = config.scheme == UpstreamScheme::Socks5h;

    let target_url = opts
        .test_url_override
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_PROBE_URL);

    let target = match parse_probe_url(target_url) {
        Ok(t) => t,
        Err(msg) => {
            return ProbeResult {
                ok: false,
                tcp_connect_ms: None,
                tls_handshake_ms: None,
                total_ms: u64::try_from(total_started.elapsed().as_millis()).unwrap_or(0),
                tls_version: None,
                exit_ip: None,
                country: None,
                org: None,
                remote_dns_leak_free,
                error_kind: Some(UpstreamErrorKind::ProtocolError),
                error: Some(msg),
            };
        }
    };

    let tls_cfg = match build_upstream_tls_config_with_alpn(
        opts.insecure_tls,
        None,
        vec![b"http/1.1".to_vec()],
    ) {
        Ok(c) => Arc::new(c),
        Err(err) => {
            return ProbeResult {
                ok: false,
                tcp_connect_ms: None,
                tls_handshake_ms: None,
                total_ms: u64::try_from(total_started.elapsed().as_millis()).unwrap_or(0),
                tls_version: None,
                exit_ip: None,
                country: None,
                org: None,
                remote_dns_leak_free,
                error_kind: Some(UpstreamErrorKind::TlsFailed),
                error: Some(err.to_string()),
            };
        }
    };

    let transport = match dial_proxy_transport(config, Arc::clone(&tls_cfg), timeout).await {
        Ok(t) => t,
        Err(err) => {
            return ProbeResult {
                ok: false,
                tcp_connect_ms: None,
                tls_handshake_ms: None,
                total_ms: u64::try_from(total_started.elapsed().as_millis()).unwrap_or(0),
                tls_version: None,
                exit_ip: None,
                country: None,
                org: None,
                remote_dns_leak_free,
                error_kind: Some(err.kind),
                error: Some(err.message),
            };
        }
    };
    let tcp_connect_ms = transport.tcp_connect_ms;
    let proxy_tls_ms = transport.proxy_tls_ms;
    let proxy_tls_version = transport.proxy_tls_version;

    // For plain HTTP echo URLs over HTTP/HTTPS proxy, send absolute-form GET directly without CONNECT.
    let use_tunnel = target.is_https || config.scheme.is_socks();
    let stream = if use_tunnel {
        match establish_proxy_tunnel(
            transport.stream,
            config,
            &target.host,
            target.port,
            None,
            timeout,
        )
        .await
        {
            Ok(s) => s,
            Err(err) => {
                return ProbeResult {
                    ok: false,
                    tcp_connect_ms: Some(tcp_connect_ms),
                    tls_handshake_ms: proxy_tls_ms,
                    total_ms: u64::try_from(total_started.elapsed().as_millis()).unwrap_or(0),
                    tls_version: proxy_tls_version,
                    exit_ip: None,
                    country: None,
                    org: None,
                    remote_dns_leak_free,
                    error_kind: Some(err.kind),
                    error: Some(err.message),
                };
            }
        }
    } else {
        transport.stream
    };

    let (mut tls_handshake_ms, mut tls_version) = (proxy_tls_ms, proxy_tls_version);

    let (status_code, body_bytes) = if target.is_https {
        let sni = match ServerName::try_from(normalize_cert_host(&target.host)) {
            Ok(s) => s,
            Err(_) => {
                return ProbeResult {
                    ok: false,
                    tcp_connect_ms: Some(tcp_connect_ms),
                    tls_handshake_ms,
                    total_ms: u64::try_from(total_started.elapsed().as_millis()).unwrap_or(0),
                    tls_version,
                    exit_ip: None,
                    country: None,
                    org: None,
                    remote_dns_leak_free,
                    error_kind: Some(UpstreamErrorKind::TlsFailed),
                    error: Some(format!("invalid TLS server name '{}'", target.host)),
                };
            }
        };
        let tls_started = Instant::now();
        let connector = TlsConnector::from(tls_cfg);
        let tls_stream = match tokio::time::timeout(timeout, connector.connect(sni, stream)).await {
            Ok(Ok(s)) => s,
            Ok(Err(err)) => {
                return ProbeResult {
                    ok: false,
                    tcp_connect_ms: Some(tcp_connect_ms),
                    tls_handshake_ms,
                    total_ms: u64::try_from(total_started.elapsed().as_millis()).unwrap_or(0),
                    tls_version,
                    exit_ip: None,
                    country: None,
                    org: None,
                    remote_dns_leak_free,
                    error_kind: Some(UpstreamErrorKind::TlsFailed),
                    error: Some(format!("TLS handshake failed: {err}")),
                };
            }
            Err(_) => {
                return ProbeResult {
                    ok: false,
                    tcp_connect_ms: Some(tcp_connect_ms),
                    tls_handshake_ms,
                    total_ms: u64::try_from(total_started.elapsed().as_millis()).unwrap_or(0),
                    tls_version,
                    exit_ip: None,
                    country: None,
                    org: None,
                    remote_dns_leak_free,
                    error_kind: Some(UpstreamErrorKind::TlsHandshakeTimeout),
                    error: Some("TLS handshake timed out".to_string()),
                };
            }
        };
        tls_handshake_ms = Some(u64::try_from(tls_started.elapsed().as_millis()).unwrap_or(0));
        tls_version = tls_version_string(tls_stream.get_ref().1.protocol_version());

        send_probe_http_get(
            tls_stream,
            &target.path_and_query,
            &target.host_header,
            None,
            timeout,
        )
        .await
    } else {
        let (uri_str, auth_hdr) = if use_tunnel {
            (target.path_and_query.clone(), None)
        } else {
            (
                format!("http://{}{}", target.host_header, target.path_and_query),
                config.proxy_auth_basic_header(),
            )
        };
        send_probe_http_get(
            stream,
            &uri_str,
            &target.host_header,
            auth_hdr.as_deref(),
            timeout,
        )
        .await
    }
    .unwrap_or_else(|err| (0, err.into_bytes()));

    let total_ms = u64::try_from(total_started.elapsed().as_millis()).unwrap_or(0);
    if status_code == 407 {
        return ProbeResult {
            ok: false,
            tcp_connect_ms: Some(tcp_connect_ms),
            tls_handshake_ms,
            total_ms,
            tls_version,
            exit_ip: None,
            country: None,
            org: None,
            remote_dns_leak_free,
            error_kind: Some(UpstreamErrorKind::AuthFailed),
            error: Some("407 Proxy Authentication Required".to_string()),
        };
    }
    if !(200..400).contains(&status_code) {
        let msg = String::from_utf8_lossy(&body_bytes).into_owned();
        return ProbeResult {
            ok: false,
            tcp_connect_ms: Some(tcp_connect_ms),
            tls_handshake_ms,
            total_ms,
            tls_version,
            exit_ip: None,
            country: None,
            org: None,
            remote_dns_leak_free,
            error_kind: Some(UpstreamErrorKind::ProtocolError),
            error: Some(if msg.is_empty() {
                format!("probe returned HTTP {status_code}")
            } else {
                msg
            }),
        };
    }

    let body_text = String::from_utf8_lossy(&body_bytes);
    let (exit_ip, country, org) = parse_echo_body(&body_text);
    ProbeResult {
        ok: true,
        tcp_connect_ms: Some(tcp_connect_ms),
        tls_handshake_ms,
        total_ms,
        tls_version,
        exit_ip,
        country,
        org,
        remote_dns_leak_free,
        error_kind: None,
        error: None,
    }
}

async fn send_probe_http_get<S>(
    io: S,
    uri_str: &str,
    host_header: &str,
    proxy_auth: Option<&str>,
    timeout: Duration,
) -> Result<(u16, Vec<u8>), String>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    tokio::time::timeout(timeout, async {
        let (mut sender, conn) = client_h1::Builder::new()
            .handshake(TokioIo::new(io))
            .await
            .map_err(|e| format!("probe HTTP handshake failed: {e}"))?;
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let mut req_builder = Request::builder()
            .method("GET")
            .uri(uri_str)
            .header(http::header::HOST, host_header)
            .header(http::header::USER_AGENT, "Netpane-Probe/1.0")
            .header(http::header::CONNECTION, "close");
        if let Some(auth) = proxy_auth {
            req_builder = req_builder.header(http::header::PROXY_AUTHORIZATION, auth);
        }
        let req = req_builder
            .body(Empty::<bytes::Bytes>::new())
            .map_err(|e| format!("probe request build failed: {e}"))?;
        let resp = sender
            .send_request(req)
            .await
            .map_err(|e| format!("probe request failed: {e}"))?;
        let status = resp.status().as_u16();
        let collected = resp
            .into_body()
            .collect()
            .await
            .map_err(|e| format!("probe body read failed: {e}"))?
            .to_bytes();
        let cap = collected.len().min(64 * 1024);
        Ok((status, collected[..cap].to_vec()))
    })
    .await
    .map_err(|_| "probe HTTP request timed out".to_string())?
}
