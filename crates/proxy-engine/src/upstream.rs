use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use http::StatusCode;
use proxy_domain::{UpstreamProxyConfig, UpstreamScheme};
use rustls_pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpStream, lookup_host};
use tokio_rustls::TlsConnector;

use crate::tls::normalize_cert_host;

/// Unified TCP or TLS-to-proxy stream returned by `connect_upstream_tcp_or_tunnel`.
pub enum UpstreamStream {
    Tcp(TcpStream),
    Tls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
}

impl AsyncRead for UpstreamStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(s) => Pin::new(s).poll_read(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for UpstreamStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Tcp(s) => Pin::new(s).poll_write(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(s) => Pin::new(s).poll_flush(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(s) => Pin::new(s).poll_shutdown(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpstreamErrorKind {
    AuthFailed,
    ConnectionRefused,
    Timeout,
    TlsHandshakeTimeout,
    DnsFailed,
    TlsFailed,
    ProtocolError,
    LoopDetected,
}

#[derive(Debug, Clone)]
pub struct UpstreamDialError {
    pub kind: UpstreamErrorKind,
    pub status: StatusCode,
    pub message: String,
}

impl UpstreamDialError {
    #[must_use]
    pub fn into_status_msg(self) -> (StatusCode, String) {
        (self.status, self.message)
    }

    #[must_use]
    pub fn auth_failed(msg: impl Into<String>) -> Self {
        Self {
            kind: UpstreamErrorKind::AuthFailed,
            status: StatusCode::PROXY_AUTHENTICATION_REQUIRED,
            message: msg.into(),
        }
    }

    #[must_use]
    pub fn from_io(prefix: &str, err: io::Error) -> Self {
        let kind = match err.kind() {
            io::ErrorKind::ConnectionRefused => UpstreamErrorKind::ConnectionRefused,
            io::ErrorKind::TimedOut => UpstreamErrorKind::Timeout,
            io::ErrorKind::NotFound => UpstreamErrorKind::DnsFailed,
            _ => {
                let msg_lower = err.to_string().to_ascii_lowercase();
                if msg_lower.contains("lookup")
                    || msg_lower.contains("nodename")
                    || msg_lower.contains("resolve")
                    || msg_lower.contains("failed to lookup address")
                {
                    UpstreamErrorKind::DnsFailed
                } else {
                    UpstreamErrorKind::ProtocolError
                }
            }
        };
        Self {
            kind,
            status: StatusCode::BAD_GATEWAY,
            message: format!("502 Bad Gateway: {prefix}: {err}"),
        }
    }
}

/// Transport connection metadata returned when dialing an upstream proxy.
pub struct ProxyTransport {
    pub stream: UpstreamStream,
    pub tcp_connect_ms: u64,
    pub proxy_tls_ms: Option<u64>,
    pub proxy_tls_version: Option<String>,
}

fn tls_protocol_label(proto: Option<rustls::ProtocolVersion>) -> Option<String> {
    match proto {
        Some(rustls::ProtocolVersion::TLSv1_3) => Some("TLS 1.3".to_string()),
        Some(rustls::ProtocolVersion::TLSv1_2) => Some("TLS 1.2".to_string()),
        Some(other) => Some(format!("{other:?}")),
        None => None,
    }
}

fn parse_sni_name(host: &str) -> Option<ServerName<'static>> {
    let normalized = normalize_cert_host(host);
    if normalized.is_empty() {
        return None;
    }
    ServerName::try_from(normalized).ok()
}

/// Open a raw TCP (or TLS for `UpstreamScheme::Https`) transport to the upstream proxy server.
pub async fn dial_proxy_transport(
    proxy_cfg: &UpstreamProxyConfig,
    proxy_tls_config: Arc<rustls::ClientConfig>,
    timeout: Duration,
) -> Result<ProxyTransport, UpstreamDialError> {
    let tcp_started = Instant::now();
    let tcp = match tokio::time::timeout(
        timeout,
        TcpStream::connect((proxy_cfg.host.as_str(), proxy_cfg.port)),
    )
    .await
    {
        Ok(Ok(s)) => {
            let _ = s.set_nodelay(true);
            s
        }
        Ok(Err(err)) => {
            return Err(UpstreamDialError::from_io(
                &format!("upstream proxy {} connect failed", proxy_cfg.authority()),
                err,
            ));
        }
        Err(_) => {
            return Err(UpstreamDialError {
                kind: UpstreamErrorKind::Timeout,
                status: StatusCode::GATEWAY_TIMEOUT,
                message: format!(
                    "504 Gateway Timeout: upstream proxy {} connect timed out",
                    proxy_cfg.authority()
                ),
            });
        }
    };
    let tcp_connect_ms = u64::try_from(tcp_started.elapsed().as_millis()).unwrap_or(u64::MAX);

    if proxy_cfg.scheme != UpstreamScheme::Https {
        return Ok(ProxyTransport {
            stream: UpstreamStream::Tcp(tcp),
            tcp_connect_ms,
            proxy_tls_ms: None,
            proxy_tls_version: None,
        });
    }

    let server_name = parse_sni_name(&proxy_cfg.host).ok_or_else(|| UpstreamDialError {
        kind: UpstreamErrorKind::TlsFailed,
        status: StatusCode::BAD_GATEWAY,
        message: format!(
            "502 Bad Gateway: invalid HTTPS proxy server name '{}'",
            proxy_cfg.host
        ),
    })?;
    let tls_started = Instant::now();
    let connector = TlsConnector::from(proxy_tls_config);
    match tokio::time::timeout(timeout, connector.connect(server_name, tcp)).await {
        Ok(Ok(tls)) => {
            let tls_ms = u64::try_from(tls_started.elapsed().as_millis()).unwrap_or(u64::MAX);
            let proto = tls_protocol_label(tls.get_ref().1.protocol_version());
            Ok(ProxyTransport {
                stream: UpstreamStream::Tls(Box::new(tls)),
                tcp_connect_ms,
                proxy_tls_ms: Some(tls_ms),
                proxy_tls_version: proto,
            })
        }
        Ok(Err(err)) => Err(UpstreamDialError {
            kind: UpstreamErrorKind::TlsFailed,
            status: StatusCode::BAD_GATEWAY,
            message: format!("502 Bad Gateway: HTTPS proxy TLS handshake failed: {err}"),
        }),
        Err(_) => Err(UpstreamDialError {
            kind: UpstreamErrorKind::TlsHandshakeTimeout,
            status: StatusCode::GATEWAY_TIMEOUT,
            message: "504 Gateway Timeout: HTTPS proxy TLS handshake timed out".to_string(),
        }),
    }
}

/// Tunnel to `target_host:target_port` through an already-connected `UpstreamStream` using
/// RFC 1928/1929 (`Socks5`/`Socks5h`) or HTTP `CONNECT` (+ optional Basic Auth).
pub async fn establish_proxy_tunnel(
    mut stream: UpstreamStream,
    proxy_cfg: &UpstreamProxyConfig,
    target_host: &str,
    target_port: u16,
    dns_spoof_ip: Option<IpAddr>,
    timeout: Duration,
) -> Result<UpstreamStream, UpstreamDialError> {
    match proxy_cfg.scheme {
        UpstreamScheme::Http | UpstreamScheme::Https => {
            let connect_host = match dns_spoof_ip {
                Some(ip) => ip.to_string(),
                None => target_host.to_string(),
            };
            let target_authority = if connect_host.contains(':') && !connect_host.starts_with('[') {
                format!("[{connect_host}]:{target_port}")
            } else {
                format!("{connect_host}:{target_port}")
            };
            let auth_header = proxy_cfg
                .proxy_auth_basic_header()
                .map(|val| format!("Proxy-Authorization: {val}\r\n"))
                .unwrap_or_default();
            let connect_req = format!(
                "CONNECT {target_authority} HTTP/1.1\r\nHost: {target_authority}\r\n{auth_header}Proxy-Connection: keep-alive\r\n\r\n"
            );

            let head = tokio::time::timeout(timeout, async {
                stream.write_all(connect_req.as_bytes()).await?;
                stream.flush().await?;

                const MAX_CONNECT_HEAD: usize = 16 * 1024;
                let mut head = Vec::with_capacity(256);
                let mut byte = [0u8; 1];
                loop {
                    let n = stream.read(&mut byte).await?;
                    if n == 0 {
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "upstream proxy closed connection during CONNECT",
                        ));
                    }
                    head.push(byte[0]);
                    if head.len() >= 4 && &head[head.len() - 4..] == b"\r\n\r\n" {
                        break;
                    }
                    if head.len() >= MAX_CONNECT_HEAD {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "upstream proxy CONNECT response headers exceeded 16 KiB",
                        ));
                    }
                }
                Ok::<Vec<u8>, io::Error>(head)
            })
            .await
            .map_err(|_| UpstreamDialError {
                kind: UpstreamErrorKind::Timeout,
                status: StatusCode::GATEWAY_TIMEOUT,
                message: "504 Gateway Timeout: upstream proxy CONNECT timed out".to_string(),
            })?
            .map_err(|err| UpstreamDialError::from_io("upstream proxy CONNECT failed", err))?;

            let head_str = String::from_utf8_lossy(&head);
            let status_line = head_str.lines().next().unwrap_or("").trim();
            let status_code = status_line
                .split_whitespace()
                .nth(1)
                .and_then(|code| code.parse::<u16>().ok());
            if status_code == Some(407) {
                return Err(UpstreamDialError::auth_failed(format!(
                    "407 Proxy Authentication Required ({status_line})"
                )));
            }
            if !status_line.starts_with("HTTP/1.") || status_code != Some(200) {
                return Err(UpstreamDialError {
                    kind: UpstreamErrorKind::ProtocolError,
                    status: StatusCode::BAD_GATEWAY,
                    message: format!(
                        "502 Bad Gateway: upstream proxy CONNECT rejected ({status_line})"
                    ),
                });
            }
            Ok(stream)
        }
        UpstreamScheme::Socks5 | UpstreamScheme::Socks5h => {
            socks5_handshake(
                &mut stream,
                proxy_cfg,
                target_host,
                target_port,
                dns_spoof_ip,
                timeout,
            )
            .await?;
            Ok(stream)
        }
    }
}

async fn socks5_handshake(
    stream: &mut UpstreamStream,
    proxy_cfg: &UpstreamProxyConfig,
    target_host: &str,
    target_port: u16,
    dns_spoof_ip: Option<IpAddr>,
    timeout: Duration,
) -> Result<(), UpstreamDialError> {
    let has_creds = proxy_cfg.username.as_deref().is_some_and(|u| !u.is_empty())
        || proxy_cfg.password.as_deref().is_some_and(|p| !p.is_empty());

    // Pre-resolve target host locally ONLY for `Socks5` (NOT `Socks5h`!).
    // For `Socks5h`, non-IP hostnames are sent as ATYP=0x03 with zero local DNS lookup.
    let resolved_ip: Option<IpAddr> = if let Some(ip) = dns_spoof_ip {
        Some(ip)
    } else if let Ok(ip) = strip_ipv6_brackets(target_host).parse::<IpAddr>() {
        Some(ip)
    } else if proxy_cfg.scheme == UpstreamScheme::Socks5 {
        let host = strip_ipv6_brackets(target_host);
        let addrs = tokio::time::timeout(timeout, lookup_host((host, target_port)))
            .await
            .map_err(|_| UpstreamDialError {
                kind: UpstreamErrorKind::Timeout,
                status: StatusCode::GATEWAY_TIMEOUT,
                message: "504 Gateway Timeout: local DNS resolution timed out for SOCKS5"
                    .to_string(),
            })?
            .map_err(|err| UpstreamDialError {
                kind: UpstreamErrorKind::DnsFailed,
                status: StatusCode::BAD_GATEWAY,
                message: format!("502 Bad Gateway: local DNS lookup failed for '{host}': {err}"),
            })?;
        addrs.into_iter().next().map(|sa: SocketAddr| sa.ip())
    } else {
        None
    };

    tokio::time::timeout(timeout, async {
        // 1. Method negotiation (RFC 1928)
        let greeting: &[u8] = if has_creds {
            &[0x05, 0x02, 0x00, 0x02]
        } else {
            &[0x05, 0x01, 0x00]
        };
        stream
            .write_all(greeting)
            .await
            .map_err(|e| UpstreamDialError::from_io("SOCKS5 greeting write failed", e))?;
        stream
            .flush()
            .await
            .map_err(|e| UpstreamDialError::from_io("SOCKS5 greeting flush failed", e))?;

        let mut method_resp = [0u8; 2];
        stream
            .read_exact(&mut method_resp)
            .await
            .map_err(|e| UpstreamDialError::from_io("SOCKS5 method reply failed", e))?;
        if method_resp[0] != 0x05 {
            return Err(UpstreamDialError {
                kind: UpstreamErrorKind::ProtocolError,
                status: StatusCode::BAD_GATEWAY,
                message: format!(
                    "502 Bad Gateway: invalid SOCKS version {} in reply",
                    method_resp[0]
                ),
            });
        }
        match method_resp[1] {
            0x00 => {}
            0x02 => {
                // RFC 1929 username/password subnegotiation
                let user = proxy_cfg.username.as_deref().unwrap_or("");
                let pass = proxy_cfg.password.as_deref().unwrap_or("");
                if user.len() > 255 || pass.len() > 255 {
                    return Err(UpstreamDialError::auth_failed(
                        "SOCKS5 username/password exceeds 255-byte RFC 1929 limit",
                    ));
                }
                let mut auth_buf = Vec::with_capacity(3 + user.len() + pass.len());
                auth_buf.push(0x01); // subnegotiation version
                auth_buf.push(user.len() as u8);
                auth_buf.extend_from_slice(user.as_bytes());
                auth_buf.push(pass.len() as u8);
                auth_buf.extend_from_slice(pass.as_bytes());
                stream
                    .write_all(&auth_buf)
                    .await
                    .map_err(|e| UpstreamDialError::from_io("SOCKS5 auth write failed", e))?;
                stream
                    .flush()
                    .await
                    .map_err(|e| UpstreamDialError::from_io("SOCKS5 auth flush failed", e))?;

                let mut auth_resp = [0u8; 2];
                stream
                    .read_exact(&mut auth_resp)
                    .await
                    .map_err(|e| UpstreamDialError::from_io("SOCKS5 auth reply failed", e))?;
                if auth_resp[1] != 0x00 {
                    return Err(UpstreamDialError::auth_failed(format!(
                        "SOCKS5 authentication rejected (status 0x{:02X})",
                        auth_resp[1]
                    )));
                }
            }
            0xFF => {
                return Err(UpstreamDialError::auth_failed(
                    "SOCKS5 proxy rejected offered authentication methods (0xFF)",
                ));
            }
            other => {
                return Err(UpstreamDialError {
                    kind: UpstreamErrorKind::ProtocolError,
                    status: StatusCode::BAD_GATEWAY,
                    message: format!(
                        "502 Bad Gateway: unsupported SOCKS5 auth method 0x{other:02X}"
                    ),
                });
            }
        }

        // 2. CONNECT request (RFC 1928)
        let mut req = Vec::with_capacity(6 + target_host.len());
        req.extend_from_slice(&[0x05, 0x01, 0x00]); // VER=5, CMD=CONNECT, RSV=0
        match resolved_ip {
            Some(IpAddr::V4(v4)) => {
                req.push(0x01);
                req.extend_from_slice(&v4.octets());
            }
            Some(IpAddr::V6(v6)) => {
                req.push(0x04);
                req.extend_from_slice(&v6.octets());
            }
            None => {
                // `Socks5h`: remote DNS domain name (ATYP=0x03) — ZERO local DNS lookup!
                let domain = strip_ipv6_brackets(target_host);
                let domain_bytes = domain.as_bytes();
                if domain_bytes.is_empty() || domain_bytes.len() > 255 {
                    return Err(UpstreamDialError {
                        kind: UpstreamErrorKind::ProtocolError,
                        status: StatusCode::BAD_GATEWAY,
                        message: format!(
                            "502 Bad Gateway: invalid SOCKS5h domain length ({})",
                            domain_bytes.len()
                        ),
                    });
                }
                req.push(0x03);
                req.push(domain_bytes.len() as u8);
                req.extend_from_slice(domain_bytes);
            }
        }
        req.extend_from_slice(&target_port.to_be_bytes());
        stream
            .write_all(&req)
            .await
            .map_err(|e| UpstreamDialError::from_io("SOCKS5 CONNECT write failed", e))?;
        stream
            .flush()
            .await
            .map_err(|e| UpstreamDialError::from_io("SOCKS5 CONNECT flush failed", e))?;

        // 3. Parse reply header and consume FULL variable-length BND.ADDR + 2B BND.PORT.
        let mut hdr = [0u8; 4];
        stream
            .read_exact(&mut hdr)
            .await
            .map_err(|e| UpstreamDialError::from_io("SOCKS5 CONNECT reply failed", e))?;
        if hdr[0] != 0x05 {
            return Err(UpstreamDialError {
                kind: UpstreamErrorKind::ProtocolError,
                status: StatusCode::BAD_GATEWAY,
                message: format!(
                    "502 Bad Gateway: invalid SOCKS5 CONNECT reply version {}",
                    hdr[0]
                ),
            });
        }
        if hdr[1] != 0x00 {
            let (kind, reason) = match hdr[1] {
                0x02 => (
                    UpstreamErrorKind::AuthFailed,
                    "connection not allowed by ruleset",
                ),
                0x03 => (UpstreamErrorKind::DnsFailed, "network unreachable"),
                0x04 => (
                    UpstreamErrorKind::DnsFailed,
                    "host unreachable / remote DNS failed",
                ),
                0x05 => (
                    UpstreamErrorKind::ConnectionRefused,
                    "connection refused by destination",
                ),
                0x06 => (UpstreamErrorKind::Timeout, "TTL expired"),
                _ => (UpstreamErrorKind::ProtocolError, "SOCKS5 CONNECT rejected"),
            };
            return Err(UpstreamDialError {
                kind,
                status: StatusCode::BAD_GATEWAY,
                message: format!("502 Bad Gateway: {reason} (REP=0x{:02X})", hdr[1]),
            });
        }

        // Consume exact remaining BND.ADDR + BND.PORT bytes so zero stray bytes corrupt TLS/HTTP.
        match hdr[3] {
            0x01 => {
                let mut rest = [0u8; 6]; // 4B IPv4 + 2B port
                stream.read_exact(&mut rest).await.map_err(|e| {
                    UpstreamDialError::from_io("SOCKS5 BND.ADDR(v4) read failed", e)
                })?;
            }
            0x03 => {
                let mut len_buf = [0u8; 1];
                stream.read_exact(&mut len_buf).await.map_err(|e| {
                    UpstreamDialError::from_io("SOCKS5 BND.ADDR(len) read failed", e)
                })?;
                let mut rest = vec![0u8; len_buf[0] as usize + 2]; // NB domain + 2B port
                stream.read_exact(&mut rest).await.map_err(|e| {
                    UpstreamDialError::from_io("SOCKS5 BND.ADDR(dom) read failed", e)
                })?;
            }
            0x04 => {
                let mut rest = [0u8; 18]; // 16B IPv6 + 2B port
                stream.read_exact(&mut rest).await.map_err(|e| {
                    UpstreamDialError::from_io("SOCKS5 BND.ADDR(v6) read failed", e)
                })?;
            }
            other => {
                return Err(UpstreamDialError {
                    kind: UpstreamErrorKind::ProtocolError,
                    status: StatusCode::BAD_GATEWAY,
                    message: format!("502 Bad Gateway: unknown SOCKS5 BND.ATYP 0x{other:02X}"),
                });
            }
        }
        Ok(())
    })
    .await
    .map_err(|_| UpstreamDialError {
        kind: UpstreamErrorKind::Timeout,
        status: StatusCode::GATEWAY_TIMEOUT,
        message: "504 Gateway Timeout: SOCKS5 handshake timed out".to_string(),
    })?
}

fn strip_ipv6_brackets(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host)
}
