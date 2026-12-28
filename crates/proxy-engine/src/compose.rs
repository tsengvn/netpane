use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use bytes::Bytes;
use flow_store::{
    BodyPart, DEFAULT_MAX_DECODED_BYTES, decode_body_bytes, is_uncompressed_encoding,
};
use http::header::{HeaderName, HeaderValue};
use http::{HeaderMap, Method, Request, StatusCode, Uri, Version, header};
use http_body_util::{BodyExt, Full};
use hyper::client::conn::{http1 as client_h1, http2 as client_h2};
use hyper_util::rt::{TokioExecutor, TokioIo};
use proxy_domain::{
    ComposeRequestSpec, ComposeResponseResult, FlowKind, FlowTiming, TrafficDecision,
    build_effective_compose_headers, parse_set_cookie_headers,
};
use tokio::net::TcpStream;

use crate::interceptors::breakpoints::parse_breakpoint_url;
use crate::interceptors::{allow_block, dns_spoof, map_local, map_remote};
use crate::proxy::{
    ProxyRuntimeState, collect_headers, dial_upstream_tls, format_eval_url, format_host_header,
    header_value_string, is_peer_self_loop, is_self_loop, now_unix_ms,
    resolve_effective_upstream_proxy, strip_ipv6_brackets,
};
use crate::wire_headers::{SniffMode, WireHeaderSniffer, new_wire_header_queue, pop_wire_headers};

const MIN_TIMEOUT_MS: u64 = 100;
const MAX_TIMEOUT_MS: u64 = 120_000;
const MAX_REDIRECTS: usize = 5;
const MAX_COMPOSE_INLINE_PREVIEW_BYTES: usize = 512 * 1024;
const HEADER_X_NETPANE_HOP: &str = "x-netpane-hop";

#[derive(Debug, Clone)]
pub enum ComposeError {
    InvalidRequest(String),
    LoopDetected(String),
    Timeout(String),
    Upstream(String),
}

impl ComposeError {
    #[must_use]
    pub const fn status_code(&self) -> StatusCode {
        match self {
            Self::InvalidRequest(_) => StatusCode::BAD_REQUEST,
            Self::LoopDetected(_) => StatusCode::LOOP_DETECTED,
            Self::Timeout(_) => StatusCode::GATEWAY_TIMEOUT,
            Self::Upstream(_) => StatusCode::BAD_GATEWAY,
        }
    }

    #[must_use]
    pub fn message(&self) -> &str {
        match self {
            Self::InvalidRequest(m)
            | Self::LoopDetected(m)
            | Self::Timeout(m)
            | Self::Upstream(m) => m,
        }
    }
}

impl std::fmt::Display for ComposeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.message())
    }
}

impl std::error::Error for ComposeError {}

#[derive(Debug, Clone)]
struct ParsedComposeUrl {
    scheme: String,
    host: String,
    port: u16,
    path_and_query: String,
}

fn parse_compose_url(raw: &str) -> Result<ParsedComposeUrl, ComposeError> {
    let parsed = parse_breakpoint_url(raw).map_err(ComposeError::InvalidRequest)?;
    Ok(ParsedComposeUrl {
        scheme: parsed.scheme,
        host: parsed.host,
        port: parsed.port,
        path_and_query: parsed.path_and_query,
    })
}

fn resolve_redirect_url(
    base: &ParsedComposeUrl,
    location: &str,
) -> Result<ParsedComposeUrl, ComposeError> {
    if location.bytes().any(|b| !(0x20..0x7f).contains(&b)) {
        return Err(ComposeError::InvalidRequest(
            "redirect Location header contains control or non-ASCII bytes".to_string(),
        ));
    }
    let loc = location.trim();
    if loc.is_empty() {
        return Err(ComposeError::Upstream(
            "redirect response had empty Location header".to_string(),
        ));
    }
    if loc.bytes().any(|b| !(0x21..0x7f).contains(&b)) {
        return Err(ComposeError::InvalidRequest(format!(
            "redirect Location header contains unescaped whitespace: {location}"
        )));
    }
    if loc.contains("://") {
        return parse_compose_url(loc);
    }
    if let Some(after_slashes) = loc.strip_prefix("//") {
        return parse_compose_url(&format!("{}:{after_slashes}", base.scheme));
    }
    let next_pq = if loc.starts_with('/') {
        loc.split_once('#').map_or(loc, |(b, _)| b).to_string()
    } else if loc.starts_with('?') {
        let base_path = base
            .path_and_query
            .split_once('?')
            .map_or(base.path_and_query.as_str(), |(p, _)| p);
        let q = loc.split_once('#').map_or(loc, |(b, _)| b);
        format!("{base_path}{q}")
    } else {
        let base_path = base
            .path_and_query
            .split_once('?')
            .map_or(base.path_and_query.as_str(), |(p, _)| p);
        let dir = match base_path.rfind('/') {
            Some(idx) => &base_path[..=idx],
            None => "/",
        };
        let clean_loc = loc.split_once('#').map_or(loc, |(b, _)| b);
        format!("{dir}{clean_loc}")
    };

    next_pq.parse::<http::uri::PathAndQuery>().map_err(|err| {
        ComposeError::InvalidRequest(format!("invalid redirect path '{next_pq}': {err}"))
    })?;
    next_pq.parse::<Uri>().map_err(|err| {
        ComposeError::InvalidRequest(format!("invalid redirect URI '{next_pq}': {err}"))
    })?;

    Ok(ParsedComposeUrl {
        scheme: base.scheme.clone(),
        host: base.host.clone(),
        port: base.port,
        path_and_query: next_pq,
    })
}

struct HopResponse {
    status: StatusCode,
    http_version: String,
    response_headers: Vec<(String, String)>,
    content_type: Option<String>,
    content_encoding: Option<String>,
    raw_body: Vec<u8>,
    wire_body_len: u64,
    wire_truncated: bool,
    dns_connect_ms: u64,
    ttfb_ms: u64,
}

fn build_compose_body_preview(
    raw_body: &[u8],
    content_encoding: Option<&str>,
    wire_truncated: bool,
) -> (u64, Option<String>, Option<String>, bool) {
    let decoded_bytes = if raw_body.is_empty() || is_uncompressed_encoding(content_encoding) {
        raw_body.to_vec()
    } else {
        decode_body_bytes(raw_body, content_encoding, DEFAULT_MAX_DECODED_BYTES)
            .unwrap_or_else(|_| raw_body.to_vec())
    };

    let body_bytes_len = decoded_bytes.len() as u64;
    if decoded_bytes.is_empty() {
        return (0, Some(String::new()), None, wire_truncated);
    }

    let preview_truncated =
        wire_truncated || decoded_bytes.len() > MAX_COMPOSE_INLINE_PREVIEW_BYTES;
    let slice = &decoded_bytes[..decoded_bytes.len().min(MAX_COMPOSE_INLINE_PREVIEW_BYTES)];

    if slice.contains(&0) {
        return (
            body_bytes_len,
            None,
            Some(BASE64_STANDARD.encode(slice)),
            preview_truncated,
        );
    }

    let utf8_opt = match std::str::from_utf8(slice) {
        Ok(s) => Some(s),
        Err(err)
            if err.error_len().is_none()
                && decoded_bytes.len() > MAX_COMPOSE_INLINE_PREVIEW_BYTES =>
        {
            std::str::from_utf8(&slice[..err.valid_up_to()]).ok()
        }
        Err(_) => None,
    };

    if let Some(text) = utf8_opt {
        let control_count = text
            .bytes()
            .filter(|&b| b < 0x20 && !matches!(b, b'\t' | b'\n' | b'\r' | 0x0c))
            .count();
        let is_binary = !text.is_empty() && control_count.saturating_mul(10) > text.len();
        if !is_binary {
            return (
                body_bytes_len,
                Some(text.to_string()),
                None,
                preview_truncated,
            );
        }
    }

    (
        body_bytes_len,
        None,
        Some(BASE64_STANDARD.encode(slice)),
        preview_truncated,
    )
}

fn has_forbidden_wire_control_char(s: &str) -> bool {
    s.bytes().any(|b| matches!(b, b'\r' | b'\n' | b'\0'))
}

fn validate_compose_wire_headers_and_cookies(
    spec: &ComposeRequestSpec,
) -> Result<(), ComposeError> {
    for h in &spec.headers {
        if !h.enabled {
            continue;
        }
        if has_forbidden_wire_control_char(&h.key) {
            return Err(ComposeError::InvalidRequest(
                "header name must not contain CR, LF, or NUL characters".to_string(),
            ));
        }
        if has_forbidden_wire_control_char(&h.value) {
            return Err(ComposeError::InvalidRequest(format!(
                "header value for '{}' must not contain CR, LF, or NUL characters",
                h.key.trim()
            )));
        }
    }

    for c in &spec.cookies {
        if !c.enabled {
            continue;
        }
        if has_forbidden_wire_control_char(&c.name) {
            return Err(ComposeError::InvalidRequest(
                "cookie name must not contain CR, LF, or NUL characters".to_string(),
            ));
        }
        if c.name.contains(';') {
            return Err(ComposeError::InvalidRequest(format!(
                "cookie name '{}' must not contain ';'",
                c.name.trim()
            )));
        }
        if has_forbidden_wire_control_char(&c.value) {
            return Err(ComposeError::InvalidRequest(format!(
                "cookie value for '{}' must not contain CR, LF, or NUL characters",
                c.name.trim()
            )));
        }
    }

    Ok(())
}

async fn collect_bounded_response_body(
    mut body: hyper::body::Incoming,
    max_capture: usize,
) -> Result<(Vec<u8>, u64, bool), ComposeError> {
    let mut buf = Vec::new();
    let mut total_wire: u64 = 0;
    let mut truncated = false;

    while let Some(frame_res) = body.frame().await {
        let frame = frame_res.map_err(|err| {
            ComposeError::Upstream(format!("failed reading response body: {err}"))
        })?;
        if let Some(data) = frame.data_ref() {
            total_wire = total_wire.saturating_add(data.len() as u64);
            let remaining = max_capture.saturating_sub(buf.len());
            let to_take = data.len().min(remaining);
            if to_take > 0 {
                buf.extend_from_slice(&data[..to_take]);
            }
            if to_take < data.len() {
                truncated = true;
                // Stop reading immediately and drop the upstream stream rather than draining an
                // unbounded/infinite response body until timeout.
                break;
            }
        }
    }

    Ok((buf, total_wire, truncated))
}

#[allow(clippy::too_many_arguments)]
async fn send_single_hop(
    state: &Arc<ProxyRuntimeState>,
    method: &Method,
    scheme: &str,
    dial_host: &str,
    sni_host: &str,
    port: u16,
    path_and_query: &str,
    host_header: &str,
    headers: &[(String, String)],
    body_bytes: Bytes,
    dns_spoof_ip: Option<IpAddr>,
    hop_started: Instant,
    max_capture: usize,
) -> Result<HopResponse, ComposeError> {
    if is_self_loop(dial_host, port, state)
        || dns_spoof_ip.is_some_and(|ip| is_self_loop(&ip.to_string(), port, state))
    {
        return Err(ComposeError::LoopDetected(
            "508 Loop Detected: target points to Netpane listener".to_string(),
        ));
    }

    let upstream_proxy = resolve_effective_upstream_proxy(state, dns_spoof_ip);
    if let Some(ref up) = upstream_proxy
        && is_self_loop(&up.host, up.port, state)
    {
        return Err(ComposeError::LoopDetected(
            "508 Loop Detected: upstream proxy points to Netpane listener".to_string(),
        ));
    }

    let mut header_map = HeaderMap::new();
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("proxy-authorization") {
            continue;
        }
        let name = HeaderName::from_bytes(k.as_bytes()).map_err(|err| {
            ComposeError::InvalidRequest(format!("invalid header name '{k}': {err}"))
        })?;
        let val = HeaderValue::from_str(v).map_err(|err| {
            ComposeError::InvalidRequest(format!("invalid header value for '{k}': {err}"))
        })?;
        header_map.append(name, val);
    }
    header_map.insert(
        HeaderName::from_static(HEADER_X_NETPANE_HOP),
        HeaderValue::from_static("1"),
    );

    if scheme == "https" {
        let tls_stream = dial_upstream_tls(dial_host, sni_host, port, true, dns_spoof_ip, state)
            .await
            .map_err(|(status, msg)| {
                if status == StatusCode::LOOP_DETECTED {
                    ComposeError::LoopDetected(msg)
                } else if status == StatusCode::GATEWAY_TIMEOUT {
                    ComposeError::Timeout(msg)
                } else {
                    ComposeError::Upstream(msg)
                }
            })?;
        let dns_connect_ms = u64::try_from(hop_started.elapsed().as_millis()).unwrap_or(u64::MAX);
        let negotiated_h2 = tls_stream.get_ref().1.alpn_protocol() == Some(b"h2".as_slice());

        if negotiated_h2 {
            let (mut sender, conn) = client_h2::Builder::new(TokioExecutor::new())
                .handshake(TokioIo::new(tls_stream))
                .await
                .map_err(|err| {
                    ComposeError::Upstream(format!("upstream H2 handshake failed: {err}"))
                })?;
            tokio::spawn(async move {
                let _ = conn.await;
            });

            let full_uri_str = format!("https://{host_header}{path_and_query}");
            let uri = full_uri_str.parse::<Uri>().map_err(|err| {
                ComposeError::InvalidRequest(format!("invalid URI '{full_uri_str}': {err}"))
            })?;
            let mut req = Request::new(Full::new(body_bytes));
            *req.method_mut() = method.clone();
            *req.uri_mut() = uri;
            *req.version_mut() = Version::HTTP_2;
            *req.headers_mut() = header_map;

            sender
                .ready()
                .await
                .map_err(|err| ComposeError::Upstream(format!("upstream H2 not ready: {err}")))?;
            let resp = sender.send_request(req).await.map_err(|err| {
                ComposeError::Upstream(format!("upstream H2 request failed: {err}"))
            })?;
            let ttfb_ms = u64::try_from(hop_started.elapsed().as_millis()).unwrap_or(u64::MAX);
            let (parts, res_body) = resp.into_parts();
            let response_headers = collect_headers(&parts.headers);
            let content_type = header_value_string(&parts.headers, header::CONTENT_TYPE);
            let content_encoding = header_value_string(&parts.headers, header::CONTENT_ENCODING);
            let (raw_body, wire_body_len, wire_truncated) =
                collect_bounded_response_body(res_body, max_capture).await?;

            return Ok(HopResponse {
                status: parts.status,
                http_version: "HTTP/2".to_string(),
                response_headers,
                content_type,
                content_encoding,
                raw_body,
                wire_body_len,
                wire_truncated,
                dns_connect_ms,
                ttfb_ms,
            });
        }

        let wire_q = new_wire_header_queue();
        let sniffed = WireHeaderSniffer::new(
            tls_stream,
            SniffMode::UpstreamResponses,
            Arc::clone(&wire_q),
        );
        let (mut sender, conn) = client_h1::Builder::new()
            .preserve_header_case(true)
            .title_case_headers(false)
            .handshake(TokioIo::new(sniffed))
            .await
            .map_err(|err| {
                ComposeError::Upstream(format!("upstream HTTPS H1 handshake failed: {err}"))
            })?;
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let host_val = HeaderValue::from_str(host_header).map_err(|err| {
            ComposeError::InvalidRequest(format!("invalid Host header '{host_header}': {err}"))
        })?;
        header_map.insert(header::HOST, host_val);
        let uri = path_and_query.parse::<Uri>().map_err(|err| {
            ComposeError::InvalidRequest(format!("invalid request path '{path_and_query}': {err}"))
        })?;
        let mut req = Request::new(Full::new(body_bytes));
        *req.method_mut() = method.clone();
        *req.uri_mut() = uri;
        *req.version_mut() = Version::HTTP_11;
        *req.headers_mut() = header_map;

        let resp = sender.send_request(req).await.map_err(|err| {
            ComposeError::Upstream(format!("upstream HTTPS request failed: {err}"))
        })?;
        let ttfb_ms = u64::try_from(hop_started.elapsed().as_millis()).unwrap_or(u64::MAX);
        let (parts, res_body) = resp.into_parts();
        let response_headers =
            pop_wire_headers(&wire_q).unwrap_or_else(|| collect_headers(&parts.headers));
        let content_type = header_value_string(&parts.headers, header::CONTENT_TYPE);
        let content_encoding = header_value_string(&parts.headers, header::CONTENT_ENCODING);
        let (raw_body, wire_body_len, wire_truncated) =
            collect_bounded_response_body(res_body, max_capture).await?;

        Ok(HopResponse {
            status: parts.status,
            http_version: "HTTP/1.1".to_string(),
            response_headers,
            content_type,
            content_encoding,
            raw_body,
            wire_body_len,
            wire_truncated,
            dns_connect_ms,
            ttfb_ms,
        })
    } else {
        let is_socks = upstream_proxy
            .as_ref()
            .is_some_and(|u| u.scheme.is_socks());
        let is_http_or_https_proxy = upstream_proxy
            .as_ref()
            .is_some_and(|u| !u.scheme.is_socks());

        let upstream_io: crate::upstream::UpstreamStream = if let Some(ref up) = upstream_proxy {
            let transport = crate::upstream::dial_proxy_transport(
                up,
                Arc::clone(&state.upstream_tls_config_h1),
                std::time::Duration::from_secs(30),
            )
            .await
            .map_err(|err| ComposeError::Upstream(err.message))?;
            if up.scheme.is_socks() {
                crate::upstream::establish_proxy_tunnel(
                    transport.stream,
                    up,
                    dial_host,
                    port,
                    dns_spoof_ip,
                    std::time::Duration::from_secs(30),
                )
                .await
                .map_err(|err| ComposeError::Upstream(err.message))?
            } else {
                transport.stream
            }
        } else if let Some(ip) = dns_spoof_ip {
            let tcp = TcpStream::connect(SocketAddr::new(ip, port))
                .await
                .map_err(|err| ComposeError::Upstream(format!("connect failed: {err}")))?;
            let _ = tcp.set_nodelay(true);
            crate::upstream::UpstreamStream::Tcp(tcp)
        } else {
            let tcp = TcpStream::connect((dial_host, port))
                .await
                .map_err(|err| ComposeError::Upstream(format!("connect failed: {err}")))?;
            if is_peer_self_loop(&tcp, state) {
                return Err(ComposeError::LoopDetected(
                    "508 Loop Detected: outbound peer resolved to Netpane local listener"
                        .to_string(),
                ));
            }
            let _ = tcp.set_nodelay(true);
            crate::upstream::UpstreamStream::Tcp(tcp)
        };
        let dns_connect_ms = u64::try_from(hop_started.elapsed().as_millis()).unwrap_or(u64::MAX);

        let wire_q = new_wire_header_queue();
        let sniffed = WireHeaderSniffer::new(
            upstream_io,
            SniffMode::UpstreamResponses,
            Arc::clone(&wire_q),
        );
        let (mut sender, conn) = client_h1::Builder::new()
            .preserve_header_case(true)
            .title_case_headers(false)
            .handshake(TokioIo::new(sniffed))
            .await
            .map_err(|err| {
                ComposeError::Upstream(format!("upstream HTTP handshake failed: {err}"))
            })?;
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let host_val = HeaderValue::from_str(host_header).map_err(|err| {
            ComposeError::InvalidRequest(format!("invalid Host header '{host_header}': {err}"))
        })?;
        header_map.insert(header::HOST, host_val);

        if is_http_or_https_proxy
            && let Some(ref up) = upstream_proxy
            && let Some(auth) = up.proxy_auth_basic_header()
            && let Ok(hv) = HeaderValue::from_str(&auth)
        {
            header_map.insert(header::PROXY_AUTHORIZATION, hv);
        }

        let uri_str = if is_http_or_https_proxy && !is_socks {
            let target_host = match dns_spoof_ip {
                Some(ip) => ip.to_string(),
                None => dial_host.to_string(),
            };
            let auth = format_host_header(&target_host, port, "http");
            format!("http://{auth}{path_and_query}")
        } else {
            path_and_query.to_string()
        };
        let uri = uri_str.parse::<Uri>().map_err(|err| {
            ComposeError::InvalidRequest(format!("invalid URI '{uri_str}': {err}"))
        })?;

        let mut req = Request::new(Full::new(body_bytes));
        *req.method_mut() = method.clone();
        *req.uri_mut() = uri;
        *req.version_mut() = Version::HTTP_11;
        *req.headers_mut() = header_map;

        let resp = sender.send_request(req).await.map_err(|err| {
            ComposeError::Upstream(format!("upstream HTTP request failed: {err}"))
        })?;
        let ttfb_ms = u64::try_from(hop_started.elapsed().as_millis()).unwrap_or(u64::MAX);
        let (parts, res_body) = resp.into_parts();
        let response_headers =
            pop_wire_headers(&wire_q).unwrap_or_else(|| collect_headers(&parts.headers));
        let content_type = header_value_string(&parts.headers, header::CONTENT_TYPE);
        let content_encoding = header_value_string(&parts.headers, header::CONTENT_ENCODING);
        let (raw_body, wire_body_len, wire_truncated) =
            collect_bounded_response_body(res_body, max_capture).await?;

        Ok(HopResponse {
            status: parts.status,
            http_version: "HTTP/1.1".to_string(),
            response_headers,
            content_type,
            content_encoding,
            raw_body,
            wire_body_len,
            wire_truncated,
            dns_connect_ms,
            ttfb_ms,
        })
    }
}

/// Execute a Postman-style composed HTTP/HTTPS request through Netpane's outbound pipeline,
/// recording the flow in `FlowStore` with `source` and `parent_flow_id` metadata.
pub async fn execute_composed_request(
    state: &Arc<ProxyRuntimeState>,
    spec: ComposeRequestSpec,
) -> Result<ComposeResponseResult, ComposeError> {
    let method_trimmed = spec.method.trim();
    if method_trimmed.is_empty() {
        return Err(ComposeError::InvalidRequest(
            "method must not be empty".to_string(),
        ));
    }
    let initial_method = Method::from_bytes(method_trimmed.to_ascii_uppercase().as_bytes())
        .map_err(|err| ComposeError::InvalidRequest(format!("invalid HTTP method: {err}")))?;

    let initial_url = parse_compose_url(&spec.url)?;
    let timeout_ms = spec.timeout_ms.clamp(MIN_TIMEOUT_MS, MAX_TIMEOUT_MS);

    let initial_body = if let Some(b64) = &spec.body_base64 {
        let decoded = BASE64_STANDARD
            .decode(b64.trim())
            .map_err(|err| ComposeError::InvalidRequest(format!("invalid body_base64: {err}")))?;
        Bytes::from(decoded)
    } else if let Some(text) = &spec.body_text {
        Bytes::from(text.as_bytes().to_vec())
    } else {
        Bytes::new()
    };

    validate_compose_wire_headers_and_cookies(&spec)?;

    let initial_headers = build_effective_compose_headers(&spec.headers, &spec.cookies);
    for (k, v) in &initial_headers {
        if has_forbidden_wire_control_char(k) || has_forbidden_wire_control_char(v) {
            return Err(ComposeError::InvalidRequest(format!(
                "header '{k}' must not contain CR, LF, or NUL characters"
            )));
        }
        HeaderName::from_bytes(k.as_bytes()).map_err(|err| {
            ComposeError::InvalidRequest(format!("invalid header name '{k}': {err}"))
        })?;
        HeaderValue::from_str(v).map_err(|err| {
            ComposeError::InvalidRequest(format!("invalid header value for '{k}': {err}"))
        })?;
    }

    // Immediate self-loop guard before touching FlowStore or network!
    if is_self_loop(&initial_url.host, initial_url.port, state) {
        return Err(ComposeError::LoopDetected(
            "508 Loop Detected: target points to Netpane listener".to_string(),
        ));
    }

    let flow_source = spec
        .source
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("composer")
        .to_string();

    let started_at = Instant::now();
    let started_at_ms = now_unix_ms();

    let mut stored_req_headers = Vec::with_capacity(initial_headers.len() + 2);
    let initial_host_hdr =
        format_host_header(&initial_url.host, initial_url.port, &initial_url.scheme);
    stored_req_headers.push(("Host".to_string(), initial_host_hdr));
    stored_req_headers.extend(initial_headers.clone());
    if !initial_body.is_empty() {
        stored_req_headers.push(("Content-Length".to_string(), initial_body.len().to_string()));
    }
    let req_content_encoding = initial_headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-encoding"))
        .map(|(_, v)| v.clone());

    let flow_id = state.store.create_flow(flow_store::NewFlowInput {
        kind: FlowKind::Http,
        method: initial_method.as_str().to_string(),
        scheme: initial_url.scheme.clone(),
        host: strip_ipv6_brackets(&initial_url.host).to_string(),
        port: initial_url.port,
        path: initial_url.path_and_query.clone(),
        client_addr: format!("netpane-{flow_source}"),
        started_at_ms,
        request_headers: stored_req_headers,
        request_content_encoding: req_content_encoding,
    });
    state
        .store
        .set_flow_source(flow_id, Some(flow_source), spec.parent_flow_id);
    if initial_url.scheme == "https" {
        state.store.set_sni(flow_id, initial_url.host.clone());
    }
    state.store.set_flow_tls_meta(
        flow_id,
        Some("HTTP/1.1".to_string()),
        initial_url.scheme == "https",
        None,
    );
    if !initial_body.is_empty() {
        let _ = state
            .store
            .append_body_chunk(flow_id, BodyPart::Request, &initial_body);
    }

    let max_capture = state.store.config().max_body_capture_bytes;

    let run_result = tokio::time::timeout(
        Duration::from_millis(timeout_ms),
        run_compose_hops(
            state,
            flow_id,
            started_at,
            initial_method,
            initial_url,
            initial_headers,
            initial_body,
            spec.apply_traffic_rules,
            spec.follow_redirects,
            max_capture,
        ),
    )
    .await;

    match run_result {
        Ok(Ok(res)) => Ok(res),
        Ok(Err(err)) => {
            let elapsed_ms = u64::try_from(started_at.elapsed().as_millis()).unwrap_or(u64::MAX);
            if let Some(summary) = state.store.complete_flow(
                flow_id,
                Some(err.status_code().as_u16()),
                elapsed_ms,
                FlowTiming {
                    dns_connect_ms: Some(elapsed_ms),
                    ttfb_ms: None,
                    transfer_ms: None,
                    total_ms: Some(elapsed_ms),
                },
                Some(err.message().to_string()),
                true,
            ) {
                let _ = state.event_tx.send(summary);
            }
            Err(err)
        }
        Err(_) => {
            let msg = format!("request timed out after {timeout_ms}ms");
            let elapsed_ms = u64::try_from(started_at.elapsed().as_millis()).unwrap_or(u64::MAX);
            if let Some(summary) = state.store.complete_flow(
                flow_id,
                Some(StatusCode::GATEWAY_TIMEOUT.as_u16()),
                elapsed_ms,
                FlowTiming {
                    dns_connect_ms: Some(elapsed_ms),
                    ttfb_ms: None,
                    transfer_ms: None,
                    total_ms: Some(elapsed_ms),
                },
                Some(msg.clone()),
                true,
            ) {
                let _ = state.event_tx.send(summary);
            }
            Err(ComposeError::Timeout(msg))
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_compose_hops(
    state: &Arc<ProxyRuntimeState>,
    flow_id: u64,
    started_at: Instant,
    mut cur_method: Method,
    mut cur_url: ParsedComposeUrl,
    mut cur_headers: Vec<(String, String)>,
    mut cur_body: Bytes,
    apply_traffic_rules: bool,
    follow_redirects: bool,
    max_capture: usize,
) -> Result<ComposeResponseResult, ComposeError> {
    for hop in 0..=MAX_REDIRECTS {
        let mut matched_rule_id: Option<String> = None;
        let mut matched_rule_action: Option<String> = None;
        let mut effective_upstream_url: Option<String> = None;

        if is_self_loop(&cur_url.host, cur_url.port, state) {
            return Err(ComposeError::LoopDetected(
                "508 Loop Detected: target points to Netpane listener".to_string(),
            ));
        }

        let eval_url = format_eval_url(
            &cur_url.scheme,
            &cur_url.host,
            cur_url.port,
            &cur_url.path_and_query,
        );
        let mut effective_url = map_remote::build_effective_url(
            &cur_url.scheme,
            &cur_url.host,
            cur_url.port,
            &cur_url.path_and_query,
        );
        let original_authority = format_host_header(&cur_url.host, cur_url.port, &cur_url.scheme);

        let mut target_scheme = cur_url.scheme.clone();
        let mut dial_host = cur_url.host.clone();
        let mut sni_host = cur_url.host.clone();
        let mut target_port = cur_url.port;
        let mut target_pq = cur_url.path_and_query.clone();
        let mut host_header = original_authority.clone();
        let mut spoof_ip: Option<IpAddr> = None;

        if apply_traffic_rules {
            let decision = state
                .rules
                .evaluate_traffic_rules(cur_method.as_str(), &eval_url)
                .map_err(ComposeError::InvalidRequest)?;

            match decision {
                TrafficDecision::Blocked { rule_id, mode } => {
                    matched_rule_id = Some(rule_id.clone());
                    matched_rule_action = Some("block".to_string());
                    state.store.set_flow_rule_match(
                        flow_id,
                        matched_rule_id.clone(),
                        matched_rule_action.clone(),
                        None,
                    );
                    match allow_block::build_blocked_response(mode, &rule_id, false) {
                        None => {
                            return Err(ComposeError::Upstream(format!(
                                "blocked: connection dropped by rule '{rule_id}'"
                            )));
                        }
                        Some(blocked) => {
                            let duration_ms =
                                u64::try_from(started_at.elapsed().as_millis()).unwrap_or(0);
                            let status = blocked.status;
                            let resp_headers = blocked.response_headers;
                            let raw_body = blocked.body_bytes.to_vec();
                            return Ok(finalize_compose_response(
                                state,
                                flow_id,
                                status,
                                "HTTP/1.1".to_string(),
                                duration_ms,
                                0,
                                duration_ms,
                                effective_url,
                                matched_rule_id,
                                matched_rule_action,
                                resp_headers,
                                Some("text/plain; charset=utf-8".to_string()),
                                None,
                                &raw_body,
                                raw_body.len() as u64,
                                false,
                                cur_url.scheme == "https",
                            ));
                        }
                    }
                }
                TrafficDecision::MapResponse {
                    rule_id,
                    status_code,
                    headers,
                    body,
                } => {
                    matched_rule_id = Some(rule_id);
                    matched_rule_action = Some("map_response".to_string());
                    let outcome = map_local::execute_map_response(
                        status_code,
                        &headers,
                        &body,
                        cur_method == Method::HEAD,
                        false,
                    );
                    state.store.set_flow_rule_match(
                        flow_id,
                        matched_rule_id.clone(),
                        matched_rule_action.clone(),
                        outcome.effective_upstream_url.clone(),
                    );
                    let duration_ms = u64::try_from(started_at.elapsed().as_millis()).unwrap_or(0);
                    let status =
                        StatusCode::from_u16(outcome.status_code).unwrap_or(StatusCode::OK);
                    return Ok(finalize_compose_response(
                        state,
                        flow_id,
                        status,
                        "HTTP/1.1".to_string(),
                        duration_ms,
                        0,
                        duration_ms,
                        effective_url,
                        matched_rule_id,
                        matched_rule_action,
                        outcome.response_headers,
                        outcome.content_type,
                        None,
                        &outcome.body_bytes,
                        outcome.body_bytes.len() as u64,
                        false,
                        cur_url.scheme == "https",
                    ));
                }
                TrafficDecision::MapLocal {
                    rule_id,
                    local_path,
                    status_code,
                    headers,
                    relative_subpath,
                } => {
                    matched_rule_id = Some(rule_id);
                    matched_rule_action = Some("map_local".to_string());
                    let outcome = map_local::execute_map_local(
                        &local_path,
                        status_code,
                        &headers,
                        relative_subpath.as_deref(),
                        cur_method == Method::HEAD,
                        false,
                    )
                    .await;
                    state.store.set_flow_rule_match(
                        flow_id,
                        matched_rule_id.clone(),
                        matched_rule_action.clone(),
                        outcome.effective_upstream_url.clone(),
                    );
                    let duration_ms = u64::try_from(started_at.elapsed().as_millis()).unwrap_or(0);
                    let status =
                        StatusCode::from_u16(outcome.status_code).unwrap_or(StatusCode::OK);
                    return Ok(finalize_compose_response(
                        state,
                        flow_id,
                        status,
                        "HTTP/1.1".to_string(),
                        duration_ms,
                        0,
                        duration_ms,
                        effective_url,
                        matched_rule_id,
                        matched_rule_action,
                        outcome.response_headers,
                        outcome.content_type,
                        None,
                        &outcome.body_bytes,
                        outcome.body_bytes.len() as u64,
                        false,
                        cur_url.scheme == "https",
                    ));
                }
                TrafficDecision::MapRemote {
                    rule_id,
                    scheme,
                    host,
                    port,
                    path_and_query,
                    preserve_original_host_header,
                    dns_spoof_ip,
                } => {
                    let target = map_remote::MapRemoteTarget::from_decision(
                        rule_id,
                        scheme,
                        host,
                        port,
                        path_and_query,
                        preserve_original_host_header,
                        dns_spoof_ip,
                    )
                    .map_err(ComposeError::Upstream)?;
                    if is_self_loop(&target.host, target.port, state)
                        || target
                            .dns_spoof_ip
                            .is_some_and(|ip| is_self_loop(&ip.to_string(), target.port, state))
                    {
                        return Err(ComposeError::LoopDetected(
                            "508 Loop Detected: map_remote target points to Netpane listener"
                                .to_string(),
                        ));
                    }
                    matched_rule_id = Some(target.rule_id.clone());
                    matched_rule_action = Some("map_remote".to_string());
                    effective_upstream_url = Some(target.effective_upstream_url.clone());
                    effective_url = target.effective_upstream_url.clone();
                    host_header = target.host_header_value(&original_authority);
                    target_scheme = target.scheme;
                    dial_host = target.host.clone();
                    sni_host = target.host;
                    target_port = target.port;
                    target_pq = target.path_and_query;
                    spoof_ip = target.dns_spoof_ip;
                }
                TrafficDecision::Pass {
                    allow_rule_id,
                    dns_spoof_rule_id,
                    dns_spoof_ip,
                } => {
                    if let Some(raw_ip) = dns_spoof_ip {
                        let ip =
                            dns_spoof::parse_spoof_ip(&raw_ip).map_err(ComposeError::Upstream)?;
                        if is_self_loop(&ip.to_string(), target_port, state) {
                            return Err(ComposeError::LoopDetected(
                                "508 Loop Detected: dns_spoof target points to Netpane listener"
                                    .to_string(),
                            ));
                        }
                        spoof_ip = Some(ip);
                        matched_rule_id = dns_spoof_rule_id;
                        matched_rule_action = Some("dns_spoof".to_string());
                        effective_upstream_url = Some(dns_spoof::format_spoof_upstream_url(
                            &target_scheme,
                            ip,
                            target_port,
                            &target_pq,
                        ));
                    } else if let Some(allow_id) = allow_rule_id {
                        matched_rule_id = Some(allow_id);
                        matched_rule_action = Some("allow".to_string());
                    }
                }
            }
        }

        if hop > 0 || matched_rule_id.is_some() || effective_upstream_url.is_some() {
            state.store.set_flow_rule_match(
                flow_id,
                matched_rule_id.clone(),
                matched_rule_action.clone(),
                effective_upstream_url.clone(),
            );
        }

        let hop_started = Instant::now();
        let hop_resp = send_single_hop(
            state,
            &cur_method,
            &target_scheme,
            &dial_host,
            &sni_host,
            target_port,
            &target_pq,
            &host_header,
            &cur_headers,
            cur_body.clone(),
            spoof_ip,
            hop_started,
            max_capture,
        )
        .await?;

        let is_redirect = matches!(hop_resp.status.as_u16(), 301 | 302 | 303 | 307 | 308);
        if follow_redirects && is_redirect && hop < MAX_REDIRECTS {
            let location_opt = hop_resp
                .response_headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("location"))
                .map(|(_, v)| v.clone());
            if let Some(location) = location_opt {
                let next_url = resolve_redirect_url(&cur_url, &location)?;
                let crosses_origin = !next_url.host.eq_ignore_ascii_case(&cur_url.host)
                    || next_url.port != cur_url.port
                    || !next_url.scheme.eq_ignore_ascii_case(&cur_url.scheme);
                if crosses_origin {
                    cur_headers.retain(|(k, _)| {
                        !k.eq_ignore_ascii_case("authorization")
                            && !k.eq_ignore_ascii_case("cookie")
                    });
                }
                if hop_resp.status == StatusCode::SEE_OTHER
                    || ((hop_resp.status == StatusCode::MOVED_PERMANENTLY
                        || hop_resp.status == StatusCode::FOUND)
                        && cur_method == Method::POST)
                {
                    cur_method = Method::GET;
                    cur_body = Bytes::new();
                    cur_headers.retain(|(k, _)| {
                        !k.eq_ignore_ascii_case("content-type")
                            && !k.eq_ignore_ascii_case("content-length")
                    });
                }
                cur_url = next_url;
                continue;
            }
        }

        let duration_ms = u64::try_from(started_at.elapsed().as_millis()).unwrap_or(u64::MAX);
        return Ok(finalize_compose_response(
            state,
            flow_id,
            hop_resp.status,
            hop_resp.http_version,
            duration_ms,
            hop_resp.dns_connect_ms,
            hop_resp.ttfb_ms,
            effective_url,
            matched_rule_id,
            matched_rule_action,
            hop_resp.response_headers,
            hop_resp.content_type,
            hop_resp.content_encoding,
            &hop_resp.raw_body,
            hop_resp.wire_body_len,
            hop_resp.wire_truncated,
            target_scheme == "https",
        ));
    }

    Err(ComposeError::Upstream(format!(
        "exceeded maximum redirect hops ({MAX_REDIRECTS})"
    )))
}

#[allow(clippy::too_many_arguments)]
fn finalize_compose_response(
    state: &Arc<ProxyRuntimeState>,
    flow_id: u64,
    status: StatusCode,
    http_version: String,
    duration_ms: u64,
    dns_connect_ms: u64,
    ttfb_ms: u64,
    effective_url: String,
    matched_rule_id: Option<String>,
    matched_rule_action: Option<String>,
    response_headers: Vec<(String, String)>,
    content_type: Option<String>,
    content_encoding: Option<String>,
    raw_body: &[u8],
    wire_body_len: u64,
    wire_truncated: bool,
    is_https: bool,
) -> ComposeResponseResult {
    let status_code = status.as_u16();
    let reason_phrase = status.canonical_reason().unwrap_or("").to_string();

    let set_cookies = parse_set_cookie_headers(&response_headers);
    let (body_bytes_len, body_decoded_utf8, body_base64, body_truncated) =
        build_compose_body_preview(raw_body, content_encoding.as_deref(), wire_truncated);

    state
        .store
        .set_flow_tls_meta(flow_id, Some(http_version.clone()), is_https, None);
    state.store.set_response_head(
        flow_id,
        status_code,
        response_headers.clone(),
        content_type,
        content_encoding,
        Some(dns_connect_ms),
        Some(ttfb_ms),
    );
    if !raw_body.is_empty() {
        let _ = state
            .store
            .append_body_chunk(flow_id, BodyPart::Response, raw_body);
    }
    if wire_truncated || body_truncated {
        let _ = state.store.mark_body_truncated(
            flow_id,
            BodyPart::Response,
            Some(wire_body_len.max(raw_body.len() as u64)),
        );
    }
    let transfer_ms = duration_ms.saturating_sub(ttfb_ms);
    if let Some(summary) = state.store.complete_flow(
        flow_id,
        Some(status_code),
        duration_ms,
        FlowTiming {
            dns_connect_ms: Some(dns_connect_ms),
            ttfb_ms: Some(ttfb_ms),
            transfer_ms: Some(transfer_ms),
            total_ms: Some(duration_ms),
        },
        None,
        false,
    ) {
        let _ = state.event_tx.send(summary);
    }

    ComposeResponseResult {
        recorded_flow_id: flow_id,
        status_code,
        reason_phrase,
        http_version,
        duration_ms,
        effective_url,
        matched_rule_id,
        matched_rule_action,
        response_headers,
        set_cookies,
        body_bytes_len,
        body_decoded_utf8,
        body_base64,
        body_truncated,
    }
}
