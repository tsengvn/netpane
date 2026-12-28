use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use arc_swap::{ArcSwap, ArcSwapOption};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use bytes::Bytes;
use flow_store::{BodyPart, FlowStore, NewFlowInput, decode_body_bytes, is_uncompressed_encoding};
use http::header::{HeaderName, HeaderValue};
use http::{HeaderMap, Method, Request, Response, StatusCode, Uri, Version, header};
use http_body::Frame;
use http_body_util::BodyExt;
use hyper::body::Incoming;
use hyper::client::conn::{http1 as client_h1, http2 as client_h2};
use hyper::server::conn::{http1 as server_h1, http2 as server_h2};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use proxy_domain::{
    BlockMode, BreakpointMatchResult, BreakpointPhase, BreakpointResolution, CaCertStatus,
    ComposeKeyValue, FlowKind, FlowRowSummary, FlowState, FlowTiming, MobilePortalStatus,
    ScriptRuleMatch, SslDecision, SystemProxyStatus, TerminalEnvBundle, ThrottleProfile,
    TrafficDecision, UpstreamProxyConfig, UpstreamScheme, build_effective_compose_headers,
    build_terminal_env_bundle, client_hello_offers_h2, contains_ignore_ascii_case,
    extract_tls_client_hello_sni, normalize_throttle_profile, validate_throttle_profile,
};
use rustls::KeyLog;
use rustls_pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf, copy_bidirectional};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, broadcast, watch};
use tokio_rustls::{TlsAcceptor, TlsConnector};

use crate::app_radar::{AppRadarTracker, find_loopback_tcp_owner_pid};
use crate::interceptors::breakpoints::{
    BreakpointManager, DisconnectCleanupCtx, MAX_BREAKPOINT_BODY_BYTES, PauseOutcome,
    PausedBreakpointDraft, build_breakpoint_body_preview, build_effective_response_headers,
    parse_breakpoint_url,
};
use crate::interceptors::script_js::{
    MAX_SCRIPT_BODY_BYTES, ScriptEngine, ScriptRequestInput, ScriptResponseInput,
};
use crate::interceptors::throttle::ThrottledIo;
use crate::interceptors::{allow_block, dns_spoof, map_local, map_remote, throttle};
use crate::mcp::McpRuntimeMetrics;
use crate::mobile::{self, MobileLanManager};
use crate::rules_table::RuleTableStore;
use crate::sysproxy::{PinnedHostsStore, SystemProxyManager};
use crate::tee_body::{
    ChainedIncomingBody, ProxyBody, ProxyReqBody, ResponseFinishCtx, SseTeeCtx, TeeBody,
};
use crate::tls::{CertificateAuthority, is_unknown_ca_tls_error, normalize_cert_host};
use crate::upstream::{UpstreamStream, dial_proxy_transport, establish_proxy_tunnel};
use crate::wire_headers::{
    SniffMode, WireHeaderQueue, WireHeaderSniffer, new_wire_header_queue, pop_wire_headers,
};
use crate::ws_sse;

const UPSTREAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
const SNI_FIRST_CHUNK_TIMEOUT: Duration = Duration::from_millis(250);
const SNI_PEEK_BUF_SIZE: usize = 16 * 1024;
const HEADER_X_NETPANE_HOP: &str = "x-netpane-hop";
const POOL_IDLE_TTL: Duration = Duration::from_secs(60);
const MAX_IDLE_CONNS_PER_ORIGIN: usize = 8;
const MAX_POOLED_ORIGINS: usize = 256;
const MAX_UNKNOWN_CA_HOSTS: usize = 256;

#[derive(Debug)]
struct DropConnectionError;

impl std::fmt::Display for DropConnectionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("connection dropped by Netpane block rule")
    }
}

impl std::error::Error for DropConnectionError {}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PoolKey {
    pub is_tls: bool,
    pub dial_host: String,
    pub sni_host: String,
    pub port: u16,
    pub dns_spoof_ip: Option<IpAddr>,
    pub via_proxy: Option<(UpstreamScheme, String, u16, u64)>,
}

impl PoolKey {
    fn new(
        is_tls: bool,
        dial_host: &str,
        sni_host: &str,
        port: u16,
        dns_spoof_ip: Option<IpAddr>,
        via_proxy: Option<&UpstreamProxyConfig>,
    ) -> Self {
        Self {
            is_tls,
            dial_host: dial_host.to_ascii_lowercase(),
            sni_host: sni_host.to_ascii_lowercase(),
            port,
            dns_spoof_ip,
            via_proxy: via_proxy.map(|u| {
                (
                    u.scheme,
                    u.host.to_ascii_lowercase(),
                    u.port,
                    u.credential_hash(),
                )
            }),
        }
    }
}

struct PooledH1Conn {
    sender: client_h1::SendRequest<TeeBody<ProxyReqBody>>,
    wire_queue: WireHeaderQueue,
    idle_since: Instant,
}

#[derive(Default)]
pub struct UpstreamPool {
    h1_idle: Mutex<HashMap<PoolKey, Vec<PooledH1Conn>>>,
    h2_active: Mutex<HashMap<PoolKey, client_h2::SendRequest<TeeBody<ProxyReqBody>>>>,
}

impl std::fmt::Debug for UpstreamPool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UpstreamPool").finish_non_exhaustive()
    }
}

impl UpstreamPool {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn take_h1(
        &self,
        key: &PoolKey,
    ) -> Option<(
        client_h1::SendRequest<TeeBody<ProxyReqBody>>,
        WireHeaderQueue,
    )> {
        let mut map = self.h1_idle.lock().unwrap_or_else(PoisonError::into_inner);
        let list = map.get_mut(key)?;
        while let Some(conn) = list.pop() {
            if conn.idle_since.elapsed() <= POOL_IDLE_TTL
                && !conn.sender.is_closed()
                && conn.sender.is_ready()
            {
                return Some((conn.sender, conn.wire_queue));
            }
        }
        None
    }

    fn put_h1(
        &self,
        key: PoolKey,
        sender: client_h1::SendRequest<TeeBody<ProxyReqBody>>,
        wire_queue: WireHeaderQueue,
    ) {
        if sender.is_closed() {
            return;
        }
        let mut map = self.h1_idle.lock().unwrap_or_else(PoisonError::into_inner);
        if !map.contains_key(&key) && map.len() >= MAX_POOLED_ORIGINS {
            // Evict expired or arbitrary entry to keep pool bounded.
            map.retain(|_, v| {
                v.retain(|c| c.idle_since.elapsed() <= POOL_IDLE_TTL && !c.sender.is_closed());
                !v.is_empty()
            });
            if map.len() >= MAX_POOLED_ORIGINS
                && let Some(first_key) = map.keys().next().cloned()
            {
                map.remove(&first_key);
            }
        }
        let list = map.entry(key).or_default();
        list.retain(|c| c.idle_since.elapsed() <= POOL_IDLE_TTL && !c.sender.is_closed());
        if list.len() < MAX_IDLE_CONNS_PER_ORIGIN {
            list.push(PooledH1Conn {
                sender,
                wire_queue,
                idle_since: Instant::now(),
            });
        }
    }

    fn get_h2(&self, key: &PoolKey) -> Option<client_h2::SendRequest<TeeBody<ProxyReqBody>>> {
        let mut map = self
            .h2_active
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(sender) = map.get(key) {
            if !sender.is_closed() {
                return Some(sender.clone());
            }
            map.remove(key);
        }
        None
    }

    fn put_h2(&self, key: PoolKey, sender: client_h2::SendRequest<TeeBody<ProxyReqBody>>) {
        if sender.is_closed() {
            return;
        }
        let mut map = self
            .h2_active
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if !map.contains_key(&key) && map.len() >= MAX_POOLED_ORIGINS {
            map.retain(|_, s| !s.is_closed());
            if map.len() >= MAX_POOLED_ORIGINS
                && let Some(first_key) = map.keys().next().cloned()
            {
                map.remove(&first_key);
            }
        }
        map.insert(key, sender);
    }

    pub fn clear(&self) {
        self.h1_idle
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
        self.h2_active
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
    }
}

/// Prepends already-peeked initial bytes in front of an `AsyncRead + AsyncWrite` stream.
struct PrefixedIo<T> {
    prefix: Vec<u8>,
    pos: usize,
    inner: T,
}

impl<T> PrefixedIo<T> {
    fn new(prefix: Vec<u8>, inner: T) -> Self {
        Self {
            prefix,
            pos: 0,
            inner,
        }
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for PrefixedIo<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.pos < self.prefix.len() {
            let remaining = self.prefix.len() - self.pos;
            let to_copy = remaining.min(buf.remaining());
            buf.put_slice(&self.prefix[self.pos..self.pos + to_copy]);
            self.pos += to_copy;
            if self.pos >= self.prefix.len() {
                self.prefix = Vec::new();
                self.pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for PrefixedIo<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

pub struct ProxyRuntimeState {
    pub store: Arc<FlowStore>,
    pub ca: Arc<CertificateAuthority>,
    pub rules: Arc<RuleTableStore>,
    pub breakpoints: Arc<BreakpointManager>,
    pub scripts: Arc<ScriptEngine>,
    pub mobile: Arc<MobileLanManager>,
    pub throttle: Arc<ArcSwap<ThrottleProfile>>,
    pub throttle_notify: Arc<Notify>,
    pub upstream_tls_config_h2: Arc<rustls::ClientConfig>,
    pub upstream_tls_config_h1: Arc<rustls::ClientConfig>,
    pub key_log: Option<Arc<dyn KeyLog>>,
    pub upstream_pool: Arc<UpstreamPool>,
    pub user_upstream_proxy: ArcSwapOption<UpstreamProxyConfig>,
    pub active_upstream_proxy: ArcSwapOption<UpstreamProxyConfig>,
    pub system_proxy: Arc<SystemProxyManager>,
    pub pins: Arc<PinnedHostsStore>,
    pub unknown_ca_hosts: Mutex<Vec<String>>,
    pub capture_paused: AtomicBool,
    pub app_radar_enabled: AtomicBool,
    pub app_radar: Arc<AppRadarTracker>,
    pub proxy_ipv4_addr: SocketAddr,
    pub proxy_ipv6_addr: Option<SocketAddr>,
    pub control_addr: SocketAddr,
    pub runtime_dir: PathBuf,
    pub runtime_file: PathBuf,
    pub mcp_metrics: McpRuntimeMetrics,
    pub auth_token: String,
    pub version: String,
    pub started_at_ms: u64,
    pub event_tx: broadcast::Sender<FlowRowSummary>,
    pub shutdown_tx: watch::Sender<bool>,
}

impl std::fmt::Debug for ProxyRuntimeState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProxyRuntimeState")
            .field("proxy_ipv4_addr", &self.proxy_ipv4_addr)
            .field("proxy_ipv6_addr", &self.proxy_ipv6_addr)
            .field("control_addr", &self.control_addr)
            .field("version", &self.version)
            .finish_non_exhaustive()
    }
}

impl ProxyRuntimeState {
    pub fn record_unknown_ca_host(&self, host: &str) {
        let normalized = normalize_cert_host(host);
        if normalized.is_empty() {
            return;
        }
        let mut guard = self
            .unknown_ca_hosts
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if guard.iter().any(|h| h == &normalized) {
            return;
        }
        if guard.len() >= MAX_UNKNOWN_CA_HOSTS {
            guard.remove(0);
        }
        guard.push(normalized);
    }

    #[must_use]
    pub fn unknown_ca_hosts_snapshot(&self) -> Vec<String> {
        self.unknown_ca_hosts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    #[must_use]
    pub fn cert_status(&self) -> CaCertStatus {
        self.ca.status(self.unknown_ca_hosts_snapshot())
    }

    pub fn system_proxy_status(&self) -> Result<SystemProxyStatus, String> {
        self.system_proxy.status()
    }

    pub fn set_upstream_proxy(&self, config: Option<UpstreamProxyConfig>) {
        let arc_cfg = config.map(Arc::new);
        self.user_upstream_proxy.store(arc_cfg.clone());
        self.active_upstream_proxy.store(arc_cfg);
        self.upstream_pool.clear();
    }

    pub fn set_system_proxy_enabled(&self, enabled: bool) -> Result<SystemProxyStatus, String> {
        let status = if enabled {
            self.system_proxy.enable()?
        } else {
            self.system_proxy.disable()?
        };

        let user_cfg = self.user_upstream_proxy.load_full();
        let next_upstream = if enabled {
            user_cfg.or_else(|| status.chained_upstream.clone().map(Arc::new))
        } else {
            user_cfg
        };
        self.active_upstream_proxy.store(next_upstream);
        self.upstream_pool.clear();

        Ok(status)
    }

    pub fn disable_system_proxy_cleanly(&self) {
        self.system_proxy.disable_if_active();
        let user_cfg = self.user_upstream_proxy.load_full();
        self.active_upstream_proxy.store(user_cfg);
        self.upstream_pool.clear();
    }

    #[must_use]
    pub fn throttle_profile(&self) -> ThrottleProfile {
        **self.throttle.load()
    }

    pub fn set_throttle_profile(
        &self,
        profile: ThrottleProfile,
    ) -> Result<ThrottleProfile, &'static str> {
        let profile = normalize_throttle_profile(profile);
        validate_throttle_profile(&profile)?;
        self.throttle.store(Arc::new(profile));
        self.throttle_notify.notify_waiters();
        self.upstream_pool.clear();
        Ok(profile)
    }

    #[must_use]
    pub fn mobile_status(&self) -> MobilePortalStatus {
        self.mobile.status(self.proxy_ipv4_addr.port())
    }

    pub async fn set_mobile_allow_remote(
        self: &Arc<Self>,
        allow: bool,
    ) -> Result<MobilePortalStatus, String> {
        self.mobile.set_allow_remote(self, allow).await
    }

    #[must_use]
    pub fn terminal_env_bundle(&self) -> TerminalEnvBundle {
        let ca_path = self.ca.cert_pem_path().to_string_lossy().into_owned();
        build_terminal_env_bundle(self.proxy_ipv4_addr.port(), &ca_path)
    }

    /// Validate a rule entry including blocking `MapLocal` paths that resolve to Netpane's
    /// private `<data_dir>/runtime.json` or Root CA private key files.
    pub fn validate_rule(&self, rule: &proxy_domain::RuleEntry) -> Result<(), &'static str> {
        crate::rules_table::validate_rule_entry(rule)?;
        if let proxy_domain::RuleAction::MapLocal { ref local_path, .. } = rule.action {
            crate::mcp::validate_map_local_private_path(self, local_path)?;
        }
        Ok(())
    }

    /// Validate and atomically upsert a rule, rejecting private Netpane file targets.
    pub fn try_upsert_rule(
        &self,
        rule: proxy_domain::RuleEntry,
    ) -> Result<proxy_domain::RulesSnapshot, &'static str> {
        self.validate_rule(&rule)?;
        self.rules.try_upsert_rule(rule)
    }

    /// Validate and sanitize rules imported from an untrusted `.netpane` session archive:
    /// - caps rule count at `MAX_RULES` (`4096`)
    /// - validates every rule with `validate_rule_entry` and private-path checks
    /// - forces `enabled = false` on any imported `MapLocal` or `Script` rule so opening a
    ///   third-party session archive can never silently enable local file exfiltration or JS execution.
    pub fn sanitize_imported_session_rules(
        &self,
        rules: Vec<proxy_domain::RuleEntry>,
    ) -> Result<Vec<proxy_domain::RuleEntry>, &'static str> {
        if rules.len() > crate::rules_table::MAX_RULES {
            return Err("session archive exceeds maximum rule count (4096)");
        }
        let mut sanitized = Vec::with_capacity(rules.len());
        for mut rule in rules {
            self.validate_rule(&rule)?;
            if matches!(
                rule.action,
                proxy_domain::RuleAction::MapLocal { .. } | proxy_domain::RuleAction::Script { .. }
            ) {
                rule.enabled = false;
            }
            sanitized.push(rule);
        }
        Ok(sanitized)
    }
}

#[derive(Debug, Clone)]
struct HttpTarget {
    scheme: String,
    host: String,
    port: u16,
    origin_path: String,
}

#[derive(Debug, Clone)]
struct MitmOrigin {
    dial_host: String,
    effective_host: String,
    sni: Option<String>,
    port: u16,
    client_offers_h2: bool,
    downstream_is_h2: bool,
    client_pid: Option<u32>,
}

struct ConnectTunnelCtx {
    authority_host: String,
    port: u16,
    peer_addr: SocketAddr,
    client_pid: Option<u32>,
    started_at: Instant,
    started_at_ms: u64,
    req_headers_snapshot: Vec<(String, String)>,
}

struct TrafficEvalContext {
    flow_id: Option<u64>,
    started_at: Instant,
    eval_url: String,
    original_scheme: String,
    original_dial_host: String,
    original_sni_host: String,
    original_port: u16,
    original_path_and_query: String,
    original_authority: String,
    req_headers_snapshot: Vec<(String, String)>,
    req_content_encoding: Option<String>,
    offer_h2: bool,
    downstream_is_h2: bool,
    hop_count: u32,
    conn_shutdown: watch::Receiver<bool>,
}

struct ResponseBreakpointCtx {
    rule_id: String,
    method: String,
    url: String,
    request_headers: Vec<(String, String)>,
    request_body: Option<(Bytes, bool)>,
    request_content_encoding: Option<String>,
    preserve_existing_rule_match: bool,
}

struct ResponseScriptCtx {
    scripts: Vec<ScriptRuleMatch>,
    req_method: String,
    req_url: String,
    req_headers: Vec<(String, String)>,
    req_body_utf8: String,
    preserve_existing_rule_match: bool,
}

struct UpstreamDispatchSpec {
    target_scheme: String,
    dial_host: String,
    sni_host: String,
    target_port: u16,
    target_path_and_query: String,
    host_header_override: Option<String>,
    original_authority: String,
    dns_spoof_ip: Option<IpAddr>,
    offer_h2: bool,
    downstream_is_h2: bool,
    hop_count: u32,
    request_body_already_recorded: bool,
    response_bp_ctx: Option<ResponseBreakpointCtx>,
    response_script_ctx: Option<ResponseScriptCtx>,
    is_ws_upgrade: bool,
    downstream_on_upgrade: Option<hyper::upgrade::OnUpgrade>,
    effective_throttle: ThrottleProfile,
    throttle_rule_id: Option<String>,
    preserve_existing_rule_match: bool,
    conn_shutdown: watch::Receiver<bool>,
}

enum UpstreamTlsSender {
    H2(client_h2::SendRequest<TeeBody<ProxyReqBody>>, u64),
    H1(
        client_h1::SendRequest<TeeBody<ProxyReqBody>>,
        WireHeaderQueue,
        u64,
    ),
}

#[must_use]
pub fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| u64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}

/// Wait until `rx` observes `true` or its sender is dropped (immediately returns if already `true`).
pub(crate) async fn wait_for_shutdown(rx: &mut watch::Receiver<bool>) {
    if *rx.borrow() {
        return;
    }
    while rx.changed().await.is_ok() {
        if *rx.borrow() {
            return;
        }
    }
}

pub async fn run_proxy_listener(
    listener: TcpListener,
    state: Arc<ProxyRuntimeState>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    loop {
        tokio::select! {
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                let Ok((stream, peer_addr)) = accepted else {
                    continue;
                };
                let _ = stream.set_nodelay(true);
                // Accept-time PID attribution: single Relaxed atomic load (0 syscalls) when OFF!
                let client_pid = if state.app_radar_enabled.load(Ordering::Relaxed) {
                    let proxy_port = listener.local_addr().map(|a| a.port()).unwrap_or(0);
                    if proxy_port > 0 {
                        find_loopback_tcp_owner_pid(peer_addr.port(), proxy_port)
                    } else {
                        None
                    }
                } else {
                    None
                };
                let state_clone = Arc::clone(&state);
                let mut conn_shutdown = shutdown_rx.clone();
                tokio::spawn(async move {
                    let req_wire_queue = new_wire_header_queue();
                    let sniffed_stream = WireHeaderSniffer::new(
                        stream,
                        SniffMode::ClientRequests,
                        Arc::clone(&req_wire_queue),
                    );
                    let io = TokioIo::new(sniffed_stream);
                    let req_shutdown = conn_shutdown.clone();
                    let service = service_fn(move |req| {
                        let st = Arc::clone(&state_clone);
                        let wire_q = Arc::clone(&req_wire_queue);
                        let shutdown = req_shutdown.clone();
                        async move {
                            handle_proxy_request(req, peer_addr, client_pid, st, wire_q, shutdown)
                                .await
                        }
                    });
                    let conn = server_h1::Builder::new()
                        .preserve_header_case(true)
                        .title_case_headers(false)
                        .serve_connection(io, service)
                        .with_upgrades();
                    tokio::pin!(conn);
                    tokio::select! {
                        _ = &mut conn => {}
                        () = wait_for_shutdown(&mut conn_shutdown) => {
                            conn.as_mut().graceful_shutdown();
                            let _ = tokio::time::timeout(Duration::from_millis(100), conn).await;
                        }
                    }
                });
            }
        }
    }
}

async fn handle_proxy_request(
    req: Request<Incoming>,
    peer_addr: SocketAddr,
    client_pid: Option<u32>,
    state: Arc<ProxyRuntimeState>,
    req_wire_queue: WireHeaderQueue,
    conn_shutdown: watch::Receiver<bool>,
) -> Result<Response<ProxyBody>, DropConnectionError> {
    let wire_req_headers = pop_wire_headers(&req_wire_queue);
    if req.method() == Method::CONNECT {
        handle_connect(
            req,
            peer_addr,
            client_pid,
            state,
            wire_req_headers,
            conn_shutdown,
        )
        .await
    } else {
        handle_http_forward(
            req,
            peer_addr,
            client_pid,
            state,
            wire_req_headers,
            conn_shutdown,
        )
        .await
    }
}

async fn handle_http_forward(
    req: Request<Incoming>,
    peer_addr: SocketAddr,
    client_pid: Option<u32>,
    state: Arc<ProxyRuntimeState>,
    wire_req_headers: Option<Vec<(String, String)>>,
    conn_shutdown: watch::Receiver<bool>,
) -> Result<Response<ProxyBody>, DropConnectionError> {
    let started_at = Instant::now();
    let started_at_ms = now_unix_ms();

    let Some(target) = parse_http_target(req.uri(), req.headers()) else {
        return Ok(text_response(
            StatusCode::BAD_REQUEST,
            "400 Bad Request: missing target host",
        ));
    };

    if mobile::is_captive_portal_host(&target.host) {
        return Ok(mobile::build_captive_portal_response(
            &target.origin_path,
            state.ca.cert_pem(),
        ));
    }

    let capture_paused = state.capture_paused.load(Ordering::Relaxed);
    let hop_count = count_netpane_hops(req.headers());
    let req_headers_snapshot =
        strip_proxy_auth_snapshot(wire_req_headers.unwrap_or_else(|| collect_headers(req.headers())));
    let req_content_encoding = header_value_string(req.headers(), header::CONTENT_ENCODING);

    // Self-loop guard: block targeting proxy's own loopback port or hop count >= 2
    if is_self_loop(&target.host, target.port, &state) || hop_count >= 2 {
        if !capture_paused {
            let flow_id = state.store.create_flow(NewFlowInput {
                kind: FlowKind::Http,
                method: req.method().as_str().to_string(),
                scheme: target.scheme.clone(),
                host: target.host.clone(),
                port: target.port,
                path: target.origin_path.clone(),
                client_addr: peer_addr.to_string(),
                started_at_ms,
                request_headers: req_headers_snapshot,
                request_content_encoding: req_content_encoding,
            });
            state
                .store
                .set_flow_tls_meta(flow_id, Some("HTTP/1.1".to_string()), false, None);
            record_loop_detected_existing_flow(&state, Some(flow_id), started_at);
        }
        return Ok(text_response(
            StatusCode::LOOP_DETECTED,
            "508 Loop Detected: proxy self-loop guard triggered",
        ));
    }

    let flow_id = if capture_paused {
        None
    } else {
        let id = state.store.create_flow(NewFlowInput {
            kind: FlowKind::Http,
            method: req.method().as_str().to_string(),
            scheme: target.scheme.clone(),
            host: target.host.clone(),
            port: target.port,
            path: target.origin_path.clone(),
            client_addr: peer_addr.to_string(),
            started_at_ms,
            request_headers: req_headers_snapshot.clone(),
            request_content_encoding: req_content_encoding.clone(),
        });
        state
            .store
            .set_flow_tls_meta(id, Some("HTTP/1.1".to_string()), false, None);
        if client_pid.is_some() {
            state.store.set_flow_client_pid(id, client_pid);
        }
        Some(id)
    };

    let original_authority = header_value_string(req.headers(), header::HOST)
        .unwrap_or_else(|| format_host_header(&target.host, target.port, &target.scheme));
    let eval_url = format_eval_url(
        &target.scheme,
        &target.host,
        target.port,
        &target.origin_path,
    );

    dispatch_with_traffic_rules(
        req,
        TrafficEvalContext {
            flow_id,
            started_at,
            eval_url,
            original_scheme: target.scheme,
            original_dial_host: target.host.clone(),
            original_sni_host: target.host,
            original_port: target.port,
            original_path_and_query: target.origin_path,
            original_authority,
            req_headers_snapshot,
            req_content_encoding,
            offer_h2: false,
            downstream_is_h2: false,
            hop_count,
            conn_shutdown,
        },
        state,
    )
    .await
}

async fn handle_connect(
    req: Request<Incoming>,
    peer_addr: SocketAddr,
    client_pid: Option<u32>,
    state: Arc<ProxyRuntimeState>,
    wire_req_headers: Option<Vec<(String, String)>>,
    mut conn_shutdown: watch::Receiver<bool>,
) -> Result<Response<ProxyBody>, DropConnectionError> {
    let started_at = Instant::now();
    let started_at_ms = now_unix_ms();

    let Some((authority_host, port)) = parse_connect_authority(req.uri(), req.headers()) else {
        return Ok(text_response(
            StatusCode::BAD_REQUEST,
            "400 Bad Request: invalid CONNECT authority",
        ));
    };

    let capture_paused = state.capture_paused.load(Ordering::Relaxed);
    let hop_count = count_netpane_hops(req.headers());
    let req_headers_snapshot =
        strip_proxy_auth_snapshot(wire_req_headers.unwrap_or_else(|| collect_headers(req.headers())));

    if is_self_loop(&authority_host, port, &state) || hop_count >= 2 {
        if !capture_paused {
            let flow_id = state.store.create_flow(NewFlowInput {
                kind: FlowKind::ConnectTunnel,
                method: "CONNECT".to_string(),
                scheme: "https".to_string(),
                host: authority_host.clone(),
                port,
                path: String::new(),
                client_addr: peer_addr.to_string(),
                started_at_ms,
                request_headers: req_headers_snapshot,
                request_content_encoding: None,
            });
            record_loop_detected_existing_flow(&state, Some(flow_id), started_at);
        }
        return Ok(text_response(
            StatusCode::LOOP_DETECTED,
            "508 Loop Detected: CONNECT self-loop guard triggered",
        ));
    }

    // Connect-time fast block: short-circuit host-wide Block rules immediately before 200 OK.
    // If deferred due to a path/method-specific rule while authority_host is guaranteed to
    // passthrough (SSL disabled, system bypass, or SslExclude), fall back to host-wide Block
    // vs host-wide Allow immediately.
    let connect_block = allow_block::evaluate_connect_fast_block(
        &state.rules,
        &authority_host,
        port,
    )
    .or_else(|| {
        let ssl_dec = state.rules.evaluate_ssl_connect(&authority_host, port);
        if matches!(
            ssl_dec,
            SslDecision::PassthroughDisabled
                | SslDecision::PassthroughSystemBypass
                | SslDecision::PassthroughExcluded
        ) {
            allow_block::evaluate_passthrough_host_block(&state.rules, &authority_host, port)
        } else {
            None
        }
    });
    if let Some((rule_id, mode)) = connect_block {
        return handle_connect_fast_block(
            &state,
            &authority_host,
            port,
            peer_addr,
            started_at,
            started_at_ms,
            req_headers_snapshot,
            rule_id,
            mode,
        );
    }

    let ctx = ConnectTunnelCtx {
        authority_host,
        port,
        peer_addr,
        client_pid,
        started_at,
        started_at_ms,
        req_headers_snapshot,
    };

    // Offline-capable Lazy MITM: upgrade CONNECT (200 Connection Established) and peek
    // ClientHello SNI + ALPN *before* dialing upstream!
    let state_clone = Arc::clone(&state);
    tokio::spawn(async move {
        let upgraded = tokio::select! {
            res = hyper::upgrade::on(req) => match res {
                Ok(up) => up,
                Err(err) => {
                    record_connect_failure(
                        &state_clone,
                        &ctx.authority_host,
                        ctx.port,
                        ctx.peer_addr,
                        ctx.started_at,
                        ctx.started_at_ms,
                        ctx.req_headers_snapshot,
                        None,
                        StatusCode::OK.as_u16(),
                        format!("upgrade failed: {err}"),
                    );
                    return;
                }
            },
            () = wait_for_shutdown(&mut conn_shutdown) => return,
        };

        let mut client_io = TokioIo::new(upgraded);
        let (peek_buf, peek_err, proceed_bidi) = tokio::select! {
            res = peek_initial_client_bytes(&mut client_io) => res,
            () = wait_for_shutdown(&mut conn_shutdown) => return,
        };

        let sni = if peek_buf.is_empty() {
            None
        } else {
            extract_tls_client_hello_sni(&peek_buf)
        };
        let effective_host = sni.as_deref().unwrap_or(&ctx.authority_host).to_string();

        // If client connected by IP but SNI matches a host-wide Block rule, block immediately.
        if sni
            .as_deref()
            .is_some_and(|s| !s.eq_ignore_ascii_case(&ctx.authority_host))
            && let Some((rule_id, mode)) = allow_block::evaluate_connect_fast_block(
                &state_clone.rules,
                &effective_host,
                ctx.port,
            )
        {
            record_connect_blocked_flow(
                &state_clone,
                &ctx.authority_host,
                ctx.port,
                ctx.peer_addr,
                ctx.started_at,
                ctx.started_at_ms,
                ctx.req_headers_snapshot,
                sni,
                rule_id,
                mode,
            );
            return;
        }

        let decision = state_clone.rules.evaluate_dual_ssl_connect(
            &ctx.authority_host,
            sni.as_deref(),
            ctx.port,
        );
        let is_tls_handshake = peek_buf.first() == Some(&0x16);
        let connect_dns_spoof = state_clone.rules.find_dns_spoof_for_connect(
            &ctx.authority_host,
            sni.as_deref(),
            ctx.port,
        );

        if proceed_bidi && decision == SslDecision::Intercept && is_tls_handshake {
            let client_offers_h2 = client_hello_offers_h2(&peek_buf);
            run_mitm_tunnel(
                client_io,
                peek_buf,
                ctx,
                effective_host,
                sni,
                client_offers_h2,
                connect_dns_spoof.map(|(_, ip)| ip),
                state_clone,
                conn_shutdown,
            )
            .await;
        } else {
            // Passthrough tunnel fallback: enforce host-wide Block vs host-wide Allow on both
            // authority_host and SNI before dialing upstream so a deferred path/method rule
            // can never allow bypassing a host-wide Block when SSL MITM is off/excluded.
            let passthrough_block = allow_block::evaluate_passthrough_host_block(
                &state_clone.rules,
                &ctx.authority_host,
                ctx.port,
            )
            .or_else(|| {
                sni.as_deref()
                    .filter(|s| !s.eq_ignore_ascii_case(&ctx.authority_host))
                    .and_then(|s| {
                        allow_block::evaluate_passthrough_host_block(
                            &state_clone.rules,
                            s,
                            ctx.port,
                        )
                    })
            });
            if let Some((rule_id, mode)) = passthrough_block {
                record_connect_blocked_flow(
                    &state_clone,
                    &ctx.authority_host,
                    ctx.port,
                    ctx.peer_addr,
                    ctx.started_at,
                    ctx.started_at_ms,
                    ctx.req_headers_snapshot,
                    sni,
                    rule_id,
                    mode,
                );
                return;
            }

            let passthrough_reason = decision.passthrough_reason().unwrap_or("non_tls_stream");
            let (connect_throttle_rule_id, connect_throttle) = match state_clone
                .rules
                .evaluate_connect_throttle_rule(&ctx.authority_host, sni.as_deref(), ctx.port)
            {
                Some((rid, prof)) => (Some(rid), prof),
                None => (None, state_clone.throttle_profile()),
            };
            if let Some(reason) = throttle::check_drop(&connect_throttle) {
                record_connect_failure(
                    &state_clone,
                    &ctx.authority_host,
                    ctx.port,
                    ctx.peer_addr,
                    ctx.started_at,
                    ctx.started_at_ms,
                    ctx.req_headers_snapshot,
                    sni,
                    StatusCode::SERVICE_UNAVAILABLE.as_u16(),
                    reason.message().to_string(),
                );
                return;
            }
            let delay_ms = throttle::compute_delay_ms(&connect_throttle);
            if delay_ms > 0 {
                tokio::time::sleep(Duration::from_millis(delay_ms)).await;
            }

            let spoof_ip = connect_dns_spoof.as_ref().map(|(_, ip)| *ip);
            if let Some(ip) = spoof_ip
                && is_self_loop(&ip.to_string(), ctx.port, &state_clone)
            {
                record_connect_failure(
                    &state_clone,
                    &ctx.authority_host,
                    ctx.port,
                    ctx.peer_addr,
                    ctx.started_at,
                    ctx.started_at_ms,
                    ctx.req_headers_snapshot,
                    sni,
                    StatusCode::LOOP_DETECTED.as_u16(),
                    "508 Loop Detected: dns_spoof target self-loop guard triggered".to_string(),
                );
                return;
            }
            let dial_started = Instant::now();
            let upstream = match connect_upstream_tcp_or_tunnel(
                &ctx.authority_host,
                ctx.port,
                spoof_ip,
                &state_clone,
            )
            .await
            {
                Ok(stream) => {
                    if connect_throttle_rule_id.is_some() {
                        ThrottledIo::new(stream, &connect_throttle)
                    } else {
                        ThrottledIo::new_live_with_notify(
                            stream,
                            Arc::clone(&state_clone.throttle),
                            Arc::clone(&state_clone.throttle_notify),
                        )
                    }
                }
                Err((status, msg)) => {
                    record_connect_failure(
                        &state_clone,
                        &ctx.authority_host,
                        ctx.port,
                        ctx.peer_addr,
                        ctx.started_at,
                        ctx.started_at_ms,
                        ctx.req_headers_snapshot,
                        sni,
                        status.as_u16(),
                        msg,
                    );
                    return;
                }
            };
            let dns_connect_ms =
                u64::try_from(dial_started.elapsed().as_millis()).unwrap_or(u64::MAX);
            run_blind_tunnel(
                client_io,
                peek_buf,
                peek_err,
                proceed_bidi,
                upstream,
                ctx,
                dns_connect_ms,
                sni,
                passthrough_reason,
                connect_dns_spoof,
                connect_throttle_rule_id.filter(|_| connect_throttle.enabled),
                state_clone,
                conn_shutdown,
            )
            .await;
        }
    });

    let mut resp = Response::new(ProxyBody::empty());
    *resp.status_mut() = StatusCode::OK;
    Ok(resp)
}

#[allow(clippy::too_many_arguments)]
fn handle_connect_fast_block(
    state: &ProxyRuntimeState,
    authority_host: &str,
    port: u16,
    peer_addr: SocketAddr,
    started_at: Instant,
    started_at_ms: u64,
    req_headers_snapshot: Vec<(String, String)>,
    rule_id: String,
    mode: BlockMode,
) -> Result<Response<ProxyBody>, DropConnectionError> {
    record_connect_blocked_flow(
        state,
        authority_host,
        port,
        peer_addr,
        started_at,
        started_at_ms,
        req_headers_snapshot,
        None,
        rule_id.clone(),
        mode,
    );
    match allow_block::build_blocked_response(mode, &rule_id, false) {
        Some(parts) => Ok(parts.response),
        None => Err(DropConnectionError),
    }
}

#[allow(clippy::too_many_arguments)]
fn record_connect_blocked_flow(
    state: &ProxyRuntimeState,
    authority_host: &str,
    port: u16,
    peer_addr: SocketAddr,
    started_at: Instant,
    started_at_ms: u64,
    req_headers_snapshot: Vec<(String, String)>,
    sni: Option<String>,
    rule_id: String,
    mode: BlockMode,
) {
    if state.capture_paused.load(Ordering::Relaxed) {
        return;
    }
    let flow_id = state.store.create_flow(NewFlowInput {
        kind: FlowKind::ConnectTunnel,
        method: "CONNECT".to_string(),
        scheme: "https".to_string(),
        host: authority_host.to_string(),
        port,
        path: String::new(),
        client_addr: peer_addr.to_string(),
        started_at_ms,
        request_headers: req_headers_snapshot,
        request_content_encoding: None,
    });
    if let Some(sni_host) = sni {
        state.store.set_sni(flow_id, sni_host);
    }
    state.store.set_flow_rule_match(
        flow_id,
        Some(rule_id.clone()),
        Some("block".to_string()),
        None,
    );
    let (status_code, err_msg, failed) = match mode {
        BlockMode::DropConnection => (
            None,
            Some(format!("blocked: connection dropped by rule '{rule_id}'")),
            true,
        ),
        BlockMode::Status403 => (Some(StatusCode::FORBIDDEN.as_u16()), None, false),
        BlockMode::Status404 => (Some(StatusCode::NOT_FOUND.as_u16()), None, false),
    };
    let elapsed_ms = u64::try_from(started_at.elapsed().as_millis()).unwrap_or(0);
    if let Some(summary) = state.store.complete_flow(
        flow_id,
        status_code,
        elapsed_ms,
        FlowTiming {
            dns_connect_ms: None,
            ttfb_ms: Some(elapsed_ms),
            transfer_ms: Some(0),
            total_ms: Some(elapsed_ms),
        },
        err_msg,
        failed,
    ) {
        let _ = state.event_tx.send(summary);
    }
}

async fn peek_initial_client_bytes<S: AsyncRead + Unpin>(
    client_io: &mut S,
) -> (Vec<u8>, Option<String>, bool) {
    let mut peek_buf: Vec<u8> = Vec::with_capacity(1024);
    let mut chunk_tmp = [0u8; 4096];
    let peek_deadline = tokio::time::Instant::now() + SNI_FIRST_CHUNK_TIMEOUT;
    let mut proceed_bidi = true;
    let mut peek_err = None;

    loop {
        let remaining = peek_deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() || peek_buf.len() >= SNI_PEEK_BUF_SIZE {
            break;
        }
        let max_read = (SNI_PEEK_BUF_SIZE - peek_buf.len()).min(chunk_tmp.len());
        match tokio::time::timeout(remaining, client_io.read(&mut chunk_tmp[..max_read])).await {
            Ok(Ok(0)) => {
                if peek_buf.is_empty() {
                    proceed_bidi = false;
                }
                break;
            }
            Ok(Ok(n)) => {
                peek_buf.extend_from_slice(&chunk_tmp[..n]);
                if peek_buf[0] != 0x16 {
                    break;
                }
                if peek_buf.len() >= 5 {
                    let rec_len = usize::from(u16::from_be_bytes([peek_buf[3], peek_buf[4]]));
                    let target_len = 5usize.saturating_add(rec_len).min(SNI_PEEK_BUF_SIZE);
                    if peek_buf.len() >= target_len {
                        break;
                    }
                }
            }
            Ok(Err(err)) => {
                peek_err = Some(err.to_string());
                proceed_bidi = false;
                break;
            }
            Err(_) => {
                // Server-speaks-first protocol or slow client: proceed immediately to splice.
                break;
            }
        }
    }

    (peek_buf, peek_err, proceed_bidi)
}

#[allow(clippy::too_many_arguments)]
async fn run_blind_tunnel<S: AsyncRead + AsyncWrite + Unpin, U: AsyncRead + AsyncWrite + Unpin>(
    mut client_io: S,
    peek_buf: Vec<u8>,
    mut tunnel_err: Option<String>,
    mut proceed_bidi: bool,
    mut upstream: U,
    ctx: ConnectTunnelCtx,
    dns_connect_ms: u64,
    sni: Option<String>,
    passthrough_reason: &'static str,
    connect_dns_spoof: Option<(String, IpAddr)>,
    connect_throttle_rule_id: Option<String>,
    state: Arc<ProxyRuntimeState>,
    mut conn_shutdown: watch::Receiver<bool>,
) {
    let ttfb_at = Instant::now();
    let capture_paused = state.capture_paused.load(Ordering::Relaxed);
    let flow_id = if capture_paused {
        None
    } else {
        let id = state.store.create_flow(NewFlowInput {
            kind: FlowKind::ConnectTunnel,
            method: "CONNECT".to_string(),
            scheme: "https".to_string(),
            host: ctx.authority_host.clone(),
            port: ctx.port,
            path: String::new(),
            client_addr: ctx.peer_addr.to_string(),
            started_at_ms: ctx.started_at_ms,
            request_headers: ctx.req_headers_snapshot,
            request_content_encoding: None,
        });
        state.store.set_response_head(
            id,
            StatusCode::OK.as_u16(),
            Vec::new(),
            None,
            None,
            Some(dns_connect_ms),
            Some(dns_connect_ms),
        );
        if let Some(sni_host) = sni {
            state.store.set_sni(id, sni_host);
        }
        state
            .store
            .set_flow_tls_meta(id, None, false, Some(passthrough_reason.to_string()));
        if ctx.client_pid.is_some() {
            state.store.set_flow_client_pid(id, ctx.client_pid);
        }
        if let Some((rule_id, spoof_ip)) = connect_dns_spoof {
            state.store.set_flow_rule_match(
                id,
                Some(rule_id),
                Some("dns_spoof".to_string()),
                Some(dns_spoof::format_spoof_upstream_url(
                    "https", spoof_ip, ctx.port, "",
                )),
            );
        } else if let Some(rule_id) = connect_throttle_rule_id {
            state
                .store
                .set_flow_rule_match(id, Some(rule_id), Some("throttle".to_string()), None);
        }
        Some(id)
    };

    let mut client_to_server = 0u64;
    let mut server_to_client = 0u64;

    if !peek_buf.is_empty() {
        if let Err(err) = upstream.write_all(&peek_buf).await {
            tunnel_err = Some(err.to_string());
            proceed_bidi = false;
        } else {
            client_to_server = client_to_server.saturating_add(peek_buf.len() as u64);
        }
    }
    drop(peek_buf);

    if proceed_bidi {
        tokio::select! {
            res = copy_bidirectional(&mut client_io, &mut upstream) => {
                match res {
                    Ok((c2s, s2c)) => {
                        client_to_server = client_to_server.saturating_add(c2s);
                        server_to_client = server_to_client.saturating_add(s2c);
                    }
                    Err(err) => {
                        if client_to_server == 0 && server_to_client == 0 {
                            tunnel_err = Some(err.to_string());
                        }
                    }
                }
            }
            () = wait_for_shutdown(&mut conn_shutdown) => {
                let _ = client_io.shutdown().await;
                let _ = upstream.shutdown().await;
                tunnel_err = Some("tunnel closed: listener shut down".to_string());
            }
        }
    }

    if let Some(id) = flow_id {
        if let Some(pid) = ctx.client_pid
            && state.app_radar_enabled.load(Ordering::Relaxed)
        {
            state
                .app_radar
                .record_flow_bytes(pid, client_to_server, server_to_client);
        }
        state
            .store
            .set_tunnel_bytes(id, client_to_server, server_to_client);
        let total_ms = u64::try_from(ctx.started_at.elapsed().as_millis()).unwrap_or(u64::MAX);
        let transfer_ms = u64::try_from(ttfb_at.elapsed().as_millis()).unwrap_or(u64::MAX);
        let failed = tunnel_err.is_some();
        if let Some(summary) = state.store.complete_flow(
            id,
            Some(StatusCode::OK.as_u16()),
            total_ms,
            FlowTiming {
                dns_connect_ms: Some(dns_connect_ms),
                ttfb_ms: Some(dns_connect_ms),
                transfer_ms: Some(transfer_ms),
                total_ms: Some(total_ms),
            },
            tunnel_err,
            failed,
        ) {
            let _ = state.event_tx.send(summary);
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_mitm_tunnel<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    client_io: S,
    peek_buf: Vec<u8>,
    ctx: ConnectTunnelCtx,
    effective_host: String,
    sni: Option<String>,
    client_offers_h2: bool,
    connect_dns_spoof_ip: Option<IpAddr>,
    state: Arc<ProxyRuntimeState>,
    mut conn_shutdown: watch::Receiver<bool>,
) {
    // 1. Offline-capable Lazy MITM:
    //    If ANY enabled traffic rule (MapLocal / MapRemote / Block / Allow) could match this host,
    //    skip eager upstream TLS probing and accept downstream TLS immediately!
    //    Otherwise probe upstream TLS to match ALPN & prime the upstream pool — and if the probe
    //    fails (e.g. offline domain), STILL fall back cleanly to lazy per-request dialing instead
    //    of failing before accepting downstream TLS.
    let has_traffic_rules = state.throttle.load().enabled
        || state
            .rules
            .has_traffic_rule_for_host(&effective_host, ctx.port)
        || (!ctx.authority_host.eq_ignore_ascii_case(&effective_host)
            && state
                .rules
                .has_traffic_rule_for_host(&ctx.authority_host, ctx.port));

    let offer_downstream_h2 = if has_traffic_rules {
        client_offers_h2
    } else if let Ok(upstream_tls) = dial_upstream_tls(
        &ctx.authority_host,
        &effective_host,
        ctx.port,
        client_offers_h2,
        connect_dns_spoof_ip,
        &state,
    )
    .await
    {
        let upstream_is_h2 =
            client_offers_h2 && upstream_tls.get_ref().1.alpn_protocol() == Some(b"h2".as_slice());

        let active_proxy = resolve_effective_upstream_proxy(&state, connect_dns_spoof_ip);
        let pool_key = PoolKey::new(
            true,
            &ctx.authority_host,
            &effective_host,
            ctx.port,
            connect_dns_spoof_ip,
            active_proxy.as_deref(),
        );
        if upstream_is_h2 {
            if let Ok((sender, conn)) = client_h2::Builder::new(TokioExecutor::new())
                .handshake(TokioIo::new(upstream_tls))
                .await
            {
                tokio::spawn(async move {
                    let _ = conn.await;
                });
                state.upstream_pool.put_h2(pool_key, sender);
            }
        } else {
            let wire_q = new_wire_header_queue();
            let sniffed = WireHeaderSniffer::new(
                upstream_tls,
                SniffMode::UpstreamResponses,
                Arc::clone(&wire_q),
            );
            if let Ok((sender, conn)) = client_h1::Builder::new()
                .preserve_header_case(true)
                .title_case_headers(false)
                .handshake(TokioIo::new(sniffed))
                .await
            {
                tokio::spawn(async move {
                    let _ = conn.with_upgrades().await;
                });
                state.upstream_pool.put_h1(pool_key, sender, wire_q);
            }
        }
        upstream_is_h2
    } else {
        // Offline / unreachable upstream during pre-probe: accept downstream TLS lazily!
        client_offers_h2
    };

    // 2. Fetch or mint cached leaf bundle + pre-built ServerConfig (covering both SNI & authority SANs).
    let extra_san = if !ctx.authority_host.eq_ignore_ascii_case(&effective_host) {
        Some(ctx.authority_host.as_str())
    } else {
        None
    };
    let leaf_bundle = match state
        .ca
        .get_or_mint_leaf_bundle(&effective_host, extra_san)
        .await
    {
        Ok(bundle) => bundle,
        Err(err) => {
            record_connect_failure(
                &state,
                &effective_host,
                ctx.port,
                ctx.peer_addr,
                ctx.started_at,
                ctx.started_at_ms,
                ctx.req_headers_snapshot,
                sni,
                StatusCode::INTERNAL_SERVER_ERROR.as_u16(),
                format!("leaf cert minting failed: {err}"),
            );
            return;
        }
    };

    let server_cfg = if offer_downstream_h2 {
        Arc::clone(&leaf_bundle.server_config_h2)
    } else {
        Arc::clone(&leaf_bundle.server_config_h1)
    };

    // 3. Accept downstream TLS over PrefixedIo(peek_buf, client_io).
    let prefixed = PrefixedIo::new(peek_buf, client_io);
    let acceptor = TlsAcceptor::from(server_cfg);
    let downstream_tls = match acceptor.accept(prefixed).await {
        Ok(tls) => tls,
        Err(err) => {
            if is_unknown_ca_tls_error(&err) {
                state.record_unknown_ca_host(&effective_host);
            }
            record_connect_failure(
                &state,
                &effective_host,
                ctx.port,
                ctx.peer_addr,
                ctx.started_at,
                ctx.started_at_ms,
                ctx.req_headers_snapshot,
                sni,
                StatusCode::OK.as_u16(),
                format!("downstream TLS handshake failed: {err}"),
            );
            return;
        }
    };

    let downstream_is_h2 = downstream_tls.get_ref().1.alpn_protocol() == Some(b"h2".as_slice());

    let origin = Arc::new(MitmOrigin {
        dial_host: ctx.authority_host,
        effective_host,
        sni,
        port: ctx.port,
        client_offers_h2,
        downstream_is_h2,
        client_pid: ctx.client_pid,
    });

    let peer_addr = ctx.peer_addr;

    // 4. Serve decrypted HTTP/2 or HTTP/1.1 traffic on downstream_tls.
    if downstream_is_h2 {
        let io = TokioIo::new(downstream_tls);
        let req_shutdown = conn_shutdown.clone();
        let service = service_fn(move |req| {
            let st = Arc::clone(&state);
            let orig = Arc::clone(&origin);
            let shutdown = req_shutdown.clone();
            async move { handle_mitm_request(req, peer_addr, orig, st, None, shutdown).await }
        });
        let conn = server_h2::Builder::new(TokioExecutor::new()).serve_connection(io, service);
        tokio::pin!(conn);
        tokio::select! {
            _ = &mut conn => {}
            () = wait_for_shutdown(&mut conn_shutdown) => {
                conn.as_mut().graceful_shutdown();
                let _ = tokio::time::timeout(Duration::from_millis(100), conn).await;
            }
        }
    } else {
        let req_wire_queue = new_wire_header_queue();
        let sniffed_down = WireHeaderSniffer::new(
            downstream_tls,
            SniffMode::ClientRequests,
            Arc::clone(&req_wire_queue),
        );
        let io = TokioIo::new(sniffed_down);
        let req_shutdown = conn_shutdown.clone();
        let service = service_fn(move |req| {
            let st = Arc::clone(&state);
            let orig = Arc::clone(&origin);
            let wire_q = Arc::clone(&req_wire_queue);
            let shutdown = req_shutdown.clone();
            async move {
                let wire_hdrs = pop_wire_headers(&wire_q);
                handle_mitm_request(req, peer_addr, orig, st, wire_hdrs, shutdown).await
            }
        });
        let conn = server_h1::Builder::new()
            .preserve_header_case(true)
            .title_case_headers(false)
            .serve_connection(io, service)
            .with_upgrades();
        tokio::pin!(conn);
        tokio::select! {
            _ = &mut conn => {}
            () = wait_for_shutdown(&mut conn_shutdown) => {
                conn.as_mut().graceful_shutdown();
                let _ = tokio::time::timeout(Duration::from_millis(100), conn).await;
            }
        }
    }
}

async fn handle_mitm_request(
    req: Request<Incoming>,
    peer_addr: SocketAddr,
    origin: Arc<MitmOrigin>,
    state: Arc<ProxyRuntimeState>,
    wire_req_headers: Option<Vec<(String, String)>>,
    conn_shutdown: watch::Receiver<bool>,
) -> Result<Response<ProxyBody>, DropConnectionError> {
    let started_at = Instant::now();
    let started_at_ms = now_unix_ms();

    let origin_path = req
        .uri()
        .path_and_query()
        .map_or_else(|| "/".to_string(), |pq| pq.as_str().to_string());
    let http_version_str = if origin.downstream_is_h2 {
        "HTTP/2"
    } else {
        "HTTP/1.1"
    };

    let capture_paused = state.capture_paused.load(Ordering::Relaxed);
    let hop_count = count_netpane_hops(req.headers());
    let mut req_headers_snapshot =
        strip_proxy_auth_snapshot(wire_req_headers.unwrap_or_else(|| collect_headers(req.headers())));
    if req.version() == Version::HTTP_2
        && !req.headers().contains_key(header::HOST)
        && let Some(auth) = req.uri().authority()
    {
        req_headers_snapshot.insert(0, ("host".to_string(), auth.as_str().to_string()));
    }
    let req_content_encoding = header_value_string(req.headers(), header::CONTENT_ENCODING);

    let authority_header = req
        .uri()
        .authority()
        .map(|a| a.as_str().to_string())
        .or_else(|| header_value_string(req.headers(), header::HOST))
        .unwrap_or_else(|| format_host_header(&origin.effective_host, origin.port, "https"));
    let (display_host, display_port) = parse_host_port(&authority_header, origin.port)
        .unwrap_or_else(|| (origin.effective_host.clone(), origin.port));

    if hop_count >= 2 {
        if !capture_paused {
            let flow_id = state.store.create_flow(NewFlowInput {
                kind: FlowKind::Http,
                method: req.method().as_str().to_string(),
                scheme: "https".to_string(),
                host: display_host,
                port: display_port,
                path: origin_path,
                client_addr: peer_addr.to_string(),
                started_at_ms,
                request_headers: req_headers_snapshot,
                request_content_encoding: req_content_encoding,
            });
            if let Some(sni) = &origin.sni {
                state.store.set_sni(flow_id, sni.clone());
            }
            state
                .store
                .set_flow_tls_meta(flow_id, Some(http_version_str.to_string()), true, None);
            record_loop_detected_existing_flow(&state, Some(flow_id), started_at);
        }
        return Ok(text_response_versioned(
            StatusCode::LOOP_DETECTED,
            "508 Loop Detected: proxy self-loop guard triggered",
            origin.downstream_is_h2,
        ));
    }

    let flow_id = if capture_paused {
        None
    } else {
        let id = state.store.create_flow(NewFlowInput {
            kind: FlowKind::Http,
            method: req.method().as_str().to_string(),
            scheme: "https".to_string(),
            host: display_host.clone(),
            port: display_port,
            path: origin_path.clone(),
            client_addr: peer_addr.to_string(),
            started_at_ms,
            request_headers: req_headers_snapshot.clone(),
            request_content_encoding: req_content_encoding.clone(),
        });
        if let Some(sni) = &origin.sni {
            state.store.set_sni(id, sni.clone());
        }
        state
            .store
            .set_flow_tls_meta(id, Some(http_version_str.to_string()), true, None);
        if origin.client_pid.is_some() {
            state.store.set_flow_client_pid(id, origin.client_pid);
        }
        Some(id)
    };

    let eval_url = format_eval_url("https", &display_host, display_port, &origin_path);

    dispatch_with_traffic_rules(
        req,
        TrafficEvalContext {
            flow_id,
            started_at,
            eval_url,
            original_scheme: "https".to_string(),
            original_dial_host: origin.dial_host.clone(),
            original_sni_host: origin.effective_host.clone(),
            original_port: origin.port,
            original_path_and_query: origin_path,
            original_authority: authority_header,
            req_headers_snapshot,
            req_content_encoding,
            offer_h2: origin.client_offers_h2,
            downstream_is_h2: origin.downstream_is_h2,
            hop_count,
            conn_shutdown,
        },
        state,
    )
    .await
}

async fn dispatch_with_traffic_rules(
    mut req: Request<Incoming>,
    mut ctx: TrafficEvalContext,
    state: Arc<ProxyRuntimeState>,
) -> Result<Response<ProxyBody>, DropConnectionError> {
    let is_ws_upgrade = !ctx.downstream_is_h2 && ws_sse::is_websocket_upgrade(req.headers());
    let downstream_on_upgrade = if is_ws_upgrade {
        Some(hyper::upgrade::on(&mut req))
    } else {
        None
    };

    let bp_match = if state.breakpoints.is_enabled() && !is_ws_upgrade {
        state
            .rules
            .evaluate_breakpoint_rules(req.method().as_str(), &ctx.eval_url)
    } else {
        BreakpointMatchResult::unmatched()
    };

    let req_exceeds_bp_limit = declared_content_length(req.headers())
        .is_some_and(|len| len > MAX_BREAKPOINT_BODY_BYTES as u64);
    let (mut req, mut request_body_already_recorded, mut buffered_req_body) = if bp_match.matched
        && bp_match.intercept_request
        && state.breakpoints.can_pause()
        && !req_exceeds_bp_limit
        && let Some(bp_rule_id) = bp_match.rule_id.as_deref()
    {
        match intercept_request_mid_flight(req, &mut ctx, bp_rule_id, &state).await {
            RequestBreakpointOutcome::Continue {
                req,
                body_already_recorded,
                buffered_body,
            } => (req, body_already_recorded, buffered_body),
            RequestBreakpointOutcome::Respond(resp) => return Ok(resp),
            RequestBreakpointOutcome::DropConnection => return Err(DropConnectionError),
        }
    } else {
        let (parts, body) = req.into_parts();
        (
            Request::from_parts(parts, ProxyReqBody::incoming(body)),
            false,
            None,
        )
    };

    let matching_scripts = if !is_ws_upgrade {
        state
            .rules
            .evaluate_script_rules(req.method().as_str(), &ctx.eval_url)
    } else {
        Vec::new()
    };
    let req_scripts: Vec<ScriptRuleMatch> = matching_scripts
        .iter()
        .filter(|s| s.intercept_request)
        .cloned()
        .collect();
    let res_scripts: Vec<ScriptRuleMatch> = matching_scripts
        .into_iter()
        .filter(|s| s.intercept_response)
        .collect();

    let mut matched_script_req_rule_id: Option<String> = None;
    if !req_scripts.is_empty() {
        match run_request_scripts_mid_flight(
            req,
            &mut ctx,
            &req_scripts,
            request_body_already_recorded,
            buffered_req_body,
            &state,
        )
        .await
        {
            RequestScriptStepOutcome::Continue {
                req: updated_req,
                body_already_recorded,
                buffered_body,
                script_rule_id,
            } => {
                req = updated_req;
                request_body_already_recorded = body_already_recorded;
                buffered_req_body = buffered_body;
                matched_script_req_rule_id = script_rule_id;
            }
            RequestScriptStepOutcome::Respond(resp) => return Ok(resp),
        }
    }

    let req_body_utf8_for_res_script = buffered_req_body
        .as_ref()
        .and_then(|(b, _)| std::str::from_utf8(b).ok().map(ToString::to_string))
        .unwrap_or_default();

    let response_script_ctx = if !res_scripts.is_empty() {
        Some(ResponseScriptCtx {
            scripts: res_scripts,
            req_method: req.method().as_str().to_string(),
            req_url: ctx.eval_url.clone(),
            req_headers: ctx.req_headers_snapshot.clone(),
            req_body_utf8: req_body_utf8_for_res_script,
            preserve_existing_rule_match: false,
        })
    } else {
        None
    };

    let response_bp_ctx = if bp_match.matched
        && bp_match.intercept_response
        && state.breakpoints.is_enabled()
        && let Some(bp_rule_id) = bp_match.rule_id
    {
        Some(ResponseBreakpointCtx {
            rule_id: bp_rule_id,
            method: req.method().as_str().to_string(),
            url: ctx.eval_url.clone(),
            request_headers: ctx.req_headers_snapshot.clone(),
            request_body: buffered_req_body,
            request_content_encoding: ctx.req_content_encoding.clone(),
            preserve_existing_rule_match: false,
        })
    } else {
        None
    };

    let decision = match state
        .rules
        .evaluate_traffic_rules(req.method().as_str(), &ctx.eval_url)
    {
        Ok(d) => d,
        Err(err_msg) => {
            let (_parts, req_body) = req.into_parts();
            if !request_body_already_recorded {
                drain_request_body_to_store(req_body, &state.store, ctx.flow_id).await;
            }
            let outcome = map_local::forbidden_traversal_outcome(&err_msg, ctx.downstream_is_h2);
            finish_synthetic_flow(
                &state,
                ctx.flow_id,
                ctx.started_at,
                None,
                Some("map_local".to_string()),
                None,
                outcome.status_code,
                outcome.response_headers,
                outcome.content_type,
                &outcome.body_bytes,
                outcome.error,
            );
            return Ok(outcome.response);
        }
    };

    match decision {
        TrafficDecision::Blocked { rule_id, mode } => {
            match allow_block::build_blocked_response(mode, &rule_id, ctx.downstream_is_h2) {
                None => {
                    if let Some(id) = ctx.flow_id {
                        state.store.set_flow_rule_match(
                            id,
                            Some(rule_id.clone()),
                            Some("block".to_string()),
                            None,
                        );
                        let elapsed_ms =
                            u64::try_from(ctx.started_at.elapsed().as_millis()).unwrap_or(0);
                        if let Some(summary) = state.store.complete_flow(
                            id,
                            None,
                            elapsed_ms,
                            FlowTiming {
                                dns_connect_ms: None,
                                ttfb_ms: Some(elapsed_ms),
                                transfer_ms: Some(0),
                                total_ms: Some(elapsed_ms),
                            },
                            Some(format!("blocked: connection dropped by rule '{rule_id}'")),
                            true,
                        ) {
                            let _ = state.event_tx.send(summary);
                        }
                    }
                    Err(DropConnectionError)
                }
                Some(blocked) => {
                    let (_parts, req_body) = req.into_parts();
                    if !request_body_already_recorded {
                        drain_request_body_to_store(req_body, &state.store, ctx.flow_id).await;
                    }
                    finish_synthetic_flow(
                        &state,
                        ctx.flow_id,
                        ctx.started_at,
                        Some(rule_id),
                        Some("block".to_string()),
                        None,
                        blocked.status.as_u16(),
                        blocked.response_headers,
                        Some("text/plain; charset=utf-8".to_string()),
                        &blocked.body_bytes,
                        None,
                    );
                    Ok(blocked.response)
                }
            }
        }
        TrafficDecision::MapResponse {
            rule_id,
            status_code,
            headers,
            body,
        } => {
            let is_head = req.method() == Method::HEAD;
            let (_parts, req_body) = req.into_parts();
            if !request_body_already_recorded {
                drain_request_body_to_store(req_body, &state.store, ctx.flow_id).await;
            }
            let outcome = map_local::execute_map_response(
                status_code,
                &headers,
                &body,
                is_head,
                ctx.downstream_is_h2,
            );

            if let Some(mut resp_bp) = response_bp_ctx
                && state.breakpoints.can_pause()
                && outcome.body_bytes.len() <= MAX_BREAKPOINT_BODY_BYTES
            {
                if let Some(id) = ctx.flow_id {
                    state.store.set_flow_rule_match(
                        id,
                        Some(rule_id),
                        Some("map_response".to_string()),
                        outcome.effective_upstream_url,
                    );
                }
                resp_bp.preserve_existing_rule_match = true;
                let ttfb_at = Instant::now();
                let elapsed_ms = u64::try_from(ctx.started_at.elapsed().as_millis()).unwrap_or(0);
                let (res_parts, _body) = outcome.response.into_parts();
                return intercept_response_mid_flight(
                    res_parts,
                    outcome.response_headers,
                    outcome.body_bytes.clone(),
                    outcome.body_bytes.len() as u64,
                    false,
                    ctx.flow_id,
                    ctx.started_at,
                    ttfb_at,
                    0,
                    elapsed_ms,
                    ctx.downstream_is_h2,
                    resp_bp,
                    &state,
                )
                .await;
            }

            finish_synthetic_flow(
                &state,
                ctx.flow_id,
                ctx.started_at,
                Some(rule_id),
                Some("map_response".to_string()),
                outcome.effective_upstream_url,
                outcome.status_code,
                outcome.response_headers,
                outcome.content_type,
                &outcome.body_bytes,
                outcome.error,
            );
            Ok(outcome.response)
        }
        TrafficDecision::MapLocal {
            rule_id,
            local_path,
            status_code,
            headers,
            relative_subpath,
        } => {
            let is_head = req.method() == Method::HEAD;
            let (_parts, req_body) = req.into_parts();
            if !request_body_already_recorded {
                drain_request_body_to_store(req_body, &state.store, ctx.flow_id).await;
            }
            let outcome = map_local::execute_map_local(
                &local_path,
                status_code,
                &headers,
                relative_subpath.as_deref(),
                is_head,
                ctx.downstream_is_h2,
            )
            .await;

            if let Some(mut resp_bp) = response_bp_ctx
                && state.breakpoints.can_pause()
                && outcome.body_bytes.len() <= MAX_BREAKPOINT_BODY_BYTES
            {
                if let Some(id) = ctx.flow_id {
                    state.store.set_flow_rule_match(
                        id,
                        Some(rule_id),
                        Some("map_local".to_string()),
                        outcome.effective_upstream_url,
                    );
                }
                resp_bp.preserve_existing_rule_match = true;
                let ttfb_at = Instant::now();
                let elapsed_ms = u64::try_from(ctx.started_at.elapsed().as_millis()).unwrap_or(0);
                let (res_parts, _body) = outcome.response.into_parts();
                return intercept_response_mid_flight(
                    res_parts,
                    outcome.response_headers,
                    outcome.body_bytes.clone(),
                    outcome.body_bytes.len() as u64,
                    false,
                    ctx.flow_id,
                    ctx.started_at,
                    ttfb_at,
                    0,
                    elapsed_ms,
                    ctx.downstream_is_h2,
                    resp_bp,
                    &state,
                )
                .await;
            }

            finish_synthetic_flow(
                &state,
                ctx.flow_id,
                ctx.started_at,
                Some(rule_id),
                Some("map_local".to_string()),
                outcome.effective_upstream_url,
                outcome.status_code,
                outcome.response_headers,
                outcome.content_type,
                &outcome.body_bytes,
                outcome.error,
            );
            Ok(outcome.response)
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
            let target = match map_remote::MapRemoteTarget::from_decision(
                rule_id,
                scheme,
                host,
                port,
                path_and_query,
                preserve_original_host_header,
                dns_spoof_ip,
            ) {
                Ok(t) => t,
                Err(err_msg) => {
                    record_gateway_error(&state, ctx.flow_id, ctx.started_at, &err_msg);
                    return Ok(text_response_versioned(
                        StatusCode::BAD_GATEWAY,
                        &format!("502 Bad Gateway: {err_msg}"),
                        ctx.downstream_is_h2,
                    ));
                }
            };

            if let Some(id) = ctx.flow_id {
                state.store.set_flow_rule_match(
                    id,
                    Some(target.rule_id.clone()),
                    Some("map_remote".to_string()),
                    Some(target.effective_upstream_url.clone()),
                );
            }

            let spoof_loop = target
                .dns_spoof_ip
                .is_some_and(|ip| is_self_loop(&ip.to_string(), target.port, &state));
            if is_self_loop(&target.host, target.port, &state) || spoof_loop {
                record_loop_detected_existing_flow(&state, ctx.flow_id, ctx.started_at);
                return Ok(text_response_versioned(
                    StatusCode::LOOP_DETECTED,
                    "508 Loop Detected: map_remote self-loop guard triggered",
                    ctx.downstream_is_h2,
                ));
            }

            let host_header_override = if target.preserve_original_host_header {
                None
            } else {
                Some(map_remote::format_authority(
                    &target.host,
                    target.port,
                    &target.scheme,
                ))
            };
            let (throttle_rule_id, effective_throttle) = match state
                .rules
                .evaluate_throttle_rule(req.method().as_str(), &ctx.eval_url)
            {
                Some((rid, prof)) => (Some(rid), prof),
                None => (None, state.throttle_profile()),
            };
            let offer_h2 = ctx.offer_h2 && !is_ws_upgrade && target.scheme == "https";
            let response_bp_ctx = response_bp_ctx.map(|mut bp| {
                bp.preserve_existing_rule_match = true;
                bp
            });
            let response_script_ctx = response_script_ctx.map(|mut sc| {
                sc.preserve_existing_rule_match = true;
                sc
            });

            forward_to_upstream(
                req,
                ctx.flow_id,
                ctx.started_at,
                UpstreamDispatchSpec {
                    target_scheme: target.scheme,
                    dial_host: target.host.clone(),
                    sni_host: target.host,
                    target_port: target.port,
                    target_path_and_query: target.path_and_query,
                    host_header_override,
                    original_authority: ctx.original_authority,
                    dns_spoof_ip: target.dns_spoof_ip,
                    offer_h2,
                    downstream_is_h2: ctx.downstream_is_h2,
                    hop_count: ctx.hop_count,
                    request_body_already_recorded,
                    response_bp_ctx,
                    response_script_ctx,
                    is_ws_upgrade,
                    downstream_on_upgrade,
                    effective_throttle,
                    throttle_rule_id,
                    preserve_existing_rule_match: true,
                    conn_shutdown: ctx.conn_shutdown,
                },
                state,
            )
            .await
        }
        TrafficDecision::Pass {
            allow_rule_id,
            dns_spoof_rule_id,
            dns_spoof_ip,
        } => {
            let parsed_spoof_ip = match dns_spoof_ip {
                Some(raw) => match dns_spoof::parse_spoof_ip(&raw) {
                    Ok(ip) => Some(ip),
                    Err(err_msg) => {
                        record_gateway_error(&state, ctx.flow_id, ctx.started_at, &err_msg);
                        return Ok(text_response_versioned(
                            StatusCode::BAD_GATEWAY,
                            &format!("502 Bad Gateway: {err_msg}"),
                            ctx.downstream_is_h2,
                        ));
                    }
                },
                None => None,
            };

            let (throttle_rule_id, effective_throttle) = match state
                .rules
                .evaluate_throttle_rule(req.method().as_str(), &ctx.eval_url)
            {
                Some((rid, prof)) => (Some(rid), prof),
                None => (None, state.throttle_profile()),
            };

            let mut preserve_existing = false;
            let spoof_eff_url = parsed_spoof_ip.map(|ip| {
                dns_spoof::format_spoof_upstream_url(
                    &ctx.original_scheme,
                    ip,
                    ctx.original_port,
                    &ctx.original_path_and_query,
                )
            });
            if let Some(ip) = parsed_spoof_ip
                && is_self_loop(&ip.to_string(), ctx.original_port, &state)
            {
                if let Some(id) = ctx.flow_id {
                    state.store.set_flow_rule_match(
                        id,
                        dns_spoof_rule_id,
                        Some("dns_spoof".to_string()),
                        spoof_eff_url,
                    );
                }
                record_loop_detected_existing_flow(&state, ctx.flow_id, ctx.started_at);
                return Ok(text_response_versioned(
                    StatusCode::LOOP_DETECTED,
                    "508 Loop Detected: dns_spoof self-loop guard triggered",
                    ctx.downstream_is_h2,
                ));
            }

            if let Some(ref tr_id) = throttle_rule_id
                && effective_throttle.enabled
                && !request_body_already_recorded
                && response_bp_ctx.is_none()
            {
                if let Some(id) = ctx.flow_id {
                    state.store.set_flow_rule_match(
                        id,
                        Some(tr_id.clone()),
                        Some("throttle".to_string()),
                        spoof_eff_url,
                    );
                    preserve_existing = true;
                }
            } else if parsed_spoof_ip.is_some() {
                if let Some(id) = ctx.flow_id {
                    state.store.set_flow_rule_match(
                        id,
                        dns_spoof_rule_id,
                        Some("dns_spoof".to_string()),
                        spoof_eff_url,
                    );
                    preserve_existing = true;
                }
            } else if let Some(ref script_rid) = matched_script_req_rule_id {
                if let Some(id) = ctx.flow_id {
                    state.store.set_flow_rule_match(
                        id,
                        Some(script_rid.clone()),
                        Some("script".to_string()),
                        None,
                    );
                    preserve_existing = true;
                }
            } else if let Some(allow_id) = allow_rule_id
                && !request_body_already_recorded
                && response_bp_ctx.is_none()
                && let Some(id) = ctx.flow_id
            {
                state.store.set_flow_rule_match(
                    id,
                    Some(allow_id),
                    Some("allow".to_string()),
                    None,
                );
            }

            let response_bp_ctx = response_bp_ctx.map(|mut bp| {
                bp.preserve_existing_rule_match = preserve_existing;
                bp
            });
            let response_script_ctx = response_script_ctx.map(|mut sc| {
                sc.preserve_existing_rule_match = preserve_existing;
                sc
            });

            forward_to_upstream(
                req,
                ctx.flow_id,
                ctx.started_at,
                UpstreamDispatchSpec {
                    target_scheme: ctx.original_scheme,
                    dial_host: ctx.original_dial_host,
                    sni_host: ctx.original_sni_host,
                    target_port: ctx.original_port,
                    target_path_and_query: ctx.original_path_and_query,
                    host_header_override: None,
                    original_authority: ctx.original_authority,
                    dns_spoof_ip: parsed_spoof_ip,
                    offer_h2: ctx.offer_h2 && !is_ws_upgrade,
                    downstream_is_h2: ctx.downstream_is_h2,
                    hop_count: ctx.hop_count,
                    request_body_already_recorded,
                    response_bp_ctx,
                    response_script_ctx,
                    is_ws_upgrade,
                    downstream_on_upgrade,
                    effective_throttle,
                    throttle_rule_id,
                    preserve_existing_rule_match: preserve_existing,
                    conn_shutdown: ctx.conn_shutdown,
                },
                state,
            )
            .await
        }
    }
}

async fn forward_to_upstream(
    req: Request<ProxyReqBody>,
    flow_id: Option<u64>,
    started_at: Instant,
    spec: UpstreamDispatchSpec,
    state: Arc<ProxyRuntimeState>,
) -> Result<Response<ProxyBody>, DropConnectionError> {
    if let Some(reason) = throttle::check_drop(&spec.effective_throttle) {
        let (_parts, req_body) = req.into_parts();
        if !spec.request_body_already_recorded && !spec.is_ws_upgrade {
            drain_request_body_to_store(req_body, &state.store, flow_id).await;
        }
        let drop_resp = throttle::build_throttled_drop_response(reason, spec.downstream_is_h2);
        if let Some(id) = flow_id {
            if !spec.preserve_existing_rule_match {
                state.store.set_flow_rule_match(
                    id,
                    spec.throttle_rule_id.clone(),
                    Some("throttle".to_string()),
                    None,
                );
            }
            let elapsed_ms = u64::try_from(started_at.elapsed().as_millis()).unwrap_or(0);
            state.store.set_response_head(
                id,
                drop_resp.status.as_u16(),
                drop_resp.response_headers,
                Some("text/plain; charset=utf-8".to_string()),
                None,
                Some(0),
                Some(elapsed_ms),
            );
            if !drop_resp.body_bytes.is_empty() {
                let _ =
                    state
                        .store
                        .append_body_chunk(id, BodyPart::Response, &drop_resp.body_bytes);
            }
            if let Some(summary) = state.store.complete_flow(
                id,
                Some(drop_resp.status.as_u16()),
                elapsed_ms,
                FlowTiming {
                    dns_connect_ms: Some(0),
                    ttfb_ms: Some(elapsed_ms),
                    transfer_ms: Some(0),
                    total_ms: Some(elapsed_ms),
                },
                Some(reason.message().to_string()),
                false,
            ) {
                let _ = state.event_tx.send(summary);
            }
        }
        return Ok(drop_resp.response);
    }

    let delay_ms = throttle::compute_delay_ms(&spec.effective_throttle);
    if delay_ms > 0 {
        tokio::time::sleep(Duration::from_millis(delay_ms)).await;
    }

    if spec.target_scheme == "https" || spec.target_scheme == "wss" {
        forward_to_upstream_https(req, flow_id, started_at, spec, state).await
    } else {
        forward_to_upstream_http(req, flow_id, started_at, spec, state).await
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_ws_upgrade_response(
    mut upstream_res: Response<Incoming>,
    res_wire_queue: &WireHeaderQueue,
    downstream_on_upgrade: hyper::upgrade::OnUpgrade,
    flow_id: Option<u64>,
    started_at: Instant,
    ttfb_at: Instant,
    dns_connect_ms: u64,
    ttfb_ms: u64,
    state: &Arc<ProxyRuntimeState>,
    shutdown_rx: watch::Receiver<bool>,
) -> Response<ProxyBody> {
    let upstream_on_upgrade = hyper::upgrade::on(&mut upstream_res);
    let (mut res_parts, _res_body) = upstream_res.into_parts();
    strip_proxy_hop_headers(&mut res_parts.headers);
    res_parts.version = Version::HTTP_11;

    let response_headers = match pop_wire_headers(res_wire_queue) {
        Some(wire_hdrs) => wire_hdrs
            .into_iter()
            .filter(|(k, _)| {
                !k.eq_ignore_ascii_case("proxy-connection")
                    && !k.eq_ignore_ascii_case("proxy-authenticate")
            })
            .collect(),
        None => collect_headers(&res_parts.headers),
    };

    if let Some(id) = flow_id {
        let content_type = header_value_string(&res_parts.headers, header::CONTENT_TYPE);
        let content_encoding = header_value_string(&res_parts.headers, header::CONTENT_ENCODING);
        state.store.set_response_head(
            id,
            StatusCode::SWITCHING_PROTOCOLS.as_u16(),
            response_headers,
            content_type,
            content_encoding,
            Some(dns_connect_ms),
            Some(ttfb_ms),
        );
        let _ = state.store.set_stream_kind(id, "websocket");
    }

    let bridge_ctx = ws_sse::WsBridgeCtx {
        flow_id,
        started_at,
        ttfb_at,
        dns_connect_ms,
        ttfb_ms,
        state: Arc::clone(state),
        shutdown_rx,
    };
    tokio::spawn(ws_sse::bridge_websocket(
        downstream_on_upgrade,
        upstream_on_upgrade,
        bridge_ctx,
    ));

    Response::from_parts(res_parts, ProxyBody::empty())
}

async fn forward_to_upstream_http(
    req: Request<ProxyReqBody>,
    flow_id: Option<u64>,
    started_at: Instant,
    spec: UpstreamDispatchSpec,
    state: Arc<ProxyRuntimeState>,
) -> Result<Response<ProxyBody>, DropConnectionError> {
    let req_method = req.method().clone();
    // Preserve parts.extensions so hyper's internal HeaderCaseMap preserves exact wire header casing!
    let (mut parts, req_body) = req.into_parts();
    strip_proxy_hop_headers(&mut parts.headers);
    prepare_stream_outbound_headers(&mut parts.headers, spec.is_ws_upgrade);

    if let Ok(next_hop) = HeaderValue::from_str(&(spec.hop_count.saturating_add(1)).to_string()) {
        parts
            .headers
            .insert(HeaderName::from_static(HEADER_X_NETPANE_HOP), next_hop);
    }

    let upstream_proxy = resolve_effective_upstream_proxy(&state, spec.dns_spoof_ip);
    if let Some(ref up) = upstream_proxy
        && is_self_loop(&up.host, up.port, &state)
    {
        record_loop_detected_existing_flow(&state, flow_id, started_at);
        return Ok(text_response_versioned(
            StatusCode::LOOP_DETECTED,
            "508 Loop Detected: upstream proxy self-loop guard triggered",
            spec.downstream_is_h2,
        ));
    }

    parts.version = Version::HTTP_11;
    if let Some(ref host_override) = spec.host_header_override {
        if let Ok(hv) = HeaderValue::from_str(host_override) {
            parts.headers.insert(header::HOST, hv);
        }
    } else if !parts.headers.contains_key(header::HOST)
        && let Ok(hv) = HeaderValue::from_str(&spec.original_authority)
    {
        parts.headers.insert(header::HOST, hv);
    }

    let is_http_or_https_proxy = upstream_proxy
        .as_ref()
        .is_some_and(|u| !u.scheme.is_socks());
    let is_socks_proxy = upstream_proxy
        .as_ref()
        .is_some_and(|u| u.scheme.is_socks());

    if is_http_or_https_proxy {
        let target_host_str = match spec.dns_spoof_ip {
            Some(ip) => ip.to_string(),
            None => spec.dial_host.clone(),
        };
        let authority = format_host_header(&target_host_str, spec.target_port, "http");
        let absolute_uri_str = format!("http://{authority}{}", spec.target_path_and_query);
        if let Ok(abs_uri) = absolute_uri_str.parse::<Uri>() {
            parts.uri = abs_uri;
        }
        if let Some(ref up) = upstream_proxy
            && let Some(auth) = up.proxy_auth_basic_header()
            && let Ok(hv) = HeaderValue::from_str(&auth)
        {
            parts.headers.insert(header::PROXY_AUTHORIZATION, hv);
        }
    } else if let Ok(origin_uri) = spec.target_path_and_query.parse::<Uri>() {
        parts.uri = origin_uri;
    }

    let req_tee_flow_id = if spec.request_body_already_recorded {
        None
    } else {
        flow_id
    };
    let tee_req_body = TeeBody::new_request(req_body, Arc::clone(&state.store), req_tee_flow_id);
    let upstream_req = Request::from_parts(parts, tee_req_body);

    // SOCKS5/SOCKS5h tunnels bind a single socket to one destination origin, so ALWAYS key by target origin!
    let pool_key = if is_http_or_https_proxy
        && let Some(ref up) = upstream_proxy
    {
        PoolKey::new(
            false,
            &up.host,
            &up.host,
            up.port,
            spec.dns_spoof_ip,
            Some(up.as_ref()),
        )
    } else {
        PoolKey::new(
            false,
            &spec.dial_host,
            &spec.dial_host,
            spec.target_port,
            spec.dns_spoof_ip,
            upstream_proxy.as_deref(),
        )
    };

    let can_take_h1_pool = !spec.effective_throttle.enabled;
    let can_return_pool = !spec.is_ws_upgrade && !spec.effective_throttle.enabled;
    let (mut sender, res_wire_queue, dns_connect_ms) = if can_take_h1_pool
        && let Some((pooled_sender, pooled_q)) = state.upstream_pool.take_h1(&pool_key)
    {
        (pooled_sender, pooled_q, 0)
    } else {
        let upstream_stream: UpstreamStream = if is_socks_proxy {
            match connect_upstream_tcp_or_tunnel(
                &spec.dial_host,
                spec.target_port,
                spec.dns_spoof_ip,
                &state,
            )
            .await
            {
                Ok(s) => s,
                Err((status, msg)) => {
                    record_gateway_error(&state, flow_id, started_at, &msg);
                    return Ok(text_response_versioned(
                        status,
                        &msg,
                        spec.downstream_is_h2,
                    ));
                }
            }
        } else if let Some(ref up) = upstream_proxy {
            match dial_proxy_transport(
                up,
                Arc::clone(&state.upstream_tls_config_h1),
                UPSTREAM_CONNECT_TIMEOUT,
            )
            .await
            {
                Ok(t) => t.stream,
                Err(err) => {
                    record_gateway_error(&state, flow_id, started_at, &err.message);
                    return Ok(text_response_versioned(
                        err.status,
                        &err.message,
                        spec.downstream_is_h2,
                    ));
                }
            }
        } else {
            let connect_fut = async {
                if let Some(ip) = spec.dns_spoof_ip {
                    TcpStream::connect(SocketAddr::new(ip, spec.target_port)).await
                } else {
                    TcpStream::connect((spec.dial_host.as_str(), spec.target_port)).await
                }
            };
            match tokio::time::timeout(UPSTREAM_CONNECT_TIMEOUT, connect_fut).await {
                Ok(Ok(stream)) => {
                    if is_peer_self_loop(&stream, &state) {
                        drop(stream);
                        record_loop_detected_existing_flow(&state, flow_id, started_at);
                        return Ok(text_response_versioned(
                            StatusCode::LOOP_DETECTED,
                            "508 Loop Detected: outbound peer resolved to Netpane local listener",
                            spec.downstream_is_h2,
                        ));
                    }
                    let _ = stream.set_nodelay(true);
                    UpstreamStream::Tcp(stream)
                }
                Ok(Err(err)) => {
                    record_gateway_error(
                        &state,
                        flow_id,
                        started_at,
                        &format!("connect failed: {err}"),
                    );
                    return Ok(text_response_versioned(
                        StatusCode::BAD_GATEWAY,
                        &format!("502 Bad Gateway: {err}"),
                        spec.downstream_is_h2,
                    ));
                }
                Err(_) => {
                    record_gateway_error(&state, flow_id, started_at, "upstream connect timeout");
                    return Ok(text_response_versioned(
                        StatusCode::GATEWAY_TIMEOUT,
                        "504 Gateway Timeout: upstream connect timed out",
                        spec.downstream_is_h2,
                    ));
                }
            }
        };
        let dns_ms = u64::try_from(started_at.elapsed().as_millis()).unwrap_or(u64::MAX);
        let throttled_stream = if spec.throttle_rule_id.is_some() {
            ThrottledIo::new(upstream_stream, &spec.effective_throttle)
        } else {
            ThrottledIo::new_live_with_notify(
                upstream_stream,
                Arc::clone(&state.throttle),
                Arc::clone(&state.throttle_notify),
            )
        };
        let wire_q = new_wire_header_queue();
        let sniffed = WireHeaderSniffer::new(
            throttled_stream,
            SniffMode::UpstreamResponses,
            Arc::clone(&wire_q),
        );
        let handshake = client_h1::Builder::new()
            .preserve_header_case(true)
            .title_case_headers(false)
            .handshake(TokioIo::new(sniffed))
            .await;

        let (s, conn) = match handshake {
            Ok(pair) => pair,
            Err(err) => {
                record_gateway_error(
                    &state,
                    flow_id,
                    started_at,
                    &format!("upstream handshake failed: {err}"),
                );
                return Ok(text_response_versioned(
                    StatusCode::BAD_GATEWAY,
                    &format!("502 Bad Gateway: {err}"),
                    spec.downstream_is_h2,
                ));
            }
        };

        tokio::spawn(async move {
            let _ = conn.with_upgrades().await;
        });
        (s, wire_q, dns_ms)
    };

    let upstream_res = match sender.send_request(upstream_req).await {
        Ok(res) => res,
        Err(err) => {
            record_gateway_error(
                &state,
                flow_id,
                started_at,
                &format!("upstream request failed: {err}"),
            );
            return Ok(text_response_versioned(
                StatusCode::BAD_GATEWAY,
                &format!("502 Bad Gateway: {err}"),
                spec.downstream_is_h2,
            ));
        }
    };

    let ttfb_at = Instant::now();
    let ttfb_ms = u64::try_from(started_at.elapsed().as_millis()).unwrap_or(u64::MAX);

    if spec.is_ws_upgrade
        && upstream_res.status() == StatusCode::SWITCHING_PROTOCOLS
        && let Some(downstream_on_upgrade) = spec.downstream_on_upgrade
    {
        return Ok(handle_ws_upgrade_response(
            upstream_res,
            &res_wire_queue,
            downstream_on_upgrade,
            flow_id,
            started_at,
            ttfb_at,
            dns_connect_ms,
            ttfb_ms,
            &state,
            spec.conn_shutdown,
        ));
    }

    let (mut res_parts, res_body) = upstream_res.into_parts();
    strip_proxy_hop_headers(&mut res_parts.headers);
    if spec.downstream_is_h2 {
        strip_h2_forbidden_headers(&mut res_parts.headers);
        res_parts.version = Version::HTTP_2;
    } else {
        res_parts.version = Version::HTTP_11;
    }

    let response_headers = match pop_wire_headers(&res_wire_queue) {
        Some(wire_hdrs) => wire_hdrs
            .into_iter()
            .filter(|(k, _)| {
                !k.eq_ignore_ascii_case("proxy-connection")
                    && !k.eq_ignore_ascii_case("proxy-authenticate")
            })
            .collect(),
        None => collect_headers(&res_parts.headers),
    };

    // Return keep-alive HTTP/1.1 connection to pool once body finishes (skip HEAD, WS, throttled).
    if req_method != Method::HEAD && can_return_pool {
        schedule_h1_return(
            Arc::clone(&state.upstream_pool),
            pool_key,
            sender,
            res_wire_queue,
        );
    }

    finalize_upstream_response(
        res_parts,
        res_body,
        response_headers,
        flow_id,
        started_at,
        ttfb_at,
        dns_connect_ms,
        ttfb_ms,
        spec.downstream_is_h2,
        spec.response_bp_ctx,
        spec.response_script_ctx,
        &state,
    )
    .await
}

async fn forward_to_upstream_https(
    req: Request<ProxyReqBody>,
    flow_id: Option<u64>,
    started_at: Instant,
    spec: UpstreamDispatchSpec,
    state: Arc<ProxyRuntimeState>,
) -> Result<Response<ProxyBody>, DropConnectionError> {
    let req_method = req.method().clone();
    let (mut parts, req_body) = req.into_parts();
    strip_proxy_hop_headers(&mut parts.headers);
    prepare_stream_outbound_headers(&mut parts.headers, spec.is_ws_upgrade);
    if let Ok(next_hop) = HeaderValue::from_str(&(spec.hop_count.saturating_add(1)).to_string()) {
        parts
            .headers
            .insert(HeaderName::from_static(HEADER_X_NETPANE_HOP), next_hop);
    }

    let active_proxy = resolve_effective_upstream_proxy(&state, spec.dns_spoof_ip);
    let pool_key = PoolKey::new(
        true,
        &spec.dial_host,
        &spec.sni_host,
        spec.target_port,
        spec.dns_spoof_ip,
        active_proxy.as_deref(),
    );

    let offer_h2 = spec.offer_h2 && !spec.is_ws_upgrade;
    let can_take_pool = !spec.effective_throttle.enabled;
    let can_return_pool = !spec.is_ws_upgrade && !spec.effective_throttle.enabled;

    let sender_kind = if can_take_pool
        && offer_h2
        && let Some(h2_sender) = state.upstream_pool.get_h2(&pool_key)
    {
        UpstreamTlsSender::H2(h2_sender, 0)
    } else if can_take_pool
        && let Some((h1_sender, pooled_q)) = state.upstream_pool.take_h1(&pool_key)
    {
        UpstreamTlsSender::H1(h1_sender, pooled_q, 0)
    } else {
        let throttle_binding = if spec.throttle_rule_id.is_some() {
            ThrottleBinding::Static(spec.effective_throttle)
        } else {
            ThrottleBinding::GlobalLive
        };
        match dial_upstream_tls_with_throttle(
            &spec.dial_host,
            &spec.sni_host,
            spec.target_port,
            offer_h2,
            spec.dns_spoof_ip,
            throttle_binding,
            &state,
        )
        .await
        {
            Ok(tls_stream) => {
                let dns_ms = u64::try_from(started_at.elapsed().as_millis()).unwrap_or(u64::MAX);
                let negotiated_h2 =
                    tls_stream.get_ref().1.alpn_protocol() == Some(b"h2".as_slice());
                if negotiated_h2 {
                    match client_h2::Builder::new(TokioExecutor::new())
                        .handshake(TokioIo::new(tls_stream))
                        .await
                    {
                        Ok((s, conn)) => {
                            tokio::spawn(async move {
                                let _ = conn.await;
                            });
                            if can_return_pool {
                                state.upstream_pool.put_h2(pool_key.clone(), s.clone());
                            }
                            UpstreamTlsSender::H2(s, dns_ms)
                        }
                        Err(err) => {
                            record_gateway_error(
                                &state,
                                flow_id,
                                started_at,
                                &format!("upstream H2 handshake failed: {err}"),
                            );
                            return Ok(text_response_versioned(
                                StatusCode::BAD_GATEWAY,
                                &format!("502 Bad Gateway: {err}"),
                                spec.downstream_is_h2,
                            ));
                        }
                    }
                } else {
                    let wire_q = new_wire_header_queue();
                    let sniffed = WireHeaderSniffer::new(
                        tls_stream,
                        SniffMode::UpstreamResponses,
                        Arc::clone(&wire_q),
                    );
                    match client_h1::Builder::new()
                        .preserve_header_case(true)
                        .title_case_headers(false)
                        .handshake(TokioIo::new(sniffed))
                        .await
                    {
                        Ok((s, conn)) => {
                            tokio::spawn(async move {
                                let _ = conn.with_upgrades().await;
                            });
                            UpstreamTlsSender::H1(s, wire_q, dns_ms)
                        }
                        Err(err) => {
                            record_gateway_error(
                                &state,
                                flow_id,
                                started_at,
                                &format!("upstream TLS H1 handshake failed: {err}"),
                            );
                            return Ok(text_response_versioned(
                                StatusCode::BAD_GATEWAY,
                                &format!("502 Bad Gateway: {err}"),
                                spec.downstream_is_h2,
                            ));
                        }
                    }
                }
            }
            Err((status, msg)) => {
                if status == StatusCode::LOOP_DETECTED {
                    record_loop_detected_existing_flow(&state, flow_id, started_at);
                } else {
                    record_gateway_error(&state, flow_id, started_at, &msg);
                }
                return Ok(text_response_versioned(status, &msg, spec.downstream_is_h2));
            }
        }
    };

    let req_tee_flow_id = if spec.request_body_already_recorded {
        None
    } else {
        flow_id
    };

    match sender_kind {
        UpstreamTlsSender::H2(mut sender, dns_connect_ms) => {
            strip_h2_forbidden_headers(&mut parts.headers);
            parts.headers.remove(header::HOST);
            parts.version = Version::HTTP_2;
            let h2_authority = spec
                .host_header_override
                .as_deref()
                .unwrap_or(&spec.original_authority);
            let full_uri_str = format!("https://{h2_authority}{}", spec.target_path_and_query);
            if let Ok(parsed_uri) = full_uri_str.parse::<Uri>() {
                parts.uri = parsed_uri;
            }

            let tee_req_body =
                TeeBody::new_request(req_body, Arc::clone(&state.store), req_tee_flow_id);
            let upstream_req = Request::from_parts(parts, tee_req_body);

            if let Err(err) = sender.ready().await {
                record_gateway_error(
                    &state,
                    flow_id,
                    started_at,
                    &format!("upstream H2 sender not ready: {err}"),
                );
                return Ok(text_response_versioned(
                    StatusCode::BAD_GATEWAY,
                    &format!("502 Bad Gateway: {err}"),
                    spec.downstream_is_h2,
                ));
            }

            let upstream_res = match sender.send_request(upstream_req).await {
                Ok(res) => res,
                Err(err) => {
                    record_gateway_error(
                        &state,
                        flow_id,
                        started_at,
                        &format!("upstream H2 request failed: {err}"),
                    );
                    return Ok(text_response_versioned(
                        StatusCode::BAD_GATEWAY,
                        &format!("502 Bad Gateway: {err}"),
                        spec.downstream_is_h2,
                    ));
                }
            };

            let ttfb_at = Instant::now();
            let ttfb_ms = u64::try_from(started_at.elapsed().as_millis()).unwrap_or(u64::MAX);
            let (mut res_parts, res_body) = upstream_res.into_parts();
            strip_proxy_hop_headers(&mut res_parts.headers);
            if spec.downstream_is_h2 {
                strip_h2_forbidden_headers(&mut res_parts.headers);
                res_parts.version = Version::HTTP_2;
            } else {
                res_parts.version = Version::HTTP_11;
            }

            let response_headers = collect_headers(&res_parts.headers);

            finalize_upstream_response(
                res_parts,
                res_body,
                response_headers,
                flow_id,
                started_at,
                ttfb_at,
                dns_connect_ms,
                ttfb_ms,
                spec.downstream_is_h2,
                spec.response_bp_ctx,
                spec.response_script_ctx,
                &state,
            )
            .await
        }
        UpstreamTlsSender::H1(mut sender, res_wire_queue, dns_connect_ms) => {
            parts.version = Version::HTTP_11;
            if let Some(ref host_override) = spec.host_header_override {
                if let Ok(hv) = HeaderValue::from_str(host_override) {
                    parts.headers.insert(header::HOST, hv);
                }
            } else if !parts.headers.contains_key(header::HOST)
                && let Ok(hv) = HeaderValue::from_str(&spec.original_authority)
            {
                parts.headers.insert(header::HOST, hv);
            }
            if let Ok(uri) = spec.target_path_and_query.parse::<Uri>() {
                parts.uri = uri;
            }

            let tee_req_body =
                TeeBody::new_request(req_body, Arc::clone(&state.store), req_tee_flow_id);
            let upstream_req = Request::from_parts(parts, tee_req_body);

            let upstream_res = match sender.send_request(upstream_req).await {
                Ok(res) => res,
                Err(err) => {
                    record_gateway_error(
                        &state,
                        flow_id,
                        started_at,
                        &format!("upstream HTTPS request failed: {err}"),
                    );
                    return Ok(text_response_versioned(
                        StatusCode::BAD_GATEWAY,
                        &format!("502 Bad Gateway: {err}"),
                        spec.downstream_is_h2,
                    ));
                }
            };

            let ttfb_at = Instant::now();
            let ttfb_ms = u64::try_from(started_at.elapsed().as_millis()).unwrap_or(u64::MAX);

            if spec.is_ws_upgrade
                && upstream_res.status() == StatusCode::SWITCHING_PROTOCOLS
                && let Some(downstream_on_upgrade) = spec.downstream_on_upgrade
            {
                return Ok(handle_ws_upgrade_response(
                    upstream_res,
                    &res_wire_queue,
                    downstream_on_upgrade,
                    flow_id,
                    started_at,
                    ttfb_at,
                    dns_connect_ms,
                    ttfb_ms,
                    &state,
                    spec.conn_shutdown,
                ));
            }

            let (mut res_parts, res_body) = upstream_res.into_parts();
            strip_proxy_hop_headers(&mut res_parts.headers);
            if spec.downstream_is_h2 {
                strip_h2_forbidden_headers(&mut res_parts.headers);
                res_parts.version = Version::HTTP_2;
            } else {
                res_parts.version = Version::HTTP_11;
            }

            let response_headers = match pop_wire_headers(&res_wire_queue) {
                Some(wire_hdrs) => wire_hdrs
                    .into_iter()
                    .filter(|(k, _)| {
                        !k.eq_ignore_ascii_case("proxy-connection")
                            && !k.eq_ignore_ascii_case("proxy-authenticate")
                    })
                    .collect(),
                None => collect_headers(&res_parts.headers),
            };

            if req_method != Method::HEAD && can_return_pool {
                schedule_h1_return(
                    Arc::clone(&state.upstream_pool),
                    pool_key,
                    sender,
                    res_wire_queue,
                );
            }

            finalize_upstream_response(
                res_parts,
                res_body,
                response_headers,
                flow_id,
                started_at,
                ttfb_at,
                dns_connect_ms,
                ttfb_ms,
                spec.downstream_is_h2,
                spec.response_bp_ctx,
                spec.response_script_ctx,
                &state,
            )
            .await
        }
    }
}

enum RequestBreakpointOutcome {
    Continue {
        req: Request<ProxyReqBody>,
        body_already_recorded: bool,
        buffered_body: Option<(Bytes, bool)>,
    },
    Respond(Response<ProxyBody>),
    DropConnection,
}

enum BoundedIncomingBody {
    Collected {
        bytes: Bytes,
        total_wire: u64,
        trailers: Vec<(String, String)>,
    },
    Overflowed {
        prefix: Bytes,
        next_frame: Frame<Bytes>,
        remainder: Incoming,
    },
}

fn declared_content_length(headers: &HeaderMap) -> Option<u64> {
    headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
}

fn normalize_materialized_request_framing(
    headers: &mut HeaderMap,
    snapshot: &mut Vec<(String, String)>,
    body_len: usize,
    force_content_length: bool,
) {
    let had_te = headers.remove(header::TRANSFER_ENCODING).is_some()
        || snapshot
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("transfer-encoding"));
    let had_cl = headers.contains_key(header::CONTENT_LENGTH)
        || snapshot
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("content-length"));

    snapshot.retain(|(k, _)| !k.eq_ignore_ascii_case("transfer-encoding"));

    if force_content_length || body_len > 0 || had_te || had_cl {
        let len_str = body_len.to_string();
        if let Ok(len_val) = HeaderValue::from_str(&len_str) {
            headers.insert(header::CONTENT_LENGTH, len_val);
        }
        snapshot.retain(|(k, _)| !k.eq_ignore_ascii_case("content-length"));
        snapshot.push(("Content-Length".to_string(), len_str));
    }
}

async fn collect_bounded_incoming_body(
    mut body: Incoming,
    max_bytes: usize,
) -> BoundedIncomingBody {
    let mut buf = Vec::new();
    let mut total_wire = 0u64;
    let mut trailers_out = Vec::new();

    while let Some(frame_res) = body.frame().await {
        let Ok(frame) = frame_res else {
            break;
        };
        if let Some(data) = frame.data_ref() {
            if buf.len().saturating_add(data.len()) > max_bytes {
                return BoundedIncomingBody::Overflowed {
                    prefix: Bytes::from(buf),
                    next_frame: frame,
                    remainder: body,
                };
            }
            total_wire = total_wire.saturating_add(data.len() as u64);
            buf.extend_from_slice(data);
        } else if let Some(trailers) = frame.trailers_ref() {
            for (k, v) in trailers {
                trailers_out.push((
                    k.as_str().to_string(),
                    String::from_utf8_lossy(v.as_bytes()).into_owned(),
                ));
            }
        }
    }

    BoundedIncomingBody::Collected {
        bytes: Bytes::from(buf),
        total_wire,
        trailers: trailers_out,
    }
}

fn build_breakpoint_abort_response(
    state: &ProxyRuntimeState,
    flow_id: Option<u64>,
    started_at: Instant,
    status_code: Option<u16>,
    is_timeout: bool,
    downstream_is_h2: bool,
) -> Result<Response<ProxyBody>, DropConnectionError> {
    let elapsed_ms = u64::try_from(started_at.elapsed().as_millis()).unwrap_or(0);
    let timing = FlowTiming {
        dns_connect_ms: None,
        ttfb_ms: Some(elapsed_ms),
        transfer_ms: Some(0),
        total_ms: Some(elapsed_ms),
    };

    let Some(code) = status_code else {
        if let Some(id) = flow_id
            && let Some(summary) = state.store.abort_flow(
                id,
                None,
                elapsed_ms,
                timing,
                Some("aborted by Netpane breakpoint".to_string()),
            )
        {
            let _ = state.event_tx.send(summary);
        }
        return Err(DropConnectionError);
    };

    let status = StatusCode::from_u16(code).unwrap_or(StatusCode::GATEWAY_TIMEOUT);
    let msg = if is_timeout {
        format!(
            "{} {}: Netpane breakpoint timed out",
            status.as_u16(),
            status.canonical_reason().unwrap_or("Gateway Timeout")
        )
    } else {
        format!(
            "{} {}: aborted by Netpane breakpoint",
            status.as_u16(),
            status.canonical_reason().unwrap_or("Aborted")
        )
    };
    let body_bytes = msg.as_bytes();
    if let Some(id) = flow_id {
        let headers = vec![
            (
                "content-type".to_string(),
                "text/plain; charset=utf-8".to_string(),
            ),
            ("content-length".to_string(), body_bytes.len().to_string()),
        ];
        state.store.set_response_head(
            id,
            status.as_u16(),
            headers,
            Some("text/plain; charset=utf-8".to_string()),
            None,
            None,
            Some(elapsed_ms),
        );
        let _ = state.store.replace_body(
            id,
            BodyPart::Response,
            body_bytes,
            None,
            Some(body_bytes.len() as u64),
            false,
        );
        if let Some(summary) = state.store.abort_flow(
            id,
            Some(status.as_u16()),
            elapsed_ms,
            timing,
            Some(msg.clone()),
        ) {
            let _ = state.event_tx.send(summary);
        }
    }

    let mut resp = text_response_versioned(status, &msg, downstream_is_h2);
    if let Ok(len_val) = HeaderValue::from_str(&body_bytes.len().to_string()) {
        resp.headers_mut().insert(header::CONTENT_LENGTH, len_val);
    }
    Ok(resp)
}

async fn intercept_request_mid_flight(
    req: Request<Incoming>,
    ctx: &mut TrafficEvalContext,
    bp_rule_id: &str,
    state: &Arc<ProxyRuntimeState>,
) -> RequestBreakpointOutcome {
    let (mut req_parts, incoming_body) = req.into_parts();
    let (mut req_bytes, req_wire_len, req_trailers) =
        match collect_bounded_incoming_body(incoming_body, MAX_BREAKPOINT_BODY_BYTES).await {
            BoundedIncomingBody::Collected {
                bytes,
                total_wire,
                trailers,
            } => (bytes, total_wire, trailers),
            BoundedIncomingBody::Overflowed {
                prefix,
                next_frame,
                remainder,
            } => {
                // Stream exceeded 16 MiB while buffering: bypass breakpoint pause and stream
                // prefix + next_frame + remainder untouched via TeeBody without truncation.
                return RequestBreakpointOutcome::Continue {
                    req: Request::from_parts(
                        req_parts,
                        ProxyReqBody::chained(prefix, next_frame, remainder),
                    ),
                    body_already_recorded: false,
                    buffered_body: None,
                };
            }
        };

    if let Some(id) = ctx.flow_id {
        let _ = state.store.replace_body(
            id,
            BodyPart::Request,
            &req_bytes,
            ctx.req_content_encoding.clone(),
            Some(req_wire_len),
            false,
        );
        if !req_trailers.is_empty() {
            state
                .store
                .append_trailers(id, BodyPart::Request, req_trailers);
        }
    }

    if !state.breakpoints.can_pause() {
        normalize_materialized_request_framing(
            &mut req_parts.headers,
            &mut ctx.req_headers_snapshot,
            req_bytes.len(),
            false,
        );
        return RequestBreakpointOutcome::Continue {
            req: Request::from_parts(req_parts, ProxyReqBody::full(req_bytes.clone())),
            body_already_recorded: true,
            buffered_body: Some((req_bytes, false)),
        };
    }

    if let Some(id) = ctx.flow_id {
        state.store.set_flow_rule_match(
            id,
            Some(bp_rule_id.to_string()),
            Some("breakpoint".to_string()),
            None,
        );
        if let Some(summary) = state.store.set_flow_state(id, FlowState::Paused) {
            let _ = state.event_tx.send(summary);
        }
    }

    let (req_body_utf8, req_body_base64, req_preview_truncated) =
        build_breakpoint_body_preview(&req_bytes, ctx.req_content_encoding.as_deref(), false);

    let draft = PausedBreakpointDraft {
        flow_id: ctx.flow_id.unwrap_or(0),
        rule_id: bp_rule_id.to_string(),
        phase: BreakpointPhase::Request,
        method: req_parts.method.as_str().to_string(),
        url: ctx.eval_url.clone(),
        request_headers: ctx.req_headers_snapshot.clone(),
        request_body_utf8: req_body_utf8,
        request_body_base64: req_body_base64,
        request_body_truncated: req_preview_truncated,
        status_code: None,
        response_headers: Vec::new(),
        response_body_utf8: None,
        response_body_base64: None,
        response_body_truncated: false,
    };

    let disconnect_ctx = ctx.flow_id.map(|id| DisconnectCleanupCtx {
        store: Arc::clone(&state.store),
        flow_id: id,
        event_tx: state.event_tx.clone(),
        started_at: ctx.started_at,
    });

    let outcome = state
        .breakpoints
        .pause_and_wait(draft, disconnect_ctx)
        .await;

    match outcome {
        PauseOutcome::Bypassed
        | PauseOutcome::Resolved(BreakpointResolution::Forward)
        | PauseOutcome::TimedOut(BreakpointResolution::Forward) => {
            normalize_materialized_request_framing(
                &mut req_parts.headers,
                &mut ctx.req_headers_snapshot,
                req_bytes.len(),
                false,
            );
            if let Some(id) = ctx.flow_id
                && let Some(summary) = state.store.set_flow_state(id, FlowState::Pending)
            {
                let _ = state.event_tx.send(summary);
            }
            RequestBreakpointOutcome::Continue {
                req: Request::from_parts(req_parts, ProxyReqBody::full(req_bytes.clone())),
                body_already_recorded: true,
                buffered_body: Some((req_bytes, false)),
            }
        }
        PauseOutcome::Resolved(BreakpointResolution::Abort { status_code }) => {
            match build_breakpoint_abort_response(
                state,
                ctx.flow_id,
                ctx.started_at,
                status_code,
                false,
                ctx.downstream_is_h2,
            ) {
                Ok(resp) => RequestBreakpointOutcome::Respond(resp),
                Err(_) => RequestBreakpointOutcome::DropConnection,
            }
        }
        PauseOutcome::TimedOut(BreakpointResolution::Abort { status_code }) => {
            match build_breakpoint_abort_response(
                state,
                ctx.flow_id,
                ctx.started_at,
                status_code,
                true,
                ctx.downstream_is_h2,
            ) {
                Ok(resp) => RequestBreakpointOutcome::Respond(resp),
                Err(_) => RequestBreakpointOutcome::DropConnection,
            }
        }
        PauseOutcome::Resolved(BreakpointResolution::Modify {
            method,
            url,
            headers,
            cookies,
            body_text,
            body_base64,
            ..
        })
        | PauseOutcome::TimedOut(BreakpointResolution::Modify {
            method,
            url,
            headers,
            cookies,
            body_text,
            body_base64,
            ..
        }) => {
            if let Some(m) = method.as_deref().map(str::trim).filter(|s| !s.is_empty())
                && let Ok(parsed_method) = Method::from_bytes(m.to_ascii_uppercase().as_bytes())
            {
                req_parts.method = parsed_method;
            }

            let mut url_changed = false;
            if let Some(u) = url.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                match parse_breakpoint_url(u) {
                    Ok(parsed) => {
                        if is_self_loop(&parsed.host, parsed.port, state) {
                            record_loop_detected_existing_flow(state, ctx.flow_id, ctx.started_at);
                            return RequestBreakpointOutcome::Respond(text_response_versioned(
                                StatusCode::LOOP_DETECTED,
                                "508 Loop Detected: breakpoint URL mutation self-loop guard triggered",
                                ctx.downstream_is_h2,
                            ));
                        }
                        ctx.original_scheme = parsed.scheme.clone();
                        ctx.original_dial_host = parsed.host.clone();
                        ctx.original_sni_host = parsed.host.clone();
                        ctx.original_port = parsed.port;
                        ctx.original_path_and_query = parsed.path_and_query.clone();
                        ctx.original_authority =
                            format_host_header(&parsed.host, parsed.port, &parsed.scheme);
                        ctx.eval_url = format_eval_url(
                            &parsed.scheme,
                            &parsed.host,
                            parsed.port,
                            &parsed.path_and_query,
                        );
                        ctx.offer_h2 = ctx.offer_h2 && parsed.scheme == "https";
                        url_changed = true;
                    }
                    Err(err_msg) => {
                        record_gateway_error(state, ctx.flow_id, ctx.started_at, &err_msg);
                        return RequestBreakpointOutcome::Respond(text_response_versioned(
                            StatusCode::BAD_REQUEST,
                            &format!("400 Bad Request: {err_msg}"),
                            ctx.downstream_is_h2,
                        ));
                    }
                }
            }

            let mut body_mutated = false;
            if let Some(b64) = body_base64 {
                if let Ok(decoded) = BASE64_STANDARD.decode(b64.trim()) {
                    req_bytes = Bytes::from(decoded);
                    body_mutated = true;
                }
            } else if let Some(txt) = body_text {
                req_bytes = Bytes::from(txt.into_bytes());
                body_mutated = true;
            }

            let orig_had_framing = req_parts.headers.contains_key(header::TRANSFER_ENCODING)
                || req_parts.headers.contains_key(header::CONTENT_LENGTH);
            let headers_or_cookies_mutated = headers.is_some() || cookies.is_some();
            if headers_or_cookies_mutated {
                let base_headers: Vec<ComposeKeyValue> = match headers {
                    Some(h) => h,
                    None => ctx
                        .req_headers_snapshot
                        .iter()
                        .map(|(k, v)| ComposeKeyValue {
                            key: k.clone(),
                            value: v.clone(),
                            enabled: true,
                        })
                        .collect(),
                };
                let effective = build_effective_compose_headers(
                    &base_headers,
                    cookies.as_deref().unwrap_or(&[]),
                );
                req_parts.headers.clear();
                req_parts.extensions.clear();

                let mut next_snapshot = Vec::with_capacity(effective.len() + 2);
                if let Ok(host_val) = HeaderValue::from_str(&ctx.original_authority) {
                    req_parts.headers.insert(header::HOST, host_val);
                    next_snapshot.push(("Host".to_string(), ctx.original_authority.clone()));
                }
                for (k, v) in effective {
                    if k.eq_ignore_ascii_case("transfer-encoding")
                        || (body_mutated && k.eq_ignore_ascii_case("content-encoding"))
                    {
                        continue;
                    }
                    if let (Ok(name), Ok(val)) = (
                        HeaderName::from_bytes(k.as_bytes()),
                        HeaderValue::from_str(&v),
                    ) {
                        req_parts.headers.append(name, val);
                        next_snapshot.push((k, v));
                    }
                }
                ctx.req_headers_snapshot = next_snapshot;
                normalize_materialized_request_framing(
                    &mut req_parts.headers,
                    &mut ctx.req_headers_snapshot,
                    req_bytes.len(),
                    body_mutated || orig_had_framing,
                );
                ctx.req_content_encoding = if body_mutated {
                    None
                } else {
                    header_value_string(&req_parts.headers, header::CONTENT_ENCODING)
                };
            } else {
                if url_changed {
                    if let Ok(host_val) = HeaderValue::from_str(&ctx.original_authority) {
                        req_parts.headers.insert(header::HOST, host_val);
                    }
                    ctx.req_headers_snapshot
                        .retain(|(k, _)| !k.eq_ignore_ascii_case("host"));
                    ctx.req_headers_snapshot
                        .insert(0, ("Host".to_string(), ctx.original_authority.clone()));
                }
                if body_mutated {
                    req_parts.headers.remove(header::CONTENT_ENCODING);
                    ctx.req_headers_snapshot
                        .retain(|(k, _)| !k.eq_ignore_ascii_case("content-encoding"));
                    ctx.req_content_encoding = None;
                }
                normalize_materialized_request_framing(
                    &mut req_parts.headers,
                    &mut ctx.req_headers_snapshot,
                    req_bytes.len(),
                    body_mutated,
                );
            }

            if let Some(id) = ctx.flow_id {
                let _ = state.store.update_flow_request(
                    id,
                    req_parts.method.as_str().to_string(),
                    ctx.original_scheme.clone(),
                    ctx.original_sni_host.clone(),
                    ctx.original_port,
                    ctx.original_path_and_query.clone(),
                    ctx.req_headers_snapshot.clone(),
                    ctx.req_content_encoding.clone(),
                    if body_mutated {
                        Some(req_bytes.as_ref())
                    } else {
                        None
                    },
                );
                if let Some(summary) = state.store.set_flow_state(id, FlowState::Pending) {
                    let _ = state.event_tx.send(summary);
                }
            }

            RequestBreakpointOutcome::Continue {
                req: Request::from_parts(req_parts, ProxyReqBody::full(req_bytes.clone())),
                body_already_recorded: true,
                buffered_body: Some((req_bytes, false)),
            }
        }
    }
}

enum RequestScriptStepOutcome {
    Continue {
        req: Request<ProxyReqBody>,
        body_already_recorded: bool,
        buffered_body: Option<(Bytes, bool)>,
        script_rule_id: Option<String>,
    },
    Respond(Response<ProxyBody>),
}

async fn run_request_scripts_mid_flight(
    req: Request<ProxyReqBody>,
    ctx: &mut TrafficEvalContext,
    scripts: &[ScriptRuleMatch],
    mut body_already_recorded: bool,
    mut buffered_body: Option<(Bytes, bool)>,
    state: &Arc<ProxyRuntimeState>,
) -> RequestScriptStepOutcome {
    let (mut req_parts, req_body) = req.into_parts();
    let req_exceeds_limit = declared_content_length(&req_parts.headers)
        .is_some_and(|len| len > MAX_SCRIPT_BODY_BYTES as u64);

    let (mut req_bytes, mut overflow_body): (Bytes, Option<ProxyReqBody>) =
        if let Some((ref existing, _)) = buffered_body {
            (existing.clone(), None)
        } else if req_exceeds_limit {
            (Bytes::new(), Some(req_body))
        } else {
            match req_body {
                ProxyReqBody::Full { body } => match body.collect().await {
                    Ok(collected) => (collected.to_bytes(), None),
                    Err(_) => (Bytes::new(), None),
                },
                ProxyReqBody::Incoming { body } => {
                    match collect_bounded_incoming_body(body, MAX_SCRIPT_BODY_BYTES).await {
                        BoundedIncomingBody::Collected {
                            bytes,
                            total_wire,
                            trailers,
                        } => {
                            if let Some(id) = ctx.flow_id {
                                let _ = state.store.replace_body(
                                    id,
                                    BodyPart::Request,
                                    &bytes,
                                    ctx.req_content_encoding.clone(),
                                    Some(total_wire),
                                    false,
                                );
                                if !trailers.is_empty() {
                                    state.store.append_trailers(id, BodyPart::Request, trailers);
                                }
                            }
                            body_already_recorded = true;
                            buffered_body = Some((bytes.clone(), false));
                            (bytes, None)
                        }
                        BoundedIncomingBody::Overflowed {
                            prefix,
                            next_frame,
                            remainder,
                        } => (
                            Bytes::new(),
                            Some(ProxyReqBody::chained(prefix, next_frame, remainder)),
                        ),
                    }
                }
                ProxyReqBody::Chained { body } => {
                    (Bytes::new(), Some(ProxyReqBody::Chained { body }))
                }
            }
        };

    let mut current_body_str = if overflow_body.is_some() || req_bytes.is_empty() {
        String::new()
    } else if is_uncompressed_encoding(ctx.req_content_encoding.as_deref()) {
        std::str::from_utf8(&req_bytes)
            .map(ToString::to_string)
            .unwrap_or_default()
    } else {
        decode_body_bytes(
            &req_bytes,
            ctx.req_content_encoding.as_deref(),
            MAX_SCRIPT_BODY_BYTES,
        )
        .ok()
        .and_then(|decoded| String::from_utf8(decoded).ok())
        .unwrap_or_default()
    };

    let mut any_ran_rule_id: Option<String> = None;
    let mut any_mutated = false;
    let mut any_body_mutated = false;

    for script in scripts {
        let outcome = state
            .scripts
            .run_on_request(
                script.code.clone(),
                ctx.flow_id,
                Some(script.rule_id.clone()),
                ScriptRequestInput {
                    method: req_parts.method.as_str().to_string(),
                    url: ctx.eval_url.clone(),
                    headers: ctx.req_headers_snapshot.clone(),
                    body: current_body_str.clone(),
                },
            )
            .await;

        if outcome.error.is_some() {
            // Fail-open on user script error or runtime limit.
            continue;
        }
        if outcome.ran_callback {
            any_ran_rule_id = Some(script.rule_id.clone());
        }

        if let Some(synth) = outcome.short_circuit {
            let status = StatusCode::from_u16(synth.status).unwrap_or(StatusCode::OK);
            let body_bytes = Bytes::from(synth.body.into_bytes());
            let mut resp_headers_list = Vec::with_capacity(synth.headers.len() + 1);
            let mut header_map = HeaderMap::new();
            for (k, v) in synth.headers {
                if k.eq_ignore_ascii_case("content-length")
                    || k.eq_ignore_ascii_case("transfer-encoding")
                {
                    continue;
                }
                if let (Ok(hn), Ok(hv)) = (
                    HeaderName::from_bytes(k.as_bytes()),
                    HeaderValue::from_str(&v),
                ) {
                    header_map.append(hn, hv);
                    resp_headers_list.push((k, v));
                }
            }
            let len_str = body_bytes.len().to_string();
            if let Ok(len_val) = HeaderValue::from_str(&len_str) {
                header_map.insert(header::CONTENT_LENGTH, len_val);
            }
            resp_headers_list.push(("Content-Length".to_string(), len_str));
            if ctx.downstream_is_h2 {
                strip_h2_forbidden_headers(&mut header_map);
            }
            let content_type = header_value_string(&header_map, header::CONTENT_TYPE);
            finish_synthetic_flow(
                state,
                ctx.flow_id,
                ctx.started_at,
                Some(script.rule_id.clone()),
                Some("script".to_string()),
                None,
                status.as_u16(),
                resp_headers_list,
                content_type,
                &body_bytes,
                None,
            );
            let mut resp = Response::new(ProxyBody::full(body_bytes));
            *resp.status_mut() = status;
            *resp.version_mut() = if ctx.downstream_is_h2 {
                Version::HTTP_2
            } else {
                Version::HTTP_11
            };
            *resp.headers_mut() = header_map;
            return RequestScriptStepOutcome::Respond(resp);
        }

        if !outcome.mutated {
            continue;
        }
        any_mutated = true;

        // Method mutation
        let m_trim = outcome.method.trim();
        if !m_trim.is_empty()
            && !m_trim.eq_ignore_ascii_case(req_parts.method.as_str())
            && !m_trim.bytes().any(|b| b <= 0x20 || b >= 0x7f)
            && let Ok(parsed_method) = Method::from_bytes(m_trim.to_ascii_uppercase().as_bytes())
        {
            req_parts.method = parsed_method;
        }

        // URL mutation
        let mut url_changed = false;
        let u_trim = outcome.url.trim();
        if !u_trim.is_empty() && u_trim != ctx.eval_url {
            if u_trim.bytes().any(|b| b < 0x20 || b == 0x7f) {
                state.scripts.logs.push(
                    ctx.flow_id,
                    Some(script.rule_id.clone()),
                    "error",
                    "script mutated URL contains control characters; ignoring URL change",
                );
            } else if let Ok(parsed) = parse_breakpoint_url(u_trim) {
                if is_self_loop(&parsed.host, parsed.port, state) {
                    record_loop_detected_existing_flow(state, ctx.flow_id, ctx.started_at);
                    return RequestScriptStepOutcome::Respond(text_response_versioned(
                        StatusCode::LOOP_DETECTED,
                        "508 Loop Detected: script URL mutation self-loop guard triggered",
                        ctx.downstream_is_h2,
                    ));
                }
                ctx.original_scheme = parsed.scheme;
                ctx.original_dial_host = parsed.host.clone();
                ctx.original_sni_host = parsed.host;
                ctx.original_port = parsed.port;
                ctx.original_path_and_query = parsed.path_and_query;
                ctx.original_authority = format_host_header(
                    &ctx.original_sni_host,
                    ctx.original_port,
                    &ctx.original_scheme,
                );
                ctx.eval_url = format_eval_url(
                    &ctx.original_scheme,
                    &ctx.original_sni_host,
                    ctx.original_port,
                    &ctx.original_path_and_query,
                );
                url_changed = true;
            }
        }

        // Header mutation
        if outcome.headers_mutated || url_changed {
            let mut next_map = HeaderMap::new();
            let mut next_snap = Vec::with_capacity(outcome.headers.len());
            for (k, v) in outcome.headers {
                if k.bytes().any(|b| b <= 0x20 || b >= 0x7f)
                    || v.bytes().any(|b| matches!(b, b'\r' | b'\n' | b'\0'))
                {
                    continue;
                }
                if let (Ok(hn), Ok(hv)) = (
                    HeaderName::from_bytes(k.as_bytes()),
                    HeaderValue::from_str(&v),
                ) {
                    next_map.append(hn, hv);
                    next_snap.push((k, v));
                }
            }
            if url_changed {
                if let Ok(hv) = HeaderValue::from_str(&ctx.original_authority) {
                    next_map.insert(header::HOST, hv);
                }
                next_snap.retain(|(k, _)| !k.eq_ignore_ascii_case("host"));
                next_snap.insert(0, ("Host".to_string(), ctx.original_authority.clone()));
            }
            req_parts.headers = next_map;
            ctx.req_headers_snapshot = next_snap;
        }

        // Body mutation
        if outcome.body_mutated && overflow_body.is_none() {
            current_body_str = outcome.body;
            req_bytes = Bytes::from(current_body_str.as_bytes().to_vec());
            any_body_mutated = true;
            req_parts.headers.remove(header::CONTENT_ENCODING);
            ctx.req_headers_snapshot
                .retain(|(k, _)| !k.eq_ignore_ascii_case("content-encoding"));
            ctx.req_content_encoding = None;
        }
    }

    if overflow_body.is_none() && (any_body_mutated || body_already_recorded) {
        normalize_materialized_request_framing(
            &mut req_parts.headers,
            &mut ctx.req_headers_snapshot,
            req_bytes.len(),
            any_body_mutated,
        );
    }

    if any_mutated && let Some(id) = ctx.flow_id {
        let _ = state.store.update_flow_request(
            id,
            req_parts.method.as_str().to_string(),
            ctx.original_scheme.clone(),
            ctx.original_sni_host.clone(),
            ctx.original_port,
            ctx.original_path_and_query.clone(),
            ctx.req_headers_snapshot.clone(),
            ctx.req_content_encoding.clone(),
            if any_body_mutated {
                Some(req_bytes.as_ref())
            } else {
                None
            },
        );
    }

    let final_body = match overflow_body.take() {
        Some(b) => b,
        None => {
            buffered_body = Some((req_bytes.clone(), false));
            ProxyReqBody::full(req_bytes)
        }
    };

    RequestScriptStepOutcome::Continue {
        req: Request::from_parts(req_parts, final_body),
        body_already_recorded,
        buffered_body,
        script_rule_id: any_ran_rule_id,
    }
}

enum ResponseStreamBody {
    Incoming(Incoming),
    Chained(ChainedIncomingBody),
}

#[allow(clippy::too_many_arguments)]
async fn finalize_upstream_response(
    mut res_parts: http::response::Parts,
    res_body: Incoming,
    mut response_headers: Vec<(String, String)>,
    flow_id: Option<u64>,
    started_at: Instant,
    ttfb_at: Instant,
    dns_connect_ms: u64,
    ttfb_ms: u64,
    downstream_is_h2: bool,
    response_bp_ctx: Option<ResponseBreakpointCtx>,
    response_script_ctx: Option<ResponseScriptCtx>,
    state: &Arc<ProxyRuntimeState>,
) -> Result<Response<ProxyBody>, DropConnectionError> {
    let initial_content_type = header_value_string(&res_parts.headers, header::CONTENT_TYPE);
    let is_sse = ws_sse::is_sse_content_type(initial_content_type.as_deref());

    let res_exceeds_script_limit = declared_content_length(&res_parts.headers)
        .is_some_and(|len| len > MAX_SCRIPT_BODY_BYTES as u64);

    if !is_sse
        && res_parts.status != StatusCode::SWITCHING_PROTOCOLS
        && let Some(script_ctx) = response_script_ctx
        && !res_exceeds_script_limit
    {
        match collect_bounded_incoming_body(res_body, MAX_SCRIPT_BODY_BYTES).await {
            BoundedIncomingBody::Collected {
                bytes: raw_res_bytes,
                total_wire,
                trailers: res_trailers,
            } => {
                if let Some(id) = flow_id
                    && !res_trailers.is_empty()
                {
                    state
                        .store
                        .append_trailers(id, BodyPart::Response, res_trailers);
                }

                let mut res_content_encoding =
                    header_value_string(&res_parts.headers, header::CONTENT_ENCODING);
                let decoded_utf8_opt = if raw_res_bytes.is_empty() {
                    Some(String::new())
                } else if is_uncompressed_encoding(res_content_encoding.as_deref()) {
                    std::str::from_utf8(&raw_res_bytes)
                        .ok()
                        .map(ToString::to_string)
                } else {
                    decode_body_bytes(
                        &raw_res_bytes,
                        res_content_encoding.as_deref(),
                        MAX_SCRIPT_BODY_BYTES,
                    )
                    .ok()
                    .and_then(|decoded| String::from_utf8(decoded).ok())
                };

                let mut current_body_str = decoded_utf8_opt.clone().unwrap_or_default();
                let mut any_script_ran_id: Option<String> = None;
                let mut any_body_mutated = false;

                for script in &script_ctx.scripts {
                    let outcome = state
                        .scripts
                        .run_on_response(
                            script.code.clone(),
                            flow_id,
                            Some(script.rule_id.clone()),
                            ScriptRequestInput {
                                method: script_ctx.req_method.clone(),
                                url: script_ctx.req_url.clone(),
                                headers: script_ctx.req_headers.clone(),
                                body: script_ctx.req_body_utf8.clone(),
                            },
                            ScriptResponseInput {
                                status: res_parts.status.as_u16(),
                                headers: response_headers.clone(),
                                body: current_body_str.clone(),
                            },
                        )
                        .await;

                    if outcome.error.is_some() {
                        continue;
                    }
                    if outcome.ran_callback {
                        any_script_ran_id = Some(script.rule_id.clone());
                    }
                    if !outcome.mutated {
                        continue;
                    }

                    if let Ok(st) = StatusCode::from_u16(outcome.status) {
                        res_parts.status = st;
                    }
                    if outcome.headers_mutated {
                        let mut next_map = HeaderMap::new();
                        let mut next_list = Vec::with_capacity(outcome.headers.len());
                        for (k, v) in outcome.headers {
                            if k.bytes().any(|b| b <= 0x20 || b >= 0x7f)
                                || v.bytes().any(|b| matches!(b, b'\r' | b'\n' | b'\0'))
                            {
                                continue;
                            }
                            if let (Ok(hn), Ok(hv)) = (
                                HeaderName::from_bytes(k.as_bytes()),
                                HeaderValue::from_str(&v),
                            ) {
                                next_map.append(hn, hv);
                                next_list.push((k, v));
                            }
                        }
                        if downstream_is_h2 {
                            strip_h2_forbidden_headers(&mut next_map);
                        }
                        res_parts.headers = next_map;
                        response_headers = next_list;
                    }
                    if outcome.body_mutated {
                        current_body_str = outcome.body;
                        any_body_mutated = true;
                    }
                }

                let (final_bytes, final_wire_len) = if any_body_mutated {
                    let b = Bytes::from(current_body_str.into_bytes());
                    res_parts.headers.remove(header::CONTENT_ENCODING);
                    res_parts.headers.remove(header::TRANSFER_ENCODING);
                    response_headers.retain(|(k, _)| {
                        !k.eq_ignore_ascii_case("content-encoding")
                            && !k.eq_ignore_ascii_case("transfer-encoding")
                            && !k.eq_ignore_ascii_case("content-length")
                    });
                    let len_str = b.len().to_string();
                    if let Ok(len_val) = HeaderValue::from_str(&len_str) {
                        res_parts.headers.insert(header::CONTENT_LENGTH, len_val);
                    }
                    response_headers.push(("Content-Length".to_string(), len_str));
                    res_content_encoding = None;
                    let w = b.len() as u64;
                    (b, w)
                } else {
                    (raw_res_bytes, total_wire)
                };

                if let Some(id) = flow_id
                    && !script_ctx.preserve_existing_rule_match
                    && let Some(ref script_rid) = any_script_ran_id
                {
                    state.store.set_flow_rule_match(
                        id,
                        Some(script_rid.clone()),
                        Some("script".to_string()),
                        None,
                    );
                }

                if let Some(mut bp_ctx) = response_bp_ctx
                    && state.breakpoints.can_pause()
                    && final_bytes.len() <= MAX_BREAKPOINT_BODY_BYTES
                {
                    if any_script_ran_id.is_some() {
                        bp_ctx.preserve_existing_rule_match = true;
                    }
                    return intercept_response_mid_flight(
                        res_parts,
                        response_headers,
                        final_bytes,
                        final_wire_len,
                        false,
                        flow_id,
                        started_at,
                        ttfb_at,
                        dns_connect_ms,
                        ttfb_ms,
                        downstream_is_h2,
                        bp_ctx,
                        state,
                    )
                    .await;
                }

                let final_status = res_parts.status.as_u16();
                let final_ct = header_value_string(&res_parts.headers, header::CONTENT_TYPE);
                if let Some(id) = flow_id {
                    state.store.set_response_head(
                        id,
                        final_status,
                        response_headers,
                        final_ct,
                        res_content_encoding.clone(),
                        Some(dns_connect_ms),
                        Some(ttfb_ms),
                    );
                    let _ = state.store.replace_body(
                        id,
                        BodyPart::Response,
                        &final_bytes,
                        res_content_encoding,
                        Some(final_wire_len),
                        false,
                    );
                    let total_ms =
                        u64::try_from(started_at.elapsed().as_millis()).unwrap_or(u64::MAX);
                    let transfer_ms =
                        u64::try_from(ttfb_at.elapsed().as_millis()).unwrap_or(u64::MAX);
                    if let Some(summary) = state.store.complete_flow(
                        id,
                        Some(final_status),
                        total_ms,
                        FlowTiming {
                            dns_connect_ms: Some(dns_connect_ms),
                            ttfb_ms: Some(ttfb_ms),
                            transfer_ms: Some(transfer_ms),
                            total_ms: Some(total_ms),
                        },
                        None,
                        false,
                    ) {
                        let _ = state.event_tx.send(summary);
                    }
                }
                return Ok(Response::from_parts(
                    res_parts,
                    ProxyBody::full(final_bytes),
                ));
            }
            BoundedIncomingBody::Overflowed {
                prefix,
                next_frame,
                remainder,
            } => {
                // Exceeded 4 MiB script body cap: stream untouched without stalling.
                let status_code = res_parts.status.as_u16();
                let content_type = initial_content_type;
                let content_encoding =
                    header_value_string(&res_parts.headers, header::CONTENT_ENCODING);
                let finish_ctx = if let Some(id) = flow_id {
                    state.store.set_response_head(
                        id,
                        status_code,
                        response_headers,
                        content_type,
                        content_encoding,
                        Some(dns_connect_ms),
                        Some(ttfb_ms),
                    );
                    Some(ResponseFinishCtx {
                        store: Arc::clone(&state.store),
                        flow_id: id,
                        started_at,
                        ttfb_at,
                        dns_connect_ms: Some(dns_connect_ms),
                        ttfb_ms: Some(ttfb_ms),
                        status_code,
                        app_radar: state
                            .app_radar_enabled
                            .load(Ordering::Relaxed)
                            .then(|| Arc::clone(&state.app_radar)),
                        event_tx: state.event_tx.clone(),
                    })
                } else {
                    None
                };
                let chained = ChainedIncomingBody::new(prefix, next_frame, remainder);
                let proxy_body = ProxyBody::tee_chained(TeeBody::new_response_with_sse(
                    chained,
                    Arc::clone(&state.store),
                    flow_id,
                    finish_ctx,
                    None,
                ));
                return Ok(Response::from_parts(res_parts, proxy_body));
            }
        }
    }

    let res_exceeds_bp_limit = declared_content_length(&res_parts.headers)
        .is_some_and(|len| len > MAX_BREAKPOINT_BODY_BYTES as u64);
    let stream_body = if !is_sse
        && res_parts.status != StatusCode::SWITCHING_PROTOCOLS
        && let Some(bp_ctx) = response_bp_ctx
        && state.breakpoints.can_pause()
        && !res_exceeds_bp_limit
    {
        match collect_bounded_incoming_body(res_body, MAX_BREAKPOINT_BODY_BYTES).await {
            BoundedIncomingBody::Collected {
                bytes: raw_res_bytes,
                total_wire,
                trailers: res_trailers,
            } => {
                if let Some(id) = flow_id
                    && !res_trailers.is_empty()
                {
                    state
                        .store
                        .append_trailers(id, BodyPart::Response, res_trailers);
                }
                return intercept_response_mid_flight(
                    res_parts,
                    response_headers,
                    raw_res_bytes,
                    total_wire,
                    false,
                    flow_id,
                    started_at,
                    ttfb_at,
                    dns_connect_ms,
                    ttfb_ms,
                    downstream_is_h2,
                    bp_ctx,
                    state,
                )
                .await;
            }
            BoundedIncomingBody::Overflowed {
                prefix,
                next_frame,
                remainder,
            } => {
                ResponseStreamBody::Chained(ChainedIncomingBody::new(prefix, next_frame, remainder))
            }
        }
    } else {
        ResponseStreamBody::Incoming(res_body)
    };

    let status_code = res_parts.status.as_u16();
    let content_type = initial_content_type;
    let content_encoding = header_value_string(&res_parts.headers, header::CONTENT_ENCODING);

    let finish_ctx = if let Some(id) = flow_id {
        state.store.set_response_head(
            id,
            status_code,
            response_headers,
            content_type,
            content_encoding.clone(),
            Some(dns_connect_ms),
            Some(ttfb_ms),
        );
        if is_sse {
            let _ = state.store.set_stream_kind(id, "sse");
        }
        Some(ResponseFinishCtx {
            store: Arc::clone(&state.store),
            flow_id: id,
            started_at,
            ttfb_at,
            dns_connect_ms: Some(dns_connect_ms),
            ttfb_ms: Some(ttfb_ms),
            status_code,
            app_radar: state
                .app_radar_enabled
                .load(Ordering::Relaxed)
                .then(|| Arc::clone(&state.app_radar)),
            event_tx: state.event_tx.clone(),
        })
    } else {
        None
    };

    let sse_ctx = if is_sse && flow_id.is_some() {
        Some(SseTeeCtx::new(content_encoding.as_deref()))
    } else {
        None
    };

    let proxy_body = match stream_body {
        ResponseStreamBody::Incoming(body) => ProxyBody::tee(TeeBody::new_response_with_sse(
            body,
            Arc::clone(&state.store),
            flow_id,
            finish_ctx,
            sse_ctx,
        )),
        ResponseStreamBody::Chained(body) => {
            ProxyBody::tee_chained(TeeBody::new_response_with_sse(
                body,
                Arc::clone(&state.store),
                flow_id,
                finish_ctx,
                sse_ctx,
            ))
        }
    };
    Ok(Response::from_parts(res_parts, proxy_body))
}

#[allow(clippy::too_many_arguments)]
async fn intercept_response_mid_flight(
    mut res_parts: http::response::Parts,
    orig_response_headers: Vec<(String, String)>,
    raw_res_bytes: Bytes,
    total_wire: u64,
    res_truncated: bool,
    flow_id: Option<u64>,
    started_at: Instant,
    ttfb_at: Instant,
    dns_connect_ms: u64,
    ttfb_ms: u64,
    downstream_is_h2: bool,
    bp_ctx: ResponseBreakpointCtx,
    state: &Arc<ProxyRuntimeState>,
) -> Result<Response<ProxyBody>, DropConnectionError> {
    let orig_status_code = res_parts.status.as_u16();
    let orig_content_type = header_value_string(&res_parts.headers, header::CONTENT_TYPE);
    let orig_content_encoding = header_value_string(&res_parts.headers, header::CONTENT_ENCODING);

    if let Some(id) = flow_id {
        state.store.set_response_head(
            id,
            orig_status_code,
            orig_response_headers.clone(),
            orig_content_type.clone(),
            orig_content_encoding.clone(),
            Some(dns_connect_ms),
            Some(ttfb_ms),
        );
        let _ = state.store.replace_body(
            id,
            BodyPart::Response,
            &raw_res_bytes,
            orig_content_encoding.clone(),
            Some(total_wire),
            res_truncated,
        );
    }

    if !state.breakpoints.can_pause() {
        if let Some(id) = flow_id {
            let total_ms = u64::try_from(started_at.elapsed().as_millis()).unwrap_or(u64::MAX);
            let transfer_ms = u64::try_from(ttfb_at.elapsed().as_millis()).unwrap_or(u64::MAX);
            if let Some(summary) = state.store.complete_flow(
                id,
                Some(orig_status_code),
                total_ms,
                FlowTiming {
                    dns_connect_ms: Some(dns_connect_ms),
                    ttfb_ms: Some(ttfb_ms),
                    transfer_ms: Some(transfer_ms),
                    total_ms: Some(total_ms),
                },
                None,
                false,
            ) {
                let _ = state.event_tx.send(summary);
            }
        }
        return Ok(Response::from_parts(
            res_parts,
            ProxyBody::full(raw_res_bytes),
        ));
    }

    if let Some(id) = flow_id {
        if !bp_ctx.preserve_existing_rule_match {
            state.store.set_flow_rule_match(
                id,
                Some(bp_ctx.rule_id.clone()),
                Some("breakpoint".to_string()),
                None,
            );
        }
        if let Some(summary) = state.store.set_flow_state(id, FlowState::Paused) {
            let _ = state.event_tx.send(summary);
        }
    }

    let (req_body_utf8, req_body_base64, req_body_truncated) =
        if let Some((ref req_bytes, req_trunc)) = bp_ctx.request_body {
            build_breakpoint_body_preview(
                req_bytes,
                bp_ctx.request_content_encoding.as_deref(),
                req_trunc,
            )
        } else if let Some(id) = flow_id {
            match state.store.read_body_bytes(id, BodyPart::Request) {
                Ok(stored_req) if !stored_req.is_empty() => build_breakpoint_body_preview(
                    &stored_req,
                    bp_ctx.request_content_encoding.as_deref(),
                    false,
                ),
                _ => (None, None, false),
            }
        } else {
            (None, None, false)
        };

    let (res_body_utf8, res_body_base64, res_preview_truncated) = build_breakpoint_body_preview(
        &raw_res_bytes,
        orig_content_encoding.as_deref(),
        res_truncated,
    );

    let draft = PausedBreakpointDraft {
        flow_id: flow_id.unwrap_or(0),
        rule_id: bp_ctx.rule_id,
        phase: BreakpointPhase::Response,
        method: bp_ctx.method,
        url: bp_ctx.url,
        request_headers: bp_ctx.request_headers,
        request_body_utf8: req_body_utf8,
        request_body_base64: req_body_base64,
        request_body_truncated: req_body_truncated,
        status_code: Some(orig_status_code),
        response_headers: orig_response_headers.clone(),
        response_body_utf8: res_body_utf8,
        response_body_base64: res_body_base64,
        response_body_truncated: res_preview_truncated,
    };

    let disconnect_ctx = flow_id.map(|id| DisconnectCleanupCtx {
        store: Arc::clone(&state.store),
        flow_id: id,
        event_tx: state.event_tx.clone(),
        started_at,
    });

    let outcome = state
        .breakpoints
        .pause_and_wait(draft, disconnect_ctx)
        .await;

    match outcome {
        PauseOutcome::Bypassed
        | PauseOutcome::Resolved(BreakpointResolution::Forward)
        | PauseOutcome::TimedOut(BreakpointResolution::Forward) => {
            if let Some(id) = flow_id {
                let total_ms = u64::try_from(started_at.elapsed().as_millis()).unwrap_or(u64::MAX);
                let transfer_ms = u64::try_from(ttfb_at.elapsed().as_millis()).unwrap_or(u64::MAX);
                if let Some(summary) = state.store.complete_flow(
                    id,
                    Some(orig_status_code),
                    total_ms,
                    FlowTiming {
                        dns_connect_ms: Some(dns_connect_ms),
                        ttfb_ms: Some(ttfb_ms),
                        transfer_ms: Some(transfer_ms),
                        total_ms: Some(total_ms),
                    },
                    None,
                    false,
                ) {
                    let _ = state.event_tx.send(summary);
                }
            }
            Ok(Response::from_parts(
                res_parts,
                ProxyBody::full(raw_res_bytes),
            ))
        }
        PauseOutcome::Resolved(BreakpointResolution::Abort { status_code }) => {
            build_breakpoint_abort_response(
                state,
                flow_id,
                started_at,
                status_code,
                false,
                downstream_is_h2,
            )
        }
        PauseOutcome::TimedOut(BreakpointResolution::Abort { status_code }) => {
            build_breakpoint_abort_response(
                state,
                flow_id,
                started_at,
                status_code,
                true,
                downstream_is_h2,
            )
        }
        PauseOutcome::Resolved(BreakpointResolution::Modify {
            status_code,
            headers,
            body_text,
            body_base64,
            ..
        })
        | PauseOutcome::TimedOut(BreakpointResolution::Modify {
            status_code,
            headers,
            body_text,
            body_base64,
            ..
        }) => {
            let final_status = status_code
                .and_then(|c| StatusCode::from_u16(c).ok())
                .unwrap_or(res_parts.status);
            res_parts.status = final_status;

            let mut body_mutated = false;
            let final_body_bytes = if let Some(b64) = body_base64 {
                match BASE64_STANDARD.decode(b64.trim()) {
                    Ok(decoded) => {
                        body_mutated = true;
                        Bytes::from(decoded)
                    }
                    Err(_) => raw_res_bytes,
                }
            } else if let Some(txt) = body_text {
                body_mutated = true;
                Bytes::from(txt.into_bytes())
            } else {
                raw_res_bytes
            };

            let final_headers = build_effective_response_headers(
                &orig_response_headers,
                headers.as_deref(),
                body_mutated,
                final_body_bytes.len(),
            )
            .unwrap_or_else(|_| orig_response_headers.clone());

            res_parts.headers.clear();
            res_parts.extensions.clear();
            for (k, v) in &final_headers {
                if let (Ok(name), Ok(val)) = (
                    HeaderName::from_bytes(k.as_bytes()),
                    HeaderValue::from_str(v),
                ) {
                    res_parts.headers.append(name, val);
                }
            }
            if downstream_is_h2 {
                strip_h2_forbidden_headers(&mut res_parts.headers);
                res_parts.version = Version::HTTP_2;
            } else {
                res_parts.version = Version::HTTP_11;
            }

            let final_content_type = header_value_string(&res_parts.headers, header::CONTENT_TYPE);
            let final_content_encoding = if body_mutated {
                None
            } else {
                header_value_string(&res_parts.headers, header::CONTENT_ENCODING)
            };

            if let Some(id) = flow_id {
                state.store.set_response_head(
                    id,
                    final_status.as_u16(),
                    final_headers,
                    final_content_type,
                    final_content_encoding.clone(),
                    Some(dns_connect_ms),
                    Some(ttfb_ms),
                );
                if body_mutated {
                    let _ = state.store.replace_body(
                        id,
                        BodyPart::Response,
                        &final_body_bytes,
                        final_content_encoding,
                        Some(final_body_bytes.len() as u64),
                        false,
                    );
                }
                let total_ms = u64::try_from(started_at.elapsed().as_millis()).unwrap_or(u64::MAX);
                let transfer_ms = u64::try_from(ttfb_at.elapsed().as_millis()).unwrap_or(u64::MAX);
                if let Some(summary) = state.store.complete_flow(
                    id,
                    Some(final_status.as_u16()),
                    total_ms,
                    FlowTiming {
                        dns_connect_ms: Some(dns_connect_ms),
                        ttfb_ms: Some(ttfb_ms),
                        transfer_ms: Some(transfer_ms),
                        total_ms: Some(total_ms),
                    },
                    None,
                    false,
                ) {
                    let _ = state.event_tx.send(summary);
                }
            }

            Ok(Response::from_parts(
                res_parts,
                ProxyBody::full(final_body_bytes),
            ))
        }
    }
}

pub(crate) fn resolve_effective_upstream_proxy(
    state: &ProxyRuntimeState,
    dns_spoof_ip: Option<IpAddr>,
) -> Option<Arc<UpstreamProxyConfig>> {
    let active_proxy = state.active_upstream_proxy.load_full()?;
    if let Some(ip) = dns_spoof_ip
        && dns_spoof::should_dial_direct(ip, true)
    {
        return None;
    }
    Some(active_proxy)
}

async fn drain_request_body_to_store(
    mut body: ProxyReqBody,
    store: &FlowStore,
    flow_id: Option<u64>,
) {
    while let Some(frame_res) = body.frame().await {
        let Ok(frame) = frame_res else {
            break;
        };
        if let Some(id) = flow_id {
            if let Some(data) = frame.data_ref() {
                let _ = store.append_body_chunk(id, BodyPart::Request, data);
            }
            if let Some(trailers) = frame.trailers_ref() {
                let pairs: Vec<(String, String)> = trailers
                    .iter()
                    .map(|(k, v)| {
                        (
                            k.as_str().to_string(),
                            String::from_utf8_lossy(v.as_bytes()).into_owned(),
                        )
                    })
                    .collect();
                store.append_trailers(id, BodyPart::Request, pairs);
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn finish_synthetic_flow(
    state: &ProxyRuntimeState,
    flow_id: Option<u64>,
    started_at: Instant,
    matched_rule_id: Option<String>,
    matched_rule_action: Option<String>,
    effective_upstream_url: Option<String>,
    status_code: u16,
    response_headers: Vec<(String, String)>,
    content_type: Option<String>,
    body_bytes: &[u8],
    error: Option<String>,
) {
    let Some(id) = flow_id else {
        return;
    };
    state.store.set_flow_rule_match(
        id,
        matched_rule_id,
        matched_rule_action,
        effective_upstream_url,
    );
    let elapsed_ms = u64::try_from(started_at.elapsed().as_millis()).unwrap_or(0);
    state.store.set_response_head(
        id,
        status_code,
        response_headers,
        content_type,
        None,
        Some(0),
        Some(elapsed_ms),
    );
    if !body_bytes.is_empty() {
        let _ = state
            .store
            .append_body_chunk(id, BodyPart::Response, body_bytes);
    }
    if let Some(summary) = state.store.complete_flow(
        id,
        Some(status_code),
        elapsed_ms,
        FlowTiming {
            dns_connect_ms: Some(0),
            ttfb_ms: Some(elapsed_ms),
            transfer_ms: Some(0),
            total_ms: Some(elapsed_ms),
        },
        error,
        false,
    ) {
        if state.app_radar_enabled.load(Ordering::Relaxed)
            && let Some(pid) = summary.client_pid
        {
            state.app_radar.record_flow_bytes(
                pid,
                summary.req_body_bytes.max(1),
                summary.res_body_bytes.max(1),
            );
        }
        let _ = state.event_tx.send(summary);
    }
}

fn strip_proxy_auth_snapshot(mut headers: Vec<(String, String)>) -> Vec<(String, String)> {
    headers.retain(|(k, _)| !k.eq_ignore_ascii_case("proxy-authorization"));
    headers
}

pub(crate) async fn connect_upstream_tcp_or_tunnel(
    target_host: &str,
    target_port: u16,
    dns_spoof_ip: Option<IpAddr>,
    state: &ProxyRuntimeState,
) -> Result<UpstreamStream, (StatusCode, String)> {
    let upstream_proxy = resolve_effective_upstream_proxy(state, dns_spoof_ip);
    let Some(proxy_cfg) = upstream_proxy else {
        let connect_fut = async {
            if let Some(ip) = dns_spoof_ip {
                TcpStream::connect(SocketAddr::new(ip, target_port)).await
            } else {
                TcpStream::connect((target_host, target_port)).await
            }
        };
        return match tokio::time::timeout(UPSTREAM_CONNECT_TIMEOUT, connect_fut).await {
            Ok(Ok(stream)) => {
                if is_peer_self_loop(&stream, state) {
                    drop(stream);
                    return Err((
                        StatusCode::LOOP_DETECTED,
                        "508 Loop Detected: outbound peer resolved to Netpane local listener"
                            .to_string(),
                    ));
                }
                let _ = stream.set_nodelay(true);
                Ok(UpstreamStream::Tcp(stream))
            }
            Ok(Err(err)) => Err((StatusCode::BAD_GATEWAY, format!("502 Bad Gateway: {err}"))),
            Err(_) => Err((
                StatusCode::GATEWAY_TIMEOUT,
                "504 Gateway Timeout: upstream connect timed out".to_string(),
            )),
        };
    };

    if is_self_loop(&proxy_cfg.host, proxy_cfg.port, state) {
        return Err((
            StatusCode::LOOP_DETECTED,
            "508 Loop Detected: upstream proxy self-loop guard triggered".to_string(),
        ));
    }

    let transport = dial_proxy_transport(
        &proxy_cfg,
        Arc::clone(&state.upstream_tls_config_h1),
        UPSTREAM_CONNECT_TIMEOUT,
    )
    .await
    .map_err(crate::upstream::UpstreamDialError::into_status_msg)?;

    establish_proxy_tunnel(
        transport.stream,
        &proxy_cfg,
        target_host,
        target_port,
        dns_spoof_ip,
        UPSTREAM_CONNECT_TIMEOUT,
    )
    .await
    .map_err(crate::upstream::UpstreamDialError::into_status_msg)
}

pub(crate) enum ThrottleBinding {
    Passthrough,
    Static(ThrottleProfile),
    GlobalLive,
}

pub(crate) async fn dial_upstream_tls(
    dial_host: &str,
    sni_host: &str,
    port: u16,
    offer_h2: bool,
    dns_spoof_ip: Option<IpAddr>,
    state: &ProxyRuntimeState,
) -> Result<tokio_rustls::client::TlsStream<ThrottledIo<UpstreamStream>>, (StatusCode, String)> {
    dial_upstream_tls_with_throttle(
        dial_host,
        sni_host,
        port,
        offer_h2,
        dns_spoof_ip,
        ThrottleBinding::Passthrough,
        state,
    )
    .await
}

pub(crate) async fn dial_upstream_tls_with_throttle(
    dial_host: &str,
    sni_host: &str,
    port: u16,
    offer_h2: bool,
    dns_spoof_ip: Option<IpAddr>,
    throttle_binding: ThrottleBinding,
    state: &ProxyRuntimeState,
) -> Result<tokio_rustls::client::TlsStream<ThrottledIo<UpstreamStream>>, (StatusCode, String)> {
    let raw_tcp = connect_upstream_tcp_or_tunnel(dial_host, port, dns_spoof_ip, state).await?;
    let tcp = match throttle_binding {
        ThrottleBinding::Passthrough => ThrottledIo::passthrough(raw_tcp),
        ThrottleBinding::Static(profile) => ThrottledIo::new(raw_tcp, &profile),
        ThrottleBinding::GlobalLive => ThrottledIo::new_live_with_notify(
            raw_tcp,
            Arc::clone(&state.throttle),
            Arc::clone(&state.throttle_notify),
        ),
    };

    let server_name = parse_server_name(sni_host)
        .or_else(|| parse_server_name(dial_host))
        .ok_or_else(|| {
            (
                StatusCode::BAD_GATEWAY,
                format!("502 Bad Gateway: invalid TLS server name '{sni_host}'"),
            )
        })?;

    let tls_cfg = if offer_h2 {
        Arc::clone(&state.upstream_tls_config_h2)
    } else {
        Arc::clone(&state.upstream_tls_config_h1)
    };
    let connector = TlsConnector::from(tls_cfg);
    match tokio::time::timeout(
        UPSTREAM_CONNECT_TIMEOUT,
        connector.connect(server_name, tcp),
    )
    .await
    {
        Ok(Ok(tls)) => Ok(tls),
        Ok(Err(err)) => Err((
            StatusCode::BAD_GATEWAY,
            format!("502 Bad Gateway: upstream TLS failed: {err}"),
        )),
        Err(_) => Err((
            StatusCode::GATEWAY_TIMEOUT,
            "504 Gateway Timeout: upstream TLS timed out".to_string(),
        )),
    }
}

fn schedule_h1_return(
    pool: Arc<UpstreamPool>,
    key: PoolKey,
    mut sender: client_h1::SendRequest<TeeBody<ProxyReqBody>>,
    wire_queue: WireHeaderQueue,
) {
    tokio::spawn(async move {
        if tokio::time::timeout(Duration::from_secs(30), sender.ready())
            .await
            .is_ok_and(|res| res.is_ok())
        {
            pool.put_h1(key, sender, wire_queue);
        }
    });
}

fn parse_server_name(host: &str) -> Option<ServerName<'static>> {
    let normalized = normalize_cert_host(host);
    if normalized.is_empty() {
        return None;
    }
    ServerName::try_from(normalized).ok()
}

pub(crate) fn format_eval_url(scheme: &str, host: &str, port: u16, path_and_query: &str) -> String {
    let stripped = strip_ipv6_brackets(host);
    let authority = if stripped.contains(':') {
        format!("[{stripped}]:{port}")
    } else {
        format!("{stripped}:{port}")
    };
    let pq = if path_and_query.starts_with('/') {
        path_and_query
    } else {
        "/"
    };
    format!("{scheme}://{authority}{pq}")
}

fn record_loop_detected_existing_flow(
    state: &ProxyRuntimeState,
    flow_id: Option<u64>,
    started_at: Instant,
) {
    if let Some(id) = flow_id {
        let elapsed_ms = u64::try_from(started_at.elapsed().as_millis()).unwrap_or(0);
        if let Some(summary) = state.store.complete_flow(
            id,
            Some(StatusCode::LOOP_DETECTED.as_u16()),
            elapsed_ms,
            FlowTiming {
                dns_connect_ms: None,
                ttfb_ms: Some(elapsed_ms),
                transfer_ms: Some(0),
                total_ms: Some(elapsed_ms),
            },
            Some("loop detected".to_string()),
            false,
        ) {
            let _ = state.event_tx.send(summary);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn record_connect_failure(
    state: &ProxyRuntimeState,
    host: &str,
    port: u16,
    peer_addr: SocketAddr,
    started_at: Instant,
    started_at_ms: u64,
    request_headers: Vec<(String, String)>,
    sni: Option<String>,
    status_code: u16,
    err_msg: String,
) {
    if state.capture_paused.load(Ordering::Relaxed) {
        return;
    }
    let flow_id = state.store.create_flow(NewFlowInput {
        kind: FlowKind::ConnectTunnel,
        method: "CONNECT".to_string(),
        scheme: "https".to_string(),
        host: host.to_string(),
        port,
        path: String::new(),
        client_addr: peer_addr.to_string(),
        started_at_ms,
        request_headers,
        request_content_encoding: None,
    });
    if let Some(sni_host) = sni {
        state.store.set_sni(flow_id, sni_host);
    }
    let elapsed_ms = u64::try_from(started_at.elapsed().as_millis()).unwrap_or(u64::MAX);
    if let Some(summary) = state.store.complete_flow(
        flow_id,
        Some(status_code),
        elapsed_ms,
        FlowTiming {
            dns_connect_ms: Some(elapsed_ms),
            ttfb_ms: None,
            transfer_ms: None,
            total_ms: Some(elapsed_ms),
        },
        Some(err_msg),
        true,
    ) {
        let _ = state.event_tx.send(summary);
    }
}

fn record_gateway_error(
    state: &ProxyRuntimeState,
    flow_id: Option<u64>,
    started_at: Instant,
    err_msg: &str,
) {
    if let Some(id) = flow_id {
        let elapsed_ms = u64::try_from(started_at.elapsed().as_millis()).unwrap_or(u64::MAX);
        if let Some(summary) = state.store.complete_flow(
            id,
            Some(StatusCode::BAD_GATEWAY.as_u16()),
            elapsed_ms,
            FlowTiming {
                dns_connect_ms: Some(elapsed_ms),
                ttfb_ms: None,
                transfer_ms: None,
                total_ms: Some(elapsed_ms),
            },
            Some(err_msg.to_string()),
            true,
        ) {
            let _ = state.event_tx.send(summary);
        }
    }
}

fn parse_http_target(uri: &Uri, headers: &HeaderMap) -> Option<HttpTarget> {
    let origin_path = uri
        .path_and_query()
        .map_or_else(|| "/".to_string(), |pq| pq.as_str().to_string());

    if let Some(host_raw) = uri.host() {
        let scheme = uri
            .scheme_str()
            .map_or_else(|| "http".to_string(), str::to_ascii_lowercase);
        let default_port = if scheme == "https" || scheme == "wss" {
            443
        } else {
            80
        };
        let port = uri.port_u16().unwrap_or(default_port);
        let host = strip_ipv6_brackets(host_raw).to_string();
        return Some(HttpTarget {
            scheme,
            host,
            port,
            origin_path,
        });
    }

    let host_header = headers.get(header::HOST)?.to_str().ok()?.trim();
    if host_header.is_empty() {
        return None;
    }
    let (host, port) = parse_host_port(host_header, 80)?;
    Some(HttpTarget {
        scheme: "http".to_string(),
        host,
        port,
        origin_path,
    })
}

fn parse_connect_authority(uri: &Uri, headers: &HeaderMap) -> Option<(String, u16)> {
    if let Some(auth) = uri.authority() {
        let host = strip_ipv6_brackets(auth.host()).to_string();
        if !host.is_empty() {
            let port = auth.port_u16().unwrap_or(443);
            return Some((host, port));
        }
    }
    let host_header = headers.get(header::HOST)?.to_str().ok()?.trim();
    parse_host_port(host_header, 443)
}

fn parse_host_port(authority: &str, default_port: u16) -> Option<(String, u16)> {
    let trimmed = authority.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        let (host, after) = rest.split_once(']')?;
        if host.is_empty() {
            return None;
        }
        let port = match after {
            "" => default_port,
            s => s.strip_prefix(':')?.parse::<u16>().ok()?,
        };
        return Some((host.to_string(), port));
    }
    if let Some((host, port_str)) = trimmed.rsplit_once(':')
        && !host.contains(':')
        && let Ok(port) = port_str.parse::<u16>()
    {
        if host.is_empty() {
            return None;
        }
        return Some((host.to_string(), port));
    }
    Some((trimmed.to_string(), default_port))
}

pub(crate) fn strip_ipv6_brackets(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host)
}

pub(crate) fn format_host_header(host: &str, port: u16, scheme: &str) -> String {
    map_remote::format_authority(host, port, scheme)
}

fn is_netpane_local_port(
    port: u16,
    proxy_ipv4_port: u16,
    proxy_ipv6_port: Option<u16>,
    control_port: u16,
    lan_port: Option<u16>,
) -> bool {
    if port == 0 {
        return false;
    }
    port == proxy_ipv4_port
        || proxy_ipv6_port.is_some_and(|p| p == port)
        || (control_port != 0 && port == control_port)
        || lan_port.is_some_and(|p| p == port)
}

fn is_self_loop_target_with_lan_ips(
    host: &str,
    port: u16,
    proxy_ipv4_port: u16,
    proxy_ipv6_port: Option<u16>,
    control_port: u16,
    lan_port: Option<u16>,
    lan_ips: &[IpAddr],
) -> bool {
    if !is_netpane_local_port(
        port,
        proxy_ipv4_port,
        proxy_ipv6_port,
        control_port,
        lan_port,
    ) {
        return false;
    }
    let normalized = strip_ipv6_brackets(host)
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if normalized == "localhost" || normalized.ends_with(".localhost") {
        return true;
    }
    if let Ok(ip) = normalized.parse::<IpAddr>() {
        let canonical = ip.to_canonical();
        return canonical.is_loopback()
            || canonical.is_unspecified()
            || lan_ips.contains(&canonical);
    }
    false
}

#[cfg(test)]
fn is_self_loop_target(
    host: &str,
    port: u16,
    proxy_ipv4_port: u16,
    proxy_ipv6_port: Option<u16>,
    control_port: u16,
) -> bool {
    is_self_loop_target_with_lan_ips(
        host,
        port,
        proxy_ipv4_port,
        proxy_ipv6_port,
        control_port,
        None,
        &[],
    )
}

pub(crate) fn is_self_loop(host: &str, port: u16, state: &ProxyRuntimeState) -> bool {
    let lan_port = state.mobile.lan_listen_port();
    let lan_ips = state.mobile.lan_ip_addrs();
    is_self_loop_target_with_lan_ips(
        host,
        port,
        state.proxy_ipv4_addr.port(),
        state.proxy_ipv6_addr.map(|a| a.port()),
        state.control_addr.port(),
        lan_port,
        &lan_ips,
    )
}

pub(crate) fn is_peer_self_loop(stream: &TcpStream, state: &ProxyRuntimeState) -> bool {
    let Ok(peer) = stream.peer_addr() else {
        return false;
    };
    let canonical = peer.ip().to_canonical();
    let lan_ips = state.mobile.lan_ip_addrs();
    if !(canonical.is_loopback() || canonical.is_unspecified() || lan_ips.contains(&canonical)) {
        return false;
    }
    is_netpane_local_port(
        peer.port(),
        state.proxy_ipv4_addr.port(),
        state.proxy_ipv6_addr.map(|a| a.port()),
        state.control_addr.port(),
        state.mobile.lan_listen_port(),
    )
}

fn count_netpane_hops(headers: &HeaderMap) -> u32 {
    let mut total = 0u32;
    for val in headers.get_all(HEADER_X_NETPANE_HOP) {
        if let Ok(s) = val.to_str() {
            if let Ok(n) = s.trim().parse::<u32>() {
                total = total.saturating_add(n.max(1));
            } else {
                total = total.saturating_add(1);
            }
        } else {
            total = total.saturating_add(1);
        }
    }
    total
}

fn request_accepts_sse(headers: &HeaderMap) -> bool {
    headers.get_all(header::ACCEPT).iter().any(|val| {
        val.to_str()
            .is_ok_and(|s| contains_ignore_ascii_case(s, "text/event-stream"))
    })
}

fn prepare_stream_outbound_headers(headers: &mut HeaderMap, is_ws_upgrade: bool) {
    if is_ws_upgrade {
        headers.remove("sec-websocket-extensions");
    }
    if request_accepts_sse(headers) {
        headers.remove(header::ACCEPT_ENCODING);
    }
}

fn strip_proxy_hop_headers(headers: &mut HeaderMap) {
    let mut nominated: Vec<HeaderName> = Vec::new();
    for val in headers.get_all(header::CONNECTION) {
        if let Ok(s) = val.to_str() {
            for token in s.split(',') {
                let name = token.trim();
                if !name.is_empty()
                    && !name.eq_ignore_ascii_case("close")
                    && !name.eq_ignore_ascii_case("keep-alive")
                    && !name.eq_ignore_ascii_case("upgrade")
                    && let Ok(hdr_name) = HeaderName::from_bytes(name.as_bytes())
                {
                    nominated.push(hdr_name);
                }
            }
        }
    }
    for name in nominated {
        headers.remove(name);
    }
    headers.remove("proxy-connection");
    headers.remove(header::PROXY_AUTHENTICATE);
    headers.remove(header::PROXY_AUTHORIZATION);
}

fn strip_h2_forbidden_headers(headers: &mut HeaderMap) {
    headers.remove(header::CONNECTION);
    headers.remove("keep-alive");
    headers.remove("proxy-connection");
    headers.remove(header::TRANSFER_ENCODING);
    headers.remove(header::UPGRADE);
    if let Some(te) = headers.get(header::TE)
        && !te
            .to_str()
            .is_ok_and(|s| s.trim().eq_ignore_ascii_case("trailers"))
    {
        headers.remove(header::TE);
    }
}

pub(crate) fn collect_headers(headers: &HeaderMap) -> Vec<(String, String)> {
    headers
        .iter()
        .map(|(k, v)| {
            (
                k.as_str().to_string(),
                String::from_utf8_lossy(v.as_bytes()).into_owned(),
            )
        })
        .collect()
}

pub(crate) fn header_value_string(headers: &HeaderMap, name: HeaderName) -> Option<String> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(ToString::to_string)
}

fn text_response(status: StatusCode, body: &str) -> Response<ProxyBody> {
    text_response_versioned(status, body, false)
}

fn text_response_versioned(
    status: StatusCode,
    body: &str,
    downstream_is_h2: bool,
) -> Response<ProxyBody> {
    let mut resp = Response::new(ProxyBody::full(body.as_bytes().to_vec()));
    *resp.status_mut() = status;
    *resp.version_mut() = if downstream_is_h2 {
        Version::HTTP_2
    } else {
        Version::HTTP_11
    };
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    resp
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn self_loop_guard_blocks_ipv4_mapped_sub_localhost_and_control_port() {
        let proxy_v4 = 9090;
        let proxy_v6 = Some(9090);
        let control = 9091;

        for host in [
            "127.0.0.1",
            "127.0.0.2",
            "::1",
            "[::1]",
            "::ffff:127.0.0.1",
            "[::ffff:127.0.0.1]",
            "::ffff:0.0.0.0",
            "localhost",
            "LOCALHOST.",
            "sub.localhost",
            "a.b.localhost.",
            "0.0.0.0",
            "::",
        ] {
            assert!(
                is_self_loop_target(host, proxy_v4, proxy_v4, proxy_v6, control),
                "expected self-loop on proxy port for host '{host}'"
            );
            assert!(
                is_self_loop_target(host, control, proxy_v4, proxy_v6, control),
                "expected self-loop on control port for host '{host}'"
            );
            assert!(
                !is_self_loop_target(host, 4000, proxy_v4, proxy_v6, control),
                "did not expect self-loop on unrelated port for host '{host}'"
            );
        }

        assert!(!is_self_loop_target(
            "notlocalhost.example",
            proxy_v4,
            proxy_v4,
            proxy_v6,
            control
        ));
        assert!(!is_self_loop_target(
            "example.com",
            control,
            proxy_v4,
            proxy_v6,
            control
        ));
    }

    #[test]
    fn self_loop_guard_blocks_lan_ip_on_lan_and_proxy_ports() {
        let proxy_v4 = 9090;
        let proxy_v6 = Some(9090);
        let control = 9092;
        let lan_port = Some(9091);
        let lan_ip = IpAddr::V4(std::net::Ipv4Addr::new(192, 168, 1, 42));
        let lan_ips = [lan_ip];

        for host in [
            "192.168.1.42",
            "::ffff:192.168.1.42",
            "[::ffff:192.168.1.42]",
        ] {
            assert!(
                is_self_loop_target_with_lan_ips(
                    host, proxy_v4, proxy_v4, proxy_v6, control, lan_port, &lan_ips
                ),
                "expected self-loop for {host}:{proxy_v4}"
            );
            assert!(
                is_self_loop_target_with_lan_ips(
                    host, 9091, proxy_v4, proxy_v6, control, lan_port, &lan_ips
                ),
                "expected self-loop for {host}:9091"
            );
            assert!(
                !is_self_loop_target_with_lan_ips(
                    host, 4000, proxy_v4, proxy_v6, control, lan_port, &lan_ips
                ),
                "did not expect self-loop for {host}:4000"
            );
        }

        // Unrelated remote IP on lan_port must NOT trigger self-loop.
        assert!(!is_self_loop_target_with_lan_ips(
            "192.168.1.99",
            9091,
            proxy_v4,
            proxy_v6,
            control,
            lan_port,
            &lan_ips
        ));
    }
}
