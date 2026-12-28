pub mod app_radar;
pub mod compose;
pub mod control;
pub mod interceptors;
pub mod mcp;
pub mod mobile;
pub mod probe;
pub mod proxy;
pub mod rules_persist;
pub mod rules_table;
pub mod sysproxy;
pub mod tee_body;
pub mod tls;
pub mod upstream;
pub mod wire_headers;
pub mod ws_sse;

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};

use arc_swap::{ArcSwap, ArcSwapOption};
use flow_store::{FlowStore, FlowStoreError, StoreConfig};
use proxy_domain::{
    BreakpointResolution, BreakpointsSnapshot, CaCertStatus, ComposeRequestSpec,
    ComposeResponseResult, EngineInfo, FlowFilterQuery, FlowQueryResponse, FlowRowSummary,
    McpServerStatus, MobilePortalStatus, RuleEntry, RulesSnapshot, RuntimeDiscovery,
    ScriptConsoleEntry, ScriptTestRequest, ScriptTestResponse, SystemProxyStatus,
    TerminalEnvBundle, ThrottleProfile, UpdateBreakpointSettingsRequest, UpstreamProxyConfig,
    WaitForFlowRequest,
};
use rustls::KeyLog;
use tokio::net::TcpListener;
use tokio::sync::{broadcast, watch};
use tokio::task::JoinHandle;

use crate::control::{
    bind_control_listener, generate_auth_token, remove_runtime_discovery, resolve_ca_dir,
    resolve_runtime_dir, run_control_listener, write_runtime_discovery_atomic,
};
use crate::interceptors::breakpoints::{BreakpointManager, BreakpointResolveError};
use crate::interceptors::script_js::ScriptEngine;
use crate::mcp::{McpRuntimeMetrics, WaitForFlowResponse};
use crate::mobile::MobileLanManager;
use crate::proxy::{ProxyRuntimeState, UpstreamPool, now_unix_ms, run_proxy_listener};
use crate::rules_table::RuleTableStore;
use crate::sysproxy::{PinnedHostsStore, SystemProxyManager};
use crate::tls::{
    CertificateAuthority, FileKeyLog, TlsError, build_upstream_tls_config_with_alpn,
    ensure_crypto_provider,
};

pub const DEFAULT_PROXY_PORT: u16 = 9090;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyEngineConfig {
    pub listen_port: u16,
    pub bind_ipv6_loopback: bool,
}

impl Default for ProxyEngineConfig {
    fn default() -> Self {
        Self {
            listen_port: DEFAULT_PROXY_PORT,
            bind_ipv6_loopback: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyServerConfig {
    pub listen_port: u16,
    pub bind_ipv6_loopback: bool,
    pub control_port: u16,
    pub runtime_dir: Option<PathBuf>,
    pub ca_dir: Option<PathBuf>,
    pub max_flows: usize,
    pub max_body_capture_bytes: usize,
    pub ssl_proxying_enabled: bool,
    pub honor_system_bypass: bool,
    pub initial_rules: Vec<RuleEntry>,
    pub ssl_keylog_file: Option<PathBuf>,
    pub insecure_upstream: bool,
    pub upstream_proxy: Option<UpstreamProxyConfig>,
    pub enable_control_listener: bool,
}

impl Default for ProxyServerConfig {
    fn default() -> Self {
        Self {
            listen_port: DEFAULT_PROXY_PORT,
            bind_ipv6_loopback: true,
            control_port: 0,
            runtime_dir: None,
            ca_dir: None,
            max_flows: flow_store::DEFAULT_MAX_FLOWS,
            max_body_capture_bytes: flow_store::DEFAULT_MAX_BODY_CAPTURE_BYTES,
            ssl_proxying_enabled: true,
            honor_system_bypass: true,
            initial_rules: Vec::new(),
            ssl_keylog_file: None,
            insecure_upstream: false,
            upstream_proxy: None,
            enable_control_listener: true,
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ProxyEngineError {
    #[error("invalid listen port: {0}")]
    InvalidPort(u16),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("flow store error: {0}")]
    Store(#[from] FlowStoreError),
    #[error("TLS error: {0}")]
    Tls(#[from] TlsError),
}

#[derive(Debug, Clone)]
pub struct ProxyEngine {
    config: ProxyEngineConfig,
    shutdown_tx: watch::Sender<bool>,
}

impl ProxyEngine {
    pub fn new(config: ProxyEngineConfig) -> Result<Self, ProxyEngineError> {
        if config.listen_port == 0 {
            return Err(ProxyEngineError::InvalidPort(config.listen_port));
        }
        let (shutdown_tx, _rx) = watch::channel(false);
        Ok(Self {
            config,
            shutdown_tx,
        })
    }

    #[must_use]
    pub fn config(&self) -> &ProxyEngineConfig {
        &self.config
    }

    #[must_use]
    pub fn info(&self) -> EngineInfo {
        EngineInfo {
            default_port: self.config.listen_port,
            ..engine_info()
        }
    }

    #[must_use]
    pub fn subscribe_shutdown(&self) -> watch::Receiver<bool> {
        self.shutdown_tx.subscribe()
    }

    pub fn request_shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }
}

struct BoundListeners {
    ipv4_listener: TcpListener,
    ipv4_addr: SocketAddr,
    ipv6_listener: Option<TcpListener>,
    ipv6_addr: Option<SocketAddr>,
    control_listener: Option<TcpListener>,
    control_addr: SocketAddr,
}

async fn bind_all_listeners(
    config: &ProxyServerConfig,
) -> Result<BoundListeners, ProxyEngineError> {
    let ipv4_listener = TcpListener::bind(SocketAddr::V4(SocketAddrV4::new(
        Ipv4Addr::LOCALHOST,
        config.listen_port,
    )))
    .await?;
    let ipv4_addr = ipv4_listener.local_addr()?;

    let (ipv6_listener, ipv6_addr) = if config.bind_ipv6_loopback {
        let v6_target = SocketAddr::V6(SocketAddrV6::new(
            Ipv6Addr::LOCALHOST,
            ipv4_addr.port(),
            0,
            0,
        ));
        match TcpListener::bind(v6_target).await {
            Ok(listener) => match listener.local_addr() {
                Ok(addr) => (Some(listener), Some(addr)),
                Err(_) => (None, None),
            },
            Err(_) => (None, None),
        }
    } else {
        (None, None)
    };

    let (control_listener, control_addr) = if config.enable_control_listener {
        let (listener, addr) = bind_control_listener(config.control_port).await?;
        (Some(listener), addr)
    } else {
        (
            None,
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)),
        )
    };

    Ok(BoundListeners {
        ipv4_listener,
        ipv4_addr,
        ipv6_listener,
        ipv6_addr,
        control_listener,
        control_addr,
    })
}

/// Live Proxy + TLS MITM + HTTP/2 + Loopback Control Plane server handle.
#[derive(Debug)]
pub struct ProxyServer {
    discovery: RuntimeDiscovery,
    runtime_file: PathBuf,
    state: Arc<ProxyRuntimeState>,
    tasks: Vec<JoinHandle<()>>,
    cleaned_up: bool,
}

impl ProxyServer {
    pub async fn start(config: ProxyServerConfig) -> Result<Self, ProxyEngineError> {
        ensure_crypto_provider();
        let bound = bind_all_listeners(&config).await?;
        let runtime_dir = resolve_runtime_dir(config.runtime_dir.clone());
        let store = Arc::new(FlowStore::with_config(StoreConfig {
            max_flows: config.max_flows,
            max_body_capture_bytes: config.max_body_capture_bytes,
            preview_max_bytes: flow_store::DEFAULT_PREVIEW_MAX_BYTES,
            arena_dir: Some(runtime_dir.clone()),
        })?);

        Self::finish_start(bound, runtime_dir, store, config)
    }

    pub async fn start_with_store(
        config: ProxyServerConfig,
        store: Arc<FlowStore>,
    ) -> Result<Self, ProxyEngineError> {
        ensure_crypto_provider();
        let bound = bind_all_listeners(&config).await?;
        let runtime_dir = resolve_runtime_dir(config.runtime_dir.clone());
        Self::finish_start(bound, runtime_dir, store, config)
    }

    fn finish_start(
        bound: BoundListeners,
        runtime_dir: PathBuf,
        store: Arc<FlowStore>,
        config: ProxyServerConfig,
    ) -> Result<Self, ProxyEngineError> {
        // Recover any orphaned system-proxy journal left behind by a previous crashed session.
        let _ = os_sys::recover_orphaned_journal(&runtime_dir, None);

        let key_log: Option<Arc<dyn KeyLog>> = match config.ssl_keylog_file {
            Some(path) => Some(Arc::new(FileKeyLog::open(&path)?)),
            None => None,
        };

        let ca_dir = resolve_ca_dir(config.ca_dir, &runtime_dir);
        let ca = Arc::new(CertificateAuthority::load_or_generate_with_keylog(
            &ca_dir,
            key_log.clone(),
        )?);

        let upstream_tls_config_h2 = Arc::new(build_upstream_tls_config_with_alpn(
            config.insecure_upstream,
            key_log.clone(),
            vec![b"h2".to_vec(), b"http/1.1".to_vec()],
        )?);
        let upstream_tls_config_h1 = Arc::new(build_upstream_tls_config_with_alpn(
            config.insecure_upstream,
            key_log.clone(),
            vec![b"http/1.1".to_vec()],
        )?);
        let rules = Arc::new(RuleTableStore::new(
            config.ssl_proxying_enabled,
            config.honor_system_bypass,
            config.initial_rules,
        ));
        let breakpoints = Arc::new(BreakpointManager::new());
        let scripts = Arc::new(ScriptEngine::new());
        let mobile = Arc::new(MobileLanManager::new());
        let upstream_pool = Arc::new(UpstreamPool::new());

        let auth_token = generate_auth_token()?;
        let started_at_ms = now_unix_ms();
        let version = env!("CARGO_PKG_VERSION").to_string();

        let discovery = RuntimeDiscovery {
            pid: std::process::id(),
            version: version.clone(),
            proxy_ipv4: bound.ipv4_addr.to_string(),
            proxy_ipv6: bound.ipv6_addr.map(|a| a.to_string()),
            control_addr: bound.control_addr.to_string(),
            auth_token: auth_token.clone(),
            started_at_ms,
        };

        let runtime_file = if config.enable_control_listener {
            write_runtime_discovery_atomic(&runtime_dir, &discovery)?
        } else {
            runtime_dir.join("runtime.json")
        };

        let (event_tx, _event_rx) = broadcast::channel(4096);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let user_upstream_proxy =
            ArcSwapOption::new(config.upstream_proxy.clone().map(Arc::new));
        let active_upstream_proxy =
            ArcSwapOption::new(config.upstream_proxy.map(Arc::new));
        let system_proxy = Arc::new(SystemProxyManager::new(
            runtime_dir.clone(),
            "127.0.0.1".to_string(),
            bound.ipv4_addr.port(),
        ));
        let pins = Arc::new(PinnedHostsStore::load(&runtime_dir));

        let state = Arc::new(ProxyRuntimeState {
            store,
            ca,
            rules,
            breakpoints,
            scripts,
            mobile,
            throttle: Arc::new(ArcSwap::from_pointee(ThrottleProfile::default())),
            throttle_notify: Arc::new(tokio::sync::Notify::new()),
            upstream_tls_config_h2,
            upstream_tls_config_h1,
            key_log,
            upstream_pool,
            user_upstream_proxy,
            active_upstream_proxy,
            system_proxy,
            pins,
            unknown_ca_hosts: Mutex::new(Vec::new()),
            capture_paused: AtomicBool::new(false),
            app_radar_enabled: AtomicBool::new(false),
            app_radar: Arc::new(app_radar::AppRadarTracker::new()),
            proxy_ipv4_addr: bound.ipv4_addr,
            proxy_ipv6_addr: bound.ipv6_addr,
            control_addr: bound.control_addr,
            runtime_dir,
            runtime_file: runtime_file.clone(),
            mcp_metrics: McpRuntimeMetrics::default(),
            auth_token,
            version,
            started_at_ms,
            event_tx,
            shutdown_tx,
        });

        let mut tasks = Vec::new();
        tasks.push(tokio::spawn(run_proxy_listener(
            bound.ipv4_listener,
            Arc::clone(&state),
            shutdown_rx.clone(),
        )));

        if let Some(v6_listener) = bound.ipv6_listener {
            tasks.push(tokio::spawn(run_proxy_listener(
                v6_listener,
                Arc::clone(&state),
                shutdown_rx.clone(),
            )));
        }

        if let Some(control_listener) = bound.control_listener {
            tasks.push(tokio::spawn(run_control_listener(
                control_listener,
                Arc::clone(&state),
                shutdown_rx,
            )));
        }

        Ok(Self {
            discovery,
            runtime_file,
            state,
            tasks,
            cleaned_up: false,
        })
    }

    #[must_use]
    pub fn discovery(&self) -> &RuntimeDiscovery {
        &self.discovery
    }

    #[must_use]
    pub fn runtime_file(&self) -> &Path {
        &self.runtime_file
    }

    #[must_use]
    pub fn store(&self) -> Arc<FlowStore> {
        Arc::clone(&self.state.store)
    }

    #[must_use]
    pub fn ca(&self) -> Arc<CertificateAuthority> {
        Arc::clone(&self.state.ca)
    }

    #[must_use]
    pub fn cert_status(&self) -> CaCertStatus {
        self.state.cert_status()
    }

    #[must_use]
    pub fn rules_snapshot(&self) -> RulesSnapshot {
        self.state.rules.snapshot()
    }

    pub fn upsert_rule(&self, rule: RuleEntry) -> RulesSnapshot {
        match self.state.try_upsert_rule(rule) {
            Ok(snap) => snap,
            Err(_) => self.state.rules.snapshot(),
        }
    }

    pub fn try_upsert_rule(&self, rule: RuleEntry) -> Result<RulesSnapshot, &'static str> {
        self.state.try_upsert_rule(rule)
    }

    pub fn sanitize_imported_session_rules(
        &self,
        rules: Vec<RuleEntry>,
    ) -> Result<Vec<RuleEntry>, &'static str> {
        self.state.sanitize_imported_session_rules(rules)
    }

    pub fn delete_rule(&self, id: &str) -> RulesSnapshot {
        self.state.rules.delete_rule(id)
    }

    pub fn update_ssl_settings(
        &self,
        ssl_proxying_enabled: Option<bool>,
        honor_system_bypass: Option<bool>,
    ) -> RulesSnapshot {
        self.state
            .rules
            .update_ssl_settings(ssl_proxying_enabled, honor_system_bypass)
    }

    #[must_use]
    pub fn unknown_ca_hosts(&self) -> Vec<String> {
        self.state.unknown_ca_hosts_snapshot()
    }

    pub fn query_flows(&self, query: &FlowFilterQuery) -> Result<FlowQueryResponse, String> {
        let pins = self.state.pins.list();
        self.state.store.query_flows(query, &pins)
    }

    #[must_use]
    pub fn pinned_hosts(&self) -> Vec<String> {
        self.state.pins.list()
    }

    pub fn toggle_pin(
        &self,
        host: &str,
        pinned: Option<bool>,
    ) -> Result<Vec<String>, &'static str> {
        self.state.pins.toggle(host, pinned)
    }

    pub fn system_proxy_status(&self) -> Result<SystemProxyStatus, String> {
        self.state.system_proxy_status()
    }

    pub fn set_system_proxy_enabled(&self, enabled: bool) -> Result<SystemProxyStatus, String> {
        self.state.set_system_proxy_enabled(enabled)
    }

    #[must_use]
    pub fn active_upstream_proxy(&self) -> Option<UpstreamProxyConfig> {
        self.state
            .active_upstream_proxy
            .load_full()
            .map(|arc| (*arc).clone())
    }

    /// Hot-swap the user-selected upstream proxy (`HTTP`, `HTTPS`, `SOCKS5`, or `SOCKS5h`)
    /// without restarting the proxy listener. Clears pooled upstream sockets immediately.
    pub fn set_upstream_proxy(&self, config: Option<UpstreamProxyConfig>) {
        self.state.set_upstream_proxy(config);
    }

    #[must_use]
    pub fn map_rules_enabled(&self) -> bool {
        self.state.rules.map_rules_enabled()
    }

    pub fn set_map_rules_enabled(&self, enabled: bool) -> RulesSnapshot {
        self.state.rules.set_map_rules_enabled(enabled)
    }

    #[must_use]
    pub fn active_map_rule_count(&self) -> usize {
        self.state.rules.active_map_rule_count()
    }

    pub fn persist_rules(&self) -> Result<(), std::io::Error> {
        let snap = self.state.rules.snapshot();
        rules_persist::save_rules_atomic(&self.state.runtime_dir, &snap.rules)
    }

    #[must_use]
    pub fn is_app_radar_enabled(&self) -> bool {
        self.state
            .app_radar_enabled
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    pub fn set_app_radar_enabled(&self, enabled: bool) {
        self.state
            .app_radar_enabled
            .store(enabled, std::sync::atomic::Ordering::Relaxed);
        if !enabled {
            self.state.app_radar.clear();
        }
    }

    #[must_use]
    pub fn app_radar_snapshot(&self) -> Vec<app_radar::AppRadarEntry> {
        if !self.is_app_radar_enabled() {
            return Vec::new();
        }
        self.state.app_radar.snapshot_and_tick()
    }

    pub async fn probe_proxy(
        config: &UpstreamProxyConfig,
        opts: &probe::ProbeOptions,
    ) -> probe::ProbeResult {
        probe::probe_proxy(config, opts).await
    }

    #[must_use]
    pub fn is_capture_paused(&self) -> bool {
        self.state
            .capture_paused
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    pub fn set_capture_paused(&self, paused: bool) {
        self.state
            .capture_paused
            .store(paused, std::sync::atomic::Ordering::Relaxed);
    }

    pub async fn send_composed_request(
        &self,
        spec: ComposeRequestSpec,
    ) -> Result<ComposeResponseResult, String> {
        compose::execute_composed_request(&self.state, spec)
            .await
            .map_err(|err| err.to_string())
    }

    pub async fn wait_for_flow(&self, req: WaitForFlowRequest) -> WaitForFlowResponse {
        mcp::wait_for_flow(&self.state, req).await
    }

    pub async fn handle_mcp_jsonrpc(
        &self,
        message: serde_json::Value,
    ) -> Option<serde_json::Value> {
        mcp::handle_mcp_jsonrpc(&self.state, message).await
    }

    #[must_use]
    pub fn mcp_status(&self) -> McpServerStatus {
        self.state.mcp_metrics.snapshot(&self.state)
    }

    pub fn clear_mcp_mocks(&self) -> (usize, RulesSnapshot) {
        mcp::clear_agent_mocks_internal(&self.state)
    }

    #[must_use]
    pub fn breakpoints_snapshot(&self) -> BreakpointsSnapshot {
        self.state.breakpoints.snapshot()
    }

    pub fn update_breakpoint_settings(
        &self,
        req: UpdateBreakpointSettingsRequest,
    ) -> BreakpointsSnapshot {
        self.state.breakpoints.update_settings(req)
    }

    pub fn resolve_breakpoint(
        &self,
        id: &str,
        resolution: BreakpointResolution,
    ) -> Result<BreakpointsSnapshot, BreakpointResolveError> {
        self.state.breakpoints.resolve(id, resolution)
    }

    pub fn resume_all_breakpoints(
        &self,
        action: &str,
    ) -> Result<BreakpointsSnapshot, &'static str> {
        self.state.breakpoints.resume_all(action)
    }

    #[must_use]
    pub fn throttle_profile(&self) -> ThrottleProfile {
        self.state.throttle_profile()
    }

    pub fn set_throttle_profile(
        &self,
        profile: ThrottleProfile,
    ) -> Result<ThrottleProfile, &'static str> {
        self.state.set_throttle_profile(profile)
    }

    #[must_use]
    pub fn script_logs(&self) -> Vec<ScriptConsoleEntry> {
        self.state.scripts.logs.snapshot()
    }

    pub fn clear_script_logs(&self) {
        self.state.scripts.logs.clear();
    }

    pub async fn test_script(&self, req: ScriptTestRequest) -> ScriptTestResponse {
        self.state.scripts.test_script(req).await
    }

    #[must_use]
    pub fn mobile_status(&self) -> MobilePortalStatus {
        self.state.mobile_status()
    }

    pub async fn set_mobile_allow_remote(&self, allow: bool) -> Result<MobilePortalStatus, String> {
        self.state.set_mobile_allow_remote(allow).await
    }

    #[must_use]
    pub fn terminal_env_bundle(&self) -> TerminalEnvBundle {
        self.state.terminal_env_bundle()
    }

    #[must_use]
    pub fn subscribe_flows(&self) -> broadcast::Receiver<FlowRowSummary> {
        self.state.event_tx.subscribe()
    }

    #[cfg(test)]
    #[must_use]
    pub(crate) fn state_for_tests(&self) -> Arc<ProxyRuntimeState> {
        Arc::clone(&self.state)
    }

    #[must_use]
    pub fn subscribe_shutdown(&self) -> watch::Receiver<bool> {
        self.state.shutdown_tx.subscribe()
    }

    pub fn request_shutdown(&self) {
        let _ = self.state.shutdown_tx.send(true);
    }

    pub async fn wait_for_shutdown(mut self) {
        let mut rx = self.state.shutdown_tx.subscribe();
        if !*rx.borrow() {
            let _ = rx.changed().await;
        }
        self.finish_shutdown().await;
    }

    pub async fn shutdown(mut self) {
        let _ = self.state.shutdown_tx.send(true);
        self.finish_shutdown().await;
    }

    async fn finish_shutdown(&mut self) {
        let _ = self.state.breakpoints.resume_all("forward");
        self.state.mobile.shutdown_sync();
        self.state.disable_system_proxy_cleanly();
        let handles = std::mem::take(&mut self.tasks);
        for handle in handles {
            let _ = handle.await;
        }
        remove_runtime_discovery(&self.runtime_file);
        self.cleaned_up = true;
    }
}

impl Drop for ProxyServer {
    fn drop(&mut self) {
        let _ = self.state.shutdown_tx.send(true);
        self.state.mobile.shutdown_sync();
        if !self.cleaned_up {
            self.state.disable_system_proxy_cleanly();
            remove_runtime_discovery(&self.runtime_file);
        }
    }
}

#[must_use]
pub fn engine_info() -> EngineInfo {
    EngineInfo {
        name: "netpane".to_string(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        os: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        default_port: DEFAULT_PROXY_PORT,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn engine_info_reports_expected_defaults() {
        let info = engine_info();
        assert_eq!(info.name, "netpane");
        assert_eq!(info.version, env!("CARGO_PKG_VERSION"));
        assert_eq!(info.os, std::env::consts::OS);
        assert_eq!(info.arch, std::env::consts::ARCH);
        assert_eq!(info.default_port, 9090);
    }

    #[test]
    fn engine_rejects_zero_port() {
        let cfg = ProxyEngineConfig {
            listen_port: 0,
            bind_ipv6_loopback: true,
        };
        assert!(ProxyEngine::new(cfg).is_err());
    }

    #[tokio::test]
    async fn engine_constructs_and_signals_shutdown() -> Result<(), ProxyEngineError> {
        let engine = ProxyEngine::new(ProxyEngineConfig::default())?;
        assert_eq!(engine.info().default_port, DEFAULT_PROXY_PORT);
        assert!(engine.config().bind_ipv6_loopback);
        let mut rx = engine.subscribe_shutdown();
        assert!(!*rx.borrow());
        engine.request_shutdown();
        assert!(rx.changed().await.is_ok());
        assert!(*rx.borrow());
        Ok(())
    }
}
