#![allow(unsafe_code)]

use std::ffi::{CStr, CString, c_char};
use std::io::Read;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use flow_store::export_har_json;
use proxy_domain::{
    BlockMode, FlowFilterQuery, MatchSpec, RuleAction, RuleEntry, RuleSource, ThrottleProfile,
    UpstreamProxyConfig,
};
use proxy_engine::probe::{ProbeOptions, probe_proxy};
use proxy_engine::{ProxyServer, ProxyServerConfig, rules_persist};
use serde::{Deserialize, Serialize};
use tokio::runtime::Runtime;

pub struct NetpaneHandle {
    runtime: Option<Runtime>,
    server: Mutex<Option<ProxyServer>>,
}

#[derive(Debug, Default, Deserialize)]
struct FfiStartConfig {
    #[serde(default)]
    listen_port: Option<u16>,
    #[serde(default)]
    runtime_dir: Option<String>,
    #[serde(default)]
    ca_dir: Option<String>,
    #[serde(default)]
    ssl_proxying_enabled: Option<bool>,
    #[serde(default)]
    honor_system_bypass: Option<bool>,
    #[serde(default)]
    insecure_upstream: Option<bool>,
    #[serde(default)]
    max_flows: Option<usize>,
    #[serde(default)]
    load_persisted_rules: Option<bool>,
}

#[derive(Debug, Serialize)]
struct FfiStatusResponse {
    version: String,
    proxy_ipv4: String,
    proxy_port: u16,
    system_proxy_enabled: bool,
    watchdog_active: bool,
    capture_paused: bool,
    ssl_proxying_enabled: bool,
    honor_system_bypass: bool,
    map_rules_enabled: bool,
    app_radar_enabled: bool,
    flow_count: usize,
    active_map_rule_count: usize,
    active_upstream: Option<UpstreamProxyConfig>,
}

#[derive(Debug, Serialize)]
struct FfiError {
    error: String,
}

#[derive(Debug, Deserialize)]
struct FfiRuleInput {
    id: String,
    name: String,
    #[serde(default = "default_true")]
    enabled: bool,
    #[serde(default)]
    priority: i32,
    match_spec: MatchSpec,
    action: FfiRuleActionInput,
}

const fn default_true() -> bool {
    true
}

#[derive(Debug, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum FfiRuleActionInput {
    SslInclude,
    SslExclude,
    MapResponse {
        status_code: u16,
        #[serde(default)]
        headers: Vec<(String, String)>,
        #[serde(default)]
        body_utf8: String,
    },
    MapLocal {
        local_path: String,
        status_code: u16,
        #[serde(default)]
        headers: Vec<(String, String)>,
    },
    MapRemote {
        #[serde(default)]
        target_scheme: Option<String>,
        target_host: String,
        #[serde(default)]
        target_port: Option<u16>,
        #[serde(default)]
        path_prefix_from: Option<String>,
        #[serde(default)]
        path_prefix_to: Option<String>,
        #[serde(default)]
        preserve_original_host_header: bool,
    },
    Block {
        #[serde(default = "default_block_mode")]
        mode: BlockMode,
    },
    Allow,
    DnsSpoof {
        target_ip: String,
    },
    Throttle {
        profile: ThrottleProfile,
    },
}

const fn default_block_mode() -> BlockMode {
    BlockMode::Status403
}

#[derive(Debug, Serialize)]
struct FfiRuleOutput {
    id: String,
    name: String,
    enabled: bool,
    source: RuleSource,
    priority: i32,
    match_spec: MatchSpec,
    action: FfiRuleActionOutput,
}

#[derive(Debug, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum FfiRuleActionOutput {
    SslInclude,
    SslExclude,
    MapResponse {
        status_code: u16,
        headers: Vec<(String, String)>,
        body_utf8: String,
    },
    MapLocal {
        local_path: String,
        status_code: u16,
        headers: Vec<(String, String)>,
    },
    MapRemote {
        target_scheme: Option<String>,
        target_host: String,
        target_port: Option<u16>,
        path_prefix_from: Option<String>,
        path_prefix_to: Option<String>,
        preserve_original_host_header: bool,
    },
    Block {
        mode: BlockMode,
    },
    Allow,
    DnsSpoof {
        target_ip: String,
    },
    Breakpoint {
        intercept_request: bool,
        intercept_response: bool,
    },
    Throttle {
        profile: ThrottleProfile,
    },
    Script {
        code: String,
        intercept_request: bool,
        intercept_response: bool,
    },
}

#[derive(Debug, Serialize)]
struct FfiRulesSnapshot {
    ssl_proxying_enabled: bool,
    honor_system_bypass: bool,
    map_rules_enabled: bool,
    active_map_rule_count: usize,
    builtin_bypass_hosts: Vec<String>,
    rules: Vec<FfiRuleOutput>,
}

fn to_ffi_rules_snapshot(
    snap: proxy_domain::RulesSnapshot,
    map_rules_enabled: bool,
    active_map_rule_count: usize,
) -> FfiRulesSnapshot {
    let rules = snap
        .rules
        .into_iter()
        .map(|r| {
            let action = match r.action {
                RuleAction::SslInclude => FfiRuleActionOutput::SslInclude,
                RuleAction::SslExclude => FfiRuleActionOutput::SslExclude,
                RuleAction::MapResponse {
                    status_code,
                    headers,
                    body,
                } => FfiRuleActionOutput::MapResponse {
                    status_code,
                    headers,
                    body_utf8: String::from_utf8_lossy(&body).into_owned(),
                },
                RuleAction::MapLocal {
                    local_path,
                    status_code,
                    headers,
                } => FfiRuleActionOutput::MapLocal {
                    local_path,
                    status_code,
                    headers,
                },
                RuleAction::MapRemote {
                    target_scheme,
                    target_host,
                    target_port,
                    path_prefix_from,
                    path_prefix_to,
                    preserve_original_host_header,
                } => FfiRuleActionOutput::MapRemote {
                    target_scheme,
                    target_host,
                    target_port,
                    path_prefix_from,
                    path_prefix_to,
                    preserve_original_host_header,
                },
                RuleAction::Block { mode } => FfiRuleActionOutput::Block { mode },
                RuleAction::Allow => FfiRuleActionOutput::Allow,
                RuleAction::DnsSpoof { target_ip } => FfiRuleActionOutput::DnsSpoof { target_ip },
                RuleAction::Breakpoint {
                    intercept_request,
                    intercept_response,
                } => FfiRuleActionOutput::Breakpoint {
                    intercept_request,
                    intercept_response,
                },
                RuleAction::Throttle { profile } => FfiRuleActionOutput::Throttle { profile },
                RuleAction::Script {
                    code,
                    intercept_request,
                    intercept_response,
                } => FfiRuleActionOutput::Script {
                    code,
                    intercept_request,
                    intercept_response,
                },
            };
            FfiRuleOutput {
                id: r.id,
                name: r.name,
                enabled: r.enabled,
                source: r.source,
                priority: r.priority,
                match_spec: r.match_spec,
                action,
            }
        })
        .collect();
    FfiRulesSnapshot {
        ssl_proxying_enabled: snap.ssl_proxying_enabled,
        honor_system_bypass: snap.honor_system_bypass,
        map_rules_enabled,
        active_map_rule_count,
        builtin_bypass_hosts: snap.builtin_bypass_hosts,
        rules,
    }
}

fn c_str_to_opt_string(ptr: *const c_char) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    // SAFETY: Caller guarantees non-null pointers are valid NUL-terminated UTF-8 C strings.
    let cstr = unsafe { CStr::from_ptr(ptr) };
    cstr.to_str().ok().map(ToString::to_string)
}

fn string_to_c_raw(s: String) -> *mut c_char {
    let sanitized = if s.contains('\0') {
        s.replace('\0', "")
    } else {
        s
    };
    match CString::new(sanitized) {
        Ok(c) => c.into_raw(),
        Err(_) => std::ptr::null_mut(),
    }
}

fn json_to_c_raw<T: Serialize>(value: &T) -> *mut c_char {
    match serde_json::to_string(value) {
        Ok(s) => string_to_c_raw(s),
        Err(err) => err_to_c_raw(err.to_string()),
    }
}

fn err_to_c_raw(msg: impl Into<String>) -> *mut c_char {
    json_to_c_raw(&FfiError { error: msg.into() })
}

fn with_server<R>(handle: *mut NetpaneHandle, f: impl FnOnce(&ProxyServer) -> R) -> Option<R> {
    if handle.is_null() {
        return None;
    }
    // SAFETY: Caller owns valid handle until `netpane_ffi_stop_and_free`.
    let h = unsafe { &*handle };
    let guard = h.server.lock().unwrap_or_else(PoisonError::into_inner);
    guard.as_ref().map(f)
}

/// # Safety
/// `ptr` must be null or a pointer previously returned by this library via `CString::into_raw`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn netpane_ffi_string_free(ptr: *mut c_char) {
    if ptr.is_null() {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: Pointer must have been returned by `CString::into_raw` from this crate.
        unsafe {
            let _ = CString::from_raw(ptr);
        }
    }));
}

#[unsafe(no_mangle)]
pub extern "C" fn netpane_ffi_version() -> *mut c_char {
    catch_unwind(AssertUnwindSafe(|| {
        string_to_c_raw(env!("CARGO_PKG_VERSION").to_string())
    }))
    .unwrap_or(std::ptr::null_mut())
}

#[unsafe(no_mangle)]
pub extern "C" fn netpane_ffi_run_watchdog(
    journal_path: *const c_char,
    mock_state_file: *const c_char,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        let Some(journal_str) = c_str_to_opt_string(journal_path) else {
            return 2;
        };
        let mock_path = c_str_to_opt_string(mock_state_file)
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);
        let mock_ref: Option<&Path> = mock_path.as_deref();

        // Block until parent closes stdin pipe (normal exit, crash, or SIGKILL).
        let mut stdin = std::io::stdin().lock();
        let mut buf = [0u8; 64];
        loop {
            match stdin.read(&mut buf) {
                Ok(0) => break,
                Ok(_) => continue,
                Err(_) => break,
            }
        }

        match os_sys::restore_from_journal(Path::new(&journal_str), mock_ref) {
            Ok(_) => 0,
            Err(_) => 1,
        }
    }))
    .unwrap_or(-1)
}

#[unsafe(no_mangle)]
pub extern "C" fn netpane_ffi_start(config_json: *const c_char) -> *mut NetpaneHandle {
    catch_unwind(AssertUnwindSafe(|| {
        let parsed: FfiStartConfig = match c_str_to_opt_string(config_json) {
            Some(s) if !s.trim().is_empty() => match serde_json::from_str(&s) {
                Ok(c) => c,
                Err(_) => return std::ptr::null_mut(),
            },
            _ => FfiStartConfig::default(),
        };

        let runtime_dir = parsed
            .runtime_dir
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .or_else(|| {
                std::env::var_os("NETPANE_RUNTIME_DIR")
                    .filter(|v| !v.is_empty())
                    .map(PathBuf::from)
            });

        let initial_rules = if parsed.load_persisted_rules.unwrap_or(true) {
            runtime_dir
                .as_deref()
                .map(rules_persist::load_rules)
                .unwrap_or_default()
        } else {
            Vec::new()
        };

        let cfg = ProxyServerConfig {
            listen_port: parsed
                .listen_port
                .unwrap_or(proxy_engine::DEFAULT_PROXY_PORT),
            bind_ipv6_loopback: true,
            control_port: 0,
            runtime_dir,
            ca_dir: parsed
                .ca_dir
                .filter(|s| !s.trim().is_empty())
                .map(PathBuf::from),
            max_flows: parsed.max_flows.unwrap_or(20_000),
            max_body_capture_bytes: flow_store::DEFAULT_MAX_BODY_CAPTURE_BYTES,
            ssl_proxying_enabled: parsed.ssl_proxying_enabled.unwrap_or(true),
            honor_system_bypass: parsed.honor_system_bypass.unwrap_or(true),
            initial_rules,
            ssl_keylog_file: None,
            insecure_upstream: parsed.insecure_upstream.unwrap_or(false),
            upstream_proxy: None,
            enable_control_listener: false,
        };

        let Ok(runtime) = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
        else {
            return std::ptr::null_mut();
        };

        let server = match runtime.block_on(ProxyServer::start(cfg)) {
            Ok(srv) => srv,
            Err(_) => return std::ptr::null_mut(),
        };

        Box::into_raw(Box::new(NetpaneHandle {
            runtime: Some(runtime),
            server: Mutex::new(Some(server)),
        }))
    }))
    .unwrap_or(std::ptr::null_mut())
}

/// # Safety
/// `handle` must be null or a valid pointer returned by `netpane_ffi_start` that has not been freed yet.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn netpane_ffi_stop_and_free(handle: *mut NetpaneHandle) {
    if handle.is_null() {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: Caller transfers exclusive ownership of `handle` here.
        let mut boxed = unsafe { Box::from_raw(handle) };
        let server = boxed
            .server
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(rt) = boxed.runtime.take() {
            if let Some(srv) = server {
                rt.block_on(srv.shutdown());
            }
            rt.shutdown_timeout(std::time::Duration::from_secs(2));
        }
    }));
}

#[unsafe(no_mangle)]
pub extern "C" fn netpane_ffi_status(handle: *mut NetpaneHandle) -> *mut c_char {
    catch_unwind(AssertUnwindSafe(|| {
        let Some(res) = with_server(handle, |srv| {
            let disc = srv.discovery();
            let port = disc
                .proxy_ipv4
                .rsplit_once(':')
                .and_then(|(_, p)| p.parse::<u16>().ok())
                .unwrap_or(proxy_engine::DEFAULT_PROXY_PORT);
            let sys = srv.system_proxy_status().ok();
            let rules_snap = srv.rules_snapshot();
            let flow_count = srv
                .query_flows(&FlowFilterQuery {
                    limit: Some(1),
                    ..FlowFilterQuery::default()
                })
                .map(|r| r.total_store)
                .unwrap_or(0);
            FfiStatusResponse {
                version: disc.version.clone(),
                proxy_ipv4: disc.proxy_ipv4.clone(),
                proxy_port: port,
                system_proxy_enabled: sys.as_ref().is_some_and(|s| s.enabled),
                watchdog_active: sys.as_ref().is_some_and(|s| s.watchdog_active),
                capture_paused: srv.is_capture_paused(),
                ssl_proxying_enabled: rules_snap.ssl_proxying_enabled,
                honor_system_bypass: rules_snap.honor_system_bypass,
                map_rules_enabled: srv.map_rules_enabled(),
                app_radar_enabled: srv.is_app_radar_enabled(),
                flow_count,
                active_map_rule_count: srv.active_map_rule_count(),
                active_upstream: srv.active_upstream_proxy(),
            }
        }) else {
            return err_to_c_raw("invalid handle");
        };
        json_to_c_raw(&res)
    }))
    .unwrap_or(std::ptr::null_mut())
}

#[unsafe(no_mangle)]
pub extern "C" fn netpane_ffi_set_system_proxy(
    handle: *mut NetpaneHandle,
    enabled: bool,
) -> *mut c_char {
    catch_unwind(AssertUnwindSafe(|| {
        let Some(res) = with_server(handle, |srv| srv.set_system_proxy_enabled(enabled)) else {
            return err_to_c_raw("invalid handle");
        };
        match res {
            Ok(status) => json_to_c_raw(&status),
            Err(err) => err_to_c_raw(err),
        }
    }))
    .unwrap_or(std::ptr::null_mut())
}

#[unsafe(no_mangle)]
pub extern "C" fn netpane_ffi_set_capture_paused(handle: *mut NetpaneHandle, paused: bool) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        match with_server(handle, |srv| srv.set_capture_paused(paused)) {
            Some(()) => 0,
            None => -1,
        }
    }))
    .unwrap_or(-1)
}

#[unsafe(no_mangle)]
pub extern "C" fn netpane_ffi_set_ssl_proxying(
    handle: *mut NetpaneHandle,
    enabled: bool,
) -> *mut c_char {
    catch_unwind(AssertUnwindSafe(|| {
        let Some(out) = with_server(handle, |srv| {
            let snap = srv.update_ssl_settings(Some(enabled), None);
            to_ffi_rules_snapshot(snap, srv.map_rules_enabled(), srv.active_map_rule_count())
        }) else {
            return err_to_c_raw("invalid handle");
        };
        json_to_c_raw(&out)
    }))
    .unwrap_or(std::ptr::null_mut())
}

#[unsafe(no_mangle)]
pub extern "C" fn netpane_ffi_set_map_rules_enabled(
    handle: *mut NetpaneHandle,
    enabled: bool,
) -> *mut c_char {
    catch_unwind(AssertUnwindSafe(|| {
        let Some(out) = with_server(handle, |srv| {
            let snap = srv.set_map_rules_enabled(enabled);
            to_ffi_rules_snapshot(snap, srv.map_rules_enabled(), srv.active_map_rule_count())
        }) else {
            return err_to_c_raw("invalid handle");
        };
        json_to_c_raw(&out)
    }))
    .unwrap_or(std::ptr::null_mut())
}

#[unsafe(no_mangle)]
pub extern "C" fn netpane_ffi_set_app_radar_enabled(
    handle: *mut NetpaneHandle,
    enabled: bool,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        match with_server(handle, |srv| srv.set_app_radar_enabled(enabled)) {
            Some(()) => 0,
            None => -1,
        }
    }))
    .unwrap_or(-1)
}

#[unsafe(no_mangle)]
pub extern "C" fn netpane_ffi_app_radar_snapshot(handle: *mut NetpaneHandle) -> *mut c_char {
    catch_unwind(AssertUnwindSafe(|| {
        let Some(entries) = with_server(handle, ProxyServer::app_radar_snapshot) else {
            return err_to_c_raw("invalid handle");
        };
        json_to_c_raw(&entries)
    }))
    .unwrap_or(std::ptr::null_mut())
}

#[unsafe(no_mangle)]
pub extern "C" fn netpane_ffi_set_upstream_proxy(
    handle: *mut NetpaneHandle,
    config_json: *const c_char,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        let cfg = match c_str_to_opt_string(config_json) {
            Some(s) if !s.trim().is_empty() => {
                match serde_json::from_str::<UpstreamProxyConfig>(&s) {
                    Ok(c) => Some(c),
                    Err(_) => return -2,
                }
            }
            _ => None,
        };
        match with_server(handle, |srv| srv.set_upstream_proxy(cfg)) {
            Some(()) => 0,
            None => -1,
        }
    }))
    .unwrap_or(-1)
}

#[unsafe(no_mangle)]
pub extern "C" fn netpane_ffi_probe_proxy(
    config_json: *const c_char,
    opts_json: *const c_char,
) -> *mut c_char {
    catch_unwind(AssertUnwindSafe(|| {
        let Some(cfg_str) = c_str_to_opt_string(config_json) else {
            return err_to_c_raw("missing upstream proxy config JSON");
        };
        let cfg = match serde_json::from_str::<UpstreamProxyConfig>(&cfg_str) {
            Ok(c) => c,
            Err(err) => return err_to_c_raw(format!("invalid upstream proxy JSON: {err}")),
        };
        let opts: ProbeOptions = match c_str_to_opt_string(opts_json) {
            Some(s) if !s.trim().is_empty() => serde_json::from_str(&s).unwrap_or_default(),
            _ => ProbeOptions::default(),
        };
        let Ok(rt) = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        else {
            return err_to_c_raw("failed to build probe runtime");
        };
        let result = rt.block_on(probe_proxy(&cfg, &opts));
        json_to_c_raw(&result)
    }))
    .unwrap_or(std::ptr::null_mut())
}

#[derive(Debug, Serialize)]
struct ParsedProxyUriOutput {
    config: UpstreamProxyConfig,
    label: Option<String>,
    display_uri: String,
}

#[unsafe(no_mangle)]
pub extern "C" fn netpane_ffi_parse_proxy_uri(uri: *const c_char) -> *mut c_char {
    catch_unwind(AssertUnwindSafe(|| {
        let Some(raw) = c_str_to_opt_string(uri) else {
            return err_to_c_raw("empty proxy URI");
        };
        let label = raw
            .split_once('#')
            .map(|(_, frag)| frag.trim())
            .filter(|f| !f.is_empty())
            .map(ToString::to_string);
        match UpstreamProxyConfig::parse(&raw) {
            Ok(cfg) => {
                let display_uri = cfg.display_uri_redacted();
                json_to_c_raw(&ParsedProxyUriOutput {
                    config: cfg,
                    label,
                    display_uri,
                })
            }
            Err(err) => err_to_c_raw(err),
        }
    }))
    .unwrap_or(std::ptr::null_mut())
}

#[unsafe(no_mangle)]
pub extern "C" fn netpane_ffi_query_flows(
    handle: *mut NetpaneHandle,
    query_json: *const c_char,
) -> *mut c_char {
    catch_unwind(AssertUnwindSafe(|| {
        let query: FlowFilterQuery = match c_str_to_opt_string(query_json) {
            Some(s) if !s.trim().is_empty() => match serde_json::from_str(&s) {
                Ok(q) => q,
                Err(err) => return err_to_c_raw(format!("invalid query JSON: {err}")),
            },
            _ => FlowFilterQuery {
                limit: Some(200),
                ..FlowFilterQuery::default()
            },
        };
        let Some(res) = with_server(handle, |srv| srv.query_flows(&query)) else {
            return err_to_c_raw("invalid handle");
        };
        match res {
            Ok(resp) => json_to_c_raw(&resp),
            Err(err) => err_to_c_raw(err),
        }
    }))
    .unwrap_or(std::ptr::null_mut())
}

#[unsafe(no_mangle)]
pub extern "C" fn netpane_ffi_clear_flows(handle: *mut NetpaneHandle) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        match with_server(handle, |srv| {
            srv.store().clear();
        }) {
            Some(()) => 0,
            None => -1,
        }
    }))
    .unwrap_or(-1)
}

#[unsafe(no_mangle)]
pub extern "C" fn netpane_ffi_get_flow_detail(
    handle: *mut NetpaneHandle,
    flow_id: u64,
) -> *mut c_char {
    catch_unwind(AssertUnwindSafe(|| {
        let Some(res) = with_server(handle, |srv| srv.store().get_detail(flow_id)) else {
            return std::ptr::null_mut();
        };
        match res {
            Ok(detail) => json_to_c_raw(&detail),
            Err(_) => std::ptr::null_mut(),
        }
    }))
    .unwrap_or(std::ptr::null_mut())
}

#[unsafe(no_mangle)]
pub extern "C" fn netpane_ffi_get_stream_frames(
    handle: *mut NetpaneHandle,
    flow_id: u64,
    since_seq: u32,
    limit: usize,
) -> *mut c_char {
    catch_unwind(AssertUnwindSafe(|| {
        let Some(opt) = with_server(handle, |srv| {
            srv.store()
                .get_stream_frames(flow_id, since_seq, limit.clamp(1, 500))
        }) else {
            return std::ptr::null_mut();
        };
        match opt {
            Some(frames) => json_to_c_raw(&frames),
            None => std::ptr::null_mut(),
        }
    }))
    .unwrap_or(std::ptr::null_mut())
}

#[unsafe(no_mangle)]
pub extern "C" fn netpane_ffi_list_rules(handle: *mut NetpaneHandle) -> *mut c_char {
    catch_unwind(AssertUnwindSafe(|| {
        let Some(out) = with_server(handle, |srv| {
            let snap = srv.rules_snapshot();
            to_ffi_rules_snapshot(snap, srv.map_rules_enabled(), srv.active_map_rule_count())
        }) else {
            return err_to_c_raw("invalid handle");
        };
        json_to_c_raw(&out)
    }))
    .unwrap_or(std::ptr::null_mut())
}

#[unsafe(no_mangle)]
pub extern "C" fn netpane_ffi_upsert_rule(
    handle: *mut NetpaneHandle,
    rule_json: *const c_char,
) -> *mut c_char {
    catch_unwind(AssertUnwindSafe(|| {
        let Some(raw) = c_str_to_opt_string(rule_json) else {
            return err_to_c_raw("missing rule JSON");
        };
        let input = match serde_json::from_str::<FfiRuleInput>(&raw) {
            Ok(i) => i,
            Err(err) => return err_to_c_raw(format!("invalid rule JSON: {err}")),
        };
        let action = match input.action {
            FfiRuleActionInput::SslInclude => RuleAction::SslInclude,
            FfiRuleActionInput::SslExclude => RuleAction::SslExclude,
            FfiRuleActionInput::MapResponse {
                status_code,
                headers,
                body_utf8,
            } => RuleAction::MapResponse {
                status_code,
                headers,
                body: body_utf8.into_bytes(),
            },
            FfiRuleActionInput::MapLocal {
                local_path,
                status_code,
                headers,
            } => RuleAction::MapLocal {
                local_path,
                status_code,
                headers,
            },
            FfiRuleActionInput::MapRemote {
                target_scheme,
                target_host,
                target_port,
                path_prefix_from,
                path_prefix_to,
                preserve_original_host_header,
            } => RuleAction::MapRemote {
                target_scheme,
                target_host,
                target_port,
                path_prefix_from,
                path_prefix_to,
                preserve_original_host_header,
            },
            FfiRuleActionInput::Block { mode } => RuleAction::Block { mode },
            FfiRuleActionInput::Allow => RuleAction::Allow,
            FfiRuleActionInput::DnsSpoof { target_ip } => RuleAction::DnsSpoof { target_ip },
            FfiRuleActionInput::Throttle { profile } => RuleAction::Throttle { profile },
        };
        let entry = RuleEntry {
            id: input.id,
            name: input.name,
            enabled: input.enabled,
            source: RuleSource::User,
            priority: input.priority,
            match_spec: input.match_spec,
            action,
        };
        let Some(res) = with_server(handle, |srv| -> Result<FfiRulesSnapshot, &'static str> {
            let snap = srv.try_upsert_rule(entry)?;
            let _ = srv.persist_rules();
            Ok(to_ffi_rules_snapshot(
                snap,
                srv.map_rules_enabled(),
                srv.active_map_rule_count(),
            ))
        }) else {
            return err_to_c_raw("invalid handle");
        };
        match res {
            Ok(out) => json_to_c_raw(&out),
            Err(err) => err_to_c_raw(err),
        }
    }))
    .unwrap_or(std::ptr::null_mut())
}

#[unsafe(no_mangle)]
pub extern "C" fn netpane_ffi_delete_rule(
    handle: *mut NetpaneHandle,
    rule_id: *const c_char,
) -> *mut c_char {
    catch_unwind(AssertUnwindSafe(|| {
        let Some(id) = c_str_to_opt_string(rule_id) else {
            return err_to_c_raw("missing rule_id");
        };
        let Some(out) = with_server(handle, |srv| {
            let snap = srv.delete_rule(&id);
            let _ = srv.persist_rules();
            to_ffi_rules_snapshot(snap, srv.map_rules_enabled(), srv.active_map_rule_count())
        }) else {
            return err_to_c_raw("invalid handle");
        };
        json_to_c_raw(&out)
    }))
    .unwrap_or(std::ptr::null_mut())
}

#[unsafe(no_mangle)]
pub extern "C" fn netpane_ffi_update_ssl_settings(
    handle: *mut NetpaneHandle,
    ssl_proxying_enabled: bool,
    honor_system_bypass: bool,
) -> *mut c_char {
    catch_unwind(AssertUnwindSafe(|| {
        let Some(out) = with_server(handle, |srv| {
            let snap =
                srv.update_ssl_settings(Some(ssl_proxying_enabled), Some(honor_system_bypass));
            to_ffi_rules_snapshot(snap, srv.map_rules_enabled(), srv.active_map_rule_count())
        }) else {
            return err_to_c_raw("invalid handle");
        };
        json_to_c_raw(&out)
    }))
    .unwrap_or(std::ptr::null_mut())
}

#[unsafe(no_mangle)]
pub extern "C" fn netpane_ffi_cert_status(handle: *mut NetpaneHandle) -> *mut c_char {
    catch_unwind(AssertUnwindSafe(|| {
        let Some(status) = with_server(handle, ProxyServer::cert_status) else {
            return err_to_c_raw("invalid handle");
        };
        json_to_c_raw(&status)
    }))
    .unwrap_or(std::ptr::null_mut())
}

#[unsafe(no_mangle)]
pub extern "C" fn netpane_ffi_install_ca(handle: *mut NetpaneHandle) -> *mut c_char {
    catch_unwind(AssertUnwindSafe(|| {
        if std::env::var(os_sys::ENV_FORBID_REAL_SYSPROXY)
            .ok()
            .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        {
            return err_to_c_raw("Root CA install skipped: NETPANE_FORBID_REAL_SYSPROXY=1");
        }
        let Some(res) = with_server(handle, |srv| {
            let ca = srv.ca();
            let trust = os_sys::default_cert_store();
            trust
                .install_user_ca(ca.cert_der_path(), ca.cert_pem_path())
                .map_err(|e| e.to_string())
        }) else {
            return err_to_c_raw("invalid handle");
        };
        match res {
            Ok(detail) => json_to_c_raw(&serde_json::json!({ "ok": true, "detail": detail })),
            Err(err) => err_to_c_raw(err),
        }
    }))
    .unwrap_or(std::ptr::null_mut())
}

#[unsafe(no_mangle)]
pub extern "C" fn netpane_ffi_export_har(handle: *mut NetpaneHandle) -> *mut c_char {
    catch_unwind(AssertUnwindSafe(|| {
        let Some(store): Option<Arc<flow_store::FlowStore>> =
            with_server(handle, ProxyServer::store)
        else {
            return err_to_c_raw("invalid handle");
        };
        match export_har_json(&store, None) {
            Ok(json) => string_to_c_raw(json),
            Err(err) => err_to_c_raw(err.to_string()),
        }
    }))
    .unwrap_or(std::ptr::null_mut())
}
