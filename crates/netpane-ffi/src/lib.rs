#![allow(unsafe_code)]

use std::ffi::{CStr, CString, c_char};
use std::io::Read;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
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

#[derive(Debug, Serialize)]
struct EphemeralVerifyCertOutput {
    host: String,
    leaf_der_base64: String,
    root_ca_der_base64: String,
    fingerprint_sha256: String,
}

#[unsafe(no_mangle)]
pub extern "C" fn netpane_ffi_generate_ephemeral_verify_cert_der(
    handle: *mut NetpaneHandle,
    host: *const c_char,
) -> *mut c_char {
    catch_unwind(AssertUnwindSafe(|| {
        let host_str = c_str_to_opt_string(host)
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "verify.netpane.local".to_string());
        let Some(res) = with_server(handle, |srv| {
            let ca = srv.ca();
            ca.generate_ephemeral_verify_cert_der(&host_str)
                .map(|(leaf_der, root_ca_der)| EphemeralVerifyCertOutput {
                    host: host_str,
                    leaf_der_base64: BASE64_STANDARD.encode(leaf_der),
                    root_ca_der_base64: BASE64_STANDARD.encode(root_ca_der),
                    fingerprint_sha256: ca.fingerprint_sha256().to_string(),
                })
        }) else {
            return err_to_c_raw("invalid handle");
        };
        match res {
            Ok(out) => json_to_c_raw(&out),
            Err(err) => err_to_c_raw(err.to_string()),
        }
    }))
    .unwrap_or(std::ptr::null_mut())
}

#[unsafe(no_mangle)]
pub extern "C" fn netpane_ffi_terminal_env_bundle(handle: *mut NetpaneHandle) -> *mut c_char {
    catch_unwind(AssertUnwindSafe(|| {
        let Some(bundle) = with_server(handle, ProxyServer::terminal_env_bundle) else {
            return err_to_c_raw("invalid handle");
        };
        json_to_c_raw(&bundle)
    }))
    .unwrap_or(std::ptr::null_mut())
}

/// # Safety
/// `fd` must be a valid, open, non-blocking `AF_UNIX` `SOCK_STREAM` socket file descriptor.
/// On return `0`, ownership of `fd` transfers to the engine and the caller must NOT close it.
/// On non-zero return, ownership remains with the caller.
#[cfg(unix)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn netpane_ffi_handle_transparent_flow_fd(
    handle: *mut NetpaneHandle,
    fd: i32,
    target_host: *const c_char,
    target_port: u16,
    source_app_id: *const c_char,
    source_pid: u32,
) -> i32 {
    use std::os::unix::io::FromRawFd;

    catch_unwind(AssertUnwindSafe(|| {
        if handle.is_null() || fd < 0 || target_port == 0 {
            return -1;
        }
        let Some(host) = c_str_to_opt_string(target_host)
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
        else {
            return -2;
        };
        let app_id = c_str_to_opt_string(source_app_id)
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let pid = (source_pid > 0).then_some(source_pid);

        // SAFETY: Caller guarantees `handle` is valid until `netpane_ffi_stop_and_free`.
        let h = unsafe { &*handle };
        let Some(rt) = h.runtime.as_ref() else {
            return -3;
        };
        let server_guard = h.server.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(srv) = server_guard.as_ref() else {
            return -6;
        };
        let _guard = rt.enter();

        // SAFETY: Caller transfers ownership of `fd` only when this function returns 0.
        // Wrap in ManuallyDrop and clone so a failure in `from_std` drops only the
        // duplicated descriptor and never double-closes the caller's original `fd`.
        let borrowed =
            std::mem::ManuallyDrop::new(unsafe { std::os::unix::net::UnixStream::from_raw_fd(fd) });
        if borrowed.set_nonblocking(true).is_err() {
            return -4;
        }
        let Ok(cloned) = borrowed.try_clone() else {
            return -5;
        };
        if cloned.set_nonblocking(true).is_err() {
            return -5;
        }
        let Ok(tokio_stream) = tokio::net::UnixStream::from_std(cloned) else {
            return -5;
        };
        let _handle = srv.spawn_transparent_stream(tokio_stream, host, target_port, app_id, pid);
        drop(std::mem::ManuallyDrop::into_inner(borrowed));
        0
    }))
    .unwrap_or(-10)
}

#[cfg(not(unix))]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn netpane_ffi_handle_transparent_flow_fd(
    _handle: *mut NetpaneHandle,
    _fd: i32,
    _target_host: *const c_char,
    _target_port: u16,
    _source_app_id: *const c_char,
    _source_pid: u32,
) -> i32 {
    -99
}

#[cfg(all(test, unix))]
mod tests {
    use std::ffi::CString;
    use std::os::unix::io::IntoRawFd;
    use std::os::unix::net::UnixStream as StdUnixStream;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::Duration;

    use super::*;
    use proxy_domain::{FlowQueryResponse, TerminalEnvBundle};
    use proxy_engine::app_radar::AppRadarEntry;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
    use rustls::{ClientConfig, RootCertStore, ServerConfig};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio_rustls::{TlsAcceptor, TlsConnector};

    static FFI_TEST_SEQ: AtomicU64 = AtomicU64::new(1);

    struct HandleGuard(*mut NetpaneHandle);

    impl Drop for HandleGuard {
        fn drop(&mut self) {
            unsafe { netpane_ffi_stop_and_free(self.0) };
        }
    }

    fn take_c_string(ptr: *mut c_char) -> Result<String, Box<dyn std::error::Error>> {
        if ptr.is_null() {
            return Err("unexpected NULL C string".into());
        }
        let s = unsafe { CStr::from_ptr(ptr) }.to_str()?.to_string();
        unsafe { netpane_ffi_string_free(ptr) };
        Ok(s)
    }

    fn start_test_handle(
        prefix: &str,
        ssl_enabled: bool,
    ) -> Result<(HandleGuard, PathBuf), Box<dyn std::error::Error>> {
        let seq = FFI_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "netpane-ffi-mas-test-{prefix}-{}-{seq}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir)?;
        let cfg = serde_json::json!({
            "listen_port": 0,
            "runtime_dir": dir.to_string_lossy(),
            "ca_dir": dir.join("ca").to_string_lossy(),
            "ssl_proxying_enabled": ssl_enabled,
            "honor_system_bypass": true,
            "insecure_upstream": true,
            "load_persisted_rules": false,
        });
        let cfg_c = CString::new(cfg.to_string())?;
        let handle = netpane_ffi_start(cfg_c.as_ptr());
        if handle.is_null() {
            return Err("netpane_ffi_start returned NULL".into());
        }
        Ok((HandleGuard(handle), dir))
    }

    fn query_flows_vec(
        handle: *mut NetpaneHandle,
    ) -> Result<FlowQueryResponse, Box<dyn std::error::Error>> {
        let raw = take_c_string(netpane_ffi_query_flows(handle, std::ptr::null()))?;
        Ok(serde_json::from_str(&raw)?)
    }

    fn build_self_signed_tls_server_config(
        host: &str,
    ) -> Result<(Arc<ServerConfig>, CertificateDer<'static>), Box<dyn std::error::Error>> {
        proxy_engine::tls::ensure_crypto_provider();
        let ck = rcgen::generate_simple_self_signed(vec![host.to_string()])?;
        let cert_der = ck.cert.der().clone();
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(ck.key_pair.serialize_der()));
        let cfg = ServerConfig::builder_with_provider(Arc::new(
            proxy_engine::tls::ring_crypto_provider(),
        ))
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(vec![cert_der.clone()], key_der)?;
        Ok((Arc::new(cfg), cert_der))
    }

    fn build_client_tls_config(
        root_der: CertificateDer<'static>,
    ) -> Result<Arc<ClientConfig>, Box<dyn std::error::Error>> {
        proxy_engine::tls::ensure_crypto_provider();
        let mut roots = RootCertStore::empty();
        roots.add(root_der)?;
        let cfg = ClientConfig::builder_with_provider(Arc::new(
            proxy_engine::tls::ring_crypto_provider(),
        ))
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
        Ok(Arc::new(cfg))
    }

    fn run_async<F>(fut: F) -> Result<(), Box<dyn std::error::Error>>
    where
        F: std::future::Future<Output = Result<(), Box<dyn std::error::Error>>>,
    {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        rt.block_on(fut)
    }

    #[test]
    fn transparent_flow_fd_routes_tls_sni_blind_when_mitm_off()
    -> Result<(), Box<dyn std::error::Error>> {
        let (guard, dir) = start_test_handle("tls-blind", false)?;
        run_async(async {
            let (srv_cfg, srv_cert_der) = build_self_signed_tls_server_config("localhost")?;
            let acceptor = TlsAcceptor::from(srv_cfg);

            let listener = TcpListener::bind("127.0.0.1:0").await?;
            let port = listener.local_addr()?.port();
            let server_task = tokio::spawn(async move {
                let Ok((tcp, _)) = listener.accept().await else {
                    return;
                };
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let mut req_buf = [0u8; 256];
                let _ = tls.read(&mut req_buf).await;
                let _ = tls
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nblind",
                    )
                    .await;
                let _ = tls.shutdown().await;
            });

            let (client_std, engine_std) = StdUnixStream::pair()?;
            client_std.set_nonblocking(true)?;
            let engine_fd = engine_std.into_raw_fd();
            let target_host = CString::new("127.0.0.1")?;
            let app_id = CString::new("com.apple.Safari")?;
            let rc = unsafe {
                netpane_ffi_handle_transparent_flow_fd(
                    guard.0,
                    engine_fd,
                    target_host.as_ptr(),
                    port,
                    app_id.as_ptr(),
                    5150,
                )
            };
            assert_eq!(rc, 0);

            let client_io = tokio::net::UnixStream::from_std(client_std)?;
            let connector = TlsConnector::from(build_client_tls_config(srv_cert_der)?);
            let mut tls = connector
                .connect(ServerName::try_from("localhost".to_string())?, client_io)
                .await?;
            tls.write_all(b"GET /check HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                .await?;
            let mut response = Vec::new();
            tls.read_to_end(&mut response).await?;
            let resp_str = String::from_utf8_lossy(&response);
            assert!(
                resp_str.ends_with("blind"),
                "unexpected response: {resp_str}"
            );
            let _ = server_task.await;

            let mut matched = None;
            for _ in 0..40 {
                let res = query_flows_vec(guard.0)?;
                if let Some(f) = res.flows.first() {
                    matched = Some(f.clone());
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            let flow = matched.ok_or("expected blind transparent flow to be recorded")?;
            assert!(!flow.mitm_decrypted);
            assert_eq!(flow.sni.as_deref(), Some("localhost"));
            assert_eq!(flow.client_app_id.as_deref(), Some("com.apple.Safari"));
            Ok(())
        })?;

        drop(guard);
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn transparent_flow_fd_decrypts_mitm_and_applies_map_response()
    -> Result<(), Box<dyn std::error::Error>> {
        let (guard, dir) = start_test_handle("tls-mitm-map", true)?;
        run_async(async {
            let rule_json = serde_json::json!({
                "id": "rule-mas-mock",
                "name": "Mock HTTPS Response",
                "enabled": true,
                "priority": 100,
                "match_spec": {
                    "host_glob": "mock.mas.local",
                    "path_glob": "/v1/status",
                    "method": "GET"
                },
                "action": {
                    "kind": "map_response",
                    "status_code": 200,
                    "headers": [["Content-Type", "application/json"]],
                    "body_utf8": "{\"mocked\":true}"
                }
            });
            let rule_c = CString::new(rule_json.to_string())?;
            let _ = take_c_string(netpane_ffi_upsert_rule(guard.0, rule_c.as_ptr()))?;

            let verify_host = CString::new("verify.netpane.local")?;
            let verify_json = take_c_string(netpane_ffi_generate_ephemeral_verify_cert_der(
                guard.0,
                verify_host.as_ptr(),
            ))?;
            let verify_val: serde_json::Value = serde_json::from_str(&verify_json)?;
            let root_b64 = verify_val["root_ca_der_base64"]
                .as_str()
                .ok_or("missing root_ca_der_base64")?;
            let root_der = CertificateDer::from(BASE64_STANDARD.decode(root_b64)?);

            let (client_std, engine_std) = StdUnixStream::pair()?;
            client_std.set_nonblocking(true)?;
            let engine_fd = engine_std.into_raw_fd();
            let target_host = CString::new("mock.mas.local")?;
            let app_id = CString::new("com.example.Client")?;
            let rc = unsafe {
                netpane_ffi_handle_transparent_flow_fd(
                    guard.0,
                    engine_fd,
                    target_host.as_ptr(),
                    443,
                    app_id.as_ptr(),
                    9001,
                )
            };
            assert_eq!(rc, 0);

            let client_io = tokio::net::UnixStream::from_std(client_std)?;
            let connector = TlsConnector::from(build_client_tls_config(root_der)?);
            let mut tls = connector
                .connect(
                    ServerName::try_from("mock.mas.local".to_string())?,
                    client_io,
                )
                .await?;
            tls.write_all(
                b"GET /v1/status HTTP/1.1\r\nHost: mock.mas.local\r\nConnection: close\r\n\r\n",
            )
            .await?;
            let mut response = Vec::new();
            tls.read_to_end(&mut response).await?;
            let resp_str = String::from_utf8_lossy(&response);
            assert!(
                resp_str.contains(r#"{"mocked":true}"#),
                "expected mocked body, got: {resp_str}"
            );
            Ok(())
        })?;

        drop(guard);
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn transparent_flow_fd_routes_plain_http_and_records_source_app_id()
    -> Result<(), Box<dyn std::error::Error>> {
        let (guard, dir) = start_test_handle("plain-http", false)?;
        assert_eq!(netpane_ffi_set_app_radar_enabled(guard.0, true), 0);
        run_async(async {
            let listener = TcpListener::bind("127.0.0.1:0").await?;
            let port = listener.local_addr()?.port();
            let server_task = tokio::spawn(async move {
                let Ok((mut sock, _)) = listener.accept().await else {
                    return;
                };
                let mut req_buf = [0u8; 512];
                let _ = sock.read(&mut req_buf).await;
                let _ = sock
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello",
                    )
                    .await;
                let _ = sock.shutdown().await;
            });

            let (client_std, engine_std) = StdUnixStream::pair()?;
            client_std.set_nonblocking(true)?;
            let engine_fd = engine_std.into_raw_fd();
            let target_host = CString::new("127.0.0.1")?;
            let app_id = CString::new("com.example.App")?;
            let rc = unsafe {
                netpane_ffi_handle_transparent_flow_fd(
                    guard.0,
                    engine_fd,
                    target_host.as_ptr(),
                    port,
                    app_id.as_ptr(),
                    4242,
                )
            };
            assert_eq!(rc, 0);

            let mut client_io = tokio::net::UnixStream::from_std(client_std)?;
            client_io
                .write_all(b"GET /hello HTTP/1.1\r\nConnection: close\r\n\r\n")
                .await?;
            let mut resp = Vec::new();
            client_io.read_to_end(&mut resp).await?;
            let resp_str = String::from_utf8_lossy(&resp);
            assert!(
                resp_str.ends_with("hello"),
                "unexpected response: {resp_str}"
            );
            let _ = server_task.await;

            let mut flow_opt = None;
            for _ in 0..40 {
                let q = query_flows_vec(guard.0)?;
                if let Some(f) = q.flows.first()
                    && f.status_code == Some(200)
                {
                    flow_opt = Some(f.clone());
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            let flow = flow_opt.ok_or("expected plain HTTP transparent flow")?;
            assert_eq!(flow.client_app_id.as_deref(), Some("com.example.App"));
            assert_eq!(flow.client_pid, Some(4242));

            let radar_raw = take_c_string(netpane_ffi_app_radar_snapshot(guard.0))?;
            let radar: Vec<AppRadarEntry> = serde_json::from_str(&radar_raw)?;
            let entry = radar
                .iter()
                .find(|e| e.pid == 4242 && e.app_id.as_deref() == Some("com.example.App"))
                .ok_or("expected AppRadarEntry for com.example.App (pid 4242)")?;
            assert!(entry.total_rx_bytes > 0);
            Ok(())
        })?;

        drop(guard);
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn transparent_flow_fd_app_radar_zero_overhead_when_disabled()
    -> Result<(), Box<dyn std::error::Error>> {
        let (guard, dir) = start_test_handle("radar-off", false)?;
        assert_eq!(netpane_ffi_set_app_radar_enabled(guard.0, false), 0);
        run_async(async {
            let listener = TcpListener::bind("127.0.0.1:0").await?;
            let port = listener.local_addr()?.port();
            let server_task = tokio::spawn(async move {
                let Ok((mut sock, _)) = listener.accept().await else {
                    return;
                };
                let mut req_buf = [0u8; 512];
                let _ = sock.read(&mut req_buf).await;
                let _ = sock
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .await;
                let _ = sock.shutdown().await;
            });

            let (client_std, engine_std) = StdUnixStream::pair()?;
            client_std.set_nonblocking(true)?;
            let target_host = CString::new("127.0.0.1")?;
            let app_id = CString::new("com.example.Quiet")?;
            let rc = unsafe {
                netpane_ffi_handle_transparent_flow_fd(
                    guard.0,
                    engine_std.into_raw_fd(),
                    target_host.as_ptr(),
                    port,
                    app_id.as_ptr(),
                    7777,
                )
            };
            assert_eq!(rc, 0);

            let mut client_io = tokio::net::UnixStream::from_std(client_std)?;
            client_io
                .write_all(b"GET /quiet HTTP/1.1\r\nConnection: close\r\n\r\n")
                .await?;
            let mut resp = Vec::new();
            client_io.read_to_end(&mut resp).await?;
            let _ = server_task.await;

            let radar_raw = take_c_string(netpane_ffi_app_radar_snapshot(guard.0))?;
            let radar: Vec<AppRadarEntry> = serde_json::from_str(&radar_raw)?;
            assert!(
                radar.is_empty(),
                "expected empty AppRadar snapshot when OFF"
            );
            Ok(())
        })?;

        drop(guard);
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn terminal_env_bundle_includes_all_proxy_and_escapes_paths()
    -> Result<(), Box<dyn std::error::Error>> {
        let (guard, dir) = start_test_handle("term-env", false)?;
        let raw = take_c_string(netpane_ffi_terminal_env_bundle(guard.0))?;
        let bundle: TerminalEnvBundle = serde_json::from_str(&raw)?;
        assert!(
            bundle
                .bash_zsh
                .contains(&format!("export ALL_PROXY='{}'", bundle.proxy_url))
        );
        assert!(
            bundle
                .bash_zsh
                .contains(&format!("export HTTP_PROXY='{}'", bundle.proxy_url))
        );
        assert!(
            bundle
                .bash_zsh
                .contains(&format!("export HTTPS_PROXY='{}'", bundle.proxy_url))
        );
        assert!(
            bundle
                .bash_zsh
                .contains("export NO_PROXY='localhost,127.0.0.1,::1'")
        );

        let escaped = proxy_domain::build_terminal_env_bundle(9090, "/tmp/O'Brien dir/ca.pem");
        assert!(
            escaped
                .bash_zsh
                .contains("export ALL_PROXY='http://127.0.0.1:9090'")
        );
        assert!(escaped.bash_zsh.contains("'/tmp/O'\\''Brien dir/ca.pem'"));

        drop(guard);
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn transparent_flow_fd_preserves_caller_fd_on_error() -> Result<(), Box<dyn std::error::Error>>
    {
        use std::os::unix::io::AsRawFd;

        const F_GETFD: i32 = 1;
        unsafe extern "C" {
            fn fcntl(fd: i32, cmd: i32, ...) -> i32;
        }

        let (guard, dir) = start_test_handle("fd-err-contract", false)?;
        let (_peer, engine_std) = StdUnixStream::pair()?;
        let raw_fd = engine_std.as_raw_fd();
        let valid_host = CString::new("example.com")?;
        let empty_host = CString::new("")?;

        // Null handle must fail and leave caller FD open.
        let rc_null = unsafe {
            netpane_ffi_handle_transparent_flow_fd(
                std::ptr::null_mut(),
                raw_fd,
                valid_host.as_ptr(),
                443,
                std::ptr::null(),
                0,
            )
        };
        assert_ne!(rc_null, 0);
        assert!(unsafe { fcntl(raw_fd, F_GETFD) } >= 0);

        // Zero port must fail and leave caller FD open.
        let rc_port = unsafe {
            netpane_ffi_handle_transparent_flow_fd(
                guard.0,
                raw_fd,
                valid_host.as_ptr(),
                0,
                std::ptr::null(),
                0,
            )
        };
        assert_ne!(rc_port, 0);
        assert!(unsafe { fcntl(raw_fd, F_GETFD) } >= 0);

        // Empty host must fail and leave caller FD open.
        let rc_host = unsafe {
            netpane_ffi_handle_transparent_flow_fd(
                guard.0,
                raw_fd,
                empty_host.as_ptr(),
                443,
                std::ptr::null(),
                0,
            )
        };
        assert_ne!(rc_host, 0);
        assert!(unsafe { fcntl(raw_fd, F_GETFD) } >= 0);

        // Caller retains ownership and closes cleanly via Drop.
        drop(engine_std);
        drop(guard);
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }
}
