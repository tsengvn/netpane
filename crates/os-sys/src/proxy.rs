use std::fs::{self, OpenOptions};
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use proxy_domain::{SystemProxyStatus, UpstreamProxyConfig};
use serde::{Deserialize, Serialize};

use crate::OsSysError;

pub const ENV_OS_PROXY_MOCK_FILE: &str = "NETPANE_OS_PROXY_MOCK_FILE";
pub const ENV_FORBID_REAL_SYSPROXY: &str = "NETPANE_FORBID_REAL_SYSPROXY";
pub const SYSTEM_PROXY_JOURNAL_FILENAME: &str = "system-proxy-journal.json";
pub const DEFAULT_PROXY_BYPASS: &str = "<local>;localhost;127.0.0.1;[::1]";

fn is_real_sysproxy_forbidden() -> bool {
    std::env::var(ENV_FORBID_REAL_SYSPROXY)
        .ok()
        .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"))
}

static ATOMIC_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

/// Snapshot of OS or mock system proxy configuration.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct OsProxyState {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub server: Option<String>,
    #[serde(default)]
    pub bypass: Option<String>,
    #[serde(default)]
    pub auto_config_url: Option<String>,
}

/// Per-service snapshot of macOS `networksetup` proxy configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MacOsServiceProxySnapshot {
    pub service: String,
    pub web_enabled: bool,
    pub web_server: Option<String>,
    pub web_port: Option<u16>,
    pub secure_enabled: bool,
    pub secure_server: Option<String>,
    pub secure_port: Option<u16>,
    #[serde(default)]
    pub bypass_domains: Vec<String>,
}

/// Crash-safe rollback journal persisted to `<runtime_dir>/system-proxy-journal.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SystemProxyJournal {
    pub version: u32,
    pub backend_kind: String,
    pub listen_endpoint: String,
    pub previous: OsProxyState,
    #[serde(default)]
    pub macos_services: Vec<MacOsServiceProxySnapshot>,
    #[serde(default)]
    pub chained_upstream: Option<UpstreamProxyConfig>,
    #[serde(default)]
    pub mock_state_file: Option<String>,
    #[serde(default)]
    pub owner_pid: Option<u32>,
    pub created_at_ms: u64,
}

#[derive(Debug, Clone)]
pub enum ProxyBackend {
    MockFile(PathBuf),
    #[cfg(windows)]
    WindowsWinInet,
    #[cfg(target_os = "macos")]
    MacOsNetworkSetup,
    #[cfg(not(any(windows, target_os = "macos")))]
    Unsupported,
}

impl ProxyBackend {
    /// Resolve active backend: explicit `mock_state_file` wins, then `NETPANE_OS_PROXY_MOCK_FILE`,
    /// then the native OS backend.
    #[must_use]
    pub fn resolve(mock_state_file: Option<&Path>) -> Self {
        if let Some(path) = mock_state_file {
            return Self::MockFile(path.to_path_buf());
        }
        if let Some(env_path) = std::env::var_os(ENV_OS_PROXY_MOCK_FILE)
            && !env_path.is_empty()
        {
            return Self::MockFile(PathBuf::from(env_path));
        }
        #[cfg(windows)]
        {
            Self::WindowsWinInet
        }
        #[cfg(target_os = "macos")]
        {
            Self::MacOsNetworkSetup
        }
        #[cfg(not(any(windows, target_os = "macos")))]
        {
            Self::Unsupported
        }
    }

    #[must_use]
    pub fn kind(&self) -> &'static str {
        match self {
            Self::MockFile(_) => "mock_file",
            #[cfg(windows)]
            Self::WindowsWinInet => "windows_wininet",
            #[cfg(target_os = "macos")]
            Self::MacOsNetworkSetup => "macos_networksetup",
            #[cfg(not(any(windows, target_os = "macos")))]
            Self::Unsupported => "unsupported",
        }
    }

    #[must_use]
    pub fn mock_path(&self) -> Option<&Path> {
        match self {
            Self::MockFile(path) => Some(path.as_path()),
            #[cfg(windows)]
            Self::WindowsWinInet => None,
            #[cfg(target_os = "macos")]
            Self::MacOsNetworkSetup => None,
            #[cfg(not(any(windows, target_os = "macos")))]
            Self::Unsupported => None,
        }
    }

    pub fn read_snapshot(
        &self,
    ) -> Result<(OsProxyState, Vec<MacOsServiceProxySnapshot>), OsSysError> {
        match self {
            Self::MockFile(path) => Ok((read_mock_proxy_state(path)?, Vec::new())),
            #[cfg(windows)]
            Self::WindowsWinInet => Ok((crate::windows::read_wininet_proxy_state()?, Vec::new())),
            #[cfg(target_os = "macos")]
            Self::MacOsNetworkSetup => crate::macos::read_macos_proxy_snapshot(),
            #[cfg(not(any(windows, target_os = "macos")))]
            Self::Unsupported => Err(OsSysError::Unsupported("system proxy read")),
        }
    }

    /// Fast read-only OS proxy state lookup for status inspection without enumerating every
    /// per-service network interface (on macOS uses a single `scutil --proxy` call instead of
    /// `1 + 3*N` serial `networksetup` subprocesses).
    pub fn read_status_state(&self) -> Result<OsProxyState, OsSysError> {
        match self {
            Self::MockFile(path) => read_mock_proxy_state(path),
            #[cfg(windows)]
            Self::WindowsWinInet => crate::windows::read_wininet_proxy_state(),
            #[cfg(target_os = "macos")]
            Self::MacOsNetworkSetup => crate::macos::read_macos_proxy_status_fast(),
            #[cfg(not(any(windows, target_os = "macos")))]
            Self::Unsupported => Err(OsSysError::Unsupported("system proxy read")),
        }
    }

    pub fn apply_netpane_proxy(&self, host: &str, port: u16) -> Result<(), OsSysError> {
        if host.is_empty() || port == 0 {
            return Err(OsSysError::InvalidEndpoint(format!("{host}:{port}")));
        }
        let endpoint = format_host_port(host, port);
        match self {
            Self::MockFile(path) => {
                let state = OsProxyState {
                    enabled: true,
                    server: Some(endpoint),
                    bypass: Some(DEFAULT_PROXY_BYPASS.to_string()),
                    auto_config_url: None,
                };
                write_mock_proxy_state(path, &state)
            }
            #[cfg(windows)]
            Self::WindowsWinInet => {
                if is_real_sysproxy_forbidden() {
                    return Err(OsSysError::CommandFailed(
                        "real OS system proxy mutation forbidden by NETPANE_FORBID_REAL_SYSPROXY=1"
                            .to_string(),
                    ));
                }
                let state = OsProxyState {
                    enabled: true,
                    server: Some(endpoint),
                    bypass: Some(DEFAULT_PROXY_BYPASS.to_string()),
                    auto_config_url: None,
                };
                crate::windows::apply_wininet_proxy_state(&state)
            }
            #[cfg(target_os = "macos")]
            Self::MacOsNetworkSetup => {
                if is_real_sysproxy_forbidden() {
                    return Err(OsSysError::CommandFailed(
                        "real OS system proxy mutation forbidden by NETPANE_FORBID_REAL_SYSPROXY=1"
                            .to_string(),
                    ));
                }
                crate::macos::enable_macos_proxy_all_services(host, port)
            }
            #[cfg(not(any(windows, target_os = "macos")))]
            Self::Unsupported => Err(OsSysError::Unsupported("system proxy enable")),
        }
    }

    pub fn restore_snapshot(
        &self,
        previous: &OsProxyState,
        macos_services: &[MacOsServiceProxySnapshot],
    ) -> Result<(), OsSysError> {
        let _ = macos_services;
        match self {
            Self::MockFile(path) => write_mock_proxy_state(path, previous),
            #[cfg(windows)]
            Self::WindowsWinInet => {
                if is_real_sysproxy_forbidden() {
                    return Err(OsSysError::CommandFailed(
                        "real OS system proxy mutation forbidden by NETPANE_FORBID_REAL_SYSPROXY=1"
                            .to_string(),
                    ));
                }
                crate::windows::apply_wininet_proxy_state(previous)
            }
            #[cfg(target_os = "macos")]
            Self::MacOsNetworkSetup => {
                if is_real_sysproxy_forbidden() {
                    return Err(OsSysError::CommandFailed(
                        "real OS system proxy mutation forbidden by NETPANE_FORBID_REAL_SYSPROXY=1"
                            .to_string(),
                    ));
                }
                crate::macos::restore_macos_proxy_snapshot(macos_services)
            }
            #[cfg(not(any(windows, target_os = "macos")))]
            Self::Unsupported => Err(OsSysError::Unsupported("system proxy restore")),
        }
    }

    pub fn disable_direct(&self) -> Result<(), OsSysError> {
        match self {
            Self::MockFile(path) => {
                let mut current = read_mock_proxy_state(path)?;
                current.enabled = false;
                write_mock_proxy_state(path, &current)
            }
            #[cfg(windows)]
            Self::WindowsWinInet => {
                if is_real_sysproxy_forbidden() {
                    return Err(OsSysError::CommandFailed(
                        "real OS system proxy mutation forbidden by NETPANE_FORBID_REAL_SYSPROXY=1"
                            .to_string(),
                    ));
                }
                let mut current = crate::windows::read_wininet_proxy_state()?;
                current.enabled = false;
                crate::windows::apply_wininet_proxy_state(&current)
            }
            #[cfg(target_os = "macos")]
            Self::MacOsNetworkSetup => {
                if is_real_sysproxy_forbidden() {
                    return Err(OsSysError::CommandFailed(
                        "real OS system proxy mutation forbidden by NETPANE_FORBID_REAL_SYSPROXY=1"
                            .to_string(),
                    ));
                }
                crate::macos::disable_macos_proxy_all_services()
            }
            #[cfg(not(any(windows, target_os = "macos")))]
            Self::Unsupported => Err(OsSysError::Unsupported("system proxy disable")),
        }
    }
}

#[must_use]
pub fn journal_path_for(runtime_dir: &Path) -> PathBuf {
    runtime_dir.join(SYSTEM_PROXY_JOURNAL_FILENAME)
}

pub fn read_mock_proxy_state(path: &Path) -> Result<OsProxyState, OsSysError> {
    if !path.exists() {
        return Ok(OsProxyState::default());
    }
    let bytes = fs::read(path)?;
    serde_json::from_slice(&bytes)
        .map_err(|err| OsSysError::CommandFailed(format!("invalid mock proxy JSON: {err}")))
}

pub fn write_mock_proxy_state(path: &Path, state: &OsProxyState) -> Result<(), OsSysError> {
    write_json_atomic(path, state)
}

pub fn read_journal(path: &Path) -> Result<Option<SystemProxyJournal>, OsSysError> {
    if !path.exists() {
        return Ok(None);
    }
    let bytes = fs::read(path)?;
    let journal: SystemProxyJournal = serde_json::from_slice(&bytes)
        .map_err(|err| OsSysError::CommandFailed(format!("invalid proxy journal JSON: {err}")))?;
    Ok(Some(journal))
}

/// Enable OS/mock System Proxy for Netpane, writing the crash-safe rollback journal first and
/// protecting against self-poisoning if OS settings already point to Netpane's own port.
pub fn enable_system_proxy(
    runtime_dir: &Path,
    listen_host: &str,
    listen_port: u16,
    mock_state_file: Option<&Path>,
) -> Result<SystemProxyStatus, OsSysError> {
    if listen_host.is_empty() || listen_port == 0 {
        return Err(OsSysError::InvalidEndpoint(format!(
            "{listen_host}:{listen_port}"
        )));
    }

    let backend = ProxyBackend::resolve(mock_state_file);
    let backend_kind = backend.kind().to_string();
    let listen_endpoint = format_host_port(listen_host, listen_port);
    let journal_path = journal_path_for(runtime_dir);

    let (current_state, current_macos_services) = backend.read_snapshot()?;
    let points_to_self = current_state.enabled
        && current_state
            .server
            .as_deref()
            .is_some_and(|s| is_self_proxy_endpoint(s, listen_port));

    let mut wrote_new_journal = false;
    let (chained_upstream, detail) = if points_to_self {
        // Self-poison guard: if a valid pre-Netpane journal already exists, NEVER overwrite it.
        if let Ok(Some(existing_journal)) = read_journal(&journal_path) {
            (
                existing_journal.chained_upstream,
                format!(
                    "System proxy already points to {listen_endpoint}; preserved existing rollback journal"
                ),
            )
        } else {
            // No valid journal exists, but OS already points to our own port (dirty crash leftover).
            // Record previous = disabled rather than self-poisoning with 127.0.0.1:<listen_port>.
            let clean_journal = SystemProxyJournal {
                version: 1,
                backend_kind: backend_kind.clone(),
                listen_endpoint: listen_endpoint.clone(),
                previous: OsProxyState::default(),
                macos_services: sanitize_macos_self_snapshots(current_macos_services, listen_port),
                chained_upstream: None,
                mock_state_file: backend
                    .mock_path()
                    .map(|p| p.to_string_lossy().into_owned()),
                owner_pid: Some(std::process::id()),
                created_at_ms: now_unix_ms(),
            };
            write_json_atomic(&journal_path, &clean_journal)?;
            wrote_new_journal = true;
            (
                None,
                format!(
                    "System proxy enabled at {listen_endpoint} (self-poison guard reset dirty previous state to disabled)"
                ),
            )
        }
    } else {
        let chained = extract_chained_upstream(&current_state, listen_port);
        let journal = SystemProxyJournal {
            version: 1,
            backend_kind: backend_kind.clone(),
            listen_endpoint: listen_endpoint.clone(),
            previous: current_state,
            macos_services: current_macos_services,
            chained_upstream: chained.clone(),
            mock_state_file: backend
                .mock_path()
                .map(|p| p.to_string_lossy().into_owned()),
            owner_pid: Some(std::process::id()),
            created_at_ms: now_unix_ms(),
        };
        write_json_atomic(&journal_path, &journal)?;
        wrote_new_journal = true;
        let msg = match &chained {
            Some(up) => format!(
                "System proxy enabled at {listen_endpoint} (chaining upstream {})",
                up.authority()
            ),
            None => format!("System proxy enabled at {listen_endpoint}"),
        };
        (chained, msg)
    };

    if let Err(err) = backend.apply_netpane_proxy(listen_host, listen_port) {
        if wrote_new_journal {
            let _ = fs::remove_file(&journal_path);
        }
        return Err(err);
    }

    Ok(SystemProxyStatus {
        enabled: true,
        listen_endpoint,
        chained_upstream,
        watchdog_active: false,
        backend_kind,
        detail,
    })
}

/// Restore the pre-Netpane OS/mock proxy state from `journal_path` and remove the journal file.
///
/// Returns `Ok(true)` if a journal existed and was restored, or `Ok(false)` if no journal existed.
pub fn restore_from_journal(
    journal_path: &Path,
    mock_state_file_override: Option<&Path>,
) -> Result<bool, OsSysError> {
    let Some(journal) = read_journal(journal_path)? else {
        return Ok(false);
    };

    let journal_mock_path = journal.mock_state_file.as_deref().map(PathBuf::from);
    let effective_mock = mock_state_file_override.or(journal_mock_path.as_deref());
    let backend = ProxyBackend::resolve(effective_mock);

    backend.restore_snapshot(&journal.previous, &journal.macos_services)?;
    match fs::remove_file(journal_path) {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(OsSysError::Io(err)),
    }
    Ok(true)
}

/// Check whether a process with `pid` is currently running on this host.
#[must_use]
pub fn is_process_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    if pid == std::process::id() {
        return true;
    }
    #[cfg(windows)]
    {
        crate::windows::is_process_alive(pid)
    }
    #[cfg(unix)]
    {
        std::process::Command::new("kill")
            .args(["-0", &pid.to_string()])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    }
    #[cfg(not(any(windows, unix)))]
    {
        false
    }
}

/// Inspect `<runtime_dir>/system-proxy-journal.json` on startup and restore it if it belongs to
/// a dead or unknown previous session (`owner_pid` is `None`, or `owner_pid != current_pid` and
/// `!is_process_alive(owner_pid)`).
pub fn recover_orphaned_journal(
    runtime_dir: &Path,
    mock_state_file_override: Option<&Path>,
) -> Result<bool, OsSysError> {
    let journal_path = journal_path_for(runtime_dir);
    let Some(journal) = read_journal(&journal_path)? else {
        return Ok(false);
    };

    let current_pid = std::process::id();
    let is_orphaned = match journal.owner_pid {
        None => true,
        Some(pid) if pid == current_pid => false,
        Some(pid) => !is_process_alive(pid),
    };
    if !is_orphaned {
        return Ok(false);
    }

    restore_from_journal(&journal_path, mock_state_file_override)
}

/// Cleanly disable System Proxy, restoring any saved journal state (or disabling directly if none).
pub fn disable_system_proxy(
    runtime_dir: &Path,
    listen_endpoint: &str,
    mock_state_file: Option<&Path>,
) -> Result<SystemProxyStatus, OsSysError> {
    let backend = ProxyBackend::resolve(mock_state_file);
    let backend_kind = backend.kind().to_string();
    let journal_path = journal_path_for(runtime_dir);

    let detail = if restore_from_journal(&journal_path, mock_state_file)? {
        "System proxy disabled and previous OS proxy settings restored from journal".to_string()
    } else {
        let current = backend.read_status_state()?;
        if current.enabled {
            backend.disable_direct()?;
            "System proxy disabled directly (no rollback journal present)".to_string()
        } else {
            "System proxy is already disabled".to_string()
        }
    };

    Ok(SystemProxyStatus {
        enabled: false,
        listen_endpoint: listen_endpoint.to_string(),
        chained_upstream: None,
        watchdog_active: false,
        backend_kind,
        detail,
    })
}

/// Read live System Proxy status for `listen_endpoint` without mutating OS settings.
pub fn inspect_system_proxy_status(
    runtime_dir: &Path,
    listen_endpoint: &str,
    watchdog_active: bool,
    mock_state_file: Option<&Path>,
) -> Result<SystemProxyStatus, OsSysError> {
    let backend = ProxyBackend::resolve(mock_state_file);
    let backend_kind = backend.kind().to_string();
    let journal_path = journal_path_for(runtime_dir);
    let journal = read_journal(&journal_path).ok().flatten();

    let current = backend.read_status_state()?;
    let listen_port = UpstreamProxyConfig::parse(listen_endpoint)
        .ok()
        .map(|u| u.port);

    let enabled_for_netpane = if let Some(port) = listen_port {
        current.enabled
            && current
                .server
                .as_deref()
                .is_some_and(|s| is_self_proxy_endpoint(s, port))
    } else {
        current.enabled
    };

    let chained_upstream = if enabled_for_netpane {
        journal.as_ref().and_then(|j| j.chained_upstream.clone())
    } else {
        None
    };

    let effective_endpoint = if listen_endpoint.is_empty() {
        journal
            .as_ref()
            .map(|j| j.listen_endpoint.clone())
            .or_else(|| current.server.clone())
            .unwrap_or_default()
    } else {
        listen_endpoint.to_string()
    };

    let detail = if enabled_for_netpane {
        match &chained_upstream {
            Some(up) => format!(
                "System proxy active at {effective_endpoint} (chaining upstream {})",
                up.authority()
            ),
            None => format!("System proxy active at {effective_endpoint}"),
        }
    } else if current.enabled {
        format!(
            "System proxy enabled for external server {}",
            current.server.as_deref().unwrap_or("<unknown>")
        )
    } else {
        "System proxy disabled".to_string()
    };

    Ok(SystemProxyStatus {
        enabled: enabled_for_netpane,
        listen_endpoint: effective_endpoint,
        chained_upstream,
        watchdog_active,
        backend_kind,
        detail,
    })
}

/// Parse an OS `ProxyServer` string (`"127.0.0.1:8888"`, `"http=corp:3128;https=corp:3128"`, etc.)
/// into an `UpstreamProxyConfig`.
#[must_use]
pub fn parse_proxy_server_endpoint(server: &str) -> Option<UpstreamProxyConfig> {
    let trimmed = server.trim();
    if trimmed.is_empty() {
        return None;
    }

    // Handle scheme-keyed WinINet syntax: `http=proxy.corp:3128;https=proxy.corp:3128`
    if trimmed.contains('=') {
        let mut fallback: Option<UpstreamProxyConfig> = None;
        for part in trimmed.split(';') {
            let entry = part.trim();
            if let Some((scheme, target)) = entry.split_once('=') {
                let scheme_lower = scheme.trim().to_ascii_lowercase();
                if let Ok(parsed) = UpstreamProxyConfig::parse(target) {
                    if scheme_lower == "http" {
                        return Some(parsed);
                    }
                    if scheme_lower == "https" && fallback.is_none() {
                        fallback = Some(parsed);
                    }
                }
            }
        }
        return fallback;
    }

    UpstreamProxyConfig::parse(trimmed).ok()
}

/// Check whether an OS `ProxyServer` string points to Netpane's own loopback port.
#[must_use]
pub fn is_self_proxy_endpoint(server: &str, listen_port: u16) -> bool {
    if listen_port == 0 {
        return false;
    }

    let check_candidate = |candidate: &str| -> bool {
        let Ok(parsed) = UpstreamProxyConfig::parse(candidate) else {
            return false;
        };
        if parsed.port != listen_port {
            return false;
        }
        is_loopback_host(&parsed.host)
    };

    let trimmed = server.trim();
    if trimmed.contains('=') {
        trimmed.split(';').any(|part| {
            part.split_once('=')
                .is_some_and(|(_, target)| check_candidate(target))
        })
    } else {
        check_candidate(trimmed)
    }
}

/// Extract a non-self corporate upstream HTTP proxy from a pre-existing OS proxy snapshot.
#[must_use]
pub fn extract_chained_upstream(
    state: &OsProxyState,
    listen_port: u16,
) -> Option<UpstreamProxyConfig> {
    if !state.enabled {
        return None;
    }
    let server = state.server.as_deref()?;
    if is_self_proxy_endpoint(server, listen_port) {
        return None;
    }
    parse_proxy_server_endpoint(server)
}

/// Parse `networksetup -listallnetworkservices` stdout into active (non-`*`) service names.
#[must_use]
pub fn parse_macos_network_services(stdout: &str) -> Vec<String> {
    stdout
        .lines()
        .map(str::trim)
        .filter(|line| {
            !line.is_empty() && !line.starts_with('*') && !line.starts_with("An asterisk (*)")
        })
        .map(ToString::to_string)
        .collect()
}

/// Parse `networksetup -getwebproxy` or `-getsecurewebproxy` stdout into `(enabled, server, port)`.
#[must_use]
pub fn parse_macos_proxy_output(stdout: &str) -> (bool, Option<String>, Option<u16>) {
    let mut enabled = false;
    let mut server: Option<String> = None;
    let mut port: Option<u16> = None;

    for line in stdout.lines() {
        let Some((key, val)) = line.split_once(':') else {
            continue;
        };
        let k = key.trim();
        let v = val.trim();
        if k.eq_ignore_ascii_case("Enabled") {
            enabled = v.eq_ignore_ascii_case("Yes");
        } else if k.eq_ignore_ascii_case("Server") && !v.is_empty() {
            server = Some(v.to_string());
        } else if k.eq_ignore_ascii_case("Port")
            && let Ok(p) = v.parse::<u16>()
            && p > 0
        {
            port = Some(p);
        }
    }

    (enabled, server, port)
}

/// Parse `networksetup -getproxybypassdomains` stdout.
#[must_use]
pub fn parse_macos_bypass_output(stdout: &str) -> Vec<String> {
    stdout
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with("There aren't any bypass domains"))
        .map(ToString::to_string)
        .collect()
}

/// Parse `scutil --proxy` stdout on macOS into `OsProxyState` in O(1) without calling `networksetup`.
#[must_use]
pub fn parse_macos_scutil_proxy_output(stdout: &str) -> OsProxyState {
    let mut http_enable = false;
    let mut http_proxy: Option<String> = None;
    let mut http_port: Option<u16> = None;

    let mut https_enable = false;
    let mut https_proxy: Option<String> = None;
    let mut https_port: Option<u16> = None;

    let mut pac_enable = false;
    let mut pac_url: Option<String> = None;

    let mut exceptions: Vec<String> = Vec::new();
    let mut in_exceptions = false;

    for raw_line in stdout.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if in_exceptions {
            if line == "}" {
                in_exceptions = false;
                continue;
            }
            if let Some((_, val)) = line.split_once(':') {
                let item = val.trim();
                if !item.is_empty() {
                    exceptions.push(item.to_string());
                }
            }
            continue;
        }

        if line.starts_with("ExceptionsList") && line.contains('{') {
            in_exceptions = true;
            continue;
        }

        let Some((key, val)) = line.split_once(':') else {
            continue;
        };
        let k = key.trim();
        let v = val.trim();
        match k {
            "HTTPEnable" => http_enable = v == "1",
            "HTTPProxy" if !v.is_empty() => http_proxy = Some(v.to_string()),
            "HTTPPort" => http_port = v.parse::<u16>().ok().filter(|&p| p > 0),
            "HTTPSEnable" => https_enable = v == "1",
            "HTTPSProxy" if !v.is_empty() => https_proxy = Some(v.to_string()),
            "HTTPSPort" => https_port = v.parse::<u16>().ok().filter(|&p| p > 0),
            "ProxyAutoConfigEnable" => pac_enable = v == "1",
            "ProxyAutoConfigURLString" if !v.is_empty() => pac_url = Some(v.to_string()),
            _ => {}
        }
    }

    let bypass = (!exceptions.is_empty()).then(|| exceptions.join(";"));
    let auto_config_url = if pac_enable { pac_url } else { None };

    if http_enable && let (Some(srv), Some(port)) = (&http_proxy, http_port) {
        return OsProxyState {
            enabled: true,
            server: Some(format_host_port(srv, port)),
            bypass,
            auto_config_url,
        };
    }

    if https_enable && let (Some(srv), Some(port)) = (&https_proxy, https_port) {
        return OsProxyState {
            enabled: true,
            server: Some(format_host_port(srv, port)),
            bypass,
            auto_config_url,
        };
    }

    OsProxyState {
        enabled: false,
        server: None,
        bypass,
        auto_config_url,
    }
}

fn sanitize_macos_self_snapshots(
    services: Vec<MacOsServiceProxySnapshot>,
    listen_port: u16,
) -> Vec<MacOsServiceProxySnapshot> {
    services
        .into_iter()
        .map(|mut svc| {
            let web_is_self = svc.web_enabled
                && svc.web_port == Some(listen_port)
                && svc.web_server.as_deref().is_some_and(is_loopback_host);
            if web_is_self {
                svc.web_enabled = false;
                svc.web_server = None;
                svc.web_port = None;
            }
            let secure_is_self = svc.secure_enabled
                && svc.secure_port == Some(listen_port)
                && svc.secure_server.as_deref().is_some_and(is_loopback_host);
            if secure_is_self {
                svc.secure_enabled = false;
                svc.secure_server = None;
                svc.secure_port = None;
            }
            svc
        })
        .collect()
}

fn is_loopback_host(host: &str) -> bool {
    let normalized = host
        .trim()
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or_else(|| host.trim())
        .trim_end_matches('.')
        .to_ascii_lowercase();
    normalized == "127.0.0.1" || normalized == "localhost" || normalized == "::1"
}

pub(crate) fn format_host_port(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| u64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}

fn write_json_atomic<T: Serialize>(target: &Path, value: &T) -> Result<(), OsSysError> {
    if let Some(parent) = target.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }

    let payload = serde_json::to_vec_pretty(value)
        .map_err(|err| OsSysError::CommandFailed(format!("JSON serialization failed: {err}")))?;

    let seq = ATOMIC_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let file_name = target.file_name().map_or_else(
        || "state.json".to_string(),
        |n| n.to_string_lossy().into_owned(),
    );
    let tmp_path = target.with_file_name(format!("{file_name}.tmp.{}.{seq}", std::process::id()));

    {
        let mut opts = OpenOptions::new();
        opts.create(true).write(true).truncate(true);
        #[cfg(unix)]
        opts.mode(0o600);
        let mut file = opts.open(&tmp_path)?;
        file.write_all(&payload)?;
        file.sync_all()?;
    }

    if let Err(err) = fs::rename(&tmp_path, target) {
        let _ = fs::remove_file(&tmp_path);
        return Err(OsSysError::Io(err));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(prefix: &str) -> Result<PathBuf, OsSysError> {
        let seq = ATOMIC_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "netpane-os-sys-test-{prefix}-{}-{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&dir)?;
        Ok(dir)
    }

    #[test]
    fn parses_proxy_server_endpoints_and_detects_self_endpoints() {
        assert_eq!(
            parse_proxy_server_endpoint("127.0.0.1:8888"),
            Some(UpstreamProxyConfig::new_http("127.0.0.1", 8888))
        );
        assert_eq!(
            parse_proxy_server_endpoint("https=sec.corp:8443;http=corp.local:3128"),
            Some(UpstreamProxyConfig::new_http("corp.local", 3128))
        );
        assert_eq!(
            parse_proxy_server_endpoint("https=sec.corp:8443"),
            Some(UpstreamProxyConfig::new_http("sec.corp", 8443))
        );

        assert!(is_self_proxy_endpoint("127.0.0.1:9090", 9090));
        assert!(is_self_proxy_endpoint("localhost:9090", 9090));
        assert!(is_self_proxy_endpoint("[::1]:9090", 9090));
        assert!(is_self_proxy_endpoint(
            "http=127.0.0.1:9090;https=127.0.0.1:9090",
            9090
        ));
        assert!(!is_self_proxy_endpoint("127.0.0.1:8888", 9090));
        assert!(!is_self_proxy_endpoint("corp.local:9090", 9090));
    }

    #[test]
    fn mock_backend_chains_corporate_proxy_and_restores_cleanly() -> Result<(), OsSysError> {
        let dir = temp_dir("mock-chain")?;
        let mock_file = dir.join("mock-proxy.json");

        // Pre-populate corporate upstream proxy
        let corp_state = OsProxyState {
            enabled: true,
            server: Some("127.0.0.1:8888".to_string()),
            bypass: Some("*.internal".to_string()),
            auto_config_url: Some("http://pac.corp.local/proxy.pac".to_string()),
        };
        write_mock_proxy_state(&mock_file, &corp_state)?;

        let status = enable_system_proxy(&dir, "127.0.0.1", 9090, Some(&mock_file))?;
        assert!(status.enabled);
        assert_eq!(status.backend_kind, "mock_file");
        assert_eq!(status.listen_endpoint, "127.0.0.1:9090");
        assert_eq!(
            status.chained_upstream,
            Some(UpstreamProxyConfig::new_http("127.0.0.1", 8888))
        );

        let after_enable = read_mock_proxy_state(&mock_file)?;
        assert!(after_enable.enabled);
        assert_eq!(after_enable.server.as_deref(), Some("127.0.0.1:9090"));

        let journal_path = journal_path_for(&dir);
        assert!(journal_path.exists());

        // Calling enable again while already pointing to self MUST preserve the original journal!
        let status_again = enable_system_proxy(&dir, "127.0.0.1", 9090, Some(&mock_file))?;
        assert!(status_again.enabled);
        assert_eq!(
            status_again.chained_upstream,
            Some(UpstreamProxyConfig::new_http("127.0.0.1", 8888))
        );

        // Disable restores exact corporate state and deletes journal
        let disabled = disable_system_proxy(&dir, "127.0.0.1:9090", Some(&mock_file))?;
        assert!(!disabled.enabled);
        assert!(disabled.chained_upstream.is_none());
        assert!(!journal_path.exists());
        assert_eq!(read_mock_proxy_state(&mock_file)?, corp_state);

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn self_poison_guard_prevents_saving_own_port_when_journal_missing() -> Result<(), OsSysError> {
        let dir = temp_dir("self-poison")?;
        let mock_file = dir.join("mock-proxy.json");

        // Simulate dirty leftover where OS proxy already points to Netpane's own port with no journal
        write_mock_proxy_state(
            &mock_file,
            &OsProxyState {
                enabled: true,
                server: Some("127.0.0.1:9191".to_string()),
                bypass: None,
                auto_config_url: None,
            },
        )?;

        let status = enable_system_proxy(&dir, "127.0.0.1", 9191, Some(&mock_file))?;
        assert!(status.enabled);
        assert!(status.chained_upstream.is_none());

        let journal_path = journal_path_for(&dir);
        let journal = read_journal(&journal_path)?;
        let Some(j) = journal else {
            return Err(OsSysError::CommandFailed(
                "expected journal to exist".into(),
            ));
        };
        assert!(!j.previous.enabled);
        assert!(j.previous.server.is_none());

        // Restoring from journal must cleanly disable proxy instead of restoring self!
        assert!(restore_from_journal(&journal_path, Some(&mock_file))?);
        let restored = read_mock_proxy_state(&mock_file)?;
        assert!(!restored.enabled);
        assert!(restored.server.is_none());

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn parses_macos_networksetup_outputs() {
        let services = parse_macos_network_services(
            "An asterisk (*) denotes that a network service is disabled.\nWi-Fi\n*Bluetooth PAN\nUSB 10/100/1000 LAN\n",
        );
        assert_eq!(services, vec!["Wi-Fi", "USB 10/100/1000 LAN"]);

        let (enabled, server, port) = parse_macos_proxy_output(
            "Enabled: Yes\nServer: proxy.corp.local\nPort: 3128\nAuthenticated Proxy Enabled: 0\n",
        );
        assert!(enabled);
        assert_eq!(server.as_deref(), Some("proxy.corp.local"));
        assert_eq!(port, Some(3128));

        let bypass_empty =
            parse_macos_bypass_output("There aren't any bypass domains set on Wi-Fi.\n");
        assert!(bypass_empty.is_empty());

        let bypass_some = parse_macos_bypass_output("*.local\n169.254/16\nlocalhost\n");
        assert_eq!(bypass_some, vec!["*.local", "169.254/16", "localhost"]);
    }

    #[test]
    fn parses_macos_scutil_proxy_output() {
        let enabled_out = r#"<dictionary> {
  ExceptionsList : <array> {
    0 : localhost
    1 : 127.0.0.1
    2 : *.local
  }
  HTTPEnable : 1
  HTTPPort : 9090
  HTTPProxy : 127.0.0.1
  HTTPSEnable : 1
  HTTPSPort : 9090
  HTTPSProxy : 127.0.0.1
}
"#;
        let state = parse_macos_scutil_proxy_output(enabled_out);
        assert!(state.enabled);
        assert_eq!(state.server.as_deref(), Some("127.0.0.1:9090"));
        assert_eq!(state.bypass.as_deref(), Some("localhost;127.0.0.1;*.local"));

        let disabled_out = r#"<dictionary> {
  HTTPEnable : 0
  HTTPSEnable : 0
}
"#;
        let off = parse_macos_scutil_proxy_output(disabled_out);
        assert!(!off.enabled);
        assert!(off.server.is_none());
    }

    #[test]
    fn recovers_orphaned_dead_pid_journal_on_startup_without_touching_live_own_journal()
    -> Result<(), OsSysError> {
        let dir = temp_dir("orphan-recover")?;
        let mock_file = dir.join("mock-proxy.json");
        let journal_path = journal_path_for(&dir);

        let corp_state = OsProxyState {
            enabled: true,
            server: Some("127.0.0.1:8888".to_string()),
            bypass: Some("*.corp".to_string()),
            auto_config_url: None,
        };
        write_mock_proxy_state(&mock_file, &corp_state)?;

        // Enable system proxy -> writes journal with owner_pid = current PID
        let _ = enable_system_proxy(&dir, "127.0.0.1", 9192, Some(&mock_file))?;
        assert!(journal_path.exists());

        // Own live PID journal must NOT be treated as orphaned
        assert!(!recover_orphaned_journal(&dir, Some(&mock_file))?);
        assert!(journal_path.exists());

        // Rewrite journal with a dead/nonexistent PID (and legacy None PID)
        let mut journal = read_journal(&journal_path)?
            .ok_or_else(|| OsSysError::CommandFailed("expected journal".into()))?;
        journal.owner_pid = Some(u32::MAX - 1);
        write_json_atomic(&journal_path, &journal)?;

        // Startup orphan recovery must restore corp_state and delete journal!
        assert!(recover_orphaned_journal(&dir, Some(&mock_file))?);
        assert!(!journal_path.exists());
        assert_eq!(read_mock_proxy_state(&mock_file)?, corp_state);

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }
}
