use std::fs::{self, OpenOptions};
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use proxy_domain::SystemProxyStatus;
use serde::{Deserialize, Serialize};

pub const ENV_NETPANE_CLI_BIN: &str = "NETPANE_CLI_BIN";

#[derive(Debug)]
struct WatchdogHandle {
    stdin: Option<ChildStdin>,
    child: Child,
}

impl WatchdogHandle {
    fn is_alive(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }

    fn close_and_reap(mut self) {
        // Closing stdin sends immediate EOF to `netpane watchdog`.
        drop(self.stdin.take());
        let deadline = Instant::now() + Duration::from_millis(500);
        while Instant::now() < deadline {
            match self.child.try_wait() {
                Ok(Some(_)) => return,
                Ok(None) => std::thread::sleep(Duration::from_millis(10)),
                Err(_) => return,
            }
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

const SYSTEM_PROXY_STATUS_CACHE_TTL: Duration = Duration::from_secs(10);

/// Manages crash-safe OS System Proxy toggling and the detached `netpane watchdog` child process.
#[derive(Debug)]
pub struct SystemProxyManager {
    runtime_dir: PathBuf,
    listen_host: String,
    listen_port: u16,
    listen_endpoint: String,
    watchdog: Mutex<Option<WatchdogHandle>>,
    cached_status: Mutex<Option<(SystemProxyStatus, Instant)>>,
    toggle_lock: Mutex<()>,
}

impl SystemProxyManager {
    #[must_use]
    pub fn new(runtime_dir: PathBuf, listen_host: String, listen_port: u16) -> Self {
        let listen_endpoint = if listen_host.contains(':') && !listen_host.starts_with('[') {
            format!("[{listen_host}]:{listen_port}")
        } else {
            format!("{listen_host}:{listen_port}")
        };
        Self {
            runtime_dir,
            listen_host,
            listen_port,
            listen_endpoint,
            watchdog: Mutex::new(None),
            cached_status: Mutex::new(None),
            toggle_lock: Mutex::new(()),
        }
    }

    #[must_use]
    pub fn listen_endpoint(&self) -> &str {
        &self.listen_endpoint
    }

    #[must_use]
    pub fn is_watchdog_active(&self) -> bool {
        let mut guard = self.watchdog.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(handle) = guard.as_mut() {
            if handle.is_alive() {
                return true;
            }
            let _ = guard.take();
        }
        false
    }

    pub fn status(&self) -> Result<SystemProxyStatus, String> {
        let watchdog_active = self.is_watchdog_active();
        let is_mock_mode = std::env::var_os(os_sys::ENV_OS_PROXY_MOCK_FILE)
            .is_some_and(|v| !v.is_empty());

        if !is_mock_mode {
            let guard = self
                .cached_status
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if let Some((cached, fetched_at)) = guard.as_ref()
                && fetched_at.elapsed() < SYSTEM_PROXY_STATUS_CACHE_TTL
            {
                let mut status = cached.clone();
                status.watchdog_active = watchdog_active;
                return Ok(status);
            }
        }

        let fresh = os_sys::inspect_system_proxy_status(
            &self.runtime_dir,
            &self.listen_endpoint,
            watchdog_active,
            None,
        )
        .map_err(|err| err.to_string())?;

        if !is_mock_mode {
            let mut guard = self
                .cached_status
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            *guard = Some((fresh.clone(), Instant::now()));
        }
        Ok(fresh)
    }

    pub fn enable(&self) -> Result<SystemProxyStatus, String> {
        let _toggle_guard = self
            .toggle_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let mut status = os_sys::enable_system_proxy(
            &self.runtime_dir,
            &self.listen_host,
            self.listen_port,
            None,
        )
        .map_err(|err| err.to_string())?;

        let watchdog_active = self.ensure_watchdog_running();
        status.watchdog_active = watchdog_active;
        {
            let mut guard = self
                .cached_status
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            *guard = Some((status.clone(), Instant::now()));
        }
        Ok(status)
    }

    pub fn disable(&self) -> Result<SystemProxyStatus, String> {
        let _toggle_guard = self
            .toggle_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        // Restore OS proxy & delete journal FIRST so dropping watchdog stdin causes a clean no-op exit.
        let status = os_sys::disable_system_proxy(&self.runtime_dir, &self.listen_endpoint, None)
            .map_err(|err| err.to_string())?;

        self.stop_watchdog();
        {
            let mut guard = self
                .cached_status
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            *guard = Some((status.clone(), Instant::now()));
        }
        Ok(status)
    }

    /// Cleanly disable System Proxy on graceful server shutdown if this instance enabled it.
    pub fn disable_if_active(&self) {
        let had_watchdog = {
            let guard = self.watchdog.lock().unwrap_or_else(PoisonError::into_inner);
            guard.is_some()
        };
        let journal_matches = os_sys::read_journal(&os_sys::journal_path_for(&self.runtime_dir))
            .ok()
            .flatten()
            .is_some_and(|j| j.listen_endpoint == self.listen_endpoint);

        if had_watchdog || journal_matches {
            let _ = self.disable();
        }
    }

    fn ensure_watchdog_running(&self) -> bool {
        let mut guard = self.watchdog.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(existing) = guard.as_mut() {
            if existing.is_alive() {
                return true;
            }
            let _ = guard.take();
        }

        let Some(cli_bin) = resolve_watchdog_binary() else {
            return false;
        };

        let journal_path = os_sys::journal_path_for(&self.runtime_dir);
        let mut cmd = Command::new(&cli_bin);
        cmd.arg("watchdog").arg("--journal").arg(&journal_path);
        if let Some(mock_path) = std::env::var_os(os_sys::ENV_OS_PROXY_MOCK_FILE)
            && !mock_path.is_empty()
        {
            cmd.arg("--mock-state-file").arg(mock_path);
        }
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null());

        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }

        match cmd.spawn() {
            Ok(mut child) => {
                let stdin = child.stdin.take();
                let ok = stdin.is_some();
                if ok {
                    *guard = Some(WatchdogHandle { stdin, child });
                } else {
                    let _ = child.kill();
                    let _ = child.wait();
                }
                ok
            }
            Err(_) => false,
        }
    }

    fn stop_watchdog(&self) {
        let handle = {
            let mut guard = self.watchdog.lock().unwrap_or_else(PoisonError::into_inner);
            guard.take()
        };
        if let Some(h) = handle {
            h.close_and_reap();
        }
    }
}

/// Resolve the `netpane` CLI executable for spawning `netpane watchdog`.
#[must_use]
pub fn resolve_watchdog_binary() -> Option<PathBuf> {
    if let Some(explicit) = std::env::var_os(ENV_NETPANE_CLI_BIN)
        && !explicit.is_empty()
    {
        let p = PathBuf::from(explicit);
        if p.is_file() {
            return Some(p);
        }
    }

    let exe_name = if cfg!(windows) {
        "netpane.exe"
    } else {
        "netpane"
    };

    if let Ok(current) = std::env::current_exe() {
        let stem = current
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or_default();
        if stem.eq_ignore_ascii_case("netpane") {
            return Some(current);
        }
        if let Some(dir) = current.parent() {
            let sibling = dir.join(exe_name);
            if sibling.is_file() {
                return Some(sibling);
            }
            // Cargo integration tests live in `target/debug/deps/`; CLI binary is in `target/debug/`.
            if let Some(parent_dir) = dir.parent() {
                let parent_cli = parent_dir.join(exe_name);
                if parent_cli.is_file() {
                    return Some(parent_cli);
                }
            }
        }
        // Packaged desktop builds (`netpane-desktop(.exe)`) handle `watchdog --journal ...` directly
        // before initializing WebView2/WKWebView.
        if stem.eq_ignore_ascii_case("netpane-desktop") {
            return Some(current);
        }
    }

    None
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct PinsFile {
    #[serde(default)]
    pinned_hosts: Vec<String>,
}

/// Persisted domain pin store (`<runtime_dir>/pins.json`).
#[derive(Debug)]
pub struct PinnedHostsStore {
    file_path: PathBuf,
    hosts: Mutex<Vec<String>>,
}

impl PinnedHostsStore {
    #[must_use]
    pub fn load(runtime_dir: &Path) -> Self {
        let file_path = runtime_dir.join("pins.json");
        let loaded = fs::read(&file_path)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<PinsFile>(&bytes).ok())
            .map(|f| normalize_host_list(f.pinned_hosts))
            .unwrap_or_default();

        Self {
            file_path,
            hosts: Mutex::new(loaded),
        }
    }

    #[must_use]
    pub fn list(&self) -> Vec<String> {
        self.hosts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    pub fn toggle(&self, host: &str, pinned: Option<bool>) -> Result<Vec<String>, &'static str> {
        let normalized = normalize_pin_host(host);
        if normalized.is_empty() {
            return Err("host must not be empty");
        }

        let snapshot = {
            let mut guard = self.hosts.lock().unwrap_or_else(PoisonError::into_inner);
            let existing_pos = guard.iter().position(|h| h == &normalized);
            let want_pinned = pinned.unwrap_or(existing_pos.is_none());
            if want_pinned {
                if existing_pos.is_none() {
                    guard.push(normalized);
                    guard.sort();
                }
            } else if let Some(pos) = existing_pos {
                guard.remove(pos);
            }
            guard.clone()
        };

        let _ = persist_pins_atomic(&self.file_path, &snapshot);
        Ok(snapshot)
    }
}

fn normalize_pin_host(host: &str) -> String {
    host.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn normalize_host_list(hosts: Vec<String>) -> Vec<String> {
    let mut out = Vec::with_capacity(hosts.len());
    for h in hosts {
        let norm = normalize_pin_host(&h);
        if !norm.is_empty() && !out.contains(&norm) {
            out.push(norm);
        }
    }
    out.sort();
    out
}

fn persist_pins_atomic(path: &Path, hosts: &[String]) -> std::io::Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let payload = serde_json::to_vec_pretty(&PinsFile {
        pinned_hosts: hosts.to_vec(),
    })
    .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidData, err))?;

    let tmp_path = path.with_file_name(format!("pins.json.tmp.{}", std::process::id()));
    {
        let mut opts = OpenOptions::new();
        opts.create(true).write(true).truncate(true);
        #[cfg(unix)]
        opts.mode(0o600);
        let mut file = opts.open(&tmp_path)?;
        file.write_all(&payload)?;
        file.sync_all()?;
    }
    fs::rename(&tmp_path, path)
}
