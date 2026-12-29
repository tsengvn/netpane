use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};
use std::time::Instant;

use serde::{Deserialize, Serialize};

/// Snapshot of one active client process tracked by `AppRadar`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AppRadarEntry {
    pub pid: u32,
    #[serde(default)]
    pub app_id: Option<String>,
    pub path: Option<String>,
    pub tx_bytes_per_sec: f64,
    pub rx_bytes_per_sec: f64,
    pub total_tx_bytes: u64,
    pub total_rx_bytes: u64,
    pub active_flows: u64,
}

#[derive(Debug, Default)]
struct PidCounters {
    total_tx_bytes: u64,
    total_rx_bytes: u64,
    last_tx_bytes: u64,
    last_rx_bytes: u64,
    active_flows: u64,
    app_id: Option<String>,
    path: Option<String>,
}

#[derive(Debug)]
struct RadarInner {
    by_key: HashMap<(u32, Option<String>), PidCounters>,
    last_snapshot_at: Instant,
}

/// Lightweight per-PID throughput tracker.
///
/// Only updated when `ProxyRuntimeState::app_radar_enabled` is `true`; when `false`,
/// the hot proxy path performs a single `AtomicBool::load(Relaxed)` with zero syscalls,
/// zero allocations, and zero timers.
#[derive(Debug)]
pub struct AppRadarTracker {
    inner: Mutex<RadarInner>,
}

impl Default for AppRadarTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl AppRadarTracker {
    #[must_use]
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(RadarInner {
                by_key: HashMap::new(),
                last_snapshot_at: Instant::now(),
            }),
        }
    }

    pub fn record_flow_bytes(&self, pid: u32, tx_bytes: u64, rx_bytes: u64) {
        self.record_flow_bytes_with_app(pid, None, tx_bytes, rx_bytes);
    }

    pub fn record_flow_bytes_with_app(
        &self,
        pid: u32,
        app_id: Option<&str>,
        tx_bytes: u64,
        rx_bytes: u64,
    ) {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let key = (pid, app_id.map(ToString::to_string));
        let entry = guard.by_key.entry(key).or_insert_with(|| PidCounters {
            app_id: app_id.map(ToString::to_string),
            path: if app_id.is_none() && pid > 0 {
                resolve_pid_path(pid)
            } else {
                None
            },
            ..PidCounters::default()
        });
        entry.total_tx_bytes = entry.total_tx_bytes.saturating_add(tx_bytes);
        entry.total_rx_bytes = entry.total_rx_bytes.saturating_add(rx_bytes);
        entry.active_flows = entry.active_flows.saturating_add(1);
    }

    #[must_use]
    pub fn snapshot_and_tick(&self) -> Vec<AppRadarEntry> {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let now = Instant::now();
        let elapsed_secs = now
            .duration_since(guard.last_snapshot_at)
            .as_secs_f64()
            .max(0.05);
        guard.last_snapshot_at = now;

        let mut out: Vec<AppRadarEntry> = guard
            .by_key
            .iter_mut()
            .map(|((pid, _), c)| {
                let d_tx = c.total_tx_bytes.saturating_sub(c.last_tx_bytes);
                let d_rx = c.total_rx_bytes.saturating_sub(c.last_rx_bytes);
                c.last_tx_bytes = c.total_tx_bytes;
                c.last_rx_bytes = c.total_rx_bytes;
                AppRadarEntry {
                    pid: *pid,
                    app_id: c.app_id.clone(),
                    path: c.path.clone(),
                    tx_bytes_per_sec: (d_tx as f64) / elapsed_secs,
                    rx_bytes_per_sec: (d_rx as f64) / elapsed_secs,
                    total_tx_bytes: c.total_tx_bytes,
                    total_rx_bytes: c.total_rx_bytes,
                    active_flows: c.active_flows,
                }
            })
            .collect();

        out.sort_by(|a, b| {
            let a_rate = a.tx_bytes_per_sec + a.rx_bytes_per_sec;
            let b_rate = b.tx_bytes_per_sec + b.rx_bytes_per_sec;
            b_rate
                .partial_cmp(&a_rate)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| {
                    (b.total_tx_bytes + b.total_rx_bytes)
                        .cmp(&(a.total_tx_bytes + a.total_rx_bytes))
                })
        });
        out
    }

    pub fn clear(&self) {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        guard.by_key.clear();
        guard.last_snapshot_at = Instant::now();
    }
}

/// Resolve the owning PID for an accepted loopback TCP connection `(client_ephemeral_port, local_proxy_port)`
/// via macOS `<libproc.h>` immediately at `accept()` while the client's socket FD is guaranteed open.
#[cfg(target_os = "macos")]
#[must_use]
#[allow(unsafe_code)]
pub fn find_loopback_tcp_owner_pid(client_port: u16, proxy_port: u16) -> Option<u32> {
    use std::ffi::c_void;

    const PROC_ALL_PIDS: u32 = 1;
    const PROC_PIDLISTFDS: i32 = 1;
    const PROC_PIDFDSOCKETINFO: i32 = 3;
    const PROX_FDTYPE_SOCKET: u32 = 2;
    const SOCKINFO_TCP: i32 = 2;
    const AF_INET: i32 = 2;
    const AF_INET6: i32 = 30;
    const PROC_FDINFO_SIZE: usize = 8;
    const SOCKET_FDINFO_SIZE: usize = 792;
    const OFFSET_PSI: usize = 24;
    const OFFSET_SOI_FAMILY: usize = OFFSET_PSI + 160;
    const OFFSET_SOI_KIND: usize = OFFSET_PSI + 232;
    const OFFSET_INSI: usize = OFFSET_PSI + 240;
    const OFFSET_INSI_FPORT: usize = OFFSET_INSI;
    const OFFSET_INSI_LPORT: usize = OFFSET_INSI + 4;

    unsafe extern "C" {
        fn proc_listpids(kind: u32, typeinfo: u32, buffer: *mut c_void, buffersize: i32) -> i32;
        fn proc_pidinfo(
            pid: i32,
            flavor: i32,
            arg: u64,
            buffer: *mut c_void,
            buffersize: i32,
        ) -> i32;
        fn proc_pidfdinfo(
            pid: i32,
            fd: i32,
            flavor: i32,
            buffer: *mut c_void,
            buffersize: i32,
        ) -> i32;
    }

    let self_pid = std::process::id() as i32;

    // SAFETY: passing null buffer with size 0 queries the byte size required for the PID list.
    let needed = unsafe { proc_listpids(PROC_ALL_PIDS, 0, std::ptr::null_mut(), 0) };
    if needed <= 0 {
        return None;
    }
    let count = (needed as usize / std::mem::size_of::<i32>()).saturating_add(64);
    let mut pids: Vec<i32> = vec![0; count];
    let buf_bytes = (pids.len() * std::mem::size_of::<i32>()) as i32;
    // SAFETY: `pids` is valid writable memory of length `buf_bytes`.
    let written = unsafe {
        proc_listpids(
            PROC_ALL_PIDS,
            0,
            pids.as_mut_ptr().cast::<c_void>(),
            buf_bytes,
        )
    };
    if written <= 0 {
        return None;
    }
    let num_pids = (written as usize) / std::mem::size_of::<i32>();
    let mut fd_buf: Vec<u8> = vec![0; 4096];
    let mut sock_buf: [u8; SOCKET_FDINFO_SIZE] = [0; SOCKET_FDINFO_SIZE];

    // Check current process last (in case self-test connects to itself) so external apps win if both match.
    let mut check_pid = |pid: i32| -> bool {
        if pid <= 0 {
            return false;
        }
        // Query FD list size (silently skips root/SIP processes returning EPERM/0).
        let fd_needed = unsafe { proc_pidinfo(pid, PROC_PIDLISTFDS, 0, std::ptr::null_mut(), 0) };
        if fd_needed <= 0 {
            return false;
        }
        let target_len = (fd_needed as usize).min(256 * 1024);
        if fd_buf.len() < target_len {
            fd_buf.resize(target_len, 0);
        }
        let fd_written = unsafe {
            proc_pidinfo(
                pid,
                PROC_PIDLISTFDS,
                0,
                fd_buf.as_mut_ptr().cast::<c_void>(),
                target_len as i32,
            )
        };
        if fd_written <= 0 {
            return false;
        }
        let fd_count = (fd_written as usize) / PROC_FDINFO_SIZE;
        for i in 0..fd_count {
            let base = i * PROC_FDINFO_SIZE;
            if base + PROC_FDINFO_SIZE > fd_buf.len() {
                break;
            }
            let fd = i32::from_ne_bytes([
                fd_buf[base],
                fd_buf[base + 1],
                fd_buf[base + 2],
                fd_buf[base + 3],
            ]);
            let fdtype = u32::from_ne_bytes([
                fd_buf[base + 4],
                fd_buf[base + 5],
                fd_buf[base + 6],
                fd_buf[base + 7],
            ]);
            if fdtype != PROX_FDTYPE_SOCKET {
                continue;
            }
            let ret = unsafe {
                proc_pidfdinfo(
                    pid,
                    fd,
                    PROC_PIDFDSOCKETINFO,
                    sock_buf.as_mut_ptr().cast::<c_void>(),
                    SOCKET_FDINFO_SIZE as i32,
                )
            };
            if ret < SOCKET_FDINFO_SIZE as i32 {
                continue;
            }
            let family = i32::from_ne_bytes([
                sock_buf[OFFSET_SOI_FAMILY],
                sock_buf[OFFSET_SOI_FAMILY + 1],
                sock_buf[OFFSET_SOI_FAMILY + 2],
                sock_buf[OFFSET_SOI_FAMILY + 3],
            ]);
            if family != AF_INET && family != AF_INET6 {
                continue;
            }
            let kind = i32::from_ne_bytes([
                sock_buf[OFFSET_SOI_KIND],
                sock_buf[OFFSET_SOI_KIND + 1],
                sock_buf[OFFSET_SOI_KIND + 2],
                sock_buf[OFFSET_SOI_KIND + 3],
            ]);
            if kind != SOCKINFO_TCP {
                continue;
            }
            let insi_fport =
                u16::from_be_bytes([sock_buf[OFFSET_INSI_FPORT], sock_buf[OFFSET_INSI_FPORT + 1]]);
            let insi_lport =
                u16::from_be_bytes([sock_buf[OFFSET_INSI_LPORT], sock_buf[OFFSET_INSI_LPORT + 1]]);
            if insi_lport == client_port && insi_fport == proxy_port {
                return true;
            }
        }
        false
    };

    let mut matched_self = false;
    for &pid in &pids[..num_pids] {
        if pid <= 0 {
            continue;
        }
        if pid == self_pid {
            matched_self = true;
            continue;
        }
        if check_pid(pid) {
            return Some(pid as u32);
        }
    }
    if matched_self && check_pid(self_pid) {
        return Some(self_pid as u32);
    }
    None
}

#[cfg(not(target_os = "macos"))]
#[must_use]
pub fn find_loopback_tcp_owner_pid(_client_port: u16, _proxy_port: u16) -> Option<u32> {
    None
}

#[cfg(target_os = "macos")]
#[must_use]
#[allow(unsafe_code)]
pub fn resolve_pid_path(pid: u32) -> Option<String> {
    use std::ffi::c_void;

    const MAX_PATH_SIZE: usize = 4096;
    unsafe extern "C" {
        fn proc_pidpath(pid: i32, buffer: *mut c_void, buffersize: u32) -> i32;
    }
    let mut buf = vec![0u8; MAX_PATH_SIZE];
    // SAFETY: `buf` is valid writable memory of length `MAX_PATH_SIZE`.
    let ret = unsafe {
        proc_pidpath(
            pid as i32,
            buf.as_mut_ptr().cast::<c_void>(),
            MAX_PATH_SIZE as u32,
        )
    };
    if ret <= 0 {
        return None;
    }
    let end = (ret as usize).min(buf.len());
    String::from_utf8(buf[..end].to_vec()).ok()
}

#[cfg(not(target_os = "macos"))]
#[must_use]
pub fn resolve_pid_path(_pid: u32) -> Option<String> {
    None
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;
    use tokio::net::{TcpListener, TcpStream};

    #[tokio::test]
    async fn attributes_loopback_tcp_socket_to_owning_pid() -> Result<(), Box<dyn std::error::Error>>
    {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let local_port = listener.local_addr()?.port();
        let client_fut = TcpStream::connect(("127.0.0.1", local_port));
        let (accept_res, connect_res) = tokio::join!(listener.accept(), client_fut);
        let (_server_stream, peer_addr) = accept_res?;
        let _client_stream = connect_res?;

        let pid = find_loopback_tcp_owner_pid(peer_addr.port(), local_port);
        assert_eq!(pid, Some(std::process::id()));
        Ok(())
    }
}
