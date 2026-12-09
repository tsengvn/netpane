use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use proxy_domain::SimulatorStatus;

pub const ENV_SIMULATOR_MOCK: &str = "NETPANE_SIMULATOR_MOCK";

const DETECT_TIMEOUT: Duration = Duration::from_secs(3);
const SETUP_TIMEOUT: Duration = Duration::from_secs(10);
const PIPE_DRAIN_TIMEOUT: Duration = Duration::from_millis(200);

struct CommandOutcome {
    success: bool,
    stdout: String,
    stderr: String,
}

fn is_mock_enabled() -> bool {
    std::env::var(ENV_SIMULATOR_MOCK).ok().as_deref() == Some("1")
}

fn spawn_pipe_reader<R: Read + Send + 'static>(pipe: Option<R>) -> mpsc::Receiver<Vec<u8>> {
    let (tx, rx) = mpsc::channel();
    if let Some(mut reader) = pipe {
        thread::spawn(move || {
            let mut chunk = [0u8; 4096];
            loop {
                match reader.read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if tx.send(chunk[..n].to_vec()).is_err() {
                            break;
                        }
                    }
                }
            }
        });
    }
    rx
}

fn drain_channel_until(rx: &mpsc::Receiver<Vec<u8>>, deadline: Instant) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            while let Ok(chunk) = rx.try_recv() {
                out.extend_from_slice(&chunk);
            }
            break;
        }
        match rx.recv_timeout(remaining) {
            Ok(chunk) => out.extend_from_slice(&chunk),
            Err(mpsc::RecvTimeoutError::Disconnected | mpsc::RecvTimeoutError::Timeout) => break,
        }
    }
    out
}

fn run_command_bounded(
    program: &str,
    args: &[&str],
    timeout: Duration,
) -> Result<CommandOutcome, String> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|err| format!("failed to spawn `{program}`: {err}"))?;

    let stdout_rx = spawn_pipe_reader(child.stdout.take());
    let stderr_rx = spawn_pipe_reader(child.stderr.take());

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!(
                        "`{program}` timed out after {}ms",
                        timeout.as_millis()
                    ));
                }
                thread::sleep(Duration::from_millis(20));
            }
            Err(err) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("failed waiting for `{program}`: {err}"));
            }
        }
    };

    // Wait at most 200ms after child exit for pipe readers so a spawned background daemon
    // (e.g., `adb` starting its server daemon) inheriting stdout/stderr never hangs the caller.
    let drain_deadline = Instant::now() + PIPE_DRAIN_TIMEOUT;
    let stdout_bytes = drain_channel_until(&stdout_rx, drain_deadline);
    let stderr_bytes = drain_channel_until(&stderr_rx, drain_deadline);

    Ok(CommandOutcome {
        success: status.success(),
        stdout: String::from_utf8_lossy(&stdout_bytes).into_owned(),
        stderr: String::from_utf8_lossy(&stderr_bytes).into_owned(),
    })
}

/// Parse `adb devices` stdout into connected online device serial IDs.
#[must_use]
pub fn parse_adb_devices_output(stdout: &str) -> Vec<String> {
    let mut devices = Vec::new();
    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("List of devices") || trimmed.starts_with('*')
        {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let Some(serial) = parts.next() else {
            continue;
        };
        let Some(state) = parts.next() else {
            continue;
        };
        if state == "device" {
            devices.push(serial.to_string());
        }
    }
    devices
}

/// Parse `xcrun simctl list devices booted` stdout into booted iOS simulator labels.
#[must_use]
pub fn parse_ios_simctl_booted_output(stdout: &str) -> Vec<String> {
    let mut booted = Vec::new();
    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with("==")
            || trimmed.starts_with("--")
            || !trimmed.to_ascii_lowercase().contains("(booted)")
        {
            continue;
        }
        let cleaned = trimmed
            .strip_suffix("(Booted)")
            .or_else(|| trimmed.strip_suffix("(booted)"))
            .map_or(trimmed, str::trim);
        if !cleaned.is_empty() {
            booted.push(cleaned.to_string());
        }
    }
    booted
}

/// Detect available iOS Simulator (`xcrun simctl`, macOS only) and Android Emulator (`adb`) targets.
#[must_use]
pub fn detect_simulators() -> SimulatorStatus {
    if is_mock_enabled() {
        return SimulatorStatus {
            ios_simctl_available: cfg!(target_os = "macos"),
            booted_ios_simulators: if cfg!(target_os = "macos") {
                vec!["iPhone 16 Pro (MOCK-UDID)".to_string()]
            } else {
                Vec::new()
            },
            android_adb_available: true,
            connected_android_devices: vec!["emulator-5554".to_string()],
        };
    }

    let (ios_simctl_available, booted_ios_simulators) = if cfg!(target_os = "macos") {
        match run_command_bounded(
            "xcrun",
            &["simctl", "list", "devices", "booted"],
            DETECT_TIMEOUT,
        ) {
            Ok(out) if out.success => (true, parse_ios_simctl_booted_output(&out.stdout)),
            _ => (false, Vec::new()),
        }
    } else {
        (false, Vec::new())
    };

    let (android_adb_available, connected_android_devices) =
        match run_command_bounded("adb", &["devices"], DETECT_TIMEOUT) {
            Ok(out) if out.success => (true, parse_adb_devices_output(&out.stdout)),
            _ => (false, Vec::new()),
        };

    SimulatorStatus {
        ios_simctl_available,
        booted_ios_simulators,
        android_adb_available,
        connected_android_devices,
    }
}

/// Install the local Netpane Root CA PEM into booted macOS iOS Simulators via `xcrun simctl`.
pub fn setup_ios_simulator_ca(ca_pem_path: &Path) -> Result<String, String> {
    if !cfg!(target_os = "macos") {
        return Err("iOS Simulator requires macOS with Xcode simctl".to_string());
    }
    if is_mock_enabled() {
        return Ok(format!(
            "Installed Netpane Root CA ({}) into booted iOS Simulator keychain (mock)",
            ca_pem_path.display()
        ));
    }
    if !ca_pem_path.exists() {
        return Err(format!(
            "Root CA PEM file does not exist: {}",
            ca_pem_path.display()
        ));
    }
    let pem_str = ca_pem_path.to_string_lossy().into_owned();
    let outcome = run_command_bounded(
        "xcrun",
        &["simctl", "keychain", "booted", "add-root-cert", &pem_str],
        SETUP_TIMEOUT,
    )?;
    if !outcome.success {
        let detail = if outcome.stderr.trim().is_empty() {
            outcome.stdout.trim()
        } else {
            outcome.stderr.trim()
        };
        return Err(format!(
            "xcrun simctl keychain add-root-cert failed: {detail}"
        ));
    }
    Ok(format!(
        "Installed Netpane Root CA ({}) into booted iOS Simulator keychain",
        ca_pem_path.display()
    ))
}

fn format_command_detail(outcome: &CommandOutcome) -> &str {
    if outcome.stderr.trim().is_empty() {
        outcome.stdout.trim()
    } else {
        outcome.stderr.trim()
    }
}

fn setup_android_emulator_proxy_with_runner<F>(
    proxy_port: u16,
    enable: bool,
    mut runner: F,
) -> Result<String, String>
where
    F: FnMut(&[&str], Duration) -> Result<CommandOutcome, String>,
{
    if enable && proxy_port == 0 {
        return Err("proxy_port must be >= 1".to_string());
    }

    let devices_out = runner(&["devices"], DETECT_TIMEOUT)?;
    if !devices_out.success {
        return Err(format!(
            "adb devices failed: {}",
            format_command_detail(&devices_out)
        ));
    }

    let serials = parse_adb_devices_output(&devices_out.stdout);
    if serials.is_empty() {
        return Err("no connected Android devices or emulators detected".to_string());
    }

    let tcp_spec = format!("tcp:{proxy_port}");
    if enable {
        let proxy_val = format!("127.0.0.1:{proxy_port}");
        for serial in &serials {
            let rev = runner(
                &["-s", serial, "reverse", &tcp_spec, &tcp_spec],
                SETUP_TIMEOUT,
            )?;
            if !rev.success {
                return Err(format!(
                    "adb -s {serial} reverse {tcp_spec} failed: {}",
                    format_command_detail(&rev)
                ));
            }

            let put = runner(
                &[
                    "-s",
                    serial,
                    "shell",
                    "settings",
                    "put",
                    "global",
                    "http_proxy",
                    &proxy_val,
                ],
                SETUP_TIMEOUT,
            )?;
            if !put.success {
                return Err(format!(
                    "adb -s {serial} shell settings put global http_proxy {proxy_val} failed: {}",
                    format_command_detail(&put)
                ));
            }
        }

        Ok(format!(
            "Configured Android emulator ({}) reverse {tcp_spec} and global http_proxy={proxy_val}",
            serials.join(", ")
        ))
    } else {
        for serial in &serials {
            let clear = runner(
                &[
                    "-s",
                    serial,
                    "shell",
                    "settings",
                    "put",
                    "global",
                    "http_proxy",
                    ":0",
                ],
                SETUP_TIMEOUT,
            )?;
            if !clear.success {
                return Err(format!(
                    "adb -s {serial} shell settings put global http_proxy :0 failed: {}",
                    format_command_detail(&clear)
                ));
            }

            if proxy_port > 0 {
                let _ = runner(
                    &["-s", serial, "reverse", "--remove", &tcp_spec],
                    SETUP_TIMEOUT,
                );
            }
        }

        Ok(format!(
            "Cleared Android emulator ({}) global http_proxy (:0) and removed reverse {tcp_spec}",
            serials.join(", ")
        ))
    }
}

/// Configure or clear Android Emulator global HTTP proxy and `adb reverse` port forwarding.
pub fn setup_android_emulator_proxy(proxy_port: u16, enable: bool) -> Result<String, String> {
    if enable && proxy_port == 0 {
        return Err("proxy_port must be >= 1".to_string());
    }
    if is_mock_enabled() {
        if enable {
            return Ok(format!(
                "Configured Android emulator reverse tcp:{proxy_port} and global http_proxy=127.0.0.1:{proxy_port} (mock)"
            ));
        }
        return Ok(format!(
            "Cleared Android emulator global http_proxy and removed reverse tcp:{proxy_port} (mock)"
        ));
    }

    setup_android_emulator_proxy_with_runner(proxy_port, enable, |args, timeout| {
        run_command_bounded("adb", args, timeout)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_adb_devices_and_ignores_offline_or_daemon_lines() {
        let sample = "\
* daemon not running; starting now at tcp:5037
* daemon started successfully
List of devices attached
emulator-5554\tdevice
R58M123456\tunauthorized
emulator-5556\toffline
192.168.1.44:5555\tdevice
";
        assert_eq!(
            parse_adb_devices_output(sample),
            vec!["emulator-5554".to_string(), "192.168.1.44:5555".to_string()]
        );
    }

    #[test]
    fn parses_ios_simctl_booted_devices() {
        let sample = "\
== Devices ==
-- iOS 18.2 --
    iPhone 16 Pro (A1B2C3D4-E5F6-7890-1234-567890ABCDEF) (Booted)
    iPad Air (11111111-2222-3333-4444-555555555555) (Shutdown)
-- watchOS 11.2 --
";
        assert_eq!(
            parse_ios_simctl_booted_output(sample),
            vec!["iPhone 16 Pro (A1B2C3D4-E5F6-7890-1234-567890ABCDEF)".to_string()]
        );
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn ios_simulator_setup_returns_clear_macos_requirement_on_non_macos() {
        let err = setup_ios_simulator_ca(Path::new("/tmp/ca.pem"));
        assert_eq!(
            err,
            Err("iOS Simulator requires macOS with Xcode simctl".to_string())
        );
    }

    #[test]
    fn run_command_bounded_returns_promptly_when_grandchild_inherits_pipes() -> Result<(), String> {
        let started = Instant::now();
        #[cfg(windows)]
        let outcome = run_command_bounded(
            "cmd",
            &[
                "/C",
                "echo emulator-5554 device& start /B ping -n 6 127.0.0.1",
            ],
            Duration::from_secs(5),
        )?;
        #[cfg(not(windows))]
        let outcome = run_command_bounded(
            "sh",
            &["-c", "printf 'emulator-5554\\tdevice\\n'; (sleep 5) &"],
            Duration::from_secs(5),
        )?;

        let elapsed = started.elapsed();
        assert!(outcome.success);
        assert!(
            outcome.stdout.contains("emulator-5554"),
            "expected captured stdout before pipe drain timeout, got: {:?}",
            outcome.stdout
        );
        assert!(
            elapsed < Duration::from_secs(2),
            "run_command_bounded hung waiting on inherited child pipe ({elapsed:?})"
        );
        Ok(())
    }

    #[test]
    fn setup_android_emulator_proxy_targets_multiple_online_devices_with_dash_s()
    -> Result<(), String> {
        let mut recorded_enable: Vec<Vec<String>> = Vec::new();
        let enable_msg = setup_android_emulator_proxy_with_runner(9090, true, |args, _timeout| {
            let owned: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
            recorded_enable.push(owned.clone());
            if args == ["devices"] {
                Ok(CommandOutcome {
                    success: true,
                    stdout: "List of devices attached\nemulator-5554\tdevice\nemulator-5556\tdevice\nR58M000\toffline\n"
                        .to_string(),
                    stderr: String::new(),
                })
            } else {
                Ok(CommandOutcome {
                    success: true,
                    stdout: String::new(),
                    stderr: String::new(),
                })
            }
        })?;
        assert!(enable_msg.contains("emulator-5554"));
        assert!(enable_msg.contains("emulator-5556"));
        assert_eq!(
            recorded_enable,
            vec![
                vec!["devices"],
                vec!["-s", "emulator-5554", "reverse", "tcp:9090", "tcp:9090"],
                vec![
                    "-s",
                    "emulator-5554",
                    "shell",
                    "settings",
                    "put",
                    "global",
                    "http_proxy",
                    "127.0.0.1:9090",
                ],
                vec!["-s", "emulator-5556", "reverse", "tcp:9090", "tcp:9090"],
                vec![
                    "-s",
                    "emulator-5556",
                    "shell",
                    "settings",
                    "put",
                    "global",
                    "http_proxy",
                    "127.0.0.1:9090",
                ],
            ]
        );

        let mut recorded_disable: Vec<Vec<String>> = Vec::new();
        let disable_msg = setup_android_emulator_proxy_with_runner(
            9090,
            false,
            |args, _timeout| {
                let owned: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
                recorded_disable.push(owned);
                if args == ["devices"] {
                    Ok(CommandOutcome {
                        success: true,
                        stdout:
                            "List of devices attached\nemulator-5554\tdevice\nemulator-5556\tdevice\n"
                                .to_string(),
                        stderr: String::new(),
                    })
                } else {
                    Ok(CommandOutcome {
                        success: true,
                        stdout: String::new(),
                        stderr: String::new(),
                    })
                }
            },
        )?;
        assert!(disable_msg.contains("emulator-5554"));
        assert!(disable_msg.contains("emulator-5556"));
        assert_eq!(
            recorded_disable,
            vec![
                vec!["devices"],
                vec![
                    "-s",
                    "emulator-5554",
                    "shell",
                    "settings",
                    "put",
                    "global",
                    "http_proxy",
                    ":0",
                ],
                vec!["-s", "emulator-5554", "reverse", "--remove", "tcp:9090"],
                vec![
                    "-s",
                    "emulator-5556",
                    "shell",
                    "settings",
                    "put",
                    "global",
                    "http_proxy",
                    ":0",
                ],
                vec!["-s", "emulator-5556", "reverse", "--remove", "tcp:9090"],
            ]
        );
        Ok(())
    }
}
