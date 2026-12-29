use std::path::{Path, PathBuf};
use std::process::Command;

use crate::proxy::{
    MacOsServiceProxySnapshot, OsProxyState, format_host_port, parse_macos_bypass_output,
    parse_macos_network_services, parse_macos_proxy_output, parse_macos_scutil_proxy_output,
    parse_proxy_server_endpoint,
};
use crate::{
    CertTrustStore, OsProxyController, OsProxyStatus, OsSysError, build_macos_install_cert_args,
    build_macos_verify_cert_args, default_macos_login_keychain,
};

pub const ENV_NETPANE_SANDBOXED: &str = "NETPANE_SANDBOXED";
pub const ENV_APP_SANDBOX_CONTAINER_ID: &str = "APP_SANDBOX_CONTAINER_ID";

/// Returns `true` when running inside macOS App Sandbox or with `NETPANE_SANDBOXED=1`.
#[must_use]
pub fn is_sandboxed() -> bool {
    let has_container =
        std::env::var_os(ENV_APP_SANDBOX_CONTAINER_ID).is_some_and(|v| !v.is_empty());
    let forced = std::env::var(ENV_NETPANE_SANDBOXED)
        .ok()
        .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
    has_container || forced
}

fn run_networksetup(args: &[&str]) -> Result<String, OsSysError> {
    if is_sandboxed() {
        return Err(OsSysError::Unsupported(
            "networksetup is unavailable inside App Sandbox",
        ));
    }
    let output = Command::new("networksetup").args(args).output()?;
    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
        let msg = if !stderr.is_empty() {
            stderr
        } else if !stdout.is_empty() {
            stdout
        } else {
            format!("networksetup {:?} exited with {}", args, output.status)
        };
        Err(OsSysError::CommandFailed(msg))
    }
}

pub fn list_active_network_services() -> Result<Vec<String>, OsSysError> {
    let stdout = run_networksetup(&["-listallnetworkservices"])?;
    Ok(parse_macos_network_services(&stdout))
}

/// Fast read-only macOS proxy state query via a single `scutil --proxy` subprocess (~5-15ms),
/// falling back to per-service `networksetup` enumeration only if `scutil` fails.
pub fn read_macos_proxy_status_fast() -> Result<OsProxyState, OsSysError> {
    if is_sandboxed() {
        return Ok(OsProxyState::default());
    }
    if let Ok(output) = Command::new("scutil").arg("--proxy").output()
        && output.status.success()
    {
        let stdout = String::from_utf8_lossy(&output.stdout);
        return Ok(parse_macos_scutil_proxy_output(&stdout));
    }
    let (primary, _) = read_macos_proxy_snapshot()?;
    Ok(primary)
}

pub fn read_macos_proxy_snapshot()
-> Result<(OsProxyState, Vec<MacOsServiceProxySnapshot>), OsSysError> {
    let services = list_active_network_services()?;
    let results: Vec<Result<MacOsServiceProxySnapshot, OsSysError>> = std::thread::scope(|scope| {
        let handles: Vec<_> = services
            .into_iter()
            .map(|service| {
                scope.spawn(move || -> Result<MacOsServiceProxySnapshot, OsSysError> {
                    let web_out = run_networksetup(&["-getwebproxy", &service])?;
                    let (web_enabled, web_server, web_port) = parse_macos_proxy_output(&web_out);

                    let secure_out = run_networksetup(&["-getsecurewebproxy", &service])?;
                    let (secure_enabled, secure_server, secure_port) =
                        parse_macos_proxy_output(&secure_out);

                    let bypass_out = run_networksetup(&["-getproxybypassdomains", &service])?;
                    let bypass_domains = parse_macos_bypass_output(&bypass_out);

                    Ok(MacOsServiceProxySnapshot {
                        service,
                        web_enabled,
                        web_server,
                        web_port,
                        secure_enabled,
                        secure_server,
                        secure_port,
                        bypass_domains,
                    })
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| {
                h.join().unwrap_or_else(|_| {
                    Err(OsSysError::CommandFailed(
                        "networksetup worker panicked".into(),
                    ))
                })
            })
            .collect()
    });

    let mut snapshots = Vec::with_capacity(results.len());
    let mut primary = OsProxyState::default();

    for res in results {
        let snap = res?;
        if !primary.enabled {
            if snap.web_enabled
                && let (Some(srv), Some(port)) = (&snap.web_server, snap.web_port)
            {
                primary = OsProxyState {
                    enabled: true,
                    server: Some(format_host_port(srv, port)),
                    bypass: (!snap.bypass_domains.is_empty())
                        .then(|| snap.bypass_domains.join(";")),
                    auto_config_url: None,
                };
            } else if snap.secure_enabled
                && let (Some(srv), Some(port)) = (&snap.secure_server, snap.secure_port)
            {
                primary = OsProxyState {
                    enabled: true,
                    server: Some(format_host_port(srv, port)),
                    bypass: (!snap.bypass_domains.is_empty())
                        .then(|| snap.bypass_domains.join(";")),
                    auto_config_url: None,
                };
            }
        }
        snapshots.push(snap);
    }

    Ok((primary, snapshots))
}

pub fn enable_macos_proxy_all_services(host: &str, port: u16) -> Result<(), OsSysError> {
    let (_, snapshots) = read_macos_proxy_snapshot()?;
    let port_str = port.to_string();
    let mut mutated: Vec<MacOsServiceProxySnapshot> = Vec::with_capacity(snapshots.len());
    for snap in &snapshots {
        let res = (|| -> Result<(), OsSysError> {
            let _ = run_networksetup(&["-setwebproxy", &snap.service, host, &port_str])?;
            let _ = run_networksetup(&["-setsecurewebproxy", &snap.service, host, &port_str])?;
            let _ = run_networksetup(&[
                "-setproxybypassdomains",
                &snap.service,
                "localhost",
                "127.0.0.1",
                "::1",
                "*.local",
            ])?;
            Ok(())
        })();
        if let Err(err) = res {
            // Roll back any already-mutated services (plus this service) to avoid partial state.
            mutated.push(snap.clone());
            let _ = restore_macos_proxy_snapshot(&mutated);
            return Err(err);
        }
        mutated.push(snap.clone());
    }
    Ok(())
}

pub fn disable_macos_proxy_all_services() -> Result<(), OsSysError> {
    let services = list_active_network_services()?;
    let results: Vec<Result<(), OsSysError>> = std::thread::scope(|scope| {
        let handles: Vec<_> = services
            .iter()
            .map(|service| {
                scope.spawn(move || -> Result<(), OsSysError> {
                    let _ = run_networksetup(&["-setwebproxystate", service, "off"])?;
                    let _ = run_networksetup(&["-setsecurewebproxystate", service, "off"])?;
                    Ok(())
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| {
                h.join().unwrap_or_else(|_| {
                    Err(OsSysError::CommandFailed(
                        "networksetup worker panicked".into(),
                    ))
                })
            })
            .collect()
    });
    for res in results {
        res?;
    }
    Ok(())
}

pub fn restore_macos_proxy_snapshot(
    snapshots: &[MacOsServiceProxySnapshot],
) -> Result<(), OsSysError> {
    if snapshots.is_empty() {
        return disable_macos_proxy_all_services();
    }

    let errors: Vec<Option<OsSysError>> = std::thread::scope(|scope| {
        let handles: Vec<_> = snapshots
            .iter()
            .map(|svc| {
                scope.spawn(move || -> Option<OsSysError> {
                    let mut first_err: Option<OsSysError> = None;
                    let mut record = |res: Result<String, OsSysError>| {
                        if let Err(err) = res
                            && first_err.is_none()
                        {
                            first_err = Some(err);
                        }
                    };

                    if let (Some(srv), Some(port)) = (&svc.web_server, svc.web_port) {
                        let port_str = port.to_string();
                        record(run_networksetup(&[
                            "-setwebproxy",
                            &svc.service,
                            srv,
                            &port_str,
                        ]));
                    }
                    let web_state = if svc.web_enabled { "on" } else { "off" };
                    record(run_networksetup(&[
                        "-setwebproxystate",
                        &svc.service,
                        web_state,
                    ]));

                    if let (Some(srv), Some(port)) = (&svc.secure_server, svc.secure_port) {
                        let port_str = port.to_string();
                        record(run_networksetup(&[
                            "-setsecurewebproxy",
                            &svc.service,
                            srv,
                            &port_str,
                        ]));
                    }
                    let secure_state = if svc.secure_enabled { "on" } else { "off" };
                    record(run_networksetup(&[
                        "-setsecurewebproxystate",
                        &svc.service,
                        secure_state,
                    ]));

                    if svc.bypass_domains.is_empty() {
                        record(run_networksetup(&[
                            "-setproxybypassdomains",
                            &svc.service,
                            "Empty",
                        ]));
                    } else {
                        let mut args: Vec<&str> = Vec::with_capacity(2 + svc.bypass_domains.len());
                        args.push("-setproxybypassdomains");
                        args.push(&svc.service);
                        for d in &svc.bypass_domains {
                            args.push(d);
                        }
                        record(run_networksetup(&args));
                    }
                    first_err
                })
            })
            .collect();

        handles
            .into_iter()
            .map(|h| {
                h.join().unwrap_or_else(|_| {
                    Some(OsSysError::CommandFailed(
                        "networksetup worker panicked".into(),
                    ))
                })
            })
            .collect()
    });

    if let Some(err) = errors.into_iter().flatten().next() {
        return Err(err);
    }
    Ok(())
}

#[derive(Debug, Default, Clone, Copy)]
pub struct MacOsProxyController;

impl OsProxyController for MacOsProxyController {
    fn is_supported(&self) -> bool {
        true
    }

    fn current_status(&self) -> Result<OsProxyStatus, OsSysError> {
        let state = read_macos_proxy_status_fast()?;
        let parsed = state
            .server
            .as_deref()
            .and_then(parse_proxy_server_endpoint);
        Ok(OsProxyStatus {
            enabled: state.enabled,
            host: parsed.as_ref().map(|p| p.host.clone()),
            port: parsed.map(|p| p.port),
        })
    }

    fn enable(&self, host: &str, port: u16) -> Result<(), OsSysError> {
        if host.is_empty() || port == 0 {
            return Err(OsSysError::InvalidEndpoint(format!("{host}:{port}")));
        }
        enable_macos_proxy_all_services(host, port)
    }

    fn disable(&self) -> Result<(), OsSysError> {
        disable_macos_proxy_all_services()
    }
}

/// Check whether `pem_path` is trusted in macOS Keychain via `security verify-cert -c <pem_path>`.
pub fn is_ca_trusted(pem_path: &Path) -> Result<(bool, String), OsSysError> {
    if is_sandboxed() {
        return Ok((
            false,
            "Keychain verification via security CLI is disabled inside App Sandbox; use SecTrustEvaluateWithError."
                .to_string(),
        ));
    }
    let args = build_macos_verify_cert_args(pem_path);
    let output = Command::new("security").args(&args).output()?;
    if output.status.success() {
        Ok((
            true,
            "Trusted in macOS Keychain (security verify-cert passed)".to_string(),
        ))
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        let detail = if stderr.is_empty() {
            format!(
                "Not trusted in macOS Keychain (security verify-cert exited with {})",
                output.status
            )
        } else {
            format!("Not trusted in macOS Keychain: {stderr}")
        };
        Ok((false, detail))
    }
}

/// Install a Root CA certificate into the user's macOS login keychain via `security add-trusted-cert`.
pub fn install_user_ca(_der_path: &Path, pem_path: &Path) -> Result<String, OsSysError> {
    if is_sandboxed() {
        return Err(OsSysError::Unsupported(
            "installing Root CA via security CLI is disabled inside App Sandbox",
        ));
    }
    let home = std::env::var_os("HOME")
        .filter(|h| !h.is_empty())
        .map(PathBuf::from)
        .ok_or_else(|| OsSysError::CommandFailed("HOME environment variable is not set".into()))?;
    let keychain = default_macos_login_keychain(&home);
    let args = build_macos_install_cert_args(pem_path, &keychain);
    let output = Command::new("security").args(&args).output()?;
    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();

    if output.status.success() {
        let detail = if stdout.is_empty() {
            format!(
                "Installed Root CA in macOS login keychain ({})",
                keychain.display()
            )
        } else {
            stdout
        };
        Ok(detail)
    } else {
        let msg = if !stderr.is_empty() {
            stderr
        } else if !stdout.is_empty() {
            stdout
        } else {
            format!("security add-trusted-cert exited with {}", output.status)
        };
        Err(OsSysError::CommandFailed(msg))
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct MacOsCertTrustStore;

impl CertTrustStore for MacOsCertTrustStore {
    fn is_supported(&self) -> bool {
        true
    }

    fn is_trusted(&self, _common_name: &str) -> Result<bool, OsSysError> {
        Ok(false)
    }

    fn is_ca_trusted(
        &self,
        _der_bytes: &[u8],
        pem_path: &Path,
        _fingerprint_sha256: &str,
    ) -> Result<(bool, String), OsSysError> {
        is_ca_trusted(pem_path)
    }

    fn install_user_ca(&self, der_path: &Path, pem_path: &Path) -> Result<String, OsSysError> {
        install_user_ca(der_path, pem_path)
    }
}
