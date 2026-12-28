#[cfg(target_os = "macos")]
pub mod macos;
pub mod proxy;
pub mod simulators;
#[cfg(windows)]
pub mod windows;

pub use proxy::{
    DEFAULT_PROXY_BYPASS, ENV_FORBID_REAL_SYSPROXY, ENV_OS_PROXY_MOCK_FILE,
    MacOsServiceProxySnapshot, OsProxyState, ProxyBackend, SYSTEM_PROXY_JOURNAL_FILENAME,
    SystemProxyJournal, disable_system_proxy, enable_system_proxy, extract_chained_upstream,
    inspect_system_proxy_status, is_process_alive, is_self_proxy_endpoint, journal_path_for,
    parse_macos_bypass_output, parse_macos_network_services, parse_macos_proxy_output,
    parse_proxy_server_endpoint, read_journal, read_mock_proxy_state, recover_orphaned_journal,
    restore_from_journal, write_mock_proxy_state,
};
pub use simulators::{
    ENV_SIMULATOR_MOCK, detect_simulators, parse_adb_devices_output,
    parse_ios_simctl_booted_output, setup_android_emulator_proxy, setup_ios_simulator_ca,
};

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct OsProxyStatus {
    pub enabled: bool,
    pub host: Option<String>,
    pub port: Option<u16>,
}

#[derive(Debug, thiserror::Error)]
pub enum OsSysError {
    #[error("operation not supported on this platform or phase: {0}")]
    Unsupported(&'static str),
    #[error("invalid proxy endpoint: {0}")]
    InvalidEndpoint(String),
    #[error("OS certificate store error: {0}")]
    CryptoApi(String),
    #[error("OS command failed: {0}")]
    CommandFailed(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

pub trait OsProxyController: Send + Sync {
    fn is_supported(&self) -> bool;
    fn current_status(&self) -> Result<OsProxyStatus, OsSysError>;
    fn enable(&self, host: &str, port: u16) -> Result<(), OsSysError>;
    fn disable(&self) -> Result<(), OsSysError>;
}

pub trait CertTrustStore: Send + Sync {
    fn is_supported(&self) -> bool;
    fn is_trusted(&self, common_name: &str) -> Result<bool, OsSysError>;
    fn is_ca_trusted(
        &self,
        der_bytes: &[u8],
        pem_path: &Path,
        fingerprint_sha256: &str,
    ) -> Result<(bool, String), OsSysError>;
    fn install_user_ca(&self, der_path: &Path, pem_path: &Path) -> Result<String, OsSysError>;
}

/// Compute lowercase hex SHA-256 digest of raw bytes (used for DER certificate fingerprints).
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

/// Normalize a SHA-256 hex fingerprint by removing colons/whitespace and lowercasing.
#[must_use]
pub fn normalize_fingerprint(fingerprint: &str) -> String {
    fingerprint
        .chars()
        .filter(|c| !c.is_whitespace() && *c != ':')
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

/// Check whether `der_bytes` has a SHA-256 digest matching `expected_fingerprint_sha256`.
#[must_use]
pub fn der_matches_fingerprint(der_bytes: &[u8], expected_fingerprint_sha256: &str) -> bool {
    let expected = normalize_fingerprint(expected_fingerprint_sha256);
    if expected.is_empty() {
        return false;
    }
    sha256_hex(der_bytes) == expected
}

/// Build the argument vector for `certutil.exe` to install a user-scoped Root CA on Windows.
#[must_use]
pub fn build_windows_certutil_install_args(der_path: &Path) -> Vec<OsString> {
    vec![
        OsString::from("-user"),
        OsString::from("-addstore"),
        OsString::from("Root"),
        der_path.as_os_str().to_os_string(),
    ]
}

/// Build the argument vector for macOS `security verify-cert` (local-only `-L`, no OCSP network fetch).
#[must_use]
pub fn build_macos_verify_cert_args(pem_path: &Path) -> Vec<OsString> {
    vec![
        OsString::from("verify-cert"),
        OsString::from("-L"),
        OsString::from("-c"),
        pem_path.as_os_str().to_os_string(),
    ]
}

/// Build the default login keychain path for a macOS user home directory.
#[must_use]
pub fn default_macos_login_keychain(home: &Path) -> PathBuf {
    home.join("Library")
        .join("Keychains")
        .join("login.keychain-db")
}

/// Build the argument vector for macOS `security add-trusted-cert`.
#[must_use]
pub fn build_macos_install_cert_args(pem_path: &Path, keychain_path: &Path) -> Vec<OsString> {
    vec![
        OsString::from("add-trusted-cert"),
        OsString::from("-d"),
        OsString::from("-r"),
        OsString::from("trustRoot"),
        OsString::from("-k"),
        keychain_path.as_os_str().to_os_string(),
        pem_path.as_os_str().to_os_string(),
    ]
}

#[must_use]
pub fn system_proxy_supported() -> bool {
    default_proxy_controller().is_supported()
}

#[must_use]
pub fn default_proxy_controller() -> Box<dyn OsProxyController> {
    #[cfg(windows)]
    {
        Box::new(windows::WindowsProxyController)
    }
    #[cfg(target_os = "macos")]
    {
        Box::new(macos::MacOsProxyController)
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        Box::new(UnsupportedOsAdapter)
    }
}

#[must_use]
pub fn default_cert_store() -> Box<dyn CertTrustStore> {
    #[cfg(windows)]
    {
        Box::new(windows::WindowsCertTrustStore)
    }
    #[cfg(target_os = "macos")]
    {
        Box::new(macos::MacOsCertTrustStore)
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        Box::new(UnsupportedOsAdapter)
    }
}

#[cfg(not(any(windows, target_os = "macos")))]
struct UnsupportedOsAdapter;

#[cfg(not(any(windows, target_os = "macos")))]
impl OsProxyController for UnsupportedOsAdapter {
    fn is_supported(&self) -> bool {
        false
    }

    fn current_status(&self) -> Result<OsProxyStatus, OsSysError> {
        Err(OsSysError::Unsupported("system proxy controller"))
    }

    fn enable(&self, _host: &str, _port: u16) -> Result<(), OsSysError> {
        Err(OsSysError::Unsupported("system proxy enable"))
    }

    fn disable(&self) -> Result<(), OsSysError> {
        Err(OsSysError::Unsupported("system proxy disable"))
    }
}

#[cfg(not(any(windows, target_os = "macos")))]
impl CertTrustStore for UnsupportedOsAdapter {
    fn is_supported(&self) -> bool {
        false
    }

    fn is_trusted(&self, _common_name: &str) -> Result<bool, OsSysError> {
        Err(OsSysError::Unsupported("certificate trust store"))
    }

    fn is_ca_trusted(
        &self,
        _der_bytes: &[u8],
        _pem_path: &Path,
        _fingerprint_sha256: &str,
    ) -> Result<(bool, String), OsSysError> {
        Err(OsSysError::Unsupported("certificate trust verification"))
    }

    fn install_user_ca(&self, _der_path: &Path, _pem_path: &Path) -> Result<String, OsSysError> {
        Err(OsSysError::Unsupported("certificate installation"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reports_support_on_windows_and_macos() {
        let controller = default_proxy_controller();
        let cert_store = default_cert_store();

        #[cfg(any(windows, target_os = "macos"))]
        {
            assert!(system_proxy_supported());
            assert!(controller.is_supported());
            assert!(cert_store.is_supported());
            assert!(controller.current_status().is_ok());
            assert!(cert_store.is_trusted("Netpane Root CA").is_ok());
        }

        #[cfg(not(any(windows, target_os = "macos")))]
        {
            assert!(!system_proxy_supported());
            assert!(!controller.is_supported());
            assert!(!cert_store.is_supported());
        }
    }

    #[test]
    fn computes_and_matches_sha256_fingerprints_case_and_colon_insensitively() {
        let der = b"sample-der-certificate-bytes";
        let digest = sha256_hex(der);
        assert_eq!(digest.len(), 64);
        assert!(der_matches_fingerprint(der, &digest));

        let formatted_upper = digest
            .as_bytes()
            .chunks(2)
            .map(|c| std::str::from_utf8(c).unwrap_or("").to_ascii_uppercase())
            .collect::<Vec<_>>()
            .join(":");
        assert!(der_matches_fingerprint(der, &formatted_upper));
        assert!(!der_matches_fingerprint(der, "00000000"));
        assert!(!der_matches_fingerprint(der, ""));
    }

    #[test]
    fn builds_expected_windows_and_macos_command_arguments() {
        let der = Path::new("/tmp/netpane-root-ca.der");
        let pem = Path::new("/tmp/netpane-root-ca.pem");
        let home = Path::new("/Users/tester");

        assert_eq!(
            build_windows_certutil_install_args(der),
            vec![
                OsString::from("-user"),
                OsString::from("-addstore"),
                OsString::from("Root"),
                OsString::from("/tmp/netpane-root-ca.der"),
            ]
        );

        assert_eq!(
            build_macos_verify_cert_args(pem),
            vec![
                OsString::from("verify-cert"),
                OsString::from("-L"),
                OsString::from("-c"),
                OsString::from("/tmp/netpane-root-ca.pem"),
            ]
        );

        let keychain = default_macos_login_keychain(home);
        assert_eq!(
            build_macos_install_cert_args(pem, &keychain),
            vec![
                OsString::from("add-trusted-cert"),
                OsString::from("-d"),
                OsString::from("-r"),
                OsString::from("trustRoot"),
                OsString::from("-k"),
                keychain.as_os_str().to_os_string(),
                OsString::from("/tmp/netpane-root-ca.pem"),
            ]
        );
    }

    #[cfg(windows)]
    #[test]
    fn windows_root_store_check_handles_nonexistent_fingerprint_without_spawning()
    -> Result<(), OsSysError> {
        let fake_der = b"not-a-real-trusted-root-cert";
        let fake_fp = sha256_hex(fake_der);
        let (trusted, detail) = windows::is_ca_trusted(fake_der, &fake_fp)?;
        assert!(!trusted);
        assert!(detail.contains("CurrentUser Root"));
        Ok(())
    }
}
