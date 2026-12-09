use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::process::Command;
use std::ptr;

use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_FILE_NOT_FOUND, ERROR_SUCCESS, FreeLibrary, STILL_ACTIVE,
};
use windows_sys::Win32::Security::Cryptography::{
    CERT_CONTEXT, CertCloseStore, CertEnumCertificatesInStore, CertFreeCertificateContext,
    CertOpenSystemStoreW,
};
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryA};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, KEY_QUERY_VALUE, KEY_SET_VALUE, REG_DWORD, REG_SZ, REG_VALUE_TYPE,
    RegCloseKey, RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW,
};
use windows_sys::Win32::System::Threading::{
    GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
};

use crate::proxy::{DEFAULT_PROXY_BYPASS, OsProxyState, parse_proxy_server_endpoint};
use crate::{
    CertTrustStore, OsProxyController, OsProxyStatus, OsSysError,
    build_windows_certutil_install_args, der_matches_fingerprint, normalize_fingerprint,
    sha256_hex,
};

/// UTF-16 null-terminated `"Root"` store name for Win32 `CertOpenSystemStoreW`.
const ROOT_STORE_WIDE: &[u16] = &[b'R' as u16, b'o' as u16, b'o' as u16, b't' as u16, 0];

const INTERNET_SETTINGS_SUBKEY: &str =
    r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
const INTERNET_OPTION_REFRESH: u32 = 37;
const INTERNET_OPTION_SETTINGS_CHANGED: u32 = 39;

type InternetSetOptionWFn = unsafe extern "system" fn(
    h_internet: *mut core::ffi::c_void,
    dw_option: u32,
    lp_buffer: *mut core::ffi::c_void,
    dw_buffer_length: u32,
) -> i32;

fn to_wide_null(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

#[allow(unsafe_code)]
fn query_reg_dword(hkey: HKEY, name: &str) -> Result<Option<u32>, OsSysError> {
    let wide_name = to_wide_null(name);
    let mut val_type: REG_VALUE_TYPE = 0;
    let mut data: u32 = 0;
    let mut data_len = std::mem::size_of::<u32>() as u32;

    // SAFETY: `hkey` is an open registry key handle and `data` points to `data_len` writable bytes.
    let status = unsafe {
        RegQueryValueExW(
            hkey,
            wide_name.as_ptr(),
            ptr::null(),
            &mut val_type,
            (&mut data as *mut u32).cast::<u8>(),
            &mut data_len,
        )
    };
    if status == ERROR_FILE_NOT_FOUND {
        return Ok(None);
    }
    if status != ERROR_SUCCESS {
        return Err(OsSysError::CommandFailed(format!(
            "RegQueryValueExW({name}) failed with Win32 error {status}"
        )));
    }
    if val_type != REG_DWORD {
        return Ok(None);
    }
    Ok(Some(data))
}

#[allow(unsafe_code)]
fn query_reg_sz(hkey: HKEY, name: &str) -> Result<Option<String>, OsSysError> {
    let wide_name = to_wide_null(name);
    let mut val_type: REG_VALUE_TYPE = 0;
    let mut byte_len: u32 = 0;

    // SAFETY: Passing null buffer queries required size in bytes.
    let status = unsafe {
        RegQueryValueExW(
            hkey,
            wide_name.as_ptr(),
            ptr::null(),
            &mut val_type,
            ptr::null_mut(),
            &mut byte_len,
        )
    };
    if status == ERROR_FILE_NOT_FOUND {
        return Ok(None);
    }
    if status != ERROR_SUCCESS {
        return Err(OsSysError::CommandFailed(format!(
            "RegQueryValueExW({name}) size query failed with Win32 error {status}"
        )));
    }
    if byte_len == 0 {
        return Ok(Some(String::new()));
    }

    let word_len = (byte_len as usize).div_ceil(2);
    let mut buf = vec![0u16; word_len];
    let mut actual_len = (buf.len() * 2) as u32;
    // SAFETY: `buf` has capacity for `actual_len` bytes.
    let status = unsafe {
        RegQueryValueExW(
            hkey,
            wide_name.as_ptr(),
            ptr::null(),
            &mut val_type,
            buf.as_mut_ptr().cast::<u8>(),
            &mut actual_len,
        )
    };
    if status != ERROR_SUCCESS {
        return Err(OsSysError::CommandFailed(format!(
            "RegQueryValueExW({name}) read failed with Win32 error {status}"
        )));
    }
    let words_read = (actual_len as usize) / 2;
    let slice = &buf[..words_read.min(buf.len())];
    let trimmed_len = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
    let decoded = String::from_utf16_lossy(&slice[..trimmed_len]);
    if decoded.is_empty() {
        Ok(None)
    } else {
        Ok(Some(decoded))
    }
}

#[allow(unsafe_code)]
fn set_reg_dword(hkey: HKEY, name: &str, value: u32) -> Result<(), OsSysError> {
    let wide_name = to_wide_null(name);
    let bytes = value.to_ne_bytes();
    // SAFETY: `hkey` is open with `KEY_SET_VALUE`, `bytes` has length 4 for `REG_DWORD`.
    let status = unsafe {
        RegSetValueExW(
            hkey,
            wide_name.as_ptr(),
            0,
            REG_DWORD,
            bytes.as_ptr(),
            bytes.len() as u32,
        )
    };
    if status != ERROR_SUCCESS {
        return Err(OsSysError::CommandFailed(format!(
            "RegSetValueExW({name}) failed with Win32 error {status}"
        )));
    }
    Ok(())
}

#[allow(unsafe_code)]
fn set_or_delete_reg_sz(hkey: HKEY, name: &str, value: Option<&str>) -> Result<(), OsSysError> {
    let wide_name = to_wide_null(name);
    match value {
        Some(text) if !text.is_empty() => {
            let wide_val = to_wide_null(text);
            let byte_len = (wide_val.len() * 2) as u32;
            // SAFETY: `hkey` is open with `KEY_SET_VALUE`, `wide_val` is null-terminated UTF-16.
            let status = unsafe {
                RegSetValueExW(
                    hkey,
                    wide_name.as_ptr(),
                    0,
                    REG_SZ,
                    wide_val.as_ptr().cast::<u8>(),
                    byte_len,
                )
            };
            if status != ERROR_SUCCESS {
                return Err(OsSysError::CommandFailed(format!(
                    "RegSetValueExW({name}) failed with Win32 error {status}"
                )));
            }
            Ok(())
        }
        _ => {
            // SAFETY: `hkey` is open with `KEY_SET_VALUE`.
            let status = unsafe { RegDeleteValueW(hkey, wide_name.as_ptr()) };
            if status != ERROR_SUCCESS && status != ERROR_FILE_NOT_FOUND {
                return Err(OsSysError::CommandFailed(format!(
                    "RegDeleteValueW({name}) failed with Win32 error {status}"
                )));
            }
            Ok(())
        }
    }
}

/// Check whether a Windows process with the given PID is currently still running.
#[allow(unsafe_code)]
#[must_use]
pub fn is_process_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    if pid == std::process::id() {
        return true;
    }
    // SAFETY: `OpenProcess` with `PROCESS_QUERY_LIMITED_INFORMATION` is read-only and returns
    // null if the process does not exist or cannot be opened.
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if handle.is_null() {
        return false;
    }
    let mut exit_code: u32 = 0;
    // SAFETY: `handle` is a valid process handle opened above.
    let ok = unsafe { GetExitCodeProcess(handle, &mut exit_code) };
    // SAFETY: `handle` is owned by this function and closed exactly once.
    unsafe {
        let _ = CloseHandle(handle);
    }
    ok != 0 && exit_code == STILL_ACTIVE as u32
}

/// Broadcast WinINet settings change (`INTERNET_OPTION_SETTINGS_CHANGED` + `INTERNET_OPTION_REFRESH`)
/// via dynamically loaded `wininet.dll` so both MSVC and MinGW GNU link with zero extra import libs.
#[allow(unsafe_code)]
fn notify_wininet_proxy_changed() -> Result<(), OsSysError> {
    // SAFETY: Static null-terminated ASCII DLL name.
    let module = unsafe { LoadLibraryA(c"wininet.dll".as_ptr().cast::<u8>()) };
    if module.is_null() {
        return Err(OsSysError::CommandFailed(format!(
            "LoadLibraryA(\"wininet.dll\") failed: {}",
            std::io::Error::last_os_error()
        )));
    }

    // SAFETY: `module` is a valid HMODULE for `wininet.dll`, symbol name is null-terminated ASCII.
    let proc = unsafe { GetProcAddress(module, c"InternetSetOptionW".as_ptr().cast::<u8>()) };
    let result = if let Some(raw_fn) = proc {
        // SAFETY: `InternetSetOptionW` matches the documented WinINet stdcall/system ABI signature.
        let internet_set_option: InternetSetOptionWFn = unsafe { std::mem::transmute(raw_fn) };
        let ok1 = unsafe {
            internet_set_option(
                ptr::null_mut(),
                INTERNET_OPTION_SETTINGS_CHANGED,
                ptr::null_mut(),
                0,
            )
        };
        let ok2 = unsafe {
            internet_set_option(ptr::null_mut(), INTERNET_OPTION_REFRESH, ptr::null_mut(), 0)
        };
        if ok1 == 0 || ok2 == 0 {
            Err(OsSysError::CommandFailed(format!(
                "InternetSetOptionW notification failed: {}",
                std::io::Error::last_os_error()
            )))
        } else {
            Ok(())
        }
    } else {
        Err(OsSysError::CommandFailed(
            "GetProcAddress(\"InternetSetOptionW\") failed".to_string(),
        ))
    };

    // SAFETY: `module` was returned by `LoadLibraryA` above.
    unsafe {
        let _ = FreeLibrary(module);
    }
    result
}

/// Read Windows `HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings` proxy values.
#[allow(unsafe_code)]
pub fn read_wininet_proxy_state() -> Result<OsProxyState, OsSysError> {
    let subkey = to_wide_null(INTERNET_SETTINGS_SUBKEY);
    let mut hkey: HKEY = ptr::null_mut();

    // SAFETY: `subkey` is null-terminated UTF-16 and `hkey` receives the opened handle.
    let status = unsafe {
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            subkey.as_ptr(),
            0,
            KEY_QUERY_VALUE,
            &mut hkey,
        )
    };
    if status != ERROR_SUCCESS {
        return Err(OsSysError::CommandFailed(format!(
            "RegOpenKeyExW(Internet Settings) failed with Win32 error {status}"
        )));
    }

    let result = (|| {
        let enabled = query_reg_dword(hkey, "ProxyEnable")?.unwrap_or(0) != 0;
        let server = query_reg_sz(hkey, "ProxyServer")?;
        let bypass = query_reg_sz(hkey, "ProxyOverride")?;
        let auto_config_url = query_reg_sz(hkey, "AutoConfigURL")?;
        Ok(OsProxyState {
            enabled,
            server,
            bypass,
            auto_config_url,
        })
    })();

    // SAFETY: `hkey` was opened by `RegOpenKeyExW` above.
    unsafe {
        let _ = RegCloseKey(hkey);
    }
    result
}

/// Write Windows `HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings` proxy values
/// and broadcast WinINet refresh.
#[allow(unsafe_code)]
pub fn apply_wininet_proxy_state(state: &OsProxyState) -> Result<(), OsSysError> {
    let subkey = to_wide_null(INTERNET_SETTINGS_SUBKEY);
    let mut hkey: HKEY = ptr::null_mut();

    // SAFETY: `subkey` is null-terminated UTF-16 and `hkey` receives the opened handle.
    let status = unsafe {
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            subkey.as_ptr(),
            0,
            KEY_SET_VALUE,
            &mut hkey,
        )
    };
    if status != ERROR_SUCCESS {
        return Err(OsSysError::CommandFailed(format!(
            "RegOpenKeyExW(Internet Settings, KEY_SET_VALUE) failed with Win32 error {status}"
        )));
    }

    let write_res: Result<(), OsSysError> = (|| {
        set_reg_dword(hkey, "ProxyEnable", u32::from(state.enabled))?;
        set_or_delete_reg_sz(hkey, "ProxyServer", state.server.as_deref())?;
        set_or_delete_reg_sz(hkey, "ProxyOverride", state.bypass.as_deref())?;
        set_or_delete_reg_sz(hkey, "AutoConfigURL", state.auto_config_url.as_deref())?;
        Ok(())
    })();

    // SAFETY: `hkey` was opened by `RegOpenKeyExW` above.
    unsafe {
        let _ = RegCloseKey(hkey);
    }

    write_res?;
    notify_wininet_proxy_changed()
}

#[derive(Debug, Default, Clone, Copy)]
pub struct WindowsProxyController;

impl OsProxyController for WindowsProxyController {
    fn is_supported(&self) -> bool {
        true
    }

    fn current_status(&self) -> Result<OsProxyStatus, OsSysError> {
        let state = read_wininet_proxy_state()?;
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
        let server = if host.contains(':') && !host.starts_with('[') {
            format!("[{host}]:{port}")
        } else {
            format!("{host}:{port}")
        };
        apply_wininet_proxy_state(&OsProxyState {
            enabled: true,
            server: Some(server),
            bypass: Some(DEFAULT_PROXY_BYPASS.to_string()),
            auto_config_url: None,
        })
    }

    fn disable(&self) -> Result<(), OsSysError> {
        let mut current = read_wininet_proxy_state()?;
        current.enabled = false;
        apply_wininet_proxy_state(&current)
    }
}

/// Check whether a CA certificate matching `fingerprint_sha256` (or `der_bytes`) is installed
/// in the Windows `CurrentUser` `"Root"` store using Win32 CryptoAPI (no child process, no UAC).
#[allow(unsafe_code)]
pub fn is_ca_trusted(
    der_bytes: &[u8],
    fingerprint_sha256: &str,
) -> Result<(bool, String), OsSysError> {
    let target_fp = if fingerprint_sha256.trim().is_empty() {
        sha256_hex(der_bytes)
    } else {
        normalize_fingerprint(fingerprint_sha256)
    };
    if target_fp.is_empty() {
        return Ok((false, "empty certificate fingerprint".to_string()));
    }

    // SAFETY: `ROOT_STORE_WIDE` is a static null-terminated UTF-16 string and `hProv = 0`
    // requests the default CryptoAPI provider for the CurrentUser "Root" store.
    let store = unsafe { CertOpenSystemStoreW(0, ROOT_STORE_WIDE.as_ptr()) };
    if store.is_null() {
        return Err(OsSysError::CryptoApi(format!(
            "CertOpenSystemStoreW(\"Root\") failed: {}",
            std::io::Error::last_os_error()
        )));
    }

    let mut checked = 0usize;
    let mut matched = false;
    let mut prev: *const CERT_CONTEXT = ptr::null();

    loop {
        // SAFETY: `store` is a valid non-null HCERTSTORE and `prev` is either null or the
        // exact context returned by the previous `CertEnumCertificatesInStore` call (which
        // CryptoAPI frees internally as it advances).
        let ctx = unsafe { CertEnumCertificatesInStore(store, prev) };
        if ctx.is_null() {
            break;
        }
        prev = ctx;
        checked = checked.saturating_add(1);

        // SAFETY: `ctx` is a valid non-null CERT_CONTEXT pointer from CryptoAPI.
        let (encoded_ptr, encoded_len) = unsafe { ((*ctx).pbCertEncoded, (*ctx).cbCertEncoded) };
        if !encoded_ptr.is_null() && encoded_len > 0 {
            // SAFETY: CryptoAPI guarantees `pbCertEncoded` points to `cbCertEncoded` valid bytes
            // for the lifetime of `ctx`.
            let encoded = unsafe { std::slice::from_raw_parts(encoded_ptr, encoded_len as usize) };
            if der_matches_fingerprint(encoded, &target_fp) {
                matched = true;
                // Exiting enumeration early requires explicitly freeing the active CERT_CONTEXT.
                // SAFETY: `ctx` is owned by this enumeration step and has not been freed yet.
                unsafe {
                    let _ = CertFreeCertificateContext(ctx);
                }
                break;
            }
        }
    }

    // SAFETY: `store` is a valid HCERTSTORE opened by `CertOpenSystemStoreW` above.
    unsafe {
        let _ = CertCloseStore(store, 0);
    }

    if matched {
        Ok((
            true,
            "Trusted in Windows CurrentUser Root certificate store".to_string(),
        ))
    } else {
        Ok((
            false,
            format!(
                "Not found in Windows CurrentUser Root certificate store (checked {checked} certificates)"
            ),
        ))
    }
}

/// Install a Root CA certificate into the Windows `CurrentUser` `"Root"` store via `certutil.exe`.
pub fn install_user_ca(der_path: &Path, _pem_path: &Path) -> Result<String, OsSysError> {
    let args = build_windows_certutil_install_args(der_path);
    let output = Command::new("certutil.exe").args(&args).output()?;
    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();

    if output.status.success() {
        let detail = if stdout.is_empty() {
            "Installed Root CA in Windows CurrentUser Root store".to_string()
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
            format!("certutil.exe exited with status {}", output.status)
        };
        Err(OsSysError::CommandFailed(msg))
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct WindowsCertTrustStore;

impl CertTrustStore for WindowsCertTrustStore {
    fn is_supported(&self) -> bool {
        true
    }

    fn is_trusted(&self, _common_name: &str) -> Result<bool, OsSysError> {
        Ok(false)
    }

    fn is_ca_trusted(
        &self,
        der_bytes: &[u8],
        _pem_path: &Path,
        fingerprint_sha256: &str,
    ) -> Result<(bool, String), OsSysError> {
        is_ca_trusted(der_bytes, fingerprint_sha256)
    }

    fn install_user_ca(&self, der_path: &Path, pem_path: &Path) -> Result<String, OsSysError> {
        install_user_ca(der_path, pem_path)
    }
}
