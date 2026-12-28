#[cfg(feature = "qr")]
use qrcodegen::{QrCode, QrCodeEcc};

pub const MOBILE_PORTAL_URL: &str = "http://proxy.netpane/ssl";
pub const DEFAULT_NO_PROXY: &str = "localhost,127.0.0.1,::1";

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct MobilePortalStatus {
    pub allow_remote_clients: bool,
    pub lan_listen_addr: Option<String>,
    pub lan_ip_candidates: Vec<String>,
    pub proxy_port_for_mobile: u16,
    pub portal_url: String,
    pub qr_svg: String,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct TerminalEnvBundle {
    pub proxy_url: String,
    pub ca_pem_path: String,
    pub powershell: String,
    pub cmd: String,
    pub bash_zsh: String,
    pub wsl: String,
}

/// Generate a crisp, self-contained SVG QR code for `content` using pure-Rust `qrcodegen`.
/// Returns an empty placeholder SVG when built without the `qr` feature.
#[cfg(feature = "qr")]
#[must_use]
pub fn generate_qr_svg(content: &str) -> String {
    let border: i32 = 4;
    let Ok(qr) = QrCode::encode_text(content, QrCodeEcc::Medium) else {
        return "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 1 1\"></svg>".to_string();
    };
    let size = qr.size();
    let total = size + border * 2;
    let mut path_data = String::new();
    for y in 0..size {
        for x in 0..size {
            if qr.get_module(x, y) {
                let px = x + border;
                let py = y + border;
                path_data.push_str(&format!("M{px},{py}h1v1h-1z"));
            }
        }
    }
    format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 {total} {total}\" shape-rendering=\"crispEdges\" role=\"img\" aria-label=\"QR code for Netpane CA Portal\">\
         <rect width=\"100%\" height=\"100%\" fill=\"#ffffff\"/>\
         <path d=\"{path_data}\" fill=\"#000000\"/>\
         </svg>"
    )
}

#[cfg(not(feature = "qr"))]
#[must_use]
pub fn generate_qr_svg(_content: &str) -> String {
    "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 1 1\"></svg>".to_string()
}

/// Convert a Windows absolute path (e.g. `C:\Users\Alice\.netpane\ca\root.pem` or `D:/foo/bar`)
/// into its WSL2 `/mnt/<drive>/...` equivalent. Non-Windows POSIX paths pass through unchanged.
#[must_use]
pub fn windows_path_to_wsl(path: &str) -> String {
    let trimmed = path.trim();
    let stripped = trimmed.strip_prefix(r"\\?\").unwrap_or(trimmed);
    let bytes = stripped.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        let drive = (bytes[0] as char).to_ascii_lowercase();
        let rest = stripped[2..].replace('\\', "/");
        if rest.starts_with('/') {
            format!("/mnt/{drive}{rest}")
        } else if rest.is_empty() {
            format!("/mnt/{drive}")
        } else {
            format!("/mnt/{drive}/{rest}")
        }
    } else {
        stripped.replace('\\', "/")
    }
}

fn escape_pwsh_single(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        if matches!(ch, '\0' | '\r' | '\n') {
            continue;
        }
        if matches!(ch, '\'' | '\u{2018}' | '\u{2019}' | '\u{201A}' | '\u{201B}') {
            out.push(ch);
            out.push(ch);
        } else {
            out.push(ch);
        }
    }
    out
}

fn sanitize_cmd_value(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        if matches!(ch, '\0' | '\r' | '\n' | '"') {
            continue;
        }
        if ch == '%' {
            out.push_str("%%");
        } else {
            out.push(ch);
        }
    }
    out
}

fn escape_posix_single(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        if matches!(ch, '\0' | '\r' | '\n') {
            continue;
        }
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out
}

/// Build ready-to-paste terminal environment variable snippets for PowerShell, CMD, Bash/Zsh, and WSL2.
#[must_use]
pub fn build_terminal_env_bundle(proxy_port: u16, ca_pem_path: &str) -> TerminalEnvBundle {
    let proxy_url = format!("http://127.0.0.1:{proxy_port}");
    let ps_proxy = escape_pwsh_single(&proxy_url);
    let ps_ca = escape_pwsh_single(ca_pem_path);
    let powershell = format!(
        "$env:HTTP_PROXY = '{ps_proxy}'\n\
         $env:HTTPS_PROXY = '{ps_proxy}'\n\
         $env:NO_PROXY = '{DEFAULT_NO_PROXY}'\n\
         $env:SSL_CERT_FILE = '{ps_ca}'\n\
         $env:REQUESTS_CA_BUNDLE = '{ps_ca}'\n\
         $env:CURL_CA_BUNDLE = '{ps_ca}'\n\
         $env:NODE_EXTRA_CA_CERTS = '{ps_ca}'\n\
         $env:CARGO_HTTP_CAINFO = '{ps_ca}'"
    );

    let cmd_proxy = sanitize_cmd_value(&proxy_url);
    let cmd_ca = sanitize_cmd_value(ca_pem_path);
    let cmd = format!(
        "set \"HTTP_PROXY={cmd_proxy}\"\n\
         set \"HTTPS_PROXY={cmd_proxy}\"\n\
         set \"NO_PROXY={DEFAULT_NO_PROXY}\"\n\
         set \"SSL_CERT_FILE={cmd_ca}\"\n\
         set \"REQUESTS_CA_BUNDLE={cmd_ca}\"\n\
         set \"CURL_CA_BUNDLE={cmd_ca}\"\n\
         set \"NODE_EXTRA_CA_CERTS={cmd_ca}\"\n\
         set \"CARGO_HTTP_CAINFO={cmd_ca}\""
    );

    let sh_proxy = escape_posix_single(&proxy_url);
    let sh_ca = escape_posix_single(ca_pem_path);
    let bash_zsh = format!(
        "export HTTP_PROXY='{sh_proxy}'\n\
         export HTTPS_PROXY='{sh_proxy}'\n\
         export NO_PROXY='{DEFAULT_NO_PROXY}'\n\
         export SSL_CERT_FILE='{sh_ca}'\n\
         export REQUESTS_CA_BUNDLE='{sh_ca}'\n\
         export CURL_CA_BUNDLE='{sh_ca}'\n\
         export NODE_EXTRA_CA_CERTS='{sh_ca}'\n\
         export CARGO_HTTP_CAINFO='{sh_ca}'"
    );

    let wsl_ca_path = windows_path_to_wsl(ca_pem_path);
    let wsl_ca = escape_posix_single(&wsl_ca_path);
    let wsl = format!(
        "# WSL2 mirrored networking uses 127.0.0.1; for NAT mode set NETPANE_HOST to $(ip route | awk '/default/ {{print $3}}')\n\
         export HTTP_PROXY='{sh_proxy}'\n\
         export HTTPS_PROXY='{sh_proxy}'\n\
         export NO_PROXY='{DEFAULT_NO_PROXY}'\n\
         export SSL_CERT_FILE='{wsl_ca}'\n\
         export REQUESTS_CA_BUNDLE='{wsl_ca}'\n\
         export CURL_CA_BUNDLE='{wsl_ca}'\n\
         export NODE_EXTRA_CA_CERTS='{wsl_ca}'\n\
         export CARGO_HTTP_CAINFO='{wsl_ca}'"
    );

    TerminalEnvBundle {
        proxy_url,
        ca_pem_path: ca_pem_path.to_string(),
        powershell,
        cmd,
        bash_zsh,
        wsl,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "qr")]
    #[test]
    fn generates_valid_qr_svg_for_mobile_portal_url() {
        let svg = generate_qr_svg(MOBILE_PORTAL_URL);
        assert!(svg.starts_with("<svg xmlns=\"http://www.w3.org/2000/svg\""));
        assert!(svg.contains("<path d=\"M"));
        assert!(svg.ends_with("</svg>"));
    }

    #[test]
    fn converts_windows_paths_to_wsl_and_builds_env_bundle() {
        assert_eq!(
            windows_path_to_wsl(r"C:\Users\Alice\.netpane\ca\netpane-root-ca.pem"),
            "/mnt/c/Users/Alice/.netpane/ca/netpane-root-ca.pem"
        );
        assert_eq!(
            windows_path_to_wsl(r"\\?\D:\data\ca.pem"),
            "/mnt/d/data/ca.pem"
        );
        assert_eq!(
            windows_path_to_wsl("/home/alice/.netpane/ca/root.pem"),
            "/home/alice/.netpane/ca/root.pem"
        );

        let bundle = build_terminal_env_bundle(9090, r"C:\Users\Alice\.netpane\ca\root.pem");
        assert_eq!(bundle.proxy_url, "http://127.0.0.1:9090");
        assert!(
            bundle
                .powershell
                .contains("$env:HTTP_PROXY = 'http://127.0.0.1:9090'")
        );
        assert!(bundle.powershell.contains("$env:CARGO_HTTP_CAINFO = "));
        assert!(
            bundle
                .cmd
                .contains("set \"HTTPS_PROXY=http://127.0.0.1:9090\"")
        );
        assert!(bundle.bash_zsh.contains("export NODE_EXTRA_CA_CERTS="));
        assert!(
            bundle
                .wsl
                .contains("export SSL_CERT_FILE='/mnt/c/Users/Alice/.netpane/ca/root.pem'")
        );
        assert!(
            bundle
                .wsl
                .contains("export CARGO_HTTP_CAINFO='/mnt/c/Users/Alice/.netpane/ca/root.pem'")
        );
    }

    #[test]
    fn escapes_powershell_curly_quotes_and_cmd_metacharacters_in_ca_path() {
        let nasty_path = "C:\\Users\\Alice Dev & O'Brien\u{2019}s %TEMP%\"evil\r\n\\ca.pem";
        let bundle = build_terminal_env_bundle(9090, nasty_path);

        // PowerShell single-quote literal doubles ASCII ' and Unicode \u{2019} and strips CR/LF.
        assert!(bundle.powershell.contains("O''Brien\u{2019}\u{2019}s"));
        assert!(!bundle.powershell.contains('\r'));
        assert_eq!(bundle.powershell.lines().count(), 8);

        // cmd.exe wraps set "VAR=value", strips ", \r, \n, and escapes % -> %% so & and spaces are safe.
        assert!(bundle.cmd.contains(
            "set \"SSL_CERT_FILE=C:\\Users\\Alice Dev & O'Brien\u{2019}s %%TEMP%%evil\\ca.pem\""
        ));
        assert_eq!(bundle.cmd.lines().count(), 8);

        // POSIX single-quote escapes ' and strips CR/LF.
        assert!(bundle.bash_zsh.contains("O'\\''Brien"));
        assert_eq!(bundle.bash_zsh.lines().count(), 8);
    }
}
