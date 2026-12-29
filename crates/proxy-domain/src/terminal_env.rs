pub const DEFAULT_NO_PROXY: &str = "localhost,127.0.0.1,::1";

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct TerminalEnvBundle {
    pub proxy_url: String,
    pub ca_pem_path: String,
    pub powershell: String,
    pub cmd: String,
    pub bash_zsh: String,
    pub wsl: String,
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

/// Build ready-to-paste terminal environment variable snippets for Bash/Zsh, PowerShell, CMD, and WSL.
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
        "export ALL_PROXY='{sh_proxy}'\n\
         export HTTP_PROXY='{sh_proxy}'\n\
         export HTTPS_PROXY='{sh_proxy}'\n\
         export NO_PROXY='{DEFAULT_NO_PROXY}'\n\
         export SSL_CERT_FILE='{sh_ca}'\n\
         export REQUESTS_CA_BUNDLE='{sh_ca}'\n\
         export CURL_CA_BUNDLE='{sh_ca}'\n\
         export NODE_EXTRA_CA_CERTS='{sh_ca}'\n\
         export CARGO_HTTP_CAINFO='{sh_ca}'"
    );

    let wsl = format!(
        "export HTTP_PROXY='{sh_proxy}'\n\
         export HTTPS_PROXY='{sh_proxy}'\n\
         export NO_PROXY='{DEFAULT_NO_PROXY}'\n\
         export SSL_CERT_FILE='{sh_ca}'\n\
         export REQUESTS_CA_BUNDLE='{sh_ca}'\n\
         export CURL_CA_BUNDLE='{sh_ca}'\n\
         export NODE_EXTRA_CA_CERTS='{sh_ca}'\n\
         export CARGO_HTTP_CAINFO='{sh_ca}'"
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

    #[test]
    fn builds_and_escapes_terminal_env_bundle() {
        let nasty_path = "/tmp/O'Brien dir/ca.pem";
        let bundle = build_terminal_env_bundle(9090, nasty_path);
        assert_eq!(bundle.proxy_url, "http://127.0.0.1:9090");
        assert!(
            bundle
                .bash_zsh
                .contains("export ALL_PROXY='http://127.0.0.1:9090'")
        );
        assert!(bundle.bash_zsh.contains("'/tmp/O'\\''Brien dir/ca.pem'"));
        assert!(bundle.powershell.contains("O''Brien dir/ca.pem"));
        assert_eq!(bundle.bash_zsh.lines().count(), 9);
    }
}
