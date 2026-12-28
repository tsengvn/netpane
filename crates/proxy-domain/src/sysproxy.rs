use std::fmt;
use std::hash::{Hash, Hasher};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;

#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum UpstreamScheme {
    #[default]
    Http,
    Https,
    Socks5,
    Socks5h,
}

impl UpstreamScheme {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Https => "https",
            Self::Socks5 => "socks5",
            Self::Socks5h => "socks5h",
        }
    }

    #[must_use]
    pub const fn is_socks(self) -> bool {
        matches!(self, Self::Socks5 | Self::Socks5h)
    }

    #[must_use]
    pub const fn is_remote_dns(self) -> bool {
        matches!(self, Self::Socks5h)
    }

    #[must_use]
    pub const fn default_port(self) -> u16 {
        match self {
            Self::Http => 8080,
            Self::Https => 443,
            Self::Socks5 | Self::Socks5h => 1080,
        }
    }
}

#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct UpstreamProxyConfig {
    #[serde(default)]
    pub scheme: UpstreamScheme,
    pub host: String,
    pub port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// Credentials are accepted via DTO/deserialization in memory only and NEVER serialized
    /// into journals, status JSON, or logs.
    #[serde(default, skip_serializing)]
    pub password: Option<String>,
}

impl fmt::Debug for UpstreamProxyConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UpstreamProxyConfig")
            .field("scheme", &self.scheme)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

fn percent_decode_str(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

impl UpstreamProxyConfig {
    /// Convenience constructor for an unauthenticated HTTP upstream proxy.
    #[must_use]
    pub fn new_http(host: impl Into<String>, port: u16) -> Self {
        Self {
            scheme: UpstreamScheme::Http,
            host: host.into(),
            port,
            username: None,
            password: None,
        }
    }

    /// Parse an upstream proxy endpoint or URI such as:
    /// - `127.0.0.1:8888`
    /// - `[::1]:8888`
    /// - `http://corp.proxy.local:3128`
    /// - `https://user:pass@proxy.example.com:8443#US`
    /// - `socks5://user:pass@198.51.100.12:1080#SG-Fast`
    /// - `socks5h://user:pass@198.51.100.12:1080#SG-RemoteDNS`
    pub fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err("upstream proxy endpoint must not be empty".to_string());
        }

        // Strip optional `#label` fragment.
        let without_fragment = trimmed
            .split_once('#')
            .map_or(trimmed, |(before, _)| before);

        let (scheme, after_scheme) =
            if let Some((raw_scheme, rest)) = without_fragment.split_once("://") {
                let s = match raw_scheme.to_ascii_lowercase().as_str() {
                    "http" => UpstreamScheme::Http,
                    "https" => UpstreamScheme::Https,
                    "socks5" => UpstreamScheme::Socks5,
                    "socks5h" => UpstreamScheme::Socks5h,
                    other => return Err(format!("unsupported upstream proxy scheme: '{other}'")),
                };
                (s, rest)
            } else {
                (UpstreamScheme::Http, without_fragment)
            };

        let cleaned = after_scheme
            .split_once('/')
            .map_or(after_scheme, |(before, _)| before)
            .split_once('?')
            .map_or(after_scheme.trim_end_matches('/'), |(before, _)| before);
        let cleaned = cleaned
            .split_once('/')
            .map_or(cleaned, |(before, _)| before);

        if cleaned.is_empty() {
            return Err("upstream proxy endpoint must not be empty".to_string());
        }

        let (username, password, authority) = if let Some((userinfo, hp)) = cleaned.rsplit_once('@')
        {
            if let Some((u, p)) = userinfo.split_once(':') {
                let decoded_u = percent_decode_str(u);
                let decoded_p = percent_decode_str(p);
                (
                    (!decoded_u.is_empty()).then_some(decoded_u),
                    (!decoded_p.is_empty()).then_some(decoded_p),
                    hp,
                )
            } else {
                let decoded_u = percent_decode_str(userinfo);
                ((!decoded_u.is_empty()).then_some(decoded_u), None, hp)
            }
        } else {
            (None, None, cleaned)
        };

        let (host, port_str) = if let Some(rest) = authority.strip_prefix('[') {
            let (h, after) = rest
                .split_once(']')
                .ok_or_else(|| format!("invalid IPv6 upstream proxy endpoint: '{raw}'"))?;
            let p = after
                .strip_prefix(':')
                .ok_or_else(|| format!("upstream proxy endpoint missing port: '{raw}'"))?;
            (h, p)
        } else {
            let (h, p) = authority
                .rsplit_once(':')
                .ok_or_else(|| format!("upstream proxy endpoint missing port: '{raw}'"))?;
            if h.contains(':') {
                return Err(format!(
                    "IPv6 upstream proxy host must be bracketed: '{raw}'"
                ));
            }
            (h, p)
        };

        let host = host.trim();
        if host.is_empty()
            || host
                .bytes()
                .any(|b| b <= b' ' || matches!(b, b'/' | b'?' | b'#'))
        {
            return Err(format!("invalid upstream proxy host: '{raw}'"));
        }

        let port = port_str
            .trim()
            .parse::<u16>()
            .ok()
            .filter(|&p| p > 0)
            .ok_or_else(|| format!("invalid upstream proxy port in '{raw}'"))?;

        Ok(Self {
            scheme,
            host: host.to_string(),
            port,
            username,
            password,
        })
    }

    #[must_use]
    pub fn authority(&self) -> String {
        if self.host.contains(':') && !self.host.starts_with('[') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    #[must_use]
    pub fn display_uri_redacted(&self) -> String {
        let auth = if let Some(user) = self.username.as_deref().filter(|u| !u.is_empty()) {
            if self.password.is_some() {
                format!("{user}:••••••••@")
            } else {
                format!("{user}@")
            }
        } else {
            String::new()
        };
        format!("{}://{auth}{}", self.scheme.as_str(), self.authority())
    }

    #[must_use]
    pub fn proxy_auth_basic_header(&self) -> Option<String> {
        let user = self.username.as_deref().unwrap_or("");
        let pass = self.password.as_deref().unwrap_or("");
        if user.is_empty() && pass.is_empty() {
            return None;
        }
        let creds = format!("{user}:{pass}");
        Some(format!(
            "Basic {}",
            BASE64_STANDARD.encode(creds.as_bytes())
        ))
    }

    /// Deterministic non-cryptographic hash of credentials for connection-pool isolation.
    #[must_use]
    pub fn credential_hash(&self) -> u64 {
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        self.username.hash(&mut hasher);
        self.password.hash(&mut hasher);
        hasher.finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SystemProxyStatus {
    pub enabled: bool,
    pub listen_endpoint: String,
    pub chained_upstream: Option<UpstreamProxyConfig>,
    pub watchdog_active: bool,
    pub backend_kind: String,
    pub detail: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_and_rejects_invalid_upstream_proxy_configs() -> Result<(), String> {
        assert_eq!(
            UpstreamProxyConfig::parse("127.0.0.1:8888")?,
            UpstreamProxyConfig::new_http("127.0.0.1", 8888)
        );
        assert_eq!(
            UpstreamProxyConfig::parse("http://proxy.corp.local:3128/")?,
            UpstreamProxyConfig::new_http("proxy.corp.local", 3128)
        );
        assert_eq!(
            UpstreamProxyConfig::parse("[::1]:8080")?,
            UpstreamProxyConfig::new_http("::1", 8080)
        );
        assert_eq!(
            UpstreamProxyConfig::new_http("::1", 8080).authority(),
            "[::1]:8080"
        );

        let socks =
            UpstreamProxyConfig::parse("socks5h://alice:s%40cret@198.51.100.12:1080#SG-Fast")?;
        assert_eq!(socks.scheme, UpstreamScheme::Socks5h);
        assert_eq!(socks.host, "198.51.100.12");
        assert_eq!(socks.port, 1080);
        assert_eq!(socks.username.as_deref(), Some("alice"));
        assert_eq!(socks.password.as_deref(), Some("s@cret"));

        // Redaction guarantees
        let dbg = format!("{socks:?}");
        assert!(!dbg.contains("s@cret"));
        assert!(dbg.contains("<redacted>"));
        let json = serde_json::to_string(&socks).map_err(|e| e.to_string())?;
        assert!(!json.contains("s@cret"));
        assert!(!json.contains("password"));

        assert!(UpstreamProxyConfig::parse("").is_err());
        assert!(UpstreamProxyConfig::parse("proxy.local").is_err());
        assert!(UpstreamProxyConfig::parse("proxy.local:0").is_err());
        assert!(UpstreamProxyConfig::parse(":8080").is_err());
        assert!(UpstreamProxyConfig::parse("::1:8080").is_err());
        assert!(UpstreamProxyConfig::parse("ftp://proxy.local:21").is_err());
        Ok(())
    }
}
