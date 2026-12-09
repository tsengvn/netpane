#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct UpstreamProxyConfig {
    pub host: String,
    pub port: u16,
}

impl UpstreamProxyConfig {
    /// Parse an upstream HTTP proxy endpoint such as `127.0.0.1:8888`, `[::1]:8888`,
    /// `corp.proxy.local:3128`, or `http://corp.proxy.local:3128`.
    pub fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        let without_scheme = trimmed
            .strip_prefix("http://")
            .or_else(|| trimmed.strip_prefix("HTTP://"))
            .or_else(|| trimmed.strip_prefix("https://"))
            .or_else(|| trimmed.strip_prefix("HTTPS://"))
            .unwrap_or(trimmed)
            .trim_end_matches('/');

        if without_scheme.is_empty() {
            return Err("upstream proxy endpoint must not be empty".to_string());
        }

        // Strip optional userinfo if ever supplied (not supported in auth-less chaining).
        let authority = without_scheme
            .rsplit_once('@')
            .map_or(without_scheme, |(_, hp)| hp);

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
            host: host.to_string(),
            port,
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
            UpstreamProxyConfig {
                host: "127.0.0.1".to_string(),
                port: 8888,
            }
        );
        assert_eq!(
            UpstreamProxyConfig::parse("http://proxy.corp.local:3128/")?,
            UpstreamProxyConfig {
                host: "proxy.corp.local".to_string(),
                port: 3128,
            }
        );
        assert_eq!(
            UpstreamProxyConfig::parse("[::1]:8080")?,
            UpstreamProxyConfig {
                host: "::1".to_string(),
                port: 8080,
            }
        );
        assert_eq!(
            UpstreamProxyConfig {
                host: "::1".to_string(),
                port: 8080,
            }
            .authority(),
            "[::1]:8080"
        );

        assert!(UpstreamProxyConfig::parse("").is_err());
        assert!(UpstreamProxyConfig::parse("proxy.local").is_err());
        assert!(UpstreamProxyConfig::parse("proxy.local:0").is_err());
        assert!(UpstreamProxyConfig::parse(":8080").is_err());
        assert!(UpstreamProxyConfig::parse("::1:8080").is_err());
        Ok(())
    }
}
