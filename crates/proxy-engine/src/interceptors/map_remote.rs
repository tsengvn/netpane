use std::net::IpAddr;

/// Rewritten outbound upstream target produced by a `MapRemote` rule.
#[derive(Debug, Clone)]
pub struct MapRemoteTarget {
    pub rule_id: String,
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub path_and_query: String,
    pub preserve_original_host_header: bool,
    pub dns_spoof_ip: Option<IpAddr>,
    pub effective_upstream_url: String,
}

/// Format `host` or `host:port` (bracketing IPv6 literals, omitting default port for http/https).
#[must_use]
pub fn format_authority(host: &str, port: u16, scheme: &str) -> String {
    let is_default = (scheme == "http" && port == 80) || (scheme == "https" && port == 443);
    let stripped = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    let formatted_host = if stripped.contains(':') {
        format!("[{stripped}]")
    } else {
        stripped.to_string()
    };
    if is_default {
        formatted_host
    } else {
        format!("{formatted_host}:{port}")
    }
}

/// Build the full human-readable effective upstream URL for `FlowDetail.effective_upstream_url`.
#[must_use]
pub fn build_effective_url(scheme: &str, host: &str, port: u16, path_and_query: &str) -> String {
    let authority = format_authority(host, port, scheme);
    let pq = if path_and_query.starts_with('/') {
        path_and_query
    } else {
        "/"
    };
    format!("{scheme}://{authority}{pq}")
}

impl MapRemoteTarget {
    pub fn from_decision(
        rule_id: String,
        scheme: String,
        host: String,
        port: u16,
        path_and_query: String,
        preserve_original_host_header: bool,
        dns_spoof_ip_str: Option<String>,
    ) -> Result<Self, String> {
        let dns_spoof_ip = match dns_spoof_ip_str {
            Some(raw) => Some(
                raw.trim()
                    .parse::<IpAddr>()
                    .map_err(|_| format!("invalid dns_spoof target_ip: {raw}"))?,
            ),
            None => None,
        };
        let clean_host = host
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(&host)
            .to_string();
        let effective_upstream_url =
            build_effective_url(&scheme, &clean_host, port, &path_and_query);
        Ok(Self {
            rule_id,
            scheme,
            host: clean_host,
            port,
            path_and_query,
            preserve_original_host_header,
            dns_spoof_ip,
            effective_upstream_url,
        })
    }

    #[must_use]
    pub fn host_header_value(&self, original_authority: &str) -> String {
        if self.preserve_original_host_header {
            original_authority.to_string()
        } else {
            format_authority(&self.host, self.port, &self.scheme)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_effective_urls_and_host_headers() -> Result<(), String> {
        let target = MapRemoteTarget::from_decision(
            "r1".to_string(),
            "http".to_string(),
            "127.0.0.1".to_string(),
            8080,
            "/v1/orders?page=2".to_string(),
            false,
            None,
        )?;
        assert_eq!(
            target.effective_upstream_url,
            "http://127.0.0.1:8080/v1/orders?page=2"
        );
        assert_eq!(target.host_header_value("prod.api.test"), "127.0.0.1:8080");

        let preserved = MapRemoteTarget::from_decision(
            "r2".to_string(),
            "https".to_string(),
            "staging.internal".to_string(),
            443,
            "/v1/orders".to_string(),
            true,
            Some("::1".to_string()),
        )?;
        assert_eq!(
            preserved.effective_upstream_url,
            "https://staging.internal/v1/orders"
        );
        assert_eq!(
            preserved.host_header_value("prod.api.test"),
            "prod.api.test"
        );
        let expected_ip: IpAddr = "::1"
            .parse()
            .map_err(|e: std::net::AddrParseError| e.to_string())?;
        assert_eq!(preserved.dns_spoof_ip, Some(expected_ip));
        Ok(())
    }
}
