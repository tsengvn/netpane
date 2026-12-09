use std::net::IpAddr;

use crate::interceptors::map_remote::format_authority;

/// Parse a `DnsSpoof` target IP literal (`IPv4` or `IPv6`).
pub fn parse_spoof_ip(raw: &str) -> Result<IpAddr, String> {
    raw.trim()
        .parse::<IpAddr>()
        .map_err(|_| format!("invalid dns_spoof target_ip: {raw}"))
}

/// Return `true` when TCP should connect directly to `ip` (bypassing any corporate upstream
/// proxy) — always true when no upstream proxy is configured, and also true for loopback
/// spoof targets like `127.0.0.1`, `::1`, or IPv4-mapped `::ffff:127.0.0.1`.
#[must_use]
pub fn should_dial_direct(ip: IpAddr, has_upstream_proxy: bool) -> bool {
    let canonical = ip.to_canonical();
    !has_upstream_proxy || canonical.is_loopback() || canonical.is_unspecified()
}

/// Format an effective upstream URL reflecting the spoofed target IP and original path.
#[must_use]
pub fn format_spoof_upstream_url(
    scheme: &str,
    ip: IpAddr,
    port: u16,
    path_and_query: &str,
) -> String {
    let ip_str = ip.to_string();
    let authority = format_authority(&ip_str, port, scheme);
    if path_and_query.is_empty() {
        format!("{scheme}://{authority}")
    } else {
        let pq = if path_and_query.starts_with('/') {
            path_and_query
        } else {
            "/"
        };
        format!("{scheme}://{authority}{pq}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ipv4_and_ipv6_and_formats_urls() -> Result<(), String> {
        let v4 = parse_spoof_ip("127.0.0.1")?;
        assert!(should_dial_direct(v4, true));
        assert_eq!(
            format_spoof_upstream_url("https", v4, 8443, "/whoami"),
            "https://127.0.0.1:8443/whoami"
        );

        let v6 = parse_spoof_ip("::1")?;
        assert!(should_dial_direct(v6, true));
        assert_eq!(
            format_spoof_upstream_url("http", v6, 80, "/ping"),
            "http://[::1]/ping"
        );

        let v4_mapped_loopback = parse_spoof_ip("::ffff:127.0.0.1")?;
        assert!(should_dial_direct(v4_mapped_loopback, true));
        let v4_mapped_unspec = parse_spoof_ip("::ffff:0.0.0.0")?;
        assert!(should_dial_direct(v4_mapped_unspec, true));

        let public = parse_spoof_ip("203.0.113.10")?;
        assert!(should_dial_direct(public, false));
        assert!(!should_dial_direct(public, true));

        assert!(parse_spoof_ip("bad-ip").is_err());
        Ok(())
    }
}
