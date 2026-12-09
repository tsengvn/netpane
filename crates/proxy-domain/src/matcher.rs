use crate::MatchSpec;

struct ParsedUrl<'a> {
    host: &'a str,
    hostport: &'a str,
    path: &'a str,
}

fn is_valid_scheme(scheme: &str) -> bool {
    let mut bytes = scheme.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    if !first.is_ascii_alphabetic() {
        return false;
    }
    bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
}

fn is_valid_port(port: &str) -> bool {
    !port.is_empty()
        && port.bytes().all(|b| b.is_ascii_digit())
        && port.parse::<u16>().is_ok_and(|p| p > 0)
}

fn parse_hostport(hostport: &str, require_port: bool) -> Option<&str> {
    if hostport.is_empty() {
        return None;
    }

    if hostport.starts_with('[') {
        let close = hostport.find(']')?;
        let addr = &hostport[1..close];
        if addr.is_empty()
            || !addr.contains(':')
            || addr.bytes().any(|b| b <= b' ' || matches!(b, b'[' | b']'))
        {
            return None;
        }
        let remainder = &hostport[close + 1..];
        if remainder.is_empty() {
            if require_port {
                return None;
            }
        } else {
            let port = remainder.strip_prefix(':')?;
            if !is_valid_port(port) {
                return None;
            }
        }
        Some(&hostport[..=close])
    } else if let Some((h, port)) = hostport.split_once(':') {
        if h.is_empty()
            || h.bytes()
                .any(|b| b <= b' ' || matches!(b, b':' | b'[' | b']'))
            || !is_valid_port(port)
        {
            return None;
        }
        Some(h)
    } else {
        if require_port
            || hostport
                .bytes()
                .any(|b| b <= b' ' || matches!(b, b':' | b'[' | b']'))
        {
            return None;
        }
        Some(hostport)
    }
}

fn parse_url_parts(url: &str) -> Option<ParsedUrl<'_>> {
    if let Some((scheme, rest)) = url.split_once("://") {
        if !is_valid_scheme(scheme) {
            return None;
        }

        let auth_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let authority = &rest[..auth_end];
        let after_auth = &rest[auth_end..];

        let hostport = authority.rsplit_once('@').map_or(authority, |(_, hp)| hp);

        let host = parse_hostport(hostport, false)?;

        let path = if after_auth.starts_with('/') {
            let path_end = after_auth.find(['?', '#']).unwrap_or(after_auth.len());
            &after_auth[..path_end]
        } else {
            "/"
        };

        return Some(ParsedUrl {
            host,
            hostport,
            path,
        });
    }

    // RFC 9112 authority-form target for HTTP CONNECT (e.g. `api.example.com:443` or `[::1]:8443`).
    if url.is_empty()
        || url.starts_with('/')
        || url
            .bytes()
            .any(|b| b <= b' ' || matches!(b, b'/' | b'?' | b'#' | b'@'))
    {
        return None;
    }

    let host = parse_hostport(url, true)?;
    Some(ParsedUrl {
        host,
        hostport: url,
        path: "/",
    })
}

fn host_glob_includes_port(host_glob: &str) -> bool {
    if let Some(close) = host_glob.rfind(']') {
        host_glob[close + 1..].starts_with(':')
    } else {
        host_glob.contains(':')
    }
}

fn chars_match(a: char, b: char, ascii_case_insensitive: bool) -> bool {
    if ascii_case_insensitive {
        a.eq_ignore_ascii_case(&b)
    } else {
        a == b
    }
}

fn glob_match(pattern: &str, text: &str, ascii_case_insensitive: bool) -> bool {
    let mut pat = pattern.chars();
    let mut txt = text.chars();
    let mut star_pat: Option<std::str::Chars<'_>> = None;
    let mut star_txt = text.chars();

    loop {
        match (pat.clone().next(), txt.clone().next()) {
            (Some('*'), _) => {
                pat.next();
                star_pat = Some(pat.clone());
                star_txt = txt.clone();
            }
            (Some(pc), Some(tc)) if pc == '?' || chars_match(pc, tc, ascii_case_insensitive) => {
                pat.next();
                txt.next();
            }
            (None, None) => return true,
            (_, Some(_)) => {
                if let Some(sp) = star_pat.as_ref() {
                    star_txt.next();
                    txt = star_txt.clone();
                    pat = sp.clone();
                } else {
                    return false;
                }
            }
            (Some(_), None) => return false,
        }
    }
}

/// Match an ASCII case-insensitive host glob (`*`, `?`) against a host or `host:port` string
/// without allocating.
#[must_use]
pub fn matches_host_glob(glob: &str, host: &str) -> bool {
    glob_match(glob, host, true)
}

/// Extract the validated host portion from an authority-form `host:port` (or `[ipv6]:port`) target.
#[must_use]
pub fn parse_connect_authority_host(authority: &str) -> Option<&str> {
    parse_url_parts(authority).map(|p| p.host)
}

#[must_use]
pub fn matches_url(spec: &MatchSpec, url: &str) -> bool {
    if spec.host_glob.is_none() && spec.path_glob.is_none() {
        return true;
    }

    let Some(parsed) = parse_url_parts(url) else {
        return false;
    };

    if let Some(host_glob) = spec.host_glob.as_deref() {
        let candidate = if host_glob_includes_port(host_glob) {
            parsed.hostport
        } else {
            parsed.host
        };
        if !glob_match(host_glob, candidate, true) {
            return false;
        }
    }

    if let Some(path_glob) = spec.path_glob.as_deref()
        && !glob_match(path_glob, parsed.path, false)
    {
        return false;
    }

    true
}

#[must_use]
pub fn matches_request(spec: &MatchSpec, method: &str, url: &str) -> bool {
    if let Some(expected_method) = spec.method.as_deref()
        && !method.eq_ignore_ascii_case(expected_method)
    {
        return false;
    }

    matches_url(spec, url)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_case_insensitive_host_and_method_with_port_and_query_stripped() {
        let spec = MatchSpec {
            host_glob: Some("*.Example.COM".to_string()),
            path_glob: Some("/v1/*".to_string()),
            method: Some("get".to_string()),
        };

        assert!(matches_request(
            &spec,
            "GET",
            "https://API.example.com:8443/v1/users?active=1#top"
        ));
    }

    #[test]
    fn enforces_case_sensitive_path_glob() {
        let spec = MatchSpec {
            host_glob: Some("*.Example.COM".to_string()),
            path_glob: Some("/Users/*".to_string()),
            method: None,
        };

        assert!(matches_request(
            &spec,
            "GET",
            "https://api.example.com/Users/1"
        ));
        assert!(!matches_request(
            &spec,
            "GET",
            "https://api.example.com/users/1"
        ));
    }

    #[test]
    fn matches_bracketed_ipv6_host_with_and_without_explicit_port() {
        let spec_no_port = MatchSpec {
            host_glob: Some("[::1]".to_string()),
            path_glob: Some("/api/v?".to_string()),
            method: Some("POST".to_string()),
        };
        assert!(matches_request(
            &spec_no_port,
            "post",
            "http://[::1]:9090/api/v1?debug=true"
        ));
        assert!(matches_request(
            &spec_no_port,
            "POST",
            "http://[::1]/api/v2"
        ));

        let spec_with_port = MatchSpec {
            host_glob: Some("[::1]:9090".to_string()),
            path_glob: None,
            method: None,
        };
        assert!(matches_request(
            &spec_with_port,
            "GET",
            "http://[::1]:9090/health"
        ));
        assert!(!matches_request(
            &spec_with_port,
            "GET",
            "http://[::1]:8080/health"
        ));
    }

    #[test]
    fn handles_root_path_and_empty_spec() {
        let root_spec = MatchSpec {
            host_glob: Some("example.com".to_string()),
            path_glob: Some("/".to_string()),
            method: None,
        };
        assert!(matches_request(&root_spec, "GET", "https://example.com"));
        assert!(matches_request(
            &root_spec,
            "GET",
            "https://example.com?foo=bar"
        ));

        let empty_spec = MatchSpec {
            host_glob: None,
            path_glob: None,
            method: None,
        };
        assert!(matches_request(
            &empty_spec,
            "PUT",
            "https://anything.test/x"
        ));
    }

    #[test]
    fn rejects_malformed_urls_and_mismatched_methods() {
        let spec = MatchSpec {
            host_glob: Some("*".to_string()),
            path_glob: None,
            method: Some("GET".to_string()),
        };
        assert!(!matches_request(&spec, "POST", "https://example.com/"));
        assert!(!matches_request(&spec, "GET", "not-a-valid-url"));
        assert!(!matches_request(&spec, "GET", "http://[::1/bad"));
    }

    #[test]
    fn matches_ipv6_uppercase_hex_and_userinfo() {
        let spec = MatchSpec {
            host_glob: Some("[2001:db8::*]".to_string()),
            path_glob: Some("/items/*/detail".to_string()),
            method: None,
        };
        assert!(matches_request(
            &spec,
            "GET",
            "https://user:pass@[2001:DB8::1]:8443/items/42/detail?raw=1"
        ));
    }

    #[test]
    fn rejects_unbracketed_ipv6_and_invalid_ports() {
        let any_host = MatchSpec {
            host_glob: Some("*".to_string()),
            path_glob: None,
            method: None,
        };
        assert!(!matches_request(&any_host, "GET", "http://2001:db8::1/x"));
        assert!(!matches_request(&any_host, "GET", "http://example.com:0/x"));
        assert!(!matches_request(
            &any_host,
            "GET",
            "http://example.com:70000/x"
        ));
        assert!(!matches_request(&any_host, "GET", "http://[notipv6]:80/x"));
        assert!(!matches_request(
            &any_host,
            "GET",
            "http://example.com:+80/x"
        ));
    }

    #[test]
    fn matches_connect_authority_form_targets() {
        let domain_spec = MatchSpec {
            host_glob: Some("*.example.com".to_string()),
            path_glob: Some("/".to_string()),
            method: Some("CONNECT".to_string()),
        };
        assert!(matches_request(
            &domain_spec,
            "CONNECT",
            "api.example.com:443"
        ));
        assert!(!matches_request(
            &domain_spec,
            "CONNECT",
            "api.example.com:0"
        ));
        assert!(!matches_request(
            &domain_spec,
            "CONNECT",
            "api.example.com:70000"
        ));

        let ipv6_spec = MatchSpec {
            host_glob: Some("[::1]".to_string()),
            path_glob: Some("/".to_string()),
            method: Some("connect".to_string()),
        };
        assert!(matches_request(&ipv6_spec, "CONNECT", "[::1]:8443"));
        assert!(!matches_request(&ipv6_spec, "CONNECT", "[::1]:0"));
    }

    #[test]
    fn handles_wildcard_prefix_ipv6_host_glob_without_port() {
        let spec = MatchSpec {
            host_glob: Some("*[::1]".to_string()),
            path_glob: Some("/health".to_string()),
            method: None,
        };
        assert!(matches_request(&spec, "GET", "http://[::1]:9090/health"));
        assert!(spec.matches_url("http://[::1]:9090/health"));
    }
}
