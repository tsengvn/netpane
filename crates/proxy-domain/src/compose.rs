fn default_true() -> bool {
    true
}

fn default_timeout_30000() -> u64 {
    30_000
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ComposeKeyValue {
    pub key: String,
    pub value: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ComposeCookiePair {
    pub name: String,
    pub value: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ComposeRequestSpec {
    #[serde(default)]
    pub parent_flow_id: Option<u64>,
    #[serde(default)]
    pub source: Option<String>,
    pub method: String,
    pub url: String,
    #[serde(default)]
    pub headers: Vec<ComposeKeyValue>,
    #[serde(default)]
    pub cookies: Vec<ComposeCookiePair>,
    #[serde(default)]
    pub body_text: Option<String>,
    #[serde(default)]
    pub body_base64: Option<String>,
    #[serde(default = "default_true")]
    pub apply_traffic_rules: bool,
    #[serde(default)]
    pub follow_redirects: bool,
    #[serde(default = "default_timeout_30000")]
    pub timeout_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SetCookieEntry {
    pub name: String,
    pub value: String,
    pub raw: String,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ComposeResponseResult {
    pub recorded_flow_id: u64,
    pub status_code: u16,
    pub reason_phrase: String,
    pub http_version: String,
    pub duration_ms: u64,
    pub effective_url: String,
    #[serde(default)]
    pub matched_rule_id: Option<String>,
    #[serde(default)]
    pub matched_rule_action: Option<String>,
    pub response_headers: Vec<(String, String)>,
    pub set_cookies: Vec<SetCookieEntry>,
    pub body_bytes_len: u64,
    pub body_decoded_utf8: Option<String>,
    pub body_base64: Option<String>,
    pub body_truncated: bool,
}

/// Parse one or more raw HTTP `Cookie` header values into ordered `ComposeCookiePair` items.
#[must_use]
pub fn parse_cookie_header(raw_cookie_headers: &[String]) -> Vec<ComposeCookiePair> {
    let mut out = Vec::new();
    for raw in raw_cookie_headers {
        for token in raw.split(';') {
            let trimmed = token.trim_ascii();
            if trimmed.is_empty() {
                continue;
            }
            let (name, value) = match trimmed.split_once('=') {
                Some((n, v)) => (n.trim_ascii(), v.trim_ascii()),
                None => (trimmed, ""),
            };
            if name.is_empty() {
                continue;
            }
            out.push(ComposeCookiePair {
                name: name.to_string(),
                value: value.to_string(),
                enabled: true,
            });
        }
    }
    out
}

/// Parse all `Set-Cookie` headers from a response header list into structured `SetCookieEntry` items.
#[must_use]
pub fn parse_set_cookie_headers(response_headers: &[(String, String)]) -> Vec<SetCookieEntry> {
    let mut out = Vec::new();
    for (header_name, full_val) in response_headers {
        if !header_name.eq_ignore_ascii_case("set-cookie") {
            continue;
        }
        let first_segment = full_val.split(';').next().unwrap_or("").trim_ascii();
        if first_segment.is_empty() {
            continue;
        }
        let (name, value) = match first_segment.split_once('=') {
            Some((n, v)) => (n.trim_ascii(), v.trim_ascii()),
            None => (first_segment, ""),
        };
        if name.is_empty() {
            continue;
        }
        out.push(SetCookieEntry {
            name: name.to_string(),
            value: value.to_string(),
            raw: full_val.clone(),
        });
    }
    out
}

fn is_auto_managed_compose_header(name: &str) -> bool {
    name.starts_with(':')
        || name.eq_ignore_ascii_case("host")
        || name.eq_ignore_ascii_case("content-length")
        || name.eq_ignore_ascii_case("transfer-encoding")
        || name.eq_ignore_ascii_case("connection")
        || name.eq_ignore_ascii_case("keep-alive")
        || name.eq_ignore_ascii_case("proxy-connection")
        || name.eq_ignore_ascii_case("upgrade")
}

/// Build the effective outbound header list for a composed request, filtering disabled,
/// pseudo, and hop-by-hop/framing headers, and merging structured `cookies` when provided.
#[must_use]
pub fn build_effective_compose_headers(
    headers: &[ComposeKeyValue],
    cookies: &[ComposeCookiePair],
) -> Vec<(String, String)> {
    let has_structured_cookies = !cookies.is_empty();
    let mut effective = Vec::with_capacity(headers.len() + 1);

    for h in headers {
        if !h.enabled {
            continue;
        }
        let key = h.key.trim();
        if key.is_empty() || is_auto_managed_compose_header(key) {
            continue;
        }
        if has_structured_cookies && key.eq_ignore_ascii_case("cookie") {
            continue;
        }
        effective.push((key.to_string(), h.value.clone()));
    }

    if has_structured_cookies {
        let mut pairs = Vec::new();
        for c in cookies {
            if !c.enabled {
                continue;
            }
            let name = c.name.trim();
            if name.is_empty() {
                continue;
            }
            pairs.push(format!("{name}={}", c.value));
        }
        if !pairs.is_empty() {
            effective.push(("Cookie".to_string(), pairs.join("; ")));
        }
    }

    effective
}

/// Replace the query string on an `http://` or `https://` URL from structured key/value params.
pub fn sync_url_query_params(base_url: &str, params: &[ComposeKeyValue]) -> Result<String, String> {
    let trimmed = base_url.trim();
    let (scheme, rest) = trimmed
        .split_once("://")
        .ok_or_else(|| format!("URL must start with http:// or https://: {base_url}"))?;
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return Err(format!(
            "unsupported URL scheme '{scheme}': expected http or https"
        ));
    }

    let (without_fragment, fragment) = match rest.split_once('#') {
        Some((before, frag)) => (before, Some(frag)),
        None => (rest, None),
    };
    let (before_query, _existing_query) = match without_fragment.split_once('?') {
        Some((before, q)) => (before, Some(q)),
        None => (without_fragment, None),
    };

    let authority_end = before_query.find('/').unwrap_or(before_query.len());
    let authority = &before_query[..authority_end];
    if authority.is_empty() {
        return Err(format!("URL is missing host authority: {base_url}"));
    }

    let query_parts: Vec<String> = params
        .iter()
        .filter(|p| p.enabled && !p.key.is_empty())
        .map(|p| format!("{}={}", p.key, p.value))
        .collect();

    let mut out = format!("{scheme}://{before_query}");
    if !query_parts.is_empty() {
        out.push('?');
        out.push_str(&query_parts.join("&"));
    }
    if let Some(frag) = fragment {
        out.push('#');
        out.push_str(frag);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_cookie_headers_preserving_order_and_embedded_equals() {
        let cookies = parse_cookie_header(&[
            "a=1; b=hello=world; flag; ; =ignored".to_string(),
            "  theme = dark ".to_string(),
        ]);
        assert_eq!(
            cookies,
            vec![
                ComposeCookiePair {
                    name: "a".to_string(),
                    value: "1".to_string(),
                    enabled: true,
                },
                ComposeCookiePair {
                    name: "b".to_string(),
                    value: "hello=world".to_string(),
                    enabled: true,
                },
                ComposeCookiePair {
                    name: "flag".to_string(),
                    value: String::new(),
                    enabled: true,
                },
                ComposeCookiePair {
                    name: "theme".to_string(),
                    value: "dark".to_string(),
                    enabled: true,
                },
            ]
        );
    }

    #[test]
    fn parses_set_cookie_headers_case_insensitively() {
        let headers = vec![
            ("Content-Type".to_string(), "application/json".to_string()),
            (
                "Set-Cookie".to_string(),
                "sid=xyz=1; HttpOnly; Path=/; Secure".to_string(),
            ),
            ("set-cookie".to_string(), "prefs=compact".to_string()),
            ("SET-COOKIE".to_string(), "bare_flag; HttpOnly".to_string()),
            ("set-cookie".to_string(), "=empty-name; Path=/".to_string()),
        ];
        assert_eq!(
            parse_set_cookie_headers(&headers),
            vec![
                SetCookieEntry {
                    name: "sid".to_string(),
                    value: "xyz=1".to_string(),
                    raw: "sid=xyz=1; HttpOnly; Path=/; Secure".to_string(),
                },
                SetCookieEntry {
                    name: "prefs".to_string(),
                    value: "compact".to_string(),
                    raw: "prefs=compact".to_string(),
                },
                SetCookieEntry {
                    name: "bare_flag".to_string(),
                    value: String::new(),
                    raw: "bare_flag; HttpOnly".to_string(),
                },
            ]
        );
    }

    #[test]
    fn builds_effective_headers_with_cookie_merge_rules() {
        let headers = vec![
            ComposeKeyValue {
                key: ":authority".to_string(),
                value: "api.test".to_string(),
                enabled: true,
            },
            ComposeKeyValue {
                key: "Host".to_string(),
                value: "api.test".to_string(),
                enabled: true,
            },
            ComposeKeyValue {
                key: "Content-Length".to_string(),
                value: "42".to_string(),
                enabled: true,
            },
            ComposeKeyValue {
                key: "Connection".to_string(),
                value: "keep-alive".to_string(),
                enabled: true,
            },
            ComposeKeyValue {
                key: "Cookie".to_string(),
                value: "old=1".to_string(),
                enabled: true,
            },
            ComposeKeyValue {
                key: "X-Test".to_string(),
                value: "ok".to_string(),
                enabled: true,
            },
            ComposeKeyValue {
                key: "X-Disabled".to_string(),
                value: "no".to_string(),
                enabled: false,
            },
        ];

        // Structured cookies override raw Cookie header
        let with_cookies = build_effective_compose_headers(
            &headers,
            &[
                ComposeCookiePair {
                    name: "sid".to_string(),
                    value: "new".to_string(),
                    enabled: true,
                },
                ComposeCookiePair {
                    name: "off".to_string(),
                    value: "0".to_string(),
                    enabled: false,
                },
            ],
        );
        assert_eq!(
            with_cookies,
            vec![
                ("X-Test".to_string(), "ok".to_string()),
                ("Cookie".to_string(), "sid=new".to_string()),
            ]
        );

        // Non-empty cookies list with ALL disabled removes Cookie completely
        let all_disabled = build_effective_compose_headers(
            &headers,
            &[ComposeCookiePair {
                name: "off".to_string(),
                value: "0".to_string(),
                enabled: false,
            }],
        );
        assert_eq!(all_disabled, vec![("X-Test".to_string(), "ok".to_string())]);

        // Empty cookies list preserves enabled Cookie headers verbatim
        let preserve_raw = build_effective_compose_headers(&headers, &[]);
        assert_eq!(
            preserve_raw,
            vec![
                ("Cookie".to_string(), "old=1".to_string()),
                ("X-Test".to_string(), "ok".to_string()),
            ]
        );
    }

    #[test]
    fn syncs_url_query_params_and_validates_scheme() -> Result<(), String> {
        let params = vec![
            ComposeKeyValue {
                key: "page".to_string(),
                value: "2".to_string(),
                enabled: true,
            },
            ComposeKeyValue {
                key: "skip".to_string(),
                value: "x".to_string(),
                enabled: false,
            },
            ComposeKeyValue {
                key: "empty".to_string(),
                value: String::new(),
                enabled: true,
            },
        ];
        assert_eq!(
            sync_url_query_params("https://api.test/v1/items?old=1", &params)?,
            "https://api.test/v1/items?page=2&empty="
        );
        assert_eq!(
            sync_url_query_params("https://api.test/v1/items?old=1#frag", &params)?,
            "https://api.test/v1/items?page=2&empty=#frag"
        );
        assert_eq!(
            sync_url_query_params("http://api.test/v1/items?old=1", &[])?,
            "http://api.test/v1/items"
        );
        assert!(sync_url_query_params("ftp://api.test/v1", &[]).is_err());
        assert!(sync_url_query_params("https://", &[]).is_err());
        Ok(())
    }
}
