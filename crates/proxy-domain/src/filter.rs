use regex::{Regex, RegexBuilder};

use crate::flow::{FlowKind, FlowRowSummary};
use crate::matcher::matches_host_glob;

const REGEX_SIZE_LIMIT_BYTES: usize = 1 << 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StatusGroup {
    S1xx,
    S2xx,
    S3xx,
    S4xx,
    S5xx,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContentCategory {
    Json,
    Xml,
    Html,
    Js,
    Css,
    Form,
    Media,
    Grpc,
    Other,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct FlowFilterQuery {
    #[serde(default)]
    pub search: Option<String>,
    #[serde(default)]
    pub use_regex: bool,
    #[serde(default)]
    pub search_headers: bool,
    #[serde(default)]
    pub search_bodies: bool,
    #[serde(default)]
    pub methods: Vec<String>,
    #[serde(default)]
    pub status_groups: Vec<StatusGroup>,
    #[serde(default)]
    pub content_categories: Vec<ContentCategory>,
    #[serde(default)]
    pub host_glob: Option<String>,
    #[serde(default)]
    pub client_ip: Option<String>,
    #[serde(default)]
    pub pinned_only: bool,
    #[serde(default)]
    pub mitm_only: bool,
    #[serde(default)]
    pub limit: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct FlowQueryResponse {
    pub flows: Vec<FlowRowSummary>,
    pub total_matched: usize,
    pub total_store: usize,
}

#[inline]
fn starts_with_ignore_ascii_case(haystack: &str, prefix_ascii: &str) -> bool {
    haystack
        .as_bytes()
        .get(..prefix_ascii.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix_ascii.as_bytes()))
}

/// Classify a `Content-Type` header value into a `ContentCategory` (ASCII case-insensitive on the
/// primary MIME type before `;`) with zero heap allocations.
#[must_use]
pub fn classify_content_category(content_type: Option<&str>) -> ContentCategory {
    let Some(raw) = content_type else {
        return ContentCategory::Other;
    };
    let primary = raw.split(';').next().unwrap_or("").trim();
    if primary.is_empty() {
        return ContentCategory::Other;
    }

    if starts_with_ignore_ascii_case(primary, "application/grpc") {
        return ContentCategory::Grpc;
    }
    if starts_with_ignore_ascii_case(primary, "image/")
        || starts_with_ignore_ascii_case(primary, "video/")
        || starts_with_ignore_ascii_case(primary, "audio/")
        || starts_with_ignore_ascii_case(primary, "font/")
    {
        return ContentCategory::Media;
    }
    if primary.eq_ignore_ascii_case("text/html")
        || primary.eq_ignore_ascii_case("application/xhtml+xml")
    {
        return ContentCategory::Html;
    }
    if contains_ignore_ascii_case(primary, "json") {
        return ContentCategory::Json;
    }
    if contains_ignore_ascii_case(primary, "xml") {
        return ContentCategory::Xml;
    }
    if contains_ignore_ascii_case(primary, "javascript")
        || contains_ignore_ascii_case(primary, "ecmascript")
        || primary.eq_ignore_ascii_case("application/x-javascript")
    {
        return ContentCategory::Js;
    }
    if primary.eq_ignore_ascii_case("text/css") {
        return ContentCategory::Css;
    }
    if primary.eq_ignore_ascii_case("application/x-www-form-urlencoded")
        || starts_with_ignore_ascii_case(primary, "multipart/form-data")
    {
        return ContentCategory::Form;
    }

    ContentCategory::Other
}

/// Check whether an optional HTTP status code belongs to a `StatusGroup`.
#[must_use]
pub fn matches_status_group(status_code: Option<u16>, group: StatusGroup) -> bool {
    let Some(code) = status_code else {
        return false;
    };
    match group {
        StatusGroup::S1xx => (100..=199).contains(&code),
        StatusGroup::S2xx => (200..=299).contains(&code),
        StatusGroup::S3xx => (300..=399).contains(&code),
        StatusGroup::S4xx => (400..=499).contains(&code),
        StatusGroup::S5xx => (500..=599).contains(&code),
    }
}

/// Compile a case-insensitive user search regex with a 1 MiB compiled size limit (ReDoS-safe).
pub fn compile_search_regex(pattern: &str) -> Result<Regex, String> {
    RegexBuilder::new(pattern)
        .case_insensitive(true)
        .size_limit(REGEX_SIZE_LIMIT_BYTES)
        .build()
        .map_err(|err| format!("invalid search regex: {err}"))
}

/// Extract the IP address portion from `client_addr` (e.g. `"127.0.0.1:50123"` -> `"127.0.0.1"`,
/// `"[::1]:50123"` -> `"::1"`).
#[must_use]
pub fn extract_client_ip(client_addr: &str) -> &str {
    let trimmed = client_addr.trim();
    if let Some(rest) = trimmed.strip_prefix('[')
        && let Some((ip, _)) = rest.split_once(']')
    {
        return ip;
    }
    if let Some((ip, port)) = trimmed.rsplit_once(':')
        && !ip.contains(':')
        && !port.is_empty()
        && port.bytes().all(|b| b.is_ascii_digit())
    {
        return ip;
    }
    trimmed
}

/// Check whether `client_addr` matches a normalized `client_ip` filter (handles optional brackets).
#[must_use]
pub fn matches_client_ip(client_addr: &str, filter_ip: &str) -> bool {
    let expected = filter_ip
        .trim()
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or_else(|| filter_ip.trim());
    if expected.is_empty() {
        return true;
    }
    extract_client_ip(client_addr).eq_ignore_ascii_case(expected)
}

/// Format a flow's canonical display URL for search matching.
#[must_use]
pub fn format_flow_display_url(
    kind: FlowKind,
    scheme: &str,
    host: &str,
    port: u16,
    path: &str,
) -> String {
    let host_formatted = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    let is_default_port = (scheme.eq_ignore_ascii_case("http") && port == 80)
        || (scheme.eq_ignore_ascii_case("https") && port == 443)
        || (scheme.eq_ignore_ascii_case("ws") && port == 80)
        || (scheme.eq_ignore_ascii_case("wss") && port == 443);
    let authority = if kind == FlowKind::ConnectTunnel || !is_default_port {
        format!("{host_formatted}:{port}")
    } else {
        host_formatted
    };
    format!("{scheme}://{authority}{path}")
}

/// Check whether a host (and optional port/SNI) matches a `host_glob` pattern.
#[must_use]
pub fn matches_flow_host_glob(glob: &str, host: &str, port: u16, sni: Option<&str>) -> bool {
    let trimmed = glob.trim();
    if trimmed.is_empty() {
        return true;
    }
    let includes_port = if let Some(close) = trimmed.rfind(']') {
        trimmed[close + 1..].starts_with(':')
    } else {
        trimmed.contains(':')
    };
    if includes_port {
        let host_fmt = if host.contains(':') && !host.starts_with('[') {
            format!("[{host}]:{port}")
        } else {
            format!("{host}:{port}")
        };
        if matches_host_glob(trimmed, &host_fmt) {
            return true;
        }
        if let Some(sni_host) = sni {
            let sni_fmt = format!("{sni_host}:{port}");
            if matches_host_glob(trimmed, &sni_fmt) {
                return true;
            }
        }
        return false;
    }

    if matches_host_glob(trimmed, host) {
        return true;
    }
    if let Some(sni_host) = sni
        && matches_host_glob(trimmed, sni_host)
    {
        return true;
    }
    false
}

/// Zero-allocation ASCII case-insensitive substring check.
#[must_use]
pub fn contains_ignore_ascii_case(haystack: &str, needle_ascii: &str) -> bool {
    let needle_bytes = needle_ascii.as_bytes();
    if needle_bytes.is_empty() {
        return true;
    }
    let hay_bytes = haystack.as_bytes();
    if needle_bytes.len() > hay_bytes.len() {
        return false;
    }
    let first_lower = needle_bytes[0].to_ascii_lowercase();
    let first_upper = needle_bytes[0].to_ascii_uppercase();
    let rest = &needle_bytes[1..];
    let limit = hay_bytes.len() - needle_bytes.len();
    for i in 0..=limit {
        let b = hay_bytes[i];
        if (b == first_lower || b == first_upper)
            && hay_bytes[i + 1..i + needle_bytes.len()].eq_ignore_ascii_case(rest)
        {
            return true;
        }
    }
    false
}

struct StackUrlBuf {
    buf: [u8; 512],
    len: usize,
    overflowed: bool,
}

impl StackUrlBuf {
    const fn new() -> Self {
        Self {
            buf: [0u8; 512],
            len: 0,
            overflowed: false,
        }
    }

    fn push_str(&mut self, s: &str) {
        if self.overflowed {
            return;
        }
        let bytes = s.as_bytes();
        let next_len = self.len.saturating_add(bytes.len());
        if next_len > self.buf.len() {
            self.overflowed = true;
            return;
        }
        self.buf[self.len..next_len].copy_from_slice(bytes);
        self.len = next_len;
    }

    fn as_str(&self) -> Option<&str> {
        if self.overflowed {
            return None;
        }
        std::str::from_utf8(&self.buf[..self.len]).ok()
    }
}

/// Format a `u16` HTTP status code into a stack buffer without heap allocation.
fn format_u16_stack(mut val: u16, buf: &mut [u8; 5]) -> &str {
    let mut pos = 5;
    loop {
        pos -= 1;
        buf[pos] = b'0' + (val % 10) as u8;
        val /= 10;
        if val == 0 {
            break;
        }
    }
    std::str::from_utf8(&buf[pos..]).unwrap_or("")
}

/// Compiled text or regex search matcher for fast repeated matching across many flows.
#[derive(Debug, Clone)]
pub enum CompiledSearch {
    None,
    AsciiSubstring(String),
    UnicodeSubstring(String),
    Regex(Regex),
}

impl CompiledSearch {
    pub fn compile(search: Option<&str>, use_regex: bool) -> Result<Self, String> {
        let Some(raw) = search else {
            return Ok(Self::None);
        };
        if raw.trim().is_empty() {
            return Ok(Self::None);
        }
        if use_regex {
            Ok(Self::Regex(compile_search_regex(raw)?))
        } else if raw.is_ascii() {
            Ok(Self::AsciiSubstring(raw.to_string()))
        } else {
            Ok(Self::UnicodeSubstring(raw.to_lowercase()))
        }
    }

    #[must_use]
    pub fn is_active(&self) -> bool {
        !matches!(self, Self::None)
    }

    #[must_use]
    pub fn is_match(&self, text: &str) -> bool {
        match self {
            Self::None => true,
            Self::AsciiSubstring(needle) => contains_ignore_ascii_case(text, needle),
            Self::UnicodeSubstring(needle) => text.to_lowercase().contains(needle),
            Self::Regex(re) => re.is_match(text),
        }
    }
}

/// Match compiled text/regex search against all summary-level metadata fields of a flow, checking
/// zero-allocation fields first before falling back to the formatted display URL.
#[allow(clippy::too_many_arguments)]
#[must_use]
pub fn matches_flow_summary_text(
    search: &CompiledSearch,
    kind: FlowKind,
    scheme: &str,
    host: &str,
    port: u16,
    path: &str,
    method: &str,
    status_code: Option<u16>,
    content_type: Option<&str>,
    sni: Option<&str>,
    error: Option<&str>,
    http_version: Option<&str>,
    passthrough_reason: Option<&str>,
) -> bool {
    if !search.is_active() {
        return true;
    }
    if search.is_match(host)
        || search.is_match(path)
        || search.is_match(method)
        || sni.is_some_and(|s| search.is_match(s))
        || error.is_some_and(|e| search.is_match(e))
        || content_type.is_some_and(|ct| search.is_match(ct))
        || http_version.is_some_and(|v| search.is_match(v))
        || passthrough_reason.is_some_and(|r| search.is_match(r))
    {
        return true;
    }
    if let Some(code) = status_code {
        let mut digits = [0u8; 5];
        if search.is_match(format_u16_stack(code, &mut digits)) {
            return true;
        }
    }
    let is_default_port = (scheme.eq_ignore_ascii_case("http") && port == 80)
        || (scheme.eq_ignore_ascii_case("https") && port == 443)
        || (scheme.eq_ignore_ascii_case("ws") && port == 80)
        || (scheme.eq_ignore_ascii_case("wss") && port == 443);
    let include_port = kind == FlowKind::ConnectTunnel || !is_default_port;

    if let CompiledSearch::AsciiSubstring(needle) = search {
        if contains_ignore_ascii_case(scheme, needle) {
            return true;
        }
        let spans_url_delimiter = needle
            .bytes()
            .any(|b| matches!(b, b':' | b'/' | b'[' | b']'));
        let could_match_port = include_port && needle.bytes().any(|b| b.is_ascii_digit());
        if !spans_url_delimiter && !could_match_port {
            return false;
        }
    }

    let bracket_host = host.contains(':') && !host.starts_with('[');

    let mut stack_url = StackUrlBuf::new();
    stack_url.push_str(scheme);
    stack_url.push_str("://");
    if bracket_host {
        stack_url.push_str("[");
        stack_url.push_str(host);
        stack_url.push_str("]");
    } else {
        stack_url.push_str(host);
    }
    if include_port {
        let mut port_buf = [0u8; 5];
        stack_url.push_str(":");
        stack_url.push_str(format_u16_stack(port, &mut port_buf));
    }
    stack_url.push_str(path);

    if let Some(url) = stack_url.as_str() {
        search.is_match(url)
    } else {
        let url = format_flow_display_url(kind, scheme, host, port, path);
        search.is_match(&url)
    }
}

/// Evaluate all summary-level predicates of a `FlowFilterQuery` against a `FlowRowSummary`.
///
/// Validates/compiles `query.search` regex (when `query.use_regex` is `true`) up front so an
/// invalid regex consistently returns `Err`.
pub fn matches_flow_summary(
    query: &FlowFilterQuery,
    row: &FlowRowSummary,
    pinned_hosts: &[String],
) -> Result<bool, String> {
    let compiled_search = CompiledSearch::compile(query.search.as_deref(), query.use_regex)?;

    if query.mitm_only && !row.mitm_decrypted {
        return Ok(false);
    }

    if query.pinned_only
        && !pinned_hosts
            .iter()
            .any(|p| p.eq_ignore_ascii_case(&row.host))
    {
        return Ok(false);
    }

    if !query.methods.is_empty()
        && !query
            .methods
            .iter()
            .any(|m| m.eq_ignore_ascii_case(&row.method))
    {
        return Ok(false);
    }

    if !query.status_groups.is_empty()
        && !query
            .status_groups
            .iter()
            .any(|&group| matches_status_group(row.status_code, group))
    {
        return Ok(false);
    }

    if !query.content_categories.is_empty() {
        let cat = classify_content_category(row.content_type.as_deref());
        if !query.content_categories.contains(&cat) {
            return Ok(false);
        }
    }

    if let Some(host_glob) = query.host_glob.as_deref()
        && !matches_flow_host_glob(host_glob, &row.host, row.port, row.sni.as_deref())
    {
        return Ok(false);
    }

    if let Some(client_ip) = query.client_ip.as_deref()
        && !matches_client_ip(&row.client_addr, client_ip)
    {
        return Ok(false);
    }

    if row
        .source
        .as_deref()
        .is_some_and(|s| compiled_search.is_match(s))
        || row
            .stream_kind
            .as_deref()
            .is_some_and(|s| compiled_search.is_match(s))
    {
        return Ok(true);
    }

    Ok(matches_flow_summary_text(
        &compiled_search,
        row.kind,
        &row.scheme,
        &row.host,
        row.port,
        &row.path,
        &row.method,
        row.status_code,
        row.content_type.as_deref(),
        row.sni.as_deref(),
        row.error.as_deref(),
        row.http_version.as_deref(),
        row.passthrough_reason.as_deref(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::flow::FlowState;

    fn sample_row() -> FlowRowSummary {
        FlowRowSummary {
            id: 1,
            kind: FlowKind::Http,
            state: FlowState::Completed,
            method: "POST".to_string(),
            scheme: "https".to_string(),
            host: "api.example.com".to_string(),
            port: 443,
            path: "/v1/orders?limit=10".to_string(),
            client_addr: "127.0.0.1:54321".to_string(),
            status_code: Some(201),
            content_type: Some("application/problem+json; charset=utf-8".to_string()),
            req_body_bytes: 120,
            res_body_bytes: 512,
            started_at_ms: 1_700_000_000_000,
            duration_ms: Some(15),
            sni: Some("api.example.com".to_string()),
            error: None,
            http_version: Some("HTTP/2".to_string()),
            mitm_decrypted: true,
            passthrough_reason: None,
            matched_rule_id: None,
            matched_rule_action: None,
            source: None,
            parent_flow_id: None,
            stream_kind: None,
            stream_frame_count: 0,
            client_pid: None,
            client_app_id: None,
        }
    }

    #[test]
    fn classifies_content_categories_in_exact_precedence_order() {
        assert_eq!(classify_content_category(None), ContentCategory::Other);
        assert_eq!(classify_content_category(Some("")), ContentCategory::Other);
        assert_eq!(
            classify_content_category(Some("application/grpc")),
            ContentCategory::Grpc
        );
        assert_eq!(
            classify_content_category(Some("Application/GRPC+proto; charset=utf-8")),
            ContentCategory::Grpc
        );
        // image/svg+xml must be Media, NOT Xml!
        assert_eq!(
            classify_content_category(Some("image/svg+xml")),
            ContentCategory::Media
        );
        assert_eq!(
            classify_content_category(Some("video/mp4")),
            ContentCategory::Media
        );
        assert_eq!(
            classify_content_category(Some("audio/mpeg")),
            ContentCategory::Media
        );
        assert_eq!(
            classify_content_category(Some("font/woff2")),
            ContentCategory::Media
        );
        // application/xhtml+xml must be Html, NOT Xml!
        assert_eq!(
            classify_content_category(Some("application/xhtml+xml; charset=utf-8")),
            ContentCategory::Html
        );
        assert_eq!(
            classify_content_category(Some("TEXT/HTML")),
            ContentCategory::Html
        );
        assert_eq!(
            classify_content_category(Some("application/json")),
            ContentCategory::Json
        );
        assert_eq!(
            classify_content_category(Some("application/vnd.api+json")),
            ContentCategory::Json
        );
        assert_eq!(
            classify_content_category(Some("application/soap+xml")),
            ContentCategory::Xml
        );
        assert_eq!(
            classify_content_category(Some("text/xml")),
            ContentCategory::Xml
        );
        assert_eq!(
            classify_content_category(Some("text/javascript")),
            ContentCategory::Js
        );
        assert_eq!(
            classify_content_category(Some("application/ecmascript")),
            ContentCategory::Js
        );
        assert_eq!(
            classify_content_category(Some("application/x-javascript")),
            ContentCategory::Js
        );
        assert_eq!(
            classify_content_category(Some("text/css; charset=utf-8")),
            ContentCategory::Css
        );
        assert_eq!(
            classify_content_category(Some("application/x-www-form-urlencoded")),
            ContentCategory::Form
        );
        assert_eq!(
            classify_content_category(Some("multipart/form-data; boundary=----abc")),
            ContentCategory::Form
        );
        assert_eq!(
            classify_content_category(Some("application/octet-stream")),
            ContentCategory::Other
        );
    }

    #[test]
    fn matches_status_groups_across_ranges() {
        assert!(matches_status_group(Some(101), StatusGroup::S1xx));
        assert!(matches_status_group(Some(200), StatusGroup::S2xx));
        assert!(matches_status_group(Some(304), StatusGroup::S3xx));
        assert!(matches_status_group(Some(404), StatusGroup::S4xx));
        assert!(matches_status_group(Some(503), StatusGroup::S5xx));
        assert!(!matches_status_group(Some(200), StatusGroup::S4xx));
        assert!(!matches_status_group(None, StatusGroup::S2xx));
    }

    #[test]
    fn matches_flow_summary_combines_filters_and_rejects_invalid_regex() -> Result<(), String> {
        let row = sample_row();
        let pins = vec!["API.EXAMPLE.COM".to_string()];

        let query = FlowFilterQuery {
            search: Some(r"^https://api\.example\.com/v\d+/orders".to_string()),
            use_regex: true,
            methods: vec!["post".to_string()],
            status_groups: vec![StatusGroup::S2xx],
            content_categories: vec![ContentCategory::Json],
            host_glob: Some("*.example.com".to_string()),
            client_ip: Some("127.0.0.1".to_string()),
            pinned_only: true,
            mitm_only: true,
            ..FlowFilterQuery::default()
        };
        assert!(matches_flow_summary(&query, &row, &pins)?);

        // Missing pin fails pinned_only
        assert!(!matches_flow_summary(&query, &row, &[])?);

        // Invalid regex returns Err even if another predicate would have failed
        let bad_regex = FlowFilterQuery {
            search: Some("[unterminated".to_string()),
            use_regex: true,
            mitm_only: false,
            methods: vec!["DELETE".to_string()],
            ..FlowFilterQuery::default()
        };
        assert!(matches_flow_summary(&bad_regex, &row, &pins).is_err());

        Ok(())
    }

    #[test]
    fn extracts_ipv4_and_ipv6_client_ips() {
        assert_eq!(extract_client_ip("127.0.0.1:54321"), "127.0.0.1");
        assert_eq!(extract_client_ip("[::1]:54321"), "::1");
        assert_eq!(extract_client_ip("::1"), "::1");
        assert!(matches_client_ip("[::1]:9999", "::1"));
        assert!(matches_client_ip("[::1]:9999", "[::1]"));
        assert!(!matches_client_ip("127.0.0.1:9999", "10.0.0.1"));
    }

    #[test]
    fn zero_alloc_ascii_search_and_expanded_summary_fields_match() -> Result<(), String> {
        assert!(contains_ignore_ascii_case(
            "Application/Problem+JSON",
            "problem+json"
        ));
        assert!(contains_ignore_ascii_case("POST", "post"));
        assert!(!contains_ignore_ascii_case("GET", "POST"));
        assert!(!contains_ignore_ascii_case("ab", "abcd"));

        let mut row = sample_row();
        row.passthrough_reason = Some("system_bypass".to_string());

        for term in ["POST", "201", "problem+json", "HTTP/2", "system_bypass"] {
            let q = FlowFilterQuery {
                search: Some(term.to_string()),
                ..FlowFilterQuery::default()
            };
            assert!(
                matches_flow_summary(&q, &row, &[])?,
                "expected summary search to match '{term}'"
            );
        }

        let no_match = FlowFilterQuery {
            search: Some("definitely-absent-needle".to_string()),
            ..FlowFilterQuery::default()
        };
        assert!(!matches_flow_summary(&no_match, &row, &[])?);
        Ok(())
    }
}
