use std::borrow::Borrow;
use std::net::{IpAddr, Ipv6Addr};

use crate::matcher::{matches_host_glob, parse_connect_authority_host};
use crate::{MatchSpec, matches_request};

pub const BUILTIN_SSL_BYPASS_HOSTS: &[&str] = &[
    "msftconnecttest.com",
    "*.msftconnecttest.com",
    "msftncsi.com",
    "*.msftncsi.com",
    "*.windowsupdate.com",
    "*.microsoft.com.nsatc.net",
    "*.apple.com",
    "*.icloud.com",
    "ocsp.digicert.com",
    "ocsp.sectigo.com",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleSource {
    User,
    Builtin,
    Mcp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BlockMode {
    DropConnection,
    Status403,
    Status404,
}

const fn default_status_200() -> u16 {
    200
}

const fn default_block_mode() -> BlockMode {
    BlockMode::Status403
}

const fn default_true() -> bool {
    true
}

/// Maximum inline `MapResponse` body size (16 MiB).
pub const MAX_MAP_RESPONSE_BODY_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RuleAction {
    SslInclude,
    SslExclude,
    MapResponse {
        #[serde(default = "default_status_200")]
        status_code: u16,
        #[serde(default)]
        headers: Vec<(String, String)>,
        #[serde(default)]
        body: Vec<u8>,
    },
    MapLocal {
        local_path: String,
        #[serde(default = "default_status_200")]
        status_code: u16,
        #[serde(default)]
        headers: Vec<(String, String)>,
    },
    MapRemote {
        #[serde(default)]
        target_scheme: Option<String>,
        target_host: String,
        #[serde(default)]
        target_port: Option<u16>,
        #[serde(default)]
        path_prefix_from: Option<String>,
        #[serde(default)]
        path_prefix_to: Option<String>,
        #[serde(default)]
        preserve_original_host_header: bool,
    },
    Block {
        #[serde(default = "default_block_mode")]
        mode: BlockMode,
    },
    Allow,
    DnsSpoof {
        target_ip: String,
    },
    Breakpoint {
        #[serde(default = "default_true")]
        intercept_request: bool,
        #[serde(default)]
        intercept_response: bool,
    },
    Throttle {
        profile: crate::ThrottleProfile,
    },
    Script {
        code: String,
        #[serde(default = "default_true")]
        intercept_request: bool,
        #[serde(default = "default_true")]
        intercept_response: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RuleEntry {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub source: RuleSource,
    pub priority: i32,
    pub match_spec: MatchSpec,
    pub action: RuleAction,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RulesSnapshot {
    pub ssl_proxying_enabled: bool,
    pub honor_system_bypass: bool,
    pub builtin_bypass_hosts: Vec<String>,
    pub rules: Vec<RuleEntry>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SslDecision {
    Intercept,
    PassthroughDisabled,
    PassthroughNotIncluded,
    PassthroughExcluded,
    PassthroughSystemBypass,
}

impl SslDecision {
    #[must_use]
    pub const fn passthrough_reason(self) -> Option<&'static str> {
        match self {
            Self::Intercept => None,
            Self::PassthroughDisabled => Some("ssl_disabled"),
            Self::PassthroughNotIncluded => Some("not_in_ssl_include"),
            Self::PassthroughExcluded => Some("ssl_excluded"),
            Self::PassthroughSystemBypass => Some("system_bypass"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum TrafficDecision {
    Pass {
        #[serde(default)]
        allow_rule_id: Option<String>,
        #[serde(default)]
        dns_spoof_rule_id: Option<String>,
        #[serde(default)]
        dns_spoof_ip: Option<String>,
    },
    Blocked {
        rule_id: String,
        mode: BlockMode,
    },
    MapResponse {
        rule_id: String,
        status_code: u16,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    },
    MapLocal {
        rule_id: String,
        local_path: String,
        status_code: u16,
        headers: Vec<(String, String)>,
        relative_subpath: Option<String>,
    },
    MapRemote {
        rule_id: String,
        scheme: String,
        host: String,
        port: u16,
        path_and_query: String,
        preserve_original_host_header: bool,
        #[serde(default)]
        dns_spoof_ip: Option<String>,
    },
}

fn validate_map_remote_target_host(target_host: &str) -> Result<(), &'static str> {
    let trimmed = target_host.trim();
    if trimmed.is_empty() {
        return Err("map_remote.target_host must not be empty");
    }
    if trimmed
        .chars()
        .any(|c| c.is_whitespace() || matches!(c, '/' | '?' | '#' | '@'))
    {
        return Err("map_remote.target_host contains invalid characters");
    }
    if trimmed.starts_with('[') || trimmed.ends_with(']') {
        let Some(inner) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) else {
            return Err(
                "map_remote.target_host must not include ':port' — specify the port in target_port",
            );
        };
        if inner.parse::<Ipv6Addr>().is_err() {
            return Err("map_remote.target_host bracketed literal must be a valid IPv6 address");
        }
        return Ok(());
    }
    if trimmed.contains(':') {
        if trimmed.parse::<Ipv6Addr>().is_ok() {
            return Ok(());
        }
        return Err(
            "map_remote.target_host must not include ':port' — specify the port in target_port",
        );
    }
    Ok(())
}

/// Validate action-specific parameters on a `RuleAction`.
pub fn validate_rule_action(action: &RuleAction) -> Result<(), &'static str> {
    match action {
        RuleAction::SslInclude
        | RuleAction::SslExclude
        | RuleAction::Allow
        | RuleAction::Block { .. } => Ok(()),
        RuleAction::MapResponse {
            status_code, body, ..
        } => {
            if !(100..=599).contains(status_code) {
                return Err("map_response.status_code must be between 100 and 599");
            }
            if body.len() > MAX_MAP_RESPONSE_BODY_BYTES {
                return Err("map_response.body must not exceed 16 MiB");
            }
            Ok(())
        }
        RuleAction::MapLocal {
            local_path,
            status_code,
            ..
        } => {
            if local_path.trim().is_empty() {
                return Err("map_local.local_path must not be empty");
            }
            if !(100..=599).contains(status_code) {
                return Err("map_local.status_code must be between 100 and 599");
            }
            Ok(())
        }
        RuleAction::MapRemote {
            target_scheme,
            target_host,
            target_port,
            ..
        } => {
            validate_map_remote_target_host(target_host)?;
            if let Some(scheme) = target_scheme
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                && !scheme.eq_ignore_ascii_case("http")
                && !scheme.eq_ignore_ascii_case("https")
            {
                return Err("map_remote.target_scheme must be 'http' or 'https'");
            }
            if *target_port == Some(0) {
                return Err("map_remote.target_port must be >= 1");
            }
            Ok(())
        }
        RuleAction::DnsSpoof { target_ip } => {
            if target_ip.trim().parse::<IpAddr>().is_err() {
                return Err("dns_spoof.target_ip must be a valid IPv4 or IPv6 address");
            }
            Ok(())
        }
        RuleAction::Breakpoint {
            intercept_request,
            intercept_response,
        } => {
            if !*intercept_request && !*intercept_response {
                return Err("breakpoint rule must intercept request, response, or both");
            }
            Ok(())
        }
        RuleAction::Throttle { profile } => crate::validate_throttle_profile(profile),
        RuleAction::Script {
            code,
            intercept_request,
            intercept_response,
        } => {
            if code.trim().is_empty() {
                return Err("script.code must not be empty");
            }
            if code.len() > 256 * 1024 {
                return Err("script.code must not exceed 256 KiB");
            }
            if !*intercept_request && !*intercept_response {
                return Err("script rule must intercept request, response, or both");
            }
            Ok(())
        }
    }
}

fn format_connect_authority(host: &str, port: u16) -> String {
    let stripped = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    if stripped.contains(':') {
        format!("[{stripped}]:{port}")
    } else {
        format!("{stripped}:{port}")
    }
}

fn has_explicit_non_wildcard_host_glob(spec: &MatchSpec) -> bool {
    spec.host_glob
        .as_deref()
        .map(str::trim)
        .is_some_and(|g| !g.is_empty() && g != "*")
}

/// Match ONLY a rule's `host_glob` against a `CONNECT` target `(host, port)`.
#[must_use]
pub fn rule_matches_connect_host(spec: &MatchSpec, host: &str, port: u16) -> bool {
    let authority = format_connect_authority(host, port);
    let host_only = MatchSpec {
        host_glob: spec.host_glob.clone(),
        path_glob: None,
        method: None,
    };
    matches_request(&host_only, "CONNECT", &authority)
}

#[must_use]
pub fn evaluate_ssl_connect(
    rules: &[RuleEntry],
    ssl_proxying_enabled: bool,
    honor_system_bypass: bool,
    host: &str,
    port: u16,
) -> SslDecision {
    evaluate_ssl_connect_with_map_flag(
        rules,
        ssl_proxying_enabled,
        honor_system_bypass,
        true,
        host,
        port,
    )
}

#[must_use]
pub fn evaluate_ssl_connect_with_map_flag(
    rules: &[RuleEntry],
    ssl_proxying_enabled: bool,
    honor_system_bypass: bool,
    map_rules_enabled: bool,
    host: &str,
    port: u16,
) -> SslDecision {
    let authority = format_connect_authority(host, port);

    if !ssl_proxying_enabled {
        return SslDecision::PassthroughDisabled;
    }

    if honor_system_bypass && let Some(parsed_host) = parse_connect_authority_host(&authority) {
        for &pattern in BUILTIN_SSL_BYPASS_HOSTS {
            if matches_host_glob(pattern, parsed_host) {
                return SslDecision::PassthroughSystemBypass;
            }
        }
    }

    for rule in rules {
        if rule.enabled
            && matches!(rule.action, RuleAction::SslExclude)
            && matches_request(&rule.match_spec, "CONNECT", &authority)
        {
            return SslDecision::PassthroughExcluded;
        }
    }

    for rule in rules {
        if rule.enabled
            && matches!(rule.action, RuleAction::SslInclude)
            && matches_request(&rule.match_spec, "CONNECT", &authority)
        {
            return SslDecision::Intercept;
        }
    }

    // Auto-SSL-MITM only when an enabled traffic rule specifies an explicit non-"*" host_glob
    // matching this host AND needs decrypted HTTP inspection (MapResponse, MapLocal, MapRemote, or
    // path/method-scoped Block/Allow). Host-wide Allow/Block or host_glob None/"*" never
    // forces unintended global MITM.
    for rule in rules {
        if !rule.enabled || !has_explicit_non_wildcard_host_glob(&rule.match_spec) {
            continue;
        }
        let requires_mitm = match &rule.action {
            RuleAction::MapResponse { .. }
            | RuleAction::MapLocal { .. }
            | RuleAction::MapRemote { .. } => map_rules_enabled,
            RuleAction::Breakpoint {
                intercept_request,
                intercept_response,
            } => *intercept_request || *intercept_response,
            RuleAction::Script {
                intercept_request,
                intercept_response,
                ..
            } => *intercept_request || *intercept_response,
            RuleAction::Throttle { profile } => profile.enabled,
            RuleAction::Block { .. } | RuleAction::Allow => {
                rule.match_spec.path_glob.is_some() || rule.match_spec.method.is_some()
            }
            RuleAction::SslInclude | RuleAction::SslExclude | RuleAction::DnsSpoof { .. } => false,
        };
        if requires_mitm && rule_matches_connect_host(&rule.match_spec, host, port) {
            return SslDecision::Intercept;
        }
    }

    SslDecision::PassthroughNotIncluded
}

struct ParsedFullUrl<'a> {
    scheme: String,
    port: u16,
    path: &'a str,
    query: Option<&'a str>,
}

fn default_port_for_scheme(scheme: &str) -> u16 {
    if scheme.eq_ignore_ascii_case("https") || scheme.eq_ignore_ascii_case("wss") {
        443
    } else {
        80
    }
}

fn parse_full_url(url: &str) -> Result<ParsedFullUrl<'_>, String> {
    let (raw_scheme, rest) = url
        .split_once("://")
        .ok_or_else(|| format!("invalid URL missing scheme: {url}"))?;
    if raw_scheme.is_empty()
        || !raw_scheme
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphabetic)
    {
        return Err(format!("invalid URL scheme: {url}"));
    }
    let scheme = raw_scheme.to_ascii_lowercase();

    let auth_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..auth_end];
    let after_auth = &rest[auth_end..];
    let hostport = authority.rsplit_once('@').map_or(authority, |(_, hp)| hp);
    if hostport.is_empty() {
        return Err(format!("invalid URL missing host: {url}"));
    }

    let explicit_port = if hostport.starts_with('[') {
        let close = hostport
            .find(']')
            .ok_or_else(|| format!("invalid IPv6 authority in URL: {url}"))?;
        let remainder = &hostport[close + 1..];
        if remainder.is_empty() {
            None
        } else {
            let port_str = remainder
                .strip_prefix(':')
                .ok_or_else(|| format!("invalid port in URL: {url}"))?;
            let p = port_str
                .parse::<u16>()
                .ok()
                .filter(|&p| p > 0)
                .ok_or_else(|| format!("invalid port in URL: {url}"))?;
            Some(p)
        }
    } else if let Some((_, port_str)) = hostport.split_once(':') {
        let p = port_str
            .parse::<u16>()
            .ok()
            .filter(|&p| p > 0)
            .ok_or_else(|| format!("invalid port in URL: {url}"))?;
        Some(p)
    } else {
        None
    };

    let port = explicit_port.unwrap_or_else(|| default_port_for_scheme(&scheme));

    let without_frag = after_auth
        .split_once('#')
        .map_or(after_auth, |(before, _)| before);
    let (path, query) = if without_frag.starts_with('/') {
        without_frag
            .split_once('?')
            .map_or((without_frag, None), |(p, q)| (p, Some(q)))
    } else {
        ("/", without_frag.strip_prefix('?'))
    };

    Ok(ParsedFullUrl {
        scheme,
        port,
        path,
        query,
    })
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_decode_segment(seg: &str) -> Result<String, String> {
    let bytes = seg.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    if out
        .iter()
        .any(|&b| matches!(b, b'/' | b'\\' | b':' | b'\0'))
    {
        return Err("unsafe path traversal in map_local subpath".to_string());
    }
    let decoded = String::from_utf8(out)
        .map_err(|_| "invalid UTF-8 percent-encoding in map_local subpath".to_string())?;
    if decoded == ".." {
        return Err("unsafe path traversal in map_local subpath".to_string());
    }
    Ok(decoded)
}

/// Validate and percent-decode each path segment of a `MapLocal` relative subpath.
/// Rejects raw or percent-encoded `..`, `/`, `\`, `:`, and NUL bytes (`%2e%2e`, `%2f`, `%5c`,
/// `%3a`, `%00`, case-insensitive) while decoding safe filename escapes like `%20`.
pub fn decode_map_local_subpath_segments(subpath: &str) -> Result<Vec<String>, String> {
    if subpath.contains('\\') || subpath.contains('\0') || subpath.contains(':') {
        return Err("unsafe path traversal in map_local subpath".to_string());
    }
    let mut segments = Vec::new();
    for raw_seg in subpath.split('/') {
        if raw_seg == ".." {
            return Err("unsafe path traversal in map_local subpath".to_string());
        }
        if raw_seg.is_empty() || raw_seg == "." {
            continue;
        }
        let decoded = percent_decode_segment(raw_seg)?;
        if decoded.is_empty() || decoded == "." {
            continue;
        }
        segments.push(decoded);
    }
    Ok(segments)
}

/// Validate a candidate `MapLocal` relative subpath against directory traversal, encoded slashes,
/// backslashes, NUL bytes, and Windows drive/ADS colons (both raw and percent-decoded).
pub fn validate_map_local_subpath(subpath: &str) -> Result<(), String> {
    decode_map_local_subpath_segments(subpath).map(|_| ())
}

fn extract_map_local_subpath(
    path_glob: Option<&str>,
    url_path: &str,
) -> Result<Option<String>, String> {
    let raw_sub = match path_glob {
        None | Some("*") | Some("/*") => {
            let trimmed = url_path.trim_start_matches('/');
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_string())
            }
        }
        Some(glob) if glob.ends_with("/*") => {
            let prefix = &glob[..glob.len() - 1];
            url_path.strip_prefix(prefix).and_then(|tail| {
                let trimmed = tail.trim_start_matches('/');
                if trimmed.is_empty() {
                    None
                } else {
                    Some(trimmed.to_string())
                }
            })
        }
        Some(_) => None,
    };

    if let Some(ref sub) = raw_sub {
        validate_map_local_subpath(sub)?;
    }

    Ok(raw_sub)
}

fn find_matching_dns_spoof<T: Borrow<RuleEntry>>(
    presorted_rules: &[T],
    method: &str,
    url: &str,
) -> Option<(String, String)> {
    for item in presorted_rules {
        let rule = item.borrow();
        if !rule.enabled {
            continue;
        }
        if let RuleAction::DnsSpoof { target_ip } = &rule.action
            && matches_request(&rule.match_spec, method, url)
        {
            return Some((rule.id.clone(), target_ip.trim().to_string()));
        }
    }
    None
}

fn evaluate_presorted_traffic_rules_impl<T: Borrow<RuleEntry>>(
    presorted_rules: &[T],
    method: &str,
    url: &str,
    map_rules_enabled: bool,
) -> Result<TrafficDecision, String> {
    // 1. Block vs Allow
    let mut allow_rule_id: Option<String> = None;
    for item in presorted_rules {
        let rule = item.borrow();
        if !rule.enabled {
            continue;
        }
        match rule.action {
            RuleAction::Block { mode } if matches_request(&rule.match_spec, method, url) => {
                return Ok(TrafficDecision::Blocked {
                    rule_id: rule.id.clone(),
                    mode,
                });
            }
            RuleAction::Allow if matches_request(&rule.match_spec, method, url) => {
                allow_rule_id = Some(rule.id.clone());
                break;
            }
            _ => {}
        }
    }

    // 2. MapResponse / MapLocal / MapRemote (bypassed in 1-click when map_rules_enabled == false)
    if map_rules_enabled {
        for item in presorted_rules {
            let rule = item.borrow();
            if !rule.enabled {
                continue;
            }
            match &rule.action {
                RuleAction::MapResponse {
                    status_code,
                    headers,
                    body,
                } if matches_request(&rule.match_spec, method, url) => {
                    return Ok(TrafficDecision::MapResponse {
                        rule_id: rule.id.clone(),
                        status_code: *status_code,
                        headers: headers.clone(),
                        body: body.clone(),
                    });
                }
                RuleAction::MapLocal {
                    local_path,
                    status_code,
                    headers,
                } if matches_request(&rule.match_spec, method, url) => {
                    let parsed = parse_full_url(url)?;
                    let relative_subpath = extract_map_local_subpath(
                        rule.match_spec.path_glob.as_deref(),
                        parsed.path,
                    )?;
                    return Ok(TrafficDecision::MapLocal {
                        rule_id: rule.id.clone(),
                        local_path: local_path.clone(),
                        status_code: *status_code,
                        headers: headers.clone(),
                        relative_subpath,
                    });
                }
                RuleAction::MapRemote {
                    target_scheme,
                    target_host,
                    target_port,
                    path_prefix_from,
                    path_prefix_to,
                    preserve_original_host_header,
                } if matches_request(&rule.match_spec, method, url) => {
                    let parsed = parse_full_url(url)?;
                    let target_scheme_norm = target_scheme
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_ascii_lowercase);
                    if let Some(ref s) = target_scheme_norm
                        && s != "http"
                        && s != "https"
                    {
                        return Err(format!("unsupported map_remote target_scheme: {s}"));
                    }
                    let scheme = target_scheme_norm
                        .clone()
                        .unwrap_or_else(|| parsed.scheme.clone());
                    let host = target_host.trim().to_string();
                    validate_map_remote_target_host(&host).map_err(str::to_string)?;
                    let port = match target_port {
                        Some(0) => {
                            return Err("map_remote target_port must be >= 1".to_string());
                        }
                        Some(p) => *p,
                        None => {
                            if target_scheme_norm
                                .as_deref()
                                .is_some_and(|s| s != parsed.scheme)
                            {
                                default_port_for_scheme(&scheme)
                            } else {
                                parsed.port
                            }
                        }
                    };

                    let mut new_path =
                        if let Some(from) = path_prefix_from.as_deref().filter(|s| !s.is_empty()) {
                            if parsed.path.starts_with(from)
                                && (parsed.path == from
                                    || from.ends_with('/')
                                    || parsed.path[from.len()..].starts_with('/'))
                            {
                                let to = path_prefix_to.as_deref().unwrap_or("");
                                format!("{to}{}", &parsed.path[from.len()..])
                            } else {
                                parsed.path.to_string()
                            }
                        } else {
                            parsed.path.to_string()
                        };

                    if !new_path.starts_with('/') {
                        new_path.insert(0, '/');
                    }
                    while new_path.starts_with("//") {
                        new_path.remove(0);
                    }

                    let path_and_query = match parsed.query {
                        Some(q) => format!("{new_path}?{q}"),
                        None => new_path.clone(),
                    };

                    let rewritten_authority = format_connect_authority(&host, port);
                    let rewritten_url = format!("{scheme}://{rewritten_authority}{new_path}");
                    let dns_spoof_ip =
                        find_matching_dns_spoof(presorted_rules, method, &rewritten_url)
                            .map(|(_, ip)| ip);

                    return Ok(TrafficDecision::MapRemote {
                        rule_id: rule.id.clone(),
                        scheme,
                        host,
                        port,
                        path_and_query,
                        preserve_original_host_header: *preserve_original_host_header,
                        dns_spoof_ip,
                    });
                }
                _ => {}
            }
        }
    }

    // 3. DnsSpoof on Pass
    let (dns_spoof_rule_id, dns_spoof_ip) =
        match find_matching_dns_spoof(presorted_rules, method, url) {
            Some((rule_id, ip)) => (Some(rule_id), Some(ip)),
            None => (None, None),
        };

    Ok(TrafficDecision::Pass {
        allow_rule_id,
        dns_spoof_rule_id,
        dns_spoof_ip,
    })
}

/// Evaluate traffic rules against a slice that is ALREADY stably pre-sorted by `priority`
/// descending (preserving insertion order for ties). Avoids per-request cloning and sorting
/// on the hot proxy path.
pub fn evaluate_presorted_traffic_rules(
    presorted_rules: &[RuleEntry],
    method: &str,
    url: &str,
) -> Result<TrafficDecision, String> {
    evaluate_presorted_traffic_rules_impl(presorted_rules, method, url, true)
}

/// Evaluate pre-sorted traffic rules with explicit control over whether `MapResponse`,
/// `MapLocal`, and `MapRemote` rules are active.
pub fn evaluate_presorted_traffic_rules_with_options(
    presorted_rules: &[RuleEntry],
    method: &str,
    url: &str,
    map_rules_enabled: bool,
) -> Result<TrafficDecision, String> {
    evaluate_presorted_traffic_rules_impl(presorted_rules, method, url, map_rules_enabled)
}

/// Pure, deterministic traffic rule evaluator for Block/Allow, Map Response, Map Local, Map Remote, and DNS Spoof.
pub fn evaluate_traffic_rules(
    rules: &[RuleEntry],
    method: &str,
    url: &str,
) -> Result<TrafficDecision, String> {
    let mut enabled: Vec<&RuleEntry> = rules.iter().filter(|r| r.enabled).collect();
    // `slice::sort_by_key` is stable: ties in `priority` preserve insertion slice order.
    enabled.sort_by_key(|a| std::cmp::Reverse(a.priority));
    evaluate_presorted_traffic_rules_impl(&enabled, method, url, true)
}

/// Evaluate the highest-priority matching enabled `RuleAction::Throttle` rule against a pre-sorted
/// slice of enabled rules (descending priority).
#[must_use]
pub fn evaluate_presorted_throttle_rules(
    presorted_rules: &[RuleEntry],
    method: &str,
    url: &str,
) -> Option<(String, crate::ThrottleProfile)> {
    for rule in presorted_rules {
        if !rule.enabled {
            continue;
        }
        if let RuleAction::Throttle { profile } = &rule.action
            && matches_request(&rule.match_spec, method, url)
        {
            return Some((rule.id.clone(), *profile));
        }
    }
    None
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScriptRuleMatch {
    pub rule_id: String,
    pub code: String,
    pub intercept_request: bool,
    pub intercept_response: bool,
}

/// Evaluate all matching enabled `RuleAction::Script` rules in priority order against a pre-sorted
/// slice of enabled rules (descending priority).
#[must_use]
pub fn evaluate_presorted_script_rules(
    presorted_rules: &[RuleEntry],
    method: &str,
    url: &str,
) -> Vec<ScriptRuleMatch> {
    let mut matches = Vec::new();
    for rule in presorted_rules {
        if !rule.enabled {
            continue;
        }
        if let RuleAction::Script {
            code,
            intercept_request,
            intercept_response,
        } = &rule.action
            && (*intercept_request || *intercept_response)
            && matches_request(&rule.match_spec, method, url)
        {
            matches.push(ScriptRuleMatch {
                rule_id: rule.id.clone(),
                code: code.clone(),
                intercept_request: *intercept_request,
                intercept_response: *intercept_response,
            });
        }
    }
    matches
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(id: &str, host_glob: &str, action: RuleAction, enabled: bool) -> RuleEntry {
        RuleEntry {
            id: id.to_string(),
            name: id.to_string(),
            enabled,
            source: RuleSource::User,
            priority: 100,
            match_spec: MatchSpec {
                host_glob: Some(host_glob.to_string()),
                path_glob: None,
                method: None,
            },
            action,
        }
    }

    fn full_rule(
        id: &str,
        priority: i32,
        host_glob: Option<&str>,
        path_glob: Option<&str>,
        method: Option<&str>,
        action: RuleAction,
    ) -> RuleEntry {
        RuleEntry {
            id: id.to_string(),
            name: id.to_string(),
            enabled: true,
            source: RuleSource::User,
            priority,
            match_spec: MatchSpec {
                host_glob: host_glob.map(ToString::to_string),
                path_glob: path_glob.map(ToString::to_string),
                method: method.map(ToString::to_string),
            },
            action,
        }
    }

    #[test]
    fn disabled_ssl_proxying_always_passes_through() {
        let rules = vec![rule("inc", "*", RuleAction::SslInclude, true)];
        assert_eq!(
            evaluate_ssl_connect(&rules, false, true, "api.example.com", 443),
            SslDecision::PassthroughDisabled
        );
        assert_eq!(
            SslDecision::PassthroughDisabled.passthrough_reason(),
            Some("ssl_disabled")
        );
    }

    #[test]
    fn system_bypass_overrides_wildcard_include_when_honored() {
        let rules = vec![rule("inc-all", "*", RuleAction::SslInclude, true)];
        assert_eq!(
            evaluate_ssl_connect(&rules, true, true, "msftconnecttest.com", 443),
            SslDecision::PassthroughSystemBypass
        );
        assert_eq!(
            evaluate_ssl_connect(&rules, true, true, "www.msftconnecttest.com", 443),
            SslDecision::PassthroughSystemBypass
        );
        assert_eq!(
            evaluate_ssl_connect(&rules, true, true, "push.apple.com", 443),
            SslDecision::PassthroughSystemBypass
        );
        assert_eq!(
            evaluate_ssl_connect(&rules, true, true, "ocsp.digicert.com", 443),
            SslDecision::PassthroughSystemBypass
        );
        assert_eq!(
            evaluate_ssl_connect(&rules, true, false, "msftconnecttest.com", 443),
            SslDecision::Intercept
        );
    }

    #[test]
    fn exclude_overrides_include_and_disabled_rules_are_ignored() {
        let rules = vec![
            rule("inc", "*.example.com", RuleAction::SslInclude, true),
            rule(
                "exc-disabled",
                "pin.example.com",
                RuleAction::SslExclude,
                false,
            ),
            rule(
                "exc-active",
                "auth.example.com",
                RuleAction::SslExclude,
                true,
            ),
        ];

        assert_eq!(
            evaluate_ssl_connect(&rules, true, true, "api.example.com", 443),
            SslDecision::Intercept
        );
        assert_eq!(
            evaluate_ssl_connect(&rules, true, true, "pin.example.com", 443),
            SslDecision::Intercept
        );
        assert_eq!(
            evaluate_ssl_connect(&rules, true, true, "auth.example.com", 443),
            SslDecision::PassthroughExcluded
        );
        assert_eq!(
            evaluate_ssl_connect(&rules, true, true, "other.org", 443),
            SslDecision::PassthroughNotIncluded
        );
    }

    #[test]
    fn handles_ipv6_hosts_with_and_without_brackets() {
        let rules = vec![rule("v6", "[::1]", RuleAction::SslInclude, true)];
        assert_eq!(
            evaluate_ssl_connect(&rules, true, true, "::1", 8443),
            SslDecision::Intercept
        );
        assert_eq!(
            evaluate_ssl_connect(&rules, true, true, "[::1]", 8443),
            SslDecision::Intercept
        );
    }

    #[test]
    fn handles_port_specific_rules() {
        let rules = vec![rule("port", "127.0.0.1:8443", RuleAction::SslInclude, true)];
        assert_eq!(
            evaluate_ssl_connect(&rules, true, true, "127.0.0.1", 8443),
            SslDecision::Intercept
        );
        assert_eq!(
            evaluate_ssl_connect(&rules, true, true, "127.0.0.1", 9443),
            SslDecision::PassthroughNotIncluded
        );
    }

    #[test]
    fn auto_ssl_mitm_triggers_for_traffic_rules_unless_excluded_or_bypassed() {
        let rules = vec![
            full_rule(
                "ml",
                100,
                Some("offline.netpane.invalid"),
                Some("/api/*"),
                Some("GET"),
                RuleAction::MapLocal {
                    local_path: "/tmp/mock.json".to_string(),
                    status_code: 200,
                    headers: Vec::new(),
                },
            ),
            full_rule(
                "block-path",
                100,
                Some("partial.test"),
                Some("/secret/*"),
                None,
                RuleAction::Block {
                    mode: BlockMode::Status403,
                },
            ),
            full_rule(
                "block-host",
                100,
                Some("blocked.test"),
                None,
                None,
                RuleAction::Block {
                    mode: BlockMode::Status403,
                },
            ),
            full_rule(
                "exc",
                200,
                Some("excluded.test"),
                None,
                None,
                RuleAction::SslExclude,
            ),
            full_rule(
                "mr-excluded",
                100,
                Some("excluded.test"),
                None,
                None,
                RuleAction::MapRemote {
                    target_scheme: Some("http".to_string()),
                    target_host: "127.0.0.1".to_string(),
                    target_port: Some(8080),
                    path_prefix_from: None,
                    path_prefix_to: None,
                    preserve_original_host_header: false,
                },
            ),
        ];

        assert_eq!(
            evaluate_ssl_connect(&rules, true, true, "offline.netpane.invalid", 443),
            SslDecision::Intercept
        );
        assert_eq!(
            evaluate_ssl_connect(&rules, true, true, "partial.test", 443),
            SslDecision::Intercept
        );
        // Host-wide block without path/method is handled at CONNECT time, no MITM needed
        assert_eq!(
            evaluate_ssl_connect(&rules, true, true, "blocked.test", 443),
            SslDecision::PassthroughNotIncluded
        );
        // SslExclude still wins over MapRemote
        assert_eq!(
            evaluate_ssl_connect(&rules, true, true, "excluded.test", 443),
            SslDecision::PassthroughExcluded
        );
    }

    #[test]
    fn evaluates_block_and_allow_priority() -> Result<(), String> {
        let rules = vec![
            full_rule(
                "block-all",
                100,
                Some("*.example.com"),
                None,
                None,
                RuleAction::Block {
                    mode: BlockMode::Status403,
                },
            ),
            full_rule(
                "allow-health",
                200,
                Some("api.example.com"),
                Some("/health"),
                Some("GET"),
                RuleAction::Allow,
            ),
        ];

        assert_eq!(
            evaluate_traffic_rules(&rules, "GET", "https://api.example.com/health")?,
            TrafficDecision::Pass {
                allow_rule_id: Some("allow-health".to_string()),
                dns_spoof_rule_id: None,
                dns_spoof_ip: None,
            }
        );
        assert_eq!(
            evaluate_traffic_rules(&rules, "GET", "https://api.example.com/secret")?,
            TrafficDecision::Blocked {
                rule_id: "block-all".to_string(),
                mode: BlockMode::Status403,
            }
        );
        Ok(())
    }

    #[test]
    fn evaluates_map_local_subpath_and_blocks_traversal() -> Result<(), String> {
        let rules = vec![full_rule(
            "ml-static",
            100,
            Some("offline.netpane.invalid"),
            Some("/static/*"),
            None,
            RuleAction::MapLocal {
                local_path: "/srv/static".to_string(),
                status_code: 200,
                headers: vec![("X-Mock".to_string(), "1".to_string())],
            },
        )];

        assert_eq!(
            evaluate_traffic_rules(
                &rules,
                "GET",
                "https://offline.netpane.invalid/static/js/app.js?v=1#frag"
            )?,
            TrafficDecision::MapLocal {
                rule_id: "ml-static".to_string(),
                local_path: "/srv/static".to_string(),
                status_code: 200,
                headers: vec![("X-Mock".to_string(), "1".to_string())],
                relative_subpath: Some("js/app.js".to_string()),
            }
        );

        assert!(
            evaluate_traffic_rules(
                &rules,
                "GET",
                "https://offline.netpane.invalid/static/../../secret.txt"
            )
            .is_err()
        );
        assert!(
            evaluate_traffic_rules(
                &rules,
                "GET",
                "https://offline.netpane.invalid/static/%2e%2e/secret.txt"
            )
            .is_err()
        );
        assert!(
            evaluate_traffic_rules(
                &rules,
                "GET",
                "https://offline.netpane.invalid/static/file.txt:$DATA"
            )
            .is_err()
        );
        assert!(
            evaluate_traffic_rules(
                &rules,
                "GET",
                "https://offline.netpane.invalid/static/sub\\evil.txt"
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn evaluates_map_remote_cross_scheme_prefix_and_chained_dns_spoof() -> Result<(), String> {
        let rules = vec![
            full_rule(
                "mr-prod",
                100,
                Some("prod.netpane.invalid"),
                Some("/prod/*"),
                None,
                RuleAction::MapRemote {
                    target_scheme: Some("http".to_string()),
                    target_host: "staging.internal".to_string(),
                    target_port: None,
                    path_prefix_from: Some("/prod".to_string()),
                    path_prefix_to: Some("".to_string()),
                    preserve_original_host_header: false,
                },
            ),
            full_rule(
                "spoof-staging",
                50,
                Some("staging.internal"),
                None,
                None,
                RuleAction::DnsSpoof {
                    target_ip: "127.0.0.1".to_string(),
                },
            ),
        ];

        assert_eq!(
            evaluate_traffic_rules(
                &rules,
                "GET",
                "https://prod.netpane.invalid/prod/v1/orders?page=2&sort=asc"
            )?,
            TrafficDecision::MapRemote {
                rule_id: "mr-prod".to_string(),
                scheme: "http".to_string(),
                host: "staging.internal".to_string(),
                port: 80,
                path_and_query: "/v1/orders?page=2&sort=asc".to_string(),
                preserve_original_host_header: false,
                dns_spoof_ip: Some("127.0.0.1".to_string()),
            }
        );

        // Segment boundary guard: `/production/x` must NOT rewrite `/prod`
        let boundary_rules = vec![full_rule(
            "mr-boundary",
            100,
            Some("prod.netpane.invalid"),
            None,
            None,
            RuleAction::MapRemote {
                target_scheme: None,
                target_host: "dev.internal".to_string(),
                target_port: None,
                path_prefix_from: Some("/prod".to_string()),
                path_prefix_to: Some("/dev".to_string()),
                preserve_original_host_header: true,
            },
        )];
        assert_eq!(
            evaluate_traffic_rules(
                &boundary_rules,
                "GET",
                "https://prod.netpane.invalid:8443/production/x"
            )?,
            TrafficDecision::MapRemote {
                rule_id: "mr-boundary".to_string(),
                scheme: "https".to_string(),
                host: "dev.internal".to_string(),
                port: 8443,
                path_and_query: "/production/x".to_string(),
                preserve_original_host_header: true,
                dns_spoof_ip: None,
            }
        );
        Ok(())
    }

    #[test]
    fn validates_rule_actions() {
        assert!(
            validate_rule_action(&RuleAction::DnsSpoof {
                target_ip: "127.0.0.1".to_string()
            })
            .is_ok()
        );
        assert!(
            validate_rule_action(&RuleAction::DnsSpoof {
                target_ip: "::1".to_string()
            })
            .is_ok()
        );
        assert!(
            validate_rule_action(&RuleAction::DnsSpoof {
                target_ip: "not-an-ip".to_string()
            })
            .is_err()
        );
        assert!(
            validate_rule_action(&RuleAction::MapLocal {
                local_path: "   ".to_string(),
                status_code: 200,
                headers: Vec::new(),
            })
            .is_err()
        );
        assert!(
            validate_rule_action(&RuleAction::MapLocal {
                local_path: "/tmp/a.json".to_string(),
                status_code: 99,
                headers: Vec::new(),
            })
            .is_err()
        );
        assert!(
            validate_rule_action(&RuleAction::MapRemote {
                target_scheme: None,
                target_host: "".to_string(),
                target_port: None,
                path_prefix_from: None,
                path_prefix_to: None,
                preserve_original_host_header: false,
            })
            .is_err()
        );
    }

    #[test]
    fn p1_1_path_only_wildcard_host_and_host_wide_allow_do_not_force_global_mitm() {
        let rules = vec![
            full_rule(
                "ml-no-host",
                100,
                None,
                Some("/api/*"),
                None,
                RuleAction::MapLocal {
                    local_path: "/tmp/mock.json".to_string(),
                    status_code: 200,
                    headers: Vec::new(),
                },
            ),
            full_rule(
                "ml-star-host",
                100,
                Some("*"),
                Some("/api/*"),
                None,
                RuleAction::MapLocal {
                    local_path: "/tmp/mock.json".to_string(),
                    status_code: 200,
                    headers: Vec::new(),
                },
            ),
            full_rule(
                "mr-star-host",
                100,
                Some("*"),
                None,
                None,
                RuleAction::MapRemote {
                    target_scheme: Some("http".to_string()),
                    target_host: "127.0.0.1".to_string(),
                    target_port: Some(4000),
                    path_prefix_from: None,
                    path_prefix_to: None,
                    preserve_original_host_header: false,
                },
            ),
            full_rule(
                "allow-host-wide",
                200,
                Some("allowonly.test"),
                None,
                None,
                RuleAction::Allow,
            ),
            full_rule(
                "allow-path-scoped",
                200,
                Some("allowpath.test"),
                Some("/health"),
                None,
                RuleAction::Allow,
            ),
        ];

        assert_eq!(
            evaluate_ssl_connect(&rules, true, true, "unrelated.example.org", 443),
            SslDecision::PassthroughNotIncluded
        );
        assert_eq!(
            evaluate_ssl_connect(&rules, true, true, "allowonly.test", 443),
            SslDecision::PassthroughNotIncluded
        );
        assert_eq!(
            evaluate_ssl_connect(&rules, true, true, "allowpath.test", 443),
            SslDecision::Intercept
        );
    }

    #[test]
    fn p1_3_rejects_percent_encoded_traversal_and_decodes_safe_segments() -> Result<(), String> {
        for bad in [
            "%2e%2e/secret.txt",
            "%2E%2E/secret.txt",
            "sub/%2e%2e/secret.txt",
            "a%2fb.txt",
            "a%2Fb.txt",
            "a%5cb.txt",
            "a%5Cb.txt",
            "C%3a/Windows/win.ini",
            "file.txt%3A$DATA",
            "hello%00world.txt",
        ] {
            assert!(
                validate_map_local_subpath(bad).is_err(),
                "expected '{bad}' to be rejected"
            );
        }

        let segs = decode_map_local_subpath_segments("docs/hello%20world%20%281%29.txt")?;
        assert_eq!(segs, vec!["docs", "hello world (1).txt"]);
        Ok(())
    }

    #[test]
    fn p1_4_rejects_map_remote_host_with_port_and_accepts_ipv6_literals() {
        for bad_host in ["127.0.0.1:4000", "localhost:8080", "[::1]:4000", "[bad-v6]"] {
            assert!(
                validate_rule_action(&RuleAction::MapRemote {
                    target_scheme: Some("http".to_string()),
                    target_host: bad_host.to_string(),
                    target_port: None,
                    path_prefix_from: None,
                    path_prefix_to: None,
                    preserve_original_host_header: false,
                })
                .is_err(),
                "expected target_host '{bad_host}' to be rejected"
            );
        }

        for good_host in ["127.0.0.1", "staging.internal", "::1", "[::1]"] {
            assert!(
                validate_rule_action(&RuleAction::MapRemote {
                    target_scheme: Some("http".to_string()),
                    target_host: good_host.to_string(),
                    target_port: Some(4000),
                    path_prefix_from: None,
                    path_prefix_to: None,
                    preserve_original_host_header: false,
                })
                .is_ok(),
                "expected target_host '{good_host}' to be accepted"
            );
        }
    }

    #[test]
    fn p2_1_presorted_evaluator_matches_full_evaluator_on_equal_priority_ties() -> Result<(), String>
    {
        let rules = vec![
            full_rule(
                "r-block-first",
                100,
                Some("tie.test"),
                None,
                None,
                RuleAction::Block {
                    mode: BlockMode::DropConnection,
                },
            ),
            full_rule(
                "r-allow-second",
                100,
                Some("tie.test"),
                None,
                None,
                RuleAction::Allow,
            ),
        ];
        assert_eq!(
            evaluate_presorted_traffic_rules(&rules, "GET", "https://tie.test/check")?,
            evaluate_traffic_rules(&rules, "GET", "https://tie.test/check")?
        );
        Ok(())
    }

    #[test]
    fn breakpoint_validation_and_auto_ssl_mitm() {
        assert_eq!(
            validate_rule_action(&RuleAction::Breakpoint {
                intercept_request: false,
                intercept_response: false,
            }),
            Err("breakpoint rule must intercept request, response, or both")
        );
        assert!(
            validate_rule_action(&RuleAction::Breakpoint {
                intercept_request: true,
                intercept_response: false,
            })
            .is_ok()
        );
        assert!(
            validate_rule_action(&RuleAction::Breakpoint {
                intercept_request: false,
                intercept_response: true,
            })
            .is_ok()
        );

        let rules = vec![
            rule(
                "bp-api",
                "api.example.com",
                RuleAction::Breakpoint {
                    intercept_request: true,
                    intercept_response: false,
                },
                true,
            ),
            rule(
                "bp-wildcard",
                "*",
                RuleAction::Breakpoint {
                    intercept_request: true,
                    intercept_response: true,
                },
                true,
            ),
        ];

        // Explicit non-"*" host_glob triggers auto-SSL-MITM
        assert_eq!(
            evaluate_ssl_connect(&rules, true, true, "api.example.com", 443),
            SslDecision::Intercept
        );
        // Wildcard "*" host_glob does NOT force global MITM
        assert_eq!(
            evaluate_ssl_connect(&rules, true, true, "other.example.com", 443),
            SslDecision::PassthroughNotIncluded
        );
        // System bypass still overrides even explicit breakpoint host_glob
        let sys_rules = vec![rule(
            "bp-apple",
            "*.apple.com",
            RuleAction::Breakpoint {
                intercept_request: true,
                intercept_response: false,
            },
            true,
        )];
        assert_eq!(
            evaluate_ssl_connect(&sys_rules, true, true, "push.apple.com", 443),
            SslDecision::PassthroughSystemBypass
        );
    }

    #[test]
    fn throttle_rule_validation_and_auto_ssl_mitm() {
        let valid_prof = crate::preset_profile(crate::NetworkPresetId::Slow3g);
        assert!(
            validate_rule_action(&RuleAction::Throttle {
                profile: valid_prof
            })
            .is_ok()
        );

        let invalid_prof = crate::ThrottleProfile {
            enabled: true,
            packet_loss_pct: 101,
            ..crate::ThrottleProfile::default()
        };
        assert!(
            validate_rule_action(&RuleAction::Throttle {
                profile: invalid_prof
            })
            .is_err()
        );

        let rules = vec![
            rule(
                "th-api",
                "slow.example.com",
                RuleAction::Throttle {
                    profile: valid_prof,
                },
                true,
            ),
            rule(
                "th-wild",
                "*",
                RuleAction::Throttle {
                    profile: valid_prof,
                },
                true,
            ),
            rule(
                "th-off",
                "disabled.example.com",
                RuleAction::Throttle {
                    profile: crate::ThrottleProfile::default(),
                },
                true,
            ),
        ];

        assert_eq!(
            evaluate_ssl_connect(&rules, true, true, "slow.example.com", 443),
            SslDecision::Intercept
        );
        assert_eq!(
            evaluate_ssl_connect(&rules, true, true, "other.example.com", 443),
            SslDecision::PassthroughNotIncluded
        );
        assert_eq!(
            evaluate_ssl_connect(&rules, true, true, "disabled.example.com", 443),
            SslDecision::PassthroughNotIncluded
        );
    }
}
