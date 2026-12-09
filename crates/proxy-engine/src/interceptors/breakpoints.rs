use std::net::Ipv6Addr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use flow_store::{
    DEFAULT_MAX_DECODED_BYTES, FlowStore, decode_body_bytes, is_uncompressed_encoding,
};
use http::header::{HeaderName, HeaderValue};
use http::{Method, Uri};
use proxy_domain::{
    BreakpointPhase, BreakpointResolution, BreakpointTimeoutBehavior, BreakpointsSnapshot,
    ComposeKeyValue, FlowId, FlowRowSummary, FlowTiming, PausedBreakpointItem,
    UpdateBreakpointSettingsRequest, build_effective_compose_headers,
};
use tokio::sync::{broadcast, oneshot};

use crate::proxy::now_unix_ms;

/// Maximum number of simultaneously paused breakpoints before new requests bypass pausing.
pub const MAX_CONCURRENT_PAUSED_BREAKPOINTS: usize = 64;
/// Maximum buffered request or response body size for mid-flight breakpoint inspection/editing.
pub const MAX_BREAKPOINT_BODY_BYTES: usize = 16 * 1024 * 1024;
/// Default breakpoint auto-resume timeout (60 seconds).
pub const DEFAULT_BREAKPOINT_TIMEOUT_MS: u64 = 60_000;
/// Minimum configurable breakpoint timeout (250 ms).
pub const MIN_BREAKPOINT_TIMEOUT_MS: u64 = 250;
/// Maximum configurable breakpoint timeout (5 minutes).
pub const MAX_BREAKPOINT_TIMEOUT_MS: u64 = 300_000;
/// Maximum inline UTF-8 / base64 preview payload returned in `PausedBreakpointItem`.
pub const MAX_BREAKPOINT_PREVIEW_BYTES: usize = 512 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BreakpointResolveError {
    NotFound,
    InvalidResolution(String),
}

impl std::fmt::Display for BreakpointResolveError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotFound => f.write_str("breakpoint not found or already resolved"),
            Self::InvalidResolution(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for BreakpointResolveError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedBreakpointUrl {
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub path_and_query: String,
}

fn is_valid_non_ipv6_host(host: &str) -> bool {
    !host.is_empty()
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'))
}

/// Parse and strictly validate an `http://` or `https://` URL mutated via a request breakpoint
/// (or submitted to the Request Composer). Rejects control bytes, unescaped ASCII whitespace,
/// non-ASCII bytes, unbracketed IPv6 / malformed host authorities, and invalid `http::Uri` targets.
pub fn parse_breakpoint_url(raw: &str) -> Result<ParsedBreakpointUrl, String> {
    if raw.bytes().any(|b| !(0x20..0x7f).contains(&b)) {
        return Err(format!(
            "URL must not contain control characters or non-ASCII bytes: {raw}"
        ));
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("URL must not be empty".to_string());
    }
    if trimmed.bytes().any(|b| !(0x21..0x7f).contains(&b)) {
        return Err(format!(
            "URL must not contain unescaped whitespace or control characters: {raw}"
        ));
    }

    let (raw_scheme, rest) = trimmed
        .split_once("://")
        .ok_or_else(|| format!("URL must start with http:// or https://: {raw}"))?;
    let scheme = raw_scheme.to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return Err(format!(
            "unsupported URL scheme '{raw_scheme}': expected http or https"
        ));
    }
    let default_port = if scheme == "https" { 443 } else { 80 };

    let without_frag = rest.split_once('#').map_or(rest, |(before, _)| before);
    let auth_end = without_frag.find(['/', '?']).unwrap_or(without_frag.len());
    let authority = &without_frag[..auth_end];
    let after_auth = &without_frag[auth_end..];

    let hostport = authority.rsplit_once('@').map_or(authority, |(_, hp)| hp);
    if hostport.is_empty() {
        return Err(format!("URL is missing host authority: {raw}"));
    }

    let (host, port) = if let Some(after_open) = hostport.strip_prefix('[') {
        let Some((ipv6, remainder)) = after_open.split_once(']') else {
            return Err(format!("invalid IPv6 host in URL: {raw}"));
        };
        if ipv6.is_empty() || ipv6.parse::<Ipv6Addr>().is_err() {
            return Err(format!("invalid IPv6 host in URL: {raw}"));
        }
        let port = if remainder.is_empty() {
            default_port
        } else {
            let port_str = remainder
                .strip_prefix(':')
                .ok_or_else(|| format!("invalid port in URL: {raw}"))?;
            port_str
                .parse::<u16>()
                .ok()
                .filter(|&p| p > 0)
                .ok_or_else(|| format!("invalid port in URL: {raw}"))?
        };
        (ipv6.to_string(), port)
    } else if hostport.contains('[') || hostport.contains(']') {
        return Err(format!("invalid brackets in URL host: {raw}"));
    } else if let Some((h, port_str)) = hostport.rsplit_once(':') {
        if h.contains(':') {
            return Err(format!(
                "unbracketed IPv6 or invalid ':' in URL host: {raw}"
            ));
        }
        if !is_valid_non_ipv6_host(h) {
            return Err(format!("invalid host in URL: {raw}"));
        }
        let port = port_str
            .parse::<u16>()
            .ok()
            .filter(|&p| p > 0)
            .ok_or_else(|| format!("invalid port in URL: {raw}"))?;
        (h.to_string(), port)
    } else {
        if !is_valid_non_ipv6_host(hostport) {
            return Err(format!("invalid host in URL: {raw}"));
        }
        (hostport.to_string(), default_port)
    };

    let authority_str = if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    authority_str
        .parse::<http::uri::Authority>()
        .map_err(|err| format!("invalid URL authority '{authority_str}': {err}"))?;

    let path_and_query = if after_auth.is_empty() {
        "/".to_string()
    } else if after_auth.starts_with('?') {
        format!("/{after_auth}")
    } else {
        after_auth.to_string()
    };

    path_and_query
        .parse::<http::uri::PathAndQuery>()
        .map_err(|err| format!("invalid URL path/query '{path_and_query}': {err}"))?;
    path_and_query
        .parse::<Uri>()
        .map_err(|err| format!("invalid URL path/query '{path_and_query}': {err}"))?;
    let full_uri = format!("{scheme}://{authority_str}{path_and_query}");
    full_uri
        .parse::<Uri>()
        .map_err(|err| format!("invalid URL '{raw}': {err}"))?;

    Ok(ParsedBreakpointUrl {
        scheme,
        host,
        port,
        path_and_query,
    })
}

pub fn has_forbidden_wire_control_char(s: &str) -> bool {
    s.bytes().any(|b| matches!(b, b'\r' | b'\n' | b'\0'))
}

fn is_response_hop_or_framing_header(name: &str) -> bool {
    name.starts_with(':')
        || name.eq_ignore_ascii_case("transfer-encoding")
        || name.eq_ignore_ascii_case("connection")
        || name.eq_ignore_ascii_case("keep-alive")
        || name.eq_ignore_ascii_case("proxy-connection")
        || name.eq_ignore_ascii_case("upgrade")
        || name.eq_ignore_ascii_case("proxy-authenticate")
        || name.eq_ignore_ascii_case("proxy-authorization")
}

/// Validate syntactic correctness and CRLF/NUL safety of a `BreakpointResolution`.
pub fn validate_resolution(
    phase: BreakpointPhase,
    resolution: &BreakpointResolution,
) -> Result<(), String> {
    match resolution {
        BreakpointResolution::Forward => Ok(()),
        BreakpointResolution::Abort { status_code } => {
            if let Some(code) = status_code
                && !(100..=599).contains(code)
            {
                return Err("abort status_code must be between 100 and 599".to_string());
            }
            Ok(())
        }
        BreakpointResolution::Modify {
            method,
            url,
            headers,
            cookies,
            status_code,
            body_text,
            body_base64,
        } => {
            if let Some(m) = method {
                let trimmed = m.trim();
                if trimmed.is_empty() {
                    return Err("method must not be empty".to_string());
                }
                Method::from_bytes(trimmed.to_ascii_uppercase().as_bytes())
                    .map_err(|err| format!("invalid HTTP method '{m}': {err}"))?;
            }
            if let Some(u) = url {
                if u.bytes().any(|b| !(0x20..0x7f).contains(&b)) {
                    return Err(
                        "url must not contain control characters or non-ASCII bytes".to_string()
                    );
                }
                let trimmed = u.trim();
                if trimmed.is_empty() {
                    return Err("url must not be empty".to_string());
                }
                parse_breakpoint_url(trimmed)?;
            }
            if let Some(code) = status_code
                && !(100..=599).contains(code)
            {
                return Err("status_code must be between 100 and 599".to_string());
            }
            if let Some(hdrs) = headers {
                for h in hdrs {
                    if !h.enabled {
                        continue;
                    }
                    if has_forbidden_wire_control_char(&h.key) {
                        return Err(
                            "header name must not contain CR, LF, or NUL characters".to_string()
                        );
                    }
                    if has_forbidden_wire_control_char(&h.value) {
                        return Err(format!(
                            "header value for '{}' must not contain CR, LF, or NUL characters",
                            h.key.trim()
                        ));
                    }
                }
            }
            if let Some(cks) = cookies {
                for c in cks {
                    if !c.enabled {
                        continue;
                    }
                    if has_forbidden_wire_control_char(&c.name) {
                        return Err(
                            "cookie name must not contain CR, LF, or NUL characters".to_string()
                        );
                    }
                    if c.name.contains(';') {
                        return Err(format!(
                            "cookie name '{}' must not contain ';'",
                            c.name.trim()
                        ));
                    }
                    if has_forbidden_wire_control_char(&c.value) {
                        return Err(format!(
                            "cookie value for '{}' must not contain CR, LF, or NUL characters",
                            c.name.trim()
                        ));
                    }
                }
            }
            if phase == BreakpointPhase::Request && (headers.is_some() || cookies.is_some()) {
                let effective = build_effective_compose_headers(
                    headers.as_deref().unwrap_or(&[]),
                    cookies.as_deref().unwrap_or(&[]),
                );
                for (k, v) in &effective {
                    HeaderName::from_bytes(k.as_bytes())
                        .map_err(|err| format!("invalid header name '{k}': {err}"))?;
                    HeaderValue::from_str(v)
                        .map_err(|err| format!("invalid header value for '{k}': {err}"))?;
                }
            } else if phase == BreakpointPhase::Response
                && let Some(hdrs) = headers
            {
                for h in hdrs {
                    if !h.enabled {
                        continue;
                    }
                    let key = h.key.trim();
                    if key.is_empty() || is_response_hop_or_framing_header(key) {
                        continue;
                    }
                    HeaderName::from_bytes(key.as_bytes())
                        .map_err(|err| format!("invalid response header name '{key}': {err}"))?;
                    HeaderValue::from_str(&h.value).map_err(|err| {
                        format!("invalid response header value for '{key}': {err}")
                    })?;
                }
            }
            if let Some(b64) = body_base64 {
                let decoded = BASE64_STANDARD
                    .decode(b64.trim())
                    .map_err(|err| format!("invalid body_base64: {err}"))?;
                if decoded.len() > MAX_BREAKPOINT_BODY_BYTES {
                    return Err(format!(
                        "mutated body exceeds maximum allowed size ({MAX_BREAKPOINT_BODY_BYTES} bytes)"
                    ));
                }
            } else if let Some(txt) = body_text
                && txt.len() > MAX_BREAKPOINT_BODY_BYTES
            {
                return Err(format!(
                    "mutated body exceeds maximum allowed size ({MAX_BREAKPOINT_BODY_BYTES} bytes)"
                ));
            }
            Ok(())
        }
    }
}

/// Lazily decompress (`gzip`/`deflate`/`br`/`zstd`) and render a UTF-8 or base64 preview for
/// a paused breakpoint payload.
#[must_use]
pub fn build_breakpoint_body_preview(
    raw_bytes: &[u8],
    content_encoding: Option<&str>,
    wire_truncated: bool,
) -> (Option<String>, Option<String>, bool) {
    if raw_bytes.is_empty() {
        return (None, None, wire_truncated);
    }

    let decoded = if is_uncompressed_encoding(content_encoding) {
        raw_bytes.to_vec()
    } else {
        decode_body_bytes(raw_bytes, content_encoding, DEFAULT_MAX_DECODED_BYTES)
            .unwrap_or_else(|_| raw_bytes.to_vec())
    };

    if decoded.is_empty() {
        return (Some(String::new()), None, wire_truncated);
    }

    let preview_truncated = wire_truncated || decoded.len() > MAX_BREAKPOINT_PREVIEW_BYTES;
    let slice = &decoded[..decoded.len().min(MAX_BREAKPOINT_PREVIEW_BYTES)];

    if slice.contains(&0) {
        return (None, Some(BASE64_STANDARD.encode(slice)), preview_truncated);
    }

    let utf8_opt = match std::str::from_utf8(slice) {
        Ok(s) => Some(s),
        Err(err) if err.error_len().is_none() && decoded.len() > MAX_BREAKPOINT_PREVIEW_BYTES => {
            std::str::from_utf8(&slice[..err.valid_up_to()]).ok()
        }
        Err(_) => None,
    };

    if let Some(text) = utf8_opt {
        let control_count = text
            .bytes()
            .filter(|&b| b < 0x20 && !matches!(b, b'\t' | b'\n' | b'\r' | 0x0c))
            .count();
        let is_binary = !text.is_empty() && control_count.saturating_mul(10) > text.len();
        if !is_binary {
            return (Some(text.to_string()), None, preview_truncated);
        }
    }

    (None, Some(BASE64_STANDARD.encode(slice)), preview_truncated)
}

/// Build effective response headers for a mutated response breakpoint, stripping CRLF/hop-by-hop
/// framing headers and recalculating `Content-Length` + stripping `Content-Encoding` whenever
/// the response body is mutated.
pub fn build_effective_response_headers(
    original: &[(String, String)],
    override_headers: Option<&[ComposeKeyValue]>,
    body_mutated: bool,
    new_body_len: usize,
) -> Result<Vec<(String, String)>, String> {
    let mut out = Vec::new();

    if let Some(hdrs) = override_headers {
        for h in hdrs {
            if !h.enabled {
                continue;
            }
            if has_forbidden_wire_control_char(&h.key) || has_forbidden_wire_control_char(&h.value)
            {
                return Err(
                    "response header must not contain CR, LF, or NUL characters".to_string()
                );
            }
            let key = h.key.trim();
            if key.is_empty() || is_response_hop_or_framing_header(key) {
                continue;
            }
            if key.eq_ignore_ascii_case("content-length") {
                continue;
            }
            if body_mutated && key.eq_ignore_ascii_case("content-encoding") {
                continue;
            }
            HeaderName::from_bytes(key.as_bytes())
                .map_err(|err| format!("invalid response header name '{key}': {err}"))?;
            HeaderValue::from_str(&h.value)
                .map_err(|err| format!("invalid response header value for '{key}': {err}"))?;
            out.push((key.to_string(), h.value.clone()));
        }
        out.push(("Content-Length".to_string(), new_body_len.to_string()));
        return Ok(out);
    }

    for (k, v) in original {
        if is_response_hop_or_framing_header(k) {
            continue;
        }
        if body_mutated
            && (k.eq_ignore_ascii_case("content-encoding")
                || k.eq_ignore_ascii_case("content-length"))
        {
            continue;
        }
        if !body_mutated && k.eq_ignore_ascii_case("content-length") {
            continue;
        }
        out.push((k.clone(), v.clone()));
    }
    out.push(("Content-Length".to_string(), new_body_len.to_string()));
    Ok(out)
}

#[derive(Debug, Clone)]
pub struct PausedBreakpointDraft {
    pub flow_id: u64,
    pub rule_id: String,
    pub phase: BreakpointPhase,
    pub method: String,
    pub url: String,
    pub request_headers: Vec<(String, String)>,
    pub request_body_utf8: Option<String>,
    pub request_body_base64: Option<String>,
    pub request_body_truncated: bool,
    pub status_code: Option<u16>,
    pub response_headers: Vec<(String, String)>,
    pub response_body_utf8: Option<String>,
    pub response_body_base64: Option<String>,
    pub response_body_truncated: bool,
}

#[derive(Clone)]
pub struct DisconnectCleanupCtx {
    pub store: Arc<FlowStore>,
    pub flow_id: FlowId,
    pub event_tx: broadcast::Sender<FlowRowSummary>,
    pub started_at: Instant,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PauseOutcome {
    Bypassed,
    Resolved(BreakpointResolution),
    TimedOut(BreakpointResolution),
}

struct BreakpointEntry {
    item: PausedBreakpointItem,
    tx: Option<oneshot::Sender<BreakpointResolution>>,
}

struct BreakpointManagerInner {
    breakpoints_enabled: bool,
    timeout_ms: u64,
    timeout_behavior: BreakpointTimeoutBehavior,
    next_seq: u64,
    paused: Vec<BreakpointEntry>,
}

/// Async `tokio::sync::oneshot` suspension queue for live mid-flight request & response breakpoints.
pub struct BreakpointManager {
    enabled: AtomicBool,
    paused_count: AtomicUsize,
    inner: Mutex<BreakpointManagerInner>,
}

impl std::fmt::Debug for BreakpointManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BreakpointManager").finish_non_exhaustive()
    }
}

impl Default for BreakpointManager {
    fn default() -> Self {
        Self::new()
    }
}

impl BreakpointManager {
    #[must_use]
    pub fn new() -> Self {
        Self {
            enabled: AtomicBool::new(true),
            paused_count: AtomicUsize::new(0),
            inner: Mutex::new(BreakpointManagerInner {
                breakpoints_enabled: true,
                timeout_ms: DEFAULT_BREAKPOINT_TIMEOUT_MS,
                timeout_behavior: BreakpointTimeoutBehavior::ForwardUnmodified,
                next_seq: 1,
                paused: Vec::new(),
            }),
        }
    }

    #[must_use]
    pub fn is_enabled(&self) -> bool {
        self.enabled.load(Ordering::Acquire)
    }

    /// Lock-free hot-path check for whether a new request or response is eligible to pause
    /// (`breakpoints_enabled && paused_count < MAX_CONCURRENT_PAUSED_BREAKPOINTS`).
    #[must_use]
    pub fn can_pause(&self) -> bool {
        self.enabled.load(Ordering::Acquire)
            && self.paused_count.load(Ordering::Acquire) < MAX_CONCURRENT_PAUSED_BREAKPOINTS
    }

    #[must_use]
    pub fn snapshot(&self) -> BreakpointsSnapshot {
        let guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        snapshot_from_inner(&guard)
    }

    pub fn update_settings(&self, req: UpdateBreakpointSettingsRequest) -> BreakpointsSnapshot {
        let (flushed_senders, snapshot) = {
            let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(ms) = req.timeout_ms {
                guard.timeout_ms = ms.clamp(MIN_BREAKPOINT_TIMEOUT_MS, MAX_BREAKPOINT_TIMEOUT_MS);
            }
            if let Some(behavior) = req.timeout_behavior {
                guard.timeout_behavior = behavior;
            }
            let mut flushed = Vec::new();
            if let Some(enabled) = req.breakpoints_enabled {
                guard.breakpoints_enabled = enabled;
                self.enabled.store(enabled, Ordering::Release);
                if !enabled {
                    for mut entry in guard.paused.drain(..) {
                        if let Some(tx) = entry.tx.take() {
                            flushed.push(tx);
                        }
                    }
                    self.paused_count
                        .store(guard.paused.len(), Ordering::Release);
                }
            }
            (flushed, snapshot_from_inner(&guard))
        };

        for tx in flushed_senders {
            let _ = tx.send(BreakpointResolution::Forward);
        }

        snapshot
    }

    pub fn resolve(
        &self,
        breakpoint_id: &str,
        resolution: BreakpointResolution,
    ) -> Result<BreakpointsSnapshot, BreakpointResolveError> {
        let (tx, snapshot) = {
            let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            let Some(pos) = guard
                .paused
                .iter()
                .position(|e| e.item.breakpoint_id == breakpoint_id)
            else {
                return Err(BreakpointResolveError::NotFound);
            };
            let phase = guard.paused[pos].item.phase;
            if let Err(err) = validate_resolution(phase, &resolution) {
                return Err(BreakpointResolveError::InvalidResolution(err));
            }
            let mut entry = guard.paused.remove(pos);
            self.paused_count
                .store(guard.paused.len(), Ordering::Release);
            let tx = entry.tx.take();
            (tx, snapshot_from_inner(&guard))
        };

        if let Some(sender) = tx {
            let _ = sender.send(resolution);
        }

        Ok(snapshot)
    }

    pub fn resume_all(&self, action: &str) -> Result<BreakpointsSnapshot, &'static str> {
        let resolution = match action.trim().to_ascii_lowercase().as_str() {
            "" | "forward" => BreakpointResolution::Forward,
            "abort" => BreakpointResolution::Abort { status_code: None },
            _ => return Err("invalid resume-all action: expected 'forward' or 'abort'"),
        };

        let (senders, snapshot) = {
            let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            let mut senders = Vec::with_capacity(guard.paused.len());
            for mut entry in guard.paused.drain(..) {
                if let Some(tx) = entry.tx.take() {
                    senders.push(tx);
                }
            }
            self.paused_count
                .store(guard.paused.len(), Ordering::Release);
            (senders, snapshot_from_inner(&guard))
        };

        for tx in senders {
            let _ = tx.send(resolution.clone());
        }

        Ok(snapshot)
    }

    fn remove_entry(&self, breakpoint_id: &str) -> Option<BreakpointTimeoutBehavior> {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let behavior = guard.timeout_behavior;
        if let Some(pos) = guard
            .paused
            .iter()
            .position(|e| e.item.breakpoint_id == breakpoint_id)
        {
            guard.paused.remove(pos);
            self.paused_count
                .store(guard.paused.len(), Ordering::Release);
            Some(behavior)
        } else {
            None
        }
    }

    /// Suspend a live flow in the breakpoint queue until resolved, disabled, resumed-all,
    /// timed out, or dropped by client socket disconnect.
    pub async fn pause_and_wait(
        self: &Arc<Self>,
        draft: PausedBreakpointDraft,
        disconnect_ctx: Option<DisconnectCleanupCtx>,
    ) -> PauseOutcome {
        let (breakpoint_id, timeout_ms, rx) = {
            let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            if !guard.breakpoints_enabled || guard.paused.len() >= MAX_CONCURRENT_PAUSED_BREAKPOINTS
            {
                return PauseOutcome::Bypassed;
            }
            let seq = guard.next_seq;
            guard.next_seq = guard.next_seq.saturating_add(1);
            let breakpoint_id = format!("bp-{seq}");
            let timeout_ms = guard.timeout_ms;
            let paused_at_unix_ms = now_unix_ms();
            let expires_at_unix_ms = paused_at_unix_ms.saturating_add(timeout_ms);
            let (tx, rx) = oneshot::channel();
            let item = PausedBreakpointItem {
                breakpoint_id: breakpoint_id.clone(),
                flow_id: draft.flow_id,
                rule_id: draft.rule_id,
                phase: draft.phase,
                paused_at_unix_ms,
                expires_at_unix_ms,
                method: draft.method,
                url: draft.url,
                request_headers: draft.request_headers,
                request_body_utf8: draft.request_body_utf8,
                request_body_base64: draft.request_body_base64,
                request_body_truncated: draft.request_body_truncated,
                status_code: draft.status_code,
                response_headers: draft.response_headers,
                response_body_utf8: draft.response_body_utf8,
                response_body_base64: draft.response_body_base64,
                response_body_truncated: draft.response_body_truncated,
            };
            guard.paused.push(BreakpointEntry { item, tx: Some(tx) });
            self.paused_count
                .store(guard.paused.len(), Ordering::Release);
            (breakpoint_id, timeout_ms, rx)
        };

        let mut guard = PauseGuard {
            manager: Arc::clone(self),
            breakpoint_id: breakpoint_id.clone(),
            active: true,
            disconnect_ctx,
        };

        let wait_res = tokio::time::timeout(Duration::from_millis(timeout_ms), rx).await;

        // Task was not cancelled; disarm disconnect abort so caller handles flow state cleanly.
        guard.disconnect_ctx = None;

        match wait_res {
            Ok(Ok(resolution)) => {
                guard.active = false;
                let _ = self.remove_entry(&breakpoint_id);
                PauseOutcome::Resolved(resolution)
            }
            Ok(Err(_)) => {
                guard.active = false;
                let _ = self.remove_entry(&breakpoint_id);
                PauseOutcome::Resolved(BreakpointResolution::Forward)
            }
            Err(_) => {
                guard.active = false;
                let behavior = self.remove_entry(&breakpoint_id).unwrap_or_else(|| {
                    let g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
                    g.timeout_behavior
                });
                let timeout_resolution = match behavior {
                    BreakpointTimeoutBehavior::ForwardUnmodified => BreakpointResolution::Forward,
                    BreakpointTimeoutBehavior::Abort504 => BreakpointResolution::Abort {
                        status_code: Some(504),
                    },
                };
                PauseOutcome::TimedOut(timeout_resolution)
            }
        }
    }
}

fn snapshot_from_inner(inner: &BreakpointManagerInner) -> BreakpointsSnapshot {
    BreakpointsSnapshot {
        breakpoints_enabled: inner.breakpoints_enabled,
        timeout_ms: inner.timeout_ms,
        timeout_behavior: inner.timeout_behavior,
        paused: inner.paused.iter().map(|e| e.item.clone()).collect(),
    }
}

struct PauseGuard {
    manager: Arc<BreakpointManager>,
    breakpoint_id: String,
    active: bool,
    disconnect_ctx: Option<DisconnectCleanupCtx>,
}

impl Drop for PauseGuard {
    fn drop(&mut self) {
        if self.active {
            let _ = self.manager.remove_entry(&self.breakpoint_id);
            if let Some(ctx) = self.disconnect_ctx.take() {
                let elapsed_ms =
                    u64::try_from(ctx.started_at.elapsed().as_millis()).unwrap_or(u64::MAX);
                if let Some(summary) = ctx.store.abort_flow(
                    ctx.flow_id,
                    None,
                    elapsed_ms,
                    FlowTiming {
                        dns_connect_ms: None,
                        ttfb_ms: None,
                        transfer_ms: None,
                        total_ms: Some(elapsed_ms),
                    },
                    Some("client disconnected while paused at breakpoint".to_string()),
                ) {
                    let _ = ctx.event_tx.send(summary);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use flate2::Compression;
    use flate2::write::GzEncoder;

    use super::*;

    fn sample_draft(flow_id: u64, phase: BreakpointPhase) -> PausedBreakpointDraft {
        PausedBreakpointDraft {
            flow_id,
            rule_id: "bp-1".to_string(),
            phase,
            method: "POST".to_string(),
            url: "https://api.test/v1/orders".to_string(),
            request_headers: vec![("Content-Type".to_string(), "application/json".to_string())],
            request_body_utf8: Some(r#"{"item":"book"}"#.to_string()),
            request_body_base64: None,
            request_body_truncated: false,
            status_code: None,
            response_headers: Vec::new(),
            response_body_utf8: None,
            response_body_base64: None,
            response_body_truncated: false,
        }
    }

    #[tokio::test]
    async fn disabling_breakpoints_flushes_all_paused_items_forward() {
        let mgr = Arc::new(BreakpointManager::new());
        let mgr_task = Arc::clone(&mgr);
        let waiter = tokio::spawn(async move {
            mgr_task
                .pause_and_wait(sample_draft(1, BreakpointPhase::Request), None)
                .await
        });

        // Wait until item appears in paused snapshot
        for _ in 0..50 {
            if !mgr.snapshot().paused.is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(mgr.snapshot().paused.len(), 1);

        let snap = mgr.update_settings(UpdateBreakpointSettingsRequest {
            breakpoints_enabled: Some(false),
            timeout_ms: None,
            timeout_behavior: None,
        });
        assert!(!snap.breakpoints_enabled);
        assert!(snap.paused.is_empty());

        let outcome = waiter.await;
        assert!(matches!(
            outcome,
            Ok(PauseOutcome::Resolved(BreakpointResolution::Forward))
        ));
    }

    #[tokio::test]
    async fn dropping_waiter_future_cleans_up_paused_entry_immediately() {
        let mgr = Arc::new(BreakpointManager::new());
        let mgr_task = Arc::clone(&mgr);
        let waiter = tokio::spawn(async move {
            mgr_task
                .pause_and_wait(sample_draft(7, BreakpointPhase::Request), None)
                .await
        });

        for _ in 0..50 {
            if !mgr.snapshot().paused.is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(mgr.snapshot().paused.len(), 1);

        waiter.abort();
        let _ = waiter.await;
        assert!(mgr.snapshot().paused.is_empty());
    }

    #[test]
    fn auto_decompresses_gzip_preview_and_reframes_mutated_response_headers()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(br#"{"hello":"gzip"}"#)?;
        let gz_bytes = encoder.finish()?;

        let (utf8, b64, truncated) = build_breakpoint_body_preview(&gz_bytes, Some("gzip"), false);
        assert_eq!(utf8.as_deref(), Some(r#"{"hello":"gzip"}"#));
        assert!(b64.is_none());
        assert!(!truncated);

        let orig_headers = vec![
            ("Content-Type".to_string(), "application/json".to_string()),
            ("Content-Encoding".to_string(), "gzip".to_string()),
            ("Transfer-Encoding".to_string(), "chunked".to_string()),
            ("X-Trace".to_string(), "abc".to_string()),
        ];
        let reframed = build_effective_response_headers(&orig_headers, None, true, 20)?;
        assert!(
            !reframed
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("content-encoding"))
        );
        assert!(
            !reframed
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("transfer-encoding"))
        );
        assert!(
            reframed
                .iter()
                .any(|(k, v)| k.eq_ignore_ascii_case("content-length") && v == "20")
        );
        assert!(
            reframed
                .iter()
                .any(|(k, v)| k.eq_ignore_ascii_case("x-trace") && v == "abc")
        );
        Ok(())
    }

    #[test]
    fn rejects_crlf_injection_and_invalid_status_codes() {
        let bad_hdr = BreakpointResolution::Modify {
            method: None,
            url: None,
            headers: Some(vec![ComposeKeyValue {
                key: "X-Test".to_string(),
                value: "ok\r\nEvil: injected".to_string(),
                enabled: true,
            }]),
            cookies: None,
            status_code: None,
            body_text: None,
            body_base64: None,
        };
        assert!(validate_resolution(BreakpointPhase::Request, &bad_hdr).is_err());

        let bad_status = BreakpointResolution::Modify {
            method: None,
            url: None,
            headers: None,
            cookies: None,
            status_code: Some(999),
            body_text: None,
            body_base64: None,
        };
        assert!(validate_resolution(BreakpointPhase::Response, &bad_status).is_err());
    }

    #[test]
    fn timeout_behavior_serializes_exact_locked_snake_case() -> Result<(), serde_json::Error> {
        assert_eq!(
            serde_json::to_string(&BreakpointTimeoutBehavior::ForwardUnmodified)?,
            "\"forward_unmodified\""
        );
        assert_eq!(
            serde_json::to_string(&BreakpointTimeoutBehavior::Abort504)?,
            "\"abort504\""
        );
        Ok(())
    }

    #[tokio::test]
    async fn atomic_can_pause_tracks_enabled_and_64_cap_lock_free() {
        let mgr = Arc::new(BreakpointManager::new());
        assert!(mgr.is_enabled());
        assert!(mgr.can_pause());

        mgr.update_settings(UpdateBreakpointSettingsRequest {
            breakpoints_enabled: Some(false),
            timeout_ms: None,
            timeout_behavior: None,
        });
        assert!(!mgr.is_enabled());
        assert!(!mgr.can_pause());

        mgr.update_settings(UpdateBreakpointSettingsRequest {
            breakpoints_enabled: Some(true),
            timeout_ms: Some(30_000),
            timeout_behavior: None,
        });
        assert!(mgr.is_enabled());
        assert!(mgr.can_pause());

        let mut handles = Vec::with_capacity(MAX_CONCURRENT_PAUSED_BREAKPOINTS);
        for i in 0..MAX_CONCURRENT_PAUSED_BREAKPOINTS {
            let m = Arc::clone(&mgr);
            handles.push(tokio::spawn(async move {
                m.pause_and_wait(sample_draft((i + 1) as u64, BreakpointPhase::Request), None)
                    .await
            }));
        }

        for _ in 0..100 {
            if mgr.snapshot().paused.len() == MAX_CONCURRENT_PAUSED_BREAKPOINTS {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(
            mgr.snapshot().paused.len(),
            MAX_CONCURRENT_PAUSED_BREAKPOINTS
        );
        assert!(mgr.is_enabled());
        assert!(!mgr.can_pause());

        // 65th item must bypass immediately
        let bypassed = mgr
            .pause_and_wait(sample_draft(999, BreakpointPhase::Request), None)
            .await;
        assert_eq!(bypassed, PauseOutcome::Bypassed);

        // Resolving 1 re-opens a slot
        let first_id = mgr.snapshot().paused[0].breakpoint_id.clone();
        assert!(
            mgr.resolve(&first_id, BreakpointResolution::Forward)
                .is_ok()
        );
        assert!(mgr.can_pause());

        // Resume all clears everything
        assert!(mgr.resume_all("forward").is_ok());
        assert!(mgr.can_pause());
        for h in handles {
            let _ = h.await;
        }
    }

    #[test]
    fn parse_breakpoint_url_rejects_control_chars_spaces_and_malformed_authorities() {
        // Valid URLs
        let ok_dns = parse_breakpoint_url("https://api.example.com:8443/v1/orders?ok=1");
        assert!(ok_dns.is_ok());
        let ok_v6 = parse_breakpoint_url("http://[::1]:8080/health");
        assert!(ok_v6.is_ok());

        // Rejected: CRLF injection in authority/path, trailing CR/LF, NUL, unescaped spaces, non-ASCII
        for bad in [
            "https://evil.test\r\nX-Injected: 1\r\n/path",
            "https://evil.test/path\r\n",
            "https://evil.test/path\0null",
            "https://api.test/path with spaces",
            "https://api.test/v1?q=hello world",
            "https://api.test/non-ascii-é",
            "http://::1:8080/unbracketed",
            "http://foo:bar:baz/path",
            "http://foo[bar]/path",
            "https://[not-ipv6]/path",
            "https://api.test/bad<char>",
            "https://bad$host/path",
        ] {
            assert!(
                parse_breakpoint_url(bad).is_err(),
                "expected URL '{bad}' to be rejected"
            );
        }
    }
}
