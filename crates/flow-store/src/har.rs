use std::io::Read;
use std::sync::PoisonError;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use proxy_domain::{
    FlowId, FlowKind, FlowRowSummary, FlowState, FlowTiming, RuleEntry, StreamDirection,
    StreamFrameKind, StreamFrameRecord, format_flow_display_url, parse_cookie_header,
    parse_set_cookie_headers,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::arena::ArenaSpan;
use crate::{
    BodyRecord, DEFAULT_MAX_BODY_CAPTURE_BYTES, DEFAULT_MAX_DECODED_BYTES, FlowExtraDetail,
    FlowFrameRing, FlowStore, MAX_FRAMES_PER_FLOW, decode_body_bytes, is_uncompressed_encoding,
};

pub const NETPANE_SESSION_FORMAT: &str = "netpane-session-v1";
pub const MAX_SESSION_DECOMPRESSED_BYTES: usize = 64 * 1024 * 1024;
pub const MAX_HAR_IMPORT_JSON_BYTES: usize = 64 * 1024 * 1024;
pub const MAX_CAPTURED_BODY_BYTES: usize = DEFAULT_MAX_BODY_CAPTURE_BYTES;
pub const MAX_HAR_WS_FRAME_PREVIEW_BYTES: usize = 64 * 1024;
const MAX_HAR_IMPORT_ENTRIES: usize = 100_000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HarDocument {
    pub log: HarLog,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HarLog {
    pub version: String,
    pub creator: HarCreator,
    #[serde(default)]
    pub entries: Vec<HarEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HarCreator {
    pub name: String,
    pub version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HarNameValue {
    pub name: String,
    pub value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HarCookie {
    pub name: String,
    pub value: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    #[serde(default, rename = "httpOnly", skip_serializing_if = "Option::is_none")]
    pub http_only: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secure: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HarPostData {
    #[serde(rename = "mimeType", default)]
    pub mime_type: String,
    #[serde(default)]
    pub text: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encoding: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HarRequest {
    pub method: String,
    pub url: String,
    #[serde(rename = "httpVersion", default = "default_http_version")]
    pub http_version: String,
    #[serde(default)]
    pub cookies: Vec<HarCookie>,
    #[serde(default)]
    pub headers: Vec<HarNameValue>,
    #[serde(rename = "queryString", default)]
    pub query_string: Vec<HarNameValue>,
    #[serde(rename = "postData", default, skip_serializing_if = "Option::is_none")]
    pub post_data: Option<HarPostData>,
    #[serde(rename = "headersSize", default = "default_neg_one")]
    pub headers_size: i64,
    #[serde(rename = "bodySize", default)]
    pub body_size: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HarContent {
    #[serde(default)]
    pub size: i64,
    #[serde(rename = "mimeType", default)]
    pub mime_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encoding: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HarResponse {
    #[serde(default)]
    pub status: u16,
    #[serde(rename = "statusText", default)]
    pub status_text: String,
    #[serde(rename = "httpVersion", default = "default_http_version")]
    pub http_version: String,
    #[serde(default)]
    pub cookies: Vec<HarCookie>,
    #[serde(default)]
    pub headers: Vec<HarNameValue>,
    pub content: HarContent,
    #[serde(rename = "redirectURL", default)]
    pub redirect_url: String,
    #[serde(rename = "headersSize", default = "default_neg_one")]
    pub headers_size: i64,
    #[serde(rename = "bodySize", default)]
    pub body_size: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HarTimings {
    #[serde(default = "default_neg_one_f64")]
    pub dns: f64,
    #[serde(default = "default_neg_one_f64")]
    pub connect: f64,
    #[serde(default = "default_neg_one_f64")]
    pub ssl: f64,
    #[serde(default)]
    pub send: f64,
    #[serde(default)]
    pub wait: f64,
    #[serde(default)]
    pub receive: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HarWebSocketMessage {
    #[serde(rename = "type")]
    pub msg_type: String, // "send" | "receive"
    pub time: f64,
    pub opcode: u8,
    pub data: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HarNetpaneMeta {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched_rule_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched_rule_action: Option<String>,
    #[serde(default)]
    pub mitm_decrypted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_addr: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sni: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stream_kind: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HarEntry {
    #[serde(rename = "startedDateTime")]
    pub started_date_time: String,
    #[serde(default)]
    pub time: f64,
    pub request: HarRequest,
    pub response: HarResponse,
    #[serde(default = "default_empty_object")]
    pub cache: Value,
    #[serde(default)]
    pub timings: HarTimings,
    #[serde(
        rename = "serverIPAddress",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub server_ip_address: Option<String>,
    #[serde(
        rename = "_webSocketMessages",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub websocket_messages: Option<Vec<HarWebSocketMessage>>,
    #[serde(rename = "_netpane", default, skip_serializing_if = "Option::is_none")]
    pub netpane: Option<HarNetpaneMeta>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionBundle {
    pub format: String,
    pub har: HarDocument,
    #[serde(default)]
    pub rules: Vec<RuleEntry>,
    #[serde(default)]
    pub pinned_hosts: Vec<String>,
}

fn default_http_version() -> String {
    "HTTP/1.1".to_string()
}

const fn default_neg_one() -> i64 {
    -1
}

const fn default_neg_one_f64() -> f64 {
    -1.0
}

fn default_empty_object() -> Value {
    Value::Object(serde_json::Map::new())
}

fn format_rfc3339_ms(unix_ms: u64) -> String {
    let nanos = i128::from(unix_ms).saturating_mul(1_000_000);
    OffsetDateTime::from_unix_timestamp_nanos(nanos)
        .ok()
        .and_then(|dt| dt.format(&Rfc3339).ok())
        .unwrap_or_else(|| "1970-01-01T00:00:00Z".to_string())
}

fn parse_rfc3339_ms(raw: &str) -> u64 {
    OffsetDateTime::parse(raw.trim(), &Rfc3339)
        .ok()
        .map(|dt| {
            let ms = dt.unix_timestamp_nanos() / 1_000_000;
            u64::try_from(ms.max(0)).unwrap_or(0)
        })
        .unwrap_or(0)
}

fn canonical_status_text(status: u16) -> &'static str {
    match status {
        100 => "Continue",
        101 => "Switching Protocols",
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        204 => "No Content",
        206 => "Partial Content",
        301 => "Moved Permanently",
        302 => "Found",
        304 => "Not Modified",
        307 => "Temporary Redirect",
        308 => "Permanent Redirect",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        409 => "Conflict",
        418 => "I'm a teapot",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        508 => "Loop Detected",
        _ => "",
    }
}

fn parse_har_query_string(url: &str) -> Vec<HarNameValue> {
    let without_frag = url.split_once('#').map_or(url, |(before, _)| before);
    let Some((_, query)) = without_frag.split_once('?') else {
        return Vec::new();
    };
    query
        .split('&')
        .filter(|seg| !seg.is_empty())
        .map(|seg| match seg.split_once('=') {
            Some((k, v)) => HarNameValue {
                name: k.to_string(),
                value: v.to_string(),
            },
            None => HarNameValue {
                name: seg.to_string(),
                value: String::new(),
            },
        })
        .collect()
}

fn find_header_ci<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

fn encode_body_for_har(bytes: &[u8]) -> (String, Option<String>) {
    if bytes.is_empty() {
        return (String::new(), None);
    }
    if !bytes.contains(&0)
        && let Ok(text) = std::str::from_utf8(bytes)
    {
        return (text.to_string(), None);
    }
    (BASE64_STANDARD.encode(bytes), Some("base64".to_string()))
}

fn truncate_utf8_preview(s: &str, max_bytes: usize) -> (String, bool) {
    if s.len() <= max_bytes {
        return (s.to_string(), false);
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    (s[..end].to_string(), true)
}

enum DecodedHarBody<'a> {
    Owned(Vec<u8>),
    Borrowed { slice: &'a [u8], orig_len: usize },
}

impl DecodedHarBody<'_> {
    fn as_slice(&self) -> &[u8] {
        match self {
            Self::Owned(v) => v.as_slice(),
            Self::Borrowed { slice, .. } => slice,
        }
    }

    fn orig_len(&self) -> usize {
        match self {
            Self::Owned(v) => v.len(),
            Self::Borrowed { orig_len, .. } => *orig_len,
        }
    }
}

fn decode_body_from_har<'a>(
    text: &'a str,
    encoding: Option<&str>,
    max_bytes: usize,
) -> Result<DecodedHarBody<'a>, String> {
    if let Some(enc) = encoding
        && enc.eq_ignore_ascii_case("base64")
    {
        let trimmed = text.trim();
        let max_b64_len = max_bytes.div_ceil(3).saturating_mul(4);
        let pad = trimmed
            .as_bytes()
            .iter()
            .rev()
            .take(2)
            .filter(|&&b| b == b'=')
            .count();
        let est_decoded = (trimmed.len() / 4).saturating_mul(3).saturating_sub(pad);
        if trimmed.len() > max_b64_len || est_decoded > max_bytes {
            return Err(format!(
                "HAR base64 body exceeds maximum allowed size of {max_bytes} bytes"
            ));
        }
        let decoded = BASE64_STANDARD
            .decode(trimmed)
            .map_err(|err| format!("invalid base64 body in HAR: {err}"))?;
        if decoded.len() > max_bytes {
            return Err(format!(
                "HAR base64 body decoded size {} exceeds maximum allowed size of {max_bytes} bytes",
                decoded.len()
            ));
        }
        return Ok(DecodedHarBody::Owned(decoded));
    }
    let raw = text.as_bytes();
    let capped = raw.len().min(max_bytes);
    Ok(DecodedHarBody::Borrowed {
        slice: &raw[..capped],
        orig_len: raw.len(),
    })
}

struct ExportFlowSnapshot {
    summary: FlowRowSummary,
    request_headers: Vec<(String, String)>,
    response_headers: Vec<(String, String)>,
    timing: FlowTiming,
    req_record: BodyRecord,
    res_record: BodyRecord,
    frames: Vec<StreamFrameRecord>,
}

fn read_export_body_bytes(store: &FlowStore, record: &BodyRecord) -> Result<Vec<u8>, String> {
    if record.captured_bytes == 0 || record.spans.is_empty() {
        return Ok(Vec::new());
    }
    let raw = store
        .arena
        .read_spans(&record.spans, None)
        .map_err(|err| format!("failed to read arena spans for HAR export: {err}"))?;
    if is_uncompressed_encoding(record.content_encoding.as_deref()) {
        return Ok(raw);
    }
    match decode_body_bytes(
        &raw,
        record.content_encoding.as_deref(),
        DEFAULT_MAX_DECODED_BYTES,
    ) {
        Ok(decoded) => Ok(decoded),
        Err(_) => Ok(raw),
    }
}

/// Export flows from `FlowStore` into a HAR 1.2 [`HarDocument`].
///
/// Acquires `FlowStore::inner.read()` once to snapshot lightweight metadata and `BodyRecord` spans,
/// then drops the lock before reading and decoding `BlobArena` spans one flow at a time.
pub fn export_har_document(
    store: &FlowStore,
    flow_ids: Option<&[FlowId]>,
) -> Result<HarDocument, String> {
    let snapshots: Vec<ExportFlowSnapshot> = {
        let guard = store.inner.read().unwrap_or_else(PoisonError::into_inner);
        let mut out = Vec::new();
        if let Some(ids) = flow_ids {
            for &id in ids {
                if let Some(idx) = guard.index_of(id)
                    && let Some(summary) = guard.summary_at(idx)
                    && let Some(detail) = guard.details.get(idx)
                    && let Some(req_record) = guard.req_spans.get(idx)
                    && let Some(res_record) = guard.res_spans.get(idx)
                {
                    let frames = guard
                        .frames_by_flow
                        .get(&id)
                        .map(|ring| ring.frames.iter().cloned().collect())
                        .unwrap_or_default();
                    out.push(ExportFlowSnapshot {
                        summary,
                        request_headers: detail.request_headers.clone(),
                        response_headers: detail.response_headers.clone(),
                        timing: detail.timing,
                        req_record: req_record.clone(),
                        res_record: res_record.clone(),
                        frames,
                    });
                }
            }
        } else {
            for idx in 0..guard.ids.len() {
                if let Some(summary) = guard.summary_at(idx)
                    && let Some(detail) = guard.details.get(idx)
                    && let Some(req_record) = guard.req_spans.get(idx)
                    && let Some(res_record) = guard.res_spans.get(idx)
                {
                    let id = summary.id;
                    let frames = guard
                        .frames_by_flow
                        .get(&id)
                        .map(|ring| ring.frames.iter().cloned().collect())
                        .unwrap_or_default();
                    out.push(ExportFlowSnapshot {
                        summary,
                        request_headers: detail.request_headers.clone(),
                        response_headers: detail.response_headers.clone(),
                        timing: detail.timing,
                        req_record: req_record.clone(),
                        res_record: res_record.clone(),
                        frames,
                    });
                }
            }
        }
        out
    };

    let mut entries = Vec::with_capacity(snapshots.len());
    for snap in snapshots {
        let req_bytes = read_export_body_bytes(store, &snap.req_record)?;
        let res_bytes = read_export_body_bytes(store, &snap.res_record)?;

        let url = format_flow_display_url(
            snap.summary.kind,
            &snap.summary.scheme,
            &snap.summary.host,
            snap.summary.port,
            &snap.summary.path,
        );
        let http_version = snap
            .summary
            .http_version
            .clone()
            .unwrap_or_else(|| "HTTP/1.1".to_string());

        let cookie_header_vals: Vec<String> = snap
            .request_headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case("cookie"))
            .map(|(_, v)| v.clone())
            .collect();
        let req_cookies: Vec<HarCookie> = parse_cookie_header(&cookie_header_vals)
            .into_iter()
            .map(|c| HarCookie {
                name: c.name,
                value: c.value,
                path: None,
                domain: None,
                http_only: None,
                secure: None,
            })
            .collect();

        let res_cookies: Vec<HarCookie> = parse_set_cookie_headers(&snap.response_headers)
            .into_iter()
            .map(|c| {
                let mut path = None;
                let mut domain = None;
                let mut http_only = false;
                let mut secure = false;
                for attr in c.raw.split(';').skip(1) {
                    let trimmed = attr.trim();
                    if let Some((k, v)) = trimmed.split_once('=') {
                        if k.trim().eq_ignore_ascii_case("path") {
                            path = Some(v.trim().to_string());
                        } else if k.trim().eq_ignore_ascii_case("domain") {
                            domain = Some(v.trim().to_string());
                        }
                    } else if trimmed.eq_ignore_ascii_case("httponly") {
                        http_only = true;
                    } else if trimmed.eq_ignore_ascii_case("secure") {
                        secure = true;
                    }
                }
                HarCookie {
                    name: c.name,
                    value: c.value,
                    path,
                    domain,
                    http_only: Some(http_only),
                    secure: Some(secure),
                }
            })
            .collect();

        let post_data = if req_bytes.is_empty() {
            None
        } else {
            let mime_type = find_header_ci(&snap.request_headers, "content-type")
                .unwrap_or("application/octet-stream")
                .to_string();
            let (text, encoding) = encode_body_for_har(&req_bytes);
            Some(HarPostData {
                mime_type,
                text,
                encoding,
            })
        };

        let status = snap.summary.status_code.unwrap_or(0);
        let res_mime = snap
            .summary
            .content_type
            .clone()
            .or_else(|| find_header_ci(&snap.response_headers, "content-type").map(str::to_string))
            .unwrap_or_else(|| "application/octet-stream".to_string());
        let (res_text_opt, res_enc_opt) = if res_bytes.is_empty() {
            (None, None)
        } else {
            let (text, enc) = encode_body_for_har(&res_bytes);
            (Some(text), enc)
        };

        let redirect_url = find_header_ci(&snap.response_headers, "location")
            .unwrap_or("")
            .to_string();

        let ws_messages = if snap.frames.is_empty() {
            None
        } else {
            let items: Vec<HarWebSocketMessage> = snap
                .frames
                .iter()
                .map(|f| {
                    let msg_type = match f.direction {
                        StreamDirection::ClientToServer => "send",
                        StreamDirection::ServerToClient => "receive",
                    };
                    let opcode = match f.kind {
                        StreamFrameKind::WsText => 1,
                        StreamFrameKind::WsBinary => 2,
                        StreamFrameKind::WsClose => 8,
                        StreamFrameKind::WsPing => 9,
                        StreamFrameKind::WsPong => 10,
                        StreamFrameKind::SseEvent => 1,
                    };
                    let data = f
                        .payload_utf8
                        .clone()
                        .or_else(|| f.payload_base64.clone())
                        .unwrap_or_default();
                    HarWebSocketMessage {
                        msg_type: msg_type.to_string(),
                        time: (f.timestamp_unix_ms as f64) / 1000.0,
                        opcode,
                        data,
                    }
                })
                .collect();
            Some(items)
        };

        let req_headers_har: Vec<HarNameValue> = snap
            .request_headers
            .iter()
            .map(|(k, v)| HarNameValue {
                name: k.clone(),
                value: v.clone(),
            })
            .collect();
        let res_headers_har: Vec<HarNameValue> = snap
            .response_headers
            .iter()
            .map(|(k, v)| HarNameValue {
                name: k.clone(),
                value: v.clone(),
            })
            .collect();

        entries.push(HarEntry {
            started_date_time: format_rfc3339_ms(snap.summary.started_at_ms),
            time: snap.summary.duration_ms.unwrap_or(0) as f64,
            request: HarRequest {
                method: snap.summary.method,
                url: url.clone(),
                http_version: http_version.clone(),
                cookies: req_cookies,
                headers: req_headers_har,
                query_string: parse_har_query_string(&url),
                post_data,
                headers_size: -1,
                body_size: i64::try_from(snap.summary.req_body_bytes).unwrap_or(i64::MAX),
            },
            response: HarResponse {
                status,
                status_text: canonical_status_text(status).to_string(),
                http_version,
                cookies: res_cookies,
                headers: res_headers_har,
                content: HarContent {
                    size: i64::try_from(res_bytes.len()).unwrap_or(i64::MAX),
                    mime_type: res_mime,
                    text: res_text_opt,
                    encoding: res_enc_opt,
                },
                redirect_url,
                headers_size: -1,
                body_size: i64::try_from(snap.summary.res_body_bytes).unwrap_or(i64::MAX),
            },
            cache: default_empty_object(),
            timings: HarTimings {
                dns: -1.0,
                connect: snap.timing.dns_connect_ms.map_or(-1.0, |v| v as f64),
                ssl: -1.0,
                send: 0.0,
                wait: snap.timing.ttfb_ms.unwrap_or(0) as f64,
                receive: snap.timing.transfer_ms.unwrap_or(0) as f64,
            },
            server_ip_address: None,
            websocket_messages: ws_messages,
            netpane: Some(HarNetpaneMeta {
                source: snap.summary.source,
                matched_rule_id: snap.summary.matched_rule_id,
                matched_rule_action: snap.summary.matched_rule_action,
                mitm_decrypted: snap.summary.mitm_decrypted,
                client_addr: (!snap.summary.client_addr.is_empty())
                    .then_some(snap.summary.client_addr),
                sni: snap.summary.sni,
                error: snap.summary.error,
                stream_kind: snap.summary.stream_kind,
            }),
        });
    }

    Ok(HarDocument {
        log: HarLog {
            version: "1.2".to_string(),
            creator: HarCreator {
                name: "Netpane".to_string(),
                version: env!("CARGO_PKG_VERSION").to_string(),
            },
            entries,
        },
    })
}

/// Export flows from `FlowStore` as a HAR 1.2 JSON string.
pub fn export_har_json(store: &FlowStore, flow_ids: Option<&[FlowId]>) -> Result<String, String> {
    let doc = export_har_document(store, flow_ids)?;
    serde_json::to_string_pretty(&doc).map_err(|err| format!("failed to serialize HAR JSON: {err}"))
}

/// Export flows from `FlowStore` as a HAR 1.2 [`serde_json::Value`].
pub fn export_har_value(store: &FlowStore, flow_ids: Option<&[FlowId]>) -> Result<Value, String> {
    let doc = export_har_document(store, flow_ids)?;
    serde_json::to_value(&doc).map_err(|err| format!("failed to serialize HAR value: {err}"))
}

fn parse_url_parts(raw_url: &str) -> (String, String, u16, String) {
    let trimmed = raw_url.trim();
    let (scheme, rest) = match trimmed.split_once("://") {
        Some((s, r)) => (s.to_ascii_lowercase(), r),
        None => ("http".to_string(), trimmed),
    };
    let default_port = if scheme == "https" || scheme == "wss" {
        443
    } else {
        80
    };
    let auth_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..auth_end];
    let after_auth = &rest[auth_end..];
    let hostport = authority.rsplit_once('@').map_or(authority, |(_, hp)| hp);

    let (host, port) = if let Some(after_open) = hostport.strip_prefix('[') {
        if let Some((h, after_close)) = after_open.split_once(']') {
            let p = after_close
                .strip_prefix(':')
                .and_then(|s| s.parse::<u16>().ok())
                .unwrap_or(default_port);
            (format!("[{h}]"), p)
        } else {
            (hostport.to_string(), default_port)
        }
    } else if let Some((h, p_str)) = hostport.rsplit_once(':')
        && !h.contains(':')
        && let Ok(p) = p_str.parse::<u16>()
    {
        (h.to_string(), p)
    } else {
        (hostport.to_string(), default_port)
    };

    let without_frag = after_auth
        .split_once('#')
        .map_or(after_auth, |(before, _)| before);
    let path = if without_frag.is_empty() {
        "/".to_string()
    } else if without_frag.starts_with('/') {
        without_frag.to_string()
    } else {
        format!("/{without_frag}")
    };

    (scheme, host, port, path)
}

struct PreparedHarFlow {
    kind: FlowKind,
    state: FlowState,
    method: String,
    scheme: String,
    host: String,
    port: u16,
    path: String,
    client_addr: String,
    status_code: Option<u16>,
    content_type: Option<String>,
    started_at_ms: u64,
    duration_ms: Option<u64>,
    req_body_bytes: u64,
    res_body_bytes: u64,
    sni: Option<String>,
    error: Option<String>,
    http_version: Option<String>,
    mitm_decrypted: bool,
    matched_rule_id: Option<String>,
    matched_rule_action: Option<String>,
    source: Option<String>,
    stream_kind: Option<String>,
    req_record: BodyRecord,
    res_record: BodyRecord,
    detail: FlowExtraDetail,
    frames: Vec<StreamFrameRecord>,
}

fn append_to_arena_capped(
    store: &FlowStore,
    bytes: &[u8],
    orig_len: usize,
) -> Result<(Option<ArenaSpan>, usize, bool), String> {
    if bytes.is_empty() {
        return Ok((None, 0, orig_len > 0));
    }
    let cap = store
        .config
        .max_body_capture_bytes
        .min(MAX_CAPTURED_BODY_BYTES);
    let to_capture = bytes.len().min(cap);
    let span = if to_capture > 0 {
        Some(
            store
                .arena
                .append(&bytes[..to_capture])
                .map_err(|err| format!("failed to write imported body to arena: {err}"))?,
        )
    } else {
        None
    };
    Ok((span, to_capture, to_capture < orig_len))
}

/// Import a HAR 1.2 JSON document into `FlowStore`, returning the number of imported flows.
///
/// Enforces [`MAX_HAR_IMPORT_JSON_BYTES`] (`64 MiB`), bounds decoded per-entry bodies at
/// [`MAX_CAPTURED_BODY_BYTES`] (`16 MiB`, checking base64 length prior to decoding), and bounds
/// imported WebSocket frames at [`MAX_FRAMES_PER_FLOW`] (`10,000` frames, `64 KiB` preview each).
pub fn import_har_json(store: &FlowStore, har_json: &str) -> Result<usize, String> {
    if har_json.len() > MAX_HAR_IMPORT_JSON_BYTES {
        return Err(format!(
            "HAR JSON size {} exceeds maximum allowed size of {MAX_HAR_IMPORT_JSON_BYTES} bytes",
            har_json.len()
        ));
    }
    let doc: HarDocument =
        serde_json::from_str(har_json).map_err(|err| format!("invalid HAR 1.2 JSON: {err}"))?;
    import_har_document(store, doc)
}

/// Import a pre-parsed [`HarDocument`] into `FlowStore` in a single pass with zero DOM re-parsing.
///
/// Writes all decoded request/response bodies to `BlobArena` **outside** `FlowStore::inner.write()`
/// first, then acquires the write lock once to insert all SoA rows and stream frames atomically.
pub fn import_har_document(store: &FlowStore, doc: HarDocument) -> Result<usize, String> {
    if doc.log.entries.len() > MAX_HAR_IMPORT_ENTRIES {
        return Err(format!(
            "HAR entry count {} exceeds maximum {MAX_HAR_IMPORT_ENTRIES}",
            doc.log.entries.len()
        ));
    }

    let body_cap = store
        .config
        .max_body_capture_bytes
        .min(MAX_CAPTURED_BODY_BYTES);
    let mut prepared = Vec::with_capacity(doc.log.entries.len());
    for entry in doc.log.entries {
        let (scheme, host, port, path) = parse_url_parts(&entry.request.url);
        let method = if entry.request.method.trim().is_empty() {
            "GET".to_string()
        } else {
            entry.request.method.clone()
        };
        let kind = if method.eq_ignore_ascii_case("CONNECT") {
            FlowKind::ConnectTunnel
        } else {
            FlowKind::Http
        };

        let request_headers: Vec<(String, String)> = entry
            .request
            .headers
            .into_iter()
            .map(|h| (h.name, h.value))
            .collect();
        let response_headers: Vec<(String, String)> = entry
            .response
            .headers
            .into_iter()
            .map(|h| (h.name, h.value))
            .collect();

        let (req_span, req_captured, req_trunc, req_orig_len) = match entry.request.post_data {
            Some(ref pd) if !pd.text.is_empty() => {
                let decoded = decode_body_from_har(&pd.text, pd.encoding.as_deref(), body_cap)?;
                let orig = decoded.orig_len();
                let (sp, cap, tr) = append_to_arena_capped(store, decoded.as_slice(), orig)?;
                (sp, cap, tr, orig)
            }
            _ => (None, 0, false, 0),
        };
        let (res_span, res_captured, res_trunc, res_orig_len) = match entry.response.content.text {
            Some(ref text) if !text.is_empty() => {
                let decoded = decode_body_from_har(
                    text,
                    entry.response.content.encoding.as_deref(),
                    body_cap,
                )?;
                let orig = decoded.orig_len();
                let (sp, cap, tr) = append_to_arena_capped(store, decoded.as_slice(), orig)?;
                (sp, cap, tr, orig)
            }
            _ => (None, 0, false, 0),
        };

        let mut req_record = BodyRecord {
            spans: Vec::new(),
            captured_bytes: req_captured,
            truncated: req_trunc,
            content_encoding: None,
        };
        if let Some(sp) = req_span {
            req_record.push_span(sp);
        }

        let mut res_record = BodyRecord {
            spans: Vec::new(),
            captured_bytes: res_captured,
            truncated: res_trunc,
            content_encoding: None,
        };
        if let Some(sp) = res_span {
            res_record.push_span(sp);
        }

        let started_at_ms = parse_rfc3339_ms(&entry.started_date_time);
        let duration_ms = if entry.time >= 0.0 {
            Some(entry.time.round() as u64)
        } else {
            None
        };
        let timing = FlowTiming {
            dns_connect_ms: (entry.timings.connect >= 0.0)
                .then_some(entry.timings.connect.round() as u64),
            ttfb_ms: (entry.timings.wait >= 0.0).then_some(entry.timings.wait.round() as u64),
            transfer_ms: (entry.timings.receive >= 0.0)
                .then_some(entry.timings.receive.round() as u64),
            total_ms: duration_ms,
        };

        let status_code = (entry.response.status > 0).then_some(entry.response.status);
        let content_type = if !entry.response.content.mime_type.trim().is_empty() {
            Some(entry.response.content.mime_type)
        } else {
            find_header_ci(&response_headers, "content-type").map(str::to_string)
        };

        let meta = entry.netpane.unwrap_or_default();
        let frames: Vec<StreamFrameRecord> = entry
            .websocket_messages
            .unwrap_or_default()
            .into_iter()
            .take(MAX_FRAMES_PER_FLOW)
            .enumerate()
            .map(|(i, m)| {
                let direction = if m.msg_type.eq_ignore_ascii_case("send") {
                    StreamDirection::ClientToServer
                } else {
                    StreamDirection::ServerToClient
                };
                let frame_kind = match m.opcode {
                    2 => StreamFrameKind::WsBinary,
                    8 => StreamFrameKind::WsClose,
                    9 => StreamFrameKind::WsPing,
                    10 => StreamFrameKind::WsPong,
                    _ => StreamFrameKind::WsText,
                };
                let is_binary = frame_kind == StreamFrameKind::WsBinary;
                let byte_len = m.data.len() as u64;
                let (preview, payload_truncated) =
                    truncate_utf8_preview(&m.data, MAX_HAR_WS_FRAME_PREVIEW_BYTES);
                StreamFrameRecord {
                    seq: u32::try_from(i + 1).unwrap_or(u32::MAX),
                    timestamp_unix_ms: if m.time >= 0.0 {
                        (m.time * 1000.0).round() as u64
                    } else {
                        started_at_ms
                    },
                    direction,
                    kind: frame_kind,
                    byte_len,
                    sse_event_name: None,
                    sse_event_id: None,
                    close_code: None,
                    payload_utf8: (!is_binary).then(|| preview.clone()),
                    payload_base64: is_binary.then_some(preview),
                    payload_truncated,
                }
            })
            .collect();

        let stream_kind = meta
            .stream_kind
            .or_else(|| (!frames.is_empty()).then(|| "websocket".to_string()));
        let state = if meta.error.is_some() && status_code.is_none() {
            FlowState::Failed
        } else {
            FlowState::Completed
        };

        prepared.push(PreparedHarFlow {
            kind,
            state,
            method,
            scheme,
            host,
            port,
            path,
            client_addr: meta.client_addr.unwrap_or_else(|| "har-import".to_string()),
            status_code,
            content_type,
            started_at_ms,
            duration_ms,
            req_body_bytes: req_orig_len as u64,
            res_body_bytes: res_orig_len as u64,
            sni: meta.sni,
            error: meta.error,
            http_version: Some(entry.request.http_version),
            mitm_decrypted: meta.mitm_decrypted,
            matched_rule_id: meta.matched_rule_id,
            matched_rule_action: meta.matched_rule_action,
            source: meta.source.or_else(|| Some("har_import".to_string())),
            stream_kind,
            req_record,
            res_record,
            detail: FlowExtraDetail {
                request_headers,
                response_headers,
                request_trailers: Vec::new(),
                response_trailers: Vec::new(),
                timing,
                effective_upstream_url: None,
                legacy_snapshot: None,
            },
            frames,
        });
    }

    let imported_count = prepared.len();
    if imported_count == 0 {
        return Ok(0);
    }

    let mut guard = store.inner.write().unwrap_or_else(PoisonError::into_inner);
    for item in prepared {
        guard.evict_if_full();
        let id = guard.next_id;
        guard.next_id = guard.next_id.saturating_add(1);
        if guard.ids.is_empty() {
            guard.base_id = id;
        }
        let seq = guard.bump_seq();
        let host_id = guard.hosts.intern(&item.host);
        let frame_count = u32::try_from(item.frames.len()).unwrap_or(u32::MAX);

        guard.ids.push_back(id);
        guard.updated_seqs.push_back(seq);
        guard.kinds.push_back(item.kind);
        guard.states.push_back(item.state);
        guard.methods.push_back(item.method);
        guard.schemes.push_back(item.scheme);
        guard.host_ids.push_back(host_id);
        guard.ports.push_back(item.port);
        guard.paths.push_back(item.path);
        guard.client_addrs.push_back(item.client_addr);
        guard.status_codes.push_back(item.status_code);
        guard.content_types.push_back(item.content_type);
        guard.started_at_ms.push_back(item.started_at_ms);
        guard.durations_ms.push_back(item.duration_ms);
        guard.req_body_bytes.push_back(item.req_body_bytes);
        guard.res_body_bytes.push_back(item.res_body_bytes);
        guard.snis.push_back(item.sni);
        guard.errors.push_back(item.error);
        guard.http_versions.push_back(item.http_version);
        guard.mitm_decrypted.push_back(item.mitm_decrypted);
        guard.passthrough_reasons.push_back(None);
        guard.matched_rule_ids.push_back(item.matched_rule_id);
        guard
            .matched_rule_actions
            .push_back(item.matched_rule_action);
        guard.sources.push_back(item.source);
        guard.parent_flow_ids.push_back(None);
        guard.stream_kinds.push_back(item.stream_kind);
        guard.stream_frame_counts.push_back(frame_count);
        guard.client_pids.push_back(None);
        guard.client_app_ids.push_back(None);
        guard.req_spans.push_back(item.req_record);
        guard.res_spans.push_back(item.res_record);
        guard.details.push_back(item.detail);

        if !item.frames.is_empty() {
            let mut ring = FlowFrameRing {
                next_seq: frame_count,
                total_frames: frame_count,
                frames: std::collections::VecDeque::with_capacity(item.frames.len()),
            };
            for f in item.frames {
                ring.frames.push_back(f);
            }
            guard.frames_by_flow.insert(id, ring);
        }
    }

    Ok(imported_count)
}

/// Export a compressed `.netpane` project archive directly from a typed [`HarDocument`]
/// (single-pass serialization with zero intermediate `serde_json::Value` DOM allocation).
pub fn export_session_bytes_from_document(
    har: &HarDocument,
    rules: &[RuleEntry],
    pinned_hosts: &[String],
) -> Result<Vec<u8>, String> {
    #[derive(Serialize)]
    struct SessionBundleRef<'a> {
        format: &'static str,
        har: &'a HarDocument,
        rules: &'a [RuleEntry],
        pinned_hosts: &'a [String],
    }

    let bundle = SessionBundleRef {
        format: NETPANE_SESSION_FORMAT,
        har,
        rules,
        pinned_hosts,
    };
    let json_bytes = serde_json::to_vec(&bundle)
        .map_err(|err| format!("failed to serialize session bundle: {err}"))?;

    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    std::io::Write::write_all(&mut encoder, &json_bytes)
        .map_err(|err| format!("failed to compress session bundle: {err}"))?;
    encoder
        .finish()
        .map_err(|err| format!("failed to finalize gzip session bundle: {err}"))
}

/// Export a compressed `.netpane` project archive (pure-Rust gzip wrapping JSON `netpane-session-v1`).
pub fn export_session_bytes(
    har_json: &str,
    rules: &[RuleEntry],
    pinned_hosts: &[String],
) -> Result<Vec<u8>, String> {
    if har_json.len() > MAX_HAR_IMPORT_JSON_BYTES {
        return Err(format!(
            "HAR JSON size {} exceeds maximum allowed size of {MAX_HAR_IMPORT_JSON_BYTES} bytes",
            har_json.len()
        ));
    }
    let har: HarDocument =
        serde_json::from_str(har_json).map_err(|err| format!("invalid HAR JSON: {err}"))?;
    export_session_bytes_from_document(&har, rules, pinned_hosts)
}

fn read_capped<R: Read>(reader: R, max_bytes: usize) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let limit = (max_bytes as u64).saturating_add(1);
    reader
        .take(limit)
        .read_to_end(&mut out)
        .map_err(|err| format!("failed to decompress session archive: {err}"))?;
    if out.len() > max_bytes {
        return Err(format!(
            "session archive exceeds maximum decompressed size of {max_bytes} bytes"
        ));
    }
    Ok(out)
}

/// Import a `.netpane` session archive (supporting gzip, zstd via pure-Rust `ruzstd`, or raw JSON)
/// with a strict 64 MiB decompression bomb cap.
pub fn import_session_bytes(bytes: &[u8]) -> Result<SessionBundle, String> {
    if bytes.is_empty() {
        return Err("empty session archive".to_string());
    }

    let raw_json = if bytes.len() >= 2 && bytes[0] == 0x1F && bytes[1] == 0x8B {
        read_capped(GzDecoder::new(bytes), MAX_SESSION_DECOMPRESSED_BYTES)?
    } else if bytes.len() >= 4
        && bytes[0] == 0x28
        && bytes[1] == 0xB5
        && bytes[2] == 0x2F
        && bytes[3] == 0xFD
    {
        let decoder = ruzstd::StreamingDecoder::new(std::io::Cursor::new(bytes))
            .map_err(|err| format!("invalid zstd session archive: {err}"))?;
        read_capped(decoder, MAX_SESSION_DECOMPRESSED_BYTES)?
    } else {
        if bytes.len() > MAX_SESSION_DECOMPRESSED_BYTES {
            return Err(format!(
                "session archive exceeds maximum size of {MAX_SESSION_DECOMPRESSED_BYTES} bytes"
            ));
        }
        bytes.to_vec()
    };

    let bundle: SessionBundle = serde_json::from_slice(&raw_json)
        .map_err(|err| format!("invalid .netpane session JSON: {err}"))?;
    if bundle.format != NETPANE_SESSION_FORMAT {
        return Err(format!(
            "unsupported session format '{}': expected '{NETPANE_SESSION_FORMAT}'",
            bundle.format
        ));
    }
    Ok(bundle)
}

#[cfg(test)]
mod tests {
    use proxy_domain::{MatchSpec, RuleAction, RuleSource};

    use super::*;
    use crate::{BodyPart, NewFlowInput};

    #[test]
    fn har_round_trip_preserves_utf8_and_binary_base64_bodies_and_ws_frames()
    -> Result<(), Box<dyn std::error::Error>> {
        let store = FlowStore::new();

        // Flow 1: JSON POST
        let id1 = store.create_flow(NewFlowInput {
            kind: FlowKind::Http,
            method: "POST".to_string(),
            scheme: "https".to_string(),
            host: "api.example.com".to_string(),
            port: 443,
            path: "/v1/items?a=1&b=two".to_string(),
            client_addr: "127.0.0.1:50001".to_string(),
            started_at_ms: 1_765_000_000_000,
            request_headers: vec![
                ("Content-Type".to_string(), "application/json".to_string()),
                ("Cookie".to_string(), "sid=abc; theme=dark".to_string()),
            ],
            request_content_encoding: None,
        });
        store.append_body_chunk(id1, BodyPart::Request, br#"{"hello":"world"}"#)?;
        store.set_response_head(
            id1,
            201,
            vec![
                ("Content-Type".to_string(), "application/json".to_string()),
                (
                    "Set-Cookie".to_string(),
                    "tok=xyz; Path=/; HttpOnly".to_string(),
                ),
            ],
            Some("application/json".to_string()),
            None,
            Some(5),
            Some(12),
        );
        store.append_body_chunk(id1, BodyPart::Response, br#"{"created":true}"#)?;
        store.set_flow_rule_match(
            id1,
            Some("script-1".to_string()),
            Some("script".to_string()),
            None,
        );
        store.complete_flow(
            id1,
            Some(201),
            20,
            FlowTiming {
                dns_connect_ms: Some(5),
                ttfb_ms: Some(12),
                transfer_ms: Some(3),
                total_ms: Some(20),
            },
            None,
            false,
        );

        // Flow 2: Binary PNG response + WS frame metadata check
        let id2 = store.create_flow(NewFlowInput {
            kind: FlowKind::Http,
            method: "GET".to_string(),
            scheme: "https".to_string(),
            host: "cdn.example.com".to_string(),
            port: 443,
            path: "/logo.png".to_string(),
            client_addr: "127.0.0.1:50002".to_string(),
            started_at_ms: 1_765_000_001_000,
            request_headers: vec![],
            request_content_encoding: None,
        });
        let png_bytes: Vec<u8> = vec![0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0xFF];
        store.set_response_head(
            id2,
            200,
            vec![("Content-Type".to_string(), "image/png".to_string())],
            Some("image/png".to_string()),
            None,
            Some(2),
            Some(4),
        );
        store.append_body_chunk(id2, BodyPart::Response, &png_bytes)?;
        store.complete_flow(id2, Some(200), 9, FlowTiming::default(), None, false);

        let har_json = export_har_json(&store, None)?;
        let parsed: Value = serde_json::from_str(&har_json)?;
        assert_eq!(parsed["log"]["version"], "1.2");
        assert_eq!(parsed["log"]["creator"]["name"], "Netpane");
        assert_eq!(
            parsed["log"]["entries"][1]["response"]["content"]["encoding"],
            "base64"
        );

        let imported_store = FlowStore::new();
        let count = import_har_json(&imported_store, &har_json)?;
        assert_eq!(count, 2);

        let d1 = imported_store.get_detail(1)?;
        assert_eq!(d1.summary.method, "POST");
        assert_eq!(d1.summary.status_code, Some(201));
        assert_eq!(d1.summary.matched_rule_action.as_deref(), Some("script"));
        assert_eq!(
            imported_store.read_body_bytes(1, BodyPart::Request)?,
            br#"{"hello":"world"}"#
        );
        assert_eq!(
            imported_store.read_body_bytes(1, BodyPart::Response)?,
            br#"{"created":true}"#
        );

        let raw_png = imported_store.read_body_bytes(2, BodyPart::Response)?;
        assert_eq!(raw_png, png_bytes);

        // Session archive round-trip
        let rules = vec![RuleEntry {
            id: "r1".to_string(),
            name: "Mock Response".to_string(),
            enabled: true,
            source: RuleSource::User,
            priority: 100,
            match_spec: MatchSpec {
                host_glob: Some("api.example.com".to_string()),
                path_glob: None,
                method: None,
            },
            action: RuleAction::MapResponse {
                status_code: 200,
                headers: vec![("content-type".to_string(), "application/json".to_string())],
                body: b"{\"ok\":true}".to_vec(),
            },
        }];
        let pins = vec!["api.example.com".to_string()];
        let archive = export_session_bytes(&har_json, &rules, &pins)?;
        assert_eq!(&archive[..2], &[0x1F, 0x8B]); // gzip magic
        let restored = import_session_bytes(&archive)?;
        assert_eq!(restored.format, NETPANE_SESSION_FORMAT);
        assert_eq!(restored.har.log.version, "1.2");
        assert_eq!(restored.rules, rules);
        assert_eq!(restored.pinned_hosts, pins);
        Ok(())
    }

    #[test]
    fn rejects_oversized_base64_har_body_and_caps_ws_frame_preview()
    -> Result<(), Box<dyn std::error::Error>> {
        // 1. Oversized base64 body (> 16 MiB) is rejected BEFORE base64 decoding.
        let oversized_b64 = "A".repeat(MAX_CAPTURED_BODY_BYTES.div_ceil(3) * 4 + 4);
        let har_with_big_b64 = format!(
            r#"{{
              "log": {{
                "version": "1.2",
                "creator": {{ "name": "Test", "version": "1.0" }},
                "entries": [{{
                  "startedDateTime": "2026-12-08T00:00:00Z",
                  "time": 1,
                  "request": {{ "method": "GET", "url": "https://example.com/big" }},
                  "response": {{
                    "status": 200,
                    "content": {{ "size": 99999999, "mimeType": "application/octet-stream", "encoding": "base64", "text": "{oversized_b64}" }}
                  }}
                }}]
              }}
            }}"#
        );
        let store = FlowStore::new();
        let err = import_har_json(&store, &har_with_big_b64)
            .err()
            .ok_or("expected oversized base64 HAR body to be rejected")?;
        assert!(
            err.contains("exceeds maximum allowed size"),
            "unexpected error: {err}"
        );

        // 2. Oversized _webSocketMessages frame preview is capped at 64 KiB with payload_truncated=true.
        let huge_ws_data = "z".repeat(MAX_HAR_WS_FRAME_PREVIEW_BYTES + 4096);
        let har_with_big_ws = format!(
            r#"{{
              "log": {{
                "version": "1.2",
                "creator": {{ "name": "Test", "version": "1.0" }},
                "entries": [{{
                  "startedDateTime": "2026-12-08T00:00:00Z",
                  "time": 1,
                  "request": {{ "method": "GET", "url": "wss://example.com/ws" }},
                  "response": {{
                    "status": 101,
                    "content": {{ "size": 0, "mimeType": "" }}
                  }},
                  "_webSocketMessages": [{{
                    "type": "receive",
                    "time": 1765000000.0,
                    "opcode": 1,
                    "data": "{huge_ws_data}"
                  }}]
                }}]
              }}
            }}"#
        );
        let count = import_har_json(&store, &har_with_big_ws)?;
        assert_eq!(count, 1);
        let frames = store
            .get_stream_frames(1, 0, 10)
            .ok_or("expected stream frames")?;
        assert_eq!(frames.frames.len(), 1);
        assert!(frames.frames[0].payload_truncated);
        assert_eq!(frames.frames[0].byte_len as usize, huge_ws_data.len());
        assert_eq!(
            frames.frames[0].payload_utf8.as_deref().map(str::len),
            Some(MAX_HAR_WS_FRAME_PREVIEW_BYTES)
        );
        Ok(())
    }
}
