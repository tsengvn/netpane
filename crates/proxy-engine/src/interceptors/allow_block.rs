use http::header::HeaderValue;
use http::{Response, StatusCode, Version, header};
use proxy_domain::BlockMode;

use crate::rules_table::RuleTableStore;
use crate::tee_body::ProxyBody;

/// Check whether a host-wide `Block` rule can short-circuit `CONNECT host:port` immediately.
#[must_use]
pub fn evaluate_connect_fast_block(
    rules: &RuleTableStore,
    host: &str,
    port: u16,
) -> Option<(String, BlockMode)> {
    rules.evaluate_connect_fast_block(host, port)
}

/// Fallback host-wide `Block` vs host-wide `Allow` evaluation for non-MITM passthrough tunnels.
#[must_use]
pub fn evaluate_passthrough_host_block(
    rules: &RuleTableStore,
    host: &str,
    port: u16,
) -> Option<(String, BlockMode)> {
    rules.evaluate_passthrough_host_block(host, port)
}

pub struct BlockedResponseParts {
    pub status: StatusCode,
    pub response_headers: Vec<(String, String)>,
    pub body_bytes: Vec<u8>,
    pub response: Response<ProxyBody>,
}

/// Build an HTTP `403`/`404` response for a `Block` rule, or return `None` when the rule
/// requests `BlockMode::DropConnection`.
#[must_use]
pub fn build_blocked_response(
    mode: BlockMode,
    rule_id: &str,
    downstream_is_h2: bool,
) -> Option<BlockedResponseParts> {
    let (status, message) = match mode {
        BlockMode::DropConnection => return None,
        BlockMode::Status403 => (
            StatusCode::FORBIDDEN,
            format!("403 Forbidden: blocked by Netpane rule '{rule_id}'"),
        ),
        BlockMode::Status404 => (
            StatusCode::NOT_FOUND,
            format!("404 Not Found: blocked by Netpane rule '{rule_id}'"),
        ),
    };

    let body_bytes = message.into_bytes();
    let len_str = body_bytes.len().to_string();
    let mut response = Response::new(ProxyBody::full(body_bytes.clone()));
    *response.status_mut() = status;
    *response.version_mut() = if downstream_is_h2 {
        Version::HTTP_2
    } else {
        Version::HTTP_11
    };
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    if let Ok(val) = HeaderValue::from_str(&len_str) {
        response.headers_mut().insert(header::CONTENT_LENGTH, val);
    }

    let response_headers = vec![
        (
            "content-type".to_string(),
            "text/plain; charset=utf-8".to_string(),
        ),
        ("content-length".to_string(), len_str),
    ];

    Some(BlockedResponseParts {
        status,
        response_headers,
        body_bytes,
        response,
    })
}
