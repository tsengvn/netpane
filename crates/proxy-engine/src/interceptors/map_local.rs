use std::io;
use std::path::{Path, PathBuf};

use bytes::Bytes;
use http::header::{HeaderName, HeaderValue};
use http::{Response, StatusCode, Version, header};
use proxy_domain::decode_map_local_subpath_segments;

use crate::proxy::ProxyRuntimeState;
use crate::tee_body::ProxyBody;

fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn canonicalize_best_effort(path: &Path) -> PathBuf {
    if let Ok(canon) = std::fs::canonicalize(path) {
        return canon;
    }
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else if let Ok(cwd) = std::env::current_dir() {
        cwd.join(path)
    } else {
        path.to_path_buf()
    };
    let normalized = normalize_lexical(&abs);
    if let Ok(canon) = std::fs::canonicalize(&normalized) {
        return canon;
    }
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    let mut cursor = normalized.as_path();
    while let Some(parent) = cursor.parent() {
        if let Some(name) = cursor.file_name() {
            tail.push(name.to_os_string());
        }
        if let Ok(canon_parent) = std::fs::canonicalize(parent) {
            let mut resolved = canon_parent;
            for part in tail.into_iter().rev() {
                resolved.push(part);
            }
            return resolved;
        }
        cursor = parent;
    }
    normalized
}

fn normalized_path_components(path: &Path) -> Vec<String> {
    path.components()
        .filter_map(|c| match c {
            std::path::Component::CurDir => None,
            other => Some(other.as_os_str().to_string_lossy().into_owned()),
        })
        .collect()
}

fn paths_equal(a: &Path, b: &Path) -> bool {
    normalized_path_components(a) == normalized_path_components(b)
}

/// Reject any `RuleAction::MapLocal` `local_path` that resolves to Netpane's private
/// `<data_dir>/runtime.json` or Root CA private key (`ca-key.pem` / `netpane-root-ca-key.pem`).
pub(crate) fn validate_map_local_private_path(
    state: &ProxyRuntimeState,
    raw_path: &str,
) -> Result<(), &'static str> {
    let trimmed = raw_path.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return Err("map_local.local_path must not be empty");
    }
    let resolved = canonicalize_best_effort(Path::new(trimmed));
    let runtime_file_canon = canonicalize_best_effort(&state.runtime_file);
    let runtime_json_canon = canonicalize_best_effort(&state.runtime_dir.join("runtime.json"));
    let runtime_ca_key_canon = canonicalize_best_effort(&state.runtime_dir.join("ca-key.pem"));
    let runtime_root_ca_key_canon =
        canonicalize_best_effort(&state.runtime_dir.join(crate::tls::ROOT_CA_KEY_FILENAME));

    if paths_equal(&resolved, &runtime_file_canon)
        || paths_equal(&resolved, &runtime_json_canon)
        || paths_equal(&resolved, &runtime_ca_key_canon)
        || paths_equal(&resolved, &runtime_root_ca_key_canon)
    {
        return Err(
            "map_local.local_path must not target Netpane's private runtime.json or CA key",
        );
    }

    if let Some(ca_dir) = state.ca.cert_pem_path().parent() {
        let ca_key_short = canonicalize_best_effort(&ca_dir.join("ca-key.pem"));
        let ca_key_full = canonicalize_best_effort(&ca_dir.join(crate::tls::ROOT_CA_KEY_FILENAME));
        if paths_equal(&resolved, &ca_key_short) || paths_equal(&resolved, &ca_key_full) {
            return Err(
                "map_local.local_path must not target Netpane's private runtime.json or CA key",
            );
        }
    }

    Ok(())
}

/// Maximum local file size served by `MapLocal` (64 MiB) to prevent OOM on huge files.
pub const MAX_MAP_LOCAL_FILE_BYTES: u64 = 64 * 1024 * 1024;

/// Outcome of executing a `MapLocal` rule (including headers, body bytes, and `file://` URL for FlowStore).
pub struct MapLocalOutcome {
    pub response: Response<ProxyBody>,
    pub status_code: u16,
    pub response_headers: Vec<(String, String)>,
    pub content_type: Option<String>,
    pub body_bytes: Bytes,
    pub effective_upstream_url: Option<String>,
    pub error: Option<String>,
}

/// Infer a `Content-Type` header from a local file extension.
#[must_use]
pub fn infer_content_type(path: &Path) -> &'static str {
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return "application/octet-stream";
    };
    match ext.to_ascii_lowercase().as_str() {
        "json" => "application/json",
        "html" | "htm" => "text/html; charset=utf-8",
        "xml" => "application/xml",
        "js" | "mjs" => "application/javascript",
        "css" => "text/css",
        "txt" => "text/plain; charset=utf-8",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "webp" => "image/webp",
        "wasm" => "application/wasm",
        _ => "application/octet-stream",
    }
}

fn format_file_url(path: &Path) -> String {
    let raw = path.display().to_string();
    let cleaned = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
    format!("file://{cleaned}")
}

fn build_error_outcome(
    status: StatusCode,
    message: String,
    downstream_is_h2: bool,
) -> MapLocalOutcome {
    let body_bytes = Bytes::from(message.as_bytes().to_vec());
    let content_type = "text/plain; charset=utf-8".to_string();
    let response_headers = vec![
        ("content-type".to_string(), content_type.clone()),
        ("content-length".to_string(), body_bytes.len().to_string()),
    ];
    let mut resp = Response::new(ProxyBody::full(body_bytes.clone()));
    *resp.status_mut() = status;
    *resp.version_mut() = if downstream_is_h2 {
        Version::HTTP_2
    } else {
        Version::HTTP_11
    };
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    if let Ok(len_val) = HeaderValue::from_str(&body_bytes.len().to_string()) {
        resp.headers_mut().insert(header::CONTENT_LENGTH, len_val);
    }

    MapLocalOutcome {
        response: resp,
        status_code: status.as_u16(),
        response_headers,
        content_type: Some(content_type),
        body_bytes,
        effective_upstream_url: None,
        error: Some(message),
    }
}

/// Build a `403 Forbidden` outcome when `evaluate_traffic_rules` rejects an unsafe path traversal.
#[must_use]
pub fn forbidden_traversal_outcome(reason: &str, downstream_is_h2: bool) -> MapLocalOutcome {
    build_error_outcome(
        StatusCode::FORBIDDEN,
        format!("403 Forbidden: {reason}"),
        downstream_is_h2,
    )
}

/// Serve an inline `RuleAction::MapResponse` body immediately with configurable status code
/// and headers, defaulting `Content-Type: application/json; charset=utf-8` when omitted and
/// handling `HEAD` properly.
#[must_use]
pub fn execute_map_response(
    status_code: u16,
    custom_headers: &[(String, String)],
    body: &[u8],
    is_head: bool,
    downstream_is_h2: bool,
) -> MapLocalOutcome {
    let status = StatusCode::from_u16(status_code).unwrap_or(StatusCode::OK);
    let body_bytes = Bytes::copy_from_slice(body);
    let mut resp = if is_head {
        Response::new(ProxyBody::empty())
    } else {
        Response::new(ProxyBody::full(body_bytes.clone()))
    };
    *resp.status_mut() = status;
    *resp.version_mut() = if downstream_is_h2 {
        Version::HTTP_2
    } else {
        Version::HTTP_11
    };

    let mut response_headers: Vec<(String, String)> = Vec::with_capacity(custom_headers.len() + 2);
    let mut has_content_type = false;
    let mut has_content_length = false;
    let mut content_type: Option<String> = None;

    for (k, v) in custom_headers {
        let lower = k.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "connection" | "transfer-encoding" | "keep-alive" | "proxy-connection"
        ) {
            continue;
        }
        if lower == "content-type" {
            has_content_type = true;
            content_type = Some(v.clone());
        } else if lower == "content-length" {
            has_content_length = true;
        }
        if let (Ok(name), Ok(val)) = (
            HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_str(v),
        ) {
            resp.headers_mut().append(name, val);
            response_headers.push((k.clone(), v.clone()));
        }
    }

    if !has_content_type {
        let default_ct = "application/json; charset=utf-8".to_string();
        resp.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json; charset=utf-8"),
        );
        response_headers.push(("content-type".to_string(), default_ct.clone()));
        content_type = Some(default_ct);
    }

    if !has_content_length {
        let len_str = body_bytes.len().to_string();
        if let Ok(len_val) = HeaderValue::from_str(&len_str) {
            resp.headers_mut().insert(header::CONTENT_LENGTH, len_val);
            response_headers.push(("content-length".to_string(), len_str));
        }
    }

    MapLocalOutcome {
        response: resp,
        status_code: status.as_u16(),
        response_headers,
        content_type,
        body_bytes,
        effective_upstream_url: Some("mock://inline".to_string()),
        error: None,
    }
}

/// Serve a local file or directory mapping asynchronously with path-traversal containment,
/// extension-based `Content-Type` inference, and custom header overrides.
pub async fn execute_map_local(
    local_path: &str,
    status_code: u16,
    custom_headers: &[(String, String)],
    relative_subpath: Option<&str>,
    is_head: bool,
    downstream_is_h2: bool,
) -> MapLocalOutcome {
    let base_path = Path::new(local_path);
    let meta = match tokio::fs::metadata(base_path).await {
        Ok(m) => m,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return build_error_outcome(
                StatusCode::NOT_FOUND,
                format!("404 Not Found: map_local path not found: {local_path}"),
                downstream_is_h2,
            );
        }
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
            return build_error_outcome(
                StatusCode::FORBIDDEN,
                format!("403 Forbidden: cannot access map_local path: {err}"),
                downstream_is_h2,
            );
        }
        Err(err) => {
            return build_error_outcome(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("500 Internal Server Error: map_local metadata error: {err}"),
                downstream_is_h2,
            );
        }
    };

    let resolved_path: PathBuf = if meta.is_file() {
        tokio::fs::canonicalize(base_path)
            .await
            .unwrap_or_else(|_| base_path.to_path_buf())
    } else if meta.is_dir() {
        let base_dir = match tokio::fs::canonicalize(base_path).await {
            Ok(d) => d,
            Err(err) => {
                return build_error_outcome(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!(
                        "500 Internal Server Error: failed to canonicalize map_local dir: {err}"
                    ),
                    downstream_is_h2,
                );
            }
        };

        let sub = relative_subpath
            .filter(|s| !s.is_empty())
            .unwrap_or("index.html");
        let segments = match decode_map_local_subpath_segments(sub) {
            Ok(segs) => segs,
            Err(err) => return forbidden_traversal_outcome(&err, downstream_is_h2),
        };

        let mut candidate = base_dir.clone();
        if segments.is_empty() {
            candidate.push("index.html");
        } else {
            for seg in segments {
                candidate.push(seg);
            }
        }

        let canonical_target = match tokio::fs::canonicalize(&candidate).await {
            Ok(p) => p,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                return build_error_outcome(
                    StatusCode::NOT_FOUND,
                    format!("404 Not Found: mapped file not found: {sub}"),
                    downstream_is_h2,
                );
            }
            Err(err) => {
                return build_error_outcome(
                    StatusCode::FORBIDDEN,
                    format!("403 Forbidden: unable to resolve mapped file: {err}"),
                    downstream_is_h2,
                );
            }
        };

        if !canonical_target.starts_with(&base_dir) {
            return build_error_outcome(
                StatusCode::FORBIDDEN,
                "403 Forbidden: map_local resolved path escapes base directory".to_string(),
                downstream_is_h2,
            );
        }

        if tokio::fs::metadata(&canonical_target)
            .await
            .is_ok_and(|m| m.is_dir())
        {
            let index_candidate = canonical_target.join("index.html");
            match tokio::fs::canonicalize(&index_candidate).await {
                Ok(idx_path) if idx_path.starts_with(&base_dir) => idx_path,
                Ok(_) => {
                    return build_error_outcome(
                        StatusCode::FORBIDDEN,
                        "403 Forbidden: map_local index.html escapes base directory".to_string(),
                        downstream_is_h2,
                    );
                }
                Err(_) => {
                    return build_error_outcome(
                        StatusCode::NOT_FOUND,
                        format!("404 Not Found: directory index not found: {sub}"),
                        downstream_is_h2,
                    );
                }
            }
        } else {
            canonical_target
        }
    } else {
        return build_error_outcome(
            StatusCode::FORBIDDEN,
            format!("403 Forbidden: unsupported map_local target: {local_path}"),
            downstream_is_h2,
        );
    };

    let file_meta = match tokio::fs::metadata(&resolved_path).await {
        Ok(m) => m,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return build_error_outcome(
                StatusCode::NOT_FOUND,
                format!("404 Not Found: mapped file missing: {err}"),
                downstream_is_h2,
            );
        }
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
            return build_error_outcome(
                StatusCode::FORBIDDEN,
                format!("403 Forbidden: cannot access mapped file: {err}"),
                downstream_is_h2,
            );
        }
        Err(err) => {
            return build_error_outcome(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("500 Internal Server Error: failed to stat mapped file: {err}"),
                downstream_is_h2,
            );
        }
    };

    if file_meta.len() > MAX_MAP_LOCAL_FILE_BYTES {
        return build_error_outcome(
            StatusCode::PAYLOAD_TOO_LARGE,
            format!(
                "413 Payload Too Large: map_local file size ({} bytes) exceeds maximum allowed ({MAX_MAP_LOCAL_FILE_BYTES} bytes)",
                file_meta.len()
            ),
            downstream_is_h2,
        );
    }

    let (file_len, body_bytes, wire_body) = if is_head {
        (file_meta.len(), Bytes::new(), ProxyBody::empty())
    } else {
        let file_vec = match tokio::fs::read(&resolved_path).await {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                return build_error_outcome(
                    StatusCode::NOT_FOUND,
                    format!("404 Not Found: mapped file missing: {err}"),
                    downstream_is_h2,
                );
            }
            Err(err) => {
                return build_error_outcome(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("500 Internal Server Error: failed to read mapped file: {err}"),
                    downstream_is_h2,
                );
            }
        };
        if (file_vec.len() as u64) > MAX_MAP_LOCAL_FILE_BYTES {
            return build_error_outcome(
                StatusCode::PAYLOAD_TOO_LARGE,
                format!(
                    "413 Payload Too Large: map_local file size ({} bytes) exceeds maximum allowed ({MAX_MAP_LOCAL_FILE_BYTES} bytes)",
                    file_vec.len()
                ),
                downstream_is_h2,
            );
        }
        let len = file_vec.len() as u64;
        let shared = Bytes::from(file_vec);
        let body = ProxyBody::full(shared.clone());
        (len, shared, body)
    };

    let status = StatusCode::from_u16(status_code).unwrap_or(StatusCode::OK);
    let mut resp = Response::new(wire_body);
    *resp.status_mut() = status;
    *resp.version_mut() = if downstream_is_h2 {
        Version::HTTP_2
    } else {
        Version::HTTP_11
    };

    let mut response_headers: Vec<(String, String)> = Vec::with_capacity(custom_headers.len() + 2);
    let mut has_content_type = false;
    let mut explicit_content_type: Option<String> = None;
    let mut has_content_length = false;

    for (k, v) in custom_headers {
        if k.eq_ignore_ascii_case("content-type") {
            has_content_type = true;
            explicit_content_type = Some(v.clone());
        }
        if k.eq_ignore_ascii_case("content-length") {
            has_content_length = true;
        }
        if let (Ok(name), Ok(val)) = (
            HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_str(v),
        ) {
            resp.headers_mut().append(name, val);
            response_headers.push((k.clone(), v.clone()));
        }
    }

    let content_type = if has_content_type {
        explicit_content_type
    } else {
        let inferred = infer_content_type(&resolved_path);
        resp.headers_mut()
            .insert(header::CONTENT_TYPE, HeaderValue::from_static(inferred));
        response_headers.push(("content-type".to_string(), inferred.to_string()));
        Some(inferred.to_string())
    };

    if !has_content_length {
        let len_str = file_len.to_string();
        if let Ok(val) = HeaderValue::from_str(&len_str) {
            resp.headers_mut().insert(header::CONTENT_LENGTH, val);
        }
        response_headers.push(("content-length".to_string(), len_str));
    }

    MapLocalOutcome {
        response: resp,
        status_code: status.as_u16(),
        response_headers,
        content_type,
        body_bytes,
        effective_upstream_url: Some(format_file_url(&resolved_path)),
        error: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn infers_content_types_for_common_extensions() {
        assert_eq!(infer_content_type(Path::new("a.json")), "application/json");
        assert_eq!(
            infer_content_type(Path::new("index.HTML")),
            "text/html; charset=utf-8"
        );
        assert_eq!(
            infer_content_type(Path::new("app.mjs")),
            "application/javascript"
        );
        assert_eq!(infer_content_type(Path::new("logo.svg")), "image/svg+xml");
        assert_eq!(
            infer_content_type(Path::new("mod.wasm")),
            "application/wasm"
        );
        assert_eq!(
            infer_content_type(Path::new("raw.bin")),
            "application/octet-stream"
        );
    }

    fn temp_test_dir(label: &str) -> io::Result<PathBuf> {
        let dir =
            std::env::temp_dir().join(format!("netpane-ml-unit-{label}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir)?;
        Ok(dir)
    }

    #[tokio::test]
    async fn head_sets_content_length_without_reading_body_and_413_blocks_oversized_files()
    -> io::Result<()> {
        let dir = temp_test_dir("head-and-size")?;
        let small = dir.join("hello.txt");
        std::fs::write(&small, b"hello world 12345")?;

        let head_out =
            execute_map_local(&small.to_string_lossy(), 200, &[], None, true, false).await;
        assert_eq!(head_out.status_code, 200);
        assert!(head_out.body_bytes.is_empty());
        assert_eq!(
            head_out
                .response
                .headers()
                .get(header::CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok()),
            Some("17")
        );

        let huge = dir.join("huge.bin");
        let f = std::fs::File::create(&huge)?;
        f.set_len(MAX_MAP_LOCAL_FILE_BYTES + 1)?;
        drop(f);

        let get_huge =
            execute_map_local(&huge.to_string_lossy(), 200, &[], None, false, false).await;
        assert_eq!(get_huge.status_code, StatusCode::PAYLOAD_TOO_LARGE.as_u16());
        assert!(
            get_huge
                .error
                .as_deref()
                .is_some_and(|e| e.contains("413 Payload Too Large"))
        );

        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[tokio::test]
    async fn serves_percent_decoded_space_filename_and_blocks_encoded_traversal() -> io::Result<()>
    {
        let dir = temp_test_dir("percent-decode")?;
        let public = dir.join("public");
        std::fs::create_dir_all(&public)?;
        std::fs::write(public.join("hello world.txt"), b"spaced content")?;
        std::fs::write(dir.join("secret.txt"), b"secret")?;

        let ok_out = execute_map_local(
            &public.to_string_lossy(),
            200,
            &[],
            Some("hello%20world.txt"),
            false,
            false,
        )
        .await;
        assert_eq!(ok_out.status_code, 200);
        assert_eq!(ok_out.body_bytes.as_ref(), b"spaced content");

        for bad in [
            "%2e%2e/secret.txt",
            "sub%2fsecret.txt",
            "sub%5csecret.txt",
            "C%3a/secret.txt",
            "hello%00world.txt",
        ] {
            let bad_out =
                execute_map_local(&public.to_string_lossy(), 200, &[], Some(bad), false, false)
                    .await;
            assert_eq!(
                bad_out.status_code,
                StatusCode::FORBIDDEN.as_u16(),
                "expected 403 for subpath '{bad}'"
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }
}
