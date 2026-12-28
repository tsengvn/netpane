use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use flate2::Compression;
use flate2::write::GzEncoder;
use http::{Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper::client::conn::http1 as client_h1;
use hyper::server::conn::http1 as server_h1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use proxy_domain::{
    FlowDiffReport, MatchSpec, MobilePortalStatus, RuleAction, RuleEntry, RuleSource,
    ScriptTestRequest, ScriptTestResponse, TerminalEnvBundle,
};
use proxy_engine::{ProxyServer, ProxyServerConfig};
use serde_json::{Value, json};
use tokio::net::{TcpListener, TcpStream};

static TEST_COUNTER: AtomicU64 = AtomicU64::new(1);

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(label: &str) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        let id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("netpane-p8-{label}-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path)?;
        Ok(Self { path })
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

async fn send_http_via_proxy(
    proxy_addr: &str,
    method: &str,
    url: &str,
    headers: &[(&str, &str)],
    body: Bytes,
) -> Result<(StatusCode, http::HeaderMap, Bytes), Box<dyn std::error::Error + Send + Sync>> {
    let stream = TcpStream::connect(proxy_addr).await?;
    let (mut sender, conn) = client_h1::handshake(TokioIo::new(stream)).await?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let mut builder = Request::builder().method(method).uri(url);
    for (k, v) in headers {
        builder = builder.header(*k, *v);
    }
    let req = builder.body(Full::new(body))?;
    let resp = sender.send_request(req).await?;
    let status = resp.status();
    let resp_headers = resp.headers().clone();
    let bytes = resp.into_body().collect().await?.to_bytes();
    Ok((status, resp_headers, bytes))
}

async fn control_request(
    control_addr: &str,
    token: &str,
    method: &str,
    path: &str,
    body: Bytes,
) -> Result<(StatusCode, Bytes), Box<dyn std::error::Error + Send + Sync>> {
    let stream = TcpStream::connect(control_addr).await?;
    let (mut sender, conn) = client_h1::handshake(TokioIo::new(stream)).await?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = Request::builder()
        .method(method)
        .uri(path)
        .header(header::HOST, control_addr)
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Full::new(body))?;
    let resp = sender.send_request(req).await?;
    let status = resp.status();
    let bytes = resp.into_body().collect().await?.to_bytes();
    Ok((status, bytes))
}

fn gzip_bytes(input: &[u8]) -> Result<Vec<u8>, std::io::Error> {
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    enc.write_all(input)?;
    enc.finish()
}

#[cfg(feature = "scripting")]
#[tokio::test]
async fn test_phase8_js_scripting_on_request_on_response_shared_state_and_infinite_loop_guard()
-> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let dir = TempDirGuard::new("script")?;
    let upstream_hits = Arc::new(AtomicUsize::new(0));
    let upstream_hits_srv = Arc::clone(&upstream_hits);

    let upstream_listener = TcpListener::bind("127.0.0.1:0").await?;
    let upstream_addr = upstream_listener.local_addr()?;

    let upstream_task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = upstream_listener.accept().await else {
                break;
            };
            let hits = Arc::clone(&upstream_hits_srv);
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let hits_inner = Arc::clone(&hits);
                    async move {
                        hits_inner.fetch_add(1, Ordering::SeqCst);
                        let path = req.uri().path().to_string();
                        let x_req = req
                            .headers()
                            .get("x-script-req")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_string();
                        let x_hits = req
                            .headers()
                            .get("x-shared-hits")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_string();
                        let req_body = req
                            .into_body()
                            .collect()
                            .await
                            .map(|c| c.to_bytes())
                            .unwrap_or_default();
                        let req_body_str = String::from_utf8_lossy(&req_body).into_owned();

                        if path == "/gzip-api" {
                            let json_payload = serde_json::to_vec(&json!({
                                "seen_header": x_req,
                                "seen_hits": x_hits,
                                "seen_body": req_body_str,
                                "from_upstream": true,
                            }))
                            .unwrap_or_default();
                            let gz = gzip_bytes(&json_payload).unwrap_or_default();
                            let mut resp = Response::new(Full::new(Bytes::from(gz)));
                            resp.headers_mut().insert(
                                header::CONTENT_TYPE,
                                http::HeaderValue::from_static("application/json"),
                            );
                            resp.headers_mut().insert(
                                header::CONTENT_ENCODING,
                                http::HeaderValue::from_static("gzip"),
                            );
                            return Ok::<_, std::convert::Infallible>(resp);
                        }

                        let resp = Response::new(Full::new(Bytes::from(format!("ok:{path}"))));
                        Ok::<_, std::convert::Infallible>(resp)
                    }
                });
                let _ = server_h1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    let script_rules = vec![
        RuleEntry {
            id: "script-mutate".to_string(),
            name: "Mutate Req & Gzipped Res".to_string(),
            enabled: true,
            source: RuleSource::User,
            priority: 100,
            match_spec: MatchSpec {
                host_glob: Some("127.0.0.1".to_string()),
                path_glob: Some("/gzip-api".to_string()),
                method: None,
            },
            action: RuleAction::Script {
                code: r#"
function onRequest(ctx, req) {
  const n = Number(sharedState.get("counter") || "0") + 1;
  ctx.shared.set("counter", String(n));
  req.setHeader("X-Script-Req", "injected-ok");
  req.setHeader("X-Shared-Hits", ctx.sharedState.get("counter"));
  const obj = req.json();
  obj.added_by_script = true;
  req.setJson(obj);
  console.log("onRequest hit", n);
}
function onResponse(ctx, req, res) {
  const obj = res.getJson();
  obj.patched_in_response = true;
  obj.counter_echo = sharedState.get("counter");
  res.setJson(obj);
  res.setHeader("X-Script-Res", "patched");
  console.warn("onResponse patched", res.status);
}
"#
                .to_string(),
                intercept_request: true,
                intercept_response: true,
            },
        },
        RuleEntry {
            id: "script-short".to_string(),
            name: "Short Circuit".to_string(),
            enabled: true,
            source: RuleSource::User,
            priority: 100,
            match_spec: MatchSpec {
                host_glob: Some("127.0.0.1".to_string()),
                path_glob: Some("/short".to_string()),
                method: None,
            },
            action: RuleAction::Script {
                code: r#"
function onRequest(ctx, req) {
  req.respondWith({
    status: 418,
    headers: { "X-Mocked-By": "boa" },
    json: { short_circuited: true }
  });
}
"#
                .to_string(),
                intercept_request: true,
                intercept_response: false,
            },
        },
        RuleEntry {
            id: "script-loop".to_string(),
            name: "Infinite Loop Guard".to_string(),
            enabled: true,
            source: RuleSource::User,
            priority: 100,
            match_spec: MatchSpec {
                host_glob: Some("127.0.0.1".to_string()),
                path_glob: Some("/loop".to_string()),
                method: None,
            },
            action: RuleAction::Script {
                code: "function onRequest(ctx, req) { while (true) {} }".to_string(),
                intercept_request: true,
                intercept_response: false,
            },
        },
    ];

    let server = ProxyServer::start(ProxyServerConfig {
        listen_port: 0,
        control_port: 0,
        runtime_dir: Some(dir.path.clone()),
        initial_rules: script_rules,
        ..ProxyServerConfig::default()
    })
    .await?;

    let proxy_addr = server.discovery().proxy_ipv4.clone();
    let control_addr = server.discovery().control_addr.clone();
    let token = server.discovery().auth_token.clone();

    // 1. Test onRequest + onResponse (lazily decompressed gzipped JSON) + sharedState counter across 2 calls
    for expected_hit in ["1", "2"] {
        let (status, headers, body) = send_http_via_proxy(
            &proxy_addr,
            "POST",
            &format!("http://{upstream_addr}/gzip-api"),
            &[
                ("Host", &upstream_addr.to_string()),
                ("Content-Type", "application/json"),
            ],
            Bytes::from_static(br#"{"client":1}"#),
        )
        .await?;
        assert_eq!(status, StatusCode::OK);
        assert!(
            headers.get(header::CONTENT_ENCODING).is_none(),
            "Content-Encoding must be stripped after onResponse body mutation"
        );
        assert_eq!(
            headers.get("x-script-res").and_then(|v| v.to_str().ok()),
            Some("patched")
        );
        let parsed: Value = serde_json::from_slice(&body)?;
        assert_eq!(parsed["seen_header"], "injected-ok");
        assert_eq!(parsed["seen_hits"], expected_hit);
        assert_eq!(parsed["counter_echo"], expected_hit);
        assert_eq!(parsed["patched_in_response"], true);
        let echoed_req: Value = serde_json::from_str(
            parsed["seen_body"]
                .as_str()
                .ok_or("missing seen_body string")?,
        )?;
        assert_eq!(echoed_req["added_by_script"], true);
    }

    // 2. Test respondWith short-circuit without touching upstream
    let hits_before_short = upstream_hits.load(Ordering::SeqCst);
    let (short_status, short_headers, short_body) = send_http_via_proxy(
        &proxy_addr,
        "GET",
        &format!("http://{upstream_addr}/short"),
        &[("Host", &upstream_addr.to_string())],
        Bytes::new(),
    )
    .await?;
    assert_eq!(short_status, StatusCode::IM_A_TEAPOT);
    assert_eq!(
        short_headers
            .get("x-mocked-by")
            .and_then(|v| v.to_str().ok()),
        Some("boa")
    );
    let short_json: Value = serde_json::from_slice(&short_body)?;
    assert_eq!(short_json["short_circuited"], true);
    assert_eq!(upstream_hits.load(Ordering::SeqCst), hits_before_short);

    // 3. Test infinite loop aborts in <500ms (fail-open) while concurrent flow finishes immediately
    let loop_started = Instant::now();
    let host_str = upstream_addr.to_string();
    let host_hdr = [("Host", host_str.as_str())];
    let loop_url = format!("http://{upstream_addr}/loop");
    let fast_url = format!("http://{upstream_addr}/fast");
    let loop_fut = send_http_via_proxy(&proxy_addr, "GET", &loop_url, &host_hdr, Bytes::new());
    let fast_fut = send_http_via_proxy(&proxy_addr, "GET", &fast_url, &host_hdr, Bytes::new());
    let (loop_res, fast_res) = tokio::join!(loop_fut, fast_fut);
    let loop_elapsed = loop_started.elapsed();
    assert!(
        loop_elapsed < Duration::from_millis(500),
        "infinite loop took too long: {loop_elapsed:?}"
    );
    let (loop_status, _, loop_body) = loop_res?;
    assert_eq!(loop_status, StatusCode::OK);
    assert_eq!(&loop_body[..], b"ok:/loop");
    let (fast_status, _, fast_body) = fast_res?;
    assert_eq!(fast_status, StatusCode::OK);
    assert_eq!(&fast_body[..], b"ok:/fast");

    // 4. Verify control plane script logs & dry-run POST /api/v1/scripts/test
    let (logs_status, logs_body) = control_request(
        &control_addr,
        &token,
        "GET",
        "/api/v1/scripts/logs",
        Bytes::new(),
    )
    .await?;
    assert_eq!(logs_status, StatusCode::OK);
    let logs_json: Value = serde_json::from_slice(&logs_body)?;
    let logs_arr = logs_json["logs"].as_array().ok_or("expected logs array")?;
    assert!(logs_arr.iter().any(|l| l["level"] == "log"));
    assert!(logs_arr.iter().any(|l| l["level"] == "warn"));
    assert!(logs_arr.iter().any(|l| l["level"] == "error"));

    let test_req = ScriptTestRequest {
        code:
            r#"function onRequest(ctx, req) { req.setHeader("X-Dry", "1"); console.log("dry"); }"#
                .to_string(),
        phase: "request".to_string(),
        method: "GET".to_string(),
        url: "https://example.com/dry".to_string(),
        request_headers: vec![],
        request_body: None,
        status_code: None,
        response_headers: vec![],
        response_body: None,
    };
    let (test_status, test_body) = control_request(
        &control_addr,
        &token,
        "POST",
        "/api/v1/scripts/test",
        Bytes::from(serde_json::to_vec(&test_req)?),
    )
    .await?;
    assert_eq!(test_status, StatusCode::OK);
    let test_resp: ScriptTestResponse = serde_json::from_slice(&test_body)?;
    assert!(test_resp.ok);
    assert!(
        test_resp
            .request_headers
            .iter()
            .any(|(k, v)| k == "X-Dry" && v == "1")
    );
    assert_eq!(test_resp.logs.len(), 1);

    let (del_status, del_body) = control_request(
        &control_addr,
        &token,
        "DELETE",
        "/api/v1/scripts/logs",
        Bytes::new(),
    )
    .await?;
    assert_eq!(del_status, StatusCode::OK);
    let del_json: Value = serde_json::from_slice(&del_body)?;
    assert_eq!(del_json["logs"].as_array().map(Vec::len), Some(0));

    // Confirm matched_rule_action == "script" was recorded in FlowStore
    let flows_page = server.store().list_since_id(0, 20);
    assert!(
        flows_page
            .flows
            .iter()
            .any(|f| f.matched_rule_action.as_deref() == Some("script"))
    );

    server.shutdown().await;
    upstream_task.abort();
    Ok(())
}

#[tokio::test]
async fn test_phase8_codegen_diff_har_session_and_mcp_tools()
-> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let dir1 = TempDirGuard::new("har1")?;
    let dir2 = TempDirGuard::new("har2")?;

    let png_payload: Vec<u8> = vec![
        0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0xFE, 0xFF,
    ];
    let png_for_srv = png_payload.clone();

    let upstream_listener = TcpListener::bind("127.0.0.1:0").await?;
    let upstream_addr = upstream_listener.local_addr()?;

    let upstream_task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = upstream_listener.accept().await else {
                break;
            };
            let png = png_for_srv.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let png_inner = png.clone();
                    async move {
                        let path = req.uri().path().to_string();
                        if path == "/json-a" {
                            let mut resp =
                                Response::new(Full::new(Bytes::from_static(br#"{"b":2,"a":1}"#)));
                            resp.headers_mut().insert(
                                header::CONTENT_TYPE,
                                http::HeaderValue::from_static("application/json"),
                            );
                            return Ok::<_, std::convert::Infallible>(resp);
                        }
                        if path == "/json-b" {
                            let mut resp = Response::new(Full::new(Bytes::from_static(
                                br#"{"a": 1, "b": 2}"#,
                            )));
                            resp.headers_mut().insert(
                                header::CONTENT_TYPE,
                                http::HeaderValue::from_static("application/json"),
                            );
                            return Ok::<_, std::convert::Infallible>(resp);
                        }
                        if path == "/binary.png" {
                            let mut resp = Response::new(Full::new(Bytes::from(png_inner)));
                            resp.headers_mut().insert(
                                header::CONTENT_TYPE,
                                http::HeaderValue::from_static("image/png"),
                            );
                            return Ok::<_, std::convert::Infallible>(resp);
                        }
                        Ok::<_, std::convert::Infallible>(Response::new(Full::new(
                            Bytes::from_static(b"ok"),
                        )))
                    }
                });
                let _ = server_h1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    let server = ProxyServer::start(ProxyServerConfig {
        listen_port: 0,
        control_port: 0,
        runtime_dir: Some(dir1.path.clone()),
        ..ProxyServerConfig::default()
    })
    .await?;

    let proxy_addr = server.discovery().proxy_ipv4.clone();
    let control_addr = server.discovery().control_addr.clone();
    let token = server.discovery().auth_token.clone();

    // Capture 3 flows: /json-a, /json-b (same JSON different key order), and /binary.png
    let _ = send_http_via_proxy(
        &proxy_addr,
        "POST",
        &format!("http://{upstream_addr}/json-a?x=1&y=2"),
        &[
            ("Host", &upstream_addr.to_string()),
            ("Content-Type", "application/json"),
            ("X-Author", "O'Reilly"),
        ],
        Bytes::from_static(br#"{"b":2,"a":1}"#),
    )
    .await?;
    let _ = send_http_via_proxy(
        &proxy_addr,
        "POST",
        &format!("http://{upstream_addr}/json-b?y=2&x=1"),
        &[
            ("Host", &upstream_addr.to_string()),
            ("content-type", "application/json"),
            ("x-author", "O'Reilly"),
        ],
        Bytes::from_static(br#"{"a": 1, "b": 2}"#),
    )
    .await?;
    let _ = send_http_via_proxy(
        &proxy_addr,
        "GET",
        &format!("http://{upstream_addr}/binary.png"),
        &[("Host", &upstream_addr.to_string())],
        Bytes::new(),
    )
    .await?;

    // 1. Copy-As Codegen for all 8 targets via control plane
    let targets = [
        ("curl_posix", "curl -X POST"),
        ("curl_powershell", "curl.exe -X POST"),
        ("python_requests", "import requests"),
        ("js_fetch", "await fetch("),
        ("node_axios", "import axios from \"axios\""),
        ("go_net_http", "http.NewRequest(\"POST\""),
        ("rust_reqwest", "reqwest::Client::new()"),
        ("swift_url_session", "URLSession.shared.data"),
    ];
    for (target_name, expected_sub) in targets {
        let (st, body) = control_request(
            &control_addr,
            &token,
            "GET",
            &format!("/api/v1/flows/1/codegen?target={target_name}"),
            Bytes::new(),
        )
        .await?;
        assert_eq!(st, StatusCode::OK, "codegen failed for {target_name}");
        let parsed: Value = serde_json::from_slice(&body)?;
        assert_eq!(parsed["flow_id"], 1);
        assert_eq!(parsed["target"], target_name);
        let code = parsed["code"].as_str().ok_or("missing code")?;
        assert!(
            code.contains(expected_sub),
            "target {target_name} missing '{expected_sub}': {code}"
        );
    }

    // 2. Structural Flow Diff via control plane (JSON key-order insensitive; base URL differs /json-a vs /json-b)
    let (diff_st, diff_body) = control_request(
        &control_addr,
        &token,
        "POST",
        "/api/v1/flows/diff",
        Bytes::from_static(br#"{"left_flow_id":1,"right_flow_id":2}"#),
    )
    .await?;
    assert_eq!(diff_st, StatusCode::OK);
    let diff_report: FlowDiffReport = serde_json::from_slice(&diff_body)?;
    assert!(!diff_report.identical); // /json-a vs /json-b base url differs
    assert!(
        diff_report
            .request_body_lines
            .iter()
            .all(|l| l.kind == proxy_domain::DiffLineKind::Context),
        "JSON key order should produce zero request body diffs"
    );
    assert!(
        diff_report
            .response_body_lines
            .iter()
            .all(|l| l.kind == proxy_domain::DiffLineKind::Context),
        "JSON key order should produce zero response body diffs"
    );

    // 3. HAR 1.2 export -> import into fresh server preserving binary base64 PNG body
    let (har_st, har_bytes) = control_request(
        &control_addr,
        &token,
        "GET",
        "/api/v1/har/export",
        Bytes::new(),
    )
    .await?;
    assert_eq!(har_st, StatusCode::OK);
    let har_str = String::from_utf8(har_bytes.to_vec())?;
    let har_val: Value = serde_json::from_str(&har_str)?;
    assert_eq!(har_val["log"]["version"], "1.2");
    assert_eq!(har_val["log"]["entries"].as_array().map(Vec::len), Some(3));
    assert_eq!(
        har_val["log"]["entries"][2]["response"]["content"]["encoding"],
        "base64"
    );

    let server2 = ProxyServer::start(ProxyServerConfig {
        listen_port: 0,
        control_port: 0,
        runtime_dir: Some(dir2.path.clone()),
        ..ProxyServerConfig::default()
    })
    .await?;
    let (imp_st, imp_body) = control_request(
        &server2.discovery().control_addr,
        &server2.discovery().auth_token,
        "POST",
        "/api/v1/har/import",
        har_bytes.clone(),
    )
    .await?;
    assert_eq!(imp_st, StatusCode::OK);
    let imp_json: Value = serde_json::from_slice(&imp_body)?;
    assert_eq!(imp_json["imported_count"], 3);
    let restored_png = server2
        .store()
        .read_body_bytes(3, flow_store::BodyPart::Response)?;
    assert_eq!(restored_png, png_payload);

    // 4. Compressed `.netpane` session archive round-trip
    let pins = server.toggle_pin("api.example.com", Some(true))?;
    let rules = server.rules_snapshot().rules;
    let session_bytes = flow_store::export_session_bytes(&har_str, &rules, &pins)?;
    let restored_session = flow_store::import_session_bytes(&session_bytes)?;
    assert_eq!(restored_session.pinned_hosts, pins);
    assert_eq!(restored_session.rules, rules);
    assert_eq!(restored_session.har.log.version, "1.2");

    // 5. MCP tools/list (20 tools!) + 3 new Phase 8 MCP tools
    let list_resp = server
        .handle_mcp_jsonrpc(json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}))
        .await
        .ok_or("missing tools/list response")?;
    let tools = list_resp["result"]["tools"]
        .as_array()
        .ok_or("missing tools array")?;
    assert_eq!(tools.len(), 20, "expected 20 MCP tools");

    let cg_mcp = server
        .handle_mcp_jsonrpc(json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "generate_request_code",
                "arguments": { "flow_id": 1, "target": "rust_reqwest" }
            }
        }))
        .await
        .ok_or("missing generate_request_code response")?;
    assert_eq!(cg_mcp["result"]["isError"], false);
    let cg_payload: Value = serde_json::from_str(
        cg_mcp["result"]["content"][0]["text"]
            .as_str()
            .ok_or("text")?,
    )?;
    assert_eq!(cg_payload["flow_id"], 1);
    assert_eq!(cg_payload["target"], "rust_reqwest");
    assert!(
        cg_payload["code"]
            .as_str()
            .unwrap_or("")
            .contains("reqwest::Client::new()")
    );

    let diff_mcp = server
        .handle_mcp_jsonrpc(json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "diff_flows",
                "arguments": { "left_flow_id": 1, "right_flow_id": 2 }
            }
        }))
        .await
        .ok_or("missing diff_flows response")?;
    assert_eq!(diff_mcp["result"]["isError"], false);
    let diff_mcp_report: FlowDiffReport = serde_json::from_str(
        diff_mcp["result"]["content"][0]["text"]
            .as_str()
            .ok_or("text")?,
    )?;
    assert_eq!(diff_mcp_report.summary_diffs.len(), 3);

    let har_mcp = server
        .handle_mcp_jsonrpc(json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "export_har",
                "arguments": { "limit": 2 }
            }
        }))
        .await
        .ok_or("missing export_har response")?;
    assert_eq!(har_mcp["result"]["isError"], false);
    let har_mcp_payload: Value = serde_json::from_str(
        har_mcp["result"]["content"][0]["text"]
            .as_str()
            .ok_or("text")?,
    )?;
    assert_eq!(har_mcp_payload["entry_count"], 2);
    assert_eq!(har_mcp_payload["har"]["log"]["version"], "1.2");

    server2.shutdown().await;
    server.shutdown().await;
    upstream_task.abort();
    Ok(())
}

#[tokio::test]
async fn test_phase8_mobile_portal_lan_toggle_and_terminal_env()
-> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let dir = TempDirGuard::new("mobile")?;

    let upstream_listener = TcpListener::bind("127.0.0.1:0").await?;
    let upstream_addr = upstream_listener.local_addr()?;
    let upstream_task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = upstream_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let svc = service_fn(|_req: Request<hyper::body::Incoming>| async move {
                    Ok::<_, std::convert::Infallible>(Response::new(Full::new(Bytes::from_static(
                        b"hello-mobile",
                    ))))
                });
                let _ = server_h1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    let server = ProxyServer::start(ProxyServerConfig {
        listen_port: 0,
        control_port: 0,
        runtime_dir: Some(dir.path.clone()),
        ..ProxyServerConfig::default()
    })
    .await?;

    let proxy_addr = server.discovery().proxy_ipv4.clone();
    let control_addr = server.discovery().control_addr.clone();
    let token = server.discovery().auth_token.clone();

    // 1. Captive mobile CA onboarding page & /ssl PEM download
    let (home_st, home_hdrs, home_body) = send_http_via_proxy(
        &proxy_addr,
        "GET",
        "http://proxy.netpane/",
        &[("Host", "proxy.netpane")],
        Bytes::new(),
    )
    .await?;
    assert_eq!(home_st, StatusCode::OK);
    assert!(
        home_hdrs
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .contains("text/html")
    );
    let html = String::from_utf8_lossy(&home_body);
    assert!(html.contains("/ssl"));
    assert!(html.contains("Download Netpane Root CA Certificate"));

    let (ssl_st, ssl_hdrs, ssl_body) = send_http_via_proxy(
        &proxy_addr,
        "GET",
        "http://proxy.netpane/ssl",
        &[("Host", "proxy.netpane")],
        Bytes::new(),
    )
    .await?;
    assert_eq!(ssl_st, StatusCode::OK);
    assert_eq!(
        ssl_hdrs
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some("application/x-x509-ca-cert")
    );
    assert_eq!(
        ssl_hdrs
            .get(header::CONTENT_DISPOSITION)
            .and_then(|v| v.to_str().ok()),
        Some("attachment; filename=\"netpane-root-ca.cer\"")
    );
    assert_eq!(&ssl_body[..], server.ca().cert_pem().as_bytes());

    // 2. Opt-in 0.0.0.0 Mobile LAN listener toggle ON & OFF
    let (st0, body0) = control_request(
        &control_addr,
        &token,
        "GET",
        "/api/v1/mobile/status",
        Bytes::new(),
    )
    .await?;
    assert_eq!(st0, StatusCode::OK);
    let status0: MobilePortalStatus = serde_json::from_slice(&body0)?;
    assert!(!status0.allow_remote_clients);
    assert!(status0.lan_listen_addr.is_none());
    assert_eq!(status0.portal_url, "http://proxy.netpane/ssl");
    assert!(status0.qr_svg.starts_with("<svg "));

    let (st_on, body_on) = control_request(
        &control_addr,
        &token,
        "POST",
        "/api/v1/mobile/settings",
        Bytes::from_static(br#"{"allow_remote_clients":true}"#),
    )
    .await?;
    assert_eq!(st_on, StatusCode::OK);
    let status_on: MobilePortalStatus = serde_json::from_slice(&body_on)?;
    assert!(status_on.allow_remote_clients);
    let lan_addr = status_on
        .lan_listen_addr
        .as_deref()
        .ok_or("expected lan_listen_addr")?;
    assert!(lan_addr.starts_with("0.0.0.0:"));
    let lan_port = status_on.proxy_port_for_mobile;

    // Proxy a live request through the newly bound LAN port
    let (lan_st, _, lan_body) = send_http_via_proxy(
        &format!("127.0.0.1:{lan_port}"),
        "GET",
        &format!("http://{upstream_addr}/lan-check"),
        &[("Host", &upstream_addr.to_string())],
        Bytes::new(),
    )
    .await?;
    assert_eq!(lan_st, StatusCode::OK);
    assert_eq!(&lan_body[..], b"hello-mobile");

    // Toggle OFF: LAN listener closes immediately while primary loopback stays alive
    let (st_off, body_off) = control_request(
        &control_addr,
        &token,
        "POST",
        "/api/v1/mobile/settings",
        Bytes::from_static(br#"{"allow_remote_clients":false}"#),
    )
    .await?;
    assert_eq!(st_off, StatusCode::OK);
    let status_off: MobilePortalStatus = serde_json::from_slice(&body_off)?;
    assert!(!status_off.allow_remote_clients);
    assert!(status_off.lan_listen_addr.is_none());

    assert!(
        TcpStream::connect(format!("127.0.0.1:{lan_port}"))
            .await
            .is_err(),
        "LAN port should be closed after toggling allow_remote_clients=false"
    );

    let (loop_st, _, loop_body) = send_http_via_proxy(
        &proxy_addr,
        "GET",
        &format!("http://{upstream_addr}/still-alive"),
        &[("Host", &upstream_addr.to_string())],
        Bytes::new(),
    )
    .await?;
    assert_eq!(loop_st, StatusCode::OK);
    assert_eq!(&loop_body[..], b"hello-mobile");

    // 3. GET /api/v1/env terminal & WSL2 bundle
    let (env_st, env_body) =
        control_request(&control_addr, &token, "GET", "/api/v1/env", Bytes::new()).await?;
    assert_eq!(env_st, StatusCode::OK);
    let env_bundle: TerminalEnvBundle = serde_json::from_slice(&env_body)?;
    assert!(env_bundle.powershell.contains("$env:HTTP_PROXY"));
    assert!(env_bundle.powershell.contains("$env:CARGO_HTTP_CAINFO"));
    assert!(env_bundle.cmd.contains("set \"HTTPS_PROXY="));
    assert!(env_bundle.bash_zsh.contains("export NODE_EXTRA_CA_CERTS="));
    assert!(env_bundle.wsl.contains("export SSL_CERT_FILE="));
    #[cfg(windows)]
    assert!(
        env_bundle.wsl.contains("/mnt/"),
        "Windows CA path should be converted to /mnt/<drive>/... in WSL snippet: {}",
        env_bundle.wsl
    );

    server.shutdown().await;
    upstream_task.abort();
    Ok(())
}

#[tokio::test]
async fn phase8_audit_lan_self_loop_508_active_tunnel_cancel_and_map_local_private_path_block()
-> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let temp_dir = TempDirGuard::new("audit-lan")?;
    let runtime_dir = temp_dir.path.clone();

    // Simple long-lived TCP echo upstream for testing CONNECT tunnel cancellation on LAN toggle-off.
    let echo_listener = TcpListener::bind("127.0.0.1:0").await?;
    let echo_addr = echo_listener.local_addr()?;
    let echo_task = tokio::spawn(async move {
        while let Ok((mut sock, _)) = echo_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 256];
                while let Ok(n) = sock.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    if sock.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });

    let server = ProxyServer::start(ProxyServerConfig {
        listen_port: 0,
        bind_ipv6_loopback: false,
        control_port: 0,
        runtime_dir: Some(runtime_dir.clone()),
        ssl_proxying_enabled: false,
        ..ProxyServerConfig::default()
    })
    .await?;

    let proxy_addr = server.discovery().proxy_ipv4.clone();
    let control_addr = server.discovery().control_addr.clone();
    let token = server.discovery().auth_token.clone();

    // 1. P0-5: POST /api/v1/rules/upsert must reject MapLocal targeting runtime.json or CA key.
    let private_targets = vec![
        server.runtime_file().display().to_string(),
        runtime_dir.join("ca-key.pem").display().to_string(),
        server
            .ca()
            .cert_pem_path()
            .parent()
            .ok_or("missing ca dir parent")?
            .join(proxy_engine::tls::ROOT_CA_KEY_FILENAME)
            .display()
            .to_string(),
    ];
    for blocked_path in private_targets {
        let bad_rule = RuleEntry {
            id: "bad-map-local-private".to_string(),
            name: "Exfil Private".to_string(),
            enabled: true,
            source: RuleSource::User,
            priority: 100,
            match_spec: MatchSpec {
                host_glob: Some("evil.test".to_string()),
                path_glob: None,
                method: None,
            },
            action: RuleAction::MapLocal {
                local_path: blocked_path.clone(),
                status_code: 200,
                headers: vec![],
            },
        };
        let (st, _) = control_request(
            &control_addr,
            &token,
            "POST",
            "/api/v1/rules/upsert",
            Bytes::from(serde_json::to_vec(&bad_rule)?),
        )
        .await?;
        assert_eq!(
            st,
            StatusCode::BAD_REQUEST,
            "expected 400 rejecting private MapLocal path {blocked_path}"
        );
    }

    // 2. P1-LAN: Enable opt-in 0.0.0.0 mobile LAN listener -> verify 508 self-loop guard on LAN port & LAN IP.
    let lan_status = server.set_mobile_allow_remote(true).await?;
    assert!(lan_status.allow_remote_clients);
    let lan_port = lan_status.proxy_port_for_mobile;
    let lan_connect_addr = format!("127.0.0.1:{lan_port}");

    let (loop_st, _, _) = send_http_via_proxy(
        &lan_connect_addr,
        "GET",
        &format!("http://127.0.0.1:{lan_port}/self"),
        &[("Host", &format!("127.0.0.1:{lan_port}"))],
        Bytes::new(),
    )
    .await?;
    assert_eq!(loop_st, StatusCode::LOOP_DETECTED);

    if let Some(first_lan_ip) = lan_status.lan_ip_candidates.first() {
        let lan_target = format!("{first_lan_ip}:{lan_port}");
        let (lan_loop_st, _, _) = send_http_via_proxy(
            &proxy_addr,
            "GET",
            &format!("http://{lan_target}/lan-self"),
            &[("Host", &lan_target)],
            Bytes::new(),
        )
        .await?;
        assert_eq!(
            lan_loop_st,
            StatusCode::LOOP_DETECTED,
            "request to <lan_ip>:<lan_port> must return 508 Loop Detected"
        );
    }

    // 3. P1-LAN: Open an active CONNECT tunnel through the LAN listener, verify data flows,
    //    then toggle allow_remote_clients=false and assert the active tunnel terminates immediately!
    let mut tunnel_sock = TcpStream::connect(&lan_connect_addr).await?;
    let connect_req = format!("CONNECT {echo_addr} HTTP/1.1\r\nHost: {echo_addr}\r\n\r\n");
    tunnel_sock.write_all(connect_req.as_bytes()).await?;
    let mut resp_buf = vec![0u8; 256];
    let n = tunnel_sock.read(&mut resp_buf).await?;
    let resp_head = String::from_utf8_lossy(&resp_buf[..n]);
    assert!(
        resp_head.contains("200"),
        "expected 200 Connection Established, got: {resp_head}"
    );

    // Confirm tunnel is live and echoing bytes
    tunnel_sock.write_all(b"ping-lan").await?;
    let mut echo_buf = [0u8; 8];
    tunnel_sock.read_exact(&mut echo_buf).await?;
    assert_eq!(&echo_buf, b"ping-lan");

    // Toggle allow_remote_clients = false -> active tunnel MUST close immediately!
    let off_status = server.set_mobile_allow_remote(false).await?;
    assert!(!off_status.allow_remote_clients);

    let mut close_buf = [0u8; 16];
    let close_res = tokio::time::timeout(Duration::from_secs(2), tunnel_sock.read(&mut close_buf))
        .await
        .map_err(|_| "active LAN CONNECT tunnel should close promptly on toggle-off")?;
    match close_res {
        Ok(0) | Err(_) => {}
        Ok(read_n) => {
            return Err(
                format!("expected EOF/error on cancelled LAN tunnel, read {read_n} bytes").into(),
            );
        }
    }

    server.shutdown().await;
    echo_task.abort();
    Ok(())
}
