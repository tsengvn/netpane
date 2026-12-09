use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use os_sys::{
    OsProxyState, SYSTEM_PROXY_JOURNAL_FILENAME, read_mock_proxy_state, write_mock_proxy_state,
};
use proxy_domain::{FlowRowSummary, RuntimeDiscovery, SystemProxyStatus, UpstreamProxyConfig};
use serde::Deserialize;

static CLI_TEST_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new() -> Result<Self, Box<dyn std::error::Error>> {
        let seq = CLI_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("netpane-cli-run-test-{}-{seq}", std::process::id()));
        fs::create_dir_all(&path)?;
        Ok(Self { path })
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[derive(Debug, Deserialize)]
struct ListeningLine {
    event: String,
    runtime: RuntimeDiscovery,
}

#[derive(Debug, Deserialize)]
struct FlowCompletedLine {
    event: String,
    flow: FlowRowSummary,
}

#[test]
fn netpane_run_ndjson_streams_events_and_exits_cleanly_on_shutdown()
-> Result<(), Box<dyn std::error::Error>> {
    let runtime_dir = TempDirGuard::new()?;

    // Start a tiny local HTTP upstream
    let upstream = TcpListener::bind("127.0.0.1:0")?;
    let upstream_addr = upstream.local_addr()?;
    let upstream_thread = thread::spawn(move || {
        if let Ok((mut sock, _)) = upstream.accept() {
            let mut buf = [0u8; 2048];
            let _ = sock.read(&mut buf);
            let resp = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
            let _ = sock.write_all(resp.as_bytes());
        }
    });

    let bin = env!("CARGO_BIN_EXE_netpane");
    let mut child = Command::new(bin)
        .args([
            "run",
            "--port",
            "0",
            "--control-port",
            "0",
            "--runtime-dir",
            &runtime_dir.path.to_string_lossy(),
            "--ndjson",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;

    let stdout = child.stdout.take().ok_or("missing child stdout")?;
    let mut reader = BufReader::new(stdout);

    // 1. Read immediate listening event
    let mut first_line = String::new();
    reader.read_line(&mut first_line)?;
    let listening: ListeningLine = serde_json::from_str(first_line.trim())?;
    assert_eq!(listening.event, "listening");
    assert!(!listening.runtime.auth_token.is_empty());

    let runtime_json = runtime_dir.path.join("runtime.json");
    assert!(runtime_json.exists());

    // 2. Send one proxied HTTP request
    let mut proxy_conn = TcpStream::connect(&listening.runtime.proxy_ipv4)?;
    proxy_conn.set_read_timeout(Some(Duration::from_secs(5)))?;
    let req = format!(
        "GET http://{upstream_addr}/cli-check HTTP/1.1\r\nHost: {upstream_addr}\r\nConnection: close\r\n\r\n"
    );
    proxy_conn.write_all(req.as_bytes())?;
    let mut proxy_resp = String::new();
    proxy_conn.read_to_string(&mut proxy_resp)?;
    assert!(proxy_resp.starts_with("HTTP/1.1 200"));
    assert!(proxy_resp.ends_with("ok"));

    // 3. Read flow_completed NDJSON event
    let mut second_line = String::new();
    reader.read_line(&mut second_line)?;
    let completed: FlowCompletedLine = serde_json::from_str(second_line.trim())?;
    assert_eq!(completed.event, "flow_completed");
    assert_eq!(completed.flow.path, "/cli-check");
    assert_eq!(completed.flow.status_code, Some(200));

    // 4. Trigger graceful shutdown via control API
    let mut ctrl_conn = TcpStream::connect(&listening.runtime.control_addr)?;
    ctrl_conn.set_read_timeout(Some(Duration::from_secs(5)))?;
    let shutdown_req = format!(
        "POST /api/v1/shutdown HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        listening.runtime.auth_token
    );
    ctrl_conn.write_all(shutdown_req.as_bytes())?;
    let mut ctrl_resp = String::new();
    ctrl_conn.read_to_string(&mut ctrl_resp)?;
    assert!(ctrl_resp.contains(r#"{"shutting_down":true}"#));

    let status = child.wait()?;
    assert!(status.success(), "netpane run exited with {status}");
    assert!(!runtime_json.exists());

    let _ = upstream_thread.join();
    Ok(())
}

#[test]
fn netpane_cert_status_export_and_ssl_rule_eval_work_end_to_end()
-> Result<(), Box<dyn std::error::Error>> {
    let temp_dir = TempDirGuard::new()?;
    let ca_dir = temp_dir.path.join("ca");
    let exported_pem = temp_dir.path.join("exported-root.pem");
    let cases_file = temp_dir.path.join("ssl-rules.jsonl");
    let bin = env!("CARGO_BIN_EXE_netpane");

    // 1. netpane cert status --ca-dir <dir> --json
    let status_out = Command::new(bin)
        .args([
            "cert",
            "status",
            "--ca-dir",
            &ca_dir.to_string_lossy(),
            "--json",
        ])
        .output()?;
    assert!(
        status_out.status.success(),
        "cert status failed: {}",
        String::from_utf8_lossy(&status_out.stderr)
    );
    let status_json: proxy_domain::CaCertStatus = serde_json::from_slice(&status_out.stdout)?;
    assert!(status_json.exists);
    assert_eq!(status_json.subject_cn, "Netpane Root CA");
    assert_eq!(status_json.fingerprint_sha256.len(), 64);

    // 2. netpane cert export --out <path> --ca-dir <dir>
    let export_out = Command::new(bin)
        .args([
            "cert",
            "export",
            "--ca-dir",
            &ca_dir.to_string_lossy(),
            "--out",
            &exported_pem.to_string_lossy(),
        ])
        .output()?;
    assert!(
        export_out.status.success(),
        "cert export failed: {}",
        String::from_utf8_lossy(&export_out.stderr)
    );
    let pem_text = fs::read_to_string(&exported_pem)?;
    assert!(pem_text.contains("BEGIN CERTIFICATE"));
    assert!(pem_text.contains("END CERTIFICATE"));

    // 3. netpane eval-cases --kind ssl-rule --file <file>
    fs::write(
        &cases_file,
        concat!(
            r#"{"id":"ssl-cli-1","ssl_proxying_enabled":true,"honor_system_bypass":true,"rules":[{"id":"r1","name":"inc","enabled":true,"source":"user","priority":100,"match_spec":{"host_glob":"*.local.test","path_glob":null,"method":null},"action":{"kind":"ssl_include"}}],"host":"api.local.test","port":443,"expected":"intercept"}"#,
            "\n",
            r#"{"id":"ssl-cli-2","ssl_proxying_enabled":true,"honor_system_bypass":true,"rules":[{"id":"r1","name":"inc","enabled":true,"source":"user","priority":100,"match_spec":{"host_glob":"*","path_glob":null,"method":null},"action":{"kind":"ssl_include"}}],"host":"msftconnecttest.com","port":443,"expected":"passthrough_system_bypass"}"#,
            "\n"
        ),
    )?;
    let eval_out = Command::new(bin)
        .args([
            "eval-cases",
            "--kind",
            "ssl-rule",
            "--file",
            &cases_file.to_string_lossy(),
        ])
        .output()?;
    assert!(
        eval_out.status.success(),
        "eval-cases ssl-rule failed: {}",
        String::from_utf8_lossy(&eval_out.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&eval_out.stdout).trim(),
        r#"{"passed":2,"failed":0}"#
    );

    Ok(())
}

fn send_ctrl_post_json(
    control_addr: &str,
    auth_token: &str,
    path: &str,
    body: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    let mut conn = TcpStream::connect(control_addr)?;
    conn.set_read_timeout(Some(Duration::from_secs(5)))?;
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {auth_token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    conn.write_all(req.as_bytes())?;
    let mut resp = String::new();
    conn.read_to_string(&mut resp)?;
    let (_, json_body) = resp
        .split_once("\r\n\r\n")
        .ok_or("malformed HTTP response from control API")?;
    Ok(json_body.to_string())
}

#[test]
fn netpane_watchdog_restores_corporate_proxy_within_500ms_on_hard_kill()
-> Result<(), Box<dyn std::error::Error>> {
    let runtime_dir = TempDirGuard::new()?;
    let mock_file = runtime_dir.path.join("mock-os-proxy.json");
    let journal_file = runtime_dir.path.join(SYSTEM_PROXY_JOURNAL_FILENAME);

    // Pre-populate mock OS proxy with an existing corporate proxy 127.0.0.1:8888
    let initial_corp_state = OsProxyState {
        enabled: true,
        server: Some("127.0.0.1:8888".to_string()),
        bypass: Some("*.corp.local".to_string()),
        auto_config_url: None,
    };
    write_mock_proxy_state(&mock_file, &initial_corp_state)?;

    let bin = env!("CARGO_BIN_EXE_netpane");
    let mut child = Command::new(bin)
        .args([
            "run",
            "--port",
            "0",
            "--control-port",
            "0",
            "--runtime-dir",
            &runtime_dir.path.to_string_lossy(),
            "--ndjson",
        ])
        .env(os_sys::ENV_OS_PROXY_MOCK_FILE, &mock_file)
        .env(proxy_engine::sysproxy::ENV_NETPANE_CLI_BIN, bin)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;

    let stdout = child.stdout.take().ok_or("missing child stdout")?;
    let mut reader = BufReader::new(stdout);
    let mut first_line = String::new();
    reader.read_line(&mut first_line)?;
    let listening: ListeningLine = serde_json::from_str(first_line.trim())?;

    // Enable System Proxy through control API
    let enable_body = send_ctrl_post_json(
        &listening.runtime.control_addr,
        &listening.runtime.auth_token,
        "/api/v1/system-proxy",
        r#"{"enabled":true}"#,
    )?;
    let status: SystemProxyStatus = serde_json::from_str(&enable_body)?;
    assert!(status.enabled);
    assert_eq!(status.backend_kind, "mock_file");
    assert!(status.watchdog_active, "watchdog must be active");
    assert_eq!(
        status.chained_upstream,
        Some(UpstreamProxyConfig {
            host: "127.0.0.1".to_string(),
            port: 8888,
        })
    );
    assert!(journal_file.exists(), "journal must exist after enable");

    let active_mock = read_mock_proxy_state(&mock_file)?;
    assert!(active_mock.enabled);
    assert_eq!(
        active_mock.server.as_deref(),
        Some(listening.runtime.proxy_ipv4.as_str())
    );

    // HARD KILL parent process without clean shutdown (TerminateProcess / SIGKILL)!
    let kill_started = Instant::now();
    child.kill()?;
    let _ = child.wait()?;

    // Verify detached `netpane watchdog` restores 127.0.0.1:8888 & deletes journal within <500ms!
    let deadline = kill_started + Duration::from_millis(500);
    let mut restored = false;
    while Instant::now() < deadline {
        if !journal_file.exists()
            && let Ok(current) = read_mock_proxy_state(&mock_file)
            && current == initial_corp_state
        {
            restored = true;
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }

    assert!(
        restored,
        "watchdog did not restore corporate proxy & delete journal within 500ms (journal_exists={}, mock_state={:?})",
        journal_file.exists(),
        read_mock_proxy_state(&mock_file)
    );
    Ok(())
}

#[test]
fn netpane_watchdog_and_self_poison_guard_and_cli_sysproxy_and_filter_eval()
-> Result<(), Box<dyn std::error::Error>> {
    let temp_dir = TempDirGuard::new()?;
    let mock_file = temp_dir.path.join("mock-self-poison.json");
    let journal_file = temp_dir.path.join(SYSTEM_PROXY_JOURNAL_FILENAME);
    let bin = env!("CARGO_BIN_EXE_netpane");

    // 1. Start netpane run first so we know its bound port, then write a dirty self-pointing mock
    // file (no journal!) and enable System Proxy -> self-poison guard must record previous=disabled!
    let mut child = Command::new(bin)
        .args([
            "run",
            "--port",
            "0",
            "--control-port",
            "0",
            "--runtime-dir",
            &temp_dir.path.to_string_lossy(),
            "--ndjson",
        ])
        .env(os_sys::ENV_OS_PROXY_MOCK_FILE, &mock_file)
        .env(proxy_engine::sysproxy::ENV_NETPANE_CLI_BIN, bin)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;

    let stdout = child.stdout.take().ok_or("missing child stdout")?;
    let mut reader = BufReader::new(stdout);
    let mut first_line = String::new();
    reader.read_line(&mut first_line)?;
    let listening: ListeningLine = serde_json::from_str(first_line.trim())?;

    // Inject dirty self-pointing mock file with NO journal
    write_mock_proxy_state(
        &mock_file,
        &OsProxyState {
            enabled: true,
            server: Some(listening.runtime.proxy_ipv4.clone()),
            bypass: None,
            auto_config_url: None,
        },
    )?;

    let enable_body = send_ctrl_post_json(
        &listening.runtime.control_addr,
        &listening.runtime.auth_token,
        "/api/v1/system-proxy",
        r#"{"enabled":true}"#,
    )?;
    let enabled_status: SystemProxyStatus = serde_json::from_str(&enable_body)?;
    assert!(enabled_status.enabled);
    assert!(enabled_status.chained_upstream.is_none());
    assert!(enabled_status.watchdog_active);

    // Cleanly disable via POST /api/v1/system-proxy {"enabled":false}
    let disable_body = send_ctrl_post_json(
        &listening.runtime.control_addr,
        &listening.runtime.auth_token,
        "/api/v1/system-proxy",
        r#"{"enabled":false}"#,
    )?;
    let disabled_status: SystemProxyStatus = serde_json::from_str(&disable_body)?;
    assert!(!disabled_status.enabled);
    assert!(!disabled_status.watchdog_active);
    assert!(!journal_file.exists());
    let after_disable = read_mock_proxy_state(&mock_file)?;
    assert!(
        !after_disable.enabled,
        "self-poison guard must restore to disabled"
    );
    assert!(after_disable.server.is_none());

    // Graceful shutdown
    let _ = send_ctrl_post_json(
        &listening.runtime.control_addr,
        &listening.runtime.auth_token,
        "/api/v1/shutdown",
        "{}",
    )?;
    let exit = child.wait()?;
    assert!(exit.success());

    // 2. Test `netpane system-proxy status --json` and `netpane system-proxy off --json`
    write_mock_proxy_state(
        &mock_file,
        &OsProxyState {
            enabled: true,
            server: Some("127.0.0.1:9999".to_string()),
            bypass: None,
            auto_config_url: None,
        },
    )?;
    let st_out = Command::new(bin)
        .args([
            "system-proxy",
            "status",
            "--runtime-dir",
            &temp_dir.path.to_string_lossy(),
            "--mock-state-file",
            &mock_file.to_string_lossy(),
            "--json",
        ])
        .output()?;
    assert!(st_out.status.success());
    let st_json: SystemProxyStatus = serde_json::from_slice(&st_out.stdout)?;
    assert!(st_json.enabled);
    assert_eq!(st_json.backend_kind, "mock_file");

    let off_out = Command::new(bin)
        .args([
            "system-proxy",
            "off",
            "--runtime-dir",
            &temp_dir.path.to_string_lossy(),
            "--mock-state-file",
            &mock_file.to_string_lossy(),
            "--json",
        ])
        .output()?;
    assert!(off_out.status.success());
    let off_json: SystemProxyStatus = serde_json::from_slice(&off_out.stdout)?;
    assert!(!off_json.enabled);
    assert!(!read_mock_proxy_state(&mock_file)?.enabled);

    // 3. Test `netpane eval-cases --kind filter --file <jsonl>`
    let filter_cases = temp_dir.path.join("filter-cases.jsonl");
    fs::write(
        &filter_cases,
        concat!(
            r#"{"id":"flt-01","query":{"search":"v1/orders","methods":["POST"],"status_groups":["s2xx"],"content_categories":["json"],"pinned_only":true,"mitm_only":true},"pinned_hosts":["api.example.com"],"flow":{"id":1,"kind":"http","state":"completed","method":"POST","scheme":"https","host":"api.example.com","port":443,"path":"/v1/orders","client_addr":"127.0.0.1:50000","status_code":201,"content_type":"application/problem+json; charset=utf-8","req_body_bytes":10,"res_body_bytes":20,"started_at_ms":1,"duration_ms":5,"sni":"api.example.com","error":null,"http_version":"HTTP/2","mitm_decrypted":true,"passthrough_reason":null},"expected":true}"#,
            "\n",
            r#"{"id":"flt-02","query":{"content_categories":["xml"]},"pinned_hosts":[],"flow":{"id":2,"kind":"http","state":"completed","method":"GET","scheme":"https","host":"cdn.example.com","port":443,"path":"/icon.svg","client_addr":"127.0.0.1:50001","status_code":200,"content_type":"image/svg+xml","req_body_bytes":0,"res_body_bytes":100,"started_at_ms":2,"duration_ms":3,"sni":null,"error":null,"http_version":"HTTP/1.1","mitm_decrypted":false,"passthrough_reason":null},"expected":false}"#,
            "\n"
        ),
    )?;
    let eval_out = Command::new(bin)
        .args([
            "eval-cases",
            "--kind",
            "filter",
            "--file",
            &filter_cases.to_string_lossy(),
        ])
        .output()?;
    assert!(
        eval_out.status.success(),
        "eval-cases filter failed: {}",
        String::from_utf8_lossy(&eval_out.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&eval_out.stdout).trim(),
        r#"{"passed":2,"failed":0}"#
    );

    Ok(())
}
