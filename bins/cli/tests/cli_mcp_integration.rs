use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use proxy_engine::{ProxyServer, ProxyServerConfig};
use serde_json::{Value, json};

static CLI_MCP_COUNTER: AtomicU64 = AtomicU64::new(1);

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(label: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let id = CLI_MCP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "netpane-cli-mcp-{label}-{}-{id}",
            std::process::id()
        ));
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

#[tokio::test]
async fn netpane_mcp_live_attach_stdio_bridges_jsonrpc_without_stdout_noise()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDirGuard::new("live-attach")?;
    let server = ProxyServer::start(ProxyServerConfig {
        listen_port: 0,
        runtime_dir: Some(dir.path.clone()),
        ..ProxyServerConfig::default()
    })
    .await?;

    let runtime_file = server.runtime_file().to_path_buf();
    let bin = env!("CARGO_BIN_EXE_netpane");

    let run_stdio = tokio::task::spawn_blocking(move || -> Result<Vec<Value>, String> {
        let mut child = Command::new(bin)
            .args(["mcp", "--runtime-file", &runtime_file.to_string_lossy()])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("failed to spawn netpane mcp: {e}"))?;

        let mut stdin = child
            .stdin
            .take()
            .ok_or_else(|| "missing stdin pipe".to_string())?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| "missing stdout pipe".to_string())?;

        let messages = [
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2024-11-05",
                    "clientInfo": { "name": "stdio-live-client" }
                }
            }),
            // Notification: MUST produce ZERO lines on stdout!
            json!({
                "jsonrpc": "2.0",
                "method": "notifications/initialized"
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "ping",
                "params": {}
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": { "name": "proxy_status", "arguments": {} }
            }),
        ];

        for msg in &messages {
            let line = serde_json::to_string(msg).map_err(|e| e.to_string())?;
            writeln!(stdin, "{line}").map_err(|e| e.to_string())?;
        }
        stdin.flush().map_err(|e| e.to_string())?;
        drop(stdin);

        let reader = BufReader::new(stdout);
        let mut responses = Vec::new();
        for line_res in reader.lines() {
            let line = line_res.map_err(|e| e.to_string())?;
            let val: Value = serde_json::from_str(&line)
                .map_err(|e| format!("non-JSON line on stdout '{line}': {e}"))?;
            responses.push(val);
        }

        let status = child.wait().map_err(|e| e.to_string())?;
        if !status.success() {
            return Err(format!("netpane mcp exited with {status}"));
        }
        Ok(responses)
    })
    .await??;

    // 4 messages sent, 1 was a notification => EXACTLY 3 JSON-RPC response lines!
    assert_eq!(run_stdio.len(), 3);
    assert_eq!(run_stdio[0]["id"], 1);
    assert_eq!(run_stdio[0]["result"]["serverInfo"]["name"], "netpane-mcp");
    assert_eq!(run_stdio[1]["id"], 2);
    assert_eq!(run_stdio[1]["result"], json!({}));
    assert_eq!(run_stdio[2]["id"], 3);
    assert_eq!(run_stdio[2]["result"]["isError"], false);

    // Live server recorded client name from the stdio bridge!
    let status = server.mcp_status();
    assert_eq!(
        status.last_client_name.as_deref(),
        Some("stdio-live-client")
    );
    assert!(status.total_mcp_requests >= 4);

    server.shutdown().await;
    Ok(())
}

#[test]
fn netpane_mcp_standalone_stdio_works_without_running_server()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDirGuard::new("standalone")?;
    let bin = env!("CARGO_BIN_EXE_netpane");

    let mut child = Command::new(bin)
        .args([
            "mcp",
            "--standalone",
            "--port",
            "0",
            "--data-dir",
            &dir.path.to_string_lossy(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;

    let mut stdin = child.stdin.take().ok_or("missing stdin")?;
    let stdout = child.stdout.take().ok_or("missing stdout")?;

    writeln!(
        stdin,
        "{}",
        json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "initialize",
            "params": { "protocolVersion": "2024-11-05" }
        })
    )?;
    writeln!(
        stdin,
        "{}",
        json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        })
    )?;
    writeln!(
        stdin,
        "{}",
        json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/list"
        })
    )?;
    stdin.flush()?;
    drop(stdin);

    let reader = BufReader::new(stdout);
    let mut responses = Vec::new();
    for line_res in reader.lines() {
        let line = line_res?;
        let val: Value = serde_json::from_str(&line)?;
        responses.push(val);
    }

    let status = child.wait()?;
    assert!(status.success());
    assert_eq!(responses.len(), 2);
    assert_eq!(responses[0]["id"], 10);
    assert_eq!(responses[1]["id"], 11);
    assert_eq!(
        responses[1]["result"]["tools"].as_array().map(Vec::len),
        Some(20)
    );
    Ok(())
}
