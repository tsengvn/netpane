use std::collections::HashSet;
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use clap::{Parser, Subcommand, ValueEnum};
use flow_store::{DEFAULT_MAX_FLOWS, FlowStore, NewFlowInput, StoreConfig};
use http::{Request, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper::client::conn::http1 as client_h1;
use hyper_util::rt::TokioIo;
use proxy_domain::{
    BlockMode, BreakpointMatchResult, CodegenTarget, ComposeCookiePair, ComposeKeyValue,
    ContentCategory, DiffChangeKind, EngineInfo, FlowDiffSide, FlowFilterQuery, FlowKind,
    FlowRowSummary, FlowTiming, MatchSpec, RequestSnapshot, RuleAction, RuleEntry, RuleSource,
    RuntimeDiscovery, SetCookieEntry, SseStreamDecoder, SslDecision, StatusGroup, StreamDirection,
    StreamFrameKind, StreamFrameRecord, TrafficDecision, UpstreamProxyConfig, WsStreamDecoder,
    build_effective_compose_headers, build_terminal_env_bundle, compute_flow_diff,
    evaluate_breakpoint_rules, evaluate_ssl_connect, evaluate_traffic_rules,
    extract_tls_client_hello_sni, generate_request_code, matches_flow_summary, matches_request,
    parse_cookie_header, parse_set_cookie_headers, sync_url_query_params, to_curl_posix,
    validate_rule_action,
};
use proxy_engine::control::{resolve_ca_dir, resolve_runtime_dir};
use proxy_engine::tls::{CertificateAuthority, ROOT_CA_PEM_FILENAME};
use proxy_engine::{DEFAULT_PROXY_PORT, ProxyServer, ProxyServerConfig};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::broadcast;

#[derive(Debug, Parser)]
#[command(
    name = "netpane",
    version,
    about = "Netpane headless CLI, behavioral gate runner, and crash watchdog"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Inspect runtime environment, engine metadata, and OS proxy support.
    Doctor {
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Manage the local Netpane Root CA certificate (status, export, OS trust install).
    Cert {
        #[command(subcommand)]
        action: CertCommands,
    },
    /// Evaluate golden JSONL behavioral test cases against proxy-domain.
    EvalCases {
        /// Case schema kind (`curl`, `codegen`, `diff`, `match`, `sni`, `ssl-rule`, `filter`, `traffic-rule`, `compose`, `breakpoint`, or `stream-frame`).
        #[arg(long, value_enum)]
        kind: CaseKind,
        /// Path to the JSONL test case file.
        #[arg(long)]
        file: PathBuf,
    },
    /// Run headless HTTP/HTTPS MITM proxy, blind CONNECT tunnel, and loopback control plane.
    Run {
        /// Proxy listen port (`0` for OS-assigned ephemeral port).
        #[arg(long, default_value_t = DEFAULT_PROXY_PORT)]
        port: u16,
        /// Loopback control plane port (`0` for OS-assigned ephemeral port).
        #[arg(long, default_value_t = 0)]
        control_port: u16,
        /// Directory for `runtime.json` and `flows.arena` (defaults to NETPANE_RUNTIME_DIR or ~/.netpane).
        #[arg(long)]
        runtime_dir: Option<PathBuf>,
        /// Directory for local Root CA files (defaults to `<runtime_dir>/ca`).
        #[arg(long)]
        ca_dir: Option<PathBuf>,
        /// Host glob to include in TLS MITM decryption (repeatable).
        #[arg(long = "ssl-include")]
        ssl_include: Vec<String>,
        /// Host glob to exclude from TLS MITM decryption (repeatable).
        #[arg(long = "ssl-exclude")]
        ssl_exclude: Vec<String>,
        /// Disable built-in OS / pinning SSL bypass list.
        #[arg(long)]
        no_system_bypass: bool,
        /// Write NSS TLS session secrets (`SSLKEYLOGFILE`) to this path for Wireshark.
        #[arg(long)]
        ssl_keylog_file: Option<PathBuf>,
        /// Skip upstream TLS certificate verification (intended for local HTTPS testing).
        #[arg(long)]
        insecure_upstream: bool,
        /// Chain all outbound HTTP and CONNECT traffic through an upstream corporate proxy (`host:port`).
        #[arg(long)]
        upstream_proxy: Option<String>,
        /// Map Local rule (`<host[/path_glob]>=<local_path>`, repeatable).
        #[arg(long = "map-local")]
        map_local: Vec<String>,
        /// Map Remote rule (`<from_host[/prefix]>=<target_url>`, repeatable).
        #[arg(long = "map-remote")]
        map_remote: Vec<String>,
        /// Block host glob with 403 Forbidden (repeatable).
        #[arg(long = "block-host")]
        block_host: Vec<String>,
        /// DNS Spoof rule (`<host_glob>=<target_ip>`, repeatable).
        #[arg(long = "dns-spoof")]
        dns_spoof: Vec<String>,
        /// Emit NDJSON events (`listening` and `flow_completed`) to stdout.
        #[arg(long)]
        ndjson: bool,
    },
    /// Inspect or disable OS System Proxy settings (with rollback journal support).
    #[command(name = "system-proxy")]
    SystemProxy {
        #[command(subcommand)]
        action: SystemProxyCommands,
    },
    /// Out-of-process pipe-bound proxy rollback watchdog (restores journal on stdin EOF).
    Watchdog {
        /// Path to `system-proxy-journal.json` to restore if still present when stdin closes.
        #[arg(long)]
        journal: PathBuf,
        /// Optional mock proxy state JSON file path (hermetic testing without touching OS proxy).
        #[arg(long)]
        mock_state_file: Option<PathBuf>,
    },
    /// Run the local MCP JSON-RPC 2.0 stdio bridge (live-attaching to a running Netpane session or standalone).
    Mcp {
        /// Explicit path to `runtime.json` (defaults to NETPANE_RUNTIME_FILE or `<data-dir>/runtime.json`).
        #[arg(long)]
        runtime_file: Option<PathBuf>,
        /// Start an embedded in-process proxy engine instead of attaching to an existing session.
        #[arg(long)]
        standalone: bool,
        /// Automatically start an embedded proxy engine if no live session is discovered.
        #[arg(long)]
        auto_start: bool,
        /// Proxy listen port when starting an embedded server (`0` for ephemeral).
        #[arg(long, default_value_t = DEFAULT_PROXY_PORT)]
        port: u16,
        /// Data/runtime directory for embedded mode or default `runtime.json` lookup.
        #[arg(long)]
        data_dir: Option<PathBuf>,
        /// Skip upstream TLS certificate verification when running an embedded engine.
        #[arg(long)]
        insecure_upstream: bool,
    },
    /// Print shell environment variables (`HTTP_PROXY`, `HTTPS_PROXY`, CA cert bundles) for terminal/WSL2 capture.
    Env {
        /// Target shell (`powershell`, `cmd`, `bash`, `zsh`, or `wsl`).
        #[arg(long, value_enum)]
        shell: Option<EnvShell>,
        /// Proxy port (defaults to 9090).
        #[arg(long, default_value_t = DEFAULT_PROXY_PORT)]
        port: u16,
        /// Netpane runtime/data directory containing `ca/netpane-root-ca.pem`.
        #[arg(long)]
        data_dir: Option<PathBuf>,
        /// Emit full TerminalEnvBundle as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Export captured flows from a live Netpane session to a HAR 1.2 file.
    #[command(name = "export-har")]
    ExportHar {
        /// Output `.har` file path.
        #[arg(long)]
        output: PathBuf,
        /// Explicit path to `runtime.json`.
        #[arg(long)]
        runtime_file: Option<PathBuf>,
        /// Data/runtime directory containing `runtime.json`.
        #[arg(long)]
        data_dir: Option<PathBuf>,
    },
    /// Import a HAR 1.2 file into a live Netpane session.
    #[command(name = "import-har")]
    ImportHar {
        /// Input `.har` file path.
        #[arg(long)]
        file: PathBuf,
        /// Explicit path to `runtime.json`.
        #[arg(long)]
        runtime_file: Option<PathBuf>,
        /// Data/runtime directory containing `runtime.json`.
        #[arg(long)]
        data_dir: Option<PathBuf>,
    },
    /// Run a 100,000-flow SoA ring-buffer soak and sub-millisecond filter benchmark.
    #[command(name = "bench-soak")]
    BenchSoak {
        /// Base number of flows to ingest (defaults to 100000).
        #[arg(long, default_value_t = DEFAULT_MAX_FLOWS)]
        flows: usize,
        /// Extra overflow flows inserted past `--flows` to verify ring eviction (defaults to 5000).
        #[arg(long, default_value_t = 5_000)]
        overflow: usize,
        /// Emit machine-readable JSON benchmark metrics to stdout.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum EnvShell {
    Powershell,
    Cmd,
    Bash,
    Zsh,
    Wsl,
}

#[derive(Debug, Subcommand)]
enum SystemProxyCommands {
    /// Inspect current OS (or mock) system proxy status.
    Status {
        /// Runtime directory containing `system-proxy-journal.json`.
        #[arg(long)]
        runtime_dir: Option<PathBuf>,
        /// Optional mock proxy state JSON file path.
        #[arg(long)]
        mock_state_file: Option<PathBuf>,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Disable OS (or mock) system proxy and restore any saved rollback journal.
    Off {
        /// Runtime directory containing `system-proxy-journal.json`.
        #[arg(long)]
        runtime_dir: Option<PathBuf>,
        /// Optional mock proxy state JSON file path.
        #[arg(long)]
        mock_state_file: Option<PathBuf>,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
enum CertCommands {
    /// Inspect local Root CA status and OS trust store state.
    Status {
        /// Directory for local Root CA files (defaults to `<runtime_dir>/ca`).
        #[arg(long)]
        ca_dir: Option<PathBuf>,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Export the local Root CA PEM certificate to a file.
    Export {
        /// Destination file path for the exported Root CA PEM.
        #[arg(long)]
        out: PathBuf,
        /// Directory for local Root CA files (defaults to `<runtime_dir>/ca`).
        #[arg(long)]
        ca_dir: Option<PathBuf>,
    },
    /// Install the local Root CA into the current user's OS trust store.
    Install {
        /// Directory for local Root CA files (defaults to `<runtime_dir>/ca`).
        #[arg(long)]
        ca_dir: Option<PathBuf>,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum CaseKind {
    Curl,
    Codegen,
    Diff,
    Match,
    Sni,
    #[value(name = "ssl-rule")]
    SslRule,
    Filter,
    #[value(name = "traffic-rule")]
    TrafficRule,
    Compose,
    Breakpoint,
    #[value(name = "stream-frame")]
    StreamFrame,
}

#[derive(Debug, Serialize)]
struct DoctorReport {
    status: &'static str,
    engine: EngineInfo,
    system_proxy_supported: bool,
}

#[derive(Debug, Deserialize)]
struct CurlCaseRow {
    id: String,
    input: RequestSnapshot,
    expected: String,
}

#[derive(Debug, Deserialize)]
struct CodegenCaseRow {
    id: String,
    target: CodegenTarget,
    #[serde(alias = "snapshot")]
    input: RequestSnapshot,
    #[serde(default)]
    expected: Option<String>,
    #[serde(default)]
    expected_contains: Vec<String>,
    #[serde(default)]
    expected_not_contains: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct DiffCaseRow {
    id: String,
    left: FlowDiffSide,
    right: FlowDiffSide,
    expected_identical: bool,
    #[serde(default)]
    expected_changed_summary_keys: Vec<String>,
    #[serde(default)]
    expected_changed_query_keys: Vec<String>,
    #[serde(default)]
    expected_changed_req_header_keys: Vec<String>,
    #[serde(default)]
    expected_changed_res_header_keys: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct MatchCaseRow {
    id: String,
    spec: MatchSpec,
    method: String,
    url: String,
    expected: bool,
}

#[derive(Debug, Deserialize)]
struct SniCaseRow {
    id: String,
    hex: String,
    expected: Option<String>,
}

#[derive(Debug, Deserialize)]
struct SslRuleCaseRow {
    id: String,
    ssl_proxying_enabled: bool,
    honor_system_bypass: bool,
    rules: Vec<RuleEntry>,
    host: String,
    port: u16,
    expected: SslDecision,
}

#[derive(Debug, Deserialize)]
struct FilterCaseRow {
    id: String,
    query: FlowFilterQuery,
    #[serde(default)]
    pinned_hosts: Vec<String>,
    flow: FlowRowSummary,
    expected: bool,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum ExpectedTrafficOutcome {
    Decision(TrafficDecision),
    Error { error: bool },
}

#[derive(Debug, Deserialize)]
struct TrafficRuleCaseRow {
    id: String,
    rules: Vec<RuleEntry>,
    method: String,
    url: String,
    expected: ExpectedTrafficOutcome,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum ExpectedSyncQueryOutcome {
    Url(String),
    Error { error: bool },
}

#[derive(Debug, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum ComposeCaseOp {
    ParseCookies {
        raw_cookie_headers: Vec<String>,
        expected: Vec<ComposeCookiePair>,
    },
    ParseSetCookies {
        response_headers: Vec<(String, String)>,
        expected: Vec<SetCookieEntry>,
    },
    BuildHeaders {
        headers: Vec<ComposeKeyValue>,
        #[serde(default)]
        cookies: Vec<ComposeCookiePair>,
        expected: Vec<(String, String)>,
    },
    SyncQuery {
        base_url: String,
        params: Vec<ComposeKeyValue>,
        expected: ExpectedSyncQueryOutcome,
    },
}

#[derive(Debug, Deserialize)]
struct ComposeCaseRow {
    id: String,
    #[serde(flatten)]
    op: ComposeCaseOp,
}

#[derive(Debug, Deserialize)]
struct BreakpointCaseRow {
    id: String,
    rules: Vec<RuleEntry>,
    method: String,
    url: String,
    expected: BreakpointMatchResult,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum StreamProtocol {
    Websocket,
    Sse,
}

const fn default_stream_direction() -> StreamDirection {
    StreamDirection::ServerToClient
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
struct ExpectedStreamFrame {
    seq: u32,
    #[serde(default)]
    timestamp_unix_ms: Option<u64>,
    #[serde(default)]
    direction: Option<StreamDirection>,
    kind: StreamFrameKind,
    byte_len: u64,
    #[serde(default)]
    sse_event_name: Option<String>,
    #[serde(default)]
    sse_event_id: Option<String>,
    #[serde(default)]
    close_code: Option<u16>,
    #[serde(default)]
    payload_utf8: Option<String>,
    #[serde(default)]
    payload_base64: Option<String>,
    payload_truncated: bool,
}

impl ExpectedStreamFrame {
    fn matches_actual(&self, actual: &StreamFrameRecord) -> bool {
        self.seq == actual.seq
            && self
                .timestamp_unix_ms
                .is_none_or(|ts| ts == actual.timestamp_unix_ms)
            && self.direction.is_none_or(|d| d == actual.direction)
            && self.kind == actual.kind
            && self.byte_len == actual.byte_len
            && self.sse_event_name == actual.sse_event_name
            && self.sse_event_id == actual.sse_event_id
            && self.close_code == actual.close_code
            && self.payload_utf8 == actual.payload_utf8
            && self.payload_base64 == actual.payload_base64
            && self.payload_truncated == actual.payload_truncated
    }
}

#[derive(Debug, Deserialize)]
struct StreamFrameCaseRow {
    id: String,
    protocol: StreamProtocol,
    #[serde(default = "default_stream_direction")]
    direction: StreamDirection,
    chunks_hex: Vec<String>,
    expected: Vec<ExpectedStreamFrame>,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
struct EvalSummary {
    passed: usize,
    failed: usize,
}

#[derive(Debug, Serialize)]
struct ListeningEvent<'a> {
    event: &'static str,
    runtime: &'a RuntimeDiscovery,
}

#[derive(Debug, Serialize)]
struct FlowCompletedEvent<'a> {
    event: &'static str,
    flow: &'a FlowRowSummary,
}

struct RunOptions {
    port: u16,
    control_port: u16,
    runtime_dir: Option<PathBuf>,
    ca_dir: Option<PathBuf>,
    ssl_include: Vec<String>,
    ssl_exclude: Vec<String>,
    no_system_bypass: bool,
    ssl_keylog_file: Option<PathBuf>,
    insecure_upstream: bool,
    upstream_proxy: Option<String>,
    map_local: Vec<String>,
    map_remote: Vec<String>,
    block_host: Vec<String>,
    dns_spoof: Vec<String>,
    ndjson: bool,
}

fn build_doctor_report() -> DoctorReport {
    DoctorReport {
        status: "ok",
        engine: proxy_engine::engine_info(),
        system_proxy_supported: os_sys::system_proxy_supported(),
    }
}

fn parse_host_and_path_pattern(raw: &str) -> Result<(String, Option<String>), String> {
    let trimmed = raw.trim();
    let without_scheme = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .unwrap_or(trimmed);
    if without_scheme.is_empty() {
        return Err(format!("empty host pattern: '{raw}'"));
    }
    if let Some(slash_idx) = without_scheme.find('/') {
        let host = without_scheme[..slash_idx].trim();
        let path = without_scheme[slash_idx..].trim();
        if host.is_empty() {
            return Err(format!("missing host in pattern: '{raw}'"));
        }
        Ok((host.to_string(), Some(path.to_string())))
    } else {
        Ok((without_scheme.to_string(), None))
    }
}

struct ParsedMapRemoteTarget {
    scheme: Option<String>,
    host: String,
    port: Option<u16>,
    path: Option<String>,
}

fn parse_map_remote_target(raw_target: &str) -> Result<ParsedMapRemoteTarget, String> {
    let trimmed = raw_target.trim();
    let (scheme, rest) = if let Some((s, r)) = trimmed.split_once("://") {
        let s_lower = s.trim().to_ascii_lowercase();
        if s_lower != "http" && s_lower != "https" {
            return Err(format!("unsupported --map-remote target scheme '{s}'"));
        }
        (Some(s_lower), r)
    } else {
        (None, trimmed)
    };

    let (authority, path_opt) = if let Some(idx) = rest.find('/') {
        (&rest[..idx], Some(rest[idx..].to_string()))
    } else {
        (rest, None)
    };

    if authority.is_empty() {
        return Err(format!(
            "missing target host in --map-remote '{raw_target}'"
        ));
    }

    let (host, port) = if let Some(after_open) = authority.strip_prefix('[') {
        let Some((h, after_close)) = after_open.split_once(']') else {
            return Err(format!("invalid IPv6 host in --map-remote '{raw_target}'"));
        };
        let p = if after_close.is_empty() {
            None
        } else {
            let port_str = after_close
                .strip_prefix(':')
                .ok_or_else(|| format!("invalid port in --map-remote '{raw_target}'"))?;
            let parsed = port_str
                .parse::<u16>()
                .ok()
                .filter(|&p| p > 0)
                .ok_or_else(|| format!("invalid port in --map-remote '{raw_target}'"))?;
            Some(parsed)
        };
        (h.to_string(), p)
    } else if let Some((h, port_str)) = authority.rsplit_once(':')
        && !h.contains(':')
    {
        let parsed = port_str
            .parse::<u16>()
            .ok()
            .filter(|&p| p > 0)
            .ok_or_else(|| format!("invalid port in --map-remote '{raw_target}'"))?;
        (h.to_string(), Some(parsed))
    } else {
        (authority.to_string(), None)
    };

    Ok(ParsedMapRemoteTarget {
        scheme,
        host,
        port,
        path: path_opt,
    })
}

fn build_cli_traffic_rules(
    map_local: &[String],
    map_remote: &[String],
    block_host: &[String],
    dns_spoof: &[String],
) -> Result<Vec<RuleEntry>, String> {
    let mut rules = Vec::new();

    for (idx, spec) in block_host.iter().enumerate() {
        let host = spec.trim();
        if host.is_empty() {
            return Err("empty --block-host pattern".to_string());
        }
        rules.push(RuleEntry {
            id: format!("cli-block-host-{}", idx + 1),
            name: format!("CLI Block: {host}"),
            enabled: true,
            source: RuleSource::User,
            priority: 250,
            match_spec: MatchSpec {
                host_glob: Some(host.to_string()),
                path_glob: None,
                method: None,
            },
            action: RuleAction::Block {
                mode: BlockMode::Status403,
            },
        });
    }

    for (idx, spec) in map_local.iter().enumerate() {
        let Some((lhs, rhs)) = spec.split_once('=') else {
            return Err(format!(
                "invalid --map-local '{spec}': expected '<glob>=<local_path>'"
            ));
        };
        let (host_glob, path_glob) = parse_host_and_path_pattern(lhs)?;
        let action = RuleAction::MapLocal {
            local_path: rhs.trim().to_string(),
            status_code: 200,
            headers: Vec::new(),
        };
        validate_rule_action(&action).map_err(|e| format!("invalid --map-local '{spec}': {e}"))?;
        rules.push(RuleEntry {
            id: format!("cli-map-local-{}", idx + 1),
            name: format!("CLI Map Local: {lhs}"),
            enabled: true,
            source: RuleSource::User,
            priority: 150,
            match_spec: MatchSpec {
                host_glob: Some(host_glob),
                path_glob,
                method: None,
            },
            action,
        });
    }

    for (idx, spec) in map_remote.iter().enumerate() {
        let Some((lhs, rhs)) = spec.split_once('=') else {
            return Err(format!(
                "invalid --map-remote '{spec}': expected '<from>=<to>'"
            ));
        };
        let (host_glob, path_glob) = parse_host_and_path_pattern(lhs)?;
        let parsed_target = parse_map_remote_target(rhs)?;
        let (path_prefix_from, path_prefix_to) = if let Some(ref pg) = path_glob {
            if let Some(stripped) = pg.strip_suffix("/*") {
                if stripped.is_empty() {
                    match parsed_target.path {
                        Some(ref to) if to != "/" => {
                            let normalized_to = format!("{}/", to.trim_end_matches('/'));
                            (Some("/".to_string()), Some(normalized_to))
                        }
                        _ => (None, None),
                    }
                } else {
                    let normalized_to = parsed_target.path.map(|to| {
                        if to == "/" {
                            to
                        } else {
                            to.trim_end_matches('/').to_string()
                        }
                    });
                    (Some(stripped.to_string()), normalized_to)
                }
            } else if pg == "/" {
                match parsed_target.path {
                    Some(ref to) if to != "/" => {
                        let normalized_to = format!("{}/", to.trim_end_matches('/'));
                        (Some("/".to_string()), Some(normalized_to))
                    }
                    _ => (None, None),
                }
            } else if let Some(ref to) = parsed_target.path {
                let trimmed_from = pg.trim_end_matches('*');
                if !trimmed_from.is_empty()
                    && !trimmed_from.contains('*')
                    && !trimmed_from.contains('?')
                {
                    (Some(trimmed_from.to_string()), Some(to.clone()))
                } else {
                    let normalized_to = if to == "/" {
                        "/".to_string()
                    } else {
                        format!("{}/", to.trim_end_matches('/'))
                    };
                    (Some("/".to_string()), Some(normalized_to))
                }
            } else {
                (None, None)
            }
        } else {
            match parsed_target.path {
                Some(ref to) if to != "/" => {
                    let normalized_to = format!("{}/", to.trim_end_matches('/'));
                    (Some("/".to_string()), Some(normalized_to))
                }
                _ => (None, None),
            }
        };
        let action = RuleAction::MapRemote {
            target_scheme: parsed_target.scheme,
            target_host: parsed_target.host,
            target_port: parsed_target.port,
            path_prefix_from,
            path_prefix_to,
            preserve_original_host_header: false,
        };
        validate_rule_action(&action).map_err(|e| format!("invalid --map-remote '{spec}': {e}"))?;
        rules.push(RuleEntry {
            id: format!("cli-map-remote-{}", idx + 1),
            name: format!("CLI Map Remote: {lhs} -> {rhs}"),
            enabled: true,
            source: RuleSource::User,
            priority: 150,
            match_spec: MatchSpec {
                host_glob: Some(host_glob),
                path_glob,
                method: None,
            },
            action,
        });
    }

    for (idx, spec) in dns_spoof.iter().enumerate() {
        let Some((lhs, rhs)) = spec.split_once('=') else {
            return Err(format!(
                "invalid --dns-spoof '{spec}': expected '<host_glob>=<ip>'"
            ));
        };
        let host = lhs.trim();
        if host.is_empty() {
            return Err(format!("empty host glob in --dns-spoof '{spec}'"));
        }
        let action = RuleAction::DnsSpoof {
            target_ip: rhs.trim().to_string(),
        };
        validate_rule_action(&action).map_err(|e| format!("invalid --dns-spoof '{spec}': {e}"))?;
        rules.push(RuleEntry {
            id: format!("cli-dns-spoof-{}", idx + 1),
            name: format!("CLI DNS Spoof: {host} -> {}", rhs.trim()),
            enabled: true,
            source: RuleSource::User,
            priority: 120,
            match_spec: MatchSpec {
                host_glob: Some(host.to_string()),
                path_glob: None,
                method: None,
            },
            action,
        });
    }

    Ok(rules)
}

fn build_cli_ssl_rules(ssl_include: &[String], ssl_exclude: &[String]) -> Vec<RuleEntry> {
    let mut rules = Vec::with_capacity(ssl_include.len() + ssl_exclude.len());
    for (idx, glob) in ssl_exclude.iter().enumerate() {
        rules.push(RuleEntry {
            id: format!("cli-ssl-exclude-{}", idx + 1),
            name: format!("CLI SSL Exclude: {glob}"),
            enabled: true,
            source: RuleSource::User,
            priority: 200,
            match_spec: MatchSpec {
                host_glob: Some(glob.clone()),
                path_glob: None,
                method: None,
            },
            action: RuleAction::SslExclude,
        });
    }
    for (idx, glob) in ssl_include.iter().enumerate() {
        rules.push(RuleEntry {
            id: format!("cli-ssl-include-{}", idx + 1),
            name: format!("CLI SSL Include: {glob}"),
            enabled: true,
            source: RuleSource::User,
            priority: 100,
            match_spec: MatchSpec {
                host_glob: Some(glob.clone()),
                path_glob: None,
                method: None,
            },
            action: RuleAction::SslInclude,
        });
    }
    rules
}

fn run_cert_command(action: CertCommands) -> ExitCode {
    let default_runtime_dir = resolve_runtime_dir(None);
    match action {
        CertCommands::Status { ca_dir, json } => {
            let resolved_ca_dir = resolve_ca_dir(ca_dir, &default_runtime_dir);
            let ca = match CertificateAuthority::load_or_generate(&resolved_ca_dir) {
                Ok(ca) => ca,
                Err(err) => {
                    eprintln!("error: failed to load or generate Root CA: {err}");
                    return ExitCode::FAILURE;
                }
            };
            let status = ca.status(Vec::new());
            if json {
                match serde_json::to_string(&status) {
                    Ok(rendered) => {
                        println!("{rendered}");
                        ExitCode::SUCCESS
                    }
                    Err(err) => {
                        eprintln!("error: failed to serialize cert status: {err}");
                        ExitCode::FAILURE
                    }
                }
            } else {
                println!(
                    "subject={} sha256={} trusted_in_os={} pem={} der={} detail={}",
                    status.subject_cn,
                    status.fingerprint_sha256,
                    status.trusted_in_os,
                    status.cert_pem_path,
                    status.cert_der_path,
                    status.trust_detail
                );
                ExitCode::SUCCESS
            }
        }
        CertCommands::Export { out, ca_dir } => {
            let resolved_ca_dir = resolve_ca_dir(ca_dir, &default_runtime_dir);
            let ca = match CertificateAuthority::load_or_generate(&resolved_ca_dir) {
                Ok(ca) => ca,
                Err(err) => {
                    eprintln!("error: failed to load or generate Root CA: {err}");
                    return ExitCode::FAILURE;
                }
            };
            if let Err(err) = ca.export_pem(&out) {
                eprintln!(
                    "error: failed to export Root CA PEM to {}: {err}",
                    out.display()
                );
                return ExitCode::FAILURE;
            }
            println!(
                "Exported Netpane Root CA ({}) to {}",
                ca.fingerprint_sha256(),
                out.display()
            );
            ExitCode::SUCCESS
        }
        CertCommands::Install { ca_dir, json } => {
            let resolved_ca_dir = resolve_ca_dir(ca_dir, &default_runtime_dir);
            let ca = match CertificateAuthority::load_or_generate(&resolved_ca_dir) {
                Ok(ca) => ca,
                Err(err) => {
                    eprintln!("error: failed to load or generate Root CA: {err}");
                    return ExitCode::FAILURE;
                }
            };
            let cert_store = os_sys::default_cert_store();
            if let Err(err) = cert_store.install_user_ca(ca.cert_der_path(), ca.cert_pem_path()) {
                eprintln!("error: failed to install Root CA into OS trust store: {err}");
                return ExitCode::FAILURE;
            }
            let status = ca.status(Vec::new());
            if json {
                match serde_json::to_string(&status) {
                    Ok(rendered) => {
                        println!("{rendered}");
                        ExitCode::SUCCESS
                    }
                    Err(err) => {
                        eprintln!("error: failed to serialize cert status: {err}");
                        ExitCode::FAILURE
                    }
                }
            } else {
                println!(
                    "Installed Netpane Root CA sha256={} trusted_in_os={} detail={}",
                    status.fingerprint_sha256, status.trusted_in_os, status.trust_detail
                );
                ExitCode::SUCCESS
            }
        }
    }
}

fn evaluate_jsonl(kind: CaseKind, contents: &str) -> Result<(EvalSummary, Vec<String>), String> {
    let mut passed = 0usize;
    let mut failed = 0usize;
    let mut diagnostics = Vec::new();
    let mut seen_ids = HashSet::new();

    for (idx, raw_line) in contents.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }

        match kind {
            CaseKind::Curl => {
                let row: CurlCaseRow = serde_json::from_str(trimmed)
                    .map_err(|err| format!("line {line_no}: invalid curl case JSON: {err}"))?;
                if !seen_ids.insert(row.id.clone()) {
                    return Err(format!("line {line_no}: duplicate case id '{}'", row.id));
                }
                let actual = to_curl_posix(&row.input);
                if actual == row.expected {
                    passed += 1;
                } else {
                    failed += 1;
                    diagnostics.push(format!(
                        "[FAIL] {} (line {line_no})\n  expected: {}\n  actual:   {}",
                        row.id, row.expected, actual
                    ));
                }
            }
            CaseKind::Codegen => {
                let row: CodegenCaseRow = serde_json::from_str(trimmed)
                    .map_err(|err| format!("line {line_no}: invalid codegen case JSON: {err}"))?;
                if !seen_ids.insert(row.id.clone()) {
                    return Err(format!("line {line_no}: duplicate case id '{}'", row.id));
                }
                let actual = generate_request_code(row.target, &row.input);
                let mut ok = true;
                if let Some(ref exp) = row.expected
                    && &actual != exp
                {
                    ok = false;
                }
                for sub in &row.expected_contains {
                    if !actual.contains(sub.as_str()) {
                        ok = false;
                    }
                }
                for forbidden in &row.expected_not_contains {
                    if actual.contains(forbidden.as_str()) {
                        ok = false;
                    }
                }
                if ok {
                    passed += 1;
                } else {
                    failed += 1;
                    diagnostics.push(format!(
                        "[FAIL] {} (line {line_no}) target={:?}\n  actual:\n{}",
                        row.id, row.target, actual
                    ));
                }
            }
            CaseKind::Diff => {
                let row: DiffCaseRow = serde_json::from_str(trimmed)
                    .map_err(|err| format!("line {line_no}: invalid diff case JSON: {err}"))?;
                if !seen_ids.insert(row.id.clone()) {
                    return Err(format!("line {line_no}: duplicate case id '{}'", row.id));
                }
                let report = compute_flow_diff(&row.left, &row.right);
                let changed_summary: Vec<String> = report
                    .summary_diffs
                    .iter()
                    .filter(|e| e.change != DiffChangeKind::Unchanged)
                    .map(|e| e.key.clone())
                    .collect();
                let changed_query: Vec<String> = report
                    .query_diffs
                    .iter()
                    .filter(|e| e.change != DiffChangeKind::Unchanged)
                    .map(|e| e.key.clone())
                    .collect();
                let changed_req_h: Vec<String> = report
                    .request_header_diffs
                    .iter()
                    .filter(|e| e.change != DiffChangeKind::Unchanged)
                    .map(|e| e.key.clone())
                    .collect();
                let changed_res_h: Vec<String> = report
                    .response_header_diffs
                    .iter()
                    .filter(|e| e.change != DiffChangeKind::Unchanged)
                    .map(|e| e.key.clone())
                    .collect();

                let matched = report.identical == row.expected_identical
                    && changed_summary == row.expected_changed_summary_keys
                    && changed_query == row.expected_changed_query_keys
                    && changed_req_h == row.expected_changed_req_header_keys
                    && changed_res_h == row.expected_changed_res_header_keys;
                if matched {
                    passed += 1;
                } else {
                    failed += 1;
                    diagnostics.push(format!(
                        "[FAIL] {} (line {line_no})\n  expected identical={} summary={:?} query={:?} req_h={:?} res_h={:?}\n  actual   identical={} summary={:?} query={:?} req_h={:?} res_h={:?}",
                        row.id,
                        row.expected_identical,
                        row.expected_changed_summary_keys,
                        row.expected_changed_query_keys,
                        row.expected_changed_req_header_keys,
                        row.expected_changed_res_header_keys,
                        report.identical,
                        changed_summary,
                        changed_query,
                        changed_req_h,
                        changed_res_h,
                    ));
                }
            }
            CaseKind::Match => {
                let row: MatchCaseRow = serde_json::from_str(trimmed)
                    .map_err(|err| format!("line {line_no}: invalid match case JSON: {err}"))?;
                if !seen_ids.insert(row.id.clone()) {
                    return Err(format!("line {line_no}: duplicate case id '{}'", row.id));
                }
                let actual = matches_request(&row.spec, &row.method, &row.url);
                if actual == row.expected {
                    passed += 1;
                } else {
                    failed += 1;
                    diagnostics.push(format!(
                        "[FAIL] {} (line {line_no}) method={} url={}\n  expected: {}\n  actual:   {}",
                        row.id, row.method, row.url, row.expected, actual
                    ));
                }
            }
            CaseKind::Sni => {
                let row: SniCaseRow = serde_json::from_str(trimmed)
                    .map_err(|err| format!("line {line_no}: invalid sni case JSON: {err}"))?;
                if !seen_ids.insert(row.id.clone()) {
                    return Err(format!("line {line_no}: duplicate case id '{}'", row.id));
                }
                let compact_hex: String = row.hex.chars().filter(|c| !c.is_whitespace()).collect();
                let decoded = hex::decode(&compact_hex).map_err(|err| {
                    format!(
                        "line {line_no}: invalid hex payload for '{}': {err}",
                        row.id
                    )
                })?;
                let actual = extract_tls_client_hello_sni(&decoded);
                if actual == row.expected {
                    passed += 1;
                } else {
                    failed += 1;
                    diagnostics.push(format!(
                        "[FAIL] {} (line {line_no})\n  expected: {:?}\n  actual:   {:?}",
                        row.id, row.expected, actual
                    ));
                }
            }
            CaseKind::SslRule => {
                let row: SslRuleCaseRow = serde_json::from_str(trimmed)
                    .map_err(|err| format!("line {line_no}: invalid ssl-rule case JSON: {err}"))?;
                if !seen_ids.insert(row.id.clone()) {
                    return Err(format!("line {line_no}: duplicate case id '{}'", row.id));
                }
                let actual = evaluate_ssl_connect(
                    &row.rules,
                    row.ssl_proxying_enabled,
                    row.honor_system_bypass,
                    &row.host,
                    row.port,
                );
                if actual == row.expected {
                    passed += 1;
                } else {
                    failed += 1;
                    diagnostics.push(format!(
                        "[FAIL] {} (line {line_no}) host={} port={}\n  expected: {:?}\n  actual:   {:?}",
                        row.id, row.host, row.port, row.expected, actual
                    ));
                }
            }
            CaseKind::Filter => {
                let row: FilterCaseRow = serde_json::from_str(trimmed)
                    .map_err(|err| format!("line {line_no}: invalid filter case JSON: {err}"))?;
                if !seen_ids.insert(row.id.clone()) {
                    return Err(format!("line {line_no}: duplicate case id '{}'", row.id));
                }
                let actual = matches_flow_summary(&row.query, &row.flow, &row.pinned_hosts)
                    .map_err(|err| {
                        format!("line {line_no}: filter case '{}' error: {err}", row.id)
                    })?;
                if actual == row.expected {
                    passed += 1;
                } else {
                    failed += 1;
                    diagnostics.push(format!(
                        "[FAIL] {} (line {line_no}) host={} path={}\n  expected: {}\n  actual:   {}",
                        row.id, row.flow.host, row.flow.path, row.expected, actual
                    ));
                }
            }
            CaseKind::TrafficRule => {
                let row: TrafficRuleCaseRow = serde_json::from_str(trimmed).map_err(|err| {
                    format!("line {line_no}: invalid traffic-rule case JSON: {err}")
                })?;
                if !seen_ids.insert(row.id.clone()) {
                    return Err(format!("line {line_no}: duplicate case id '{}'", row.id));
                }
                let actual = evaluate_traffic_rules(&row.rules, &row.method, &row.url);
                let matched = match (&row.expected, &actual) {
                    (ExpectedTrafficOutcome::Decision(exp), Ok(act)) => act == exp,
                    (ExpectedTrafficOutcome::Error { error: true }, Err(_)) => true,
                    (ExpectedTrafficOutcome::Error { error: false }, Ok(_)) => true,
                    _ => false,
                };
                if matched {
                    passed += 1;
                } else {
                    failed += 1;
                    diagnostics.push(format!(
                        "[FAIL] {} (line {line_no}) method={} url={}\n  expected: {:?}\n  actual:   {:?}",
                        row.id, row.method, row.url, row.expected, actual
                    ));
                }
            }
            CaseKind::Compose => {
                let row: ComposeCaseRow = serde_json::from_str(trimmed)
                    .map_err(|err| format!("line {line_no}: invalid compose case JSON: {err}"))?;
                if !seen_ids.insert(row.id.clone()) {
                    return Err(format!("line {line_no}: duplicate case id '{}'", row.id));
                }
                match row.op {
                    ComposeCaseOp::ParseCookies {
                        raw_cookie_headers,
                        expected,
                    } => {
                        let actual = parse_cookie_header(&raw_cookie_headers);
                        if actual == expected {
                            passed += 1;
                        } else {
                            failed += 1;
                            diagnostics.push(format!(
                                "[FAIL] {} (line {line_no}) op=parse_cookies\n  expected: {:?}\n  actual:   {:?}",
                                row.id, expected, actual
                            ));
                        }
                    }
                    ComposeCaseOp::ParseSetCookies {
                        response_headers,
                        expected,
                    } => {
                        let actual = parse_set_cookie_headers(&response_headers);
                        if actual == expected {
                            passed += 1;
                        } else {
                            failed += 1;
                            diagnostics.push(format!(
                                "[FAIL] {} (line {line_no}) op=parse_set_cookies\n  expected: {:?}\n  actual:   {:?}",
                                row.id, expected, actual
                            ));
                        }
                    }
                    ComposeCaseOp::BuildHeaders {
                        headers,
                        cookies,
                        expected,
                    } => {
                        let actual = build_effective_compose_headers(&headers, &cookies);
                        if actual == expected {
                            passed += 1;
                        } else {
                            failed += 1;
                            diagnostics.push(format!(
                                "[FAIL] {} (line {line_no}) op=build_headers\n  expected: {:?}\n  actual:   {:?}",
                                row.id, expected, actual
                            ));
                        }
                    }
                    ComposeCaseOp::SyncQuery {
                        base_url,
                        params,
                        expected,
                    } => {
                        let actual = sync_url_query_params(&base_url, &params);
                        let matched = match (&expected, &actual) {
                            (ExpectedSyncQueryOutcome::Url(exp), Ok(act)) => act == exp,
                            (ExpectedSyncQueryOutcome::Error { error: true }, Err(_)) => true,
                            (ExpectedSyncQueryOutcome::Error { error: false }, Ok(_)) => true,
                            _ => false,
                        };
                        if matched {
                            passed += 1;
                        } else {
                            failed += 1;
                            diagnostics.push(format!(
                                "[FAIL] {} (line {line_no}) op=sync_query base_url={}\n  expected: {:?}\n  actual:   {:?}",
                                row.id, base_url, expected, actual
                            ));
                        }
                    }
                }
            }
            CaseKind::Breakpoint => {
                let row: BreakpointCaseRow = serde_json::from_str(trimmed).map_err(|err| {
                    format!("line {line_no}: invalid breakpoint case JSON: {err}")
                })?;
                if !seen_ids.insert(row.id.clone()) {
                    return Err(format!("line {line_no}: duplicate case id '{}'", row.id));
                }
                let actual = evaluate_breakpoint_rules(&row.rules, &row.method, &row.url);
                if actual == row.expected {
                    passed += 1;
                } else {
                    failed += 1;
                    diagnostics.push(format!(
                        "[FAIL] {} (line {line_no}) method={} url={}\n  expected: {:?}\n  actual:   {:?}",
                        row.id, row.method, row.url, row.expected, actual
                    ));
                }
            }
            CaseKind::StreamFrame => {
                let row: StreamFrameCaseRow = serde_json::from_str(trimmed).map_err(|err| {
                    format!("line {line_no}: invalid stream-frame case JSON: {err}")
                })?;
                if !seen_ids.insert(row.id.clone()) {
                    return Err(format!("line {line_no}: duplicate case id '{}'", row.id));
                }
                let mut next_seq = 1u32;
                let mut actual: Vec<StreamFrameRecord> = Vec::new();
                match row.protocol {
                    StreamProtocol::Websocket => {
                        let mut decoder = WsStreamDecoder::new();
                        for (cidx, raw_hex) in row.chunks_hex.iter().enumerate() {
                            let compact: String =
                                raw_hex.chars().filter(|c| !c.is_whitespace()).collect();
                            let bytes = hex::decode(&compact).map_err(|err| {
                                format!(
                                    "line {line_no}: invalid hex in chunk {cidx} for '{}': {err}",
                                    row.id
                                )
                            })?;
                            actual.extend(decoder.feed(&bytes, row.direction, 0, &mut next_seq));
                        }
                    }
                    StreamProtocol::Sse => {
                        let mut decoder = SseStreamDecoder::new();
                        for (cidx, raw_hex) in row.chunks_hex.iter().enumerate() {
                            let compact: String =
                                raw_hex.chars().filter(|c| !c.is_whitespace()).collect();
                            let bytes = hex::decode(&compact).map_err(|err| {
                                format!(
                                    "line {line_no}: invalid hex in chunk {cidx} for '{}': {err}",
                                    row.id
                                )
                            })?;
                            actual.extend(decoder.feed(&bytes, 0, &mut next_seq));
                        }
                    }
                }
                let matched = actual.len() == row.expected.len()
                    && row
                        .expected
                        .iter()
                        .zip(actual.iter())
                        .all(|(exp, act)| exp.matches_actual(act));
                if matched {
                    passed += 1;
                } else {
                    failed += 1;
                    diagnostics.push(format!(
                        "[FAIL] {} (line {line_no}) protocol={:?}\n  expected: {:?}\n  actual:   {:?}",
                        row.id, row.protocol, row.expected, actual
                    ));
                }
            }
        }
    }

    if passed + failed == 0 {
        return Err("JSONL file contained 0 test cases".to_string());
    }

    Ok((EvalSummary { passed, failed }, diagnostics))
}

fn run_eval_cases(kind: CaseKind, file: &Path) -> ExitCode {
    let contents = match fs::read_to_string(file) {
        Ok(text) => text,
        Err(err) => {
            eprintln!("error: failed to read {}: {err}", file.display());
            return ExitCode::FAILURE;
        }
    };

    match evaluate_jsonl(kind, &contents) {
        Ok((summary, diagnostics)) => {
            for diag in &diagnostics {
                eprintln!("{diag}");
            }
            match serde_json::to_string(&summary) {
                Ok(json) => println!("{json}"),
                Err(err) => {
                    eprintln!("error: failed to serialize summary: {err}");
                    return ExitCode::FAILURE;
                }
            }
            if summary.failed == 0 {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

fn emit_json_line<T: Serialize>(value: &T) {
    if let Ok(line) = serde_json::to_string(value) {
        let mut out = io::stdout().lock();
        let _ = writeln!(out, "{line}");
        let _ = out.flush();
    }
}

fn run_system_proxy_command(action: SystemProxyCommands) -> ExitCode {
    match action {
        SystemProxyCommands::Status {
            runtime_dir,
            mock_state_file,
            json,
        } => {
            let dir = resolve_runtime_dir(runtime_dir);
            let status = match os_sys::inspect_system_proxy_status(
                &dir,
                "",
                false,
                mock_state_file.as_deref(),
            ) {
                Ok(s) => s,
                Err(err) => {
                    eprintln!("error: failed to inspect system proxy status: {err}");
                    return ExitCode::FAILURE;
                }
            };
            print_system_proxy_status(&status, json)
        }
        SystemProxyCommands::Off {
            runtime_dir,
            mock_state_file,
            json,
        } => {
            let dir = resolve_runtime_dir(runtime_dir);
            let status = match os_sys::disable_system_proxy(&dir, "", mock_state_file.as_deref()) {
                Ok(s) => s,
                Err(err) => {
                    eprintln!("error: failed to disable system proxy: {err}");
                    return ExitCode::FAILURE;
                }
            };
            print_system_proxy_status(&status, json)
        }
    }
}

fn print_system_proxy_status(status: &proxy_domain::SystemProxyStatus, json: bool) -> ExitCode {
    if json {
        match serde_json::to_string(status) {
            Ok(rendered) => {
                println!("{rendered}");
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("error: failed to serialize system proxy status: {err}");
                ExitCode::FAILURE
            }
        }
    } else {
        println!(
            "enabled={} endpoint={} backend={} watchdog_active={} chained_upstream={:?} detail={}",
            status.enabled,
            status.listen_endpoint,
            status.backend_kind,
            status.watchdog_active,
            status
                .chained_upstream
                .as_ref()
                .map(UpstreamProxyConfig::authority),
            status.detail
        );
        ExitCode::SUCCESS
    }
}

fn run_watchdog_command(journal: &Path, mock_state_file: Option<&Path>) -> ExitCode {
    let mut stdin = io::stdin().lock();
    let mut buf = [0u8; 64];
    loop {
        match stdin.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
    }

    if journal.exists()
        && let Err(err) = os_sys::restore_from_journal(journal, mock_state_file)
    {
        eprintln!(
            "error: watchdog failed to restore system proxy journal {}: {err}",
            journal.display()
        );
        return ExitCode::FAILURE;
    }

    ExitCode::SUCCESS
}

struct McpOptions {
    runtime_file: Option<PathBuf>,
    standalone: bool,
    auto_start: bool,
    port: u16,
    data_dir: Option<PathBuf>,
    insecure_upstream: bool,
}

fn resolve_mcp_runtime_file(explicit: Option<PathBuf>, data_dir: Option<PathBuf>) -> PathBuf {
    if let Some(path) = explicit {
        return path;
    }
    if let Some(env_file) = std::env::var_os("NETPANE_RUNTIME_FILE")
        && !env_file.is_empty()
    {
        return PathBuf::from(env_file);
    }
    resolve_runtime_dir(data_dir).join("runtime.json")
}

const MAX_MCP_STDIN_LINE_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, PartialEq, Eq)]
enum BoundedLineRead {
    Line(String),
    TooLong,
    Eof,
}

async fn read_bounded_line<R: tokio::io::AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> io::Result<BoundedLineRead> {
    let mut buf = Vec::new();
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            if buf.is_empty() {
                return Ok(BoundedLineRead::Eof);
            }
            break;
        }

        if let Some(nl_pos) = available.iter().position(|&b| b == b'\n') {
            let line_slice = &available[..nl_pos];
            let effective_len = if line_slice.ends_with(b"\r") {
                line_slice.len().saturating_sub(1)
            } else {
                line_slice.len()
            };
            if buf.len().saturating_add(effective_len) > max_bytes {
                reader.consume(nl_pos + 1);
                return Ok(BoundedLineRead::TooLong);
            }
            buf.extend_from_slice(&line_slice[..effective_len]);
            reader.consume(nl_pos + 1);
            break;
        }

        let chunk_len = available.len();
        if buf.len().saturating_add(chunk_len) > max_bytes {
            reader.consume(chunk_len);
            return Ok(BoundedLineRead::TooLong);
        }
        buf.extend_from_slice(available);
        reader.consume(chunk_len);
    }

    if buf.ends_with(b"\r") {
        buf.pop();
    }
    String::from_utf8(buf)
        .map(BoundedLineRead::Line)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))
}

#[derive(Debug)]
enum ControlCallError {
    /// TCP connection failed before any HTTP request bytes were sent (e.g. stale port / ConnectionRefused).
    ConnectFailed(String),
    /// Failure occurred after TCP connect (HTTP handshake, send, body read, or timeout).
    /// Must NOT be retried blindly for non-idempotent MCP calls.
    RequestFailed(String),
}

impl ControlCallError {
    fn into_message(self) -> String {
        match self {
            Self::ConnectFailed(m) | Self::RequestFailed(m) => m,
        }
    }
}

async fn control_http_call(
    control_addr: &str,
    auth_token: &str,
    method: &str,
    path: &str,
    body: Option<Vec<u8>>,
    timeout: Duration,
) -> Result<(StatusCode, Vec<u8>), ControlCallError> {
    let started = std::time::Instant::now();
    let connect_timeout = timeout.min(Duration::from_secs(5));
    let stream = match tokio::time::timeout(connect_timeout, TcpStream::connect(control_addr)).await
    {
        Ok(Ok(s)) => s,
        Ok(Err(err)) => {
            return Err(ControlCallError::ConnectFailed(format!(
                "connect to {control_addr} failed: {err}"
            )));
        }
        Err(_) => {
            return Err(ControlCallError::ConnectFailed(format!(
                "connect to {control_addr} timed out"
            )));
        }
    };

    let remaining = timeout.saturating_sub(started.elapsed());
    tokio::time::timeout(remaining, async move {
        let (mut sender, conn) = client_h1::Builder::new()
            .handshake(TokioIo::new(stream))
            .await
            .map_err(|err| {
                ControlCallError::RequestFailed(format!(
                    "HTTP handshake to {control_addr} failed: {err}"
                ))
            })?;
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let mut builder = Request::builder()
            .method(method)
            .uri(path)
            .header(header::HOST, control_addr)
            .header(header::AUTHORIZATION, format!("Bearer {auth_token}"));
        if body.is_some() {
            builder = builder.header(header::CONTENT_TYPE, "application/json");
        }
        let req = builder
            .body(Full::new(Bytes::from(body.unwrap_or_default())))
            .map_err(|err| {
                ControlCallError::RequestFailed(format!("failed to build control request: {err}"))
            })?;

        let resp = sender.send_request(req).await.map_err(|err| {
            ControlCallError::RequestFailed(format!(
                "control request {method} {path} failed: {err}"
            ))
        })?;
        let status = resp.status();
        let bytes = resp
            .into_body()
            .collect()
            .await
            .map_err(|err| {
                ControlCallError::RequestFailed(format!("failed to read control response: {err}"))
            })?
            .to_bytes()
            .to_vec();
        Ok((status, bytes))
    })
    .await
    .map_err(|_| {
        ControlCallError::RequestFailed(format!("control request {method} {path} timed out"))
    })?
}

async fn discover_live_runtime(runtime_file: &Path) -> Option<RuntimeDiscovery> {
    let raw = fs::read_to_string(runtime_file).ok()?;
    let disc: RuntimeDiscovery = serde_json::from_str(&raw).ok()?;
    let (status, _) = control_http_call(
        &disc.control_addr,
        &disc.auth_token,
        "GET",
        "/api/v1/health",
        None,
        Duration::from_secs(2),
    )
    .await
    .ok()?;
    if status == StatusCode::OK {
        Some(disc)
    } else {
        None
    }
}

async fn forward_mcp_to_control(
    runtime_file: &Path,
    cached_discovery: &mut Option<RuntimeDiscovery>,
    raw_body: &[u8],
    timeout: Duration,
) -> Option<Result<(StatusCode, Vec<u8>), String>> {
    let mut forward_outcome: Option<Result<(StatusCode, Vec<u8>), String>> = None;

    for attempt in 0..2 {
        if cached_discovery.is_none() || attempt == 1 {
            *cached_discovery = discover_live_runtime(runtime_file).await;
        }
        let Some(ref disc) = *cached_discovery else {
            break;
        };
        match control_http_call(
            &disc.control_addr,
            &disc.auth_token,
            "POST",
            "/mcp",
            Some(raw_body.to_vec()),
            timeout,
        )
        .await
        {
            Ok((status, bytes)) if status != StatusCode::UNAUTHORIZED => {
                forward_outcome = Some(Ok((status, bytes)));
                break;
            }
            Ok((status, _)) => {
                eprintln!("netpane mcp control returned {status}; refreshing runtime discovery");
                *cached_discovery = None;
                forward_outcome = Some(Err(format!("control plane returned {status}")));
            }
            Err(ControlCallError::ConnectFailed(err)) => {
                eprintln!("netpane mcp connect failed ({err}); refreshing runtime discovery");
                *cached_discovery = None;
                forward_outcome = Some(Err(err));
            }
            Err(err @ ControlCallError::RequestFailed(_)) => {
                let msg = err.into_message();
                eprintln!("netpane mcp request failed after TCP connect (not retrying): {msg}");
                forward_outcome = Some(Err(msg));
                break;
            }
        }
    }

    forward_outcome
}

async fn write_mcp_stdout_line(stdout: &mut tokio::io::Stdout, value: &Value) -> io::Result<()> {
    let line = serde_json::to_string(value)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
    stdout.write_all(line.as_bytes()).await?;
    stdout.write_all(b"\n").await?;
    stdout.flush().await
}

fn run_mcp_command(opts: McpOptions) -> ExitCode {
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("error: failed to build async runtime: {err}");
            return ExitCode::FAILURE;
        }
    };

    rt.block_on(async move {
        let runtime_file =
            resolve_mcp_runtime_file(opts.runtime_file.clone(), opts.data_dir.clone());
        let mut embedded: Option<ProxyServer> = None;
        let mut cached_discovery: Option<RuntimeDiscovery> = None;

        if opts.standalone {
            let cfg = ProxyServerConfig {
                listen_port: opts.port,
                runtime_dir: opts.data_dir.clone(),
                insecure_upstream: opts.insecure_upstream,
                ..ProxyServerConfig::default()
            };
            match ProxyServer::start(cfg).await {
                Ok(server) => {
                    let disc = server.discovery();
                    eprintln!(
                        "netpane mcp standalone engine listening on {} (control={})",
                        disc.proxy_ipv4, disc.control_addr
                    );
                    embedded = Some(server);
                }
                Err(err) => {
                    eprintln!("error: failed to start standalone MCP proxy engine: {err}");
                    return ExitCode::FAILURE;
                }
            }
        } else {
            cached_discovery = discover_live_runtime(&runtime_file).await;
            if cached_discovery.is_none() && opts.auto_start {
                let cfg = ProxyServerConfig {
                    listen_port: opts.port,
                    runtime_dir: opts.data_dir.clone(),
                    insecure_upstream: opts.insecure_upstream,
                    ..ProxyServerConfig::default()
                };
                match ProxyServer::start(cfg).await {
                    Ok(server) => {
                        let disc = server.discovery();
                        eprintln!(
                            "netpane mcp auto-started embedded engine on {} (control={})",
                            disc.proxy_ipv4, disc.control_addr
                        );
                        embedded = Some(server);
                    }
                    Err(err) => {
                        eprintln!("error: failed to auto-start MCP proxy engine: {err}");
                        return ExitCode::FAILURE;
                    }
                }
            }
        }

        let mut stdin_reader = BufReader::new(tokio::io::stdin());
        let mut stdout = tokio::io::stdout();

        loop {
            let next_line = match read_bounded_line(&mut stdin_reader, MAX_MCP_STDIN_LINE_BYTES)
                .await
            {
                Ok(BoundedLineRead::Line(line)) => line,
                Ok(BoundedLineRead::Eof) => break,
                Ok(BoundedLineRead::TooLong) => {
                    let err_resp = json!({
                        "jsonrpc": "2.0",
                        "id": Value::Null,
                        "error": {
                            "code": -32600,
                            "message": format!(
                                "Invalid Request: stdin JSON-RPC line exceeds maximum size of {} bytes",
                                MAX_MCP_STDIN_LINE_BYTES
                            )
                        }
                    });
                    let _ = write_mcp_stdout_line(&mut stdout, &err_resp).await;
                    break;
                }
                Err(err) if err.kind() == io::ErrorKind::InvalidData => {
                    let err_resp = json!({
                        "jsonrpc": "2.0",
                        "id": Value::Null,
                        "error": {
                            "code": -32700,
                            "message": format!("Parse error: invalid UTF-8 input: {err}")
                        }
                    });
                    if write_mcp_stdout_line(&mut stdout, &err_resp).await.is_err() {
                        break;
                    }
                    continue;
                }
                Err(err) => {
                    eprintln!("netpane mcp stdin read error: {err}");
                    break;
                }
            };

            let trimmed = next_line.trim();
            if trimmed.is_empty() {
                continue;
            }

            let parsed: Value = match serde_json::from_str(trimmed) {
                Ok(v) => v,
                Err(err) => {
                    let err_resp = json!({
                        "jsonrpc": "2.0",
                        "id": Value::Null,
                        "error": {
                            "code": -32700,
                            "message": format!("Parse error: {err}")
                        }
                    });
                    if write_mcp_stdout_line(&mut stdout, &err_resp).await.is_err() {
                        break;
                    }
                    continue;
                }
            };

            let has_id = parsed.as_object().is_some_and(|o| o.contains_key("id"));
            let req_id = parsed
                .as_object()
                .and_then(|o| o.get("id"))
                .cloned()
                .unwrap_or(Value::Null);

            if let Some(ref server) = embedded {
                if let Some(resp) = server.handle_mcp_jsonrpc(parsed).await
                    && write_mcp_stdout_line(&mut stdout, &resp).await.is_err()
                {
                    break;
                }
                continue;
            }

            // Live-attach mode: forward to POST http://<control_addr>/mcp (re-discovering ONLY on
            // TCP connect failure or 401 token rotation, never retrying mid-flight timeouts).
            let forward_outcome = forward_mcp_to_control(
                &runtime_file,
                &mut cached_discovery,
                trimmed.as_bytes(),
                Duration::from_secs(75),
            )
            .await;

            match forward_outcome {
                Some(Ok((StatusCode::ACCEPTED, _))) => {
                    // Notification acknowledged: emit nothing on stdout.
                }
                Some(Ok((StatusCode::OK, resp_bytes))) => {
                    if !resp_bytes.is_empty() {
                        match serde_json::from_slice::<Value>(&resp_bytes) {
                            Ok(val) => {
                                if write_mcp_stdout_line(&mut stdout, &val).await.is_err() {
                                    break;
                                }
                            }
                            Err(err) => {
                                eprintln!("netpane mcp invalid JSON from control plane: {err}");
                                if has_id {
                                    let err_resp = json!({
                                        "jsonrpc": "2.0",
                                        "id": req_id,
                                        "error": {
                                            "code": -32603,
                                            "message": format!("Invalid JSON from Netpane control plane: {err}")
                                        }
                                    });
                                    if write_mcp_stdout_line(&mut stdout, &err_resp).await.is_err()
                                    {
                                        break;
                                    }
                                }
                            }
                        }
                    }
                }
                Some(Ok((status, resp_bytes))) => {
                    let detail = String::from_utf8_lossy(&resp_bytes);
                    eprintln!("netpane mcp unexpected control HTTP {status}: {detail}");
                    if has_id {
                        let err_resp = json!({
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "error": {
                                "code": -32000,
                                "message": format!("Netpane control plane error ({status}): {detail}")
                            }
                        });
                        if write_mcp_stdout_line(&mut stdout, &err_resp).await.is_err() {
                            break;
                        }
                    }
                }
                Some(Err(err)) => {
                    if has_id {
                        let err_resp = json!({
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "error": {
                                "code": -32000,
                                "message": format!("Failed to reach Netpane control plane: {err}")
                            }
                        });
                        if write_mcp_stdout_line(&mut stdout, &err_resp).await.is_err() {
                            break;
                        }
                    }
                }
                None => {
                    if has_id {
                        let err_resp = json!({
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "error": {
                                "code": -32000,
                                "message": format!(
                                    "No live Netpane session found at {}. Start Netpane Desktop or `netpane run`, or pass `--standalone`.",
                                    runtime_file.display()
                                )
                            }
                        });
                        if write_mcp_stdout_line(&mut stdout, &err_resp).await.is_err() {
                            break;
                        }
                    }
                }
            }
        }

        if let Some(server) = embedded {
            server.shutdown().await;
        }
        ExitCode::SUCCESS
    })
}

fn run_proxy_command(opts: RunOptions) -> ExitCode {
    let upstream_proxy = match opts.upstream_proxy {
        Some(raw) => match UpstreamProxyConfig::parse(&raw) {
            Ok(cfg) => Some(cfg),
            Err(err) => {
                eprintln!("error: invalid --upstream-proxy value: {err}");
                return ExitCode::FAILURE;
            }
        },
        None => None,
    };

    let cli_traffic_rules = match build_cli_traffic_rules(
        &opts.map_local,
        &opts.map_remote,
        &opts.block_host,
        &opts.dns_spoof,
    ) {
        Ok(r) => r,
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::FAILURE;
        }
    };

    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("error: failed to build async runtime: {err}");
            return ExitCode::FAILURE;
        }
    };

    rt.block_on(async move {
        let mut initial_rules = build_cli_ssl_rules(&opts.ssl_include, &opts.ssl_exclude);
        initial_rules.extend(cli_traffic_rules);
        let config = ProxyServerConfig {
            listen_port: opts.port,
            bind_ipv6_loopback: true,
            control_port: opts.control_port,
            runtime_dir: opts.runtime_dir,
            ca_dir: opts.ca_dir,
            ssl_proxying_enabled: true,
            honor_system_bypass: !opts.no_system_bypass,
            initial_rules,
            ssl_keylog_file: opts.ssl_keylog_file,
            insecure_upstream: opts.insecure_upstream,
            upstream_proxy,
            ..ProxyServerConfig::default()
        };

        let server = match ProxyServer::start(config).await {
            Ok(server) => server,
            Err(err) => {
                eprintln!("error: failed to start netpane proxy: {err}");
                return ExitCode::FAILURE;
            }
        };

        if opts.ndjson {
            emit_json_line(&ListeningEvent {
                event: "listening",
                runtime: server.discovery(),
            });
        } else {
            let disc = server.discovery();
            println!(
                "netpane {} listening on {} (ipv6={:?}) control={} runtime={}",
                disc.version,
                disc.proxy_ipv4,
                disc.proxy_ipv6,
                disc.control_addr,
                server.runtime_file().display()
            );
            let _ = io::stdout().flush();
        }

        let mut flow_rx = server.subscribe_flows();
        let mut shutdown_rx = server.subscribe_shutdown();

        loop {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {
                    server.request_shutdown();
                    break;
                }
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                ev = flow_rx.recv() => {
                    match ev {
                        Ok(flow) => {
                            if opts.ndjson {
                                emit_json_line(&FlowCompletedEvent {
                                    event: "flow_completed",
                                    flow: &flow,
                                });
                            } else {
                                println!(
                                    "#{} {} {}://{}:{}{} status={:?} http={:?} mitm={} sni={:?} duration_ms={:?}",
                                    flow.id,
                                    flow.method,
                                    flow.scheme,
                                    flow.host,
                                    flow.port,
                                    flow.path,
                                    flow.status_code,
                                    flow.http_version,
                                    flow.mitm_decrypted,
                                    flow.sni,
                                    flow.duration_ms
                                );
                                let _ = io::stdout().flush();
                            }
                        }
                        Err(broadcast::error::RecvError::Lagged(_)) => {}
                        Err(broadcast::error::RecvError::Closed) => break,
                    }
                }
            }
        }

        server.shutdown().await;
        ExitCode::SUCCESS
    })
}

fn main() -> ExitCode {
    let cli = Cli::parse();

    match cli.command {
        Commands::Doctor { json } => {
            let report = build_doctor_report();
            if json {
                match serde_json::to_string(&report) {
                    Ok(rendered) => {
                        println!("{rendered}");
                        ExitCode::SUCCESS
                    }
                    Err(err) => {
                        eprintln!("error: failed to serialize doctor report: {err}");
                        ExitCode::FAILURE
                    }
                }
            } else {
                println!(
                    "{} {} ({}/{}) default_port={} system_proxy_supported={}",
                    report.engine.name,
                    report.engine.version,
                    report.engine.os,
                    report.engine.arch,
                    report.engine.default_port,
                    report.system_proxy_supported
                );
                ExitCode::SUCCESS
            }
        }
        Commands::Cert { action } => run_cert_command(action),
        Commands::EvalCases { kind, file } => run_eval_cases(kind, &file),
        Commands::Run {
            port,
            control_port,
            runtime_dir,
            ca_dir,
            ssl_include,
            ssl_exclude,
            no_system_bypass,
            ssl_keylog_file,
            insecure_upstream,
            upstream_proxy,
            map_local,
            map_remote,
            block_host,
            dns_spoof,
            ndjson,
        } => run_proxy_command(RunOptions {
            port,
            control_port,
            runtime_dir,
            ca_dir,
            ssl_include,
            ssl_exclude,
            no_system_bypass,
            ssl_keylog_file,
            insecure_upstream,
            upstream_proxy,
            map_local,
            map_remote,
            block_host,
            dns_spoof,
            ndjson,
        }),
        Commands::SystemProxy { action } => run_system_proxy_command(action),
        Commands::Watchdog {
            journal,
            mock_state_file,
        } => run_watchdog_command(&journal, mock_state_file.as_deref()),
        Commands::Mcp {
            runtime_file,
            standalone,
            auto_start,
            port,
            data_dir,
            insecure_upstream,
        } => run_mcp_command(McpOptions {
            runtime_file,
            standalone,
            auto_start,
            port,
            data_dir,
            insecure_upstream,
        }),
        Commands::Env {
            shell,
            port,
            data_dir,
            json,
        } => run_env_command(shell, port, data_dir, json),
        Commands::ExportHar {
            output,
            runtime_file,
            data_dir,
        } => run_export_har_command(&output, runtime_file, data_dir),
        Commands::ImportHar {
            file,
            runtime_file,
            data_dir,
        } => run_import_har_command(&file, runtime_file, data_dir),
        Commands::BenchSoak {
            flows,
            overflow,
            json,
        } => run_bench_soak_command(flows, overflow, json),
    }
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
struct BenchSoakReport {
    ok: bool,
    flows_inserted: usize,
    flows_retained: usize,
    max_capacity: usize,
    ingest_ms: u64,
    chip_filter_us: u64,
    substring_search_us: u64,
    regex_search_us: u64,
    matched_4xx_5xx_json_posts: usize,
}

static BENCH_SOAK_TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

const SOAK_DOMAINS: [&str; 25] = [
    "api.payments.example",
    "checkout.shop.example",
    "auth.identity.example",
    "cdn.assets.example",
    "stream.llm.example",
    "graphql.core.example",
    "orders.commerce.example",
    "billing.saas.example",
    "search.catalog.example",
    "metrics.telemetry.example",
    "profile.accounts.example",
    "media.uploads.example",
    "webhooks.events.example",
    "notifications.push.example",
    "sync.mobile.example",
    "inventory.warehouse.example",
    "shipping.logistics.example",
    "analytics.insights.example",
    "flags.feature.example",
    "docs.developer.example",
    "status.health.example",
    "admin.console.example",
    "sandbox.staging.example",
    "edge.gateway.example",
    "realtime.chat.example",
];

const SOAK_METHODS: [&str; 4] = ["GET", "POST", "PUT", "DELETE"];
const SOAK_STATUSES: [u16; 6] = [200, 201, 304, 403, 404, 500];
const SOAK_CONTENT_TYPES: [&str; 4] = [
    "application/json",
    "text/html",
    "image/png",
    "text/event-stream",
];
const SOAK_RULE_ACTIONS: [Option<&str>; 5] = [
    None,
    None,
    Some("map_local"),
    Some("map_remote"),
    Some("script"),
];
const SOAK_SOURCES: [Option<&str>; 4] = [None, None, Some("composer"), Some("mcp")];

struct TempDirCleanup(PathBuf);

impl Drop for TempDirCleanup {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn run_bench_soak_with_capacity(
    flows: usize,
    overflow: usize,
    max_capacity: usize,
) -> Result<(BenchSoakReport, PathBuf), String> {
    let cap = max_capacity.max(1);
    let seq = BENCH_SOAK_TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let temp_dir =
        std::env::temp_dir().join(format!("netpane-bench-soak-{}-{seq}", std::process::id()));
    let _cleanup = TempDirCleanup(temp_dir.clone());
    fs::create_dir_all(&temp_dir).map_err(|err| {
        format!(
            "failed to create bench-soak temp dir {}: {err}",
            temp_dir.display()
        )
    })?;

    let store = FlowStore::with_config(StoreConfig {
        max_flows: cap,
        arena_dir: Some(temp_dir.clone()),
        ..StoreConfig::default()
    })
    .map_err(|err| format!("failed to initialize temporary FlowStore: {err}"))?;

    let flows_inserted = flows.saturating_add(overflow);
    let ingest_start = Instant::now();

    for i in 0..flows_inserted {
        let domain = SOAK_DOMAINS[i % SOAK_DOMAINS.len()];
        let method = SOAK_METHODS[i % SOAK_METHODS.len()];
        let status = SOAK_STATUSES[(i / 4) % SOAK_STATUSES.len()];
        let content_type = SOAK_CONTENT_TYPES[(i / 24) % SOAK_CONTENT_TYPES.len()];
        let rule_action = SOAK_RULE_ACTIONS[i % SOAK_RULE_ACTIONS.len()];
        let source = SOAK_SOURCES[(i / 3) % SOAK_SOURCES.len()];

        let path = match i % 5 {
            0 => format!("/v1/orders/{}?page={}", i % 10_000, i % 10),
            1 => format!("/v2/checkout/{}/confirm", i % 10_000),
            2 => format!("/api/users/{}/profile", i % 5_000),
            3 => format!("/static/assets/img-{}.png", i % 2_000),
            _ => format!("/v1/stream/events/{}", i % 1_000),
        };

        let id = store.create_flow(NewFlowInput {
            kind: FlowKind::Http,
            method: method.to_string(),
            scheme: "https".to_string(),
            host: domain.to_string(),
            port: 443,
            path,
            client_addr: "127.0.0.1:54321".to_string(),
            started_at_ms: 1_700_000_000_000u64.saturating_add(i as u64),
            request_headers: Vec::new(),
            request_content_encoding: None,
        });

        let _ = store.set_response_head(
            id,
            status,
            Vec::new(),
            Some(content_type.to_string()),
            None,
            Some(2),
            Some(12),
        );
        if let Some(action) = rule_action {
            let _ = store.set_flow_rule_match(
                id,
                Some(format!("rule-{action}")),
                Some(action.to_string()),
                None,
            );
        }
        if let Some(src) = source {
            let _ = store.set_flow_source(id, Some(src.to_string()), None);
        }
        let _ = store.complete_flow(
            id,
            Some(status),
            18,
            FlowTiming {
                dns_connect_ms: Some(2),
                ttfb_ms: Some(12),
                transfer_ms: Some(4),
                total_ms: Some(18),
            },
            None,
            false,
        );
    }

    let ingest_ms = u64::try_from(ingest_start.elapsed().as_millis()).unwrap_or(u64::MAX);
    let flows_retained = store.len();
    let expected_retained = flows_inserted.min(cap);

    if flows_retained != expected_retained {
        return Err(format!(
            "ring eviction mismatch: retained {flows_retained} flows, expected {expected_retained}"
        ));
    }

    if flows_inserted > expected_retained {
        let evicted_count = (flows_inserted - expected_retained) as u64;
        if store.get_summary(1).is_ok() {
            return Err("ring eviction failed: oldest flow id=1 is still present".to_string());
        }
        if store.get_summary(evicted_count).is_ok() {
            return Err(format!(
                "ring eviction failed: evicted flow id={evicted_count} is still present"
            ));
        }
        let first_retained = evicted_count.saturating_add(1);
        if store.get_summary(first_retained).is_err() {
            return Err(format!(
                "ring eviction corrupted retained window: missing flow id={first_retained}"
            ));
        }
        let last_retained = flows_inserted as u64;
        if store.get_summary(last_retained).is_err() {
            return Err(format!(
                "ring eviction corrupted retained window: missing latest flow id={last_retained}"
            ));
        }
    }

    let empty_pins: [String; 0] = [];

    // 1. Multi-chip status (4xx/5xx) + JSON category + method POST filter
    let chip_query = FlowFilterQuery {
        methods: vec!["POST".to_string()],
        status_groups: vec![StatusGroup::S4xx, StatusGroup::S5xx],
        content_categories: vec![ContentCategory::Json],
        limit: Some(500),
        ..FlowFilterQuery::default()
    };
    let chip_start = Instant::now();
    let chip_res = store.query_flows(&chip_query, &empty_pins)?;
    let chip_filter_us = u64::try_from(chip_start.elapsed().as_micros()).unwrap_or(u64::MAX);

    // 2. Case-insensitive URL/host substring search
    let substring_query = FlowFilterQuery {
        search: Some("CHECKOUT.SHOP".to_string()),
        use_regex: false,
        limit: Some(500),
        ..FlowFilterQuery::default()
    };
    let sub_start = Instant::now();
    let sub_res = store.query_flows(&substring_query, &empty_pins)?;
    let substring_search_us = u64::try_from(sub_start.elapsed().as_micros()).unwrap_or(u64::MAX);
    if flows_retained >= SOAK_DOMAINS.len() && sub_res.total_matched == 0 {
        return Err("substring search benchmark unexpectedly matched 0 flows".to_string());
    }

    // 3. Compiled Regex URL/path search
    let regex_query = FlowFilterQuery {
        search: Some(r"/v[12]/(orders|checkout)/\d+".to_string()),
        use_regex: true,
        limit: Some(500),
        ..FlowFilterQuery::default()
    };
    let regex_start = Instant::now();
    let regex_res = store.query_flows(&regex_query, &empty_pins)?;
    let regex_search_us = u64::try_from(regex_start.elapsed().as_micros()).unwrap_or(u64::MAX);
    if flows_retained >= 5 && regex_res.total_matched == 0 {
        return Err("regex search benchmark unexpectedly matched 0 flows".to_string());
    }

    // Release arena file handle before TempDirCleanup removes the directory on Windows.
    drop(store);

    Ok((
        BenchSoakReport {
            ok: true,
            flows_inserted,
            flows_retained,
            max_capacity: cap,
            ingest_ms,
            chip_filter_us,
            substring_search_us,
            regex_search_us,
            matched_4xx_5xx_json_posts: chip_res.total_matched,
        },
        temp_dir,
    ))
}

fn run_bench_soak_command(flows: usize, overflow: usize, json: bool) -> ExitCode {
    match run_bench_soak_with_capacity(flows, overflow, DEFAULT_MAX_FLOWS) {
        Ok((report, _temp_dir)) => {
            if json {
                match serde_json::to_string(&report) {
                    Ok(rendered) => {
                        println!("{rendered}");
                        ExitCode::SUCCESS
                    }
                    Err(err) => {
                        eprintln!("error: failed to serialize bench-soak report: {err}");
                        ExitCode::FAILURE
                    }
                }
            } else {
                println!(
                    "bench-soak ok: inserted={} retained={}/{} ingest_ms={} chip_filter_us={} substring_search_us={} regex_search_us={} matched_4xx_5xx_json_posts={}",
                    report.flows_inserted,
                    report.flows_retained,
                    report.max_capacity,
                    report.ingest_ms,
                    report.chip_filter_us,
                    report.substring_search_us,
                    report.regex_search_us,
                    report.matched_4xx_5xx_json_posts
                );
                ExitCode::SUCCESS
            }
        }
        Err(err) => {
            eprintln!("error: bench-soak failed: {err}");
            ExitCode::FAILURE
        }
    }
}

fn run_env_command(
    shell: Option<EnvShell>,
    port: u16,
    data_dir: Option<PathBuf>,
    json: bool,
) -> ExitCode {
    let runtime_dir = resolve_runtime_dir(data_dir);
    let ca_dir = resolve_ca_dir(None, &runtime_dir);
    let ca_pem_path = ca_dir.join(ROOT_CA_PEM_FILENAME);
    let bundle = build_terminal_env_bundle(port, &ca_pem_path.to_string_lossy());

    if json {
        match serde_json::to_string_pretty(&bundle) {
            Ok(rendered) => {
                println!("{rendered}");
                return ExitCode::SUCCESS;
            }
            Err(err) => {
                eprintln!("error: failed to serialize terminal env bundle: {err}");
                return ExitCode::FAILURE;
            }
        }
    }

    let selected = shell.unwrap_or({
        #[cfg(windows)]
        {
            EnvShell::Powershell
        }
        #[cfg(not(windows))]
        {
            EnvShell::Bash
        }
    });

    let snippet = match selected {
        EnvShell::Powershell => &bundle.powershell,
        EnvShell::Cmd => &bundle.cmd,
        EnvShell::Bash | EnvShell::Zsh => &bundle.bash_zsh,
        EnvShell::Wsl => &bundle.wsl,
    };
    println!("{snippet}");
    ExitCode::SUCCESS
}

async fn send_control_http_request(
    disc: &RuntimeDiscovery,
    method: http::Method,
    path: &str,
    body: Bytes,
) -> Result<(StatusCode, Bytes), String> {
    let stream = TcpStream::connect(&disc.control_addr)
        .await
        .map_err(|err| {
            format!(
                "failed to connect to Netpane control plane {}: {err}",
                disc.control_addr
            )
        })?;
    let (mut sender, conn) = client_h1::handshake(TokioIo::new(stream))
        .await
        .map_err(|err| format!("control plane HTTP handshake failed: {err}"))?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = Request::builder()
        .method(method)
        .uri(path)
        .header(header::HOST, &disc.control_addr)
        .header(header::AUTHORIZATION, format!("Bearer {}", disc.auth_token))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Full::new(body))
        .map_err(|err| format!("failed to build control plane request: {err}"))?;
    let resp = sender
        .send_request(req)
        .await
        .map_err(|err| format!("control plane request failed: {err}"))?;
    let status = resp.status();
    let collected = resp
        .into_body()
        .collect()
        .await
        .map_err(|err| format!("failed to read control plane response: {err}"))?;
    Ok((status, collected.to_bytes()))
}

fn load_runtime_discovery(
    runtime_file: Option<PathBuf>,
    data_dir: Option<PathBuf>,
) -> Result<RuntimeDiscovery, String> {
    let path = resolve_mcp_runtime_file(runtime_file, data_dir);
    let raw = fs::read_to_string(&path).map_err(|err| {
        format!(
            "failed to read runtime discovery file {}: {err} (is Netpane running?)",
            path.display()
        )
    })?;
    serde_json::from_str(&raw).map_err(|err| {
        format!(
            "invalid runtime discovery JSON at {}: {err}",
            path.display()
        )
    })
}

fn run_export_har_command(
    output: &Path,
    runtime_file: Option<PathBuf>,
    data_dir: Option<PathBuf>,
) -> ExitCode {
    let disc = match load_runtime_discovery(runtime_file, data_dir) {
        Ok(d) => d,
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::FAILURE;
        }
    };
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(err) => {
            eprintln!("error: failed to create async runtime: {err}");
            return ExitCode::FAILURE;
        }
    };
    let res = rt.block_on(send_control_http_request(
        &disc,
        http::Method::GET,
        "/api/v1/har/export",
        Bytes::new(),
    ));
    match res {
        Ok((StatusCode::OK, bytes)) => {
            if let Some(parent) = output.parent()
                && !parent.as_os_str().is_empty()
            {
                let _ = fs::create_dir_all(parent);
            }
            if let Err(err) = fs::write(output, &bytes) {
                eprintln!(
                    "error: failed to write HAR file {}: {err}",
                    output.display()
                );
                return ExitCode::FAILURE;
            }
            println!(
                "Exported HAR 1.2 ({} bytes) to {}",
                bytes.len(),
                output.display()
            );
            ExitCode::SUCCESS
        }
        Ok((status, body)) => {
            eprintln!(
                "error: HAR export failed with status {status}: {}",
                String::from_utf8_lossy(&body)
            );
            ExitCode::FAILURE
        }
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

fn run_import_har_command(
    file: &Path,
    runtime_file: Option<PathBuf>,
    data_dir: Option<PathBuf>,
) -> ExitCode {
    let payload = match fs::read(file) {
        Ok(b) => b,
        Err(err) => {
            eprintln!("error: failed to read HAR file {}: {err}", file.display());
            return ExitCode::FAILURE;
        }
    };
    let disc = match load_runtime_discovery(runtime_file, data_dir) {
        Ok(d) => d,
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::FAILURE;
        }
    };
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(err) => {
            eprintln!("error: failed to create async runtime: {err}");
            return ExitCode::FAILURE;
        }
    };
    let res = rt.block_on(send_control_http_request(
        &disc,
        http::Method::POST,
        "/api/v1/har/import",
        Bytes::from(payload),
    ));
    match res {
        Ok((StatusCode::OK, bytes)) => {
            println!("{}", String::from_utf8_lossy(&bytes));
            ExitCode::SUCCESS
        }
        Ok((status, body)) => {
            eprintln!(
                "error: HAR import failed with status {status}: {}",
                String::from_utf8_lossy(&body)
            );
            ExitCode::FAILURE
        }
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evaluates_curl_jsonl_cases_pass_and_fail() -> Result<(), String> {
        let jsonl = concat!(
            r#"{"id":"curl-01","input":{"method":"POST","url":"https://api.example.com/v1/items?tag=a'b","headers":[["Content-Type","application/json"],["Set-Cookie","a=1"],["Set-Cookie","b=2"]],"body_utf8":"{\"name\":\"O'Reilly\"}"},"expected":"curl -X POST 'https://api.example.com/v1/items?tag=a'\\''b' -H 'Content-Type: application/json' -H 'Set-Cookie: a=1' -H 'Set-Cookie: b=2' --data-raw '{\"name\":\"O'\\''Reilly\"}'"} "#,
            "\n",
            r#"{"id":"curl-bad","input":{"method":"GET","url":"https://example.com","headers":[],"body_utf8":null},"expected":"wrong"}"#,
            "\n"
        );

        let (summary, diagnostics) = evaluate_jsonl(CaseKind::Curl, jsonl)?;
        assert_eq!(
            summary,
            EvalSummary {
                passed: 1,
                failed: 1
            }
        );
        assert_eq!(diagnostics.len(), 1);
        Ok(())
    }

    #[test]
    fn evaluates_match_jsonl_cases() -> Result<(), String> {
        let jsonl = concat!(
            r#"{"id":"match-01","spec":{"host_glob":"*.example.com","path_glob":"/v1/*","method":"get"},"method":"GET","url":"https://API.example.com:8443/v1/users?active=1","expected":true}"#,
            "\n",
            r#"{"id":"match-02","spec":{"host_glob":"[::1]","path_glob":"/Users/*","method":null},"method":"GET","url":"http://[::1]:9090/users/1","expected":false}"#,
            "\n"
        );

        let (summary, diagnostics) = evaluate_jsonl(CaseKind::Match, jsonl)?;
        assert_eq!(
            summary,
            EvalSummary {
                passed: 2,
                failed: 0
            }
        );
        assert!(diagnostics.is_empty());
        Ok(())
    }

    #[test]
    fn evaluates_sni_jsonl_cases() -> Result<(), String> {
        let host = b"API.Example.com";
        let name_len = host.len() as u16;
        let list_len = (3 + host.len()) as u16;
        let ext_len = (2 + 3 + host.len()) as u16;
        let mut exts = Vec::new();
        exts.extend_from_slice(&0x0000u16.to_be_bytes());
        exts.extend_from_slice(&ext_len.to_be_bytes());
        exts.extend_from_slice(&list_len.to_be_bytes());
        exts.push(0x00);
        exts.extend_from_slice(&name_len.to_be_bytes());
        exts.extend_from_slice(host);

        let mut ch = Vec::new();
        ch.extend_from_slice(&[0x03, 0x03]);
        ch.extend_from_slice(&[0x11; 32]);
        ch.push(0x00);
        ch.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]);
        ch.extend_from_slice(&[0x01, 0x00]);
        ch.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        ch.extend_from_slice(&exts);

        let hs_len = ch.len();
        let mut hs = vec![
            0x01,
            ((hs_len >> 16) & 0xff) as u8,
            ((hs_len >> 8) & 0xff) as u8,
            (hs_len & 0xff) as u8,
        ];
        hs.extend_from_slice(&ch);

        let mut record = vec![0x16, 0x03, 0x01];
        record.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        record.extend_from_slice(&hs);

        let valid_hex = hex::encode(&record);
        let http_hex = hex::encode(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n");

        let jsonl = format!(
            "{{\"id\":\"sni-01\",\"hex\":\"{valid_hex}\",\"expected\":\"api.example.com\"}}\n\
             {{\"id\":\"sni-02\",\"hex\":\"{http_hex}\",\"expected\":null}}\n"
        );

        let (summary, diagnostics) = evaluate_jsonl(CaseKind::Sni, &jsonl)?;
        assert_eq!(
            summary,
            EvalSummary {
                passed: 2,
                failed: 0
            }
        );
        assert!(diagnostics.is_empty());
        Ok(())
    }

    #[test]
    fn evaluates_ssl_rule_jsonl_cases() -> Result<(), String> {
        let jsonl = concat!(
            r#"{"id":"ssl-01","ssl_proxying_enabled":true,"honor_system_bypass":true,"rules":[{"id":"r1","name":"inc","enabled":true,"source":"user","priority":100,"match_spec":{"host_glob":"*.example.com","path_glob":null,"method":null},"action":{"kind":"ssl_include"}}],"host":"api.example.com","port":443,"expected":"intercept"}"#,
            "\n",
            r#"{"id":"ssl-02","ssl_proxying_enabled":true,"honor_system_bypass":true,"rules":[{"id":"r1","name":"inc","enabled":true,"source":"user","priority":100,"match_spec":{"host_glob":"*","path_glob":null,"method":null},"action":{"kind":"ssl_include"}}],"host":"msftconnecttest.com","port":443,"expected":"passthrough_system_bypass"}"#,
            "\n",
            r#"{"id":"ssl-03","ssl_proxying_enabled":true,"honor_system_bypass":true,"rules":[{"id":"r1","name":"inc","enabled":true,"source":"user","priority":100,"match_spec":{"host_glob":"*.example.com","path_glob":null,"method":null},"action":{"kind":"ssl_include"}},{"id":"r2","name":"exc","enabled":true,"source":"user","priority":200,"match_spec":{"host_glob":"pin.example.com","path_glob":null,"method":null},"action":{"kind":"ssl_exclude"}}],"host":"pin.example.com","port":443,"expected":"passthrough_excluded"}"#,
            "\n"
        );

        let (summary, diagnostics) = evaluate_jsonl(CaseKind::SslRule, jsonl)?;
        assert_eq!(
            summary,
            EvalSummary {
                passed: 3,
                failed: 0
            }
        );
        assert!(diagnostics.is_empty());
        Ok(())
    }

    #[test]
    fn doctor_report_has_ok_status_and_engine_metadata() {
        let report = build_doctor_report();
        assert_eq!(report.status, "ok");
        assert_eq!(report.engine.name, "netpane");
        assert_eq!(report.engine.default_port, 9090);
    }

    #[test]
    fn eval_cases_rejects_empty_jsonl_and_duplicate_ids() {
        assert!(evaluate_jsonl(CaseKind::Curl, "   \n\n").is_err());

        let dup = concat!(
            r#"{"id":"dup-1","input":{"method":"GET","url":"https://example.com/","headers":[],"body_utf8":null},"expected":"curl -X GET 'https://example.com/'"}"#,
            "\n",
            r#"{"id":"dup-1","input":{"method":"GET","url":"https://example.com/","headers":[],"body_utf8":null},"expected":"curl -X GET 'https://example.com/'"}"#,
            "\n"
        );
        assert!(evaluate_jsonl(CaseKind::Curl, dup).is_err());
    }

    #[test]
    fn builds_cli_ssl_include_and_exclude_rules() {
        let rules = build_cli_ssl_rules(
            &["*.example.com".to_string(), "127.0.0.1".to_string()],
            &["pin.example.com".to_string()],
        );
        assert_eq!(rules.len(), 3);
        assert_eq!(rules[0].action, RuleAction::SslExclude);
        assert_eq!(rules[1].action, RuleAction::SslInclude);
        assert_eq!(rules[2].action, RuleAction::SslInclude);
    }

    #[test]
    fn evaluates_traffic_rule_jsonl_cases_including_errors() -> Result<(), String> {
        let jsonl = concat!(
            r#"{"id":"tr-01","rules":[{"id":"r-ml","name":"mock","enabled":true,"source":"user","priority":100,"match_spec":{"host_glob":"offline.test","path_glob":"/static/*","method":"GET"},"action":{"kind":"map_local","local_path":"/srv/static","status_code":200,"headers":[]}}],"method":"GET","url":"https://offline.test/static/app.js","expected":{"decision":"map_local","rule_id":"r-ml","local_path":"/srv/static","status_code":200,"headers":[],"relative_subpath":"app.js"}}"#,
            "\n",
            r#"{"id":"tr-02","rules":[{"id":"r-ml","name":"mock","enabled":true,"source":"user","priority":100,"match_spec":{"host_glob":"offline.test","path_glob":"/static/*","method":"GET"},"action":{"kind":"map_local","local_path":"/srv/static","status_code":200,"headers":[]}}],"method":"GET","url":"https://offline.test/static/../../secret.txt","expected":{"error":true}}"#,
            "\n",
            r#"{"id":"tr-03","rules":[{"id":"r-blk","name":"blk","enabled":true,"source":"user","priority":100,"match_spec":{"host_glob":"ads.test","path_glob":null,"method":null},"action":{"kind":"block","mode":"status403"}}],"method":"GET","url":"https://ads.test/pixel","expected":{"decision":"blocked","rule_id":"r-blk","mode":"status403"}}"#,
            "\n",
            r#"{"id":"tr-04","rules":[{"id":"r-mr","name":"mr","enabled":true,"source":"user","priority":100,"match_spec":{"host_glob":"prod.test","path_glob":"/prod/*","method":null},"action":{"kind":"map_remote","target_scheme":"http","target_host":"127.0.0.1","target_port":8080,"path_prefix_from":"/prod","path_prefix_to":"","preserve_original_host_header":false}}],"method":"GET","url":"https://prod.test/prod/v1/orders?page=2","expected":{"decision":"map_remote","rule_id":"r-mr","scheme":"http","host":"127.0.0.1","port":8080,"path_and_query":"/v1/orders?page=2","preserve_original_host_header":false,"dns_spoof_ip":null}}"#,
            "\n"
        );

        let (summary, diagnostics) = evaluate_jsonl(CaseKind::TrafficRule, jsonl)?;
        assert_eq!(
            summary,
            EvalSummary {
                passed: 4,
                failed: 0
            }
        );
        assert!(diagnostics.is_empty());
        Ok(())
    }

    #[test]
    fn builds_and_validates_cli_traffic_rules() -> Result<(), String> {
        let rules = build_cli_traffic_rules(
            &["offline.test/api/*=/tmp/mock".to_string()],
            &["prod.test/prod/*=http://127.0.0.1:8080/v1".to_string()],
            &["*.ads.test".to_string()],
            &["spoof.test=127.0.0.1".to_string()],
        )?;
        assert_eq!(rules.len(), 4);
        assert!(matches!(rules[0].action, RuleAction::Block { .. }));
        assert!(matches!(rules[1].action, RuleAction::MapLocal { .. }));
        assert!(matches!(rules[2].action, RuleAction::MapRemote { .. }));
        assert!(matches!(rules[3].action, RuleAction::DnsSpoof { .. }));

        // Invalid DNS spoof IP is rejected
        assert!(
            build_cli_traffic_rules(&[], &[], &[], &["spoof.test=not-an-ip".to_string()]).is_err()
        );
        Ok(())
    }

    #[test]
    fn cli_map_remote_preserves_target_path_prefix_without_trailing_wildcard() -> Result<(), String>
    {
        let rules = build_cli_traffic_rules(
            &[],
            &[
                "prod.test=http://127.0.0.1:8080/v1".to_string(),
                "exact.test/old=http://127.0.0.1:8080/new".to_string(),
                "wild.test/*=http://127.0.0.1:8080/api".to_string(),
            ],
            &[],
            &[],
        )?;

        assert_eq!(
            evaluate_traffic_rules(&rules, "GET", "https://prod.test/users?a=1")?,
            TrafficDecision::MapRemote {
                rule_id: "cli-map-remote-1".to_string(),
                scheme: "http".to_string(),
                host: "127.0.0.1".to_string(),
                port: 8080,
                path_and_query: "/v1/users?a=1".to_string(),
                preserve_original_host_header: false,
                dns_spoof_ip: None,
            }
        );
        assert_eq!(
            evaluate_traffic_rules(&rules, "GET", "https://exact.test/old")?,
            TrafficDecision::MapRemote {
                rule_id: "cli-map-remote-2".to_string(),
                scheme: "http".to_string(),
                host: "127.0.0.1".to_string(),
                port: 8080,
                path_and_query: "/new".to_string(),
                preserve_original_host_header: false,
                dns_spoof_ip: None,
            }
        );
        assert_eq!(
            evaluate_traffic_rules(&rules, "GET", "https://wild.test/items")?,
            TrafficDecision::MapRemote {
                rule_id: "cli-map-remote-3".to_string(),
                scheme: "http".to_string(),
                host: "127.0.0.1".to_string(),
                port: 8080,
                path_and_query: "/api/items".to_string(),
                preserve_original_host_header: false,
                dns_spoof_ip: None,
            }
        );
        Ok(())
    }

    #[test]
    fn evaluates_compose_jsonl_cases_all_four_ops() -> Result<(), String> {
        let jsonl = concat!(
            r#"{"id":"c-01","op":"parse_cookies","raw_cookie_headers":["a=1; b=hello=world; flag"],"expected":[{"name":"a","value":"1","enabled":true},{"name":"b","value":"hello=world","enabled":true},{"name":"flag","value":"","enabled":true}]}"#,
            "\n",
            r#"{"id":"c-02","op":"parse_set_cookies","response_headers":[["Set-Cookie","sid=xyz; HttpOnly; Path=/"]],"expected":[{"name":"sid","value":"xyz","raw":"sid=xyz; HttpOnly; Path=/"}]}"#,
            "\n",
            r#"{"id":"c-03","op":"build_headers","headers":[{"key":":authority","value":"x","enabled":true},{"key":"Cookie","value":"old=1","enabled":true},{"key":"X-Test","value":"ok","enabled":true}],"cookies":[{"name":"sid","value":"new","enabled":true},{"name":"off","value":"0","enabled":false}],"expected":[["X-Test","ok"],["Cookie","sid=new"]]}"#,
            "\n",
            r#"{"id":"c-04","op":"sync_query","base_url":"https://api.test/v1/items?old=1","params":[{"key":"page","value":"2","enabled":true},{"key":"skip","value":"x","enabled":false}],"expected":"https://api.test/v1/items?page=2"}"#,
            "\n",
            r#"{"id":"c-05","op":"sync_query","base_url":"ftp://api.test/v1","params":[],"expected":{"error":true}}"#,
            "\n"
        );

        let (summary, diagnostics) = evaluate_jsonl(CaseKind::Compose, jsonl)?;
        assert_eq!(
            summary,
            EvalSummary {
                passed: 5,
                failed: 0
            }
        );
        assert!(diagnostics.is_empty());
        Ok(())
    }

    #[test]
    fn bounded_line_reader_enforces_max_bytes_without_oom() -> Result<(), Box<dyn std::error::Error>>
    {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        rt.block_on(async {
            let input = b"{\"ok\":1}\r\n{\"ok\":2}\n";
            let mut reader = BufReader::new(&input[..]);
            assert_eq!(
                read_bounded_line(&mut reader, 64).await?,
                BoundedLineRead::Line("{\"ok\":1}".to_string())
            );
            assert_eq!(
                read_bounded_line(&mut reader, 64).await?,
                BoundedLineRead::Line("{\"ok\":2}".to_string())
            );
            assert_eq!(
                read_bounded_line(&mut reader, 64).await?,
                BoundedLineRead::Eof
            );

            // Unterminated stream larger than max_bytes returns TooLong immediately.
            let oversized = vec![b'a'; 256];
            let mut over_reader = BufReader::new(&oversized[..]);
            assert_eq!(
                read_bounded_line(&mut over_reader, 64).await?,
                BoundedLineRead::TooLong
            );

            // Terminated line larger than max_bytes returns TooLong.
            let mut oversized_nl = vec![b'b'; 80];
            oversized_nl.push(b'\n');
            let mut over_nl_reader = BufReader::new(&oversized_nl[..]);
            assert_eq!(
                read_bounded_line(&mut over_nl_reader, 64).await?,
                BoundedLineRead::TooLong
            );
            Ok::<_, Box<dyn std::error::Error>>(())
        })
    }

    #[test]
    fn forward_mcp_retries_only_on_connect_refused_and_never_on_mid_flight_timeout()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::net::TcpListener;

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        rt.block_on(async {
            // 1. Live server that accepts TCP and stalls past timeout -> must NOT retry!
            let slow_listener = TcpListener::bind("127.0.0.1:0").await?;
            let slow_addr = slow_listener.local_addr()?.to_string();
            let hits = Arc::new(AtomicUsize::new(0));
            let hits_clone = Arc::clone(&hits);
            let slow_task = tokio::spawn(async move {
                loop {
                    let Ok((mut sock, _)) = slow_listener.accept().await else {
                        break;
                    };
                    hits_clone.fetch_add(1, Ordering::SeqCst);
                    tokio::spawn(async move {
                        let mut buf = [0u8; 512];
                        let _ = tokio::io::AsyncReadExt::read(&mut sock, &mut buf).await;
                        tokio::time::sleep(Duration::from_secs(5)).await;
                    });
                }
            });

            let runtime_dir = std::env::temp_dir().join(format!(
                "netpane-cli-mcp-retry-test-{}",
                std::process::id()
            ));
            let _ = fs::create_dir_all(&runtime_dir);
            let runtime_file = runtime_dir.join("runtime.json");

            let live_disc = RuntimeDiscovery {
                pid: std::process::id(),
                version: env!("CARGO_PKG_VERSION").to_string(),
                proxy_ipv4: "127.0.0.1:9090".to_string(),
                proxy_ipv6: None,
                control_addr: slow_addr.clone(),
                auth_token: "tok".to_string(),
                started_at_ms: 1,
            };
            fs::write(&runtime_file, serde_json::to_vec(&live_disc)?)?;

            let mut cached = Some(live_disc);
            let outcome = forward_mcp_to_control(
                &runtime_file,
                &mut cached,
                br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"send_request"}}"#,
                Duration::from_millis(120),
            )
            .await;
            assert!(
                matches!(outcome, Some(Err(ref m)) if m.contains("timed out")),
                "expected timeout error, got {outcome:?}"
            );
            assert_eq!(
                hits.load(Ordering::SeqCst),
                1,
                "mid-flight timeout MUST NOT retry non-idempotent MCP POST /mcp"
            );

            slow_task.abort();

            // 2. Stale dead port (ConnectionRefused) -> MUST re-discover runtime.json and succeed!
            let dead_listener = TcpListener::bind("127.0.0.1:0").await?;
            let dead_addr = dead_listener.local_addr()?.to_string();
            drop(dead_listener);

            let ok_listener = TcpListener::bind("127.0.0.1:0").await?;
            let ok_addr = ok_listener.local_addr()?.to_string();
            let ok_task = tokio::spawn(async move {
                loop {
                    let Ok((mut sock, _)) = ok_listener.accept().await else {
                        break;
                    };
                    tokio::spawn(async move {
                        let mut buf = [0u8; 1024];
                        let _ = tokio::io::AsyncReadExt::read(&mut sock, &mut buf).await;
                        let body = br#"{"jsonrpc":"2.0","id":2,"result":{}}"#;
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = tokio::io::AsyncWriteExt::write_all(&mut sock, resp.as_bytes()).await;
                        let _ = tokio::io::AsyncWriteExt::write_all(&mut sock, body).await;
                    });
                }
            });

            let fresh_disc = RuntimeDiscovery {
                pid: std::process::id(),
                version: env!("CARGO_PKG_VERSION").to_string(),
                proxy_ipv4: "127.0.0.1:9090".to_string(),
                proxy_ipv6: None,
                control_addr: ok_addr,
                auth_token: "fresh-tok".to_string(),
                started_at_ms: 2,
            };
            fs::write(&runtime_file, serde_json::to_vec(&fresh_disc)?)?;

            let mut stale_cached = Some(RuntimeDiscovery {
                control_addr: dead_addr,
                ..fresh_disc
            });
            let retry_outcome = forward_mcp_to_control(
                &runtime_file,
                &mut stale_cached,
                br#"{"jsonrpc":"2.0","id":2,"method":"ping"}"#,
                Duration::from_secs(5),
            )
            .await;
            assert!(
                matches!(retry_outcome, Some(Ok((StatusCode::OK, _)))),
                "expected connect-refused re-discovery to succeed, got {retry_outcome:?}"
            );

            ok_task.abort();
            let _ = fs::remove_dir_all(&runtime_dir);
            Ok::<_, Box<dyn std::error::Error>>(())
        })
    }

    #[test]
    fn eval_cases_evaluates_breakpoint_jsonl() -> Result<(), String> {
        let jsonl = r#"{"id":"bp-hit","rules":[{"id":"r1","name":"BP","enabled":true,"source":"user","priority":100,"match_spec":{"host_glob":"api.test","path_glob":"/v1/*","method":"POST"},"action":{"kind":"breakpoint","intercept_request":true,"intercept_response":true}}],"method":"POST","url":"https://api.test/v1/orders","expected":{"matched":true,"rule_id":"r1","intercept_request":true,"intercept_response":true}}
{"id":"bp-blocked","rules":[{"id":"blk","name":"Blk","enabled":true,"source":"user","priority":200,"match_spec":{"host_glob":"api.test","path_glob":null,"method":null},"action":{"kind":"block","mode":"status403"}},{"id":"r1","name":"BP","enabled":true,"source":"user","priority":100,"match_spec":{"host_glob":"api.test","path_glob":null,"method":null},"action":{"kind":"breakpoint","intercept_request":true,"intercept_response":false}}],"method":"GET","url":"https://api.test/v1/orders","expected":{"matched":false,"rule_id":null,"intercept_request":false,"intercept_response":false}}"#;
        let (summary, diagnostics) = evaluate_jsonl(CaseKind::Breakpoint, jsonl)?;
        assert_eq!(
            summary,
            EvalSummary {
                passed: 2,
                failed: 0
            }
        );
        assert!(diagnostics.is_empty());
        Ok(())
    }

    #[test]
    fn eval_cases_evaluates_stream_frame_jsonl() -> Result<(), String> {
        let jsonl = r#"{"id":"sf-ws-01","protocol":"websocket","direction":"server_to_client","chunks_hex":["810548656c6c6f"],"expected":[{"seq":1,"kind":"ws_text","byte_len":5,"sse_event_name":null,"sse_event_id":null,"close_code":null,"payload_utf8":"Hello","payload_base64":null,"payload_truncated":false}]}
{"id":"sf-sse-01","protocol":"sse","direction":"server_to_client","chunks_hex":["6576656e743a20746f6b656e0a","646174613a2068690a0a"],"expected":[{"seq":1,"kind":"sse_event","byte_len":2,"sse_event_name":"token","sse_event_id":null,"close_code":null,"payload_utf8":"hi","payload_base64":null,"payload_truncated":false}]}"#;
        let (summary, diagnostics) = evaluate_jsonl(CaseKind::StreamFrame, jsonl)?;
        assert_eq!(
            summary,
            EvalSummary {
                passed: 2,
                failed: 0
            }
        );
        assert!(diagnostics.is_empty());
        Ok(())
    }

    #[test]
    fn eval_cases_evaluates_codegen_and_diff_jsonl() -> Result<(), String> {
        let codegen_jsonl = concat!(
            r#"{"id":"cg-01","target":"python_requests","input":{"method":"POST","url":"https://api.test/v1/echo","headers":[["Host","api.test"],[":method","POST"],["Content-Type","application/json"]],"body_utf8":"{\"ok\":true}"},"expected_contains":["import requests","requests.request(\"POST\""],"expected_not_contains":[":method","\"Host\""]}"#,
            "\n",
            r#"{"id":"cg-02","target":"curl_powershell","input":{"method":"GET","url":"https://api.test/a'b","headers":[],"body_utf8":null},"expected":"curl.exe -X GET 'https://api.test/a''b'"}"#,
            "\n"
        );
        let (cg_summary, cg_diag) = evaluate_jsonl(CaseKind::Codegen, codegen_jsonl)?;
        assert_eq!(
            cg_summary,
            EvalSummary {
                passed: 2,
                failed: 0
            }
        );
        assert!(cg_diag.is_empty());

        let diff_jsonl = concat!(
            r#"{"id":"df-01","left":{"flow_id":1,"method":"POST","url":"https://api.test/items?b=2&a=1","status_code":200,"duration_ms":10,"request_headers":[["Content-Type","application/json"]],"response_headers":[],"request_body_utf8":"{\"b\":2,\"a\":1}","response_body_utf8":null},"right":{"flow_id":2,"method":"POST","url":"https://api.test/items?a=1&b=2","status_code":200,"duration_ms":99,"request_headers":[["content-type","application/json"]],"response_headers":[],"request_body_utf8":"{\"a\":1,\"b\":2}","response_body_utf8":null},"expected_identical":true,"expected_changed_summary_keys":[],"expected_changed_query_keys":[],"expected_changed_req_header_keys":[],"expected_changed_res_header_keys":[]}"#,
            "\n",
            r#"{"id":"df-02","left":{"flow_id":1,"method":"GET","url":"https://api.test/v1?p=1","status_code":200,"request_headers":[["X-A","1"]],"response_headers":[["X-R","old"]]},"right":{"flow_id":2,"method":"POST","url":"https://api.test/v1?p=2","status_code":201,"request_headers":[["X-A","2"]],"response_headers":[["X-R","new"]]},"expected_identical":false,"expected_changed_summary_keys":["method","status_code"],"expected_changed_query_keys":["p"],"expected_changed_req_header_keys":["x-a"],"expected_changed_res_header_keys":["x-r"]}"#,
            "\n"
        );
        let (df_summary, df_diag) = evaluate_jsonl(CaseKind::Diff, diff_jsonl)?;
        assert_eq!(
            df_summary,
            EvalSummary {
                passed: 2,
                failed: 0
            }
        );
        assert!(df_diag.is_empty());
        Ok(())
    }

    #[test]
    fn bench_soak_verifies_ring_eviction_metrics_and_temp_cleanup() -> Result<(), String> {
        let (report, temp_dir) = run_bench_soak_with_capacity(1_000, 250, 1_000)?;
        assert!(report.ok);
        assert_eq!(report.flows_inserted, 1_250);
        assert_eq!(report.flows_retained, 1_000);
        assert_eq!(report.max_capacity, 1_000);
        assert!(report.matched_4xx_5xx_json_posts > 0);
        assert!(
            !temp_dir.exists(),
            "bench-soak must clean up temporary arena directory {}",
            temp_dir.display()
        );

        let serialized = serde_json::to_value(&report).map_err(|e| e.to_string())?;
        for key in [
            "ok",
            "flows_inserted",
            "flows_retained",
            "max_capacity",
            "ingest_ms",
            "chip_filter_us",
            "substring_search_us",
            "regex_search_us",
            "matched_4xx_5xx_json_posts",
        ] {
            assert!(
                serialized.get(key).is_some(),
                "missing locked bench-soak JSON key '{key}'"
            );
        }
        Ok(())
    }
}
