#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FlowKind {
    Http,
    ConnectTunnel,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FlowState {
    Pending,
    Paused,
    Completed,
    Failed,
    Aborted,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct FlowRowSummary {
    pub id: u64,
    pub kind: FlowKind,
    pub state: FlowState,
    pub method: String,
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub path: String,
    pub client_addr: String,
    pub status_code: Option<u16>,
    pub content_type: Option<String>,
    pub req_body_bytes: u64,
    pub res_body_bytes: u64,
    pub started_at_ms: u64,
    pub duration_ms: Option<u64>,
    pub sni: Option<String>,
    pub error: Option<String>,
    #[serde(default)]
    pub http_version: Option<String>,
    #[serde(default)]
    pub mitm_decrypted: bool,
    #[serde(default)]
    pub passthrough_reason: Option<String>,
    #[serde(default)]
    pub matched_rule_id: Option<String>,
    #[serde(default)]
    pub matched_rule_action: Option<String>,
    #[serde(default)]
    pub source: Option<String>,
    #[serde(default)]
    pub parent_flow_id: Option<u64>,
    #[serde(default)]
    pub stream_kind: Option<String>,
    #[serde(default)]
    pub stream_frame_count: u32,
    #[serde(default)]
    pub client_pid: Option<u32>,
    #[serde(default)]
    pub client_app_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct BodySliceInfo {
    pub total_wire_bytes: u64,
    pub captured_bytes: usize,
    pub truncated: bool,
    pub content_encoding: Option<String>,
    pub preview_utf8: Option<String>,
    pub is_binary: bool,
    #[serde(default)]
    pub decoded_bytes: Option<usize>,
    #[serde(default)]
    pub decode_error: Option<String>,
    #[serde(default)]
    pub hex_preview: Option<String>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct FlowTiming {
    pub dns_connect_ms: Option<u64>,
    pub ttfb_ms: Option<u64>,
    pub transfer_ms: Option<u64>,
    pub total_ms: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct FlowDetail {
    pub summary: FlowRowSummary,
    pub request_headers: Vec<(String, String)>,
    pub response_headers: Vec<(String, String)>,
    #[serde(default)]
    pub request_trailers: Vec<(String, String)>,
    #[serde(default)]
    pub response_trailers: Vec<(String, String)>,
    pub request_body: BodySliceInfo,
    pub response_body: BodySliceInfo,
    pub timing: FlowTiming,
    #[serde(default)]
    pub effective_upstream_url: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RuntimeDiscovery {
    pub pid: u32,
    pub version: String,
    pub proxy_ipv4: String,
    pub proxy_ipv6: Option<String>,
    pub control_addr: String,
    pub auth_token: String,
    pub started_at_ms: u64,
}
