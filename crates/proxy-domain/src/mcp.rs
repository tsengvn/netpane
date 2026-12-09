fn default_wait_15000() -> u64 {
    15_000
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct McpServerStatus {
    pub control_mcp_url: String,
    pub runtime_file_path: String,
    pub cli_binary_hint: String,
    pub total_mcp_requests: u64,
    pub last_client_name: Option<String>,
    pub last_request_unix_ms: Option<u64>,
    pub active_mcp_mock_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct WaitForFlowRequest {
    #[serde(default)]
    pub host_glob: Option<String>,
    #[serde(default)]
    pub path_glob: Option<String>,
    #[serde(default)]
    pub method: Option<String>,
    #[serde(default)]
    pub status_group: Option<crate::StatusGroup>,
    #[serde(default)]
    pub since_flow_id: Option<u64>,
    #[serde(default = "default_wait_15000")]
    pub timeout_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SimulatorStatus {
    pub ios_simctl_available: bool,
    pub booted_ios_simulators: Vec<String>,
    pub android_adb_available: bool,
    pub connected_android_devices: Vec<String>,
}
