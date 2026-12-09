#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ScriptConsoleEntry {
    pub timestamp_unix_ms: u64,
    pub flow_id: Option<u64>,
    pub rule_id: Option<String>,
    pub level: String, // "log" | "warn" | "error"
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ScriptTestRequest {
    pub code: String,
    pub phase: String, // "request" | "response"
    pub method: String,
    pub url: String,
    #[serde(default)]
    pub request_headers: Vec<(String, String)>,
    #[serde(default)]
    pub request_body: Option<String>,
    #[serde(default)]
    pub status_code: Option<u16>,
    #[serde(default)]
    pub response_headers: Vec<(String, String)>,
    #[serde(default)]
    pub response_body: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ScriptTestResponse {
    pub ok: bool,
    pub error: Option<String>,
    pub duration_ms: u64,
    pub short_circuited_response: bool,
    pub method: String,
    pub url: String,
    pub request_headers: Vec<(String, String)>,
    pub request_body: Option<String>,
    pub status_code: Option<u16>,
    pub response_headers: Vec<(String, String)>,
    pub response_body: Option<String>,
    pub logs: Vec<ScriptConsoleEntry>,
}
