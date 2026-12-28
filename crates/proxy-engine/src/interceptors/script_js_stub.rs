use std::sync::Arc;

use proxy_domain::{ScriptConsoleEntry, ScriptTestRequest, ScriptTestResponse};
use serde::{Deserialize, Serialize};

pub const MAX_SCRIPT_BODY_BYTES: usize = 4 * 1024 * 1024;
pub const SCRIPT_TIMEOUT_MS: u64 = 500;

#[derive(Debug, Default)]
pub struct ScriptLogRing;

impl ScriptLogRing {
    pub fn push(
        &self,
        _flow_id: Option<u64>,
        _rule_id: Option<String>,
        _level: &str,
        _message: &str,
    ) {
    }

    pub fn push_entries(&self, _entries: &[ScriptConsoleEntry]) {}

    #[must_use]
    pub fn snapshot(&self) -> Vec<ScriptConsoleEntry> {
        Vec::new()
    }

    pub fn clear(&self) {}
}

#[derive(Debug, Default)]
pub struct ScriptSharedState;

impl ScriptSharedState {
    #[must_use]
    pub fn get(&self, _key: &str) -> Option<String> {
        None
    }

    pub fn set(&self, _key: &str, _value: &str) -> bool {
        false
    }

    pub fn delete(&self, _key: &str) -> bool {
        false
    }

    pub fn clear(&self) {}
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScriptRequestInput {
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScriptResponseInput {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScriptShortCircuitResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: String,
}

#[derive(Debug, Clone)]
pub struct ScriptRequestOutcome {
    pub ran_callback: bool,
    pub mutated: bool,
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub headers_mutated: bool,
    pub body: String,
    pub body_mutated: bool,
    pub short_circuit: Option<ScriptShortCircuitResponse>,
    pub logs: Vec<ScriptConsoleEntry>,
    pub error: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ScriptResponseOutcome {
    pub ran_callback: bool,
    pub mutated: bool,
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub headers_mutated: bool,
    pub body: String,
    pub body_mutated: bool,
    pub logs: Vec<ScriptConsoleEntry>,
    pub error: Option<String>,
}

/// No-op stub `ScriptEngine` compiled when the `scripting` Cargo feature is disabled
/// (excludes `boa_engine` from the slim native macOS FFI binary).
#[derive(Debug)]
pub struct ScriptEngine {
    pub logs: Arc<ScriptLogRing>,
    pub shared_state: Arc<ScriptSharedState>,
}

impl Default for ScriptEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl ScriptEngine {
    #[must_use]
    pub fn new() -> Self {
        Self {
            logs: Arc::new(ScriptLogRing),
            shared_state: Arc::new(ScriptSharedState),
        }
    }

    pub async fn run_on_request(
        &self,
        _code: String,
        _flow_id: Option<u64>,
        _rule_id: Option<String>,
        input: ScriptRequestInput,
    ) -> ScriptRequestOutcome {
        ScriptRequestOutcome {
            ran_callback: false,
            mutated: false,
            method: input.method,
            url: input.url,
            headers: input.headers,
            headers_mutated: false,
            body: input.body,
            body_mutated: false,
            short_circuit: None,
            logs: Vec::new(),
            error: None,
        }
    }

    pub async fn run_on_response(
        &self,
        _code: String,
        _flow_id: Option<u64>,
        _rule_id: Option<String>,
        _req_input: ScriptRequestInput,
        res_input: ScriptResponseInput,
    ) -> ScriptResponseOutcome {
        ScriptResponseOutcome {
            ran_callback: false,
            mutated: false,
            status: res_input.status,
            headers: res_input.headers,
            headers_mutated: false,
            body: res_input.body,
            body_mutated: false,
            logs: Vec::new(),
            error: None,
        }
    }

    pub async fn test_script(&self, _req: ScriptTestRequest) -> ScriptTestResponse {
        ScriptTestResponse {
            ok: false,
            error: Some("JS scripting disabled in slim native build".to_string()),
            duration_ms: 0,
            short_circuited_response: false,
            method: String::new(),
            url: String::new(),
            request_headers: Vec::new(),
            request_body: None,
            status_code: None,
            response_headers: Vec::new(),
            response_body: None,
            logs: Vec::new(),
        }
    }
}
