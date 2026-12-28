pub mod breakpoints;
pub mod cert;
pub mod codegen;
pub mod compose;
pub mod diff;
pub mod filter;
pub mod flow;
pub mod matcher;
pub mod mcp;
pub mod mobile_env;
pub mod rules;
pub mod scripting;
pub mod sni;
pub mod stream_frames;
pub mod sysproxy;
pub mod throttle;

pub use breakpoints::{
    BreakpointMatchResult, BreakpointPhase, BreakpointResolution, BreakpointTimeoutBehavior,
    BreakpointsSnapshot, PausedBreakpointItem, ResumeAllBreakpointsRequest,
    UpdateBreakpointSettingsRequest, evaluate_breakpoint_rules,
    evaluate_presorted_breakpoint_rules,
};
pub use cert::CaCertStatus;
pub use codegen::{
    CodegenTarget, generate_request_code, is_valid_http_method_token, to_curl, to_curl_posix,
};
pub use compose::{
    ComposeCookiePair, ComposeKeyValue, ComposeRequestSpec, ComposeResponseResult, SetCookieEntry,
    build_effective_compose_headers, parse_cookie_header, parse_set_cookie_headers,
    sync_url_query_params,
};
pub use diff::{
    DiffBodyLine, DiffChangeKind, DiffFieldEntry, DiffLineKind, FlowDiffReport, FlowDiffSide,
    compute_flow_diff,
};
pub use filter::{
    CompiledSearch, ContentCategory, FlowFilterQuery, FlowQueryResponse, StatusGroup,
    classify_content_category, compile_search_regex, contains_ignore_ascii_case, extract_client_ip,
    format_flow_display_url, matches_client_ip, matches_flow_host_glob, matches_flow_summary,
    matches_flow_summary_text, matches_status_group,
};
pub use flow::{
    BodySliceInfo, FlowDetail, FlowKind, FlowRowSummary, FlowState, FlowTiming, RuntimeDiscovery,
};
pub use matcher::{matches_host_glob, matches_request, matches_url};
pub use mcp::{McpServerStatus, SimulatorStatus, WaitForFlowRequest};
pub use mobile_env::{
    DEFAULT_NO_PROXY, MOBILE_PORTAL_URL, MobilePortalStatus, TerminalEnvBundle,
    build_terminal_env_bundle, generate_qr_svg, windows_path_to_wsl,
};
pub use rules::{
    BUILTIN_SSL_BYPASS_HOSTS, BlockMode, MAX_MAP_RESPONSE_BODY_BYTES, RuleAction, RuleEntry,
    RuleSource, RulesSnapshot, ScriptRuleMatch, SslDecision, TrafficDecision,
    decode_map_local_subpath_segments, evaluate_presorted_script_rules,
    evaluate_presorted_throttle_rules, evaluate_presorted_traffic_rules,
    evaluate_presorted_traffic_rules_with_options, evaluate_ssl_connect,
    evaluate_ssl_connect_with_map_flag, evaluate_traffic_rules, rule_matches_connect_host,
    validate_map_local_subpath, validate_rule_action,
};
pub use scripting::{ScriptConsoleEntry, ScriptTestRequest, ScriptTestResponse};
pub use sni::{client_hello_offers_h2, extract_tls_client_hello_sni};
pub use stream_frames::{
    MAX_FRAME_PREVIEW_BYTES, MAX_SSE_META_BYTES, MAX_WS_MESSAGE_ACCUM_BYTES, SseStreamDecoder,
    StreamDirection, StreamFrameKind, StreamFrameRecord, StreamFramesResponse, WsStreamDecoder,
};
pub use sysproxy::{SystemProxyStatus, UpstreamProxyConfig, UpstreamScheme};
pub use throttle::{
    MAX_THROTTLE_JITTER_MS, MAX_THROTTLE_LATENCY_MS, NetworkPresetId, ThrottleProfile,
    normalize_throttle_profile, preset_profile, validate_throttle_profile,
};

pub type FlowId = u64;

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RequestSnapshot {
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body_utf8: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct MatchSpec {
    pub host_glob: Option<String>,
    pub path_glob: Option<String>,
    pub method: Option<String>,
}

impl MatchSpec {
    #[must_use]
    pub fn matches_request(&self, method: &str, url: &str) -> bool {
        matches_request(self, method, url)
    }

    #[must_use]
    pub fn matches_url(&self, url: &str) -> bool {
        matches_url(self, url)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct EngineInfo {
    pub name: String,
    pub version: String,
    pub os: String,
    pub arch: String,
    pub default_port: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InterceptAction {
    Continue,
    Drop,
}

pub trait Interceptor: Send + Sync {
    fn name(&self) -> &str;
    fn on_request(&self, req: &mut RequestSnapshot) -> InterceptAction;
}

pub trait FlowSink: Send + Sync {
    fn record_request(&self, id: FlowId, req: &RequestSnapshot);
}
