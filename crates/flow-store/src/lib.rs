pub mod arena;
pub mod decode;
pub mod har;

pub use har::{
    MAX_CAPTURED_BODY_BYTES, MAX_HAR_IMPORT_JSON_BYTES, MAX_HAR_WS_FRAME_PREVIEW_BYTES,
    MAX_SESSION_DECOMPRESSED_BYTES, NETPANE_SESSION_FORMAT, SessionBundle, export_har_document,
    export_har_json, export_har_value, export_session_bytes, export_session_bytes_from_document,
    import_har_document, import_har_json, import_session_bytes,
};

use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{PoisonError, RwLock};

use arena::{ArenaSpan, BlobArena};
pub use decode::{
    DEFAULT_MAX_DECODED_BYTES, HEX_PREVIEW_MAX_BYTES, decode_body_bytes, format_hex_preview,
    is_uncompressed_encoding,
};
use proxy_domain::{
    BodySliceInfo, CompiledSearch, FlowDetail, FlowFilterQuery, FlowId, FlowKind,
    FlowQueryResponse, FlowRowSummary, FlowSink, FlowState, FlowTiming, RequestSnapshot,
    StreamFrameRecord, StreamFramesResponse, classify_content_category, matches_client_ip,
    matches_flow_host_glob, matches_flow_summary_text,
};

pub const DEFAULT_MAX_FLOWS: usize = 100_000;
pub const DEFAULT_MAX_BODY_CAPTURE_BYTES: usize = 16 * 1024 * 1024;
pub const DEFAULT_PREVIEW_MAX_BYTES: usize = 256 * 1024;
pub const MAX_FRAMES_PER_FLOW: usize = 10_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodyPart {
    Request,
    Response,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoreConfig {
    pub max_flows: usize,
    pub max_body_capture_bytes: usize,
    pub preview_max_bytes: usize,
    pub arena_dir: Option<PathBuf>,
}

impl Default for StoreConfig {
    fn default() -> Self {
        Self {
            max_flows: DEFAULT_MAX_FLOWS,
            max_body_capture_bytes: DEFAULT_MAX_BODY_CAPTURE_BYTES,
            preview_max_bytes: DEFAULT_PREVIEW_MAX_BYTES,
            arena_dir: None,
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum FlowStoreError {
    #[error("flow not found: {0}")]
    NotFound(FlowId),
    #[error("body decode error: {0}")]
    Decode(String),
    #[error("arena I/O error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone)]
pub struct NewFlowInput {
    pub kind: FlowKind,
    pub method: String,
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub path: String,
    pub client_addr: String,
    pub started_at_ms: u64,
    pub request_headers: Vec<(String, String)>,
    pub request_content_encoding: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlowListPage {
    pub flows: Vec<FlowRowSummary>,
    pub next_seq: u64,
    pub next_since_id: u64,
    pub total: usize,
}

#[derive(Debug, Default)]
struct HostInterner {
    to_id: HashMap<String, u32>,
    strings: Vec<String>,
}

impl HostInterner {
    fn intern(&mut self, host: &str) -> u32 {
        if let Some(&id) = self.to_id.get(host) {
            return id;
        }
        let id = u32::try_from(self.strings.len()).unwrap_or(u32::MAX);
        self.strings.push(host.to_string());
        self.to_id.insert(host.to_string(), id);
        id
    }

    fn resolve(&self, id: u32) -> &str {
        self.strings.get(id as usize).map_or("", String::as_str)
    }

    fn clear(&mut self) {
        self.to_id.clear();
        self.strings.clear();
    }
}

#[derive(Debug, Clone, Default)]
struct BodyRecord {
    spans: Vec<ArenaSpan>,
    captured_bytes: usize,
    truncated: bool,
    content_encoding: Option<String>,
}

impl BodyRecord {
    fn push_span(&mut self, span: ArenaSpan) {
        if span.len == 0 {
            return;
        }
        if let Some(last) = self.spans.last_mut()
            && last.offset.saturating_add(u64::from(last.len)) == span.offset
            && let Some(merged_len) = last.len.checked_add(span.len)
        {
            last.len = merged_len;
            return;
        }
        self.spans.push(span);
    }
}

#[derive(Debug, Clone, Default)]
struct FlowExtraDetail {
    request_headers: Vec<(String, String)>,
    response_headers: Vec<(String, String)>,
    request_trailers: Vec<(String, String)>,
    response_trailers: Vec<(String, String)>,
    timing: FlowTiming,
    effective_upstream_url: Option<String>,
    legacy_snapshot: Option<RequestSnapshot>,
}

#[derive(Debug, Clone, Default)]
struct FlowFrameRing {
    next_seq: u32,
    total_frames: u32,
    frames: VecDeque<StreamFrameRecord>,
}

#[derive(Debug)]
struct ColumnarFlows {
    base_id: FlowId,
    next_id: FlowId,
    current_seq: u64,
    seq_log_base: u64,
    seq_log: VecDeque<(u64, FlowId)>,
    max_flows: usize,
    hosts: HostInterner,

    ids: VecDeque<FlowId>,
    updated_seqs: VecDeque<u64>,
    kinds: VecDeque<FlowKind>,
    states: VecDeque<FlowState>,
    methods: VecDeque<String>,
    schemes: VecDeque<String>,
    host_ids: VecDeque<u32>,
    ports: VecDeque<u16>,
    paths: VecDeque<String>,
    client_addrs: VecDeque<String>,
    status_codes: VecDeque<Option<u16>>,
    content_types: VecDeque<Option<String>>,
    started_at_ms: VecDeque<u64>,
    durations_ms: VecDeque<Option<u64>>,
    req_body_bytes: VecDeque<u64>,
    res_body_bytes: VecDeque<u64>,
    snis: VecDeque<Option<String>>,
    errors: VecDeque<Option<String>>,
    http_versions: VecDeque<Option<String>>,
    mitm_decrypted: VecDeque<bool>,
    passthrough_reasons: VecDeque<Option<String>>,
    matched_rule_ids: VecDeque<Option<String>>,
    matched_rule_actions: VecDeque<Option<String>>,
    sources: VecDeque<Option<String>>,
    parent_flow_ids: VecDeque<Option<u64>>,
    stream_kinds: VecDeque<Option<String>>,
    stream_frame_counts: VecDeque<u32>,
    client_pids: VecDeque<Option<u32>>,
    client_app_ids: VecDeque<Option<String>>,
    req_spans: VecDeque<BodyRecord>,
    res_spans: VecDeque<BodyRecord>,
    details: VecDeque<FlowExtraDetail>,
    frames_by_flow: HashMap<FlowId, FlowFrameRing>,
}

impl ColumnarFlows {
    fn new(max_flows: usize) -> Self {
        let cap = max_flows.min(1024);
        Self {
            base_id: 1,
            next_id: 1,
            current_seq: 0,
            seq_log_base: 0,
            seq_log: VecDeque::with_capacity(cap.saturating_mul(2)),
            max_flows: max_flows.max(1),
            hosts: HostInterner::default(),
            ids: VecDeque::with_capacity(cap),
            updated_seqs: VecDeque::with_capacity(cap),
            kinds: VecDeque::with_capacity(cap),
            states: VecDeque::with_capacity(cap),
            methods: VecDeque::with_capacity(cap),
            schemes: VecDeque::with_capacity(cap),
            host_ids: VecDeque::with_capacity(cap),
            ports: VecDeque::with_capacity(cap),
            paths: VecDeque::with_capacity(cap),
            client_addrs: VecDeque::with_capacity(cap),
            status_codes: VecDeque::with_capacity(cap),
            content_types: VecDeque::with_capacity(cap),
            started_at_ms: VecDeque::with_capacity(cap),
            durations_ms: VecDeque::with_capacity(cap),
            req_body_bytes: VecDeque::with_capacity(cap),
            res_body_bytes: VecDeque::with_capacity(cap),
            snis: VecDeque::with_capacity(cap),
            errors: VecDeque::with_capacity(cap),
            http_versions: VecDeque::with_capacity(cap),
            mitm_decrypted: VecDeque::with_capacity(cap),
            passthrough_reasons: VecDeque::with_capacity(cap),
            matched_rule_ids: VecDeque::with_capacity(cap),
            matched_rule_actions: VecDeque::with_capacity(cap),
            sources: VecDeque::with_capacity(cap),
            parent_flow_ids: VecDeque::with_capacity(cap),
            stream_kinds: VecDeque::with_capacity(cap),
            stream_frame_counts: VecDeque::with_capacity(cap),
            client_pids: VecDeque::with_capacity(cap),
            client_app_ids: VecDeque::with_capacity(cap),
            req_spans: VecDeque::with_capacity(cap),
            res_spans: VecDeque::with_capacity(cap),
            details: VecDeque::with_capacity(cap),
            frames_by_flow: HashMap::new(),
        }
    }

    fn index_of(&self, id: FlowId) -> Option<usize> {
        if id >= self.base_id {
            let offset = usize::try_from(id - self.base_id).ok()?;
            if self.ids.get(offset).copied() == Some(id) {
                return Some(offset);
            }
        }
        // Fallback for non-sequential legacy FlowSink inserts
        self.ids.iter().position(|&existing| existing == id)
    }

    fn bump_seq(&mut self) -> u64 {
        self.current_seq = self.current_seq.saturating_add(1);
        self.current_seq
    }

    fn bump_seq_for(&mut self, id: FlowId) -> u64 {
        let seq = self.bump_seq();
        let max_log = self.max_flows.saturating_mul(2).max(256);
        while self.seq_log.len() >= max_log {
            if let Some((evicted_seq, _)) = self.seq_log.pop_front() {
                self.seq_log_base = self.seq_log_base.max(evicted_seq);
            }
        }
        self.seq_log.push_back((seq, id));
        seq
    }

    fn touch_at(&mut self, idx: usize) -> u64 {
        if let Some(&id) = self.ids.get(idx) {
            let seq = self.bump_seq_for(id);
            if let Some(slot) = self.updated_seqs.get_mut(idx) {
                *slot = seq;
            }
            seq
        } else {
            self.bump_seq()
        }
    }

    fn evict_if_full(&mut self) {
        while self.ids.len() >= self.max_flows {
            if let Some(evicted_id) = self.ids.pop_front() {
                self.frames_by_flow.remove(&evicted_id);
            }
            self.updated_seqs.pop_front();
            self.kinds.pop_front();
            self.states.pop_front();
            self.methods.pop_front();
            self.schemes.pop_front();
            self.host_ids.pop_front();
            self.ports.pop_front();
            self.paths.pop_front();
            self.client_addrs.pop_front();
            self.status_codes.pop_front();
            self.content_types.pop_front();
            self.started_at_ms.pop_front();
            self.durations_ms.pop_front();
            self.req_body_bytes.pop_front();
            self.res_body_bytes.pop_front();
            self.snis.pop_front();
            self.errors.pop_front();
            self.http_versions.pop_front();
            self.mitm_decrypted.pop_front();
            self.passthrough_reasons.pop_front();
            self.matched_rule_ids.pop_front();
            self.matched_rule_actions.pop_front();
            self.sources.pop_front();
            self.parent_flow_ids.pop_front();
            self.stream_kinds.pop_front();
            self.stream_frame_counts.pop_front();
            self.client_pids.pop_front();
            self.client_app_ids.pop_front();
            self.req_spans.pop_front();
            self.res_spans.pop_front();
            self.details.pop_front();
            if let Some(&first_id) = self.ids.front() {
                self.base_id = first_id;
            } else {
                self.base_id = self.next_id;
            }
        }
    }

    fn summary_at(&self, idx: usize) -> Option<FlowRowSummary> {
        Some(FlowRowSummary {
            id: *self.ids.get(idx)?,
            kind: *self.kinds.get(idx)?,
            state: *self.states.get(idx)?,
            method: self.methods.get(idx)?.clone(),
            scheme: self.schemes.get(idx)?.clone(),
            host: self.hosts.resolve(*self.host_ids.get(idx)?).to_string(),
            port: *self.ports.get(idx)?,
            path: self.paths.get(idx)?.clone(),
            client_addr: self.client_addrs.get(idx)?.clone(),
            status_code: *self.status_codes.get(idx)?,
            content_type: self.content_types.get(idx)?.clone(),
            req_body_bytes: *self.req_body_bytes.get(idx)?,
            res_body_bytes: *self.res_body_bytes.get(idx)?,
            started_at_ms: *self.started_at_ms.get(idx)?,
            duration_ms: *self.durations_ms.get(idx)?,
            sni: self.snis.get(idx)?.clone(),
            error: self.errors.get(idx)?.clone(),
            http_version: self.http_versions.get(idx)?.clone(),
            mitm_decrypted: *self.mitm_decrypted.get(idx)?,
            passthrough_reason: self.passthrough_reasons.get(idx)?.clone(),
            matched_rule_id: self.matched_rule_ids.get(idx)?.clone(),
            matched_rule_action: self.matched_rule_actions.get(idx)?.clone(),
            source: self.sources.get(idx)?.clone(),
            parent_flow_id: *self.parent_flow_ids.get(idx)?,
            stream_kind: self.stream_kinds.get(idx)?.clone(),
            stream_frame_count: *self.stream_frame_counts.get(idx)?,
            client_pid: *self.client_pids.get(idx)?,
            client_app_id: self.client_app_ids.get(idx)?.clone(),
        })
    }

    fn clear(&mut self) {
        self.ids.clear();
        self.updated_seqs.clear();
        self.kinds.clear();
        self.states.clear();
        self.methods.clear();
        self.schemes.clear();
        self.host_ids.clear();
        self.ports.clear();
        self.paths.clear();
        self.client_addrs.clear();
        self.status_codes.clear();
        self.content_types.clear();
        self.started_at_ms.clear();
        self.durations_ms.clear();
        self.req_body_bytes.clear();
        self.res_body_bytes.clear();
        self.snis.clear();
        self.errors.clear();
        self.http_versions.clear();
        self.mitm_decrypted.clear();
        self.passthrough_reasons.clear();
        self.matched_rule_ids.clear();
        self.matched_rule_actions.clear();
        self.sources.clear();
        self.parent_flow_ids.clear();
        self.stream_kinds.clear();
        self.stream_frame_counts.clear();
        self.client_pids.clear();
        self.client_app_ids.clear();
        self.req_spans.clear();
        self.res_spans.clear();
        self.details.clear();
        self.frames_by_flow.clear();
        self.hosts.clear();
        self.seq_log.clear();
        self.base_id = self.next_id;
        let seq = self.bump_seq();
        self.seq_log_base = seq;
    }
}

/// Lightweight flow metadata + headers returned without reading or decompressing body blobs.
#[derive(Debug, Clone)]
pub struct FlowSummaryAndHeaders {
    pub summary: FlowRowSummary,
    pub request_headers: Vec<(String, String)>,
    pub response_headers: Vec<(String, String)>,
}

/// Struct-of-Arrays (SoA) columnar flow store backed by a single append-only blob arena file.
#[derive(Debug)]
pub struct FlowStore {
    config: StoreConfig,
    inner: RwLock<ColumnarFlows>,
    arena: BlobArena,
}

impl Default for FlowStore {
    fn default() -> Self {
        Self::new()
    }
}

impl FlowStore {
    #[must_use]
    pub fn new() -> Self {
        let config = StoreConfig::default();
        let arena = BlobArena::open_temp_or_memory();
        Self {
            inner: RwLock::new(ColumnarFlows::new(config.max_flows)),
            config,
            arena,
        }
    }

    pub fn with_config(config: StoreConfig) -> Result<Self, FlowStoreError> {
        let arena = match &config.arena_dir {
            Some(dir) => BlobArena::open_in_dir(dir)?,
            None => BlobArena::open_temp()?,
        };
        Ok(Self {
            inner: RwLock::new(ColumnarFlows::new(config.max_flows)),
            config,
            arena,
        })
    }

    #[must_use]
    pub fn arena_path(&self) -> Option<&Path> {
        self.arena.path()
    }

    #[must_use]
    pub fn config(&self) -> &StoreConfig {
        &self.config
    }

    /// Create a new flow with an auto-assigned monotonic 1-based `FlowId`.
    pub fn create_flow(&self, input: NewFlowInput) -> FlowId {
        let mut guard = self.inner.write().unwrap_or_else(PoisonError::into_inner);
        guard.evict_if_full();

        let id = guard.next_id;
        guard.next_id = guard.next_id.saturating_add(1);
        if guard.ids.is_empty() {
            guard.base_id = id;
        }
        let seq = guard.bump_seq_for(id);
        let host_id = guard.hosts.intern(&input.host);

        guard.ids.push_back(id);
        guard.updated_seqs.push_back(seq);
        guard.kinds.push_back(input.kind);
        guard.states.push_back(FlowState::Pending);
        guard.methods.push_back(input.method);
        guard.schemes.push_back(input.scheme);
        guard.host_ids.push_back(host_id);
        guard.ports.push_back(input.port);
        guard.paths.push_back(input.path);
        guard.client_addrs.push_back(input.client_addr);
        guard.status_codes.push_back(None);
        guard.content_types.push_back(None);
        guard.started_at_ms.push_back(input.started_at_ms);
        guard.durations_ms.push_back(None);
        guard.req_body_bytes.push_back(0);
        guard.res_body_bytes.push_back(0);
        guard.snis.push_back(None);
        guard.errors.push_back(None);
        guard.http_versions.push_back(None);
        guard.mitm_decrypted.push_back(false);
        guard.passthrough_reasons.push_back(None);
        guard.matched_rule_ids.push_back(None);
        guard.matched_rule_actions.push_back(None);
        guard.sources.push_back(None);
        guard.parent_flow_ids.push_back(None);
        guard.stream_kinds.push_back(None);
        guard.stream_frame_counts.push_back(0);
        guard.client_pids.push_back(None);
        guard.client_app_ids.push_back(None);
        guard.req_spans.push_back(BodyRecord {
            content_encoding: input.request_content_encoding,
            ..BodyRecord::default()
        });
        guard.res_spans.push_back(BodyRecord::default());
        guard.details.push_back(FlowExtraDetail {
            request_headers: input.request_headers,
            ..FlowExtraDetail::default()
        });

        id
    }

    /// Record upstream response status, headers, content-type, encoding, and initial timing.
    #[allow(clippy::too_many_arguments)]
    pub fn set_response_head(
        &self,
        id: FlowId,
        status_code: u16,
        response_headers: Vec<(String, String)>,
        content_type: Option<String>,
        content_encoding: Option<String>,
        dns_connect_ms: Option<u64>,
        ttfb_ms: Option<u64>,
    ) -> bool {
        let mut guard = self.inner.write().unwrap_or_else(PoisonError::into_inner);
        let Some(idx) = guard.index_of(id) else {
            return false;
        };
        let _ = guard.touch_at(idx);
        if let Some(slot) = guard.status_codes.get_mut(idx) {
            *slot = Some(status_code);
        }
        if let Some(slot) = guard.content_types.get_mut(idx) {
            *slot = content_type;
        }
        if let Some(slot) = guard.res_spans.get_mut(idx) {
            slot.content_encoding = content_encoding;
        }
        if let Some(detail) = guard.details.get_mut(idx) {
            detail.response_headers = response_headers;
            if dns_connect_ms.is_some() {
                detail.timing.dns_connect_ms = dns_connect_ms;
            }
            if ttfb_ms.is_some() {
                detail.timing.ttfb_ms = ttfb_ms;
            }
        }
        true
    }

    /// Record extracted TLS ClientHello SNI (updating display host for blind CONNECT tunnels only,
    /// while preserving the inner HTTP `Host` / `:authority` on decrypted HTTP flows).
    pub fn set_sni(&self, id: FlowId, sni: String) -> bool {
        let mut guard = self.inner.write().unwrap_or_else(PoisonError::into_inner);
        let Some(idx) = guard.index_of(id) else {
            return false;
        };
        let _ = guard.touch_at(idx);
        if guard.kinds.get(idx).copied() == Some(FlowKind::ConnectTunnel) {
            let host_id = guard.hosts.intern(&sni);
            if let Some(slot) = guard.host_ids.get_mut(idx) {
                *slot = host_id;
            }
        }
        if let Some(slot) = guard.snis.get_mut(idx) {
            *slot = Some(sni);
        }
        true
    }

    /// Record protocol version, MITM decryption status, and/or passthrough reason for a flow.
    pub fn set_flow_tls_meta(
        &self,
        id: FlowId,
        http_version: Option<String>,
        mitm_decrypted: bool,
        passthrough_reason: Option<String>,
    ) -> bool {
        let mut guard = self.inner.write().unwrap_or_else(PoisonError::into_inner);
        let Some(idx) = guard.index_of(id) else {
            return false;
        };
        let _ = guard.touch_at(idx);
        if let Some(slot) = guard.http_versions.get_mut(idx) {
            *slot = http_version;
        }
        if let Some(slot) = guard.mitm_decrypted.get_mut(idx) {
            *slot = mitm_decrypted;
        }
        if let Some(slot) = guard.passthrough_reasons.get_mut(idx) {
            *slot = passthrough_reason;
        }
        true
    }

    /// Update only the `passthrough_reason` metadata on a flow.
    pub fn set_passthrough_reason(&self, id: FlowId, reason: String) -> bool {
        let mut guard = self.inner.write().unwrap_or_else(PoisonError::into_inner);
        let Some(idx) = guard.index_of(id) else {
            return false;
        };
        let _ = guard.touch_at(idx);
        if let Some(slot) = guard.passthrough_reasons.get_mut(idx) {
            *slot = Some(reason);
        }
        true
    }

    /// Record the matched traffic rule ID, action label, and optional effective upstream URL.
    pub fn set_flow_rule_match(
        &self,
        id: FlowId,
        matched_rule_id: Option<String>,
        matched_rule_action: Option<String>,
        effective_upstream_url: Option<String>,
    ) -> bool {
        let mut guard = self.inner.write().unwrap_or_else(PoisonError::into_inner);
        let Some(idx) = guard.index_of(id) else {
            return false;
        };
        let _ = guard.touch_at(idx);
        if let Some(slot) = guard.matched_rule_ids.get_mut(idx) {
            *slot = matched_rule_id;
        }
        if let Some(slot) = guard.matched_rule_actions.get_mut(idx) {
            *slot = matched_rule_action;
        }
        if let Some(detail) = guard.details.get_mut(idx) {
            detail.effective_upstream_url = effective_upstream_url;
        }
        true
    }

    /// Record optional origin `source` (e.g. `"composer"` or `"mcp"`) and `parent_flow_id`
    /// for composed or replayed flows.
    pub fn set_flow_source(
        &self,
        id: FlowId,
        source: Option<String>,
        parent_flow_id: Option<u64>,
    ) -> bool {
        let mut guard = self.inner.write().unwrap_or_else(PoisonError::into_inner);
        let Some(idx) = guard.index_of(id) else {
            return false;
        };
        let _ = guard.touch_at(idx);
        if let Some(slot) = guard.sources.get_mut(idx) {
            *slot = source;
        }
        if let Some(slot) = guard.parent_flow_ids.get_mut(idx) {
            *slot = parent_flow_id;
        }
        true
    }

    /// Tag a flow as a streaming WebSocket (`"websocket"`) or SSE (`"sse"`) flow, bumping
    /// `updated_seq` and returning the refreshed `FlowRowSummary`.
    pub fn set_stream_kind(
        &self,
        id: FlowId,
        stream_kind: impl Into<String>,
    ) -> Option<FlowRowSummary> {
        let mut guard = self.inner.write().unwrap_or_else(PoisonError::into_inner);
        let idx = guard.index_of(id)?;
        let _ = guard.touch_at(idx);
        if let Some(slot) = guard.stream_kinds.get_mut(idx) {
            *slot = Some(stream_kind.into());
        }
        guard.summary_at(idx)
    }

    /// Append decoded WebSocket or SSE stream frames to a flow's bounded frame ring (up to
    /// `MAX_FRAMES_PER_FLOW`), assigning authoritative 1-based monotonic `seq` numbers and updating
    /// `stream_frame_count` and `updated_seq`. Returns `true` if the flow existed and was updated.
    pub fn append_stream_frames(&self, id: FlowId, frames: Vec<StreamFrameRecord>) -> bool {
        self.append_stream_frames_with_bytes(id, frames, 0, 0)
    }

    /// Atomically append decoded stream frames and increment live bidirectional byte totals on a
    /// streaming flow, bumping `updated_seq` without cloning `FlowRowSummary` under the write lock.
    /// Returns `true` if the flow existed and was updated.
    pub fn append_stream_frames_with_bytes(
        &self,
        id: FlowId,
        frames: Vec<StreamFrameRecord>,
        req_bytes_delta: u64,
        res_bytes_delta: u64,
    ) -> bool {
        if frames.is_empty() && req_bytes_delta == 0 && res_bytes_delta == 0 {
            return false;
        }
        let mut guard = self.inner.write().unwrap_or_else(PoisonError::into_inner);
        let Some(idx) = guard.index_of(id) else {
            return false;
        };
        let _ = guard.touch_at(idx);
        if req_bytes_delta > 0
            && let Some(slot) = guard.req_body_bytes.get_mut(idx)
        {
            *slot = slot.saturating_add(req_bytes_delta);
        }
        if res_bytes_delta > 0
            && let Some(slot) = guard.res_body_bytes.get_mut(idx)
        {
            *slot = slot.saturating_add(res_bytes_delta);
        }
        if !frames.is_empty() {
            let ring = guard.frames_by_flow.entry(id).or_default();
            for mut frame in frames {
                ring.next_seq = ring.next_seq.saturating_add(1);
                frame.seq = ring.next_seq;
                ring.total_frames = ring.total_frames.saturating_add(1);
                if ring.frames.len() >= MAX_FRAMES_PER_FLOW {
                    ring.frames.pop_front();
                }
                ring.frames.push_back(frame);
            }
            let total_frames = ring.total_frames;
            if let Some(slot) = guard.stream_frame_counts.get_mut(idx) {
                *slot = total_frames;
            }
        }
        true
    }

    /// Attach the client process ID (`AppRadar` attribution) to an existing flow.
    pub fn set_flow_client_pid(&self, id: FlowId, client_pid: Option<u32>) -> bool {
        let mut guard = self.inner.write().unwrap_or_else(PoisonError::into_inner);
        let Some(idx) = guard.index_of(id) else {
            return false;
        };
        if let Some(slot) = guard.client_pids.get_mut(idx) {
            *slot = client_pid;
            let seq = guard.bump_seq_for(id);
            if let Some(seq_slot) = guard.updated_seqs.get_mut(idx) {
                *seq_slot = seq;
            }
            return true;
        }
        false
    }

    /// Attach the client app signing identifier (`NETransparentProxyProvider` attribution) to an existing flow.
    pub fn set_flow_client_app(&self, id: FlowId, client_app_id: Option<String>) -> bool {
        let mut guard = self.inner.write().unwrap_or_else(PoisonError::into_inner);
        let Some(idx) = guard.index_of(id) else {
            return false;
        };
        if let Some(slot) = guard.client_app_ids.get_mut(idx) {
            *slot = client_app_id;
            let seq = guard.bump_seq_for(id);
            if let Some(seq_slot) = guard.updated_seqs.get_mut(idx) {
                *seq_slot = seq;
            }
            return true;
        }
        false
    }

    /// Read stored stream frames for `id` with `frame.seq > since_seq`, capped at `limit`
    /// (`1..=MAX_FRAMES_PER_FLOW`). Computes the ring offset in `O(1)` from `frames.front()`.
    /// Returns `None` if `id` is not present in the store.
    #[must_use]
    pub fn get_stream_frames(
        &self,
        id: FlowId,
        since_seq: u32,
        limit: usize,
    ) -> Option<StreamFramesResponse> {
        let guard = self.inner.read().unwrap_or_else(PoisonError::into_inner);
        let idx = guard.index_of(id)?;
        let stream_kind = guard.stream_kinds.get(idx).cloned().flatten();
        let cap = limit.clamp(1, MAX_FRAMES_PER_FLOW);
        let (total_frames, frames) = if let Some(ring) = guard.frames_by_flow.get(&id) {
            let items = if let Some(first_seq) = ring.frames.front().map(|f| f.seq) {
                let start_offset = if since_seq < first_seq {
                    0usize
                } else {
                    usize::try_from(since_seq.saturating_sub(first_seq).saturating_add(1))
                        .unwrap_or(ring.frames.len())
                };
                if start_offset >= ring.frames.len() {
                    Vec::new()
                } else {
                    ring.frames
                        .range(start_offset..)
                        .take(cap)
                        .cloned()
                        .collect()
                }
            } else {
                Vec::new()
            };
            (ring.total_frames, items)
        } else {
            (0, Vec::new())
        };
        Some(StreamFramesResponse {
            flow_id: id,
            stream_kind,
            total_frames,
            frames,
        })
    }

    /// Append a wire body chunk to the single blob arena, enforcing `max_body_capture_bytes`.
    ///
    /// Bytes beyond `max_body_capture_bytes` still increment `total_wire_bytes` and set
    /// `truncated = true` without being written to the arena file.
    pub fn append_body_chunk(
        &self,
        id: FlowId,
        part: BodyPart,
        chunk: &[u8],
    ) -> Result<(), FlowStoreError> {
        if chunk.is_empty() {
            return Ok(());
        }

        let remaining_cap = {
            let guard = self.inner.read().unwrap_or_else(PoisonError::into_inner);
            let Some(idx) = guard.index_of(id) else {
                return Err(FlowStoreError::NotFound(id));
            };
            let record = match part {
                BodyPart::Request => guard.req_spans.get(idx),
                BodyPart::Response => guard.res_spans.get(idx),
            };
            let captured = record.map_or(0, |r| r.captured_bytes);
            self.config.max_body_capture_bytes.saturating_sub(captured)
        };

        let to_capture = chunk.len().min(remaining_cap);
        let span = if to_capture > 0 {
            Some(self.arena.append(&chunk[..to_capture])?)
        } else {
            None
        };

        let mut guard = self.inner.write().unwrap_or_else(PoisonError::into_inner);
        let Some(idx) = guard.index_of(id) else {
            return Ok(());
        };

        match part {
            BodyPart::Request => {
                if let Some(total) = guard.req_body_bytes.get_mut(idx) {
                    *total = total.saturating_add(chunk.len() as u64);
                }
                if let Some(rec) = guard.req_spans.get_mut(idx) {
                    if let Some(sp) = span {
                        rec.push_span(sp);
                        rec.captured_bytes = rec.captured_bytes.saturating_add(to_capture);
                    }
                    if to_capture < chunk.len() {
                        rec.truncated = true;
                    }
                }
            }
            BodyPart::Response => {
                if let Some(total) = guard.res_body_bytes.get_mut(idx) {
                    *total = total.saturating_add(chunk.len() as u64);
                }
                if let Some(rec) = guard.res_spans.get_mut(idx) {
                    if let Some(sp) = span {
                        rec.push_span(sp);
                        rec.captured_bytes = rec.captured_bytes.saturating_add(to_capture);
                    }
                    if to_capture < chunk.len() {
                        rec.truncated = true;
                    }
                }
            }
        }

        Ok(())
    }

    /// Mark a flow's request or response body record as truncated without needing an additional
    /// overflowing chunk (for example, when an upstream stream was dropped early at `max_capture`
    /// or when an inline decoded preview cap truncated the body).
    pub fn mark_body_truncated(
        &self,
        id: FlowId,
        part: BodyPart,
        total_wire_bytes: Option<u64>,
    ) -> bool {
        let mut guard = self.inner.write().unwrap_or_else(PoisonError::into_inner);
        let Some(idx) = guard.index_of(id) else {
            return false;
        };
        match part {
            BodyPart::Request => {
                if let Some(rec) = guard.req_spans.get_mut(idx) {
                    rec.truncated = true;
                }
                if let Some(wire) = total_wire_bytes
                    && let Some(total) = guard.req_body_bytes.get_mut(idx)
                {
                    *total = (*total).max(wire);
                }
            }
            BodyPart::Response => {
                if let Some(rec) = guard.res_spans.get_mut(idx) {
                    rec.truncated = true;
                }
                if let Some(wire) = total_wire_bytes
                    && let Some(total) = guard.res_body_bytes.get_mut(idx)
                {
                    *total = (*total).max(wire);
                }
            }
        }
        true
    }

    /// Return `(client_addr, user_agent)` strictly from in-memory flow metadata with zero
    /// disk arena reads and zero body decompression.
    #[must_use]
    pub fn flow_client_and_user_agent(
        &self,
        id: FlowId,
    ) -> Option<(Option<String>, Option<String>)> {
        let guard = self.inner.read().unwrap_or_else(PoisonError::into_inner);
        let idx = guard.index_of(id)?;
        let client_addr = guard
            .client_addrs
            .get(idx)
            .filter(|addr| !addr.is_empty())
            .cloned();
        let user_agent = guard.details.get(idx).and_then(|detail| {
            detail
                .request_headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("user-agent"))
                .map(|(_, v)| v.clone())
        });
        Some((client_addr, user_agent))
    }

    /// Record HTTP trailer headers received at the end of a request or response body stream.
    pub fn append_trailers(&self, id: FlowId, part: BodyPart, trailers: Vec<(String, String)>) {
        if trailers.is_empty() {
            return;
        }
        let mut guard = self.inner.write().unwrap_or_else(PoisonError::into_inner);
        let Some(idx) = guard.index_of(id) else {
            return;
        };
        let _ = guard.touch_at(idx);
        if let Some(detail) = guard.details.get_mut(idx) {
            match part {
                BodyPart::Request => detail.request_trailers.extend(trailers),
                BodyPart::Response => detail.response_trailers.extend(trailers),
            }
        }
    }

    /// Record bidirectional byte totals for a blind `CONNECT` tunnel flow.
    pub fn set_tunnel_bytes(&self, id: FlowId, client_to_server: u64, server_to_client: u64) {
        let mut guard = self.inner.write().unwrap_or_else(PoisonError::into_inner);
        let Some(idx) = guard.index_of(id) else {
            return;
        };
        if let Some(slot) = guard.req_body_bytes.get_mut(idx) {
            *slot = client_to_server;
        }
        if let Some(slot) = guard.res_body_bytes.get_mut(idx) {
            *slot = server_to_client;
        }
    }

    /// Update a flow's `FlowState` (e.g. `Pending` -> `Paused` -> `Pending` / `Aborted`),
    /// bumping `updated_seq` and returning the refreshed `FlowRowSummary`.
    pub fn set_flow_state(&self, id: FlowId, state: FlowState) -> Option<FlowRowSummary> {
        let mut guard = self.inner.write().unwrap_or_else(PoisonError::into_inner);
        let idx = guard.index_of(id)?;
        let _ = guard.touch_at(idx);
        if let Some(slot) = guard.states.get_mut(idx) {
            *slot = state;
        }
        guard.summary_at(idx)
    }

    /// Replace a flow's request or response body record with fresh bytes (used when mid-flight
    /// breakpoint mutation edits the payload and re-frames `Content-Encoding` / `Content-Length`).
    pub fn replace_body(
        &self,
        id: FlowId,
        part: BodyPart,
        bytes: &[u8],
        content_encoding: Option<String>,
        total_wire_bytes: Option<u64>,
        force_truncated: bool,
    ) -> Result<bool, FlowStoreError> {
        let to_capture = bytes.len().min(self.config.max_body_capture_bytes);
        let span = if to_capture > 0 {
            Some(self.arena.append(&bytes[..to_capture])?)
        } else {
            None
        };
        let truncated = force_truncated || to_capture < bytes.len();
        let wire_len = total_wire_bytes.unwrap_or(bytes.len() as u64);

        let mut guard = self.inner.write().unwrap_or_else(PoisonError::into_inner);
        let Some(idx) = guard.index_of(id) else {
            return Ok(false);
        };
        let _ = guard.touch_at(idx);

        let mut record = BodyRecord {
            spans: Vec::new(),
            captured_bytes: to_capture,
            truncated,
            content_encoding,
        };
        if let Some(sp) = span {
            record.push_span(sp);
        }

        match part {
            BodyPart::Request => {
                if let Some(slot) = guard.req_body_bytes.get_mut(idx) {
                    *slot = wire_len;
                }
                if let Some(slot) = guard.req_spans.get_mut(idx) {
                    *slot = record;
                }
            }
            BodyPart::Response => {
                if let Some(slot) = guard.res_body_bytes.get_mut(idx) {
                    *slot = wire_len;
                }
                if let Some(slot) = guard.res_spans.get_mut(idx) {
                    *slot = record;
                }
            }
        }
        Ok(true)
    }

    /// Update a flow's recorded request metadata (method, URL components, headers, and optional
    /// replacement body) after a mid-flight request breakpoint mutation.
    #[allow(clippy::too_many_arguments)]
    pub fn update_flow_request(
        &self,
        id: FlowId,
        method: String,
        scheme: String,
        host: String,
        port: u16,
        path: String,
        request_headers: Vec<(String, String)>,
        request_content_encoding: Option<String>,
        replacement_body: Option<&[u8]>,
    ) -> Result<Option<FlowRowSummary>, FlowStoreError> {
        let body_span = if let Some(bytes) = replacement_body {
            let to_capture = bytes.len().min(self.config.max_body_capture_bytes);
            let span = if to_capture > 0 {
                Some(self.arena.append(&bytes[..to_capture])?)
            } else {
                None
            };
            Some((
                span,
                to_capture,
                to_capture < bytes.len(),
                bytes.len() as u64,
            ))
        } else {
            None
        };

        let mut guard = self.inner.write().unwrap_or_else(PoisonError::into_inner);
        let Some(idx) = guard.index_of(id) else {
            return Ok(None);
        };
        let _ = guard.touch_at(idx);
        let host_id = guard.hosts.intern(&host);
        let host_or_scheme_changed = guard
            .host_ids
            .get(idx)
            .copied()
            .is_none_or(|prev| prev != host_id)
            || guard
                .schemes
                .get(idx)
                .is_none_or(|prev| !prev.eq_ignore_ascii_case(&scheme));
        if host_or_scheme_changed && let Some(slot) = guard.snis.get_mut(idx) {
            *slot = if scheme.eq_ignore_ascii_case("https") {
                Some(host)
            } else {
                None
            };
        }
        if let Some(slot) = guard.methods.get_mut(idx) {
            *slot = method;
        }
        if let Some(slot) = guard.schemes.get_mut(idx) {
            *slot = scheme;
        }
        if let Some(slot) = guard.host_ids.get_mut(idx) {
            *slot = host_id;
        }
        if let Some(slot) = guard.ports.get_mut(idx) {
            *slot = port;
        }
        if let Some(slot) = guard.paths.get_mut(idx) {
            *slot = path;
        }
        if let Some(detail) = guard.details.get_mut(idx) {
            detail.request_headers = request_headers;
        }
        if let Some((span, captured_bytes, truncated, wire_len)) = body_span {
            let mut record = BodyRecord {
                spans: Vec::new(),
                captured_bytes,
                truncated,
                content_encoding: request_content_encoding,
            };
            if let Some(sp) = span {
                record.push_span(sp);
            }
            if let Some(slot) = guard.req_spans.get_mut(idx) {
                *slot = record;
            }
            if let Some(slot) = guard.req_body_bytes.get_mut(idx) {
                *slot = wire_len;
            }
        } else if let Some(slot) = guard.req_spans.get_mut(idx) {
            slot.content_encoding = request_content_encoding;
        }
        Ok(guard.summary_at(idx))
    }

    /// Mark a flow as `Aborted`, advancing `updated_seq` and returning its summary.
    pub fn abort_flow(
        &self,
        id: FlowId,
        status_code: Option<u16>,
        duration_ms: u64,
        timing: FlowTiming,
        error: Option<String>,
    ) -> Option<FlowRowSummary> {
        let mut guard = self.inner.write().unwrap_or_else(PoisonError::into_inner);
        let idx = guard.index_of(id)?;
        let _ = guard.touch_at(idx);
        if let Some(slot) = guard.states.get_mut(idx) {
            *slot = FlowState::Aborted;
        }
        if let Some(code) = status_code
            && let Some(slot) = guard.status_codes.get_mut(idx)
        {
            *slot = Some(code);
        }
        if let Some(slot) = guard.durations_ms.get_mut(idx) {
            *slot = Some(duration_ms);
        }
        if let Some(slot) = guard.errors.get_mut(idx) {
            *slot = error;
        }
        if let Some(detail) = guard.details.get_mut(idx) {
            if timing.dns_connect_ms.is_some() {
                detail.timing.dns_connect_ms = timing.dns_connect_ms;
            }
            if timing.ttfb_ms.is_some() {
                detail.timing.ttfb_ms = timing.ttfb_ms;
            }
            if timing.transfer_ms.is_some() {
                detail.timing.transfer_ms = timing.transfer_ms;
            }
            detail.timing.total_ms = timing.total_ms.or(Some(duration_ms));
        }
        guard.summary_at(idx)
    }

    /// Mark a flow as `Completed` or `Failed`, advancing `updated_seq` and returning its summary.
    pub fn complete_flow(
        &self,
        id: FlowId,
        status_code: Option<u16>,
        duration_ms: u64,
        timing: FlowTiming,
        error: Option<String>,
        failed: bool,
    ) -> Option<FlowRowSummary> {
        let mut guard = self.inner.write().unwrap_or_else(PoisonError::into_inner);
        let idx = guard.index_of(id)?;
        let _ = guard.touch_at(idx);
        if let Some(slot) = guard.states.get_mut(idx) {
            *slot = if failed {
                FlowState::Failed
            } else {
                FlowState::Completed
            };
        }
        if let Some(code) = status_code
            && let Some(slot) = guard.status_codes.get_mut(idx)
        {
            *slot = Some(code);
        }
        if let Some(slot) = guard.durations_ms.get_mut(idx) {
            *slot = Some(duration_ms);
        }
        if let Some(slot) = guard.errors.get_mut(idx) {
            *slot = error;
        }
        if let Some(detail) = guard.details.get_mut(idx) {
            if timing.dns_connect_ms.is_some() {
                detail.timing.dns_connect_ms = timing.dns_connect_ms;
            }
            if timing.ttfb_ms.is_some() {
                detail.timing.ttfb_ms = timing.ttfb_ms;
            }
            if timing.transfer_ms.is_some() {
                detail.timing.transfer_ms = timing.transfer_ms;
            }
            detail.timing.total_ms = timing.total_ms.or(Some(duration_ms));
        }
        guard.summary_at(idx)
    }

    pub fn get_summary(&self, id: FlowId) -> Result<FlowRowSummary, FlowStoreError> {
        let guard = self.inner.read().unwrap_or_else(PoisonError::into_inner);
        let idx = guard.index_of(id).ok_or(FlowStoreError::NotFound(id))?;
        guard.summary_at(idx).ok_or(FlowStoreError::NotFound(id))
    }

    /// Return summary and request/response headers without reading or decompressing body blobs.
    pub fn get_summary_and_headers(
        &self,
        id: FlowId,
    ) -> Result<FlowSummaryAndHeaders, FlowStoreError> {
        let guard = self.inner.read().unwrap_or_else(PoisonError::into_inner);
        let idx = guard.index_of(id).ok_or(FlowStoreError::NotFound(id))?;
        let summary = guard.summary_at(idx).ok_or(FlowStoreError::NotFound(id))?;
        let detail = guard.details.get(idx).ok_or(FlowStoreError::NotFound(id))?;
        Ok(FlowSummaryAndHeaders {
            summary,
            request_headers: detail.request_headers.clone(),
            response_headers: detail.response_headers.clone(),
        })
    }

    pub fn get_detail(&self, id: FlowId) -> Result<FlowDetail, FlowStoreError> {
        let (
            summary,
            request_headers,
            response_headers,
            request_trailers,
            response_trailers,
            timing,
            effective_upstream_url,
            req_record,
            res_record,
            req_wire,
            res_wire,
        ) = {
            let guard = self.inner.read().unwrap_or_else(PoisonError::into_inner);
            let idx = guard.index_of(id).ok_or(FlowStoreError::NotFound(id))?;
            let summary = guard.summary_at(idx).ok_or(FlowStoreError::NotFound(id))?;
            let detail = guard.details.get(idx).ok_or(FlowStoreError::NotFound(id))?;
            let req_record = guard
                .req_spans
                .get(idx)
                .cloned()
                .ok_or(FlowStoreError::NotFound(id))?;
            let res_record = guard
                .res_spans
                .get(idx)
                .cloned()
                .ok_or(FlowStoreError::NotFound(id))?;
            (
                summary,
                detail.request_headers.clone(),
                detail.response_headers.clone(),
                detail.request_trailers.clone(),
                detail.response_trailers.clone(),
                detail.timing,
                detail.effective_upstream_url.clone(),
                req_record,
                res_record,
                guard.req_body_bytes.get(idx).copied().unwrap_or(0),
                guard.res_body_bytes.get(idx).copied().unwrap_or(0),
            )
        };

        let preview_cap = self.config.preview_max_bytes;
        let request_body = self.build_detail_body_slice(req_wire, &req_record, preview_cap)?;
        let response_body = self.build_detail_body_slice(res_wire, &res_record, preview_cap)?;

        Ok(FlowDetail {
            summary,
            request_headers,
            response_headers,
            request_trailers,
            response_trailers,
            request_body,
            response_body,
            timing,
            effective_upstream_url,
        })
    }

    fn build_detail_body_slice(
        &self,
        total_wire_bytes: u64,
        record: &BodyRecord,
        preview_cap: usize,
    ) -> Result<BodySliceInfo, FlowStoreError> {
        if record.captured_bytes == 0 {
            return Ok(BodySliceInfo {
                total_wire_bytes,
                captured_bytes: 0,
                truncated: record.truncated,
                content_encoding: record.content_encoding.clone(),
                preview_utf8: None,
                is_binary: false,
                decoded_bytes: None,
                decode_error: None,
                hex_preview: None,
            });
        }

        if is_uncompressed_encoding(record.content_encoding.as_deref()) {
            let preview_bytes = self.arena.read_spans(&record.spans, Some(preview_cap))?;
            let hex_preview = format_hex_preview(&preview_bytes);
            let (preview_utf8, is_binary) = inspect_text_or_binary(&preview_bytes, preview_cap);
            return Ok(BodySliceInfo {
                total_wire_bytes,
                captured_bytes: record.captured_bytes,
                truncated: record.truncated,
                content_encoding: record.content_encoding.clone(),
                preview_utf8,
                is_binary,
                decoded_bytes: None,
                decode_error: None,
                hex_preview,
            });
        }

        let raw_bytes = self.arena.read_spans(&record.spans, None)?;
        match decode_body_bytes(
            &raw_bytes,
            record.content_encoding.as_deref(),
            DEFAULT_MAX_DECODED_BYTES,
        ) {
            Ok(decoded) => {
                let decoded_len = decoded.len();
                let hex_preview = if decoded.is_empty() {
                    format_hex_preview(&raw_bytes)
                } else {
                    format_hex_preview(&decoded)
                };
                let (preview_utf8, is_binary) = inspect_text_or_binary(&decoded, preview_cap);
                Ok(BodySliceInfo {
                    total_wire_bytes,
                    captured_bytes: record.captured_bytes,
                    truncated: record.truncated,
                    content_encoding: record.content_encoding.clone(),
                    preview_utf8,
                    is_binary,
                    decoded_bytes: Some(decoded_len),
                    decode_error: None,
                    hex_preview,
                })
            }
            Err(err) => Ok(BodySliceInfo {
                total_wire_bytes,
                captured_bytes: record.captured_bytes,
                truncated: record.truncated,
                content_encoding: record.content_encoding.clone(),
                preview_utf8: None,
                is_binary: true,
                decoded_bytes: None,
                decode_error: Some(err),
                hex_preview: format_hex_preview(&raw_bytes),
            }),
        }
    }

    pub fn read_body_bytes(&self, id: FlowId, part: BodyPart) -> Result<Vec<u8>, FlowStoreError> {
        self.read_body_bytes_decoded(id, part, false)
    }

    pub fn read_body_bytes_decoded(
        &self,
        id: FlowId,
        part: BodyPart,
        decoded: bool,
    ) -> Result<Vec<u8>, FlowStoreError> {
        let (spans, content_encoding) = {
            let guard = self.inner.read().unwrap_or_else(PoisonError::into_inner);
            let idx = guard.index_of(id).ok_or(FlowStoreError::NotFound(id))?;
            let rec = match part {
                BodyPart::Request => guard.req_spans.get(idx),
                BodyPart::Response => guard.res_spans.get(idx),
            };
            let rec = rec.ok_or(FlowStoreError::NotFound(id))?;
            (rec.spans.clone(), rec.content_encoding.clone())
        };
        let raw = self.arena.read_spans(&spans, None)?;
        if !decoded || is_uncompressed_encoding(content_encoding.as_deref()) {
            return Ok(raw);
        }
        decode_body_bytes(&raw, content_encoding.as_deref(), DEFAULT_MAX_DECODED_BYTES)
            .map_err(FlowStoreError::Decode)
    }

    /// Retrieve raw or lazily-decoded body bytes for a flow part (`None` if flow not found or
    /// decompression fails).
    #[must_use]
    pub fn get_body_bytes(&self, id: FlowId, part: BodyPart, decoded: bool) -> Option<Vec<u8>> {
        self.read_body_bytes_decoded(id, part, decoded).ok()
    }

    /// Execute a multi-layer columnar filter query across the in-memory SoA flow index, lazily
    /// scanning headers and decoded bodies only for candidates passing fast columnar predicates.
    pub fn query_flows(
        &self,
        query: &FlowFilterQuery,
        pinned_hosts: &[String],
    ) -> Result<FlowQueryResponse, String> {
        let compiled_search = CompiledSearch::compile(query.search.as_deref(), query.use_regex)?;
        let host_glob = query
            .host_glob
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let client_ip = query
            .client_ip
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());

        let limit_cap = query.limit.unwrap_or(usize::MAX);
        // Phase 1: Hold `inner.read()` ONLY for fast in-memory columnar/summary checks and
        // lightweight candidate handle collection (never perform disk I/O or decompression under lock).
        let (total_store, fast_matched, fast_total_matched, body_candidates) = {
            let guard = self.inner.read().unwrap_or_else(PoisonError::into_inner);
            let total_store = guard.ids.len();

            // Precompute interned host predicates in O(unique_hosts) instead of O(flows).
            let pinned_by_host_id: Vec<bool> = if query.pinned_only {
                guard
                    .hosts
                    .strings
                    .iter()
                    .map(|h| pinned_hosts.iter().any(|p| p.eq_ignore_ascii_case(h)))
                    .collect()
            } else {
                Vec::new()
            };
            let host_search_hit: Vec<bool> = if compiled_search.is_active() {
                guard
                    .hosts
                    .strings
                    .iter()
                    .map(|h| compiled_search.is_match(h))
                    .collect()
            } else {
                Vec::new()
            };
            let status_mask: u8 = query.status_groups.iter().fold(0u8, |mask, g| {
                mask | match g {
                    proxy_domain::StatusGroup::S1xx => 1 << 1,
                    proxy_domain::StatusGroup::S2xx => 1 << 2,
                    proxy_domain::StatusGroup::S3xx => 1 << 3,
                    proxy_domain::StatusGroup::S4xx => 1 << 4,
                    proxy_domain::StatusGroup::S5xx => 1 << 5,
                }
            });

            let mut fast_matched: Vec<FlowRowSummary> = Vec::new();
            let mut fast_total_matched = 0usize;
            let mut body_candidates: Vec<(FlowId, BodyRecord, BodyRecord)> = Vec::new();

            for idx in 0..total_store {
                if query.mitm_only && !guard.mitm_decrypted[idx] {
                    continue;
                }

                let host_id = guard.host_ids[idx];
                if query.pinned_only
                    && !pinned_by_host_id
                        .get(host_id as usize)
                        .copied()
                        .unwrap_or(false)
                {
                    continue;
                }

                if status_mask != 0 {
                    let Some(code) = guard.status_codes[idx] else {
                        continue;
                    };
                    let bucket = code / 100;
                    if !(1..=5).contains(&bucket) || (status_mask & (1u8 << bucket)) == 0 {
                        continue;
                    }
                }

                if !query.methods.is_empty() {
                    let method = &guard.methods[idx];
                    if !query.methods.iter().any(|m| m.eq_ignore_ascii_case(method)) {
                        continue;
                    }
                }

                if !query.content_categories.is_empty() {
                    let cat = classify_content_category(guard.content_types[idx].as_deref());
                    if !query.content_categories.contains(&cat) {
                        continue;
                    }
                }

                let host = guard.hosts.resolve(host_id);
                if let Some(glob) = host_glob
                    && !matches_flow_host_glob(
                        glob,
                        host,
                        guard.ports[idx],
                        guard.snis[idx].as_deref(),
                    )
                {
                    continue;
                }

                if let Some(ip) = client_ip
                    && !matches_client_ip(&guard.client_addrs[idx], ip)
                {
                    continue;
                }

                if !compiled_search.is_active() {
                    fast_total_matched += 1;
                    if fast_matched.len() < limit_cap
                        && let Some(summary) = guard.summary_at(idx)
                    {
                        fast_matched.push(summary);
                    }
                    continue;
                }

                let summary_hit = host_search_hit
                    .get(host_id as usize)
                    .copied()
                    .unwrap_or(false)
                    || guard.sources[idx]
                        .as_deref()
                        .is_some_and(|s| compiled_search.is_match(s))
                    || guard.stream_kinds[idx]
                        .as_deref()
                        .is_some_and(|s| compiled_search.is_match(s))
                    || matches_flow_summary_text(
                        &compiled_search,
                        guard.kinds[idx],
                        &guard.schemes[idx],
                        host,
                        guard.ports[idx],
                        &guard.paths[idx],
                        &guard.methods[idx],
                        guard.status_codes[idx],
                        guard.content_types[idx].as_deref(),
                        guard.snis[idx].as_deref(),
                        guard.errors[idx].as_deref(),
                        guard.http_versions[idx].as_deref(),
                        guard.passthrough_reasons[idx].as_deref(),
                    );

                if summary_hit {
                    fast_total_matched += 1;
                    if fast_matched.len() < limit_cap
                        && let Some(summary) = guard.summary_at(idx)
                    {
                        fast_matched.push(summary);
                    }
                    continue;
                }

                if query.search_headers
                    && let Some(detail) = guard.details.get(idx)
                    && headers_match(&compiled_search, detail)
                {
                    fast_total_matched += 1;
                    if fast_matched.len() < limit_cap
                        && let Some(summary) = guard.summary_at(idx)
                    {
                        fast_matched.push(summary);
                    }
                    continue;
                }

                if query.search_bodies {
                    let req_rec = &guard.req_spans[idx];
                    let res_rec = &guard.res_spans[idx];
                    if req_rec.captured_bytes > 0 || res_rec.captured_bytes > 0 {
                        body_candidates.push((guard.ids[idx], req_rec.clone(), res_rec.clone()));
                    }
                }
            }

            (
                total_store,
                fast_matched,
                fast_total_matched,
                body_candidates,
            )
        };

        if body_candidates.is_empty() {
            let mut flows = fast_matched;
            if let Some(limit) = query.limit {
                flows.truncate(limit);
            }
            return Ok(FlowQueryResponse {
                flows,
                total_matched: fast_total_matched,
                total_store,
            });
        }

        // Phase 2: Lock-free disk arena reads & body decompression on candidates.
        let mut matched_body_ids: Vec<FlowId> = Vec::new();
        for (id, req_record, res_record) in body_candidates {
            if self.record_matches_search(&req_record, &compiled_search)
                || self.record_matches_search(&res_record, &compiled_search)
            {
                matched_body_ids.push(id);
            }
        }

        let mut merged = fast_matched;
        let total_matched = fast_total_matched + matched_body_ids.len();
        if !matched_body_ids.is_empty() {
            let guard = self.inner.read().unwrap_or_else(PoisonError::into_inner);
            for id in matched_body_ids {
                if let Some(idx) = guard.index_of(id)
                    && let Some(summary) = guard.summary_at(idx)
                {
                    merged.push(summary);
                }
            }
        }
        merged.sort_unstable_by_key(|row| row.id);
        if let Some(limit) = query.limit {
            merged.truncate(limit);
        }

        Ok(FlowQueryResponse {
            flows: merged,
            total_matched,
            total_store,
        })
    }

    fn record_matches_search(&self, record: &BodyRecord, search: &CompiledSearch) -> bool {
        if record.captured_bytes == 0 {
            return false;
        }
        let Ok(raw) = self.arena.read_spans(&record.spans, None) else {
            return false;
        };
        let bytes = if is_uncompressed_encoding(record.content_encoding.as_deref()) {
            raw
        } else {
            match decode_body_bytes(
                &raw,
                record.content_encoding.as_deref(),
                DEFAULT_MAX_DECODED_BYTES,
            ) {
                Ok(decoded) => decoded,
                Err(_) => return false,
            }
        };

        if let Ok(text) = std::str::from_utf8(&bytes) {
            search.is_match(text)
        } else {
            let lossy = String::from_utf8_lossy(&bytes);
            search.is_match(&lossy)
        }
    }

    /// Return newly created or updated flow summaries whose `updated_seq > since_seq`.
    ///
    /// Runs in O(1) when idle (`since_seq >= current_seq`) and O(log M + delta) when `since_seq`
    /// falls within the bounded sequence log window, avoiding O(N) full-store scans at 100k flows.
    #[must_use]
    pub fn list_delta(&self, since_seq: u64, limit: usize) -> FlowListPage {
        let guard = self.inner.read().unwrap_or_else(PoisonError::into_inner);
        let total = guard.ids.len();
        let cap = limit.max(1);

        // O(1) idle short-circuit: nothing created, updated, or cleared since `since_seq`.
        if since_seq >= guard.current_seq {
            return FlowListPage {
                flows: Vec::new(),
                next_seq: guard.current_seq.max(since_seq),
                next_since_id: guard.ids.back().copied().unwrap_or(0),
                total,
            };
        }

        let mut matching: Vec<(u64, usize)> = Vec::new();
        let mut truncated = false;

        if since_seq >= guard.seq_log_base {
            // O(log M + delta) indexed path using the monotonically ordered sequence log.
            let start = guard.seq_log.partition_point(|&(seq, _)| seq <= since_seq);
            for i in start..guard.seq_log.len() {
                let (seq, id) = guard.seq_log[i];
                let Some(idx) = guard.index_of(id) else {
                    continue;
                };
                if guard.updated_seqs.get(idx).copied() != Some(seq) {
                    continue;
                }
                if matching.len() >= cap {
                    truncated = true;
                    break;
                }
                matching.push((seq, idx));
            }
        } else {
            // Fallback full scan when `since_seq` predates the sequence log window.
            matching = guard
                .updated_seqs
                .iter()
                .enumerate()
                .filter_map(|(idx, &seq)| (seq > since_seq).then_some((seq, idx)))
                .collect();
            matching.sort_unstable_by_key(|&(seq, _)| seq);
            truncated = matching.len() > cap;
            matching.truncate(cap);
        }

        let mut flows = Vec::with_capacity(matching.len());
        let mut last_seq = since_seq;
        let mut max_id = 0u64;
        for (seq, idx) in matching {
            if let Some(summary) = guard.summary_at(idx) {
                max_id = max_id.max(summary.id);
                flows.push(summary);
                last_seq = seq;
            }
        }

        let next_seq = if truncated {
            last_seq
        } else {
            guard.current_seq.max(since_seq)
        };
        let next_since_id = if max_id > 0 {
            max_id
        } else {
            guard.ids.back().copied().unwrap_or(0)
        };

        FlowListPage {
            flows,
            next_seq,
            next_since_id,
            total,
        }
    }

    /// Return flow summaries whose `id > since_id`, ordered by ascending `id`.
    #[must_use]
    pub fn list_since_id(&self, since_id: u64, limit: usize) -> FlowListPage {
        let guard = self.inner.read().unwrap_or_else(PoisonError::into_inner);
        let total = guard.ids.len();
        let cap = limit.max(1);

        let start_idx = if since_id < guard.base_id {
            0
        } else {
            usize::try_from(since_id.saturating_sub(guard.base_id).saturating_add(1))
                .unwrap_or(total)
        };

        let mut flows = Vec::new();
        let mut max_seq = 0u64;
        let mut last_id = since_id;
        for idx in start_idx..total {
            if flows.len() >= cap {
                break;
            }
            if let Some(summary) = guard.summary_at(idx)
                && summary.id > since_id
            {
                last_id = summary.id;
                if let Some(&seq) = guard.updated_seqs.get(idx) {
                    max_seq = max_seq.max(seq);
                }
                flows.push(summary);
            }
        }

        let next_seq = if flows.len() < cap {
            guard.current_seq
        } else {
            max_seq
        };

        FlowListPage {
            flows,
            next_seq,
            next_since_id: last_id,
            total,
        }
    }

    /// Unified listing entrypoint matching `/api/v1/flows?since_seq=&since_id=&limit=`.
    #[must_use]
    pub fn list_flows(&self, since_seq: u64, since_id: u64, limit: usize) -> FlowListPage {
        if since_seq > 0 {
            self.list_delta(since_seq, limit)
        } else if since_id > 0 {
            self.list_since_id(since_id, limit)
        } else {
            self.list_delta(0, limit)
        }
    }

    #[must_use]
    pub fn current_seq(&self) -> u64 {
        let guard = self.inner.read().unwrap_or_else(PoisonError::into_inner);
        guard.current_seq
    }

    /// Phase 0 compatibility helper for `FlowSink`.
    pub fn push(&self, id: FlowId, snapshot: RequestSnapshot) {
        let mut guard = self.inner.write().unwrap_or_else(PoisonError::into_inner);
        guard.evict_if_full();
        if guard.ids.is_empty() {
            guard.base_id = id;
        }
        if id >= guard.next_id {
            guard.next_id = id.saturating_add(1);
        }
        let seq = guard.bump_seq_for(id);
        let (scheme, host, port, path) = parse_url_parts(&snapshot.url);
        let host_id = guard.hosts.intern(&host);
        let body_len = snapshot.body_utf8.as_ref().map_or(0, |b| b.len() as u64);

        guard.ids.push_back(id);
        guard.updated_seqs.push_back(seq);
        guard.kinds.push_back(FlowKind::Http);
        guard.states.push_back(FlowState::Pending);
        guard.methods.push_back(snapshot.method.clone());
        guard.schemes.push_back(scheme);
        guard.host_ids.push_back(host_id);
        guard.ports.push_back(port);
        guard.paths.push_back(path);
        guard.client_addrs.push_back(String::new());
        guard.status_codes.push_back(None);
        guard.content_types.push_back(None);
        guard.started_at_ms.push_back(0);
        guard.durations_ms.push_back(None);
        guard.req_body_bytes.push_back(body_len);
        guard.res_body_bytes.push_back(0);
        guard.snis.push_back(None);
        guard.errors.push_back(None);
        guard.http_versions.push_back(None);
        guard.mitm_decrypted.push_back(false);
        guard.passthrough_reasons.push_back(None);
        guard.matched_rule_ids.push_back(None);
        guard.matched_rule_actions.push_back(None);
        guard.sources.push_back(None);
        guard.parent_flow_ids.push_back(None);
        guard.stream_kinds.push_back(None);
        guard.stream_frame_counts.push_back(0);
        guard.client_pids.push_back(None);
        guard.client_app_ids.push_back(None);
        guard.req_spans.push_back(BodyRecord::default());
        guard.res_spans.push_back(BodyRecord::default());
        guard.details.push_back(FlowExtraDetail {
            request_headers: snapshot.headers.clone(),
            legacy_snapshot: Some(snapshot),
            ..FlowExtraDetail::default()
        });
    }

    /// Phase 0 compatibility helper for retrieving a stored `RequestSnapshot`.
    pub fn get(&self, id: FlowId) -> Result<RequestSnapshot, FlowStoreError> {
        let guard = self.inner.read().unwrap_or_else(PoisonError::into_inner);
        let idx = guard.index_of(id).ok_or(FlowStoreError::NotFound(id))?;
        let detail = guard.details.get(idx).ok_or(FlowStoreError::NotFound(id))?;
        if let Some(snapshot) = &detail.legacy_snapshot {
            return Ok(snapshot.clone());
        }
        let summary = guard.summary_at(idx).ok_or(FlowStoreError::NotFound(id))?;
        Ok(RequestSnapshot {
            method: summary.method,
            url: format!(
                "{}://{}:{}{}",
                summary.scheme, summary.host, summary.port, summary.path
            ),
            headers: detail.request_headers.clone(),
            body_utf8: None,
        })
    }

    #[must_use]
    pub fn len(&self) -> usize {
        let guard = self.inner.read().unwrap_or_else(PoisonError::into_inner);
        guard.ids.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn clear(&self) {
        let mut guard = self.inner.write().unwrap_or_else(PoisonError::into_inner);
        guard.clear();
        let _ = self.arena.reset();
    }
}

impl FlowSink for FlowStore {
    fn record_request(&self, id: FlowId, req: &RequestSnapshot) {
        self.push(id, req.clone());
    }
}

fn headers_match(search: &CompiledSearch, detail: &FlowExtraDetail) -> bool {
    let mut scratch = String::new();
    let mut check_slice = |pairs: &[(String, String)]| -> bool {
        pairs.iter().any(|(k, v)| {
            if search.is_match(k) || search.is_match(v) {
                return true;
            }
            scratch.clear();
            scratch.reserve(k.len() + 2 + v.len());
            scratch.push_str(k);
            scratch.push_str(": ");
            scratch.push_str(v);
            search.is_match(&scratch)
        })
    };
    check_slice(&detail.request_headers)
        || check_slice(&detail.response_headers)
        || check_slice(&detail.request_trailers)
        || check_slice(&detail.response_trailers)
}

fn inspect_text_or_binary(bytes: &[u8], preview_cap: usize) -> (Option<String>, bool) {
    if bytes.is_empty() {
        return (Some(String::new()), false);
    }

    let slice = &bytes[..bytes.len().min(preview_cap)];
    if slice.contains(&0) {
        return (None, true);
    }

    let text = match std::str::from_utf8(slice) {
        Ok(s) => s,
        Err(err) if err.error_len().is_none() && bytes.len() >= preview_cap => {
            match std::str::from_utf8(&slice[..err.valid_up_to()]) {
                Ok(s) => s,
                Err(_) => return (None, true),
            }
        }
        Err(_) => return (None, true),
    };

    let control_count = text
        .bytes()
        .filter(|&b| b < 0x20 && !matches!(b, b'\t' | b'\n' | b'\r' | 0x0c))
        .count();
    let is_binary = !text.is_empty() && control_count.saturating_mul(10) > text.len();

    if is_binary {
        (None, true)
    } else {
        (Some(text.to_string()), false)
    }
}

fn parse_url_parts(url: &str) -> (String, String, u16, String) {
    let (scheme, rest) = match url.split_once("://") {
        Some((s, r)) => (s.to_ascii_lowercase(), r),
        None => ("http".to_string(), url),
    };
    let default_port = if scheme == "https" { 443 } else { 80 };
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], rest[idx..].to_string()),
        None => (rest, "/".to_string()),
    };
    let (host, port) = if let Some(stripped) = authority.strip_prefix('[') {
        match stripped.split_once(']') {
            Some((h, after)) => {
                let p = after
                    .strip_prefix(':')
                    .and_then(|s| s.parse::<u16>().ok())
                    .unwrap_or(default_port);
                (h.to_string(), p)
            }
            None => (authority.to_string(), default_port),
        }
    } else if let Some((h, p_str)) = authority.rsplit_once(':') {
        match p_str.parse::<u16>() {
            Ok(p) => (h.to_string(), p),
            Err(_) => (authority.to_string(), default_port),
        }
    } else {
        (authority.to_string(), default_port)
    };
    (scheme, host, port, path)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::thread;

    use super::*;

    fn sample_input(host: &str, path: &str) -> NewFlowInput {
        NewFlowInput {
            kind: FlowKind::Http,
            method: "POST".to_string(),
            scheme: "http".to_string(),
            host: host.to_string(),
            port: 8080,
            path: path.to_string(),
            client_addr: "127.0.0.1:50000".to_string(),
            started_at_ms: 1_700_000_000_000,
            request_headers: vec![("Content-Type".to_string(), "application/json".to_string())],
            request_content_encoding: None,
        }
    }

    #[test]
    fn records_and_retrieves_flows_via_sink() -> Result<(), FlowStoreError> {
        let store = FlowStore::new();
        assert!(store.is_empty());

        let req = RequestSnapshot {
            method: "GET".to_string(),
            url: "https://api.example.com/health".to_string(),
            headers: vec![("Accept".to_string(), "application/json".to_string())],
            body_utf8: None,
        };
        store.record_request(1, &req);

        assert_eq!(store.len(), 1);
        assert_eq!(store.get(1)?, req);
        assert!(store.get(99).is_err());

        store.clear();
        assert!(store.is_empty());
        Ok(())
    }

    #[test]
    fn tracks_since_seq_deltas_for_create_and_completion() -> Result<(), FlowStoreError> {
        let store = FlowStore::new();
        let id1 = store.create_flow(sample_input("api.example.com", "/v1/a"));
        let id2 = store.create_flow(sample_input("api.example.com", "/v1/b"));
        assert_eq!(id1, 1);
        assert_eq!(id2, 2);

        let page1 = store.list_delta(0, 100);
        assert_eq!(page1.flows.len(), 2);
        assert_eq!(page1.flows[0].state, FlowState::Pending);
        assert_eq!(page1.total, 2);

        // Complete flow 1; since_seq delta must surface flow 1's status transition!
        let completed = store.complete_flow(
            id1,
            Some(201),
            42,
            FlowTiming {
                dns_connect_ms: Some(5),
                ttfb_ms: Some(20),
                transfer_ms: Some(17),
                total_ms: Some(42),
            },
            None,
            false,
        );
        assert!(completed.is_some());

        let page2 = store.list_delta(page1.next_seq, 100);
        assert_eq!(page2.flows.len(), 1);
        assert_eq!(page2.flows[0].id, id1);
        assert_eq!(page2.flows[0].state, FlowState::Completed);
        assert_eq!(page2.flows[0].status_code, Some(201));
        assert_eq!(page2.flows[0].duration_ms, Some(42));

        let page3 = store.list_delta(page2.next_seq, 100);
        assert!(page3.flows.is_empty());
        assert_eq!(page3.next_seq, page2.next_seq);

        // since_id pagination
        let by_id = store.list_since_id(1, 100);
        assert_eq!(by_id.flows.len(), 1);
        assert_eq!(by_id.flows[0].id, 2);
        assert_eq!(by_id.next_since_id, 2);

        Ok(())
    }

    #[test]
    fn enforces_16mib_truncation_cap_and_concurrent_arena_reads() -> Result<(), FlowStoreError> {
        let store = Arc::new(FlowStore::with_config(StoreConfig {
            max_flows: 100,
            max_body_capture_bytes: DEFAULT_MAX_BODY_CAPTURE_BYTES,
            preview_max_bytes: DEFAULT_PREVIEW_MAX_BYTES,
            arena_dir: None,
        })?);

        let id = store.create_flow(sample_input("downloads.example.com", "/big.bin"));
        // Stream 17 MiB in 1 MiB chunks
        let chunk = vec![b'A'; 1024 * 1024];
        for _ in 0..17 {
            store.append_body_chunk(id, BodyPart::Response, &chunk)?;
        }

        let detail = store.get_detail(id)?;
        assert_eq!(detail.response_body.total_wire_bytes, 17 * 1024 * 1024);
        assert_eq!(
            detail.response_body.captured_bytes,
            DEFAULT_MAX_BODY_CAPTURE_BYTES
        );
        assert!(detail.response_body.truncated);
        assert!(!detail.response_body.is_binary);
        assert_eq!(
            detail.response_body.preview_utf8.as_ref().map(String::len),
            Some(DEFAULT_PREVIEW_MAX_BYTES)
        );

        // Concurrent readers against the same flows.arena file
        let mut handles = Vec::new();
        for _ in 0..4 {
            let store_clone = Arc::clone(&store);
            handles.push(thread::spawn(move || -> Result<usize, FlowStoreError> {
                let bytes = store_clone.read_body_bytes(id, BodyPart::Response)?;
                Ok(bytes.len())
            }));
        }
        for handle in handles {
            let res = handle
                .join()
                .map_err(|_| std::io::Error::other("reader thread panicked"))??;
            assert_eq!(res, DEFAULT_MAX_BODY_CAPTURE_BYTES);
        }

        // Clear resets store and arena cleanly
        store.clear();
        assert!(store.is_empty());
        assert!(store.get_detail(id).is_err());

        // Subsequent flow after clear still works with monotonic ID
        let id_after = store.create_flow(sample_input("after.example.com", "/ok"));
        assert!(id_after > id);
        store.append_body_chunk(id_after, BodyPart::Request, b"hello")?;
        assert_eq!(
            store.read_body_bytes(id_after, BodyPart::Request)?,
            b"hello"
        );
        Ok(())
    }

    #[test]
    fn marks_binary_and_compressed_bodies_as_binary_without_preview() -> Result<(), FlowStoreError>
    {
        let store = FlowStore::new();

        // Binary payload with NUL bytes
        let id_bin = store.create_flow(sample_input("cdn.example.com", "/img.png"));
        store.append_body_chunk(id_bin, BodyPart::Response, &[0x89, b'P', b'N', b'G', 0x00])?;
        let d_bin = store.get_detail(id_bin)?;
        assert!(d_bin.response_body.is_binary);
        assert!(d_bin.response_body.preview_utf8.is_none());

        // Gzip-encoded payload (even if bytes look ASCII, wire payload is compressed)
        let id_gz = store.create_flow(sample_input("api.example.com", "/gz"));
        store.set_response_head(
            id_gz,
            200,
            vec![("content-encoding".to_string(), "gzip".to_string())],
            Some("application/json".to_string()),
            Some("gzip".to_string()),
            Some(2),
            Some(10),
        );
        store.append_body_chunk(id_gz, BodyPart::Response, b"compressed-wire-bytes")?;
        let d_gz = store.get_detail(id_gz)?;
        assert!(d_gz.response_body.is_binary);
        assert!(d_gz.response_body.preview_utf8.is_none());
        assert_eq!(d_gz.response_body.content_encoding.as_deref(), Some("gzip"));

        Ok(())
    }

    #[test]
    fn evicts_oldest_flows_when_max_flows_reached() -> Result<(), FlowStoreError> {
        let store = FlowStore::with_config(StoreConfig {
            max_flows: 3,
            ..StoreConfig::default()
        })?;
        for i in 1..=5 {
            let id = store.create_flow(sample_input("evict.example.com", &format!("/{i}")));
            assert_eq!(id, i);
        }
        assert_eq!(store.len(), 3);
        assert!(store.get_summary(1).is_err());
        assert!(store.get_summary(2).is_err());
        assert_eq!(store.get_summary(3)?.path, "/3");
        assert_eq!(store.get_summary(5)?.path, "/5");
        Ok(())
    }

    #[test]
    fn coalesces_contiguous_arena_spans_and_clears_host_interner() -> Result<(), FlowStoreError> {
        let store = FlowStore::new();
        let id = store.create_flow(sample_input("stream.example.com", "/chunks"));
        for _ in 0..32 {
            store.append_body_chunk(id, BodyPart::Response, b"abcd")?;
        }
        {
            let guard = store.inner.read().unwrap_or_else(PoisonError::into_inner);
            let idx = guard.index_of(id).ok_or(FlowStoreError::NotFound(id))?;
            let spans = &guard.res_spans[idx].spans;
            assert_eq!(spans.len(), 1);
            assert_eq!(spans[0].len, 128);
            assert_eq!(guard.hosts.strings.len(), 1);
        }
        assert_eq!(store.read_body_bytes(id, BodyPart::Response)?.len(), 128);

        store.clear();
        {
            let guard = store.inner.read().unwrap_or_else(PoisonError::into_inner);
            assert!(guard.hosts.strings.is_empty());
            assert!(guard.hosts.to_id.is_empty());
        }
        Ok(())
    }

    #[test]
    fn stores_request_and_response_trailers_in_flow_detail() -> Result<(), FlowStoreError> {
        let store = FlowStore::new();
        let id = store.create_flow(sample_input("grpc.example.com", "/service/Method"));
        store.append_trailers(
            id,
            BodyPart::Request,
            vec![("x-req-checksum".to_string(), "abc123".to_string())],
        );
        store.append_trailers(
            id,
            BodyPart::Response,
            vec![("grpc-status".to_string(), "0".to_string())],
        );

        let detail = store.get_detail(id)?;
        assert_eq!(
            detail.request_trailers,
            vec![("x-req-checksum".to_string(), "abc123".to_string())]
        );
        assert_eq!(
            detail.response_trailers,
            vec![("grpc-status".to_string(), "0".to_string())]
        );
        Ok(())
    }

    #[test]
    fn lazily_decodes_gzip_in_flow_detail_and_get_body_bytes()
    -> Result<(), Box<dyn std::error::Error>> {
        use flate2::Compression;
        use flate2::write::GzEncoder;
        use std::io::Write;

        let store = FlowStore::new();
        let id = store.create_flow(sample_input("api.example.com", "/v1/compressed"));
        let json_plain = br#"{"message":"hello-gzip-world","count":42}"#;
        let mut gz_enc = GzEncoder::new(Vec::new(), Compression::default());
        gz_enc.write_all(json_plain)?;
        let gz_bytes = gz_enc.finish()?;

        store.set_response_head(
            id,
            200,
            vec![
                ("Content-Type".to_string(), "application/json".to_string()),
                ("Content-Encoding".to_string(), "gzip".to_string()),
            ],
            Some("application/json".to_string()),
            Some("gzip".to_string()),
            Some(1),
            Some(5),
        );
        store.append_body_chunk(id, BodyPart::Response, &gz_bytes)?;

        let detail = store.get_detail(id)?;
        assert!(!detail.response_body.is_binary);
        assert_eq!(detail.response_body.decoded_bytes, Some(json_plain.len()));
        assert!(detail.response_body.decode_error.is_none());
        assert_eq!(
            detail.response_body.preview_utf8.as_deref(),
            Some(r#"{"message":"hello-gzip-world","count":42}"#)
        );
        assert!(detail.response_body.hex_preview.is_some());

        // Raw vs decoded get_body_bytes
        assert_eq!(
            store.get_body_bytes(id, BodyPart::Response, false),
            Some(gz_bytes)
        );
        assert_eq!(
            store.get_body_bytes(id, BodyPart::Response, true),
            Some(json_plain.to_vec())
        );

        Ok(())
    }

    #[test]
    fn query_flows_combines_columnar_predicates_headers_and_decoded_bodies()
    -> Result<(), Box<dyn std::error::Error>> {
        use flate2::Compression;
        use flate2::write::GzEncoder;
        use proxy_domain::{ContentCategory, StatusGroup};
        use std::io::Write;

        let store = FlowStore::new();

        // Flow 1: MITM HTTPS POST 201 JSON gzip body
        let id1 = store.create_flow(NewFlowInput {
            kind: FlowKind::Http,
            method: "POST".to_string(),
            scheme: "https".to_string(),
            host: "api.pinned.test".to_string(),
            port: 443,
            path: "/v2/orders".to_string(),
            client_addr: "127.0.0.1:51000".to_string(),
            started_at_ms: 1_700_000_000_001,
            request_headers: vec![("X-Trace-Id".to_string(), "trace-alpha-99".to_string())],
            request_content_encoding: None,
        });
        store.set_flow_tls_meta(id1, Some("HTTP/2".to_string()), true, None);
        store.set_response_head(
            id1,
            201,
            vec![("Content-Encoding".to_string(), "gzip".to_string())],
            Some("application/problem+json; charset=utf-8".to_string()),
            Some("gzip".to_string()),
            Some(2),
            Some(8),
        );
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(br#"{"secret_token":"needle-inside-gzip-777"}"#)?;
        let gz_body = gz.finish()?;
        store.append_body_chunk(id1, BodyPart::Response, &gz_body)?;

        // Flow 2: plain HTTP GET 404 HTML
        let id2 = store.create_flow(NewFlowInput {
            kind: FlowKind::Http,
            method: "GET".to_string(),
            scheme: "http".to_string(),
            host: "web.other.test".to_string(),
            port: 80,
            path: "/missing".to_string(),
            client_addr: "10.0.0.5:41000".to_string(),
            started_at_ms: 1_700_000_000_002,
            request_headers: Vec::new(),
            request_content_encoding: None,
        });
        store.set_response_head(
            id2,
            404,
            Vec::new(),
            Some("text/html; charset=utf-8".to_string()),
            None,
            Some(1),
            Some(3),
        );

        let pins = vec!["api.pinned.test".to_string()];

        // 1. Combined status group + content category + pinned_only + mitm_only + decoded gzip body search
        let res = store.query_flows(
            &FlowFilterQuery {
                search: Some(r"needle-inside-gzip-\d+".to_string()),
                use_regex: true,
                search_bodies: true,
                methods: vec!["POST".to_string()],
                status_groups: vec![StatusGroup::S2xx],
                content_categories: vec![ContentCategory::Json],
                pinned_only: true,
                mitm_only: true,
                ..FlowFilterQuery::default()
            },
            &pins,
        )?;
        assert_eq!(res.total_store, 2);
        assert_eq!(res.total_matched, 1);
        assert_eq!(res.flows.len(), 1);
        assert_eq!(res.flows[0].id, id1);

        // 2. Header search
        let hdr_res = store.query_flows(
            &FlowFilterQuery {
                search: Some("trace-alpha-99".to_string()),
                search_headers: true,
                ..FlowFilterQuery::default()
            },
            &pins,
        )?;
        assert_eq!(hdr_res.total_matched, 1);
        assert_eq!(hdr_res.flows[0].id, id1);

        // 3. 4xx HTML filter
        let html_res = store.query_flows(
            &FlowFilterQuery {
                status_groups: vec![StatusGroup::S4xx],
                content_categories: vec![ContentCategory::Html],
                ..FlowFilterQuery::default()
            },
            &pins,
        )?;
        assert_eq!(html_res.total_matched, 1);
        assert_eq!(html_res.flows[0].id, id2);

        // 4. Invalid regex must return Err
        let bad = store.query_flows(
            &FlowFilterQuery {
                search: Some("(unclosed".to_string()),
                use_regex: true,
                ..FlowFilterQuery::default()
            },
            &pins,
        );
        assert!(bad.is_err());

        Ok(())
    }

    #[test]
    fn stores_and_searches_flow_source_and_parent_flow_id() -> Result<(), Box<dyn std::error::Error>>
    {
        let store = FlowStore::new();
        let parent_id = store.create_flow(sample_input("api.example.com", "/v1/items"));
        let composed_id = store.create_flow(sample_input("api.example.com", "/v1/items"));
        assert!(store.set_flow_source(composed_id, Some("composer".to_string()), Some(parent_id)));

        let mcp_id = store.create_flow(sample_input("api.example.com", "/v1/items"));
        assert!(store.set_flow_source(mcp_id, Some("mcp".to_string()), Some(parent_id)));

        let composed_summary = store.get_summary(composed_id)?;
        assert_eq!(composed_summary.source.as_deref(), Some("composer"));
        assert_eq!(composed_summary.parent_flow_id, Some(parent_id));

        let q_comp = store.query_flows(
            &FlowFilterQuery {
                search: Some("composer".to_string()),
                ..FlowFilterQuery::default()
            },
            &[],
        )?;
        assert_eq!(q_comp.total_matched, 1);
        assert_eq!(q_comp.flows[0].id, composed_id);

        let q_mcp = store.query_flows(
            &FlowFilterQuery {
                search: Some("mcp".to_string()),
                ..FlowFilterQuery::default()
            },
            &[],
        )?;
        assert_eq!(q_mcp.total_matched, 1);
        assert_eq!(q_mcp.flows[0].id, mcp_id);
        Ok(())
    }

    #[test]
    fn flow_client_and_user_agent_reads_only_in_memory_metadata_and_mark_body_truncated_persists()
    -> Result<(), Box<dyn std::error::Error>> {
        let store = FlowStore::new();
        let mut input = sample_input("api.mobile.dev", "/v1/feed");
        input.client_addr = "192.168.1.50:55123".to_string();
        input.request_headers.push((
            "User-Agent".to_string(),
            "ShopApp/4.2 CFNetwork/1496.0.7 Darwin/23.5.0".to_string(),
        ));
        let id = store.create_flow(input);
        store.set_response_head(
            id,
            200,
            vec![("Content-Encoding".to_string(), "gzip".to_string())],
            Some("application/json".to_string()),
            Some("gzip".to_string()),
            None,
            None,
        );
        // Write invalid gzip bytes so any attempted decompression would fail/cost CPU.
        store.append_body_chunk(id, BodyPart::Response, b"not-valid-gzip-payload")?;

        let (client_addr, ua) = store
            .flow_client_and_user_agent(id)
            .ok_or("expected metadata")?;
        assert_eq!(client_addr.as_deref(), Some("192.168.1.50:55123"));
        assert_eq!(
            ua.as_deref(),
            Some("ShopApp/4.2 CFNetwork/1496.0.7 Darwin/23.5.0")
        );
        assert!(store.flow_client_and_user_agent(9999).is_none());

        assert!(store.mark_body_truncated(id, BodyPart::Response, Some(1024)));
        let detail = store.get_detail(id)?;
        assert!(detail.response_body.truncated);
        assert_eq!(detail.response_body.total_wire_bytes, 1024);
        Ok(())
    }

    #[test]
    fn paused_aborted_state_transitions_and_body_replacement_advance_seq()
    -> Result<(), Box<dyn std::error::Error>> {
        let store = FlowStore::new();
        let id = store.create_flow(sample_input("api.bp.test", "/v1/orig"));
        let page0 = store.list_flows(0, 0, 10);
        let seq0 = page0.next_seq;

        let paused = store
            .set_flow_state(id, FlowState::Paused)
            .ok_or("expected paused summary")?;
        assert_eq!(paused.state, FlowState::Paused);
        let page1 = store.list_flows(seq0, 0, 10);
        assert_eq!(page1.flows.len(), 1);
        assert_eq!(page1.flows[0].state, FlowState::Paused);
        assert!(page1.next_seq > seq0);

        let updated = store
            .update_flow_request(
                id,
                "PUT".to_string(),
                "https".to_string(),
                "mutated.bp.test".to_string(),
                8443,
                "/v2/new".to_string(),
                vec![("X-Mutated".to_string(), "1".to_string())],
                None,
                Some(b"{\"edited\":true}"),
            )?
            .ok_or("expected updated summary")?;
        assert_eq!(updated.method, "PUT");
        assert_eq!(updated.host, "mutated.bp.test");
        assert_eq!(updated.port, 8443);
        assert_eq!(updated.path, "/v2/new");
        assert_eq!(updated.req_body_bytes, 15);

        let detail = store.get_detail(id)?;
        assert_eq!(
            detail.request_body.preview_utf8.as_deref(),
            Some("{\"edited\":true}")
        );

        assert!(store.replace_body(
            id,
            BodyPart::Response,
            b"{\"intercepted\":true}",
            None,
            None,
            false
        )?);
        let aborted = store
            .abort_flow(
                id,
                Some(504),
                42,
                FlowTiming::default(),
                Some("timed out".to_string()),
            )
            .ok_or("expected aborted summary")?;
        assert_eq!(aborted.state, FlowState::Aborted);
        assert_eq!(aborted.status_code, Some(504));
        Ok(())
    }

    #[test]
    fn update_flow_request_syncs_sni_on_cross_host_and_scheme_changes()
    -> Result<(), Box<dyn std::error::Error>> {
        let store = FlowStore::new();
        let id = store.create_flow(sample_input("orig.bp.test", "/v1/a"));
        store.set_sni(id, "orig.bp.test".to_string());

        // Path-only update on same host+scheme keeps existing SNI
        let same_host = store
            .update_flow_request(
                id,
                "GET".to_string(),
                "https".to_string(),
                "orig.bp.test".to_string(),
                443,
                "/v1/b".to_string(),
                Vec::new(),
                None,
                None,
            )?
            .ok_or("expected summary")?;
        assert_eq!(same_host.sni.as_deref(), Some("orig.bp.test"));

        // Cross-host HTTPS rewrite syncs SNI to new host
        let cross_https = store
            .update_flow_request(
                id,
                "GET".to_string(),
                "https".to_string(),
                "rewritten.bp.test".to_string(),
                8443,
                "/v2/b".to_string(),
                Vec::new(),
                None,
                None,
            )?
            .ok_or("expected summary")?;
        assert_eq!(cross_https.host, "rewritten.bp.test");
        assert_eq!(cross_https.sni.as_deref(), Some("rewritten.bp.test"));

        // Scheme downgrade HTTPS -> HTTP clears SNI
        let downgraded = store
            .update_flow_request(
                id,
                "GET".to_string(),
                "http".to_string(),
                "plain.bp.test".to_string(),
                8080,
                "/v3/c".to_string(),
                Vec::new(),
                None,
                None,
            )?
            .ok_or("expected summary")?;
        assert_eq!(downgraded.scheme, "http");
        assert_eq!(downgraded.host, "plain.bp.test");
        assert_eq!(downgraded.sni, None);
        Ok(())
    }

    #[test]
    fn stream_frame_ring_caps_at_10k_bumps_seq_and_cleans_up_on_evict_and_clear()
    -> Result<(), Box<dyn std::error::Error>> {
        use proxy_domain::{StreamDirection, StreamFrameKind, StreamFrameRecord};

        let store = FlowStore::with_config(StoreConfig {
            max_flows: 2,
            ..StoreConfig::default()
        })?;
        let id1 = store.create_flow(sample_input("ws.test", "/chat"));
        let seq_before = store.current_seq();
        let sum = store
            .set_stream_kind(id1, "websocket")
            .ok_or("missing summary")?;
        assert_eq!(sum.stream_kind.as_deref(), Some("websocket"));
        assert!(store.current_seq() > seq_before);

        // Append 10,005 frames -> total_frames == 10,005, ring holds last 10,000 (seq 6..=10,005)
        let batch: Vec<StreamFrameRecord> = (0..10_005u32)
            .map(|i| StreamFrameRecord {
                seq: 0,
                timestamp_unix_ms: u64::from(i),
                direction: StreamDirection::ServerToClient,
                kind: StreamFrameKind::WsText,
                byte_len: 2,
                sse_event_name: None,
                sse_event_id: None,
                close_code: None,
                payload_utf8: Some("hi".to_string()),
                payload_base64: None,
                payload_truncated: false,
            })
            .collect();
        assert!(store.append_stream_frames(id1, batch));
        let updated = store.get_summary(id1)?;
        assert_eq!(updated.stream_frame_count, 10_005);

        let resp = store
            .get_stream_frames(id1, 0, MAX_FRAMES_PER_FLOW)
            .ok_or("missing frames response")?;
        assert_eq!(resp.total_frames, 10_005);
        assert_eq!(resp.frames.len(), MAX_FRAMES_PER_FLOW);
        assert_eq!(resp.frames.first().map(|f| f.seq), Some(6));
        assert_eq!(resp.frames.last().map(|f| f.seq), Some(10_005));

        // Verify O(1) since_seq slicing across ring eviction boundaries
        let before_first = store
            .get_stream_frames(id1, 5, 3)
            .ok_or("missing frames response")?;
        assert_eq!(
            before_first
                .frames
                .iter()
                .map(|f| f.seq)
                .collect::<Vec<_>>(),
            vec![6, 7, 8]
        );
        let exact_first = store
            .get_stream_frames(id1, 6, 3)
            .ok_or("missing frames response")?;
        assert_eq!(
            exact_first.frames.iter().map(|f| f.seq).collect::<Vec<_>>(),
            vec![7, 8, 9]
        );
        let tail = store
            .get_stream_frames(id1, 10_003, 10)
            .ok_or("missing frames response")?;
        assert_eq!(
            tail.frames.iter().map(|f| f.seq).collect::<Vec<_>>(),
            vec![10_004, 10_005]
        );
        let at_end = store
            .get_stream_frames(id1, 10_005, 10)
            .ok_or("missing frames response")?;
        assert!(at_end.frames.is_empty());
        let past_end = store
            .get_stream_frames(id1, 99_999, 10)
            .ok_or("missing frames response")?;
        assert!(past_end.frames.is_empty());

        // Evict id1 by creating 2 more flows (max_flows = 2)
        let _id2 = store.create_flow(sample_input("a.test", "/1"));
        let _id3 = store.create_flow(sample_input("b.test", "/2"));
        assert!(store.get_stream_frames(id1, 0, 10).is_none());

        store.clear();
        assert!(store.is_empty());
        Ok(())
    }

    #[test]
    fn list_delta_indexed_seq_log_dedups_paginates_short_circuits_idle_and_survives_clear()
    -> Result<(), Box<dyn std::error::Error>> {
        let store = FlowStore::with_config(StoreConfig {
            max_flows: 8,
            ..StoreConfig::default()
        })?;

        let id1 = store.create_flow(sample_input("a.test", "/1"));
        let id2 = store.create_flow(sample_input("b.test", "/2"));
        let id3 = store.create_flow(sample_input("c.test", "/3"));

        // Update id1 AFTER id3 so id1 moves to the latest seq and must be deduplicated cleanly
        store.set_response_head(
            id1,
            200,
            Vec::new(),
            Some("application/json".into()),
            None,
            None,
            None,
        );

        let page1 = store.list_delta(0, 2);
        assert_eq!(page1.total, 3);
        assert_eq!(
            page1.flows.iter().map(|f| f.id).collect::<Vec<_>>(),
            vec![id2, id3]
        );
        assert!(page1.next_seq < store.current_seq());

        let page2 = store.list_delta(page1.next_seq, 2);
        assert_eq!(
            page2.flows.iter().map(|f| f.id).collect::<Vec<_>>(),
            vec![id1]
        );
        assert_eq!(page2.next_seq, store.current_seq());

        // Idle short-circuit returns empty delta with accurate total & next_seq
        let idle = store.list_delta(page2.next_seq, 100);
        assert!(idle.flows.is_empty());
        assert_eq!(idle.total, 3);
        assert_eq!(idle.next_seq, page2.next_seq);

        // Clear advances seq and reports total == 0
        store.clear();
        let after_clear = store.list_delta(page2.next_seq, 100);
        assert!(after_clear.flows.is_empty());
        assert_eq!(after_clear.total, 0);
        assert!(after_clear.next_seq > page2.next_seq);
        Ok(())
    }
}
