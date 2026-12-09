use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use boa_engine::property::Attribute;
use boa_engine::{
    Context, JsArgs, JsError, JsResult, JsString, JsValue, NativeFunction, Source, js_string,
};
use proxy_domain::{ScriptConsoleEntry, ScriptTestRequest, ScriptTestResponse};
use serde::{Deserialize, Serialize};
use tokio::sync::Semaphore;

use crate::proxy::now_unix_ms;

pub const MAX_SCRIPT_BODY_BYTES: usize = 4 * 1024 * 1024;
pub const SCRIPT_TIMEOUT_MS: u64 = 500;
const SCRIPT_LOOP_ITERATION_LIMIT: u64 = 100_000;
const SCRIPT_RECURSION_LIMIT: usize = 128;
const SCRIPT_STACK_SIZE_LIMIT: usize = 16_384;
const MAX_SCRIPT_LOGS: usize = 500;
const MAX_LOG_MESSAGE_BYTES: usize = 4 * 1024;
const MAX_SHARED_STATE_KEYS: usize = 1_024;
const MAX_SHARED_KEY_BYTES: usize = 1_024;
const MAX_SHARED_VALUE_BYTES: usize = 32 * 1024;
const MAX_CONCURRENT_SCRIPTS: usize = 16;

fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

/// Convert a Boa `JsString` into a bounded Rust `String`, checking `js_str.len()` (UTF-16 code
/// units) **before** materializing any Rust allocation so oversized JS strings cannot trigger OOM.
fn js_string_to_truncated_utf8(js_str: &JsString, max_bytes: usize) -> String {
    if js_str.len() <= max_bytes {
        return truncate_utf8_bytes(&js_str.to_std_string_escaped(), max_bytes);
    }
    let capped = js_str.get(..max_bytes).unwrap_or_else(|| js_str.clone());
    truncate_utf8_bytes(&capped.to_std_string_escaped(), max_bytes)
}

/// Convert a Boa `JsString` into a Rust `String` only if its UTF-16 code-unit length AND resulting
/// UTF-8 byte length are both within `max_bytes`. Checks `js_str.len()` **before** allocating!
fn js_string_to_checked_utf8(
    js_str: &JsString,
    max_bytes: usize,
    field_name: &str,
) -> Result<String, String> {
    if js_str.len() > max_bytes {
        return Err(format!(
            "script {field_name} exceeds maximum allowed size ({max_bytes} bytes)"
        ));
    }
    let out = js_str.to_std_string_escaped();
    if out.len() > max_bytes {
        return Err(format!(
            "script {field_name} exceeds maximum allowed size ({max_bytes} bytes)"
        ));
    }
    Ok(out)
}

#[derive(Debug, Default)]
pub struct ScriptLogRing {
    entries: Mutex<VecDeque<ScriptConsoleEntry>>,
}

impl ScriptLogRing {
    pub fn push(&self, flow_id: Option<u64>, rule_id: Option<String>, level: &str, message: &str) {
        let entry = ScriptConsoleEntry {
            timestamp_unix_ms: now_unix_ms(),
            flow_id,
            rule_id,
            level: match level {
                "warn" => "warn".to_string(),
                "error" => "error".to_string(),
                _ => "log".to_string(),
            },
            message: truncate_utf8_bytes(message, MAX_LOG_MESSAGE_BYTES),
        };
        let mut guard = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        if guard.len() >= MAX_SCRIPT_LOGS {
            guard.pop_front();
        }
        guard.push_back(entry);
    }

    pub fn push_entries(&self, entries: &[ScriptConsoleEntry]) {
        if entries.is_empty() {
            return;
        }
        let mut guard = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        for entry in entries {
            if guard.len() >= MAX_SCRIPT_LOGS {
                guard.pop_front();
            }
            guard.push_back(entry.clone());
        }
    }

    #[must_use]
    pub fn snapshot(&self) -> Vec<ScriptConsoleEntry> {
        let guard = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        guard.iter().cloned().collect()
    }

    pub fn clear(&self) {
        let mut guard = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        guard.clear();
    }
}

#[derive(Debug, Default)]
pub struct ScriptSharedState {
    map: Mutex<HashMap<String, String>>,
}

impl ScriptSharedState {
    #[must_use]
    pub fn get(&self, key: &str) -> Option<String> {
        let guard = self.map.lock().unwrap_or_else(PoisonError::into_inner);
        guard.get(key).cloned()
    }

    pub fn set(&self, key: &str, value: &str) -> bool {
        let k = truncate_utf8_bytes(key, MAX_SHARED_KEY_BYTES);
        if k.is_empty() {
            return false;
        }
        let v = truncate_utf8_bytes(value, MAX_SHARED_VALUE_BYTES);
        let mut guard = self.map.lock().unwrap_or_else(PoisonError::into_inner);
        if !guard.contains_key(&k) && guard.len() >= MAX_SHARED_STATE_KEYS {
            return false;
        }
        guard.insert(k, v);
        true
    }

    pub fn delete(&self, key: &str) -> bool {
        let mut guard = self.map.lock().unwrap_or_else(PoisonError::into_inner);
        guard.remove(key).is_some()
    }

    pub fn clear(&self) {
        let mut guard = self.map.lock().unwrap_or_else(PoisonError::into_inner);
        guard.clear();
    }
}

#[derive(Debug)]
pub struct ScriptEngine {
    pub logs: Arc<ScriptLogRing>,
    pub shared_state: Arc<ScriptSharedState>,
    permits: Arc<Semaphore>,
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
            logs: Arc::new(ScriptLogRing::default()),
            shared_state: Arc::new(ScriptSharedState::default()),
            permits: Arc::new(Semaphore::new(MAX_CONCURRENT_SCRIPTS)),
        }
    }

    #[cfg(test)]
    #[must_use]
    pub fn available_permits(&self) -> usize {
        self.permits.available_permits()
    }

    pub async fn run_on_request(
        &self,
        code: String,
        flow_id: Option<u64>,
        rule_id: Option<String>,
        input: ScriptRequestInput,
    ) -> ScriptRequestOutcome {
        let shared = Arc::clone(&self.shared_state);
        let logs_ring = Arc::clone(&self.logs);
        let rule_id_for_err = rule_id.clone();

        let Ok(Ok(permit)) = tokio::time::timeout(
            Duration::from_millis(SCRIPT_TIMEOUT_MS),
            Arc::clone(&self.permits).acquire_owned(),
        )
        .await
        else {
            logs_ring.push(
                flow_id,
                rule_id_for_err,
                "error",
                "script concurrency limit timed out (500ms)",
            );
            return ScriptRequestOutcome::fail_open(
                input,
                "script concurrency limit timed out (500ms)".to_string(),
            );
        };

        let input_clone = input.clone();
        let handle = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            exec_request_script_sync(&code, flow_id, rule_id, input_clone, &shared)
        });

        match tokio::time::timeout(Duration::from_millis(SCRIPT_TIMEOUT_MS), handle).await {
            Ok(Ok(outcome)) => {
                logs_ring.push_entries(&outcome.logs);
                if let Some(ref err) = outcome.error {
                    logs_ring.push(flow_id, rule_id_for_err, "error", err);
                }
                outcome
            }
            Ok(Err(join_err)) => {
                let msg = format!("script worker panicked or was cancelled: {join_err}");
                logs_ring.push(flow_id, rule_id_for_err, "error", &msg);
                ScriptRequestOutcome::fail_open(input, msg)
            }
            Err(_) => {
                let msg = format!("script execution exceeded {SCRIPT_TIMEOUT_MS}ms timeout");
                logs_ring.push(flow_id, rule_id_for_err, "error", &msg);
                ScriptRequestOutcome::fail_open(input, msg)
            }
        }
    }

    pub async fn run_on_response(
        &self,
        code: String,
        flow_id: Option<u64>,
        rule_id: Option<String>,
        req_input: ScriptRequestInput,
        res_input: ScriptResponseInput,
    ) -> ScriptResponseOutcome {
        let shared = Arc::clone(&self.shared_state);
        let logs_ring = Arc::clone(&self.logs);
        let rule_id_for_err = rule_id.clone();

        let Ok(Ok(permit)) = tokio::time::timeout(
            Duration::from_millis(SCRIPT_TIMEOUT_MS),
            Arc::clone(&self.permits).acquire_owned(),
        )
        .await
        else {
            let msg = "script concurrency limit timed out (500ms)".to_string();
            logs_ring.push(flow_id, rule_id_for_err, "error", &msg);
            return ScriptResponseOutcome::fail_open(res_input, msg);
        };

        let res_clone = res_input.clone();
        let handle = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            exec_response_script_sync(&code, flow_id, rule_id, req_input, res_clone, &shared)
        });

        match tokio::time::timeout(Duration::from_millis(SCRIPT_TIMEOUT_MS), handle).await {
            Ok(Ok(outcome)) => {
                logs_ring.push_entries(&outcome.logs);
                if let Some(ref err) = outcome.error {
                    logs_ring.push(flow_id, rule_id_for_err, "error", err);
                }
                outcome
            }
            Ok(Err(join_err)) => {
                let msg = format!("script worker panicked or was cancelled: {join_err}");
                logs_ring.push(flow_id, rule_id_for_err, "error", &msg);
                ScriptResponseOutcome::fail_open(res_input, msg)
            }
            Err(_) => {
                let msg = format!("script execution exceeded {SCRIPT_TIMEOUT_MS}ms timeout");
                logs_ring.push(flow_id, rule_id_for_err, "error", &msg);
                ScriptResponseOutcome::fail_open(res_input, msg)
            }
        }
    }

    pub async fn test_script(&self, req: ScriptTestRequest) -> ScriptTestResponse {
        let started = Instant::now();
        let phase = req.phase.trim().to_ascii_lowercase();
        let req_input = ScriptRequestInput {
            method: req.method.clone(),
            url: req.url.clone(),
            headers: req.request_headers.clone(),
            body: req.request_body.clone().unwrap_or_default(),
        };

        let Ok(Ok(permit)) = tokio::time::timeout(
            Duration::from_millis(SCRIPT_TIMEOUT_MS),
            Arc::clone(&self.permits).acquire_owned(),
        )
        .await
        else {
            let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
            return ScriptTestResponse {
                ok: false,
                error: Some("script concurrency limit timed out (500ms)".to_string()),
                duration_ms,
                short_circuited_response: false,
                method: req.method,
                url: req.url,
                request_headers: req.request_headers,
                request_body: req.request_body,
                status_code: req.status_code,
                response_headers: req.response_headers,
                response_body: req.response_body,
                logs: Vec::new(),
            };
        };

        if phase == "response" {
            let res_input = ScriptResponseInput {
                status: req.status_code.unwrap_or(200),
                headers: req.response_headers.clone(),
                body: req.response_body.clone().unwrap_or_default(),
            };
            let shared = Arc::clone(&self.shared_state);
            let code = req.code.clone();
            let req_in = req_input.clone();
            let res_in = res_input.clone();
            let handle = tokio::task::spawn_blocking(move || {
                let _permit = permit;
                exec_response_script_sync(
                    &code,
                    None,
                    Some("script-test".to_string()),
                    req_in,
                    res_in,
                    &shared,
                )
            });
            let outcome = match tokio::time::timeout(
                Duration::from_millis(SCRIPT_TIMEOUT_MS),
                handle,
            )
            .await
            {
                Ok(Ok(o)) => o,
                Ok(Err(e)) => ScriptResponseOutcome::fail_open(
                    res_input,
                    format!("script test worker failed: {e}"),
                ),
                Err(_) => ScriptResponseOutcome::fail_open(
                    res_input,
                    format!("script execution exceeded {SCRIPT_TIMEOUT_MS}ms timeout"),
                ),
            };
            let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
            ScriptTestResponse {
                ok: outcome.error.is_none(),
                error: outcome.error,
                duration_ms,
                short_circuited_response: false,
                method: req.method,
                url: req.url,
                request_headers: req.request_headers,
                request_body: req.request_body,
                status_code: Some(outcome.status),
                response_headers: outcome.headers,
                response_body: if outcome.body_mutated {
                    Some(outcome.body)
                } else {
                    req.response_body
                },
                logs: outcome.logs,
            }
        } else {
            let shared = Arc::clone(&self.shared_state);
            let code = req.code.clone();
            let req_in = req_input.clone();
            let handle = tokio::task::spawn_blocking(move || {
                let _permit = permit;
                exec_request_script_sync(
                    &code,
                    None,
                    Some("script-test".to_string()),
                    req_in,
                    &shared,
                )
            });
            let outcome = match tokio::time::timeout(
                Duration::from_millis(SCRIPT_TIMEOUT_MS),
                handle,
            )
            .await
            {
                Ok(Ok(o)) => o,
                Ok(Err(e)) => ScriptRequestOutcome::fail_open(
                    req_input,
                    format!("script test worker failed: {e}"),
                ),
                Err(_) => ScriptRequestOutcome::fail_open(
                    req_input,
                    format!("script execution exceeded {SCRIPT_TIMEOUT_MS}ms timeout"),
                ),
            };
            let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
            if let Some(synth) = outcome.short_circuit {
                ScriptTestResponse {
                    ok: outcome.error.is_none(),
                    error: outcome.error,
                    duration_ms,
                    short_circuited_response: true,
                    method: outcome.method,
                    url: outcome.url,
                    request_headers: outcome.headers,
                    request_body: if outcome.body_mutated {
                        Some(outcome.body)
                    } else {
                        req.request_body
                    },
                    status_code: Some(synth.status),
                    response_headers: synth.headers,
                    response_body: Some(synth.body),
                    logs: outcome.logs,
                }
            } else {
                ScriptTestResponse {
                    ok: outcome.error.is_none(),
                    error: outcome.error,
                    duration_ms,
                    short_circuited_response: false,
                    method: outcome.method,
                    url: outcome.url,
                    request_headers: outcome.headers,
                    request_body: if outcome.body_mutated {
                        Some(outcome.body)
                    } else {
                        req.request_body
                    },
                    status_code: req.status_code,
                    response_headers: req.response_headers,
                    response_body: req.response_body,
                    logs: outcome.logs,
                }
            }
        }
    }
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

impl ScriptRequestOutcome {
    fn fail_open(input: ScriptRequestInput, err: String) -> Self {
        Self {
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
            error: Some(err),
        }
    }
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

impl ScriptResponseOutcome {
    fn fail_open(input: ScriptResponseInput, err: String) -> Self {
        Self {
            ran_callback: false,
            mutated: false,
            status: input.status,
            headers: input.headers,
            headers_mutated: false,
            body: input.body,
            body_mutated: false,
            logs: Vec::new(),
            error: Some(err),
        }
    }
}

#[derive(Debug, Deserialize)]
struct JsRequestBridgeMeta {
    ran: bool,
    method: String,
    url: String,
    headers: Vec<(String, String)>,
    responded: bool,
    respond_status: u16,
    respond_headers: Vec<(String, String)>,
}

#[derive(Debug, Deserialize)]
struct JsResponseBridgeMeta {
    ran: bool,
    status: u16,
    headers: Vec<(String, String)>,
}

const JS_PRELUDE: &str = r#"
(function () {
  var __MAX_STR_LEN = 4194304;
  var __MAX_LOG_ARG_LEN = 4096;
  var __MAX_HEADERS = 512;
  var __origRepeat = String.prototype.repeat;
  if (typeof __origRepeat === "function") {
    Object.defineProperty(String.prototype, "repeat", {
      configurable: false,
      writable: false,
      value: function (count) {
        if (this === null || this === undefined) {
          throw new TypeError("String.prototype.repeat called on null or undefined");
        }
        var s = String(this);
        var n = Number(count);
        if (n !== n) n = 0;
        if (n < 0 || !isFinite(n)) {
          throw new RangeError("Invalid count value");
        }
        n = Math.floor(n);
        if (s.length > 0 && n > 0 && s.length * n > __MAX_STR_LEN) {
          throw new RangeError("String.prototype.repeat exceeds maximum allowed script string size (4 MiB)");
        }
        return __origRepeat.call(s, n);
      }
    });
  }
  function __formatArg(a) {
    if (typeof a === "string") {
      return a.length > __MAX_LOG_ARG_LEN ? a.slice(0, __MAX_LOG_ARG_LEN) : a;
    }
    if (a === undefined) return "undefined";
    if (a === null) return "null";
    if (typeof a === "object") {
      try {
        var j = JSON.stringify(a);
        return j && j.length > __MAX_LOG_ARG_LEN ? j.slice(0, __MAX_LOG_ARG_LEN) : j;
      } catch (_) {
        var sv = String(a);
        return sv.length > __MAX_LOG_ARG_LEN ? sv.slice(0, __MAX_LOG_ARG_LEN) : sv;
      }
    }
    var s = String(a);
    return s.length > __MAX_LOG_ARG_LEN ? s.slice(0, __MAX_LOG_ARG_LEN) : s;
  }
  globalThis.console = {
    log: function () {
      var parts = [];
      for (var i = 0; i < arguments.length && i < 32; i++) parts.push(__formatArg(arguments[i]));
      __netpane_log("log", parts.join(" "));
    },
    warn: function () {
      var parts = [];
      for (var i = 0; i < arguments.length && i < 32; i++) parts.push(__formatArg(arguments[i]));
      __netpane_log("warn", parts.join(" "));
    },
    error: function () {
      var parts = [];
      for (var i = 0; i < arguments.length && i < 32; i++) parts.push(__formatArg(arguments[i]));
      __netpane_log("error", parts.join(" "));
    },
  };
  globalThis.sharedState = {
    get: function (k) {
      return __netpane_shared_get(String(k));
    },
    set: function (k, v) {
      __netpane_shared_set(String(k), v === undefined || v === null ? "" : String(v));
    },
    delete: function (k) {
      return __netpane_shared_delete(String(k));
    },
    clear: function () {
      __netpane_shared_clear();
    },
  };
  globalThis.__netpane_makeHeadersObj = function (pairs) {
    var obj = {};
    for (var i = 0; i < pairs.length; i++) {
      var k = String(pairs[i][0]);
      var v = String(pairs[i][1]);
      obj[k] = v;
    }
    return obj;
  };
  globalThis.__netpane_attachHeaderHelpers = function (target) {
    target.getHeader = function (name) {
      var needle = String(name).toLowerCase();
      var keys = Object.keys(this.headers || {});
      for (var i = 0; i < keys.length; i++) {
        if (keys[i].toLowerCase() === needle) return this.headers[keys[i]];
      }
      return undefined;
    };
    target.setHeader = function (name, value) {
      if (!this.headers || typeof this.headers !== "object") this.headers = {};
      var needle = String(name).toLowerCase();
      var keys = Object.keys(this.headers);
      for (var i = 0; i < keys.length; i++) {
        if (keys[i].toLowerCase() === needle && keys[i] !== String(name)) {
          delete this.headers[keys[i]];
        }
      }
      this.headers[String(name)] = String(value);
    };
    target.removeHeader = function (name) {
      if (!this.headers || typeof this.headers !== "object") return;
      var needle = String(name).toLowerCase();
      var keys = Object.keys(this.headers);
      for (var i = 0; i < keys.length; i++) {
        if (keys[i].toLowerCase() === needle) {
          delete this.headers[keys[i]];
        }
      }
    };
    target.json = function () {
      return JSON.parse(this.body || "null");
    };
    target.getJson = function () {
      return this.json();
    };
    target.setJson = function (val) {
      this.body = JSON.stringify(val);
      this.setHeader("content-type", "application/json");
    };
  };
  globalThis.__netpane_headersToPairs = function (obj) {
    var out = [];
    if (!obj || typeof obj !== "object") return out;
    var keys = Object.keys(obj);
    for (var i = 0; i < keys.length && out.length < __MAX_HEADERS; i++) {
      var v = obj[keys[i]];
      if (v !== undefined && v !== null) {
        out.push([String(keys[i]), String(v)]);
      }
    }
    return out;
  };
})();
"#;

struct ScriptHostContext {
    flow_id: Option<u64>,
    rule_id: Option<String>,
    shared: Arc<ScriptSharedState>,
    local_logs: Arc<Mutex<Vec<ScriptConsoleEntry>>>,
}

fn create_sandboxed_context(
    flow_id: Option<u64>,
    rule_id: Option<String>,
    shared: &Arc<ScriptSharedState>,
    local_logs: &Arc<Mutex<Vec<ScriptConsoleEntry>>>,
) -> Result<Context, String> {
    let mut context = Context::default();
    context
        .runtime_limits_mut()
        .set_loop_iteration_limit(SCRIPT_LOOP_ITERATION_LIMIT);
    context
        .runtime_limits_mut()
        .set_recursion_limit(SCRIPT_RECURSION_LIMIT);
    context
        .runtime_limits_mut()
        .set_stack_size_limit(SCRIPT_STACK_SIZE_LIMIT);

    context.insert_data(ScriptHostContext {
        flow_id,
        rule_id,
        shared: Arc::clone(shared),
        local_logs: Arc::clone(local_logs),
    });

    // __netpane_log(level, message)
    let log_fn = NativeFunction::from_fn_ptr(|_this, args, ctx| -> JsResult<JsValue> {
        let level_js = args.get_or_undefined(0).to_string(ctx)?;
        let msg_js = args.get_or_undefined(1).to_string(ctx)?;
        let level = js_string_to_truncated_utf8(&level_js, 16);
        let msg = js_string_to_truncated_utf8(&msg_js, MAX_LOG_MESSAGE_BYTES);
        if let Some(host) = ctx.get_data::<ScriptHostContext>() {
            let entry = ScriptConsoleEntry {
                timestamp_unix_ms: now_unix_ms(),
                flow_id: host.flow_id,
                rule_id: host.rule_id.clone(),
                level: match level.as_str() {
                    "warn" => "warn".to_string(),
                    "error" => "error".to_string(),
                    _ => "log".to_string(),
                },
                message: msg,
            };
            let mut guard = host
                .local_logs
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if guard.len() < MAX_SCRIPT_LOGS {
                guard.push(entry);
            }
        }
        Ok(JsValue::undefined())
    });
    context
        .register_global_builtin_callable(js_string!("__netpane_log"), 2, log_fn)
        .map_err(|e| format!("failed to register __netpane_log: {e}"))?;

    // __netpane_shared_get
    let get_fn = NativeFunction::from_fn_ptr(|_this, args, ctx| -> JsResult<JsValue> {
        let key_js = args.get_or_undefined(0).to_string(ctx)?;
        if key_js.len() > MAX_SHARED_KEY_BYTES {
            return Ok(JsValue::undefined());
        }
        let key = key_js.to_std_string_escaped();
        let val = ctx
            .get_data::<ScriptHostContext>()
            .and_then(|host| host.shared.get(&key));
        match val {
            Some(v) => Ok(JsValue::from(JsString::from(v))),
            None => Ok(JsValue::undefined()),
        }
    });
    context
        .register_global_builtin_callable(js_string!("__netpane_shared_get"), 1, get_fn)
        .map_err(|e| format!("failed to register __netpane_shared_get: {e}"))?;

    // __netpane_shared_set
    let set_fn = NativeFunction::from_fn_ptr(|_this, args, ctx| -> JsResult<JsValue> {
        let key_js = args.get_or_undefined(0).to_string(ctx)?;
        let val_js = args.get_or_undefined(1).to_string(ctx)?;
        let key = js_string_to_truncated_utf8(&key_js, MAX_SHARED_KEY_BYTES);
        let val = js_string_to_truncated_utf8(&val_js, MAX_SHARED_VALUE_BYTES);
        let ok = ctx
            .get_data::<ScriptHostContext>()
            .is_some_and(|host| host.shared.set(&key, &val));
        Ok(JsValue::from(ok))
    });
    context
        .register_global_builtin_callable(js_string!("__netpane_shared_set"), 2, set_fn)
        .map_err(|e| format!("failed to register __netpane_shared_set: {e}"))?;

    // __netpane_shared_delete
    let del_fn = NativeFunction::from_fn_ptr(|_this, args, ctx| -> JsResult<JsValue> {
        let key_js = args.get_or_undefined(0).to_string(ctx)?;
        if key_js.len() > MAX_SHARED_KEY_BYTES {
            return Ok(JsValue::from(false));
        }
        let key = key_js.to_std_string_escaped();
        let deleted = ctx
            .get_data::<ScriptHostContext>()
            .is_some_and(|host| host.shared.delete(&key));
        Ok(JsValue::from(deleted))
    });
    context
        .register_global_builtin_callable(js_string!("__netpane_shared_delete"), 1, del_fn)
        .map_err(|e| format!("failed to register __netpane_shared_delete: {e}"))?;

    // __netpane_shared_clear
    let clr_fn = NativeFunction::from_fn_ptr(|_this, _args, ctx| -> JsResult<JsValue> {
        if let Some(host) = ctx.get_data::<ScriptHostContext>() {
            host.shared.clear();
        }
        Ok(JsValue::undefined())
    });
    context
        .register_global_builtin_callable(js_string!("__netpane_shared_clear"), 0, clr_fn)
        .map_err(|e| format!("failed to register __netpane_shared_clear: {e}"))?;

    // btoa(str)
    let btoa_fn = NativeFunction::from_fn_ptr(|_this, args, ctx| -> JsResult<JsValue> {
        let s_js = args.get_or_undefined(0).to_string(ctx)?;
        if s_js.len() > MAX_SCRIPT_BODY_BYTES {
            return Err(JsError::from_opaque(JsValue::from(js_string!(
                "RangeError: btoa input exceeds maximum script body size (4 MiB)"
            ))));
        }
        let s = s_js.to_std_string_escaped();
        let mut bytes = Vec::with_capacity(s.len());
        for ch in s.chars() {
            let code = ch as u32;
            if code > 0xFF {
                return Err(JsError::from_opaque(JsValue::from(js_string!(
                    "InvalidCharacterError: btoa input contains character outside Latin1 range"
                ))));
            }
            bytes.push(code as u8);
        }
        Ok(JsValue::from(JsString::from(BASE64_STANDARD.encode(bytes))))
    });
    context
        .register_global_builtin_callable(js_string!("btoa"), 1, btoa_fn)
        .map_err(|e| format!("failed to register btoa: {e}"))?;

    // atob(b64)
    let atob_fn = NativeFunction::from_fn_ptr(|_this, args, ctx| -> JsResult<JsValue> {
        let raw_js = args.get_or_undefined(0).to_string(ctx)?;
        if raw_js.len() > MAX_SCRIPT_BODY_BYTES.saturating_mul(2) {
            return Err(JsError::from_opaque(JsValue::from(js_string!(
                "RangeError: atob input exceeds maximum allowed size"
            ))));
        }
        let raw = raw_js.to_std_string_escaped();
        let cleaned: String = raw
            .chars()
            .filter(|c| !matches!(c, ' ' | '\t' | '\n' | '\r' | '\x0C'))
            .collect();
        let decoded = BASE64_STANDARD.decode(&cleaned).map_err(|_| {
            JsError::from_opaque(JsValue::from(js_string!(
                "InvalidCharacterError: invalid base64 string in atob"
            )))
        })?;
        if decoded.len() > MAX_SCRIPT_BODY_BYTES {
            return Err(JsError::from_opaque(JsValue::from(js_string!(
                "RangeError: atob output exceeds maximum script body size (4 MiB)"
            ))));
        }
        let text: String = decoded.into_iter().map(char::from).collect();
        Ok(JsValue::from(JsString::from(text)))
    });
    context
        .register_global_builtin_callable(js_string!("atob"), 1, atob_fn)
        .map_err(|e| format!("failed to register atob: {e}"))?;

    context
        .eval(Source::from_bytes(JS_PRELUDE.as_bytes()))
        .map_err(|e| format!("failed to initialize script prelude: {e}"))?;

    Ok(context)
}

fn reconcile_headers(
    original: &[(String, String)],
    js_final: &[(String, String)],
) -> (Vec<(String, String)>, bool) {
    // Build initial JS view (last-value map as JS saw it) to detect actual changes.
    let mut initial_map: HashMap<String, (String, String)> = HashMap::new();
    for (k, v) in original {
        initial_map.insert(k.to_ascii_lowercase(), (k.clone(), v.clone()));
    }

    let mut final_map: HashMap<String, (String, String)> = HashMap::new();
    let mut final_order: Vec<String> = Vec::with_capacity(js_final.len());
    for (k, v) in js_final {
        let lower = k.to_ascii_lowercase();
        if !final_map.contains_key(&lower) {
            final_order.push(lower.clone());
        }
        final_map.insert(lower, (k.clone(), v.clone()));
    }

    let mut mutated = false;
    let mut out = Vec::with_capacity(original.len().max(js_final.len()));
    let mut emitted_lower: HashSet<String> = HashSet::new();

    for (orig_k, orig_v) in original {
        let lower = orig_k.to_ascii_lowercase();
        match final_map.get(&lower) {
            None => {
                mutated = true;
            }
            Some((fin_k, fin_v)) => {
                let init_val = initial_map.get(&lower).map(|(_, v)| v.as_str());
                if init_val == Some(fin_v.as_str()) {
                    // Header was not changed by JS: preserve original entries (including duplicates & casing)
                    out.push((orig_k.clone(), orig_v.clone()));
                    emitted_lower.insert(lower);
                } else {
                    mutated = true;
                    if emitted_lower.insert(lower) {
                        out.push((fin_k.clone(), fin_v.clone()));
                    }
                }
            }
        }
    }

    for lower in final_order {
        if let Some((fin_k, fin_v)) = final_map.get(&lower)
            && emitted_lower.insert(lower)
        {
            mutated = true;
            out.push((fin_k.clone(), fin_v.clone()));
        }
    }

    (out, mutated)
}

fn exec_request_script_sync(
    code: &str,
    flow_id: Option<u64>,
    rule_id: Option<String>,
    input: ScriptRequestInput,
    shared: &Arc<ScriptSharedState>,
) -> ScriptRequestOutcome {
    let local_logs = Arc::new(Mutex::new(Vec::new()));
    let mut context = match create_sandboxed_context(flow_id, rule_id.clone(), shared, &local_logs)
    {
        Ok(c) => c,
        Err(err) => {
            return ScriptRequestOutcome {
                logs: local_logs
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .clone(),
                ..ScriptRequestOutcome::fail_open(input, err)
            };
        }
    };

    let init_payload = serde_json::json!({
        "flowId": flow_id,
        "ruleId": rule_id,
        "method": input.method,
        "url": input.url,
        "headers": input.headers,
        "body": input.body,
    });
    let init_json = serde_json::to_string(&init_payload).unwrap_or_else(|_| "{}".to_string());
    if let Err(err) = context.register_global_property(
        js_string!("__netpane_input_json"),
        JsValue::from(JsString::from(init_json)),
        Attribute::WRITABLE | Attribute::CONFIGURABLE,
    ) {
        return ScriptRequestOutcome {
            logs: local_logs
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone(),
            ..ScriptRequestOutcome::fail_open(input, format!("failed to inject input: {err}"))
        };
    }

    if let Err(err) = context.eval(Source::from_bytes(code.as_bytes())) {
        return ScriptRequestOutcome {
            logs: local_logs
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone(),
            ..ScriptRequestOutcome::fail_open(input, format!("script error: {err}"))
        };
    }

    let invoke_js = r#"
(function () {
  var inp = JSON.parse(__netpane_input_json);
  var responded = false;
  var respStatus = 200;
  var respHeaders = {};
  var respBody = "";
  var req = {
    method: inp.method,
    url: inp.url,
    headers: __netpane_makeHeadersObj(inp.headers),
    body: inp.body,
    respondWith: function (spec) {
      responded = true;
      spec = spec || {};
      respStatus = typeof spec.status === "number" ? spec.status : 200;
      respHeaders = {};
      if (spec.headers && typeof spec.headers === "object") {
        var ks = Object.keys(spec.headers);
        for (var i = 0; i < ks.length; i++) {
          respHeaders[ks[i]] = String(spec.headers[ks[i]]);
        }
      }
      if (spec.json !== undefined) {
        respBody = JSON.stringify(spec.json);
        var hasCt = false;
        var hks = Object.keys(respHeaders);
        for (var j = 0; j < hks.length; j++) {
          if (hks[j].toLowerCase() === "content-type") hasCt = true;
        }
        if (!hasCt) respHeaders["content-type"] = "application/json";
      } else if (spec.body !== undefined && spec.body !== null) {
        respBody = String(spec.body);
      } else {
        respBody = "";
      }
      if (respBody.length > 4194304) {
        throw new RangeError("respondWith body exceeds maximum allowed size (4 MiB)");
      }
    }
  };
  __netpane_attachHeaderHelpers(req);
  var ctx = {
    flowId: inp.flowId,
    ruleId: inp.ruleId,
    shared: globalThis.sharedState,
    sharedState: globalThis.sharedState
  };
  var ran = false;
  if (typeof onRequest === "function") {
    ran = true;
    var ret = onRequest(ctx, req);
    if (ret && typeof ret === "object") {
      if (ret.method !== undefined) req.method = String(ret.method);
      if (ret.url !== undefined) req.url = String(ret.url);
      if (ret.headers && typeof ret.headers === "object") req.headers = ret.headers;
      if (ret.body !== undefined) req.body = String(ret.body);
    }
  }
  return {
    meta_json: JSON.stringify({
      ran: ran,
      method: String(req.method || inp.method),
      url: String(req.url || inp.url),
      headers: __netpane_headersToPairs(req.headers),
      responded: responded,
      respond_status: respStatus,
      respond_headers: __netpane_headersToPairs(respHeaders)
    }),
    body: req.body === undefined || req.body === null ? "" : String(req.body),
    respond_body: responded ? (respBody === undefined || respBody === null ? "" : String(respBody)) : ""
  };
})()
"#;

    let result_val = match context.eval(Source::from_bytes(invoke_js.as_bytes())) {
        Ok(v) => v,
        Err(err) => {
            return ScriptRequestOutcome {
                logs: local_logs
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .clone(),
                ..ScriptRequestOutcome::fail_open(input, format!("onRequest error: {err}"))
            };
        }
    };

    let Some(result_obj) = result_val.as_object() else {
        return ScriptRequestOutcome {
            logs: local_logs
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone(),
            ..ScriptRequestOutcome::fail_open(
                input,
                "failed to read onRequest result: expected object".to_string(),
            )
        };
    };

    let extract_field = |ctx: &mut Context, name: &str, label: &str| -> Result<String, String> {
        let val = result_obj
            .get(JsString::from(name), ctx)
            .map_err(|e| format!("failed to read onRequest {label}: {e}"))?;
        let js_str = val
            .to_string(ctx)
            .map_err(|e| format!("failed to stringify onRequest {label}: {e}"))?;
        js_string_to_checked_utf8(&js_str, MAX_SCRIPT_BODY_BYTES, label)
    };

    let meta_json = match extract_field(&mut context, "meta_json", "metadata") {
        Ok(s) => s,
        Err(err) => {
            return ScriptRequestOutcome {
                logs: local_logs
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .clone(),
                ..ScriptRequestOutcome::fail_open(input, err)
            };
        }
    };
    let out_body = match extract_field(&mut context, "body", "req.body") {
        Ok(s) => s,
        Err(err) => {
            return ScriptRequestOutcome {
                logs: local_logs
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .clone(),
                ..ScriptRequestOutcome::fail_open(input, err)
            };
        }
    };
    let out_respond_body = match extract_field(&mut context, "respond_body", "respondWith body") {
        Ok(s) => s,
        Err(err) => {
            return ScriptRequestOutcome {
                logs: local_logs
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .clone(),
                ..ScriptRequestOutcome::fail_open(input, err)
            };
        }
    };

    let parsed: JsRequestBridgeMeta = match serde_json::from_str(&meta_json) {
        Ok(p) => p,
        Err(err) => {
            return ScriptRequestOutcome {
                logs: local_logs
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .clone(),
                ..ScriptRequestOutcome::fail_open(
                    input,
                    format!("failed to parse onRequest output: {err}"),
                )
            };
        }
    };

    let logs = local_logs
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    let (headers, headers_mutated) = reconcile_headers(&input.headers, &parsed.headers);
    let body_mutated = out_body != input.body;
    let method_mutated = parsed.method != input.method;
    let url_mutated = parsed.url != input.url;

    let short_circuit = if parsed.responded {
        let status = if (100..=599).contains(&parsed.respond_status) {
            parsed.respond_status
        } else {
            200
        };
        Some(ScriptShortCircuitResponse {
            status,
            headers: parsed.respond_headers,
            body: out_respond_body,
        })
    } else {
        None
    };

    let mutated =
        method_mutated || url_mutated || headers_mutated || body_mutated || short_circuit.is_some();

    ScriptRequestOutcome {
        ran_callback: parsed.ran,
        mutated,
        method: parsed.method,
        url: parsed.url,
        headers,
        headers_mutated,
        body: out_body,
        body_mutated,
        short_circuit,
        logs,
        error: None,
    }
}

fn exec_response_script_sync(
    code: &str,
    flow_id: Option<u64>,
    rule_id: Option<String>,
    req_input: ScriptRequestInput,
    res_input: ScriptResponseInput,
    shared: &Arc<ScriptSharedState>,
) -> ScriptResponseOutcome {
    let local_logs = Arc::new(Mutex::new(Vec::new()));
    let mut context = match create_sandboxed_context(flow_id, rule_id.clone(), shared, &local_logs)
    {
        Ok(c) => c,
        Err(err) => {
            return ScriptResponseOutcome {
                logs: local_logs
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .clone(),
                ..ScriptResponseOutcome::fail_open(res_input, err)
            };
        }
    };

    let init_payload = serde_json::json!({
        "flowId": flow_id,
        "ruleId": rule_id,
        "req": {
            "method": req_input.method,
            "url": req_input.url,
            "headers": req_input.headers,
            "body": req_input.body,
        },
        "res": {
            "status": res_input.status,
            "headers": res_input.headers,
            "body": res_input.body,
        }
    });
    let init_json = serde_json::to_string(&init_payload).unwrap_or_else(|_| "{}".to_string());
    if let Err(err) = context.register_global_property(
        js_string!("__netpane_input_json"),
        JsValue::from(JsString::from(init_json)),
        Attribute::WRITABLE | Attribute::CONFIGURABLE,
    ) {
        return ScriptResponseOutcome {
            logs: local_logs
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone(),
            ..ScriptResponseOutcome::fail_open(res_input, format!("failed to inject input: {err}"))
        };
    }

    if let Err(err) = context.eval(Source::from_bytes(code.as_bytes())) {
        return ScriptResponseOutcome {
            logs: local_logs
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone(),
            ..ScriptResponseOutcome::fail_open(res_input, format!("script error: {err}"))
        };
    }

    let invoke_js = r#"
(function () {
  var inp = JSON.parse(__netpane_input_json);
  var req = {
    method: inp.req.method,
    url: inp.req.url,
    headers: __netpane_makeHeadersObj(inp.req.headers),
    body: inp.req.body
  };
  __netpane_attachHeaderHelpers(req);
  var res = {
    status: inp.res.status,
    headers: __netpane_makeHeadersObj(inp.res.headers),
    body: inp.res.body
  };
  __netpane_attachHeaderHelpers(res);
  var ctx = {
    flowId: inp.flowId,
    ruleId: inp.ruleId,
    shared: globalThis.sharedState,
    sharedState: globalThis.sharedState
  };
  var ran = false;
  if (typeof onResponse === "function") {
    ran = true;
    var ret = onResponse(ctx, req, res);
    if (ret && typeof ret === "object") {
      if (typeof ret.status === "number") res.status = ret.status;
      if (ret.headers && typeof ret.headers === "object") res.headers = ret.headers;
      if (ret.body !== undefined) res.body = String(ret.body);
    }
  }
  return {
    meta_json: JSON.stringify({
      ran: ran,
      status: typeof res.status === "number" ? Math.trunc(res.status) : inp.res.status,
      headers: __netpane_headersToPairs(res.headers)
    }),
    body: res.body === undefined || res.body === null ? "" : String(res.body)
  };
})()
"#;

    let result_val = match context.eval(Source::from_bytes(invoke_js.as_bytes())) {
        Ok(v) => v,
        Err(err) => {
            return ScriptResponseOutcome {
                logs: local_logs
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .clone(),
                ..ScriptResponseOutcome::fail_open(res_input, format!("onResponse error: {err}"))
            };
        }
    };

    let Some(result_obj) = result_val.as_object() else {
        return ScriptResponseOutcome {
            logs: local_logs
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone(),
            ..ScriptResponseOutcome::fail_open(
                res_input,
                "failed to read onResponse result: expected object".to_string(),
            )
        };
    };

    let extract_field = |ctx: &mut Context, name: &str, label: &str| -> Result<String, String> {
        let val = result_obj
            .get(JsString::from(name), ctx)
            .map_err(|e| format!("failed to read onResponse {label}: {e}"))?;
        let js_str = val
            .to_string(ctx)
            .map_err(|e| format!("failed to stringify onResponse {label}: {e}"))?;
        js_string_to_checked_utf8(&js_str, MAX_SCRIPT_BODY_BYTES, label)
    };

    let meta_json = match extract_field(&mut context, "meta_json", "metadata") {
        Ok(s) => s,
        Err(err) => {
            return ScriptResponseOutcome {
                logs: local_logs
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .clone(),
                ..ScriptResponseOutcome::fail_open(res_input, err)
            };
        }
    };
    let out_body = match extract_field(&mut context, "body", "res.body") {
        Ok(s) => s,
        Err(err) => {
            return ScriptResponseOutcome {
                logs: local_logs
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .clone(),
                ..ScriptResponseOutcome::fail_open(res_input, err)
            };
        }
    };

    let parsed: JsResponseBridgeMeta = match serde_json::from_str(&meta_json) {
        Ok(p) => p,
        Err(err) => {
            return ScriptResponseOutcome {
                logs: local_logs
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .clone(),
                ..ScriptResponseOutcome::fail_open(
                    res_input,
                    format!("failed to parse onResponse output: {err}"),
                )
            };
        }
    };

    let logs = local_logs
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    let (headers, headers_mutated) = reconcile_headers(&res_input.headers, &parsed.headers);
    let status = if (100..=599).contains(&parsed.status) {
        parsed.status
    } else {
        res_input.status
    };
    let status_mutated = status != res_input.status;
    let body_mutated = out_body != res_input.body;
    let mutated = status_mutated || headers_mutated || body_mutated;

    ScriptResponseOutcome {
        ran_callback: parsed.ran,
        mutated,
        status,
        headers,
        headers_mutated,
        body: out_body,
        body_mutated,
        logs,
        error: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn executes_on_request_mutation_shared_state_atob_btoa_and_console() {
        let engine = ScriptEngine::new();
        let code = r#"
function onRequest(ctx, req) {
  const prev = Number(sharedState.get("hits") || "0");
  ctx.shared.set("hits", String(prev + 1));
  const decoded = atob(btoa("netpane-ok"));
  req.setHeader("X-Script-Hits", ctx.sharedState.get("hits"));
  req.setHeader("X-Decoded", decoded);
  const body = req.getJson();
  body.injected = true;
  req.setJson(body);
  console.log("mutated flow", ctx.flowId);
}
"#;
        let out = engine
            .run_on_request(
                code.to_string(),
                Some(42),
                Some("r-script".to_string()),
                ScriptRequestInput {
                    method: "POST".to_string(),
                    url: "https://api.example.com/v1/test".to_string(),
                    headers: vec![("Content-Type".to_string(), "application/json".to_string())],
                    body: r#"{"a":1}"#.to_string(),
                },
            )
            .await;

        assert!(out.error.is_none(), "unexpected error: {:?}", out.error);
        assert!(out.ran_callback);
        assert!(out.mutated);
        assert!(out.body_mutated);
        assert!(
            out.headers
                .iter()
                .any(|(k, v)| k == "X-Script-Hits" && v == "1")
        );
        assert!(
            out.headers
                .iter()
                .any(|(k, v)| k == "X-Decoded" && v == "netpane-ok")
        );
        assert!(out.body.contains("\"injected\":true"));
        assert_eq!(engine.logs.snapshot().len(), 1);
        assert!(
            engine.logs.snapshot()[0]
                .message
                .contains("mutated flow 42")
        );
    }

    #[tokio::test]
    async fn infinite_loop_aborts_quickly_via_boa_runtime_limit() {
        let engine = ScriptEngine::new();
        let started = Instant::now();
        let out = engine
            .run_on_request(
                "function onRequest(ctx, req) { while (true) {} }".to_string(),
                Some(7),
                Some("r-loop".to_string()),
                ScriptRequestInput {
                    method: "GET".to_string(),
                    url: "http://example.com/".to_string(),
                    headers: vec![],
                    body: String::new(),
                },
            )
            .await;

        assert!(out.error.is_some());
        assert!(started.elapsed() < Duration::from_millis(500));
        assert!(engine.logs.snapshot().iter().any(|e| e.level == "error"));
    }

    #[tokio::test]
    async fn respond_with_short_circuits_request() {
        let engine = ScriptEngine::new();
        let out = engine
            .run_on_request(
                r#"
function onRequest(ctx, req) {
  req.respondWith({ status: 418, headers: { "X-Mock": "yes" }, json: { teapot: true } });
}
"#
                .to_string(),
                Some(9),
                Some("r-short".to_string()),
                ScriptRequestInput {
                    method: "GET".to_string(),
                    url: "http://example.com/tea".to_string(),
                    headers: vec![],
                    body: String::new(),
                },
            )
            .await;

        assert!(out.error.is_none());
        let sc = out.short_circuit.as_ref();
        assert!(sc.is_some());
        if let Some(s) = sc {
            assert_eq!(s.status, 418);
            assert_eq!(s.body, r#"{"teapot":true}"#);
            assert!(s.headers.iter().any(|(k, v)| k == "X-Mock" && v == "yes"));
            assert!(
                s.headers
                    .iter()
                    .any(|(k, v)| k.eq_ignore_ascii_case("content-type") && v == "application/json")
            );
        }
    }

    #[tokio::test]
    async fn rejects_repeat_and_string_doubling_memory_bombs_without_oom() {
        let engine = ScriptEngine::new();

        // 1. String.prototype.repeat(50_000_000) is rejected immediately via sandbox override.
        let repeat_out = engine
            .run_on_request(
                r#"function onRequest(ctx, req) { req.body = "a".repeat(50_000_000); }"#
                    .to_string(),
                Some(10),
                Some("r-repeat".to_string()),
                ScriptRequestInput {
                    method: "POST".to_string(),
                    url: "http://example.com/bomb".to_string(),
                    headers: vec![],
                    body: "orig".to_string(),
                },
            )
            .await;
        assert!(repeat_out.error.is_some());
        assert!(
            repeat_out
                .error
                .as_deref()
                .is_some_and(|e| e.contains("repeat") || e.contains("4 MiB")),
            "expected repeat limit error, got {:?}",
            repeat_out.error
        );
        assert_eq!(repeat_out.body, "orig");

        // 2. String-doubling past MAX_SCRIPT_BODY_BYTES (2^23 = 8 MiB > 4 MiB) is rejected
        //    on req.body BEFORE converting JsString -> Rust String.
        let doubling_req = engine
            .run_on_request(
                r#"
function onRequest(ctx, req) {
  let s = "a";
  for (let i = 0; i < 23; i++) s += s;
  console.log(s);
  sharedState.set("big", s);
  req.body = s;
}
"#
                .to_string(),
                Some(11),
                Some("r-double-req".to_string()),
                ScriptRequestInput {
                    method: "POST".to_string(),
                    url: "http://example.com/double".to_string(),
                    headers: vec![],
                    body: "safe-req".to_string(),
                },
            )
            .await;
        assert!(doubling_req.error.is_some());
        assert!(
            doubling_req
                .error
                .as_deref()
                .is_some_and(|e| e.contains("exceeds maximum allowed size")),
            "expected body cap error, got {:?}",
            doubling_req.error
        );
        assert_eq!(doubling_req.body, "safe-req");
        assert!(
            engine
                .shared_state
                .get("big")
                .is_some_and(|v| v.len() <= MAX_SHARED_VALUE_BYTES)
        );
        assert!(
            doubling_req
                .logs
                .iter()
                .all(|l| l.message.len() <= MAX_LOG_MESSAGE_BYTES)
        );

        // 3. String-doubling on respondWith body is rejected.
        let doubling_resp_with = engine
            .run_on_request(
                r#"
function onRequest(ctx, req) {
  let s = "b";
  for (let i = 0; i < 23; i++) s += s;
  req.respondWith({ status: 200, body: s });
}
"#
                .to_string(),
                Some(12),
                Some("r-double-rw".to_string()),
                ScriptRequestInput {
                    method: "GET".to_string(),
                    url: "http://example.com/rw".to_string(),
                    headers: vec![],
                    body: String::new(),
                },
            )
            .await;
        assert!(doubling_resp_with.error.is_some());
        assert!(doubling_resp_with.short_circuit.is_none());

        // 4. String-doubling on res.body in onResponse is rejected.
        let doubling_res = engine
            .run_on_response(
                r#"
function onResponse(ctx, req, res) {
  let s = "c";
  for (let i = 0; i < 23; i++) s += s;
  res.body = s;
}
"#
                .to_string(),
                Some(13),
                Some("r-double-res".to_string()),
                ScriptRequestInput {
                    method: "GET".to_string(),
                    url: "http://example.com/res".to_string(),
                    headers: vec![],
                    body: String::new(),
                },
                ScriptResponseInput {
                    status: 200,
                    headers: vec![],
                    body: "safe-res".to_string(),
                },
            )
            .await;
        assert!(doubling_res.error.is_some());
        assert_eq!(doubling_res.body, "safe-res");
    }

    #[tokio::test]
    async fn owned_semaphore_permit_enforced_on_test_script_and_live_runs()
    -> Result<(), Box<dyn std::error::Error>> {
        let engine = ScriptEngine::new();
        assert_eq!(engine.available_permits(), MAX_CONCURRENT_SCRIPTS);

        // Exhaust all permits to prove test_script acquires an OwnedSemaphorePermit too.
        let mut held = Vec::new();
        for _ in 0..MAX_CONCURRENT_SCRIPTS {
            held.push(Arc::clone(&engine.permits).acquire_owned().await?);
        }
        assert_eq!(engine.available_permits(), 0);

        let resp = engine
            .test_script(ScriptTestRequest {
                code: "function onRequest(ctx, req) {}".to_string(),
                phase: "request".to_string(),
                method: "GET".to_string(),
                url: "http://example.com/".to_string(),
                request_headers: vec![],
                request_body: None,
                status_code: None,
                response_headers: vec![],
                response_body: None,
            })
            .await;
        assert!(!resp.ok);
        assert!(
            resp.error
                .as_deref()
                .is_some_and(|e| e.contains("concurrency limit timed out")),
            "expected concurrency timeout, got {:?}",
            resp.error
        );

        drop(held);
        assert_eq!(engine.available_permits(), MAX_CONCURRENT_SCRIPTS);

        // Once permits are free, test_script succeeds and releases its permit back to the pool.
        let ok_resp = engine
            .test_script(ScriptTestRequest {
                code: "function onRequest(ctx, req) { req.setHeader('X-Ok', '1'); }".to_string(),
                phase: "request".to_string(),
                method: "GET".to_string(),
                url: "http://example.com/".to_string(),
                request_headers: vec![],
                request_body: None,
                status_code: None,
                response_headers: vec![],
                response_body: None,
            })
            .await;
        assert!(ok_resp.ok);
        assert_eq!(engine.available_permits(), MAX_CONCURRENT_SCRIPTS);
        Ok(())
    }
}
