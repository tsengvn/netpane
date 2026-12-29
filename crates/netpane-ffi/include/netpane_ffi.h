#ifndef NETPANE_FFI_H
#define NETPANE_FFI_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct NetpaneHandle NetpaneHandle;

/** Free a UTF-8 C string returned by any `netpane_ffi_*` function. Safe to call with NULL. */
void netpane_ffi_string_free(char *ptr);

/** Return Netpane core version string (caller must free with `netpane_ffi_string_free`). */
char *netpane_ffi_version(void);

/**
 * Headless crash-safe system-proxy watchdog entrypoint.
 * Blocks until stdin EOF (parent exit/SIGKILL), then restores OS proxy state from `journal_path`.
 * Returns 0 on success, non-zero on error.
 */
int32_t netpane_ffi_run_watchdog(const char *journal_path, const char *mock_state_file);

/**
 * Start embedded pure-Rust proxy engine on an internal multi-threaded Tokio runtime.
 * `config_json` may be NULL for defaults (port 9090, no control HTTP listener).
 * Returns NULL on failure.
 */
NetpaneHandle *netpane_ffi_start(const char *config_json);

/** Drain Tokio runtime, cleanly disable system proxy if enabled by this instance, and free handle. */
void netpane_ffi_stop_and_free(NetpaneHandle *handle);

/** Return live status JSON (port, watchdog, capture_paused, ssl_enabled, map_rules_enabled, flow_count, active_map_count, app_radar_enabled, upstream). */
char *netpane_ffi_status(NetpaneHandle *handle);

/** Toggle OS/mock system proxy. Returns SystemProxyStatus JSON or {"error":"..."}. */
char *netpane_ffi_set_system_proxy(NetpaneHandle *handle, bool enabled);

/** Pause or resume flow capture. Returns 0 on success. */
int32_t netpane_ffi_set_capture_paused(NetpaneHandle *handle, bool paused);

/** Toggle HTTPS MITM interception globally. Returns RulesSnapshot JSON. */
char *netpane_ffi_set_ssl_proxying(NetpaneHandle *handle, bool enabled);

/** Toggle master Map Rules bypass (MapResponse/MapLocal/MapRemote) without deleting rules. Returns RulesSnapshot JSON. */
char *netpane_ffi_set_map_rules_enabled(NetpaneHandle *handle, bool enabled);

/** Enable or disable accept-time AppRadar PID attribution (0 syscalls when false). Returns 0 on success. */
int32_t netpane_ffi_set_app_radar_enabled(NetpaneHandle *handle, bool enabled);

/** Return JSON array of active per-PID throughput entries (empty array when AppRadar is OFF). */
char *netpane_ffi_app_radar_snapshot(NetpaneHandle *handle);

/**
 * Hot-swap active upstream proxy profile without restarting listener.
 * Pass NULL or empty string to clear (Direct mode).
 * Returns 0 on success, non-zero on invalid JSON.
 */
int32_t netpane_ffi_set_upstream_proxy(NetpaneHandle *handle, const char *config_json);

/**
 * Directly probe a candidate upstream proxy (HTTP/HTTPS/SOCKS5/SOCKS5h) without touching OS proxy settings.
 * Returns ProbeResult JSON. Works even without a running handle.
 */
char *netpane_ffi_probe_proxy(const char *config_json, const char *opts_json);

/** Parse a proxy URI string into UpstreamProxyConfig + optional label fragment JSON. */
char *netpane_ffi_parse_proxy_uri(const char *uri);

/** Query flows with FlowFilterQuery JSON (or NULL for latest 200). Returns FlowQueryResponse JSON. */
char *netpane_ffi_query_flows(NetpaneHandle *handle, const char *query_json);

/** Clear all captured flows. Returns 0 on success. */
int32_t netpane_ffi_clear_flows(NetpaneHandle *handle);

/** Get full FlowDetail JSON for a flow ID. Returns NULL if not found. */
char *netpane_ffi_get_flow_detail(NetpaneHandle *handle, uint64_t flow_id);

/** Get WebSocket/SSE stream frames JSON for a flow ID. Returns NULL if not found. */
char *netpane_ffi_get_stream_frames(NetpaneHandle *handle, uint64_t flow_id, uint32_t since_seq, size_t limit);

/** Return RulesSnapshot JSON (with MapResponse bodies encoded cleanly as UTF-8/base64). */
char *netpane_ffi_list_rules(NetpaneHandle *handle);

/** Upsert a rule from JSON DTO and persist rules.json atomically. Returns RulesSnapshot JSON or {"error":"..."}. */
char *netpane_ffi_upsert_rule(NetpaneHandle *handle, const char *rule_json);

/** Delete a rule by ID and persist rules.json atomically. Returns RulesSnapshot JSON or {"error":"..."}. */
char *netpane_ffi_delete_rule(NetpaneHandle *handle, const char *rule_id);

/** Update SSL include/exclude or honor_system_bypass settings. Returns RulesSnapshot JSON. */
char *netpane_ffi_update_ssl_settings(NetpaneHandle *handle, bool ssl_proxying_enabled, bool honor_system_bypass);

/** Return CaCertStatus JSON (trust status, PEM/DER paths, SHA-256 fingerprint, unknown_ca_hosts). */
char *netpane_ffi_cert_status(NetpaneHandle *handle);

/** Install Root CA into macOS login keychain (refused when NETPANE_FORBID_REAL_SYSPROXY=1). Returns JSON. */
char *netpane_ffi_install_ca(NetpaneHandle *handle);

/** Export all captured flows as HAR 1.2 JSON string. */
char *netpane_ffi_export_har(NetpaneHandle *handle);

/**
 * Generate a fresh ephemeral leaf certificate for `host` (default "verify.netpane.local")
 * signed by Netpane's local Root CA. Returns JSON:
 * {"host":"verify.netpane.local","leaf_der_base64":"...","root_ca_der_base64":"...","fingerprint_sha256":"..."}
 */
char *netpane_ffi_generate_ephemeral_verify_cert_der(NetpaneHandle *handle, const char *host);

/**
 * Hand ownership of an open AF_UNIX socketpair FD (connected to NEAppProxyTCPFlow)
 * to the pure-Rust proxy engine for transparent HTTP/HTTPS/MITM/SOCKS5/Map-Response handling.
 * Takes ownership of `fd` on return == 0; caller must close `fd` if return != 0.
 */
int32_t netpane_ffi_handle_transparent_flow_fd(
    NetpaneHandle *handle,
    int32_t fd,
    const char *target_host,
    uint16_t target_port,
    const char *source_app_id,
    uint32_t source_pid
);

/** Return TerminalEnvBundle JSON (proxy_url, ca_pem_path, powershell, cmd, bash_zsh, wsl). */
char *netpane_ffi_terminal_env_bundle(NetpaneHandle *handle);

#ifdef __cplusplus
}
#endif

#endif /* NETPANE_FFI_H */
