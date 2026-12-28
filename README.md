<div align="center">

<img src="apps/desktop/src-tauri/icons/128x128.png" width="72" alt="Netpane" />

# Netpane

Fast, pure-Rust HTTP/1.1, HTTP/2, TLS 1.3, WebSocket & SSE debugging proxy for macOS and Windows — with a Tauri v2 desktop app, Postman-style Request Composer, and Local MCP server for AI agents.

<p>
  <img src="https://img.shields.io/badge/v1.0.1-FDC800?style=flat-square&labelColor=1C293C" alt="v1.0.1" />
  <img src="https://img.shields.io/badge/Pure_Rust-0_*--sys_crates-432DD7?style=flat-square&labelColor=1C293C" alt="Pure Rust" />
  <img src="https://img.shields.io/badge/Desktop-Tauri_v2-1C293C?style=flat-square&labelColor=0B111A" alt="Tauri v2" />
  <img src="https://img.shields.io/badge/Local_MCP-20_Tools-16A34A?style=flat-square&labelColor=1C293C" alt="Local MCP 20 Tools" />
  <img src="https://img.shields.io/badge/License-MIT-4A5970?style=flat-square&labelColor=1C293C" alt="MIT License" />
</p>

<img src=".github/assets/netpane-live-traffic.png" alt="Netpane Live Traffic" width="100%" />

<table>
  <tr>
    <td width="33%" align="center"><img src=".github/assets/netpane-request-composer.png" alt="Request Composer" width="100%" /><br /><sub><b>Request Composer</b></sub></td>
    <td width="33%" align="center"><img src=".github/assets/netpane-traffic-rules.png" alt="Traffic and SSL Rules" width="100%" /><br /><sub><b>Traffic &amp; SSL Rules</b></sub></td>
    <td width="33%" align="center"><img src=".github/assets/netpane-compact-responsive.png" alt="Compact Responsive Layout" width="100%" /><br /><sub><b>Compact Responsive UI</b></sub></td>
  </tr>
</table>

</div>

## Native macOS app (preview)

Netpane also ships a native SwiftUI menu bar app and Split Studio for macOS 15 and later. It gives you quick system proxy switching, a SOCKS5/SOCKS5h Keychain vault with latency and exit IP testing, one-click Map Response rules, optional per-app network monitoring, and crash-safe proxy rollback.

<img src="docs/screenshots/macos-native/02_split_studio.png" alt="Netpane Native macOS Split Studio" width="100%" />

See [`macos/NetpaneApp/README.md`](macos/NetpaneApp/README.md) for screenshots, keyboard shortcuts, and build steps, or build and launch it from the repo root:

```bash
./macos/NetpaneApp/scripts/build_app.sh && open dist/Netpane.app
```

## Highlights

- **Pure-Rust TLS 1.3 & HTTP/2 MITM** — `ring` + `rcgen` ECDSA P-256, `~39 µs` singleflight cert cache, zero C `*-sys` crates.
- **`100k`-Flow Engine** — `~92 ms` ingest, `~1.97 ms` multi-chip filter, lazy `gzip`/`deflate`/`br`/`zstd` decoders, `16 MiB` bomb guard.
- **Crash-Safe OS System Proxy** — `~12.6 ms` detached pipe watchdog rollback on macOS/Windows + corporate `--upstream-proxy` chaining.
- **Postman-Style Request Composer** — 1-click flow clone with Cookies, Auth, 2-way URL/Query sync, and `Apply Set-Cookies` chaining.
- **Live Mid-Flight Breakpoints** — Pause & mutate Requests or Responses in flight with automatic `Content-Length`/framing updates.
- **Traffic Rules & Pure-Rust `boa_engine` JS Scripting** — Zero-restart `Map Local`, `Map Remote`, `Block`, `DNS Spoof`, `Throttle`, and sandboxed `onRequest`/`onResponse` hooks.
- **Streams, Diff & Export** — Live WebSocket/SSE frame inspector, 8-language `Copy As` codegen, structural JSON Flow Diff, and HAR 1.2 / `.netpane` sessions.
- **Mobile LAN QR & Terminal Env** — Opt-in LAN captive portal (`http://proxy.netpane/ssl`) for iOS/Android + 1-line `netpane env` for PowerShell, CMD, Bash/Zsh, and WSL2.
- **20-Tool Live-Attach Local MCP** — `netpane-desktop mcp` / `netpane mcp` auto-attaches via `~/.netpane/runtime.json` with per-run 256-bit Bearer auth & CSRF origin guard.

## Quickstart

- **Desktop App:** Download the macOS `.dmg` or Windows `.exe`/`.msi` installer from GitHub Releases, click **Trust Root CA**, and toggle **System Proxy**.

**macOS first launch (unsigned community build):**
```bash
xattr -cr /Applications/Netpane.app
```

- **Mobile Devices:** Enable **Allow Remote / Mobile Devices** in *Devices & Terminal*, point your phone's Wi-Fi proxy to `<LAN-IP>:9090`, and open `http://proxy.netpane/ssl` (or scan the QR code) to install the Root CA.

```bash
# Headless CLI proxy (install Root CA once, then capture with NDJSON output)
netpane cert install
netpane run --port 9090 --ssl-include "*.example.com" --ndjson

# Terminal & WSL2 auto-trust environment
eval "$(netpane env --shell bash)"   # macOS / Linux (or --shell wsl for WSL2)
```

```powershell
# PowerShell (Windows)
netpane env --shell powershell | Invoke-Expression
```

## AI Coding Agents (Local MCP)

Add Netpane to **Claude Code**, **Cursor**, **Codex**, or **Antigravity** (use `"netpane-desktop"` if you installed only the desktop app):

```json
{
  "mcpServers": {
    "netpane": {
      "command": "netpane",
      "args": ["mcp"]
    }
  }
}
```

| Group | Tools |
| :--- | :--- |
| **Inspect & Sniff** | `proxy_status`, `list_flows`, `search_flows`, `inspect_flow`, `wait_for_flow` |
| **Replay & Mock** | `send_request`, `upsert_map_local_mock`, `list_mocks`, `toggle_mock`, `remove_mock`, `clear_agent_mocks` |
| **Breakpoints & Streams** | `setup_simulator`, `list_paused_breakpoints`, `resolve_breakpoint`, `resume_all_breakpoints`, `list_stream_frames`, `set_network_throttle` |
| **Codegen, Diff & HAR** | `generate_request_code`, `diff_flows`, `export_har` |

## Build & Test from Source

Requires Rust `1.85+` (Edition 2024), Node.js `22+`, `pnpm` `10+`, and Tauri v2 platform tools (WebView2 on Windows; Xcode CLT on macOS).

```bash
# Build desktop UI & release binaries
pnpm --dir apps/desktop install && pnpm --dir apps/desktop build
cargo build --release

# Run Rust & frontend test suites
cargo test --workspace && pnpm --dir apps/desktop test -- --run
```

## Workspace & License

- `crates/proxy-domain` — Zero-I/O domain types, rule matching, filters, 8-lang codegen, structural diff, WS/SSE parsers.
- `crates/flow-store` — `100k`-flow SoA index, `16 MiB` disk-backed body arena, lazy decoders, HAR 1.2 & `.netpane` archives.
- `crates/os-sys` — macOS/Windows system proxy controllers, detached watchdog, Root CA trust, iOS/Android simulator helpers.
- `crates/proxy-engine` — `hyper v1` + `rustls`/`ring` MITM engine, interceptors, `boa_engine` JS sandbox, Composer, Control API & MCP.
- `bins/cli` — `netpane` CLI (`run`, `mcp`, `cert`, `env`, `export-har`, `import-har`, `bench-soak`, `watchdog`, `doctor`).
- `apps/desktop` — Tauri v2 shell (`netpane-desktop`) + React/TypeScript UI (see [`DESIGN.md`](DESIGN.md)).

Licensed under the **MIT** License.
