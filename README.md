<div align="center">

<img src="macos/NetpaneApp/Resources/NetpaneBadge.png" width="76" alt="Netpane" />

# Netpane

Native macOS menu bar proxy switcher, traffic inspector, and response mock studio for macOS 15 and later.

[Download latest release](https://github.com/tsengvn/netpane/releases) · [Build from source](#build-from-source) · [MIT License](#license)

</div>

Netpane runs in your macOS menu bar with a native SwiftUI and AppKit Split Studio window. You can switch upstream proxies, inspect HTTP/HTTPS and WebSocket/SSE traffic, mock API responses with wildcard rules, and roll back system proxy changes automatically if the app quits unexpectedly.

![Netpane Split Studio](docs/screenshots/macos-native/02_split_studio.png)

## Download

Download the latest `Netpane.app` archive from [GitHub Releases](https://github.com/tsengvn/netpane/releases). Netpane requires macOS 15 (Sequoia) or later on Apple Silicon.

Community builds are ad-hoc signed. If macOS Gatekeeper blocks the first launch, clear the quarantine attribute before opening the app:

```bash
xattr -cr /Applications/Netpane.app
```

Move `Netpane.app` into `/Applications` before turning on Launch at Login in Settings.

## What Netpane does

### Menu bar quick control and proxy vault

Toggle the macOS system proxy, HTTPS sniffing, and response mocking directly from the menu bar popover. A detached background watchdog monitors the process and restores your original system proxy settings if Netpane crashes or exits unexpectedly.

Save HTTP, HTTPS, SOCKS5, and SOCKS5h upstream profiles by filling out the form or pasting a proxy URI. Passwords stay in the macOS Keychain. The built-in proxy test measures TCP connect and TLS 1.3 handshake times, shows the exit IP and region, and checks that SOCKS5h resolves DNS remotely so lookups stay off your local network.

![Netpane Menu Bar Quick Control](docs/screenshots/macos-native/01_menubar_popover.png)

![Add or Paste Proxy URI sheet](docs/screenshots/macos-native/03_add_test_proxy_sheet.png)

### Native Split Studio and Map Response

Split Studio pairs translucent navigation chrome with a solid, high-contrast `NSTableView` flow table and inspector. The left sidebar lists saved proxy profiles, active map rules, and the optional per-app filter. The center pane streams captured flows with text search plus `All`, `Mapped`, and `WS/SSE` filters.

Select any flow and press `⌘M` to create a Map Response rule with wildcard host and path matching. Edit inline JSON or pick a local file, choose a status code, and press `⌘S` to apply the rule immediately.

### Optional per-app traffic radar

App Radar uses `libproc` to attribute captured flows and live upload/download speeds to running Mac apps. Click any app in the popover or Split Studio sidebar to filter traffic down to that process. App Radar is opt-in. Turning it off stops all `libproc` syscalls and timers, so it adds no background CPU overhead.

### Settings and Root CA trust

Press `⌘,` to open Settings for the local listener port, watchdog status, menu bar display toggles, Launch at Login, Root CA trust status and fingerprint, HTTPS interception toggles, and App Radar.

![Netpane Settings window](docs/screenshots/macos-native/04_settings_window.png)

## Editions and packaging

Netpane builds in two macOS editions from `macos/Netpane.xcodeproj`.

`NetpaneMAS` (`dev.hino.netpane`) is the Mac App Store sandboxed edition. It runs under App Sandbox with an embedded `NETransparentProxyProvider` app proxy extension (`dev.hino.netpane.proxy-extension`). HTTPS decryption defaults to off. To opt in, open Settings > TLS & Root CA, export `Netpane-Local-Root-CA.cer` with the guided 2-step flow, set it to Always Trust in Keychain Access, and verify trust with `SecTrustEvaluateWithError`. Map Local rules store App-Scoped Security-Scoped Bookmarks and stage files into the shared App Group container (`<TEAM_ID>.dev.hino.netpane`). Build and validate the archive with:

```bash
./macos/NetpaneApp/scripts/archive_mas.sh --verify-only
```

![Guided 2-step Root CA trust sheet in NetpaneMAS](docs/screenshots/macos-native/05_mas_ca_trust_sheet.png)

`NetpaneDirect` (`dev.hino.netpane.direct`) is the direct distribution edition for Developer ID DMG releases outside the Mac App Store. Package it with `./macos/NetpaneApp/scripts/sign_direct_dmg.sh` (pass `--dry-run` for an unsigned DMG). Pass `NETPANE_TEAM_ID=<TEAM_ID>` when running signed builds or archives.

## Keyboard shortcuts

| Shortcut | Action |
| :--- | :--- |
| `⇧⌘N` | Open Split Studio |
| `⌘,` | Open Settings |
| `⌘R` | Pause or resume capture |
| `⌘K` | Clear captured flows |
| `⌘T` | Test the active proxy (or re-run the test in the Add Proxy sheet) |
| `⌘M` | Create a Map Response rule from the selected flow |
| `⌘S` | Save the current map rule |
| `⌘F` | Focus the flow search and filter field |
| `⌥⌘1` through `⌥⌘9` | Switch to proxy profile 1 through 9 |
| `⌘N` | New proxy profile |
| `⇧⌘V` | Paste a proxy URI |

## Build from source

You need macOS 15.0 or later, Xcode Command Line Tools with Swift 6, and Rust. From the repository root:

```bash
./macos/NetpaneApp/scripts/build_app.sh && open dist/Netpane.app
```

The script builds the C-ABI library, compiles the Swift binary in release mode, bundles `dist/Netpane.app`, and ad-hoc signs it. Set `NETPANE_CODESIGN_IDENTITY` if you want to sign with your own certificate.

To run the checks locally without modifying macOS system proxy settings:

```bash
NETPANE_FORBID_REAL_SYSPROXY=1 cargo test --workspace
NETPANE_FORBID_REAL_SYSPROXY=1 swift test --package-path macos/NetpaneApp
```

See [`macos/NetpaneApp/README.md`](macos/NetpaneApp/README.md) and [`DESIGN.md`](DESIGN.md) for macOS app details and layout conventions.

## License

MIT
