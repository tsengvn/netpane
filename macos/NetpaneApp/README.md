# Netpane for macOS

Netpane for macOS is a native menu bar app and traffic studio for macOS 15 and later. It runs from your menu bar, switches upstream proxies, inspects HTTP/HTTPS and WebSocket/SSE traffic, and mocks API responses.

![Netpane Split Studio](../../docs/screenshots/macos-native/02_split_studio.png)

## Features

### Menu bar quick control

Toggle the macOS system proxy, HTTPS sniffing, and response mocking from the menu bar popover. Switch between saved proxy profiles with live latency badges, check the active exit IP and TLS 1.3 status, or open Split Studio with `⇧⌘N`. The menu bar item can also show the active profile name, latency, mock count, and live transfer speed.

![Netpane Menu Bar Quick Control](../../docs/screenshots/macos-native/01_menubar_popover.png)

### SOCKS5 and SOCKS5h Keychain vault

Add HTTP, HTTPS, SOCKS5, or SOCKS5h proxies with the form or by pasting a proxy URI. Netpane saves passwords in the macOS Keychain. The health check measures TCP connect and TLS 1.3 handshake times, displays the exit IP and region, and confirms remote DNS resolution on SOCKS5h profiles so DNS lookups stay off your local network.

![Add or Paste Proxy URI sheet](../../docs/screenshots/macos-native/03_add_test_proxy_sheet.png)

### Split Studio and one-click Map Response

Split Studio places proxy profiles, active map rules, and the optional app filter on the left. The center pane streams captured flows with text search plus `All`, `Mapped`, and `WS/SSE` filters. The right pane shows request and response details next to the map rule editor. Select a flow and press `⌘M` to create a Map Response rule, edit inline JSON or pick a local file, choose a status code, and press `⌘S` to save.

### Optional per-app network monitor (App Radar)

When enabled, App Radar lists active Mac apps with live upload and download speeds. Click an app in the popover or Split Studio to filter captured traffic down to that app. Turn it off anytime from the studio sidebar, View menu, or Settings.

### Crash-safe proxy rollback and settings

A background watchdog restores your macOS system proxy settings automatically if Netpane quits unexpectedly. Press `⌘,` to open Settings with tabs for General (local listener port, watchdog status, menu bar display toggles, and Launch at Login), TLS & Root CA (Root CA trust status and fingerprint), and App Radar.

![Netpane Settings window](../../docs/screenshots/macos-native/04_settings_window.png)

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

## Editions and submission

`macos/Netpane.xcodeproj` defines two macOS targets.

- `NetpaneMAS` (`dev.hino.netpane`) runs inside App Sandbox with an embedded `NETransparentProxyProvider` app proxy extension (`dev.hino.netpane.proxy-extension`), opt-in 2-step Keychain Root CA trust, and App-Scoped Security-Scoped Bookmarks. Validate the archive with `./macos/NetpaneApp/scripts/archive_mas.sh --verify-only`.
- `NetpaneDirect` (`dev.hino.netpane.direct`) packages a Developer ID DMG outside the Mac App Store with `./macos/NetpaneApp/scripts/sign_direct_dmg.sh`.

Pass `NETPANE_TEAM_ID=<TEAM_ID>` when running signed builds or archives.

## Build and launch locally

You need macOS 15.0 or later, Xcode Command Line Tools (with Swift 6), and Rust installed. From the repository root, run:

```bash
./macos/NetpaneApp/scripts/build_app.sh && open dist/Netpane.app
```

The script builds `dist/Netpane.app` with an ad-hoc signature (set `NETPANE_CODESIGN_IDENTITY` to sign with your own certificate). Move `Netpane.app` into `/Applications` before turning on Launch at Login in Settings.

To download a prebuilt release instead, visit [GitHub Releases](https://github.com/tsengvn/netpane/releases). See the root [`README.md`](../../README.md) for the full overview.
