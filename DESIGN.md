# Netpane for macOS design system

Netpane for macOS uses translucent navigation chrome around solid dark data surfaces. The chrome uses AppKit `NSVisualEffectView` (`.hudWindow`, dark aqua appearance), while flow tables, inspectors, and code editors stay opaque so dense network data remains legible.

## Window structure

### Menu bar popover

The popover (`MenuBarPopoverView`) stays accessible from the macOS menu bar icon. It keeps the system proxy switch, watchdog status, HTTPS sniff toggle, Map Rules toggle, saved proxy profiles with latency badges, optional App Radar list, and buttons to open Split Studio (`⇧⌘N`) or Settings (`⌘,`).

### Split Studio

Split Studio (`SplitStudioView`) is a three-pane window with a `1180x700` default size:

1. Left sidebar: translucent chrome showing proxy profiles, active Map Response rules, and the optional App Radar filter.
2. Center pane: solid `#0D1322` surface hosting the search bar, filter chips (`All`, `Mapped`, `WS/SSE`), and an AppKit `NSTableView` (`FlowTableView`) for captured flows.
3. Right pane: solid `#111829` inspector with `Request`, `Response`, and `Map Rule` tabs plus the inline JSON editor (`#080C16`) and local file picker.

### Add or paste proxy sheet

`AddProxySheetView` supports pasting a proxy URI (`http://`, `https://`, `socks5://`, `socks5h://`) or editing protocol, host, port, profile name, username, and Keychain password fields. The probe banner displays TCP connect time, TLS 1.3 handshake time, exit IP, region, and remote DNS status.

### Settings window

`SettingsView` (`520x440`) uses a segmented control for three tabs: General (listener port, watchdog status, menu bar display toggles, Launch at Login), TLS & Root CA (Root CA trust, SHA-256 fingerprint, interception toggles, OS bypass list), and App Radar.

## Color tokens

All tokens live in `macos/NetpaneApp/Sources/Netpane/Theme.swift`:

| Token | Hex | Role |
| :--- | :--- | :--- |
| `contentSurface` | `#0D1322` | Opaque background for the flow table |
| `contentHeader` | `#111829` | Opaque table header strip |
| `inspectorSurface` | `#111829` | Opaque inspector and Settings background |
| `editorSurface` | `#080C16` | Opaque inline JSON editor background |
| `solidChromeFallback` | `#1A2236` | Opaque fallback when Reduce Transparency is on |
| `sapphire` / `sapphireBright` | `#2563EB` / `#3B82F6` | Primary actions and active capture pill |
| `emerald` / `emeraldText` | `#10B981` / `#6EE7B7` | Active proxy switch, healthy latency, trusted CA |
| `amber` / `amberText` | `#F59E0B` / `#FDE68A` | Active Map Response badges and warnings |
| `violet` / `violetText` | `#8B5CF6` / `#DDD6FE` | Stream and secondary accents |
| `crimson` / `crimsonText` | `#EF4444` / `#FCA5A5` | Error states and validation messages |
| `textPrimary` | `#F1F5F9` | Primary labels and endpoints |
| `textSecondary` | `#94A3B8` | Supporting labels and metadata |
| `textMuted` | `#64748B` | Subtle captions and placeholders |

## Accessibility and macOS conventions

- Reduce Transparency: `GlassChromeBackground` disables translucency and fills chrome with `solidChromeFallback` (`#1A2236`) when `accessibilityDisplayShouldReduceTransparency` is true.
- Reduce Motion: `NetpaneSwitch` skips animation when `accessibilityDisplayShouldReduceMotion` is true.
- Menu bar commands: `NetpaneCommands` preserves standard `.undoRedo`, `.pasteboard`, and `.textEditing` groups so copy, paste, and undo work inside every text field and editor.
- Keyboard-first flow: `⌘F`, `⌘R`, `⌘K`, `⌘T`, `⌘M`, `⌘S`, `⌘N`, `⇧⌘N`, `⇧⌘V`, `⌘,`, and `⌥⌘1` to `⌥⌘9` are wired through the native macOS menu bar.
