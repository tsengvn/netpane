# Netpane Desktop Design System (`T1 × E1`)

> **Visual System:** `T1` TypeUI Neobrutalism (Warm Paper, Vivid Yellow CTA, Cobalt Indigo Active, Deep Slate Ink Borders & Hard Offset Shadows)  
> **Shell Architecture:** `E1` Unified Dark-Ink Sidebar (`#1C293C`) + Rounded `12px` Inset Master-Detail Workspace (`#FBFBF9`)

---

## 1. Architectural Layout (`E1` Shell Frame)

Netpane Desktop uses a two-layer **Dark-Ink Frame + Rounded Inset Canvas** architecture (`.shell.shell-e1-frame`):

1. **Outer Frame (`.shell-e1-frame`):**
   - Full-viewport flex row (`height: 100vh; width: 100%; overflow: hidden; padding: 8px; background: #1C293C;`).
2. **Unified Left Sidebar (`<aside aria-label="Sources">` / `.sidebar-e1`):**
   - Default width `232px` (resizable `196px–380px` via RAF-throttled splitter, collapsible via header toggle while staying mounted in DOM).
   - Deep Slate Ink background (`#1C293C`), zero `border-right`, crisp `#FBFBF9` / `#CBD5E1` high-contrast text.
   - **Brand Header:** Vivid Yellow `#FDC800` `NP` Neobrutalist stamp (`border: 2px solid #FBFBF9; border-radius: 4px; font-weight: 900;`), `Netpane` wordmark, and live proxy port pill (`tabular-nums` + `#22C55E` live dot).
   - **Section 1 — `WORKSPACES`:** Vertical `36px` full-width navigation buttons (zero horizontal crowding or wrapping):
     - Live Traffic (`nav-workspace-traffic`)
     - Composer (`toolbar-composer-btn`)
     - Breakpoints (`toolbar-breakpoints-btn`)
     - Traffic & SSL Rules (`toolbar-ssl-rules-btn`)
     - Local MCP (`toolbar-mcp-btn`)
     - Devices & Terminal (`toolbar-devices-env-btn`)
     - Root CA Trust (`toolbar-ca-pill`)
   - **Section 2 — `SOURCES & PINNED DOMAINS`:** Scrollable domain/client filter list (`All Traffic`, `All Pinned`, pinned domains with star toggles, `Clients`, `Domains`) with right-aligned `tabular-nums` counts (`>= 12px`).
3. **Rounded Inset Main Workspace (`.inset-workspace`):**
   - `flex: 1; min-width: 0; background: #FBFBF9; color: #1C293C; border-radius: 12px; border: 2px solid #1C293C; box-shadow: 4px 4px 0 #0B111A; overflow: hidden;`
   - **Runtime Header (`.toolbar`):** Holds ONLY live capture & proxy runtime controls (`System Proxy`, `Network Throttling`, `HAR / Session`, `Tail`, `Dock`, `Clear`, and the single `#FDC800` primary CTA `Recording`/`Paused`). Every header button shares identical `32px` height, `12px` font size, and `4px` radius.
   - **Multi-Layer Filter Bar (`.filter-bar`):** Warm paper `#FBFBF9` strip (`z-index: 30; overflow: visible;`), crisp `#FFFFFF` `2px solid #1C293C` search input with scope toggles (`Regex`, `Headers`, `Body`), and a horizontally scrollable single-row chip strip keeping all content/status/method chips directly mounted.
   - **Horizontal Master-Detail Stage (`.main-stage`):** Defaults to `dock === "right"` so the virtualized `FlowTable` (left) and full-height `InspectorPane` (right) sit side-by-side. The `Dock` button toggles cleanly between `"right"` and `"bottom"`.

---

## 2. Official `T1` TypeUI Neobrutalism Tokens

| Token | Value | Role / Contrast |
| :--- | :--- | :--- |
| `--nb-primary` | `#FDC800` | Single primary CTA (`Recording`/`Paused`), active workspace stamp (`#1C293C` ink text: `11.1:1` contrast) |
| `--nb-primary-hover` | `#FFE042` | Hover fill shift on primary CTA (`>= 12` RGB shift, constant border) |
| `--nb-primary-soft` | `#FFF7CC` | Warm highlight hover / rule tint |
| `--nb-secondary` | `#432DD7` | Cobalt Indigo active states, selected row accent bar, `Open in Composer` (`#FFFFFF` text: `8.4:1` contrast) |
| `--nb-secondary-hover` | `#3521B5` | Hover fill on Cobalt Indigo controls |
| `--nb-secondary-soft` | `#ECE9FE` | Selected flow row fill & active tab tint |
| `--nb-surface` | `#FBFBF9` | Warm paper primary inset surface |
| `--nb-canvas` | `#EFECE3` | Stone header strips, table header row, segmented tracks |
| `--nb-card` | `#FFFFFF` | Elevated crisp cards, inputs, modals, virtualized rows |
| `--nb-ink` | `#1C293C` | Deep Slate Ink outer shell, primary text, `2px` structural borders |
| `--nb-muted` | `#4A5970` | Secondary labels & metadata (`>= 6.5:1` contrast on `#FFFFFF` and `#FBFBF9`) |
| `--nb-success` | `#16A34A` | `2xx` / Trusted / Active (`#DCFCE7` bg, `#14532D` ink) |
| `--nb-warning` | `#D97706` | `3xx` / `4xx` / Untrusted (`#FEF3C7` bg, `#78350F` ink) |
| `--nb-danger` | `#DC2626` | `5xx` / Paused Breakpoint / Error (`#FEE2E2` bg, `#991B1B` ink) |

### Geometry & Shadows
- **Borders:** `2px solid #1C293C` on controls, cards, headers, and modals; `1.5px solid #CBD2DC` flat divider on virtualized `.flow-grid-row`.
- **Border Radius:** `4px` buttons/inputs/badges · `8px` inner cards/modals · `12px` `.inset-workspace`.
- **Hard Offset Shadows:** `2px 2px 0px #1C293C` on buttons & controls · `4px 4px 0px #1C293C` on modals, drawers, dropdowns, and empty-state cards.
- **Physical Press:** `transform: translate(1px, 1px); box-shadow: none;` strictly on `:active` (never on `:hover`).

---

## 3. Typography & CSP Compliance

- **CSP Policy (`tauri.conf.json`):** `default-src 'self'` (no external Google Fonts, no `data:font/` base64 font URIs).
- **Build Guarantee (`vite.config.ts`):** `build.assetsInlineLimit = 0` prevents Vite from base64-inlining static assets.
- **Local System Font Stack:**
  - UI Sans: `"Inter", "Segoe UI Variable Text", "Segoe UI", -apple-system, BlinkMacSystemFont, sans-serif`
  - Technical Mono: `"JetBrains Mono", "Cascadia Mono", "SF Mono", Consolas, monospace`
- **Minimum Font Size:** `12px` floor across the entire stylesheet (zero sub-12px text). Numeric columns, ports, sizes, timings, and counters always enforce `font-variant-numeric: tabular-nums`.

---

## 4. 60fps Virtualization & Gate 3 Interaction Invariants

1. **100k-Row Virtualized `FlowTable`:**
   - Synchronized `ROW_HEIGHT = 34` in `FlowTable.tsx` and `.flow-grid-row { height: 34px; }`.
   - `transition: none; contain: layout paint style;` on `.flow-grid-row` and `contain: size layout paint;` on `.flow-viewport`.
   - Flat `1.5px solid #CBD2DC` bottom divider and zero `box-shadow` on unselected rows; `#ECE9FE` fill + `inset 4px 0 0 #432DD7` on `.flow-row-selected`.
   - `contain: content;` on `.json-tree-scroll` and `.body-code` to isolate inspector layout work.
   - `requestAnimationFrame`-throttled pointer-drag splitters for sidebar and inspector resizing.
2. **Form & Focus Invariants:**
   - Custom `appearance: none` Neobrutalist styling on all `input[type="checkbox"]` and `<select>` controls (with CSP-permitted `data:image/svg+xml` chevron).
   - `outline: none;` on `button:focus-visible, [role="tab"]:focus-visible`; `outline: 2px solid #432DD7; outline-offset: 1px;` exclusively on text inputs, textareas, and selects.
   - Constant `border-color` on `:hover` across all interactive buttons and pills; background color shifts by `>= 12` RGB units on hover.
   - Expanded `::before { content: ""; position: absolute; inset: -6px; }` hit targets on compact controls (`.btn-xs`, `.filter-chip`, `.pin-btn`, `.search-clear-btn`, `.toggle-label`) for `>= 32px` mobile touch targets.
3. **Responsive Breakpoints (`1440px → 375px`):**
   - `<= 1100px`: Compact sidebar width & clean wrapping toolbar.
   - `<= 900px`: Horizontal Master-Detail `.main-stage-right` stacks vertically so `FlowTable` and `InspectorPane` each take `100%` width without squeezing columns.
   - `<= 640px`: Compact bottom/top workspace dock with `scrollWidth <= innerWidth` (zero horizontal overflow).
