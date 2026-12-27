# Design System: Open Agent Vault v3 — Dark Obsidian Developer Console

> **Single Source of Truth** for Google Stitch screen generation and the self-contained Cloudflare Workers Web Console (`src/ui.ts` / `src/ui/*`). Visually anchored to the existing brand assets (`assets/hero.jpg`, `assets/dashboard-showcase.jpg`).

---

## 1. Visual Theme & Atmosphere

- **Mood & Identity**: A dark-obsidian, precision developer vault — calm, architectural, and high-signal, like an encrypted local-first security console fused with a modern code inspector. Every surface uses cool obsidian-slate neutrality so code, diffs, and status signals stand out without eye strain.
- **Taste Calibration**:
  - **Density**: `7 / 10` — *Cockpit Refined*. High information clarity for dense developer inventories, diff hunks, and latency tables, balanced by crisp `1px` hairline divisions and disciplined internal padding.
  - **Variance**: `5 / 10` — *Structured Asymmetric*. Asymmetric KPI + diagnostic grids (`7fr : 5fr`, `5fr : 7fr`, `280px : 1fr`) instead of repetitive equal-width marketing cards.
  - **Motion**: `5 / 10` — *Crisp Tactile CSS*. Hardware-accelerated `transform` and `opacity` transitions with weighty spring-like deceleration; never flashy, never distracting during code reading.
- **Brand Emblem**: Minimal 20px monochrome geometric isometric cube-vault SVG (`stroke="currentColor"`, `1.5px` stroke weight) matching `assets/dashboard-showcase.jpg`, paired with the Vault title and a restrained runtime pill (`Cloudflare Workers · D1 + R2 · MCP`).

---

## 2. Color Palette & WCAG AA Calibration

Strict cool-slate neutral ramp (zero warm/cool gray drift, zero pure `#000000`). Maximum **one** brand accent (**Vault Cobalt**), with every color calibrated below **80% HSL saturation** and every foreground/background pair verified to **WCAG 2.1 AA (`≥ 4.5:1`)**.

### Surface & Border Neutrals

| Token | Name | Hex / Value | Functional Role |
| :--- | :--- | :--- | :--- |
| `--bg-inset` | **Void Well** | `#080B10` | Code viewer canvas, diff gutters, input fields, inline `<pre>` previews |
| `--bg-canvas` | **Obsidian Canvas** | `#0B0E14` | Root viewport background (matches `assets/dashboard-showcase.jpg`) |
| `--bg-surface` | **Vault Slate** | `#111622` | Sticky top header, tab rail backdrop, primary structural containers |
| `--bg-elevated` | **Graphite Panel** | `#171E2E` | Interactive cards, KPI tiles, slide-over drawers, confirmation modals |
| `--bg-hover` | **Steel Hover** | `#1E273B` | Hover rows, active file tree item, secondary button hover state |
| `--border-subtle` | **Hairline Slate** | `#242F44` | `1px` structural borders, table dividers, card outlines |
| `--border-strong` | **Control Stroke** | `#34435E` | Input hover borders, focused panel outlines, active segmented toggle borders |

### Typography Neutrals

| Token | Name | Hex | Functional Role | Verified Contrast |
| :--- | :--- | :--- | :--- | :--- |
| `--text-primary` | **Chalk Ink** | `#EDF2FA` | Headings, asset slugs, KPI numerals, primary code text | `17.18:1` on `#0B0E14` / `14.81:1` on `#171E2E` (AAA) |
| `--text-secondary` | **Pewter Ink** | `#9AA8BF` | Descriptions, inactive tab labels, table body metadata | `7.51:1` on `#111622` / `6.92:1` on `#171E2E` (AAA/AA+) |
| `--text-muted` | **Slate Muted** | `#8B9BB4` | Timestamps, device tags, short SHA-256 hashes, keycap hints | `5.90:1` on `#171E2E` (AA+) |
| `--text-gutter` | **Code Gutter** | `#71819B` | Non-selectable code line numbers and diff hunk headers | `4.99:1` on `#080B10` (AA) |

### Single Brand Accent (Vault Cobalt — Saturation ≤ 71%)

| Token | Name | Hex / Value | HSL Sat | Functional Role | Verified Contrast |
| :--- | :--- | :--- | :---: | :--- | :--- |
| `--accent-fill` | **Vault Cobalt** | `#3B6FD4` | `64%` | Primary CTA button fill, active toggle fill | `4.76:1` with `#FFFFFF` ink (AA) |
| `--accent-hover` | **Cobalt Pressed** | `#3262BF` | `59%` | Primary CTA hover/active fill | `5.78:1` with `#FFFFFF` ink (AA+) |
| `--accent-ink` | **Cobalt Signal** | `#6A98E6` | `71%` | Active tab underline, text links, focus ring, `[rule]` badge ink | `5.74:1` on `#171E2E` (AA+) |
| `--accent-tint` | **Cobalt Veil** | `rgba(59, 111, 212, 0.14)` | — | Selected row tint, `[rule]` pill fill, active focus backdrop | Pair with `rgba(106, 152, 230, 0.34)` border |

### Semantic Status & Diff Tokens (Functional Only — Saturation ≤ 74%)

| Semantic Role | Ink Token | Fill Tint | Border | Verified Contrast (on `#171E2E`) | Usage |
| :--- | :--- | :--- | :--- | :---: | :--- |
| **Success / Synced** | `#66D4A0` (`--ok-ink`) | `rgba(54, 179, 126, 0.13)` | `rgba(54, 179, 126, 0.36)` | `9.11:1` (AAA) | Healthy status, `done`, `shared` link, diff `+` lines, `PASS` |
| **Warning / Skill / E2EE** | `#E5AC5B` (`--warn-ink`) | `rgba(214, 146, 58, 0.14)` | `rgba(214, 146, 58, 0.38)` | `8.23:1` (AAA) | `[skill]` pill, `in_progress`, `E2EE` locked badge, `MEDIUM` friction, `429` cooldown |
| **Danger / Conflict / Secret** | `#EE8C8C` (`--danger-ink`) | `rgba(212, 89, 89, 0.14)` | `rgba(212, 89, 89, 0.38)` | `6.95:1` (AA+) | Delete/Revoke CTA, `409` Conflict, `422` Secret Guard, `HIGH` friction, diff `-` lines |
| **Neutral / Read-Only** | `#A3B2C9` (`--neutral-ink`) | `rgba(139, 155, 180, 0.12)` | `#2E3B54` | `7.54:1` (AAA) | `[knowledge]` pill, `open`, `read`-only scope badge |

### Zero-Dep Syntax Highlighting Palette (On `#080B10` Void Well)

- **Comment**: `#71819B` (italic) · **Keyword**: `#7AA8F5` · **String**: `#66D4A0` · **Number / Constant**: `#E5AC5B` · **Key / Property**: `#C3D1E6` · **Operator**: `#8B9BB4` · **Search Match**: `rgba(214, 146, 58, 0.28)` fill with `1px solid #D6923A` outline (active match: `rgba(214, 146, 58, 0.50)` + `#EDF2FA` text).

---

## 3. Typography Rules

- **Strict Dashboard Pairing**: Sans-Serif UI + Monospace Data/Code exclusively. **No `Inter`**, **no generic or editorial serifs** anywhere in the dashboard.
- **Zero-CDN Self-Contained Runtime Contract**: Cloudflare Worker HTML MUST emit zero external Google Fonts or CDN `<link>` requests (enforced by strict CSP `default-src 'self'`). Stacks resolve local developer fonts first and degrade cleanly to native OS geometry:
  - `--font-sans`: `"Geist", "SF Pro Text", "SF Pro Display", -apple-system, BlinkMacSystemFont, "Segoe UI", system-ui, sans-serif`
  - `--font-mono`: `"Geist Mono", "JetBrains Mono", ui-monospace, "SF Mono", Menlo, Monaco, Consolas, monospace`
- **Stitch Preview Pairing**: `Geist` (Headlines & UI) + `JetBrains Mono` (Metrics, Slugs, Code, Labels).
- **Scale & Hierarchy** (weight and color drive hierarchy rather than oversized hero headers):
  - **Page / Modal Title**: `clamp(1.125rem, 1.5vw, 1.375rem)` (`18–22px`), `600` weight, `-0.02em` tracking, `1.3` line-height.
  - **Section Heading**: `0.9375rem` (`15px`), `600` weight, `-0.01em` tracking, `#EDF2FA`.
  - **Body Copy**: `0.875rem` (`14px`), `400` weight, `1.55` line-height, `65ch` max measure for prose/Markdown preview.
  - **Dense UI / Table / Controls**: `0.8125rem` (`13px`), `500` weight, `1.4` line-height.
  - **Micro Labels / Pills / Table Headers**: `0.6875rem` (`11px`), `600` weight, uppercase, `0.06em` letter-spacing, `#8B9BB4`.
  - **Code & Diff Lines**: `0.78125rem` (`12.5px`) `--font-mono`, `1.6` line-height, `tab-size: 2`.
  - **Tabular Numerals Rule**: Every KPI figure (`1.5rem–1.75rem`, `600` weight), latency value (`p50`/`p95`), WoW delta, file size, version number (`v12`), timestamp, and line number MUST apply `font-family: var(--font-mono); font-variant-numeric: tabular-nums;`.

---

## 4. Layout Principles & Spacing Scale

- **Spacing Scale (`4px` base unit)**: `4px` (`--sp-1`), `8px` (`--sp-2`), `12px` (`--sp-3`), `16px` (`--sp-4`), `20px` (`--sp-5`), `24px` (`--sp-6`), `32px` (`--sp-8`).
- **Viewport & Containment**:
  - Root layout uses `min-height: 100dvh` (never `100vh`) with `overflow-x: clip`.
  - Main shell centers within `max-width: 1280px` (`1440px` outer breathing room) with `padding: clamp(16px, 2.5vw, 24px)`.
- **Navigation Shell (Matching `assets/dashboard-showcase.jpg`)**:
  - **Sticky Top Bar** (`56px` height, `#111622`, `1px solid #242F44` bottom border): Left = Geometric Cube Logo + Vault Name + Principal Scope Pill (`Master Admin` / `Read-Only` / `Project Scoped`); Right = E2EE Unlock trigger, Export Bundle, Refresh, Shortcut Help (`?`), Disconnect.
  - **Underline Horizontal Tab Bar** (7 tabs: `Vault`, `Projects`, `Contexts`, `Memories & Tasks`, `Insights`, `History & Audit`, `MCP & Tokens`): `1px` full-width bottom rail (`#242F44`) with a crisp `2px` **Cobalt Signal** (`#6A98E6`) bottom indicator on the active tab, plus subtle numeric keycap hints (`1`–`7`) visible on desktop `≥ 1024px`.
- **Anti-Card-Soup Grid Discipline**:
  - Use **CSS Grid** for all macro layouts; zero `calc()` flexbox percentage hacks.
  - Use elevated cards (`#171E2E`, `10px` radius, `1px solid #242F44`) only when grouping distinct functional zones (KPI summary strip, Code Reader, Insights panels, Modals).
  - Inside dense item lists, version timelines, file trees, and audit tables, prefer **hairline `1px` top dividers (`#242F44`)** inside a single framed `#111622` container rather than stacking nested bordered boxes.
  - **Asymmetric Composition**: Use `minmax(240px, 300px) 1fr` for Project File Tree + Code Reader, `5fr 7fr` for Memories + Tasks split, and `7fr 5fr` for Insights Adoption Funnel + Friction Alerts. Never default to generic 3-equal-column marketing feature rows.
- **Elevation & Radii**:
  - Radius scale: `4px` (badges/keycaps/code inline), `6px` (buttons, inputs), `10px` (panels, cards), `12px` (modals, slide-over drawers), `999px` (status pills).
  - Shadows (tinted to Obsidian `#04060A`, zero colored outer glows):
    - `--shadow-drawer`: `-12px 0 36px rgba(4, 6, 10, 0.55)`
    - `--shadow-modal`: `0 20px 48px rgba(4, 6, 10, 0.68)`
    - `--shadow-toast`: `0 8px 24px rgba(4, 6, 10, 0.50)`

---

## 5. Component Stylings & Interaction States

- **Buttons**:
  - **Primary**: `#3B6FD4` fill, `#FFFFFF` text, `1px solid rgba(255,255,255,0.08)`, `6px` radius, `36px` desktop height (`44px` mobile). Hover `#3262BF`; Active `transform: translateY(1px) scale(0.985)`; zero neon glow.
  - **Secondary / Ghost**: `#171E2E` fill, `#EDF2FA` text, `1px solid #242F44`. Hover `#1E273B` + `#34435E` border.
  - **Danger**: `rgba(212, 89, 89, 0.14)` fill, `#EE8C8C` text, `1px solid rgba(212, 89, 89, 0.38)`. Hover increases fill to `0.22`.
  - **Disabled / Read-Only Restricted**: `opacity: 0.45`, `cursor: not-allowed`, paired with descriptive `aria-disabled="true"` and concise tooltip (`Requires write scope` / `Admin scope required`).
- **Inputs, Selects & Textareas**:
  - Explicit `<label>` positioned above every field (`8px` gap); optional helper text muted below; inline validation/error copy below in `#EE8C8C`. Never use floating labels.
  - Fill `#080B10`, `1px solid #242F44`, `6px` radius, `#EDF2FA` ink, `#71819B` placeholder.
  - Focus state: `border-color: #6A98E6` + `box-shadow: 0 0 0 2px rgba(106, 152, 230, 0.25)` (`:focus-visible` strictly preserved for keyboard users).
- **Status & Kind Pills**:
  - Compact `22px` height, `999px` pill or `4px` monospace bracket tag (`rule`, `skill`, `knowledge`, `E2EE`, `shared`, `v12`, `HIGH`), `11px` `--font-mono` `600` weight, `1px` tinted border.
- **Loading States (Skeletons Only)**:
  - Dimension-matched shimmer blocks (`#171E2E` → `#1E273B` → `#171E2E`, `1.4s` linear-gradient background shift or opacity pulse) preserving exact KPI tile heights, list row heights, and Code Reader lines so layout never jumps (`CLS = 0`). Zero generic circular spinners.
- **Empty States**:
  - Composed bordered panel (`1px dashed #2E3B54`, `#111622`) with a crisp 28px monochrome SVG glyph, concise 1-line explanation of what populates this view, an exact CLI command snippet (`oav project push .`), and at most one primary button CTA (`+ New Asset`, `+ Save Context`).
- **Inline Error & Alert Banners**:
  - Structured alert bar with left `3px` semantic stripe:
    - `409 Conflict`: Crimson stripe, displays server `currentVersion` + `currentSha256` (12 chars) and single action button `Reload Latest Version` without erasing editor text.
    - `422 Secret Guard`: Crimson stripe, displays matched `{ rule, line }` list so user can redact without losing draft content.
    - `429 Rate Limit`: Amber stripe, displays live `Retry in Xs` countdown based on `Retry-After` header and temporarily disables submit button.
- **Drawers & Confirmation Modals**:
  - Backdrop `rgba(6, 8, 13, 0.72)` with subtle `backdrop-filter: blur(4px)`.
  - Slide-over Drawer (Version History Diff): `min(820px, 92vw)` on desktop, `100vw` full-height sheet on `< 768px`.
  - Confirmation Modal (1-Click Revert, Delete, Token Revoke, `?` Shortcuts): centered `min(480px, 92vw)`, Escape-dismissible, focus-trapped, destructive action clearly separated from Cancel.

### v4 Additions: Demo Sandbox Chrome & Bilingual Search Tokens

- **Demo Mode Semantic Surface (Amber Signal — Clearly Distinct from Admin Cobalt)**:
  - **Persistent Demo Banner (`#demoBar`, `.dm-bar`)**: Full-width container docked immediately below sticky `<header class="hd">`, surface `rgba(214, 146, 58, 0.14)` over `#111622` (effective `#2D2725`), `1px solid rgba(214, 146, 58, 0.38)` bottom border, `3px solid #D6923A` left stripe. Verified contrast: Chalk Ink `#EDF2FA` **13.08:1** (AAA), Amber Ink `#E5AC5B` **7.27:1** (AAA), Pewter `#9AA8BF` **6.11:1** (AA+).
  - **Demo Mode Header Pill (`.pl.cw2`)**: Text `DEMO MODE`, `#E5AC5B` ink on `rgba(214, 146, 58, 0.22)` fill (**5.66:1** AA+), `1px solid rgba(214, 146, 58, 0.45)`, `11px` `--font-mono` `600` weight, uppercase. Replaces the live green pulse dot (`.ld`) with a static amber dot (`.ld.ld-dm`, `#D6923A`, no pulse) to indicate offline sandbox state.
  - **Auth Screen Demo CTA Divider (`.au-sep`)**: `1px solid #242F44` horizontal rule with centered muted label (`#8B9BB4`, `12px`) separating primary `Connect` CTA (`#3B6FD4`) from secondary full-width `Try Live Demo` button (`#171E2E` fill, `1px solid #34435E`, `#EDF2FA` ink, hover `#1E273B`).
  - **Read-Only Guided Action State (`.dm-ro`)**: Applied alongside `aria-disabled="true"` (WITHOUT native HTML `disabled` attribute so clicks remain interceptable for guided feedback): `opacity: 0.58`, `cursor: pointer`, dashed or muted border (`#2E3B54`), zero hover fill lift. Clicking triggers the Amber Signal guided toast (`.ts.cw2`) with inline link action (`Deploy Vault`, `#6A98E6` underline hover).
- **Bilingual Hybrid Search Cue (`.bhs`)**:
  - Compact `20px` height monospace badge (`EN ↔ 中文`) positioned beside the `/` keycap inside search input wrappers (`.ig`) on `≥ 640px` (`hidden` below `640px` to prevent mobile crowding): `#6A98E6` ink on `#080B10` well (**6.80:1** AA+), `1px solid rgba(106, 152, 230, 0.34)`, `4px` radius, `pointer-events: none`.
  - Zero inline `style="..."` or `onclick=` attributes; all v4 classes live exclusively inside `<style nonce="{{CSP_NONCE}}">`.

### v5 Additions: Memory Lifecycle Governance, Safety Cues & Feedback Pills

All v5 governance elements reuse existing semantic tokens (`.co`, `.cw2`, `.cd`, `.ca`, `.pl`, `.mt`) to keep the v5 UI delta strictly **`≤ 3.5 KiB gzip`** while achieving **WCAG 2.1 AA+ / AAA** contrast and **zero emojis** (per §9):

- **Lifecycle Status Pills** (`22px` height, `999px` radius, `11px` `--font-mono` `600` weight):
  - **`active`** (`.pl.co`): `#66D4A0` ink on `rgba(54, 179, 126, 0.13)` (effective `#162A2E`), **8.18:1** (AAA).
  - **`pending`** (`pending_verification`, `.pl.cw2`): `#E5AC5B` ink on `rgba(214, 146, 58, 0.14)` (effective `#2D2725`), **7.27:1** (AAA).
  - **`outdated`** (`.pl.cd`): `#EE8C8C` ink on `rgba(212, 89, 89, 0.14)` (effective `#2C1F2A`), **6.56:1** (AA+). Pairs with `.st-o` muted strikethrough body text (`color: #8B9BB4` on `#111622`, **6.41:1** AA+ — never drop contrast via low `opacity`).
  - **`archived`** (`.pl`): `#A3B2C9` ink on `rgba(139, 155, 180, 0.12)` (effective `#202634`), **7.04:1** (AAA).
- **Authorization Safety Micro-Tags** (`18px` height, `4px` radius, `10px` `--font-mono` `600` weight, Void Well `#080B10` fill):
  - **`reference_only`** (`.sf`): `#9AA8BF` ink on `#080B10`, `1px solid #2E3B54`, **8.19:1** (AAA). Shown when `referenceOnly === true && !analogyOnly`.
  - **`analogy_only`** (`.sf.sf-a`): `#E5AC5B` ink on `#080B10`, `1px solid rgba(214, 146, 58, 0.38)`, **9.74:1** (AAA). Shown when `analogyOnly === true` (`scopeStatus === "cross_project_analogy"`).
- **Quick Adoption Feedback Action Pills** (Zero-emoji typographic precision — no `👍`/`⚠️` OS emoji glyphs):
  - **`Used`** (`.sc.sm.fb-u`): Compact `28px` (`36px` mobile) button; hover tints subtle emerald border (`rgba(54, 179, 126, 0.45)` + `#66D4A0` ink); invokes `POST /api/feedback` `{ outcome: "used" }`.
  - **`Verify`** (`.ca.sm`): Shown **only** on `pending_verification` records; Vault Cobalt tint (`#6A98E6`); invokes `POST /api/feedback` `{ outcome: "used", verify: true }`.
  - **`Stale`** (`.cw2.sm`): Shown on `active` / `pending_verification` records; Amber Signal tint (`#E5AC5B`); invokes `POST /api/feedback` `{ outcome: "outdated" }`.
  - In Demo Mode (`dm === 1`), all feedback buttons carry `.dm-ro` + `aria-disabled="true"` (NOT native `disabled`) so clicks trigger the guided read-only Demo toast; for authenticated `read`-only scoped tokens, feedback buttons are omitted or natively disabled (`disabled aria-disabled="true"`).
- **Insights Memory Governance Card (`.gv` / `.gvc`)**:
  - Single framed panel (`#111622`) with header `Memory Governance` + right-aligned emerald `Adoption: XX.X%` pill (or neutral `—` when `adoptionRate === null`).
  - Inside: 4-column hairline-bordered grid (`.gv`, collapses to `2×2` `< 640px`) of recessed Void Well tiles (`.gvc`, `#080B10`, `1px solid #242F44`) displaying `Active` (`#66D4A0`), `Pending` (`#E5AC5B`), `Outdated` (`#EE8C8C`), and `Archived` (`#EDF2FA`, **14.81:1** AAA) counts with muted `Xm · Yc` sub-captions, above a clean `<progress class="mt mto">` Recall Adoption bar (`X used · Y rejected`).

---

## 6. Responsive Breakpoints (`375px` – `1440px`)

| Breakpoint | Viewport Class | Layout Adaptation Rules |
| :--- | :--- | :--- |
| **`< 640px`** | Mobile (`375px` iPhone SE baseline) | Single-column stack everywhere (no side-by-side splits). Sticky header wraps cleanly into 2 compact rows or overflows secondary actions into a `Menu` popover. Tab bar scrolls horizontally (`overflow-x: auto; scrollbar-width: none`) with fade affordance. All interactive controls enforce `min-height: 44px`. Version Diff defaults to **Unified** mode; Drawers expand to `100vw × 100dvh`. Zero horizontal document scroll. |
| **`640px – 767px`** | Large Mobile | Still strictly single-column for main workspaces; KPI strip switches to 2-column grid. |
| **`768px – 1023px`** | Tablet | KPI strip 3–4 columns; `Contexts` editor stays stacked `Write/Preview` toggle; `Projects` file list docks above Code Reader; `Insights` panels stack cleanly; `Memories & Tasks` uses segmented toggle or 2-column grid. |
| **`1024px – 1279px`** | Compact Desktop | Full 2-pane asymmetric splits activate (`Projects` 260px sidebar + Code Reader; `Memories & Tasks` 5fr/7fr; `Insights` 7fr/5fr; Version History **Side-by-Side Diff** enabled). Keyboard shortcut keycap hints (`1–7`, `/`, `?`) become visible. |
| **`≥ 1280px – 1440px+`** | Wide Cockpit | Centered `1280px` container (`24px` gutter) with crisp horizontal breathing room; optimal `65ch` reading width preserved in Markdown previews and wide side-by-side diffs. |

---

## 7. Tactile Micro-Motion

- **Allowed Properties Only**: Animate exclusively `transform` and `opacity` (never `top`, `left`, `width`, `height`, `margin`).
- **Timing & Easing**:
  - Micro-interactions (button press, tab underline slide, pill hover): `140ms cubic-bezier(0.22, 1, 0.36, 1)`.
  - Panel/Drawer/Modal entry: `220ms cubic-bezier(0.16, 1, 0.3, 1)` (`translateX(16px)` → `0` + `opacity: 0` → `1`).
  - Staggered List Reveal: `25ms` cascade delay per row (`--row-idx`, capped at `6` rows / `150ms` total) so tab switches feel crisp and never sluggish.
- **Perpetual Micro-Interactions**:
  - Subtle `2.4s` opacity breathing loop (`0.45 → 1.0 → 0.45`) on the live Vault Sync / Connected status dot (`#36B37E`).
  - Smooth opacity shimmer loop on skeleton loaders while async tab data loads.
- **Reduced Motion Contract**: `@media (prefers-reduced-motion: reduce)` MUST disable all transforms, staggers, and pulse animations (`transition-duration: 0.01ms !important; animation: none !important;`).

---

## 8. Security, CSP & DOM Engineering Contract

Mandatory engineering invariants enforced jointly with `company-fe-dev`, `company-security`, and `company-qa`:

1. **Strict Per-Request Nonce CSP Compatibility**:
   - Inline `<style nonce="{{CSP_NONCE}}">` and `<script nonce="{{CSP_NONCE}}">` ONLY.
   - **Zero inline event handler attributes** (`onclick=`, `onchange=`, `onsubmit=`, `oninput=`, `javascript:` URLs).
   - **Zero inline `style="..."` HTML attributes** on elements (strict CSP `style-src 'nonce-...'` without `'unsafe-inline'` blocks inline style attributes!). Dynamic visibility/width/progress uses CSS classes (`.hidden`, `.is-open`, `.w-pct-*` or `<progress>` / CSS custom properties set safely via `element.style.setProperty()` only if needed, preferring semantic classes & `<meter>`/`<progress>`).
2. **Centralized Event Delegation**:
   - All dynamic interactions dispatch through root container `addEventListener("click" | "submit" | "change" | "input")` inspecting `data-action`, `data-kind`, `data-slug`, `data-version`, `data-tab`, etc.
3. **Zero-XSS Rendering**:
   - Every dynamic text string (slugs, file contents, Markdown preview, syntax-highlighted tokens, diff hunks, error messages, audit actors) is rendered via `textContent` / DOM creation or strict HTML entity escaping (`& < > " '`) **before** any syntax/Markdown wrapping. Raw HTML in Markdown is NEVER interpreted.
4. **Zero External Dependencies**:
   - 0 CDN fonts, 0 CDN icons (all icons inline monochrome `<svg>`), 0 external JS libraries.
5. **Keyboard & Accessibility Baseline**:
   - Semantic landmarks (`<header>`, `<nav role="tablist">`, `<main>`, `<aside role="dialog" aria-modal="true">`), `aria-selected`, `aria-expanded`, `aria-live="polite"` toast region, visible `:focus-visible` cobalt rings (`2px solid #6A98E6`).

---

## 9. Anti-Patterns (Strictly Banned)

- **No emojis** anywhere in UI chrome, buttons, tabs, empty states, or status badges (use crisp 14–16px monochrome inline SVG icons only).
- **No `Inter` font** and **no serif fonts** anywhere in the console.
- **No pure black (`#000000`)** backgrounds.
- **No AI Purple/Cyan neon gradients** or colored outer glow shadows on buttons/cards.
- **No generic 3-column equal card rows** for feature lists or empty onboarding.
- **No fabricated metrics or placeholder SLAs** (never invent `99.98% uptime`, `124ms avg`, or fake counts; display `—` or explicit empty states when live API data is zero/absent).
- **No `LABEL // 2025` typographic clichés** or AI marketing buzzwords (`Elevate`, `Seamless`, `Unleash`, `Next-Gen`).
- **No circular loading spinners** — use dimension-matched skeleton blocks.
- **No floating input labels** — always render crisp labels above controls.
- **No `100vh` height locks** — use `min-height: 100dvh`.
- **No inline `onclick=` / `style=` attributes** and **no `window.confirm()` / `window.alert()`** dialogs (replace with styled, keyboard-accessible confirmation modals).
