---
version: alpha
name: The Token Roast
description: Warm dark espresso monitor surface with restrained amber/gold accents, tabular monospace telemetry, and zero-build developer-tool clarity.
colors:
  primary: "#E2A857"
  secondary: "#34D399"
  tertiary: "#F87171"
  neutral: "#F7EFE6"
  background: "#110D0B"
  surface: "#1B1411"
  surface-elevated: "#241B16"
  muted: "#B8A393"
  gold-soft: "#3A2618"
  ok-bg: "#0F291E"
  ok-text: "#A7F3D0"
  warn: "#FBBF24"
  warn-bg: "#31230F"
  danger-bg: "#321517"
  danger-text: "#FECACA"
  ink-on-gold: "#16100C"
typography:
  h1:
    fontFamily: "system-ui, -apple-system, Segoe UI, Roboto, sans-serif"
    fontSize: 2.25rem
    fontWeight: 700
    lineHeight: 1.12
    letterSpacing: "-0.025em"
  h2:
    fontFamily: "system-ui, -apple-system, Segoe UI, Roboto, sans-serif"
    fontSize: 1.125rem
    fontWeight: 700
    lineHeight: 1.25
    letterSpacing: "-0.015em"
  body-md:
    fontFamily: "system-ui, -apple-system, Segoe UI, Roboto, sans-serif"
    fontSize: 0.9375rem
    fontWeight: 400
    lineHeight: 1.55
  body-sm:
    fontFamily: "system-ui, -apple-system, Segoe UI, Roboto, sans-serif"
    fontSize: 0.8125rem
    fontWeight: 400
    lineHeight: 1.5
  mono-kpi:
    fontFamily: "ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace"
    fontSize: 1.5rem
    fontWeight: 700
    lineHeight: 1.15
    fontFeature: "tnum"
  mono-label:
    fontFamily: "ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace"
    fontSize: 0.75rem
    fontWeight: 600
    lineHeight: 1.3
    letterSpacing: "0.04em"
  mono-code:
    fontFamily: "ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace"
    fontSize: 0.78rem
    fontWeight: 400
    lineHeight: 1.55
rounded:
  xs: 6px
  sm: 8px
  md: 12px
  lg: 16px
  pill: 999px
spacing:
  xs: 6px
  sm: 10px
  md: 16px
  lg: 20px
  xl: 24px
components:
  button-primary:
    backgroundColor: "{colors.primary}"
    textColor: "{colors.ink-on-gold}"
    typography: "{typography.body-sm}"
    rounded: "{rounded.sm}"
    padding: 12px
  button-secondary:
    backgroundColor: "{colors.surface-elevated}"
    textColor: "{colors.neutral}"
    typography: "{typography.body-sm}"
    rounded: "{rounded.sm}"
    padding: 10px
  button-mode:
    backgroundColor: "{colors.gold-soft}"
    textColor: "{colors.primary}"
    typography: "{typography.mono-label}"
    rounded: "{rounded.sm}"
    padding: 10px
  card-surface:
    backgroundColor: "{colors.surface}"
    textColor: "{colors.neutral}"
    rounded: "{rounded.lg}"
    padding: 20px
  badge-live:
    backgroundColor: "{colors.ok-bg}"
    textColor: "{colors.ok-text}"
    typography: "{typography.mono-label}"
    rounded: "{rounded.pill}"
    padding: 6px
  badge-block:
    backgroundColor: "{colors.danger-bg}"
    textColor: "{colors.danger-text}"
    typography: "{typography.mono-label}"
    rounded: "{rounded.xs}"
    padding: 6px
  badge-warn:
    backgroundColor: "{colors.warn-bg}"
    textColor: "{colors.warn}"
    typography: "{typography.mono-label}"
    rounded: "{rounded.xs}"
    padding: 6px
  meta-label:
    backgroundColor: "{colors.surface}"
    textColor: "{colors.muted}"
    typography: "{typography.mono-label}"
    rounded: "{rounded.xs}"
    padding: 4px
  input-field:
    backgroundColor: "{colors.background}"
    textColor: "{colors.neutral}"
    typography: "{typography.body-sm}"
    rounded: "{rounded.sm}"
    padding: 10px
  code-surface:
    backgroundColor: "{colors.background}"
    textColor: "{colors.neutral}"
    typography: "{typography.mono-code}"
    rounded: "{rounded.md}"
    padding: 14px
---

## Overview

The Token Roast is a live developer monitor and red-team sandbox for AI agents behind RoastLock. Its visual direction pairs a warm dark espresso canvas (`#110D0B`) with high-contrast cream typography (`#F7EFE6`), disciplined single-accent roasted amber (`#E2A857`), and semantic telemetry accents (emerald for live/clean states, amber for injection warnings, crimson for blocked secrets).

## Colors

- **Background (`#110D0B`) & Surfaces (`#1B1411`, `#241B16`):** Luminance-stepped espresso layers replace heavy drop shadows and glassmorphism blurs.
- **Primary (`#E2A857`):** Roasted gold reserved for primary CTAs, active selections, and focus rings (`9.18:1` on `#110D0B`; `#16100C` ink on gold = `8.96:1`).
- **Secondary (`#34D399`) & Tertiary (`#F87171`):** Semantic telemetry only — Guest Espresso / clean pass / PII redaction (emerald) and blocked credentials / HTTP 422 alerts (crimson).
- **Borders (`#2E231C` vs `#6A5343`):** Passive structural hairlines stay quiet (`rgba(247, 239, 230, 0.10)`), while interactive inputs, buttons, and SVG table rings use higher-contrast strokes (`#6A5343` / `#E2A857`) so controls remain clearly perceivable.

## Typography

- Zero external font requests (strict `default-src 'self'` CSP, instant first paint).
- Display `h1` uses tight negative tracking (`-0.025em`) and `clamp(1.65rem, 2.8vw, 2.25rem)` for a clear `2.0x` hierarchy step over section `h2` (`1.125rem`).
- Prose copy is constrained to `max-width: 62ch` for comfortable scanning.
- Numeric KPIs and telemetry counters use `font-variant-numeric: tabular-nums` so live 2-second polling never causes layout jitter.

## Layout

- Single centered `.shell` (`max-width: 1360px`), desktop 2-column primary grids collapsing to `1fr` at `<= 960px`.
- Mobile topbar (`<= 640px`) collapses secondary protocol pills to stay single-row (~56px), keeping the headline, primary CTA, KPIs, and top of the Roastery Floorplan above or near the fold.
- All interactive controls meet `>= 44px` minimum touch target height on mobile (`<= 768px`).

## Elevation & Depth

- Depth comes strictly from three background luminance tiers (`#110D0B` → `#1B1411` → `#241B16`) and subtle warm hairlines.
- No `backdrop-filter: blur(...)` or decorative drop shadows.

## Shapes

- Consistent radius ramp: `6px` chips/tags, `8px` inputs/buttons, `12px` inner panels and KPIs, `16px` top-level cards, `999px` live status pills.

## Components

- Primary actions use `button-primary` (solid gold with `#16100C` ink) — never more than one per viewport section.
- Secondary metadata (poll intervals, timestamps, table counts) renders as calm monospace text rather than bordered pills to prevent chrome clutter.
- The 2D SVG Roastery Floorplan switches from a `760x460` landscape schematic on desktop to a `420x620` 2x3 portrait schematic on `<= 640px`, keeping rendered labels `>= 12px`, and exposes full keyboard navigation (`tabindex="0"`, `role="button"`, `Enter`/`Space`, `:focus-visible`).

## Do's and Don'ts

- **Do** keep `textContent` / `createElementNS` exclusively for all peer-generated data (never `innerHTML`).
- **Do** reserve right padding in `.snippet-box` code blocks so copy buttons never overlap code text.
- **Don't** add external CDN fonts, analytics scripts, or inline `<script>` blocks that violate `ui/_headers` CSP.
- **Don't** put borders around passive status text when plain monospace hierarchy already communicates it.
