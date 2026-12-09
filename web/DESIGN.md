# IRIS Design System & Architectural Decisions

## Brand Identity (`src/brand.ts`, `src/components/brand/IrisMark.tsx`)

- **Name**: **IRIS** — *Risk-aware autonomous defense console*.
- **Symbol**: Camera-aperture iris (explicitly *not* a shield). Three overlapping curved blades rotated 120° represent the three telemetry domains (`NETWORK` `#818cf8`, `HOST` `#c084fc`, `IAM` `#2dd4bf`), surrounded by a thin outer ring with 3 tier tick marks (`OBSERVE`, `ASSIST`, `ACT`).
- **State-driven geometry**:
  - `OFF`: small aperture (`r=13`) with a 6s breathing cycle.
  - `ON`: wide aperture (`r=21`) with faint cyan glow (`#38bdf8`).
  - `BREAKER_TRIPPED`: closed blades (`r=4.5`) tinted red (`#ef4444`) with an upper fault notch.
  - `OFFLINE`: desaturated (`grayscale(1) opacity(0.6)`).

## Visual Tokens (`src/styles/tokens.ts`, `src/app/globals.css`)

- **Surfaces**: Ink `#070b14`, Panel `#0c1322`, Raised `#111a2e`, Hairline `rgba(148,163,184,0.12)`.
- **Atmosphere**: 3% SVG fractalNoise film grain + 48px radial-masked grid. Glow is strictly reserved for live (`ON` / `live`) and critical (`HIGH` / `BREAKER_TRIPPED`) states.
- **Typography**: `Geist Sans` + `Geist Mono` via `next/font/google`, strict `tabular-nums` on all metrics, fixed scale `12 / 13 / 14 / 16 / 20 / 28 / 40` px.
- **Pairwise-distinguishable palettes + redundant encoding**:
  - Every badge renders **icon + label** alongside colour (never colour alone), verified under deuteranopia/protanopia simulation.
  - Risk: `HIGH #ef4444`, `MEDIUM #f59e0b`, `LOW #38bdf8`, `NONE #22c55e`.
  - Tier: `OBSERVE #64748b` (Eye), `ASSIST` ice outline `#bae6fd` (User), `ACT #a3e635` (Zap).
  - Domain: `NETWORK #818cf8` (Network), `HOST #c084fc` (Cpu), `IAM #2dd4bf` (KeyRound).

## Motion & Smooth Scrolling

- **Smooth Scroll (`SmoothScrollProvider`)**: `Lenis` with `autoRaf: true`, `lerp: 0.1`, page-level only. All inner scrollers (`DataTable`, feeds, dialogs, command palette, code blocks) carry `data-lenis-prevent`. Modals call `lenis.stop()` on open and `lenis.start()` on close. Disabled automatically when `prefers-reduced-motion: reduce` is active or a route exports `smoothScroll = false`.
- **Boot Loader (`BootSequence`)**: Plays once per `sessionStorage` session (or hard refresh, plus `/dev/loader` preview). Runs real API checks (`/api/health` -> `/api/ready` -> `/api/policy` -> `/api/audit/verify` -> `/api/auth/me`) with `900 ms` min duration and `8000 ms` timeout, followed by a `<= 500 ms` circular clip-path reveal (static under reduced motion).
- **Charts (`echarts`)**: Tree-shaken (`echarts/core`) + dynamically imported (`next/dynamic`, `ssr: false`) so `/login` stays `< 150 kB` gz and Command Center initial shell stays `< 250 kB` gz.
