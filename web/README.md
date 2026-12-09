# IRIS — Cyber Defense Cockpit (`web/`)

## Architecture & Transport

- **Framework**: Next.js 15 App Router, React 19, strict TypeScript (`noImplicitAny: true`), Tailwind CSS v4, ECharts (tree-shaken + dynamically imported), TanStack Query/Table/Virtual, `motion`, `lenis`, `cmdk`, `lucide-react`.
- **REST API Proxy**: All `/api/*` REST requests go through Next.js `rewrites()` in `next.config.mjs` to `API_ORIGIN` (default `http://127.0.0.1:8000`) so httpOnly cookies stay same-origin with zero CORS preflights.
- **SSE Stream (`/api/stream`)**: Next.js `rewrites()` buffers chunked `text/event-stream` responses in dev/production mode. Therefore `EventStreamProvider` connects `EventSource` directly to `${NEXT_PUBLIC_API_ORIGIN}/api/stream` with `{ withCredentials: true }`. FastAPI CORS is configured to allow `GUI_ORIGIN`, `allow_credentials=True`, and `X-Requested-With`.
- **Cookie Security**: `COOKIE_SECURE` env var controls the `Secure` attribute on the `access_token` cookie (`false` on `http://localhost`, `true` behind HTTPS).

## Commands

```bash
npm run gen:api    # Regenerate src/lib/api/schema.d.ts from ../docs/openapi.json
npm run check:api  # Fail if src/lib/api/schema.d.ts is stale
npm run lint       # ESLint (--max-warnings 0)
npm run typecheck  # tsc --noEmit
npm run build      # Production build & bundle size report
npm run test:e2e   # Playwright end-to-end + axe-core + Lenis + screenshot suite
```
