# AUDIT.md — Phase 1 Audit & Fix
*Cyber Sentinel | Completed: 2026-11-28*

---

## Changes Made

### 1. `frontend/src/api/config.js` — NEW
Single source of truth for all URL/socket resolution.
- `getApiBase()` → REST API base (replaces three separate inline functions)
- `getSocketUrl()` → Socket.io origin URL
- **Fixed:** `localhost:5000` hardcode in both `RealTimeContext.jsx` and `Assistant.jsx` changed to `localhost:5001` (the actual backend port)

### 2. `frontend/src/api/client.js`
- Replaced inline `getBaseUrl()` with `import { getApiBase } from './config'`
- Removed 4 lines of duplicated URL logic

### 3. `frontend/src/context/RealTimeContext.jsx`
- Removed inline `getSocketUrl()` function (12 lines)
- Added static `import axios from 'axios'` to replace two `await import('axios')` dynamic imports → **eliminates Vite build warning** about dynamic import preventing chunk splitting
- Replaced two inline API URL blocks with `getApiBase()`
- Removed `localhost:5000` hardcodes

### 4. `frontend/src/pages/Assistant.jsx`
- Replaced 4-line inline socket URL logic with `import { getSocketUrl } from '../api/config'`
- Removed `localhost:5000` hardcode

### 5. `frontend/index.html`
- Added `<link rel="preconnect">` for fonts.googleapis.com and fonts.gstatic.com
- Added `<link rel="stylesheet">` loading **only Inter + JetBrains Mono** (the two fonts actually referenced in CSS/components)
- Removed Outfit and Space Grotesk (loaded but never used in any component or CSS variable)

### 6. `frontend/src/index.css` — Line 1
- Removed render-blocking `@import url(fonts.googleapis.com…)`
- `<link>` tags in `index.html` load fonts in parallel with page parse; `@import` blocked rendering

### 7. `frontend/src/App.jsx` — Full rewrite
- Converted all 10 page imports to `React.lazy(() => import(...))`
- Wrapped routes in a single `<Suspense fallback={<PageLoader />}>`
- **Result:** Each page now ships as its own JS chunk — initial load only downloads `vendor`, `index`, and `socket` bundles. All page chunks load on demand.
- Build output confirms route splitting: `Dashboard-*.js`, `Assistant-*.js`, etc. are separate files

### 8. `frontend/vercel.json` — DELETED
- Duplicate of root `vercel.json`. Vercel reads only one config file at the project root.
- Root `vercel.json` is complete: has `buildCommand`, `outputDirectory`, `/api` rewrite, and SPA fallback.

### 9. Root `package.json`
- Moved frontend-only packages out of root `dependencies`:
  - `react`, `react-dom`, `react-router-dom`, `recharts`, `socket.io-client`, `@vitejs/plugin-react`, `vite`
  - These already exist in `frontend/package.json`; listing them in root caused unnecessary installs and version conflicts
- Root now only has `concurrently` and `nodemon` as actual runtime dependencies
- `npm run dev` unaffected (Vite is invoked via `vite frontend` which finds it in `frontend/node_modules`)

### 10. `frontend/vite.config.js` (previous session)
- `cacheDir` → OS temp folder → permanent fix for EPERM on Windows
- `strictPort: false` → auto-picks next free port

---

## Build & Test Results

```
Frontend build:  ✅ 0 warnings, 0 errors  (vite build, 938 modules)
Backend tests:   ✅ 132 / 132 PASSED       (run_all_tests.js, 7.54s)
```

---

## Found But NOT Changed (decisions for review)

| Item | Reason deferred |
|---|---|
| `index.css` — 10,583 lines, hardcoded colour hex values | Phase 2: design system tokens |
| `Layout.jsx` — 579 lines, mixed concerns | Phase 3: app shell rebuild |
| `Dashboard.jsx` — 1,400+ lines | Phase 4: component split |
| `AIBubble.jsx` — 591 lines, inline styles | Phase 4: use design system |
| `MacDock.jsx`, `MacMenuBar.jsx` | Phase 3: made into optional profile setting, not removed |
| CORS: allows `*.onrender.com` and `*.vercel.app` broadly | Phase 5: restrict to exact origins |
| `render.yaml` buildCommand runs root `npm install` then `npm run build` which also installs backend — may be slow | Phase 5: separate into two Render services |
| Root `package.json` still has `axios` in dependencies | Used by test runner; kept intentionally |

---

## Security Notes
- No auth, RBAC, rate limit, upload validation, or AI guardrail code was touched.
- No `.env` files were read or modified.
- No secrets appear in any changed file.
