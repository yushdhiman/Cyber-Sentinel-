# DEPLOYMENT.md — Cyber Sentinel Production Deployment Guide

Architecture:
- **Frontend:** Netlify (`netlify.toml` at repository root, builds `frontend/dist`)
- **Backend:** Railway (`railway.toml` at repository root, runs `backend/src/server.js`)
- **Database:** Railway PostgreSQL (`DATABASE_URL` with automatic migrations `001`–`003` on boot)

---

## Backend Environment Variables (Railway Dashboard)

Never commit real values. Set these in the Railway service **Variables** tab:

| Variable | Purpose |
|---|---|
| `NODE_ENV` | Set to `production` |
| `PORT` | Injected automatically by Railway (or `10000`) |
| `DATABASE_URL` | Railway PostgreSQL connection string (`${{Postgres.DATABASE_URL}}`) |
| `JWT_SECRET` | Random secret (>= 32 chars) |
| `JWT_EXPIRES_IN` | Access token TTL (e.g. `2h`) |
| `REFRESH_TOKEN_SECRET` | Random secret (>= 32 chars) |
| `DEVICE_SECRET` | Random secret (>= 16 chars) |
| `CORS_ORIGIN` | Exact comma-separated allowed frontend origin(s), e.g. `https://<NETLIFY_SITE>.netlify.app` |
| `FRONTEND_URL` | Exact frontend URL, e.g. `https://<NETLIFY_SITE>.netlify.app` |
| `INITIAL_ADMIN_EMAIL` | Bootstrap admin account email (first run) |
| `INITIAL_ADMIN_PASSWORD` | Bootstrap admin account password (**>= 12 chars** in production) |
| `GEMINI_API_KEY` | Google Gemini API key for AI Copilot (optional; falls back to rule-based mode if unset) |
| `GEMINI_MODEL` | Gemini model name (optional) |
| `METRICS_TOKEN` | Bearer token protecting `/metrics` endpoint |
| `SMTP_HOST` / `SMTP_PORT` / `SMTP_USER` / `SMTP_PASS` / `SMTP_FROM` | Optional email server for password reset / alerts |
| `TWILIO_ACCOUNT_SID` / `TWILIO_AUTH_TOKEN` / `TWILIO_PHONE_NUMBER` / `FAST2SMS_API_KEY` | Optional SMS gateway |

---

## Frontend Environment Variables (Netlify Dashboard)

| Variable | Purpose |
|---|---|
| `VITE_API_URL` | Full backend API URL: `https://<RAILWAY_DOMAIN>/api` |
| `VITE_SOCKET_URL` | Full backend origin for Socket.IO: `https://<RAILWAY_DOMAIN>` |

---

## Health & Readiness Endpoints

- `GET /health` → Returns `200 OK` with service uptime, WebSocket status, and component summary (`railway.toml` `healthcheckPath = "/health"`).
- `GET /ready` → Runs `SELECT 1` against PostgreSQL when `DATABASE_URL` is configured; returns `200 OK` (`database: "connected"`) or `503` if database is unreachable.

## Database Migrations

`railway.toml` runs `npm --prefix backend run db:migrate && npm --prefix backend start` automatically on boot.
In production with `DATABASE_URL` set, JSON file persistence (`users.json`, `security_state.json`) is disabled so all state is stored in PostgreSQL.
