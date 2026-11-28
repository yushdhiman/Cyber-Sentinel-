/**
 * src/api/config.js
 * Single source of truth for all API and Socket.io URL resolution.
 * Used by: api/client.js, context/RealTimeContext.jsx, pages/Assistant.jsx
 */

/**
 * Returns the base URL for REST API calls.
 * - In production (VITE_API_URL set): uses that value
 * - Otherwise: '/api' (proxied by Vite in dev, rewritten by Vercel in prod)
 */
export function getApiBase() {
  if (import.meta.env.VITE_API_URL) return import.meta.env.VITE_API_URL;
  return '/api';
}

/**
 * Returns the Socket.io server URL (must be a full origin, not a path).
 * Resolution order:
 *   1. VITE_SOCKET_URL   – explicit override
 *   2. VITE_API_URL      – strip trailing /api if present
 *   3. Dev mode          – http://localhost:5001 (backend default port)
 *   4. Production        – same origin as the page (Vercel rewrites won't forward WS,
 *                          so VITE_SOCKET_URL should be set to the Render backend URL)
 */
export function getSocketUrl() {
  if (import.meta.env.VITE_SOCKET_URL) return import.meta.env.VITE_SOCKET_URL;

  if (import.meta.env.VITE_API_URL && import.meta.env.VITE_API_URL !== '/api') {
    return import.meta.env.VITE_API_URL.replace(/\/api$/, '');
  }

  if (import.meta.env.DEV) return 'http://localhost:5001';

  if (typeof window !== 'undefined') return window.location.origin;

  return '';
}
