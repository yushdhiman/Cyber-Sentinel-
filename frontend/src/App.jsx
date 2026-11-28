import { lazy, Suspense, useEffect, useState } from 'react';
import { Routes, Route, Navigate } from 'react-router-dom';
import { AuthProvider } from './context/AuthContext';
import { RealTimeProvider } from './context/RealTimeContext';
import ErrorBoundary from './components/ErrorBoundary';
import ProtectedRoute from './components/ProtectedRoute';
import Layout from './components/Layout';
import { ToastProvider } from './components/ui';

// ── Route-level code splitting ────────────────────────────────────────────────
// Auth pages (small — load immediately)
const Login           = lazy(() => import('./pages/Login'));
const Register        = lazy(() => import('./pages/Register'));
const ForgotPassword  = lazy(() => import('./pages/ForgotPassword'));
const ResetPassword   = lazy(() => import('./pages/ResetPassword'));

// App pages (large — loaded on demand)
const Dashboard       = lazy(() => import('./pages/Dashboard'));
const Incidents       = lazy(() => import('./pages/Incidents'));
const LogAnalyzer     = lazy(() => import('./pages/LogAnalyzer'));
const VulnScanner     = lazy(() => import('./pages/VulnScanner'));
const ThreatIntel     = lazy(() => import('./pages/ThreatIntel'));
const Assistant       = lazy(() => import('./pages/Assistant'));
const SecurityTools   = lazy(() => import('./pages/SecurityTools'));
const ProtectionCenter = lazy(() => import('./pages/ProtectionCenter'));
const Sandbox         = lazy(() => import('./pages/Sandbox'));
const Profile         = lazy(() => import('./pages/Profile'));
const DesignSystem    = import.meta.env.DEV ? lazy(() => import('./pages/DesignSystem')) : null;

// ── Loading fallback ──────────────────────────────────────────────────────────
function PageLoader() {
  return (
    <div style={{
      display: 'flex',
      alignItems: 'center',
      justifyContent: 'center',
      height: '100vh',
      background: 'var(--bg, #030712)',
      color: 'var(--text-dim, #94a8c6)',
      fontFamily: 'Inter, sans-serif',
      fontSize: '0.875rem',
      gap: '0.5rem',
    }}>
      <span style={{ opacity: 0.6 }}>Loading…</span>
    </div>
  );
}

function ServerWakeBanner() {
  const [waking, setWaking] = useState(false);

  useEffect(() => {
    const handler = (e) => setWaking(Boolean(e?.detail?.waking));
    window.addEventListener('cs-server-waking', handler);
    return () => window.removeEventListener('cs-server-waking', handler);
  }, []);

  if (!waking) return null;

  return (
    <div
      role="status"
      aria-live="polite"
      style={{
        position: 'fixed',
        top: 12,
        left: '50%',
        transform: 'translateX(-50%)',
        zIndex: 1300,
        padding: '8px 16px',
        borderRadius: 'var(--cs-radius-pill)',
        background: 'var(--cs-bg-elevated)',
        border: '1px solid var(--cs-accent-border)',
        boxShadow: 'var(--cs-shadow-md)',
        color: 'var(--cs-text-primary)',
        fontSize: '0.8125rem',
        display: 'flex',
        alignItems: 'center',
        gap: 8,
      }}
    >
      <span className="cs-btn__spinner" style={{ color: 'var(--cs-accent)' }} aria-hidden="true" />
      <span>Waking up the server…</span>
    </div>
  );
}

function AppShell() {
  const [theme, setTheme] = useState(() => localStorage.getItem('cs_theme') || 'dark');

  useEffect(() => {
    document.documentElement.setAttribute('data-theme', theme);
    localStorage.setItem('cs_theme', theme);
  }, [theme]);

  function toggleTheme() {
    setTheme((t) => (t === 'dark' ? 'light' : 'dark'));
  }

  return (
    <Suspense fallback={<PageLoader />}>
      <Routes>
        <Route path="/login"           element={<Login />} />
        <Route path="/register"        element={<Register />} />
        <Route path="/forgot-password" element={<ForgotPassword />} />
        <Route path="/reset-password"  element={<ResetPassword />} />
        {import.meta.env.DEV && DesignSystem && (
          <Route path="/design-system" element={<DesignSystem />} />
        )}
        <Route
          path="/*"
          element={
            <ProtectedRoute>
              <Layout theme={theme} onToggleTheme={toggleTheme}>
                <Routes>
                  <Route path="/"                element={<Dashboard />} />
                  <Route path="/incidents"       element={<Incidents />} />
                  <Route path="/log-analyzer"    element={<LogAnalyzer />} />
                  <Route path="/vuln-scanner"    element={<VulnScanner />} />
                  <Route path="/threat-intel"    element={<ThreatIntel />} />
                  <Route path="/assistant"       element={<Assistant />} />
                  <Route path="/security-tools"  element={<SecurityTools />} />
                  <Route path="/protection-center" element={<ProtectionCenter />} />
                  <Route path="/sandbox"         element={<Sandbox />} />
                  <Route path="/profile"         element={<Profile />} />
                  <Route path="*"                element={<Navigate to="/" replace />} />
                </Routes>
              </Layout>
            </ProtectedRoute>
          }
        />
      </Routes>
    </Suspense>
  );
}

export default function App() {
  return (
    <ErrorBoundary>
      <ToastProvider>
        <ServerWakeBanner />
        <AuthProvider>
          <RealTimeProvider>
            <AppShell />
          </RealTimeProvider>
        </AuthProvider>
      </ToastProvider>
    </ErrorBoundary>
  );
}
