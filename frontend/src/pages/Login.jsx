import { useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { useAuth } from '../context/AuthContext';

export default function Login() {
  const { login, verifyMFA } = useAuth();
  const navigate = useNavigate();

  const [email, setEmail] = useState('admin@sentinel.local');
  const [password, setPassword] = useState('Admin@Sentinel2026!');
  const [showPassword, setShowPassword] = useState(false);
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);

  // MFA Challenge State
  const [mfaChallenge, setMfaChallenge] = useState(null);
  const [totpCode, setTotpCode] = useState('');

  async function handleAuthenticate(e) {
    if (e) e.preventDefault();
    setError('');
    setLoading(true);
    try {
      const res = await login(email, password);
      if (res && res.mfaRequired) {
        setMfaChallenge({
          mfaTicket: res.mfaTicket,
          email: res.email,
          mfaType: res.mfaType || 'totp',
        });
        setTotpCode('');
        return;
      }
      navigate('/');
    } catch (err) {
      setError(err.response?.data?.error || err.message || 'Authentication failed. Please verify credentials.');
    } finally {
      setLoading(false);
    }
  }

  async function handleMfaSubmit(e) {
    e.preventDefault();
    if (!totpCode || totpCode.trim().length !== 6) {
      setError('Please enter a valid 6-digit authenticator code.');
      return;
    }
    setError('');
    setLoading(true);
    try {
      await verifyMFA(mfaChallenge.mfaTicket, totpCode.trim());
      navigate('/');
    } catch (err) {
      setError(err.response?.data?.error || err.message || 'Invalid or expired authenticator code.');
    } finally {
      setLoading(false);
    }
  }

  const handleQuickDemoLogin = () => {
    setEmail('admin@sentinel.local');
    setPassword('Admin@Sentinel2026!');
    setError('');
  };

  return (
    <div className="web-auth-page">
      <div className="web-auth-grid">
        {/* Left Hero Brand Panel */}
        <div className="web-auth-hero-pane">
          <div>
            <div style={{ display: 'flex', alignItems: 'center', gap: 12, marginBottom: 28 }}>
              <div
                style={{
                  width: 44,
                  height: 44,
                  borderRadius: 12,
                  background: 'linear-gradient(135deg, rgba(0,212,255,0.3), rgba(0,255,136,0.15))',
                  border: '1px solid rgba(0,212,255,0.5)',
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'center',
                  boxShadow: '0 0 24px rgba(0,212,255,0.3)',
                }}
              >
                <svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="#00d4ff" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round">
                  <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
                </svg>
              </div>
              <div>
                <div style={{ fontSize: 20, fontWeight: 900, letterSpacing: '0.08em', color: '#fff', fontFamily: 'Space Grotesk, sans-serif' }}>
                  CYBER SENTINEL
                </div>
                <div style={{ fontSize: 11, color: '#00d4ff', fontWeight: 700, letterSpacing: '0.05em' }}>
                  ENTERPRISE DEFENSE PLATFORM
                </div>
              </div>
            </div>

            <h1 style={{ fontSize: 28, fontWeight: 800, color: '#f8fafc', lineHeight: 1.25, marginBottom: 14 }}>
              Autonomous Host &amp; Network SOC Defense
            </h1>

            <p style={{ fontSize: 13.5, color: '#94a3b8', lineHeight: 1.6, marginBottom: 32 }}>
              Enterprise-grade real-time security telemetry, zero-day threat correlation, and automated incident containment engineered for modern organizations.
            </p>

            {/* Feature Highlights */}
            <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
                <span style={{ fontSize: 16 }}>🛡️</span>
                <span style={{ fontSize: 13, color: '#cbd5e1' }}>
                  <strong>Heuristic SIEM Detection</strong> with real-time port audit
                </span>
              </div>
              <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
                <span style={{ fontSize: 16 }}>⚡</span>
                <span style={{ fontSize: 13, color: '#cbd5e1' }}>
                  <strong>Dual-Control Autonomous Remediation</strong> &amp; hash chains
                </span>
              </div>
              <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
                <span style={{ fontSize: 16 }}>🤖</span>
                <span style={{ fontSize: 13, color: '#cbd5e1' }}>
                  <strong>Gemini AI Security Copilot</strong> with reasoning telemetry
                </span>
              </div>
            </div>
          </div>

          {/* Compliance Footer */}
          <div style={{ paddingTop: 24, borderTop: '1px solid rgba(255,255,255,0.08)', display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
            <span style={{ fontSize: 11, color: '#64748b' }}>
              NIST SP 800-61 · SOC 2 Type II · ISO 27001
            </span>
            <span style={{ fontSize: 11, color: '#00ff88', fontWeight: 700 }}>
              ● 24/7 SENSORS ONLINE
            </span>
          </div>
        </div>

        {/* Right Authentication Form Panel */}
        <div className="web-auth-form-pane">
          <div style={{ marginBottom: 24 }}>
            <h2 style={{ fontSize: 22, fontWeight: 800, color: '#f8fafc', marginBottom: 6 }}>
              {mfaChallenge ? 'Two-Factor Authentication' : 'Mission Command Sign-In'}
            </h2>
            <p style={{ fontSize: 13, color: '#94a3b8' }}>
              {mfaChallenge
                ? 'Enter the 6-digit verification code from your authenticator app.'
                : 'Enter your clearance credentials to access the SOC operations center.'}
            </p>
          </div>

          {/* Quick Demo Credentials Fill Button */}
          {!mfaChallenge && (
            <button type="button" className="web-demo-fill-btn" onClick={handleQuickDemoLogin}>
              <span>⚡</span>
              <span>Quick-Fill Demo Credentials (Admin)</span>
            </button>
          )}

          {error && (
            <div
              style={{
                padding: '10px 14px',
                borderRadius: 8,
                background: 'rgba(255, 51, 102, 0.12)',
                border: '1px solid rgba(255, 51, 102, 0.35)',
                color: '#ff3366',
                fontSize: 12.5,
                marginBottom: 16,
                display: 'flex',
                alignItems: 'center',
                gap: 8,
              }}
            >
              <span>⚠</span>
              <span>{error}</span>
            </div>
          )}

          {mfaChallenge ? (
            /* MFA Challenge Form */
            <form onSubmit={handleMfaSubmit}>
              <div className="web-auth-input-group">
                <label className="web-auth-label">Authenticator Passcode (TOTP)</label>
                <div className="web-auth-input-wrap">
                  <input
                    type="text"
                    maxLength={6}
                    autoFocus
                    value={totpCode}
                    onChange={(e) => setTotpCode(e.target.value.replace(/\D/g, ''))}
                    placeholder="000000"
                    style={{
                      letterSpacing: '0.4em',
                      textAlign: 'center',
                      fontSize: 20,
                      fontWeight: 800,
                    }}
                    className="web-auth-input"
                  />
                </div>
              </div>

              <button type="submit" disabled={loading} className="web-auth-submit-btn">
                {loading ? 'Verifying Code...' : 'Verify & Enter Console →'}
              </button>

              <button
                type="button"
                onClick={() => setMfaChallenge(null)}
                style={{
                  width: '100%',
                  marginTop: 12,
                  background: 'transparent',
                  border: 'none',
                  color: '#94a3b8',
                  fontSize: 12,
                  cursor: 'pointer',
                }}
              >
                ← Back to standard login
              </button>
            </form>
          ) : (
            /* Standard Password Form */
            <form onSubmit={handleAuthenticate}>
              <div className="web-auth-input-group">
                <label className="web-auth-label">Operator Email Address</label>
                <div className="web-auth-input-wrap">
                  <span style={{ marginRight: 10, opacity: 0.6 }}>✉</span>
                  <input
                    type="email"
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                    placeholder="operator@sentinel.defense"
                    required
                    className="web-auth-input"
                  />
                </div>
              </div>

              <div className="web-auth-input-group">
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                  <label className="web-auth-label">Passcode</label>
                  <Link
                    to="/forgot-password"
                    style={{ fontSize: 11.5, color: '#00d4ff', textDecoration: 'none' }}
                  >
                    Forgot passcode?
                  </Link>
                </div>
                <div className="web-auth-input-wrap">
                  <span style={{ marginRight: 10, opacity: 0.6 }}>🔒</span>
                  <input
                    type={showPassword ? 'text' : 'password'}
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    placeholder="••••••••••••"
                    required
                    className="web-auth-input"
                  />
                  <button
                    type="button"
                    onClick={() => setShowPassword(!showPassword)}
                    style={{
                      background: 'transparent',
                      border: 'none',
                      color: '#94a3b8',
                      cursor: 'pointer',
                      fontSize: 14,
                      padding: 4,
                    }}
                  >
                    {showPassword ? '🙈' : '👁️'}
                  </button>
                </div>
              </div>

              <button type="submit" disabled={loading} className="web-auth-submit-btn">
                {loading ? 'Authenticating Clearance...' : 'Authenticate & Enter Console →'}
              </button>
            </form>
          )}

          {/* Footer links */}
          <div style={{ marginTop: 24, textAlign: 'center', fontSize: 12.5, color: '#94a3b8' }}>
            Need new operator clearance?{' '}
            <Link to="/register" style={{ color: '#00d4ff', fontWeight: 700, textDecoration: 'none' }}>
              Register Profile
            </Link>
          </div>
        </div>
      </div>
    </div>
  );
}
