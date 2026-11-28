import { useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { useAuth } from '../context/AuthContext';
import AuthLayout from '../components/auth/AuthLayout';
import { Badge, Button, Card, CardBody, CardFooter, CardHeader } from '../components/ui';

export default function Login() {
  const { login, verifyMFA } = useAuth();
  const navigate = useNavigate();

  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [fieldErrors, setFieldErrors] = useState({});
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);

  const [mfaChallenge, setMfaChallenge] = useState(null);
  const [totpCode, setTotpCode] = useState('');

  function validateLogin() {
    const errs = {};
    if (!email.trim() || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email.trim())) {
      errs.email = 'Enter a valid email address.';
    }
    if (!password) {
      errs.password = 'Enter your password.';
    }
    setFieldErrors(errs);
    return Object.keys(errs).length === 0;
  }

  async function handleSubmit(e) {
    e.preventDefault();
    setError('');
    if (!validateLogin()) return;

    setLoading(true);
    try {
      const res = await login(email.trim(), password);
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
      // Do not reveal whether an email exists on auth failure
      const status = err.response?.status;
      if (status === 429) {
        setError('Too many sign-in attempts. Please wait a moment and try again.');
      } else if (status === 401 || status === 400) {
        setError('Invalid email or password.');
      } else {
        setError(err.response?.data?.error || 'Unable to sign in right now. Please retry.');
      }
    } finally {
      setLoading(false);
    }
  }

  async function handleMfaSubmit(e) {
    e.preventDefault();
    setError('');
    if (!/^\d{6}$/.test(totpCode.trim())) {
      setFieldErrors({ totp: 'Enter the 6-digit authenticator code.' });
      return;
    }
    setFieldErrors({});
    setLoading(true);
    try {
      await verifyMFA(mfaChallenge.mfaTicket, totpCode.trim());
      navigate('/');
    } catch (err) {
      setError(err.response?.data?.error || 'Invalid or expired authenticator code.');
    } finally {
      setLoading(false);
    }
  }

  return (
    <AuthLayout>
      <Card elevated>
        <CardHeader
          title={mfaChallenge ? 'Two-Factor Verification' : 'Sign in to Cyber Sentinel'}
          description={
            mfaChallenge
              ? 'Enter the 6-digit code from your authenticator app.'
              : 'Access your Security Operations Center console.'
          }
          actions={<Badge variant="accent" dot>TLS</Badge>}
        />
        <CardBody>
          {!mfaChallenge ? (
            <form onSubmit={handleSubmit} noValidate style={{ display: 'flex', flexDirection: 'column', gap: 'var(--cs-space-3)' }}>
              {error && <div className="cs-alert cs-alert--error" role="alert">{error}</div>}

              <div className="cs-field">
                <label className="cs-field__label" htmlFor="login-email">Work Email</label>
                <input
                  id="login-email"
                  type="email"
                  autoComplete="email"
                  className={`cs-input ${fieldErrors.email ? 'cs-input--error' : ''}`}
                  value={email}
                  onChange={(e) => {
                    setEmail(e.target.value);
                    if (fieldErrors.email) setFieldErrors((p) => ({ ...p, email: '' }));
                  }}
                  placeholder="operator@organization.com"
                />
                {fieldErrors.email && <span className="cs-field__error">{fieldErrors.email}</span>}
              </div>

              <div className="cs-field">
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                  <label className="cs-field__label" htmlFor="login-password">Password</label>
                  <Link to="/forgot-password" style={{ fontSize: '0.75rem', color: 'var(--cs-accent-text)', textDecoration: 'none' }}>
                    Forgot password?
                  </Link>
                </div>
                <div className="cs-input-group">
                  <input
                    id="login-password"
                    type={showPassword ? 'text' : 'password'}
                    autoComplete="current-password"
                    className={`cs-input cs-input--with-toggle ${fieldErrors.password ? 'cs-input--error' : ''}`}
                    value={password}
                    onChange={(e) => {
                      setPassword(e.target.value);
                      if (fieldErrors.password) setFieldErrors((p) => ({ ...p, password: '' }));
                    }}
                    placeholder="Enter your password"
                  />
                  <button
                    type="button"
                    className="cs-input-toggle"
                    onClick={() => setShowPassword((s) => !s)}
                    aria-label={showPassword ? 'Hide password' : 'Show password'}
                  >
                    {showPassword ? 'Hide' : 'Show'}
                  </button>
                </div>
                {fieldErrors.password && <span className="cs-field__error">{fieldErrors.password}</span>}
              </div>

              <Button type="submit" variant="primary" size="lg" loading={loading} style={{ width: '100%' }}>
                {loading ? 'Signing in…' : 'Sign In'}
              </Button>
            </form>
          ) : (
            <form onSubmit={handleMfaSubmit} noValidate style={{ display: 'flex', flexDirection: 'column', gap: 'var(--cs-space-3)' }}>
              {error && <div className="cs-alert cs-alert--error" role="alert">{error}</div>}
              <div className="cs-field">
                <label className="cs-field__label" htmlFor="login-totp">Authenticator Code</label>
                <input
                  id="login-totp"
                  type="text"
                  inputMode="numeric"
                  autoComplete="one-time-code"
                  maxLength={6}
                  className={`cs-input cs-mono ${fieldErrors.totp ? 'cs-input--error' : ''}`}
                  value={totpCode}
                  onChange={(e) => setTotpCode(e.target.value.replace(/\D/g, '').slice(0, 6))}
                  placeholder="000000"
                />
                {fieldErrors.totp && <span className="cs-field__error">{fieldErrors.totp}</span>}
              </div>
              <div style={{ display: 'flex', gap: 'var(--cs-space-2)' }}>
                <Button
                  type="button"
                  variant="secondary"
                  onClick={() => { setMfaChallenge(null); setError(''); }}
                  style={{ flex: 1 }}
                >
                  Back
                </Button>
                <Button type="submit" variant="primary" loading={loading} style={{ flex: 2 }}>
                  {loading ? 'Verifying…' : 'Verify Code'}
                </Button>
              </div>
            </form>
          )}
        </CardBody>
        <CardFooter>
          <span style={{ fontSize: '0.8125rem', color: 'var(--cs-text-secondary)' }}>
            New operator?{' '}
            <Link to="/register" style={{ color: 'var(--cs-accent-text)', textDecoration: 'none', fontWeight: 500 }}>
              Create an account
            </Link>
          </span>
        </CardFooter>
      </Card>
    </AuthLayout>
  );
}
