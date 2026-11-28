import { useEffect, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { useAuth } from '../context/AuthContext';
import AuthLayout from '../components/auth/AuthLayout';
import { Button, Card, CardBody, CardFooter, CardHeader, Tabs } from '../components/ui';

export default function ResetPassword() {
  const { resetPassword } = useAuth();
  const [searchParams] = useSearchParams();

  const queryToken = searchParams.get('token') || '';
  const queryMethod = searchParams.get('method') || (queryToken ? 'email' : 'email');
  const queryEmail = searchParams.get('email') || '';

  const [method, setMethod] = useState(queryMethod);
  const [token, setToken] = useState(queryToken);
  const [email, setEmail] = useState(queryEmail);
  const [otp, setOtp] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [fieldErrors, setFieldErrors] = useState({});
  const [error, setError] = useState('');
  const [success, setSuccess] = useState(false);
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    if (queryToken) {
      setMethod('email');
      setToken(queryToken);
    }
  }, [queryToken]);

  function validate() {
    const errs = {};
    if (method === 'email' && !token.trim()) {
      errs.token = 'Enter the reset token from your email.';
    }
    if (method === 'phone') {
      if (!email.trim()) errs.email = 'Enter your registered email.';
      if (!otp.trim()) errs.otp = 'Enter the 6-digit OTP.';
    }
    if (newPassword.length < 8) {
      errs.newPassword = 'Password must be at least 8 characters.';
    }
    if (confirmPassword !== newPassword) {
      errs.confirmPassword = 'Passwords do not match.';
    }
    setFieldErrors(errs);
    return Object.keys(errs).length === 0;
  }

  async function handleSubmit(e) {
    e.preventDefault();
    setError('');
    if (!validate()) return;

    setLoading(true);
    try {
      const payload = method === 'email'
        ? { method: 'email', token: token.trim(), newPassword }
        : { method: 'phone', email: email.trim(), otp: otp.trim(), newPassword };
      await resetPassword(payload);
      setSuccess(true);
    } catch (err) {
      setError(err.response?.data?.error || 'Password reset failed. Verify your token or OTP and try again.');
    } finally {
      setLoading(false);
    }
  }

  return (
    <AuthLayout
      headline="Set a New Password"
      description="Complete your password rotation with a verified recovery token or OTP."
    >
      <Card elevated>
        <CardHeader
          title="Update Password"
          description={success ? 'Your password has been updated.' : 'Choose a strong password of at least 8 characters.'}
        />
        <CardBody>
          {success ? (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--cs-space-3)' }}>
              <div className="cs-alert cs-alert--success" role="status">
                Password updated successfully. You can now sign in with your new credentials.
              </div>
              <Link to="/login" style={{ textDecoration: 'none' }}>
                <Button variant="primary" style={{ width: '100%' }}>Continue to Sign In</Button>
              </Link>
            </div>
          ) : (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--cs-space-3)' }}>
              <Tabs
                activeId={method}
                onChange={(id) => { setMethod(id); setFieldErrors({}); setError(''); }}
                items={[
                  { id: 'email', label: 'Email Token' },
                  { id: 'phone', label: 'Mobile OTP' },
                ]}
              />

              <form onSubmit={handleSubmit} noValidate style={{ display: 'flex', flexDirection: 'column', gap: 'var(--cs-space-3)' }}>
                {error && <div className="cs-alert cs-alert--error" role="alert">{error}</div>}

                {method === 'email' ? (
                  <div className="cs-field">
                    <label className="cs-field__label" htmlFor="rp-token">Reset Token</label>
                    <input
                      id="rp-token"
                      type="text"
                      className={`cs-input cs-mono ${fieldErrors.token ? 'cs-input--error' : ''}`}
                      value={token}
                      onChange={(e) => setToken(e.target.value)}
                      placeholder="Paste recovery token"
                    />
                    {fieldErrors.token && <span className="cs-field__error">{fieldErrors.token}</span>}
                  </div>
                ) : (
                  <>
                    <div className="cs-field">
                      <label className="cs-field__label" htmlFor="rp-email">Email</label>
                      <input
                        id="rp-email"
                        type="email"
                        className={`cs-input ${fieldErrors.email ? 'cs-input--error' : ''}`}
                        value={email}
                        onChange={(e) => setEmail(e.target.value)}
                        placeholder="operator@organization.com"
                      />
                      {fieldErrors.email && <span className="cs-field__error">{fieldErrors.email}</span>}
                    </div>
                    <div className="cs-field">
                      <label className="cs-field__label" htmlFor="rp-otp">OTP Code</label>
                      <input
                        id="rp-otp"
                        type="text"
                        inputMode="numeric"
                        className={`cs-input cs-mono ${fieldErrors.otp ? 'cs-input--error' : ''}`}
                        value={otp}
                        onChange={(e) => setOtp(e.target.value)}
                        placeholder="6-digit OTP"
                      />
                      {fieldErrors.otp && <span className="cs-field__error">{fieldErrors.otp}</span>}
                    </div>
                  </>
                )}

                <div className="cs-field">
                  <label className="cs-field__label" htmlFor="rp-new">New Password</label>
                  <div className="cs-input-group">
                    <input
                      id="rp-new"
                      type={showPassword ? 'text' : 'password'}
                      autoComplete="new-password"
                      className={`cs-input cs-input--with-toggle ${fieldErrors.newPassword ? 'cs-input--error' : ''}`}
                      value={newPassword}
                      onChange={(e) => setNewPassword(e.target.value)}
                      placeholder="At least 8 characters"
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
                  {fieldErrors.newPassword && <span className="cs-field__error">{fieldErrors.newPassword}</span>}
                </div>

                <div className="cs-field">
                  <label className="cs-field__label" htmlFor="rp-confirm">Confirm Password</label>
                  <input
                    id="rp-confirm"
                    type={showPassword ? 'text' : 'password'}
                    autoComplete="new-password"
                    className={`cs-input ${fieldErrors.confirmPassword ? 'cs-input--error' : ''}`}
                    value={confirmPassword}
                    onChange={(e) => setConfirmPassword(e.target.value)}
                    placeholder="Repeat password"
                  />
                  {fieldErrors.confirmPassword && <span className="cs-field__error">{fieldErrors.confirmPassword}</span>}
                </div>

                <Button type="submit" variant="primary" size="lg" loading={loading} style={{ width: '100%' }}>
                  {loading ? 'Updating…' : 'Update Password'}
                </Button>
              </form>
            </div>
          )}
        </CardBody>
        <CardFooter>
          <Link to="/login" style={{ fontSize: '0.8125rem', color: 'var(--cs-accent-text)', textDecoration: 'none', fontWeight: 500 }}>
            ← Back to sign in
          </Link>
        </CardFooter>
      </Card>
    </AuthLayout>
  );
}
