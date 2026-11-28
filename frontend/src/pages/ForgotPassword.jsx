import { useState } from 'react';
import { Link } from 'react-router-dom';
import { useAuth } from '../context/AuthContext';
import AuthLayout from '../components/auth/AuthLayout';
import { Button, Card, CardBody, CardFooter, CardHeader, Tabs } from '../components/ui';

export default function ForgotPassword() {
  const { forgotPassword } = useAuth();

  const [method, setMethod] = useState('email');
  const [email, setEmail] = useState('');
  const [phone, setPhone] = useState('');
  const [fieldError, setFieldError] = useState('');
  const [submitted, setSubmitted] = useState(false);
  const [loading, setLoading] = useState(false);

  async function handleSubmit(e) {
    e.preventDefault();
    setFieldError('');

    if (method === 'email') {
      if (!email.trim() || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email.trim())) {
        setFieldError('Enter a valid email address.');
        return;
      }
    } else if (!phone.trim() || phone.trim().length < 7) {
      setFieldError('Enter a valid phone number including country code.');
      return;
    }

    setLoading(true);
    try {
      const payload = method === 'email'
        ? { method: 'email', email: email.trim() }
        : { method: 'phone', phone: phone.trim() };
      await forgotPassword(payload);
    } catch (_) {
      // Intentionally swallow 404/account-lookup errors so we never reveal whether an email exists
    } finally {
      setLoading(false);
      setSubmitted(true);
    }
  }

  return (
    <AuthLayout
      headline="Account Recovery"
      description="Request a time-limited password reset token without exposing account existence."
    >
      <Card elevated>
        <CardHeader
          title="Reset Your Password"
          description="Choose a recovery channel below."
        />
        <CardBody>
          {submitted ? (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--cs-space-3)' }}>
              <div className="cs-alert cs-alert--success" role="status">
                If an account matches the details you entered, recovery instructions have been dispatched.
              </div>
              <Link to="/reset-password" style={{ textDecoration: 'none' }}>
                <Button variant="primary" style={{ width: '100%' }}>
                  Enter Reset Token / OTP
                </Button>
              </Link>
            </div>
          ) : (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--cs-space-3)' }}>
              <Tabs
                activeId={method}
                onChange={(id) => { setMethod(id); setFieldError(''); }}
                items={[
                  { id: 'email', label: 'Email Link' },
                  { id: 'phone', label: 'Mobile OTP' },
                ]}
              />

              <form onSubmit={handleSubmit} noValidate style={{ display: 'flex', flexDirection: 'column', gap: 'var(--cs-space-3)' }}>
                {method === 'email' ? (
                  <div className="cs-field">
                    <label className="cs-field__label" htmlFor="fp-email">Registered Email</label>
                    <input
                      id="fp-email"
                      type="email"
                      autoComplete="email"
                      className={`cs-input ${fieldError ? 'cs-input--error' : ''}`}
                      value={email}
                      onChange={(e) => setEmail(e.target.value)}
                      placeholder="operator@organization.com"
                    />
                  </div>
                ) : (
                  <div className="cs-field">
                    <label className="cs-field__label" htmlFor="fp-phone">Registered Phone</label>
                    <input
                      id="fp-phone"
                      type="tel"
                      autoComplete="tel"
                      className={`cs-input ${fieldError ? 'cs-input--error' : ''}`}
                      value={phone}
                      onChange={(e) => setPhone(e.target.value)}
                      placeholder="+15550100"
                    />
                  </div>
                )}

                {fieldError && <span className="cs-field__error">{fieldError}</span>}

                <Button type="submit" variant="primary" size="lg" loading={loading} style={{ width: '100%' }}>
                  {loading ? 'Sending…' : 'Send Recovery Instructions'}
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
