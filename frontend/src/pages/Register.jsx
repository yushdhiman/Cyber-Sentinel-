import { useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { useAuth } from '../context/AuthContext';
import AuthLayout from '../components/auth/AuthLayout';
import { Badge, Button, Card, CardBody, CardFooter, CardHeader } from '../components/ui';

export default function Register() {
  const { register } = useAuth();
  const navigate = useNavigate();

  const [name, setName] = useState('');
  const [email, setEmail] = useState('');
  const [phone, setPhone] = useState('');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [fieldErrors, setFieldErrors] = useState({});
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);

  function validate() {
    const errs = {};
    if (!name.trim() || name.trim().length < 2) {
      errs.name = 'Enter your full name (at least 2 characters).';
    }
    if (!email.trim() || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email.trim())) {
      errs.email = 'Enter a valid work email address.';
    }
    if (password.length < 8) {
      errs.password = 'Password must be at least 8 characters.';
    } else if (!/[A-Z]/.test(password) || !/[0-9]/.test(password) || !/[^A-Za-z0-9]/.test(password)) {
      errs.password = 'Include an uppercase letter, a number, and a symbol.';
    }
    if (confirmPassword !== password) {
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
      await register(name.trim(), email.trim(), password, phone.trim() || undefined);
      navigate('/');
    } catch (err) {
      setError(err.response?.data?.error || 'Unable to complete registration. Please check your details.');
    } finally {
      setLoading(false);
    }
  }

  return (
    <AuthLayout
      headline="Provision Operator Access"
      description="Create a Cyber Sentinel account with NIST-compliant password strength and role-based access control."
    >
      <Card elevated>
        <CardHeader
          title="Create Operator Account"
          description="Register to access the SOC monitoring console."
          actions={<Badge variant="neutral" mono>RBAC</Badge>}
        />
        <CardBody>
          <form onSubmit={handleSubmit} noValidate style={{ display: 'flex', flexDirection: 'column', gap: 'var(--cs-space-3)' }}>
            {error && <div className="cs-alert cs-alert--error" role="alert">{error}</div>}

            <div className="cs-field">
              <label className="cs-field__label" htmlFor="reg-name">Full Name</label>
              <input
                id="reg-name"
                type="text"
                autoComplete="name"
                className={`cs-input ${fieldErrors.name ? 'cs-input--error' : ''}`}
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="Alex Mercer"
              />
              {fieldErrors.name && <span className="cs-field__error">{fieldErrors.name}</span>}
            </div>

            <div className="cs-field">
              <label className="cs-field__label" htmlFor="reg-email">Work Email</label>
              <input
                id="reg-email"
                type="email"
                autoComplete="email"
                className={`cs-input ${fieldErrors.email ? 'cs-input--error' : ''}`}
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="operator@organization.com"
              />
              {fieldErrors.email && <span className="cs-field__error">{fieldErrors.email}</span>}
            </div>

            <div className="cs-field">
              <label className="cs-field__label" htmlFor="reg-phone">Phone (optional, for SMS recovery)</label>
              <input
                id="reg-phone"
                type="tel"
                autoComplete="tel"
                className="cs-input"
                value={phone}
                onChange={(e) => setPhone(e.target.value)}
                placeholder="+15550100"
              />
            </div>

            <div className="cs-field">
              <label className="cs-field__label" htmlFor="reg-password">Password</label>
              <div className="cs-input-group">
                <input
                  id="reg-password"
                  type={showPassword ? 'text' : 'password'}
                  autoComplete="new-password"
                  className={`cs-input cs-input--with-toggle ${fieldErrors.password ? 'cs-input--error' : ''}`}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="Min 8 chars, upper, number, symbol"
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

            <div className="cs-field">
              <label className="cs-field__label" htmlFor="reg-confirm">Confirm Password</label>
              <input
                id="reg-confirm"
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
              {loading ? 'Creating account…' : 'Create Account'}
            </Button>
          </form>
        </CardBody>
        <CardFooter>
          <span style={{ fontSize: '0.8125rem', color: 'var(--cs-text-secondary)' }}>
            Already have access?{' '}
            <Link to="/login" style={{ color: 'var(--cs-accent-text)', textDecoration: 'none', fontWeight: 500 }}>
              Sign in
            </Link>
          </span>
        </CardFooter>
      </Card>
    </AuthLayout>
  );
}
