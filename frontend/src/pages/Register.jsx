import { useState, useRef, useEffect } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { useAuth } from '../context/AuthContext';

// ── Country list ─────────────────────────────────────────────────────────────
const COUNTRIES = [
  { code: 'IN', name: 'India',                dial: '+91',  flag: '🇮🇳' },
  { code: 'US', name: 'United States',         dial: '+1',   flag: '🇺🇸' },
  { code: 'GB', name: 'United Kingdom',        dial: '+44',  flag: '🇬🇧' },
  { code: 'AU', name: 'Australia',             dial: '+61',  flag: '🇦🇺' },
  { code: 'CA', name: 'Canada',                dial: '+1',   flag: '🇨🇦' },
  { code: 'DE', name: 'Germany',               dial: '+49',  flag: '🇩🇪' },
  { code: 'FR', name: 'France',                dial: '+33',  flag: '🇫🇷' },
  { code: 'JP', name: 'Japan',                 dial: '+81',  flag: '🇯🇵' },
  { code: 'SG', name: 'Singapore',             dial: '+65',  flag: '🇸🇬' },
  { code: 'AE', name: 'UAE',                   dial: '+971', flag: '🇦🇪' },
  { code: 'SA', name: 'Saudi Arabia',          dial: '+966', flag: '🇸🇦' },
  { code: 'BR', name: 'Brazil',                dial: '+55',  flag: '🇧🇷' },
  { code: 'ZA', name: 'South Africa',          dial: '+27',  flag: '🇿🇦' },
];

function CountrySelector({ selected, onChange }) {
  const [open, setOpen] = useState(false);
  const [search, setSearch] = useState('');
  const dropRef = useRef(null);
  const searchRef = useRef(null);

  const filtered = COUNTRIES.filter(c =>
    c.name.toLowerCase().includes(search.toLowerCase()) ||
    c.dial.includes(search) ||
    c.code.toLowerCase().includes(search.toLowerCase())
  );

  useEffect(() => {
    function handleClick(e) {
      if (dropRef.current && !dropRef.current.contains(e.target)) setOpen(false);
    }
    document.addEventListener('mousedown', handleClick);
    return () => document.removeEventListener('mousedown', handleClick);
  }, []);

  useEffect(() => {
    if (open) setTimeout(() => searchRef.current?.focus(), 50);
    else setSearch('');
  }, [open]);

  return (
    <div ref={dropRef} style={{ position: 'relative', flexShrink: 0 }}>
      <button
        type="button"
        onClick={() => setOpen(p => !p)}
        style={{
          display: 'flex', alignItems: 'center', gap: 6,
          padding: '0 12px',
          height: 46,
          background: 'rgba(255, 255, 255, 0.05)',
          border: '1px solid rgba(255, 255, 255, 0.12)',
          borderRadius: '10px 0 0 10px',
          borderRight: 'none',
          cursor: 'pointer', color: '#fff',
          fontSize: 13, fontFamily: 'inherit',
          minWidth: 92, whiteSpace: 'nowrap',
        }}
      >
        <span style={{ fontSize: 14 }}>{selected.flag}</span>
        <span style={{ color: '#00d4ff', fontWeight: 700, fontSize: 12 }}>
          {selected.dial}
        </span>
        <span style={{ fontSize: 9, opacity: 0.6 }}>▼</span>
      </button>

      {open && (
        <div style={{
          position: 'absolute', top: 'calc(100% + 4px)', left: 0,
          width: 220, maxHeight: 200,
          background: 'rgba(15, 23, 42, 0.98)',
          backdropFilter: 'blur(30px)',
          border: '1px solid rgba(0, 212, 255, 0.3)',
          borderRadius: 10,
          boxShadow: '0 12px 35px rgba(0,0,0,0.8)',
          zIndex: 1000, overflow: 'hidden',
          display: 'flex', flexDirection: 'column',
        }}>
          <input
            ref={searchRef}
            value={search}
            onChange={e => setSearch(e.target.value)}
            placeholder="Search country..."
            style={{
              padding: '8px 10px', background: 'rgba(255,255,255,0.06)',
              border: 'none', borderBottom: '1px solid rgba(255,255,255,0.1)',
              color: '#fff', fontSize: 11, outline: 'none',
            }}
          />
          <div style={{ overflowY: 'auto', flex: 1 }}>
            {filtered.map(c => (
              <div
                key={c.code}
                onClick={() => { onChange(c); setOpen(false); }}
                style={{
                  padding: '7px 10px', display: 'flex', alignItems: 'center',
                  gap: 8, cursor: 'pointer', fontSize: 11.5,
                  background: c.code === selected.code ? 'rgba(0,212,255,0.2)' : 'transparent',
                }}
                onMouseEnter={e => e.currentTarget.style.background = 'rgba(0,212,255,0.15)'}
                onMouseLeave={e => e.currentTarget.style.background = c.code === selected.code ? 'rgba(0,212,255,0.2)' : 'transparent'}
              >
                <span>{c.flag}</span>
                <span style={{ flex: 1, color: '#fff' }}>{c.name}</span>
                <span style={{ color: '#00d4ff', fontWeight: 600 }}>{c.dial}</span>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}

export default function Register() {
  const { register } = useAuth();
  const navigate = useNavigate();

  const [name, setName] = useState('');
  const [email, setEmail] = useState('');
  const [phoneNumber, setPhoneNumber] = useState('');
  const [country, setCountry] = useState(COUNTRIES[0]);
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);

  const fullPhone = phoneNumber.trim() ? `${country.dial}${phoneNumber.trim()}` : '';

  async function handleSubmit(e) {
    e.preventDefault();
    setError('');

    if (phoneNumber.trim() && !/^\d{4,15}$/.test(phoneNumber.trim())) {
      return setError('Enter a valid phone number (digits only, 4–15 chars)');
    }

    setLoading(true);
    try {
      await register(name, email, password, fullPhone);
      navigate('/');
    } catch (err) {
      setError(err.response?.data?.error || 'Registration failed. Review details and retry.');
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="web-auth-page">
      <div className="web-auth-grid">
        {/* Left Hero Panel */}
        <div className="web-auth-hero-pane">
          <div>
            <div style={{ display: 'flex', alignItems: 'center', gap: 12, marginBottom: 28 }}>
              <div
                style={{
                  width: 44,
                  height: 44,
                  borderRadius: 12,
                  background: 'linear-gradient(135deg, rgba(0,255,136,0.3), rgba(0,212,255,0.15))',
                  border: '1px solid rgba(0,255,136,0.5)',
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'center',
                  boxShadow: '0 0 24px rgba(0,255,136,0.3)',
                }}
              >
                <svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="#00ff88" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round">
                  <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
                </svg>
              </div>
              <div>
                <div style={{ fontSize: 20, fontWeight: 900, letterSpacing: '0.08em', color: '#fff', fontFamily: 'Space Grotesk, sans-serif' }}>
                  CYBER SENTINEL
                </div>
                <div style={{ fontSize: 11, color: '#00ff88', fontWeight: 700, letterSpacing: '0.05em' }}>
                  NODE ENROLLMENT GATEWAY
                </div>
              </div>
            </div>

            <h1 style={{ fontSize: 28, fontWeight: 800, color: '#f8fafc', lineHeight: 1.25, marginBottom: 14 }}>
              Provision New Operator Clearance
            </h1>

            <p style={{ fontSize: 13.5, color: '#94a3b8', lineHeight: 1.6, marginBottom: 32 }}>
              Enroll authorized SOC analysts, incident response operators, and security engineers into the defense perimeter.
            </p>

            <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
                <span style={{ fontSize: 16 }}>🔑</span>
                <span style={{ fontSize: 13, color: '#cbd5e1' }}>
                  <strong>Role-Based Access Control</strong> (Analyst, Admin, Auditor)
                </span>
              </div>
              <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
                <span style={{ fontSize: 16 }}>📱</span>
                <span style={{ fontSize: 13, color: '#cbd5e1' }}>
                  <strong>SMS / TOTP Multi-Factor Authentication</strong> ready
                </span>
              </div>
              <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
                <span style={{ fontSize: 16 }}>📜</span>
                <span style={{ fontSize: 13, color: '#cbd5e1' }}>
                  <strong>Immutable Audit Logging</strong> for every operator action
                </span>
              </div>
            </div>
          </div>

          <div style={{ paddingTop: 24, borderTop: '1px solid rgba(255,255,255,0.08)', display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
            <span style={{ fontSize: 11, color: '#64748b' }}>
              Zero Trust Architecture · FIPS 140-2
            </span>
            <span style={{ fontSize: 11, color: '#00d4ff', fontWeight: 700 }}>
              ● GATEWAY SECURE
            </span>
          </div>
        </div>

        {/* Right Form Panel */}
        <div className="web-auth-form-pane">
          <div style={{ marginBottom: 20 }}>
            <h2 style={{ fontSize: 22, fontWeight: 800, color: '#f8fafc', marginBottom: 6 }}>
              Create Operator Profile
            </h2>
            <p style={{ fontSize: 13, color: '#94a3b8' }}>
              Enter your identity details to provision your clearance credentials.
            </p>
          </div>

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

          <form onSubmit={handleSubmit}>
            <div className="web-auth-input-group">
              <label className="web-auth-label">Full Name</label>
              <div className="web-auth-input-wrap">
                <span style={{ marginRight: 10, opacity: 0.6 }}>👤</span>
                <input
                  type="text"
                  value={name}
                  onChange={e => setName(e.target.value)}
                  placeholder="Alex Mercer"
                  required
                  className="web-auth-input"
                />
              </div>
            </div>

            <div className="web-auth-input-group">
              <label className="web-auth-label">Official Email</label>
              <div className="web-auth-input-wrap">
                <span style={{ marginRight: 10, opacity: 0.6 }}>✉</span>
                <input
                  type="email"
                  value={email}
                  onChange={e => setEmail(e.target.value)}
                  placeholder="alex.mercer@sentinel.defense"
                  required
                  className="web-auth-input"
                />
              </div>
            </div>

            <div className="web-auth-input-group">
              <label className="web-auth-label">Mobile Number (Optional for 2FA)</label>
              <div style={{ display: 'flex' }}>
                <CountrySelector selected={country} onChange={setCountry} />
                <div className="web-auth-input-wrap" style={{ flex: 1, borderRadius: '0 10px 10px 0' }}>
                  <input
                    type="tel"
                    value={phoneNumber}
                    onChange={e => setPhoneNumber(e.target.value.replace(/\D/g, ''))}
                    placeholder="9876543210"
                    maxLength={15}
                    className="web-auth-input"
                  />
                </div>
              </div>
            </div>

            <div className="web-auth-input-group">
              <label className="web-auth-label">Security Passcode (Min 8 Characters)</label>
              <div className="web-auth-input-wrap">
                <span style={{ marginRight: 10, opacity: 0.6 }}>🔒</span>
                <input
                  type={showPassword ? 'text' : 'password'}
                  value={password}
                  onChange={e => setPassword(e.target.value)}
                  placeholder="••••••••••••"
                  required
                  minLength={8}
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
              {loading ? 'Enrolling Operator...' : 'Create Clearance Profile →'}
            </button>
          </form>

          <div style={{ marginTop: 22, textAlign: 'center', fontSize: 12.5, color: '#94a3b8' }}>
            Already hold active clearance?{' '}
            <Link to="/login" style={{ color: '#00d4ff', fontWeight: 700, textDecoration: 'none' }}>
              Sign In Here
            </Link>
          </div>
        </div>
      </div>
    </div>
  );
}
