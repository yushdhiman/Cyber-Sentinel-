import { NavLink, useNavigate, useLocation } from 'react-router-dom';
import { useAuth } from '../context/AuthContext';
import { useRealTime } from '../context/RealTimeContext';
import { useState, useEffect, useRef } from 'react';

// Common Components
import AIBubble from './AIBubble';
import MacHelpTour from './MacHelpTour';

const NAV_GROUPS = [
  {
    title: 'OPERATIONS & SOC',
    items: [
      {
        to: '/',
        label: 'Dashboard',
        icon: (
          <svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round">
            <rect x="3" y="3" width="7" height="9" rx="1.5"></rect>
            <rect x="14" y="3" width="7" height="5" rx="1.5"></rect>
            <rect x="14" y="12" width="7" height="9" rx="1.5"></rect>
            <rect x="3" y="16" width="7" height="5" rx="1.5"></rect>
          </svg>
        ),
      },
      {
        to: '/incidents',
        label: 'Incidents & SOC',
        badge: 'SOC',
        badgeColor: '#ff375f',
        icon: (
          <svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round">
            <polygon points="12 2 15.09 8.26 22 9.27 17 14.14 18.18 21.02 12 17.77 5.82 21.02 7 14.14 2 9.27 8.91 8.26 12 2"></polygon>
          </svg>
        ),
      },
      {
        to: '/assistant',
        label: 'AI Copilot Agent',
        badge: 'AI',
        badgeColor: '#bf5af2',
        icon: (
          <svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round">
            <path d="M21 16V8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16z"></path>
            <polyline points="3.27 6.96 12 12.01 20.73 6.96"></polyline>
            <line x1="12" y1="22.08" x2="12" y2="12"></line>
          </svg>
        ),
      },
    ],
  },
  {
    title: 'THREAT INTELLIGENCE',
    items: [
      {
        to: '/threat-intel',
        label: 'Threat Radar & IOCs',
        icon: (
          <svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round">
            <path d="M4 15s1-1 4-1 5 2 8 2 4-1 4-1V3s-1 1-4 1-5-2-8-2-4 1-4 1z"></path>
            <line x1="4" y1="22" x2="4" y2="15"></line>
          </svg>
        ),
      },
      {
        to: '/log-analyzer',
        label: 'SIEM Log Analyzer',
        icon: (
          <svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round">
            <line x1="8" y1="6" x2="21" y2="6"></line>
            <line x1="8" y1="12" x2="21" y2="12"></line>
            <line x1="8" y1="18" x2="21" y2="18"></line>
            <line x1="3" y1="6" x2="3.01" y2="6"></line>
            <line x1="3" y1="12" x2="3.01" y2="12"></line>
            <line x1="3" y1="18" x2="3.01" y2="18"></line>
          </svg>
        ),
      },
      {
        to: '/vuln-scanner',
        label: 'Vulnerability Scanner',
        icon: (
          <svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round">
            <path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"></path>
            <line x1="12" y1="9" x2="12" y2="13"></line>
            <line x1="12" y1="17" x2="12.01" y2="17"></line>
          </svg>
        ),
      },
    ],
  },
  {
    title: 'COUNTERMEASURES & LABS',
    items: [
      {
        to: '/protection-center',
        label: 'Protection Center',
        badge: 'SHIELD',
        badgeColor: '#00ff88',
        icon: (
          <svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round">
            <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
          </svg>
        ),
      },
      {
        to: '/sandbox',
        label: 'Malware Sandbox',
        icon: (
          <svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round">
            <polyline points="22 12 18 12 15 21 9 3 6 12 2 12"></polyline>
          </svg>
        ),
      },
      {
        to: '/security-tools',
        label: 'Security & Crypto Suite',
        icon: (
          <svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round">
            <path d="M21 2l-2 2m-7.61 7.61a5.5 5.5 0 1 1-7.778 7.778 5.5 5.5 0 0 1 7.777-7.777zm0 0L15.5 7.5m0 0l3 3L22 7l-3-3m-3.5 3.5L19 4" />
          </svg>
        ),
      },
    ],
  },
  {
    title: 'ADMINISTRATION',
    items: [
      {
        to: '/profile',
        label: 'Operator Clearance',
        icon: (
          <svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round">
            <path d="M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2"></path>
            <circle cx="12" cy="7" r="4"></circle>
          </svg>
        ),
      },
    ],
  },
];

export default function Layout({ children, theme, onToggleTheme }) {
  const { user, logout } = useAuth();
  const { connected, latencyMs, systemMetrics } = useRealTime();
  const navigate = useNavigate();
  const location = useLocation();

  const [sidebarOpen, setSidebarOpen] = useState(() => (typeof window !== 'undefined' ? window.innerWidth >= 900 : true));
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [showCmdPalette, setShowCmdPalette] = useState(false);
  const [cmdSearch, setCmdSearch] = useState('');
  const [showTour, setShowTour] = useState(false);
  const [profileMenuOpen, setProfileMenuOpen] = useState(false);

  const profileMenuRef = useRef(null);

  // Close profile dropdown on outside click
  useEffect(() => {
    function handleClickOutside(e) {
      if (profileMenuRef.current && !profileMenuRef.current.contains(e.target)) {
        setProfileMenuOpen(false);
      }
    }
    document.addEventListener('mousedown', handleClickOutside);
    return () => document.removeEventListener('mousedown', handleClickOutside);
  }, []);

  // Close mobile drawer on route change
  useEffect(() => {
    setMobileMenuOpen(false);
  }, [location.pathname]);

  // Global Keyboard shortcuts (Cmd+K / Ctrl+K, Escape)
  useEffect(() => {
    const handleKeyDown = (e) => {
      const isCmdOrCtrl = e.metaKey || e.ctrlKey;
      if (isCmdOrCtrl && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setShowCmdPalette((prev) => !prev);
      } else if (isCmdOrCtrl && e.key === '?') {
        e.preventDefault();
        setShowTour(true);
      } else if (e.key === 'Escape') {
        setShowCmdPalette(false);
        setProfileMenuOpen(false);
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, []);

  const COMMAND_ITEMS = [
    { label: 'Operational Threat Radar & Dashboard', category: 'NAVIGATION', action: () => navigate('/') },
    { label: 'Incidents & NIST Containment Workflow', category: 'NAVIGATION', action: () => navigate('/incidents') },
    { label: 'MITRE ATT&CK & CISA KEV Threat Intel', category: 'NAVIGATION', action: () => navigate('/threat-intel') },
    { label: 'Heuristic SIEM Log Analyzer', category: 'NAVIGATION', action: () => navigate('/log-analyzer') },
    { label: 'OWASP Vulnerability Scanner', category: 'NAVIGATION', action: () => navigate('/vuln-scanner') },
    { label: 'Gemini AI Security Copilot Assistant', category: 'NAVIGATION', action: () => navigate('/assistant') },
    { label: 'Interactive Malware Analysis Sandbox', category: 'NAVIGATION', action: () => navigate('/sandbox') },
    { label: 'Active Defense & Firewall Protection Center', category: 'NAVIGATION', action: () => navigate('/protection-center') },
    { label: 'Cryptographic & Cyber Security Tools', category: 'NAVIGATION', action: () => navigate('/security-tools') },
    { label: 'Operator Clearance Profile & 2FA', category: 'NAVIGATION', action: () => navigate('/profile') },
    { label: 'Start 60-Second Guided Mission Tour', category: 'HELP', action: () => setShowTour(true) },
    { label: 'Toggle Dark / Light Appearance', category: 'SETTINGS', action: () => onToggleTheme() },
  ];

  const filteredCommands = COMMAND_ITEMS.filter(
    (c) =>
      c.label.toLowerCase().includes(cmdSearch.toLowerCase()) ||
      c.category.toLowerCase().includes(cmdSearch.toLowerCase())
  );

  return (
    <div className="web-app-root">
      {/* ── 1. TOP GLOBAL NAVBAR ───────────────────────────────────────── */}
      <header className="web-navbar">
        {/* Left Section: Brand & Sidebar Toggle */}
        <div className="web-navbar-left">
          <button
            className="web-sidebar-toggle-btn"
            onClick={() => {
              if (window.innerWidth < 900) {
                setMobileMenuOpen(!mobileMenuOpen);
              } else {
                setSidebarOpen(!sidebarOpen);
              }
            }}
            title="Toggle Sidebar"
          >
            <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round">
              <line x1="3" y1="12" x2="21" y2="12"></line>
              <line x1="3" y1="6" x2="21" y2="6"></line>
              <line x1="3" y1="18" x2="21" y2="18"></line>
            </svg>
          </button>

          <div className="web-brand-link" onClick={() => navigate('/')}>
            <div className="web-brand-logo-wrap">
              <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="#00d4ff" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round">
                <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
              </svg>
            </div>
            <div>
              <span className="web-brand-title">CYBER SENTINEL</span>
            </div>
            <span className="web-badge-soc">SOC v2.4</span>
          </div>
        </div>

        {/* Center Section: Quick Search & Live Status */}
        <div className="web-navbar-center">
          <button className="web-search-trigger" onClick={() => setShowCmdPalette(true)} title="Quick Jump (Ctrl+K)">
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5">
              <circle cx="11" cy="11" r="8" />
              <line x1="21" y1="21" x2="16.65" y2="16.65" />
            </svg>
            <span>Search modules, alerts, or telemetry...</span>
            <span className="web-kbd">Ctrl+K</span>
          </button>

          <div className="web-live-status-pill">
            <span className="web-live-dot" />
            <span>24/7 DEFENSE ACTIVE</span>
          </div>
        </div>

        {/* Right Section: Tour, Theme, Profile */}
        <div className="web-navbar-right">
          <button className="web-nav-btn" onClick={() => setShowTour(true)} title="Interactive Platform Tour">
            <span style={{ color: '#00d4ff', fontWeight: 800 }}>?</span>
            <span>Guide</span>
          </button>

          <button className="web-nav-btn" onClick={onToggleTheme} title="Toggle Theme">
            {theme === 'dark' ? '☀️' : '🌙'}
          </button>

          {/* Connection Latency Indicator */}
          <div
            style={{
              display: 'flex',
              alignItems: 'center',
              gap: 5,
              fontSize: 11,
              fontWeight: 700,
              padding: '4px 8px',
              borderRadius: 6,
              background: connected ? 'rgba(0,255,136,0.1)' : 'rgba(255,51,102,0.1)',
              color: connected ? '#00ff88' : '#ff3366',
              border: `1px solid ${connected ? 'rgba(0,255,136,0.25)' : 'rgba(255,51,102,0.25)'}`,
            }}
            title={connected ? `WebSocket Connected (Latency: ${latencyMs || 12}ms)` : 'Connecting to API Gateway...'}
          >
            <span>●</span>
            <span>{connected ? `${latencyMs || 12}ms` : 'Offline'}</span>
          </div>

          {/* User Profile Pill & Dropdown */}
          <div ref={profileMenuRef} style={{ position: 'relative' }}>
            <div
              className="web-profile-pill"
              onClick={() => setProfileMenuOpen(!profileMenuOpen)}
              title="Operator Clearance Menu"
            >
              <div className="web-avatar-circle">
                {user?.profilePic ? (
                  <img src={user.profilePic} alt={user?.name || 'Operator'} />
                ) : (
                  <span>{user?.name?.[0]?.toUpperCase() || 'A'}</span>
                )}
              </div>
              <span className="web-profile-name">{user?.name || 'Lead Admin'}</span>
              <span className="web-profile-role">{user?.role || 'ADMIN'}</span>
              <span style={{ fontSize: 9, color: 'var(--web-text-dim)', marginLeft: 2 }}>▼</span>
            </div>

            {profileMenuOpen && (
              <div className="web-profile-menu">
                <div style={{ padding: '8px 12px', borderBottom: '1px solid var(--web-border)', marginBottom: 4 }}>
                  <div style={{ fontSize: 13, fontWeight: 700, color: 'var(--web-text-main)' }}>{user?.name || 'Lead Admin'}</div>
                  <div style={{ fontSize: 11, color: 'var(--web-text-dim)' }}>{user?.email || 'admin@sentinel.local'}</div>
                </div>

                <button
                  className="web-profile-menu-item"
                  onClick={() => {
                    setProfileMenuOpen(false);
                    navigate('/profile');
                  }}
                >
                  <span>👤</span>
                  <span>Operator Profile & 2FA</span>
                </button>

                <button
                  className="web-profile-menu-item"
                  onClick={() => {
                    setProfileMenuOpen(false);
                    navigate('/protection-center');
                  }}
                >
                  <span>🛡️</span>
                  <span>Active Defense Engine</span>
                </button>

                <div style={{ height: 1, background: 'var(--web-border)', margin: '4px 0' }} />

                <button
                  className="web-profile-menu-item logout"
                  onClick={() => {
                    setProfileMenuOpen(false);
                    logout();
                    navigate('/login');
                  }}
                >
                  <span>🚪</span>
                  <span>Sign Out of Console</span>
                </button>
              </div>
            )}
          </div>
        </div>
      </header>

      {/* ── 2. WORKSPACE BODY (SIDEBAR + VIEWPORT) ──────────────────────── */}
      <div className="web-workspace-body">
        {/* Left Sidebar */}
        <aside className={`web-sidebar ${sidebarOpen ? '' : 'web-sidebar-collapsed'} ${mobileMenuOpen ? 'mobile-open' : ''}`}>
          <nav className="web-sidebar-nav">
            {NAV_GROUPS.map((group, gIdx) => (
              <div key={gIdx} className="web-nav-group">
                <div className="web-nav-group-title">{group.title}</div>
                <div className="web-nav-items">
                  {group.items.map((item) => (
                    <NavLink
                      key={item.to}
                      to={item.to}
                      end={item.to === '/'}
                      className={({ isActive }) => `web-nav-item ${isActive ? 'active' : ''}`}
                    >
                      <span className="web-nav-icon">{item.icon}</span>
                      <span className="web-nav-label">{item.label}</span>
                      {item.badge && (
                        <span
                          className="web-nav-badge"
                          style={{
                            background: `${item.badgeColor || '#00d4ff'}20`,
                            color: item.badgeColor || '#00d4ff',
                            borderColor: `${item.badgeColor || '#00d4ff'}44`,
                          }}
                        >
                          {item.badge}
                        </span>
                      )}
                    </NavLink>
                  ))}
                </div>
              </div>
            ))}
          </nav>

          {/* Bottom Telemetry Health Widget */}
          <div className="web-sidebar-widget">
            <div className="web-widget-row">
              <span style={{ fontWeight: 800, color: 'var(--web-text-dim)', letterSpacing: '0.08em' }}>TELEMETRY SENSOR</span>
              <span style={{ color: '#00ff88', fontWeight: 800 }}>LIVE</span>
            </div>
            <div className="web-widget-row">
              <span style={{ color: 'var(--web-text-muted)' }}>CPU Pressure</span>
              <span style={{ fontWeight: 700, fontFamily: 'monospace' }}>{systemMetrics?.cpuUsage || 28}%</span>
            </div>
            <div className="web-progress-bar-bg">
              <div
                className="web-progress-bar-fill"
                style={{ width: `${Math.min(100, Math.max(10, systemMetrics?.cpuUsage || 28))}%` }}
              />
            </div>
            <div className="web-widget-row" style={{ marginTop: 8 }}>
              <span style={{ color: 'var(--web-text-dim)' }}>Host Machine</span>
              <span style={{ color: 'var(--web-accent-cyan)', fontWeight: 700 }}>
                {systemMetrics?.hostname || 'LOCAL-NODE'}
              </span>
            </div>
          </div>
        </aside>

        {/* Mobile Backdrop Overlay */}
        {mobileMenuOpen && (
          <div
            onClick={() => setMobileMenuOpen(false)}
            style={{
              position: 'fixed',
              inset: 0,
              background: 'rgba(0,0,0,0.6)',
              zIndex: 45,
            }}
          />
        )}

        {/* Main Content Viewport */}
        <main className="web-content-viewport">
          {children}
        </main>
      </div>

      {/* ── 3. FLOATING AI ASSISTANT (AIBUBBLE) ─────────────────────────── */}
      <AIBubble />

      {/* ── 4. COMMAND PALETTE MODAL (Ctrl+K / Cmd+K) ───────────────────── */}
      {showCmdPalette && (
        <div
          onClick={() => setShowCmdPalette(false)}
          style={{
            position: 'fixed',
            inset: 0,
            background: 'rgba(0,0,0,0.7)',
            backdropFilter: 'blur(8px)',
            display: 'flex',
            alignItems: 'flex-start',
            justifyContent: 'center',
            paddingTop: '12vh',
            zIndex: 9999,
          }}
        >
          <div
            onClick={(e) => e.stopPropagation()}
            style={{
              width: '100%',
              maxWidth: 580,
              background: 'rgba(15, 23, 42, 0.96)',
              border: '1px solid rgba(0, 212, 255, 0.35)',
              borderRadius: 16,
              boxShadow: '0 24px 60px rgba(0,0,0,0.8), 0 0 30px rgba(0, 212, 255, 0.15)',
              overflow: 'hidden',
              display: 'flex',
              flexDirection: 'column',
            }}
          >
            {/* Search Input Bar */}
            <div
              style={{
                display: 'flex',
                alignItems: 'center',
                gap: 12,
                padding: '16px 20px',
                borderBottom: '1px solid rgba(255,255,255,0.08)',
                background: 'rgba(255,255,255,0.02)',
              }}
            >
              <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="#00d4ff" strokeWidth="2.5">
                <circle cx="11" cy="11" r="8" />
                <line x1="21" y1="21" x2="16.65" y2="16.65" />
              </svg>
              <input
                autoFocus
                type="text"
                value={cmdSearch}
                onChange={(e) => setCmdSearch(e.target.value)}
                placeholder="Type a command, module, or jump to a page..."
                style={{
                  flex: 1,
                  background: 'transparent',
                  border: 'none',
                  outline: 'none',
                  color: '#fff',
                  fontSize: 15,
                  fontFamily: 'inherit',
                }}
              />
              <span
                onClick={() => setShowCmdPalette(false)}
                style={{
                  padding: '2px 8px',
                  borderRadius: 4,
                  background: 'rgba(255,255,255,0.08)',
                  color: '#94a3b8',
                  fontSize: 11,
                  cursor: 'pointer',
                }}
              >
                ESC
              </span>
            </div>

            {/* Filtered Commands List */}
            <div style={{ maxHeight: 340, overflowY: 'auto', padding: 8 }}>
              {filteredCommands.length > 0 ? (
                filteredCommands.map((cmd, idx) => (
                  <div
                    key={idx}
                    onClick={() => {
                      cmd.action();
                      setShowCmdPalette(false);
                    }}
                    style={{
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'space-between',
                      padding: '10px 14px',
                      borderRadius: 8,
                      cursor: 'pointer',
                      fontSize: 13,
                      color: '#f1f5f9',
                      transition: 'background 0.15s',
                    }}
                    onMouseEnter={(e) => (e.currentTarget.style.background = 'rgba(0, 212, 255, 0.12)')}
                    onMouseLeave={(e) => (e.currentTarget.style.background = 'transparent')}
                  >
                    <span>{cmd.label}</span>
                    <span
                      style={{
                        fontSize: 10,
                        fontWeight: 700,
                        padding: '2px 6px',
                        borderRadius: 4,
                        background: 'rgba(255,255,255,0.06)',
                        color: '#94a3b8',
                      }}
                    >
                      {cmd.category}
                    </span>
                  </div>
                ))
              ) : (
                <div style={{ padding: 24, textAlign: 'center', color: '#64748b', fontSize: 13 }}>
                  No matching modules found for "{cmdSearch}"
                </div>
              )}
            </div>
          </div>
        </div>
      )}

      {/* ── 5. PLATFORM ONBOARDING TOUR ─────────────────────────────────── */}
      {showTour && <MacHelpTour onClose={() => setShowTour(false)} />}
    </div>
  );
}
