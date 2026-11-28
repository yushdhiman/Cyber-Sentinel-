import { lazy, Suspense, useEffect, useMemo, useRef, useState } from 'react';
import { NavLink, useLocation, useNavigate } from 'react-router-dom';
import { useAuth } from '../context/AuthContext';
import { useRealTime } from '../context/RealTimeContext';
import { hasPermission, normalizeRole } from '../utils/permissions';
import { Badge, Button, Modal, SeverityPill } from './ui';
import AIBubble from './AIBubble';

// Optional legacy OS skin components — off by default, loaded only if enabled in Profile
const MacDock = lazy(() => import('./MacDock'));
const MacMenuBar = lazy(() => import('./MacMenuBar'));

const NAV_GROUPS = [
  {
    title: 'Monitor',
    items: [
      {
        to: '/',
        label: 'Dashboard',
        permission: 'telemetry:read',
        icon: (
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
            <rect x="3" y="3" width="7" height="9" rx="1.5" />
            <rect x="14" y="3" width="7" height="5" rx="1.5" />
            <rect x="14" y="12" width="7" height="9" rx="1.5" />
            <rect x="3" y="16" width="7" height="5" rx="1.5" />
          </svg>
        ),
      },
      {
        to: '/threat-intel',
        label: 'Threat Radar & IOCs',
        permission: 'threats:read',
        icon: (
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
            <circle cx="12" cy="12" r="9" />
            <circle cx="12" cy="12" r="4" />
            <line x1="12" y1="3" x2="12" y2="8" />
          </svg>
        ),
      },
    ],
  },
  {
    title: 'Investigate',
    items: [
      {
        to: '/incidents',
        label: 'Incidents & SOC',
        badge: 'SOC',
        permission: 'incidents:read',
        icon: (
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
            <polygon points="12 2 15.09 8.26 22 9.27 17 14.14 18.18 21.02 12 17.77 5.82 21.02 7 14.14 2 9.27 8.91 8.26 12 2" />
          </svg>
        ),
      },
      {
        to: '/log-analyzer',
        label: 'SIEM Log Analyzer',
        permission: 'telemetry:read',
        icon: (
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
            <line x1="8" y1="6" x2="21" y2="6" />
            <line x1="8" y1="12" x2="21" y2="12" />
            <line x1="8" y1="18" x2="21" y2="18" />
            <line x1="3" y1="6" x2="3.01" y2="6" />
            <line x1="3" y1="12" x2="3.01" y2="12" />
            <line x1="3" y1="18" x2="3.01" y2="18" />
          </svg>
        ),
      },
      {
        to: '/vuln-scanner',
        label: 'Vulnerability Scanner',
        permission: 'detections:write',
        icon: (
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
            <path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z" />
            <line x1="12" y1="9" x2="12" y2="13" />
            <line x1="12" y1="17" x2="12.01" y2="17" />
          </svg>
        ),
      },
    ],
  },
  {
    title: 'Defend',
    items: [
      {
        to: '/protection-center',
        label: 'Protection Center',
        permission: ['response:execute', 'response:approve', 'devices:isolate', 'system:write'],
        icon: (
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
            <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
          </svg>
        ),
      },
      {
        to: '/sandbox',
        label: 'Malware Sandbox',
        permission: 'malware:analyze',
        icon: (
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
            <polyline points="22 12 18 12 15 21 9 3 6 12 2 12" />
          </svg>
        ),
      },
      {
        to: '/security-tools',
        label: 'Security & Crypto Suite',
        permission: ['rules:read', 'malware:read', 'response:execute'],
        icon: (
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
            <path d="M21 2l-2 2m-7.61 7.61a5.5 5.5 0 1 1-7.778 7.778 5.5 5.5 0 0 1 7.777-7.777zm0 0L15.5 7.5m0 0l3 3L22 7l-3-3m-3.5 3.5L19 4" />
          </svg>
        ),
      },
    ],
  },
  {
    title: 'Assistant',
    items: [
      {
        to: '/assistant',
        label: 'AI Copilot Agent',
        badge: 'AI',
        permission: 'ai:chat',
        icon: (
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
            <path d="M21 16V8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16z" />
            <polyline points="3.27 6.96 12 12.01 20.73 6.96" />
            <line x1="12" y1="22.08" x2="12" y2="12" />
          </svg>
        ),
      },
    ],
  },
];

export default function Layout({ children, theme, onToggleTheme }) {
  const { user, logout } = useAuth();
  const { connected, connectionState, latencyMs, attackFeed = [] } = useRealTime();
  const navigate = useNavigate();
  const location = useLocation();

  const [collapsed, setCollapsed] = useState(() => localStorage.getItem('cs_sidebar_collapsed') === 'true');
  const [mobileOpen, setMobileOpen] = useState(false);
  const [cmdOpen, setCmdOpen] = useState(false);
  const [cmdQuery, setCmdQuery] = useState('');
  const [notifOpen, setNotifOpen] = useState(false);
  const [userMenuOpen, setUserMenuOpen] = useState(false);
  const [osSkin, setOsSkin] = useState(() => localStorage.getItem('cs_os_skin') || 'none');

  const notifRef = useRef(null);
  const userMenuRef = useRef(null);
  const cmdInputRef = useRef(null);

  // Sync optional OS skin preference set in Profile
  useEffect(() => {
    const syncSkin = () => setOsSkin(localStorage.getItem('cs_os_skin') || 'none');
    window.addEventListener('cs-os-skin-changed', syncSkin);
    window.addEventListener('storage', syncSkin);
    return () => {
      window.removeEventListener('cs-os-skin-changed', syncSkin);
      window.removeEventListener('storage', syncSkin);
    };
  }, []);

  // Filter navigation groups by user's RBAC permissions
  const visibleGroups = useMemo(() => {
    return NAV_GROUPS.map((group) => ({
      ...group,
      items: group.items.filter((item) => hasPermission(user, item.permission)),
    })).filter((group) => group.items.length > 0);
  }, [user]);

  const flatNavItems = useMemo(() => {
    const items = visibleGroups.flatMap((g) => g.items.map((item) => ({ ...item, group: g.title })));
    items.push({ to: '/profile', label: 'Operator Profile', group: 'Account' });
    return items;
  }, [visibleGroups]);

  const currentNav = useMemo(() => {
    return flatNavItems.find((item) => item.to === location.pathname) || { label: 'Overview', group: 'Console' };
  }, [flatNavItems, location.pathname]);

  // Close mobile drawer on route change
  useEffect(() => {
    setMobileOpen(false);
    setNotifOpen(false);
    setUserMenuOpen(false);
  }, [location.pathname]);

  // Close popovers on outside click
  useEffect(() => {
    const onDocClick = (e) => {
      if (notifRef.current && !notifRef.current.contains(e.target)) setNotifOpen(false);
      if (userMenuRef.current && !userMenuRef.current.contains(e.target)) setUserMenuOpen(false);
    };
    document.addEventListener('mousedown', onDocClick);
    return () => document.removeEventListener('mousedown', onDocClick);
  }, []);

  // Ctrl/Cmd+K Command Palette & Escape shortcut
  useEffect(() => {
    const onKeyDown = (e) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setCmdOpen((prev) => !prev);
      } else if (e.key === 'Escape') {
        setCmdOpen(false);
        setMobileOpen(false);
        setNotifOpen(false);
        setUserMenuOpen(false);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, []);

  useEffect(() => {
    if (cmdOpen) {
      setCmdQuery('');
      setTimeout(() => cmdInputRef.current?.focus(), 40);
    }
  }, [cmdOpen]);

  const toggleCollapse = () => {
    setCollapsed((prev) => {
      const next = !prev;
      localStorage.setItem('cs_sidebar_collapsed', String(next));
      return next;
    });
  };

  const filteredCommands = useMemo(() => {
    const q = cmdQuery.trim().toLowerCase();
    const navCmds = flatNavItems.map((item) => ({
      id: item.to,
      label: item.label,
      category: item.group,
      action: () => navigate(item.to),
    }));
    const utilCmds = [
      {
        id: 'toggle-theme',
        label: `Switch to ${theme === 'dark' ? 'Light' : 'Dark'} Theme`,
        category: 'Preferences',
        action: onToggleTheme,
      },
    ];
    const all = [...navCmds, ...utilCmds];
    if (!q) return all;
    return all.filter(
      (c) => c.label.toLowerCase().includes(q) || c.category.toLowerCase().includes(q)
    );
  }, [cmdQuery, flatNavItems, navigate, theme, onToggleTheme]);

  const recentAlerts = useMemo(() => attackFeed.slice(0, 6), [attackFeed]);
  const roleLabel = normalizeRole(user?.role);

  const wsBadgeVariant = connected
    ? 'success'
    : connectionState === 'reconnecting' || connectionState === 'connecting'
    ? 'warning'
    : 'danger';

  const wsBadgeText = connected
    ? `Live${latencyMs ? ` · ${latencyMs}ms` : ''}`
    : connectionState === 'reconnecting'
    ? 'Reconnecting'
    : connectionState === 'connecting'
    ? 'Connecting'
    : 'Offline';

  return (
    <div className="cs-shell">
      {/* Mobile backdrop */}
      <div
        className={`cs-sidebar-backdrop ${mobileOpen ? 'cs-sidebar-backdrop--open' : ''}`}
        onClick={() => setMobileOpen(false)}
        aria-hidden="true"
      />

      {/* Sidebar */}
      <aside
        className={`cs-sidebar ${collapsed ? 'cs-sidebar--collapsed' : ''} ${
          mobileOpen ? 'cs-sidebar--mobile-open' : ''
        }`}
        aria-label="Primary navigation"
      >
        <div className="cs-sidebar__brand">
          <NavLink to="/" className="cs-sidebar__logo">
            <span className="cs-sidebar__logo-mark" aria-hidden="true">
              <svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round">
                <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
              </svg>
            </span>
            <span className="cs-sidebar__logo-text">Cyber Sentinel</span>
          </NavLink>
          <Button
            variant="ghost"
            size="sm"
            className="cs-desktop-only"
            onClick={toggleCollapse}
            aria-label={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
            title={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
          >
            {collapsed ? '»' : '«'}
          </Button>
          <Button
            variant="ghost"
            size="sm"
            className="cs-mobile-only"
            onClick={() => setMobileOpen(false)}
            aria-label="Close navigation"
          >
            ✕
          </Button>
        </div>

        <nav className="cs-sidebar__nav">
          {visibleGroups.map((group) => (
            <div key={group.title}>
              <div className="cs-sidebar__group-title">{group.title}</div>
              <div style={{ display: 'flex', flexDirection: 'column', gap: 2 }}>
                {group.items.map((item) => (
                  <NavLink
                    key={item.to}
                    to={item.to}
                    end={item.to === '/'}
                    className={({ isActive }) =>
                      `cs-nav-item ${isActive ? 'cs-nav-item--active' : ''}`
                    }
                    title={collapsed ? item.label : undefined}
                  >
                    <span className="cs-nav-item__icon">{item.icon}</span>
                    <span className="cs-nav-item__label">{item.label}</span>
                    {item.badge && (
                      <Badge variant="accent" className="cs-nav-item__badge">
                        {item.badge}
                      </Badge>
                    )}
                  </NavLink>
                ))}
              </div>
            </div>
          ))}
        </nav>

        <div className="cs-sidebar__footer">
          <NavLink
            to="/profile"
            className={({ isActive }) =>
              `cs-nav-item ${isActive ? 'cs-nav-item--active' : ''}`
            }
            title={collapsed ? 'Operator Profile' : undefined}
          >
            <span className="cs-nav-item__icon">
              <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                <path d="M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2" />
                <circle cx="12" cy="7" r="4" />
              </svg>
            </span>
            <span className="cs-nav-item__label">Operator Profile</span>
          </NavLink>
        </div>
      </aside>

      {/* Main Content Column */}
      <div className="cs-shell__body">
        <header className="cs-topbar">
          <div className="cs-topbar__left">
            <Button
              variant="ghost"
              size="sm"
              className="cs-mobile-only"
              onClick={() => setMobileOpen(true)}
              aria-label="Open navigation"
            >
              ☰
            </Button>
            <nav className="cs-topbar__breadcrumb" aria-label="Breadcrumb">
              <span className="cs-desktop-only">Cyber Sentinel</span>
              <span className="cs-desktop-only" aria-hidden="true">/</span>
              <span className="cs-desktop-only">{currentNav.group}</span>
              <span className="cs-desktop-only" aria-hidden="true">/</span>
              <span className="cs-topbar__breadcrumb-current">{currentNav.label}</span>
            </nav>
          </div>

          <div className="cs-topbar__right">
            <button
              type="button"
              className="cs-cmd-trigger"
              onClick={() => setCmdOpen(true)}
              aria-label="Open command palette"
            >
              <span>Search…</span>
              <span className="cs-kbd cs-desktop-only">Ctrl+K</span>
            </button>

            <Badge variant={wsBadgeVariant} dot mono className="cs-desktop-only">
              {wsBadgeText}
            </Badge>

            {/* Notification Bell */}
            <div className="cs-menu-anchor" ref={notifRef}>
              <Button
                variant="ghost"
                size="sm"
                onClick={() => setNotifOpen((o) => !o)}
                aria-label="Notifications"
                title="Recent security notifications"
              >
                <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                  <path d="M18 8A6 6 0 0 0 6 8c0 7-3 9-3 9h18s-3-2-3-9" />
                  <path d="M13.73 21a2 2 0 0 1-3.46 0" />
                </svg>
                {recentAlerts.length > 0 && (
                  <span className="cs-mono" style={{ fontSize: '0.7rem' }}>
                    {recentAlerts.length}
                  </span>
                )}
              </Button>

              {notifOpen && (
                <div className="cs-popover" role="menu">
                  <div className="cs-popover__header">
                    <span>Live Notifications</span>
                    <Badge variant="neutral" mono>{recentAlerts.length}</Badge>
                  </div>
                  {recentAlerts.length === 0 ? (
                    <div style={{ padding: 16, fontSize: '0.8125rem', color: 'var(--cs-text-muted)' }}>
                      No recent alerts in stream.
                    </div>
                  ) : (
                    recentAlerts.map((evt, idx) => (
                      <button
                        key={evt.id || idx}
                        type="button"
                        className="cs-popover__item"
                        onClick={() => {
                          setNotifOpen(false);
                          navigate('/incidents');
                        }}
                      >
                        <div style={{ minWidth: 0 }}>
                          <div style={{ fontWeight: 500, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                            {evt.attackType || evt.type || 'Telemetry Event'}
                          </div>
                          <div className="cs-mono" style={{ fontSize: '0.72rem', color: 'var(--cs-text-muted)' }}>
                            {evt.ip || evt.sourceIp || 'local'}
                          </div>
                        </div>
                        <SeverityPill severity={evt.severity || 'INFO'} showDot={false} />
                      </button>
                    ))
                  )}
                </div>
              )}
            </div>

            {/* Theme Toggle */}
            <Button
              variant="ghost"
              size="sm"
              onClick={onToggleTheme}
              aria-label={`Switch to ${theme === 'dark' ? 'light' : 'dark'} theme`}
              title={`Switch to ${theme === 'dark' ? 'light' : 'dark'} theme`}
            >
              {theme === 'dark' ? '☀' : '☾'}
            </Button>

            {/* User Menu */}
            <div className="cs-menu-anchor" ref={userMenuRef}>
              <Button
                variant="secondary"
                size="sm"
                onClick={() => setUserMenuOpen((o) => !o)}
                aria-expanded={userMenuOpen}
              >
                <span style={{ maxWidth: 120, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                  {user?.name || user?.email || 'Operator'}
                </span>
                <Badge variant="accent" mono className="cs-desktop-only">{roleLabel}</Badge>
              </Button>

              {userMenuOpen && (
                <div className="cs-popover" role="menu">
                  <div className="cs-popover__header">
                    <span>{user?.email || 'Signed in'}</span>
                    <Badge variant="accent" mono>{roleLabel}</Badge>
                  </div>
                  <button
                    type="button"
                    className="cs-popover__item"
                    onClick={() => {
                      setUserMenuOpen(false);
                      navigate('/profile');
                    }}
                  >
                    <span>Operator Profile & Settings</span>
                  </button>
                  <button
                    type="button"
                    className="cs-popover__item"
                    style={{ color: 'var(--cs-sev-critical)' }}
                    onClick={() => {
                      setUserMenuOpen(false);
                      logout();
                    }}
                  >
                    <span>Sign Out</span>
                  </button>
                </div>
              )}
            </div>
          </div>
        </header>

        <main className="cs-main">{children}</main>
      </div>

      {/* Command Palette Modal (Ctrl/Cmd+K) */}
      <Modal
        open={cmdOpen}
        onClose={() => setCmdOpen(false)}
        title="Command Palette"
        size="md"
      >
        <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--cs-space-3)' }}>
          <input
            ref={cmdInputRef}
            type="text"
            value={cmdQuery}
            onChange={(e) => setCmdQuery(e.target.value)}
            placeholder="Jump to module or run action…"
            style={{
              width: '100%',
              padding: '10px 12px',
              borderRadius: 'var(--cs-radius-md)',
              border: '1px solid var(--cs-border-default)',
              background: 'var(--cs-bg-elevated)',
              color: 'var(--cs-text-primary)',
              fontFamily: 'var(--cs-font-sans)',
              fontSize: '0.875rem',
            }}
          />
          <div style={{ display: 'flex', flexDirection: 'column', gap: 4, maxHeight: 320, overflowY: 'auto' }}>
            {filteredCommands.length === 0 ? (
              <div style={{ padding: 16, textAlign: 'center', color: 'var(--cs-text-muted)', fontSize: '0.875rem' }}>
                No matching commands
              </div>
            ) : (
              filteredCommands.map((cmd) => (
                <button
                  key={cmd.id}
                  type="button"
                  className="cs-popover__item"
                  style={{ borderRadius: 'var(--cs-radius-md)', borderBottom: 'none' }}
                  onClick={() => {
                    setCmdOpen(false);
                    cmd.action();
                  }}
                >
                  <span>{cmd.label}</span>
                  <Badge variant="neutral">{cmd.category}</Badge>
                </button>
              ))
            )}
          </div>
        </div>
      </Modal>

      {/* Optional Legacy OS Skin (Off by default — enabled only in Profile) */}
      {osSkin === 'macos' && (
        <Suspense fallback={null}>
          <MacMenuBar />
          <MacDock />
        </Suspense>
      )}

      <AIBubble />
    </div>
  );
}
