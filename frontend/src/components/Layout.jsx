import { NavLink, useNavigate, useLocation } from 'react-router-dom';
import { useAuth } from '../context/AuthContext';
import { useRealTime } from '../context/RealTimeContext';
import { useState, useEffect } from 'react';
import AIBubble from './AIBubble';
import MacMenuBar from './MacMenuBar';
import MacDock from './MacDock';

const NAV_GROUPS = [
  {
    title: 'FAVORITES',
    items: [
      {
        to: '/',
        label: 'Dashboard',
        icon: (
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round">
            <rect x="3" y="3" width="7" height="9" rx="1.5"></rect><rect x="14" y="3" width="7" height="5" rx="1.5"></rect>
            <rect x="14" y="12" width="7" height="9" rx="1.5"></rect><rect x="3" y="16" width="7" height="5" rx="1.5"></rect>
          </svg>
        )
      },
      {
        to: '/incidents',
        label: 'Incidents & SOC',
        badge: 'SOC',
        badgeColor: '#ff375f',
        icon: (
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round">
            <polygon points="12 2 15.09 8.26 22 9.27 17 14.14 18.18 21.02 12 17.77 5.82 21.02 7 14.14 2 9.27 8.91 8.26 12 2"></polygon>
          </svg>
        )
      },
      {
        to: '/assistant',
        label: 'AI Copilot Agent',
        badge: 'GEN-AI',
        badgeColor: '#bf5af2',
        icon: (
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round">
            <path d="M21 16V8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16z"></path>
            <polyline points="3.27 6.96 12 12.01 20.73 6.96"></polyline>
            <line x1="12" y1="22.08" x2="12" y2="12"></line>
          </svg>
        )
      },
    ]
  },
  {
    title: 'THREAT INTELLIGENCE',
    items: [
      {
        to: '/threat-intel',
        label: 'Threat Radar & IOCs',
        icon: (
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round">
            <path d="M4 15s1-1 4-1 5 2 8 2 4-1 4-1V3s-1 1-4 1-5-2-8-2-4 1-4 1z"></path>
            <line x1="4" y1="22" x2="4" y2="15"></line>
          </svg>
        )
      },
      {
        to: '/log-analyzer',
        label: 'SIEM Log Analyzer',
        icon: (
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round">
            <line x1="8" y1="6" x2="21" y2="6"></line><line x1="8" y1="12" x2="21" y2="12"></line>
            <line x1="8" y1="18" x2="21" y2="18"></line><line x1="3" y1="6" x2="3.01" y2="6"></line>
            <line x1="3" y1="12" x2="3.01" y2="12"></line><line x1="3" y1="18" x2="3.01" y2="18"></line>
          </svg>
        )
      },
      {
        to: '/vuln-scanner',
        label: 'Vulnerability Scanner',
        icon: (
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round">
            <path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"></path>
            <line x1="12" y1="9" x2="12" y2="13"></line><line x1="12" y1="17" x2="12.01" y2="17"></line>
          </svg>
        )
      },
    ]
  },
  {
    title: 'COUNTERMEASURES & LABS',
    items: [
      {
        to: '/protection-center',
        label: 'Protection Center',
        badge: 'SHIELD',
        badgeColor: '#30d158',
        icon: (
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round">
            <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
          </svg>
        )
      },
      {
        to: '/sandbox',
        label: 'Malware Sandbox',
        icon: (
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round">
            <polyline points="22 12 18 12 15 21 9 3 6 12 2 12"></polyline>
          </svg>
        )
      },
      {
        to: '/security-tools',
        label: 'Security & Crypto Suite',
        icon: (
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round">
            <path d="M21 2l-2 2m-7.61 7.61a5.5 5.5 0 1 1-7.778 7.778 5.5 5.5 0 0 1 7.777-7.777zm0 0L15.5 7.5m0 0l3 3L22 7l-3-3m-3.5 3.5L19 4"/>
          </svg>
        )
      },
    ]
  },
  {
    title: 'ADMINISTRATION',
    items: [
      {
        to: '/profile',
        label: 'Operator Clearance',
        icon: (
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round">
            <path d="M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2"></path>
            <circle cx="12" cy="7" r="4"></circle>
          </svg>
        )
      }
    ]
  }
];

export default function Layout({ children, theme, onToggleTheme }) {
  const { user, logout } = useAuth();
  const { connected, latencyMs, liveAttackCount, systemMetrics } = useRealTime();
  const navigate = useNavigate();
  const location = useLocation();

  const [sidebarOpen, setSidebarOpen] = useState(true);
  const [showCmdPalette, setShowCmdPalette] = useState(false);
  const [cmdSearch, setCmdSearch] = useState('');
  const [isWindowMaximized, setIsWindowMaximized] = useState(false);

  // Global Cmd + K / Ctrl + K listener
  useEffect(() => {
    const handleKeyDown = (e) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setShowCmdPalette(prev => !prev);
      } else if (e.key === 'Escape') {
        setShowCmdPalette(false);
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, []);

  const COMMAND_ITEMS = [
    { label: 'Operational Threat Radar & Dashboard', category: 'NAVIGATION', action: () => navigate('/') },
    { label: 'MITRE ATT&CK & CISA KEV Threat Intel', category: 'NAVIGATION', action: () => navigate('/threat-intel') },
    { label: 'Heuristic SIEM Log Analyzer', category: 'NAVIGATION', action: () => navigate('/log-analyzer') },
    { label: 'OWASP Vulnerability Scanner', category: 'NAVIGATION', action: () => navigate('/vuln-scanner') },
    { label: 'Gemini AI Security Copilot Assistant', category: 'NAVIGATION', action: () => navigate('/assistant') },
    { label: 'Interactive Malware Analysis Sandbox', category: 'NAVIGATION', action: () => navigate('/sandbox') },
    { label: 'Active Defense & Firewall Protection Center', category: 'NAVIGATION', action: () => navigate('/protection-center') },
    { label: 'Cryptographic & Cyber Security Tools', category: 'NAVIGATION', action: () => navigate('/security-tools') },
    { label: 'Operator Clearance Profile & Credentials', category: 'NAVIGATION', action: () => navigate('/profile') },
    { label: 'Toggle macOS Dark/Light Appearance', category: 'SYSTEM', action: () => onToggleTheme() },
  ];

  const filteredCommands = COMMAND_ITEMS.filter(c => 
    c.label.toLowerCase().includes(cmdSearch.toLowerCase()) || 
    c.category.toLowerCase().includes(cmdSearch.toLowerCase())
  );

  return (
    <div className={`mac-desktop-screen ${isWindowMaximized ? 'is-maximized' : ''}`}>
      {/* 1. Global macOS Menu Bar */}
      <MacMenuBar 
        onOpenSearch={() => setShowCmdPalette(true)}
        theme={theme}
        onToggleTheme={onToggleTheme}
      />

      {/* 2. Main macOS Application Window */}
      <div className="mac-window-wrapper">
        <div className="mac-window">
          {/* macOS Titlebar & Unified Toolbar */}
          <div className="mac-titlebar">
            {/* Traffic Light Buttons */}
            <div className="mac-traffic-lights">
              <button 
                className="mac-traffic-dot mac-dot-close" 
                title="Close Window (Logout)"
                onClick={async () => { await logout(); navigate('/login'); }}
              >
                <span className="mac-dot-symbol">✕</span>
              </button>
              <button 
                className="mac-traffic-dot mac-dot-min" 
                title="Minimize (Toggle Sidebar)"
                onClick={() => setSidebarOpen(!sidebarOpen)}
              >
                <span className="mac-dot-symbol">−</span>
              </button>
              <button 
                className="mac-traffic-dot mac-dot-zoom" 
                title="Zoom Window"
                onClick={() => setIsWindowMaximized(!isWindowMaximized)}
              >
                <span className="mac-dot-symbol">+</span>
              </button>
            </div>

            {/* Window Center Title & Proxy Icon */}
            <div className="mac-window-title-block">
              <span className="mac-window-proxy-icon">
                <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="#0a84ff" strokeWidth="2.5">
                  <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
                </svg>
              </span>
              <span className="mac-window-title">Cyber Sentinel</span>
              <span className="mac-title-sep">—</span>
              <span className="mac-window-sub">Threat Operations Console</span>
            </div>

            {/* Window Toolbar Actions */}
            <div className="mac-window-toolbar-actions">
              {/* Sidebar Toggle Tool */}
              <button 
                className={`mac-toolbar-btn ${sidebarOpen ? 'active' : ''}`}
                title="Toggle Sidebar"
                onClick={() => setSidebarOpen(!sidebarOpen)}
              >
                <svg width="15" height="13" viewBox="0 0 18 14" fill="none" stroke="currentColor" strokeWidth="1.8">
                  <rect x="1" y="1" width="16" height="12" rx="2" />
                  <line x1="6" y1="1" x2="6" y2="13" />
                </svg>
              </button>

              {/* Spotlight / Search Trigger */}
              <button 
                className="mac-toolbar-search-btn"
                onClick={() => setShowCmdPalette(true)}
              >
                <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5">
                  <circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/>
                </svg>
                <span>Search</span>
                <span className="mac-kbd-badge">⌘K</span>
              </button>

              {/* Operator Pill */}
              <div 
                className="mac-operator-pill" 
                onClick={() => navigate('/profile')}
                title="View Operator Profile"
              >
                <div className="mac-avatar-circle">
                  {user?.profilePic ? (
                    <img src={user.profilePic} alt={user.name} />
                  ) : (
                    <span>{user?.name?.[0]?.toUpperCase() || 'A'}</span>
                  )}
                </div>
                <span className="mac-operator-name">{user?.name || 'Operator'}</span>
              </div>
            </div>
          </div>

          {/* Window Body (Sidebar + Content Viewport) */}
          <div className="mac-window-body">
            {/* macOS Sidebar */}
            {sidebarOpen && (
              <aside className="mac-sidebar">
                <nav className="mac-sidebar-nav">
                  {NAV_GROUPS.map((group, gIdx) => (
                    <div key={gIdx} className="mac-nav-group">
                      <div className="mac-nav-group-title">{group.title}</div>
                      <div className="mac-nav-items">
                        {group.items.map((item) => (
                          <NavLink
                            key={item.to}
                            to={item.to}
                            end={item.to === '/'}
                            className={({ isActive }) => `mac-nav-item ${isActive ? 'active' : ''}`}
                          >
                            <span className="mac-nav-icon">{item.icon}</span>
                            <span className="mac-nav-label">{item.label}</span>
                            {item.badge && (
                              <span 
                                className="mac-nav-badge"
                                style={{
                                  background: `${item.badgeColor || '#0a84ff'}25`,
                                  color: item.badgeColor || '#0a84ff',
                                  borderColor: `${item.badgeColor || '#0a84ff'}44`,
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

                {/* macOS Activity Monitor Gauge Widget */}
                <div className="mac-sidebar-widget">
                  <div className="mac-widget-header">
                    <span className="mac-widget-title">ACTIVITY MONITOR</span>
                    <span className="mac-widget-live-dot" />
                  </div>
                  <div className="mac-widget-row">
                    <span className="mac-widget-metric-label">CPU Pressure</span>
                    <span className="mac-widget-metric-val">{systemMetrics?.cpuUsage || 28}%</span>
                  </div>
                  <div className="mac-widget-progress-bg">
                    <div 
                      className="mac-widget-progress-fill" 
                      style={{ width: `${Math.min(100, Math.max(10, systemMetrics?.cpuUsage || 28))}%` }} 
                    />
                  </div>
                  <div className="mac-widget-row" style={{ marginTop: '6px' }}>
                    <span className="mac-widget-metric-label">Local Node</span>
                    <span className="mac-widget-metric-val" style={{ color: '#0a84ff' }}>{systemMetrics?.hostname || 'AYUSH'}</span>
                  </div>
                </div>
              </aside>
            )}

            {/* Window Content Pane */}
            <main className="mac-content-pane">
              {children}
            </main>
          </div>
        </div>
      </div>

      {/* 3. Interactive Floating macOS Dock */}
      <MacDock />

      {/* 4. Global Floating AI Assistant Bubble */}
      <AIBubble />

      {/* 5. Spotlight Search Command Palette */}
      {showCmdPalette && (
        <div className="mac-spotlight-backdrop" onClick={() => setShowCmdPalette(false)}>
          <div className="mac-spotlight-modal" onClick={e => e.stopPropagation()}>
            <div className="mac-spotlight-search-bar">
              <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="#0a84ff" strokeWidth="2.5">
                <circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/>
              </svg>
              <input
                type="text"
                className="mac-spotlight-input"
                placeholder="Spotlight: Type a command, IOC, or module..."
                value={cmdSearch}
                onChange={e => setCmdSearch(e.target.value)}
                autoFocus
              />
              <span className="mac-spotlight-esc" onClick={() => setShowCmdPalette(false)}>esc</span>
            </div>
            <div className="mac-spotlight-results">
              <div className="mac-spotlight-category">TOP RESULTS</div>
              {filteredCommands.map((item, idx) => (
                <div
                  key={idx}
                  className="mac-spotlight-item"
                  onClick={() => {
                    item.action();
                    setShowCmdPalette(false);
                    setCmdSearch('');
                  }}
                >
                  <div className="mac-spotlight-item-left">
                    <div className="mac-spotlight-icon-box">⌘</div>
                    <span className="mac-spotlight-label">{item.label}</span>
                  </div>
                  <span className="mac-spotlight-category-pill">{item.category}</span>
                </div>
              ))}
              {filteredCommands.length === 0 && (
                <div className="mac-spotlight-empty">
                  No matching Sentinel tools found.
                </div>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
