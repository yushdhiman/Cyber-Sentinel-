import { useState } from 'react';
import { NavLink, useLocation, useNavigate } from 'react-router-dom';

const DOCK_APPS = [
  {
    to: '/',
    label: 'Dashboard & Radar',
    color: '#0a84ff',
    icon: (
      <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.1" strokeLinecap="round" strokeLinejoin="round">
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
    color: '#ff375f',
    icon: (
      <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.1" strokeLinecap="round" strokeLinejoin="round">
        <polygon points="12 2 15.09 8.26 22 9.27 17 14.14 18.18 21.02 12 17.77 5.82 21.02 7 14.14 2 9.27 8.91 8.26 12 2"></polygon>
      </svg>
    ),
  },
  {
    to: '/assistant',
    label: 'AI Copilot',
    color: '#bf5af2',
    icon: (
      <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.1" strokeLinecap="round" strokeLinejoin="round">
        <path d="M21 16V8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16z"></path>
        <polyline points="3.27 6.96 12 12.01 20.73 6.96"></polyline>
        <line x1="12" y1="22.08" x2="12" y2="12"></line>
      </svg>
    ),
  },
  {
    to: '/threat-intel',
    label: 'Threat Radar & IOCs',
    color: '#ff9f0a',
    icon: (
      <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.1" strokeLinecap="round" strokeLinejoin="round">
        <path d="M4 15s1-1 4-1 5 2 8 2 4-1 4-1V3s-1 1-4 1-5-2-8-2-4 1-4 1z"></path>
        <line x1="4" y1="22" x2="4" y2="15"></line>
      </svg>
    ),
  },
  {
    to: '/log-analyzer',
    label: 'SIEM Log Analyzer',
    color: '#30d158',
    icon: (
      <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.1" strokeLinecap="round" strokeLinejoin="round">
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
    color: '#ffd60a',
    icon: (
      <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.1" strokeLinecap="round" strokeLinejoin="round">
        <path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"></path>
        <line x1="12" y1="9" x2="12" y2="13"></line>
        <line x1="12" y1="17" x2="12.01" y2="17"></line>
      </svg>
    ),
  },
  {
    to: '/protection-center',
    label: 'Protection Center',
    color: '#64d2ff',
    icon: (
      <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.1" strokeLinecap="round" strokeLinejoin="round">
        <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
      </svg>
    ),
  },
  {
    to: '/sandbox',
    label: 'Malware Sandbox',
    color: '#ff453a',
    icon: (
      <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.1" strokeLinecap="round" strokeLinejoin="round">
        <polyline points="22 12 18 12 15 21 9 3 6 12 2 12"></polyline>
      </svg>
    ),
  },
  {
    to: '/security-tools',
    label: 'Security Suite',
    color: '#5e5ce6',
    icon: (
      <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.1" strokeLinecap="round" strokeLinejoin="round">
        <path d="M21 2l-2 2m-7.61 7.61a5.5 5.5 0 1 1-7.778 7.778 5.5 5.5 0 0 1 7.777-7.777zm0 0L15.5 7.5m0 0l3 3L22 7l-3-3m-3.5 3.5L19 4"/>
      </svg>
    ),
  },
  {
    to: '/profile',
    label: 'Operator Clearance',
    color: '#98989d',
    icon: (
      <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.1" strokeLinecap="round" strokeLinejoin="round">
        <path d="M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2"></path>
        <circle cx="12" cy="7" r="4"></circle>
      </svg>
    ),
  },
];

export default function MacDock({ 
  onOpenLaunchpad, 
  onOpenTour, 
  isWindowMinimized, 
  onRestoreWindow 
}) {
  const location = useLocation();
  const navigate = useNavigate();
  const [hoveredIdx, setHoveredIdx] = useState(null);
  const [dockVisible, setDockVisible] = useState(true);

  if (!dockVisible) {
    return (
      <button 
        className="mac-dock-restore-btn"
        onClick={() => setDockVisible(true)}
        title="Restore macOS Dock"
      >
        <span style={{ fontSize: '11px', display: 'flex', alignItems: 'center', gap: 6 }}>
          <span>▲</span> Show Dock
        </span>
      </button>
    );
  }

  return (
    <nav className="mac-dock-container" aria-label="macOS App Dock">
      <div className="mac-dock-shelf">
        {/* 1. macOS Launchpad Icon */}
        <div
          className={`mac-dock-item-wrapper ${hoveredIdx === 'launchpad' ? 'hovered' : ''}`}
          onMouseEnter={() => setHoveredIdx('launchpad')}
          onMouseLeave={() => setHoveredIdx(null)}
        >
          {hoveredIdx === 'launchpad' && (
            <div className="mac-dock-tooltip">
              Launchpad (⌘L)
            </div>
          )}
          <button
            className="mac-dock-tile mac-dock-launchpad"
            onClick={onOpenLaunchpad}
            title="Open Launchpad (⌘L)"
            style={{
              background: 'linear-gradient(135deg, rgba(255,255,255,0.18), rgba(255,255,255,0.06))',
              borderColor: 'rgba(255,255,255,0.25)',
              color: '#fff',
            }}
          >
            <div className="mac-dock-icon-inner mac-launchpad-circles">
              <span className="mac-lp-dot dot-1" />
              <span className="mac-lp-dot dot-2" />
              <span className="mac-lp-dot dot-3" />
              <span className="mac-lp-dot dot-4" />
              <span className="mac-lp-dot dot-5" />
              <span className="mac-lp-dot dot-6" />
              <span className="mac-lp-dot dot-7" />
              <span className="mac-lp-dot dot-8" />
              <span className="mac-lp-dot dot-9" />
            </div>
          </button>
          <span className="mac-dock-dot" style={{ opacity: 0 }} />
        </div>

        {/* Small subtle separator after Launchpad */}
        <div className="mac-dock-subdivider" />

        {/* 2. Main Cyber Sentinel Applications */}
        {DOCK_APPS.map((app, index) => {
          const isActive = location.pathname === app.to || (app.to !== '/' && location.pathname.startsWith(app.to));
          const isHovered = hoveredIdx === index;
          const isNeighbor = typeof hoveredIdx === 'number' && Math.abs(hoveredIdx - index) === 1;

          return (
            <div
              key={app.to}
              className={`mac-dock-item-wrapper ${isHovered ? 'hovered' : ''} ${isNeighbor ? 'neighbor' : ''}`}
              onMouseEnter={() => setHoveredIdx(index)}
              onMouseLeave={() => setHoveredIdx(null)}
            >
              {/* Tooltip */}
              {isHovered && (
                <div className="mac-dock-tooltip">
                  {app.label}
                </div>
              )}

              {/* Dock Icon Tile */}
              <NavLink
                to={app.to}
                className={`mac-dock-tile ${isActive ? 'active' : ''}`}
                style={{
                  background: `linear-gradient(135deg, ${app.color}25, ${app.color}45)`,
                  borderColor: `${app.color}55`,
                  color: app.color,
                }}
              >
                <div className="mac-dock-icon-inner">
                  {app.icon}
                </div>
              </NavLink>

              {/* Running Indicator Dot */}
              <span className={`mac-dock-dot ${isActive ? 'active' : ''}`} />
            </div>
          );
        })}

        {/* 3. Divider before Utilities */}
        <div className="mac-dock-divider" />

        {/* Minimized Window Indicator if minimized */}
        {isWindowMinimized && (
          <div
            className={`mac-dock-item-wrapper ${hoveredIdx === 'minimized' ? 'hovered' : ''}`}
            onMouseEnter={() => setHoveredIdx('minimized')}
            onMouseLeave={() => setHoveredIdx(null)}
          >
            {hoveredIdx === 'minimized' && (
              <div className="mac-dock-tooltip">
                Restore Cyber Sentinel Window
              </div>
            )}
            <button
              className="mac-dock-tile mac-dock-minimized-chip"
              onClick={onRestoreWindow}
              title="Click to restore Cyber Sentinel Window"
            >
              <div className="mac-dock-minimized-preview">
                <span className="mac-traffic-dot mac-dot-min" style={{ width: 6, height: 6 }} />
                <span style={{ fontSize: 9, fontWeight: 700, color: '#0a84ff' }}>CS</span>
              </div>
            </button>
            <span className="mac-dock-dot active" style={{ background: '#ffbd2e' }} />
          </div>
        )}

        {/* Guided Tour / Beginner Help */}
        <div
          className={`mac-dock-item-wrapper ${hoveredIdx === 'tour' ? 'hovered' : ''}`}
          onMouseEnter={() => setHoveredIdx('tour')}
          onMouseLeave={() => setHoveredIdx(null)}
        >
          {hoveredIdx === 'tour' && (
            <div className="mac-dock-tooltip">
              Guided Tour (Help)
            </div>
          )}
          <button
            className="mac-dock-tile"
            onClick={onOpenTour}
            title="Start Guided Mission Tour"
            style={{
              background: 'linear-gradient(135deg, rgba(255, 159, 10, 0.2), rgba(255, 159, 10, 0.4))',
              borderColor: 'rgba(255, 159, 10, 0.5)',
              color: '#ff9f0a',
            }}
          >
            <div className="mac-dock-icon-inner" style={{ fontSize: 16, fontWeight: 800 }}>
              ?
            </div>
          </button>
          <span className="mac-dock-dot" style={{ opacity: 0 }} />
        </div>

        {/* Trash / Quarantine Bin */}
        <div
          className={`mac-dock-item-wrapper ${hoveredIdx === 'trash' ? 'hovered' : ''}`}
          onMouseEnter={() => setHoveredIdx('trash')}
          onMouseLeave={() => setHoveredIdx(null)}
        >
          {hoveredIdx === 'trash' && (
            <div className="mac-dock-tooltip">
              Threat Quarantine &amp; Bin
            </div>
          )}
          <button
            className="mac-dock-tile"
            onClick={() => navigate('/sandbox')}
            title="Inspect Quarantined Binaries"
            style={{
              background: 'linear-gradient(135deg, rgba(255, 69, 58, 0.2), rgba(255, 69, 58, 0.35))',
              borderColor: 'rgba(255, 69, 58, 0.45)',
              color: '#ff453a',
            }}
          >
            <div className="mac-dock-icon-inner">
              <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.1" strokeLinecap="round" strokeLinejoin="round">
                <polyline points="3 6 5 6 21 6" />
                <path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2" />
                <line x1="10" y1="11" x2="10" y2="17" />
                <line x1="14" y1="11" x2="14" y2="17" />
              </svg>
            </div>
          </button>
          <span className="mac-dock-dot" style={{ opacity: 0 }} />
        </div>

        {/* Dock Minimize Arrow */}
        <button 
          className="mac-dock-hide-btn"
          onClick={() => setDockVisible(false)}
          title="Hide Dock"
        >
          <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5">
            <polyline points="6 9 12 15 18 9"></polyline>
          </svg>
        </button>
      </div>
    </nav>
  );
}
