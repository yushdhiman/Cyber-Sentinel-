import { useState, useEffect, useRef } from 'react';
import { useNavigate } from 'react-router-dom';
import { useAuth } from '../context/AuthContext';
import { useRealTime } from '../context/RealTimeContext';
import client from '../api/client';

export default function MacMenuBar({ 
  onOpenSearch, 
  onOpenAbout, 
  onOpenLaunchpad, 
  onOpenTour, 
  theme, 
  onToggleTheme,
  wallpaper,
  onSelectWallpaper 
}) {
  const { user, logout } = useAuth();
  const { connected, latencyMs, liveAttackCount, systemMetrics } = useRealTime();
  const navigate = useNavigate();

  const [timeStr, setTimeStr] = useState('');
  const [dateStr, setDateStr] = useState('');
  const [activeMenu, setActiveMenu] = useState(null);
  const [showControlCenter, setShowControlCenter] = useState(false);
  const [audioEnabled, setAudioEnabled] = useState(true);
  const [defenseActive, setDefenseActive] = useState(true);
  const [isRemediating, setIsRemediating] = useState(false);
  const [remediateToast, setRemediateToast] = useState(null);

  const menuRef = useRef(null);
  const controlCenterRef = useRef(null);

  // Live macOS system clock and date ticker
  useEffect(() => {
    const updateTime = () => {
      const now = new Date();
      const days = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];
      const months = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
      
      const day = days[now.getDay()];
      const month = months[now.getMonth()];
      const date = now.getDate();
      
      let hours = now.getHours();
      const minutes = String(now.getMinutes()).padStart(2, '0');
      const ampm = hours >= 12 ? 'PM' : 'AM';
      hours = hours % 12 || 12;

      setDateStr(`${day} ${month} ${date}`);
      setTimeStr(`${hours}:${minutes} ${ampm}`);
    };

    updateTime();
    const interval = setInterval(updateTime, 1000);
    return () => clearInterval(interval);
  }, []);

  // Close menus when clicking outside
  useEffect(() => {
    const handleClickOutside = (e) => {
      if (menuRef.current && !menuRef.current.contains(e.target)) {
        setActiveMenu(null);
      }
      if (controlCenterRef.current && !controlCenterRef.current.contains(e.target)) {
        setShowControlCenter(false);
      }
    };
    document.addEventListener('mousedown', handleClickOutside);
    return () => document.removeEventListener('mousedown', handleClickOutside);
  }, []);

  // Quick autonomous threat remediation from Mac menu
  const handleTriggerRemediateAll = async () => {
    setIsRemediating(true);
    try {
      const res = await client.post('/defense/remediate-all');
      setRemediateToast(res.data?.message || 'All host vectors neutralized autonomously.');
      setTimeout(() => setRemediateToast(null), 4000);
    } catch (err) {
      setRemediateToast(`Remediation notice: ${err.message}`);
      setTimeout(() => setRemediateToast(null), 4000);
    } finally {
      setIsRemediating(false);
      setActiveMenu(null);
    }
  };

  const toggleDefenseDaemon = async () => {
    try {
      const newStatus = !defenseActive;
      setDefenseActive(newStatus);
      await client.post('/defense/toggle', { enabled: newStatus });
    } catch (_) {}
  };

  const WALLPAPERS = [
    { id: 'sequoia', name: 'Cyber Sequoia', preview: '#0f2042' },
    { id: 'sonoma', name: 'Sonoma Horizon', preview: '#512b58' },
    { id: 'obsidian', name: 'Dark Obsidian', preview: '#12141a' },
    { id: 'aqua', name: 'Aqua Studio', preview: '#2b5876' },
  ];

  return (
    <>
      <header className="mac-menubar" ref={menuRef}>
        {/* Left: Apple Logo & App Menus */}
        <div className="mac-menubar-left">
          {/* Apple Logo Icon */}
          <div 
            className={`mac-menu-item mac-apple-btn ${activeMenu === 'apple' ? 'active' : ''}`}
            onClick={() => setActiveMenu(activeMenu === 'apple' ? null : 'apple')}
          >
            <svg width="14" height="17" viewBox="0 0 170 170" fill="currentColor">
              <path d="M150.37 130.25c-2.45 5.66-5.35 10.87-8.71 15.66-4.58 6.53-8.33 11.05-11.22 13.56-4.48 4.12-9.28 6.23-14.42 6.35-3.69 0-8.14-1.05-13.32-3.18-5.19-2.12-9.97-3.17-14.34-3.17-4.58 0-9.49 1.05-14.75 3.17-5.26 2.13-9.5 3.24-12.74 3.35-4.35.13-9.16-1.9-14.42-6.08-3.69-3.08-7.7-7.94-12.04-14.58-6.19-9.5-11.05-20.2-14.58-32.08-3.53-11.89-5.3-23.23-5.3-34.02 0-14.82 3.73-26.79 11.19-35.91 7.45-9.13 16.73-13.78 27.83-13.97 4.8 0 10.11 1.25 15.93 3.74 5.82 2.49 9.61 3.79 11.37 3.91 1.34-.12 5.37-1.46 12.09-4.03 6.72-2.57 12.18-3.74 16.38-3.51 12.09.67 21.64 5.25 28.66 13.74-10.58 6.42-15.75 15.22-15.51 26.4.24 8.71 3.53 16.03 9.87 21.96 6.34 5.92 13.88 9.27 22.62 10.05-2.23 6.64-4.8 12.79-7.71 18.45zM119.22 31.81c0-7.37 2.65-14.41 7.95-21.12 5.3-6.71 12.04-10.69 20.22-11.94.24 1.12.36 2.18.36 3.18 0 7.37-2.73 14.58-8.19 21.63-5.46 7.05-12.23 10.97-20.34 11.75-.12-1.12-.18-2.29-.18-3.5z"/>
            </svg>
            {activeMenu === 'apple' && (
              <div className="mac-dropdown-menu">
                <div className="mac-dropdown-header">CYBER SENTINEL OS</div>
                <div 
                  className="mac-dropdown-item" 
                  onClick={() => {
                    setActiveMenu(null);
                    if (onOpenAbout) onOpenAbout();
                  }}
                >
                  <span>About Cyber Sentinel</span>
                  <span className="mac-shortcut">v2.5</span>
                </div>
                <div className="mac-dropdown-item" onClick={() => { setActiveMenu(null); navigate('/profile'); }}>
                  <span>System Preferences &amp; 2FA...</span>
                  <span className="mac-shortcut">⌘,</span>
                </div>
                <div className="mac-dropdown-divider" />
                <div 
                  className="mac-dropdown-item" 
                  onClick={() => {
                    setActiveMenu(null);
                    if (onOpenLaunchpad) onOpenLaunchpad();
                  }}
                >
                  <span>Launchpad (All Apps)</span>
                  <span className="mac-shortcut">⌘L</span>
                </div>
                <div 
                  className="mac-dropdown-item" 
                  onClick={() => {
                    setActiveMenu(null);
                    if (onOpenTour) onOpenTour();
                  }}
                >
                  <span>Guided Mission Tour</span>
                  <span className="mac-shortcut">⌘?</span>
                </div>
                <div className="mac-dropdown-divider" />
                <div className="mac-dropdown-item" onClick={handleTriggerRemediateAll}>
                  <span>⚡ Autonomously Remediate All</span>
                  <span className="mac-shortcut">⌘⇧R</span>
                </div>
                <div className="mac-dropdown-item" onClick={toggleDefenseDaemon}>
                  <span>{defenseActive ? 'Pause Defense Daemon' : 'Resume Defense Daemon'}</span>
                </div>
                <div className="mac-dropdown-divider" />
                <div className="mac-dropdown-item" onClick={() => { setActiveMenu(null); navigate('/login'); }}>
                  <span>Lock Mission Console</span>
                  <span className="mac-shortcut">⌃⌘Q</span>
                </div>
                <div className="mac-dropdown-item mac-danger" onClick={async () => { await logout(); navigate('/login'); }}>
                  <span>Log Out {user?.name || 'Operator'}...</span>
                  <span className="mac-shortcut">⇧⌘Q</span>
                </div>
              </div>
            )}
          </div>

          {/* App Name */}
          <div className="mac-menu-item mac-app-title" onClick={() => navigate('/')}>
            <strong>Cyber Sentinel</strong>
          </div>

          {/* File Menu */}
          <div 
            className={`mac-menu-item ${activeMenu === 'file' ? 'active' : ''}`}
            onClick={() => setActiveMenu(activeMenu === 'file' ? null : 'file')}
          >
            <span>File</span>
            {activeMenu === 'file' && (
              <div className="mac-dropdown-menu">
                <div className="mac-dropdown-item" onClick={() => { setActiveMenu(null); navigate('/'); }}>
                  <span>New Threat Investigation</span>
                  <span className="mac-shortcut">⌘N</span>
                </div>
                <div className="mac-dropdown-item" onClick={() => { setActiveMenu(null); navigate('/log-analyzer'); }}>
                  <span>Import SIEM Syslog File...</span>
                  <span className="mac-shortcut">⌘O</span>
                </div>
                <div className="mac-dropdown-item" onClick={() => { setActiveMenu(null); navigate('/sandbox'); }}>
                  <span>Upload Binary to Sandbox...</span>
                  <span className="mac-shortcut">⌘U</span>
                </div>
                <div className="mac-dropdown-divider" />
                <div className="mac-dropdown-item" onClick={() => window.print()}>
                  <span>Export SOC Briefing PDF...</span>
                  <span className="mac-shortcut">⌘P</span>
                </div>
              </div>
            )}
          </div>

          {/* View Menu */}
          <div 
            className={`mac-menu-item ${activeMenu === 'view' ? 'active' : ''}`}
            onClick={() => setActiveMenu(activeMenu === 'view' ? null : 'view')}
          >
            <span>View</span>
            {activeMenu === 'view' && (
              <div className="mac-dropdown-menu">
                <div className="mac-dropdown-item" onClick={() => { setActiveMenu(null); navigate('/'); }}>
                  <span>Threat Operations Dashboard</span>
                  <span className="mac-shortcut">⌘1</span>
                </div>
                <div className="mac-dropdown-item" onClick={() => { setActiveMenu(null); navigate('/incidents'); }}>
                  <span>Incidents &amp; NIST Workflow</span>
                  <span className="mac-shortcut">⌘2</span>
                </div>
                <div className="mac-dropdown-item" onClick={() => { setActiveMenu(null); navigate('/threat-intel'); }}>
                  <span>Threat Intelligence Radar</span>
                  <span className="mac-shortcut">⌘3</span>
                </div>
                <div className="mac-dropdown-item" onClick={() => { setActiveMenu(null); navigate('/assistant'); }}>
                  <span>AI Security Copilot</span>
                  <span className="mac-shortcut">⌘4</span>
                </div>
                <div className="mac-dropdown-divider" />
                <div 
                  className="mac-dropdown-item" 
                  onClick={() => {
                    setActiveMenu(null);
                    if (onOpenLaunchpad) onOpenLaunchpad();
                  }}
                >
                  <span>Open Launchpad</span>
                  <span className="mac-shortcut">⌘L</span>
                </div>
                <div className="mac-dropdown-item" onClick={onToggleTheme}>
                  <span>Toggle Appearance ({theme === 'dark' ? 'Light' : 'Dark'})</span>
                  <span className="mac-shortcut">⌘T</span>
                </div>
              </div>
            )}
          </div>

          {/* Defense Menu */}
          <div 
            className={`mac-menu-item ${activeMenu === 'defense' ? 'active' : ''}`}
            onClick={() => setActiveMenu(activeMenu === 'defense' ? null : 'defense')}
          >
            <span>Defense</span>
            {activeMenu === 'defense' && (
              <div className="mac-dropdown-menu">
                <div className="mac-dropdown-item" onClick={handleTriggerRemediateAll}>
                  <span>⚡ Autonomous Remediate All</span>
                  <span className="mac-shortcut">⚡</span>
                </div>
                <div className="mac-dropdown-item" onClick={() => { setActiveMenu(null); navigate('/protection-center'); }}>
                  <span>Protection Center &amp; URL Shield</span>
                </div>
                <div className="mac-dropdown-item" onClick={() => { setActiveMenu(null); navigate('/vuln-scanner'); }}>
                  <span>Run Host Vulnerability Audit</span>
                </div>
                <div className="mac-dropdown-divider" />
                <div className="mac-dropdown-item" onClick={toggleDefenseDaemon}>
                  <span>Daemon: {defenseActive ? '🟢 Guarding 8 Vectors' : '🟡 Paused'}</span>
                </div>
              </div>
            )}
          </div>

          {/* Window Menu */}
          <div 
            className={`mac-menu-item ${activeMenu === 'window' ? 'active' : ''}`}
            onClick={() => setActiveMenu(activeMenu === 'window' ? null : 'window')}
          >
            <span>Window</span>
            {activeMenu === 'window' && (
              <div className="mac-dropdown-menu">
                <div className="mac-dropdown-item" onClick={() => window.location.reload()}>
                  <span>Reload Mission Frame</span>
                  <span className="mac-shortcut">⌘R</span>
                </div>
                <div className="mac-dropdown-item" onClick={() => { setActiveMenu(null); onOpenSearch(); }}>
                  <span>Spotlight Command Bar</span>
                  <span className="mac-shortcut">⌘K</span>
                </div>
              </div>
            )}
          </div>

          {/* Help Menu */}
          <div 
            className={`mac-menu-item ${activeMenu === 'help' ? 'active' : ''}`}
            onClick={() => setActiveMenu(activeMenu === 'help' ? null : 'help')}
          >
            <span>Help</span>
            {activeMenu === 'help' && (
              <div className="mac-dropdown-menu">
                <div 
                  className="mac-dropdown-item" 
                  onClick={() => {
                    setActiveMenu(null);
                    if (onOpenTour) onOpenTour();
                  }}
                >
                  <span>Guided Mission Tour</span>
                  <span className="mac-shortcut">⌘?</span>
                </div>
                <div 
                  className="mac-dropdown-item" 
                  onClick={() => {
                    setActiveMenu(null);
                    if (onOpenLaunchpad) onOpenLaunchpad();
                  }}
                >
                  <span>Launchpad (All Apps)</span>
                  <span className="mac-shortcut">⌘L</span>
                </div>
                <div className="mac-dropdown-item" onClick={() => { setActiveMenu(null); navigate('/assistant'); }}>
                  <span>Ask AI Assistant for Help...</span>
                </div>
                <div className="mac-dropdown-divider" />
                <div 
                  className="mac-dropdown-item" 
                  onClick={() => {
                    setActiveMenu(null);
                    if (onOpenAbout) onOpenAbout();
                  }}
                >
                  <span>About Cyber Sentinel</span>
                </div>
              </div>
            )}
          </div>
        </div>

        {/* Right: macOS Status Bar Tray */}
        <div className="mac-menubar-right">
          {/* Sentinel AI Copilot */}
          <div 
            className="mac-status-pill"
            style={{ cursor: 'pointer', background: 'rgba(0,212,255,0.15)', borderColor: 'rgba(0,212,255,0.4)', gap: 5 }}
            title="Open Sentinel AI Copilot (⌘K)"
            onClick={() => window.dispatchEvent(new CustomEvent('open-sentinel-copilot'))}
          >
            <span style={{ fontSize: 11 }}>✨</span>
            <span className="mac-status-text" style={{ color: '#00d4ff', fontWeight: 700 }}>COPILOT</span>
          </div>

          {/* Autonomous Shield Pill */}
          <div 
            className={`mac-status-pill ${defenseActive ? 'active-green' : 'warning-amber'}`}
            title="24/7 Autonomous Background Defense Engine Status (Click to Remediate)"
            onClick={handleTriggerRemediateAll}
          >
            <span className="mac-pulsing-dot" />
            <span className="mac-status-text">
              {isRemediating ? 'REMEDIATING...' : defenseActive ? '24/7 DEFENSE ACTIVE' : 'STANDBY'}
            </span>
          </div>

          {/* Real-time Link */}
          <div className="mac-tray-icon" title={`WebSocket link: ${connected ? 'Connected' : 'Offline'} (${latencyMs || 12}ms)`}>
            <span style={{
              width: 7, height: 7, borderRadius: '50%',
              background: connected ? '#30d158' : '#ff453a',
              boxShadow: connected ? '0 0 6px #30d158' : 'none'
            }} />
          </div>

          {/* Wi-Fi Icon */}
          <div className="mac-tray-icon" title="Connected to Local Threat Sensor Network">
            <svg width="15" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round">
              <path d="M5 12.55a11 11 0 0 1 14.08 0"/>
              <path d="M1.42 9a16 16 0 0 1 21.16 0"/>
              <path d="M8.53 16.11a6 6 0 0 1 6.95 0"/>
              <line x1="12" y1="20" x2="12.01" y2="20" strokeWidth="3"/>
            </svg>
          </div>

          {/* Battery 100% */}
          <div className="mac-tray-icon mac-battery" title="System Power: 100% (AC Connected)">
            <svg width="19" height="11" viewBox="0 0 24 14" fill="none" stroke="currentColor" strokeWidth="1.8">
              <rect x="1" y="1" width="18" height="12" rx="3"/>
              <path d="M22 5v4" strokeLinecap="round"/>
              <rect x="3" y="3" width="14" height="8" rx="1.5" fill="currentColor"/>
            </svg>
          </div>

          {/* Launchpad Quick Icon */}
          <button
            className="mac-tray-icon"
            title="Open Launchpad (⌘L)"
            onClick={onOpenLaunchpad}
          >
            <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.2">
              <rect x="3" y="3" width="7" height="7" rx="1.5"/>
              <rect x="14" y="3" width="7" height="7" rx="1.5"/>
              <rect x="3" y="14" width="7" height="7" rx="1.5"/>
              <rect x="14" y="14" width="7" height="7" rx="1.5"/>
            </svg>
          </button>

          {/* Spotlight Search Trigger */}
          <button 
            className="mac-tray-icon mac-spotlight-btn" 
            title="Spotlight Search (⌘K)"
            onClick={onOpenSearch}
          >
            <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.2">
              <circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/>
            </svg>
          </button>

          {/* Control Center Toggle */}
          <button 
            className={`mac-tray-icon mac-control-center-btn ${showControlCenter ? 'active' : ''}`}
            title="Control Center"
            onClick={() => setShowControlCenter(prev => !prev)}
          >
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.2">
              <line x1="4" y1="6" x2="20" y2="6"/>
              <circle cx="9" cy="6" r="2.5" fill="currentColor"/>
              <line x1="4" y1="18" x2="20" y2="18"/>
              <circle cx="15" cy="18" r="2.5" fill="currentColor"/>
            </svg>
          </button>

          {/* Live Date & Clock */}
          <div className="mac-tray-clock" onClick={onOpenTour} style={{ cursor: 'pointer' }} title="Click for Guided Tour">
            <span>{dateStr}</span>
            <span className="mac-clock-time">{timeStr}</span>
          </div>
        </div>
      </header>

      {/* Toast Notification */}
      {remediateToast && (
        <div className="mac-notification-banner">
          <div className="mac-notification-icon">🛡️</div>
          <div className="mac-notification-content">
            <div className="mac-notification-title">Autonomous Sentinel Response</div>
            <div className="mac-notification-msg">{remediateToast}</div>
          </div>
        </div>
      )}

      {/* macOS Control Center Popover */}
      {showControlCenter && (
        <div className="mac-control-center-popover" ref={controlCenterRef}>
          <div className="mac-cc-grid">
            {/* Autonomous Defense Card */}
            <div className="mac-cc-card mac-cc-span-2">
              <div className="mac-cc-card-icon" style={{ background: defenseActive ? '#30d158' : '#8e8e93' }}>
                <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="#fff" strokeWidth="2.5">
                  <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
                </svg>
              </div>
              <div className="mac-cc-card-info">
                <div className="mac-cc-card-title">24/7 Autonomous Defense</div>
                <div className="mac-cc-card-sub">{defenseActive ? 'Guarding 8 Host Vectors' : 'Standby / Paused'}</div>
              </div>
              <label className="mac-toggle-switch">
                <input type="checkbox" checked={defenseActive} onChange={toggleDefenseDaemon} />
                <span className="mac-toggle-slider" />
              </label>
            </div>

            {/* Dark / Light Appearance */}
            <div className="mac-cc-card" onClick={onToggleTheme} style={{ cursor: 'pointer' }}>
              <div className="mac-cc-card-icon" style={{ background: '#0a84ff' }}>
                {theme === 'dark' ? '🌙' : '☀️'}
              </div>
              <div className="mac-cc-card-info">
                <div className="mac-cc-card-title">Appearance</div>
                <div className="mac-cc-card-sub">{theme === 'dark' ? 'Dark Mode' : 'Light (Aqua)'}</div>
              </div>
            </div>

            {/* Audio Alerts */}
            <div className="mac-cc-card" onClick={() => setAudioEnabled(!audioEnabled)} style={{ cursor: 'pointer' }}>
              <div className="mac-cc-card-icon" style={{ background: audioEnabled ? '#bf5af2' : '#8e8e93' }}>
                {audioEnabled ? '🔔' : '🔕'}
              </div>
              <div className="mac-cc-card-info">
                <div className="mac-cc-card-title">Audio Alarms</div>
                <div className="mac-cc-card-sub">{audioEnabled ? 'Active' : 'Muted'}</div>
              </div>
            </div>

            {/* Desktop Wallpaper Switcher */}
            <div className="mac-cc-card mac-cc-span-2" style={{ flexDirection: 'column', alignItems: 'flex-start', gap: 6 }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', width: '100%', fontSize: '11px', fontWeight: 600 }}>
                <span>Desktop Wallpaper</span>
                <span style={{ color: '#0a84ff', textTransform: 'capitalize' }}>{wallpaper || 'Sequoia'}</span>
              </div>
              <div style={{ display: 'flex', gap: 6, width: '100%', marginTop: 2 }}>
                {WALLPAPERS.map((wp) => (
                  <button
                    key={wp.id}
                    className={`mac-cc-wp-btn ${wallpaper === wp.id ? 'active' : ''}`}
                    onClick={() => onSelectWallpaper && onSelectWallpaper(wp.id)}
                    title={wp.name}
                  >
                    <span className="mac-cc-wp-preview" style={{ background: wp.preview }} />
                    <span className="mac-cc-wp-name">{wp.name.split(' ')[0]}</span>
                  </button>
                ))}
              </div>
            </div>

            {/* Hardware Gauge Card */}
            <div className="mac-cc-card mac-cc-span-2">
              <div style={{ width: '100%' }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '12px', fontWeight: 600, marginBottom: '6px' }}>
                  <span>Sensor Node Activity</span>
                  <span style={{ color: '#0a84ff' }}>{systemMetrics?.cpuUsage || 28}% CPU</span>
                </div>
                <div className="mac-slider-track">
                  <div className="mac-slider-fill" style={{ width: `${Math.min(100, Math.max(10, systemMetrics?.cpuUsage || 28))}%` }} />
                </div>
                <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '10px', color: 'rgba(255,255,255,0.5)', marginTop: '4px' }}>
                  <span>Host: {systemMetrics?.hostname || 'AYUSH'}</span>
                  <span>Latency: {latencyMs || 12}ms</span>
                </div>
              </div>
            </div>

            {/* Launchpad & Tour Quick Buttons */}
            <div className="mac-cc-card" onClick={() => { setShowControlCenter(false); onOpenLaunchpad(); }} style={{ cursor: 'pointer' }}>
              <div className="mac-cc-card-icon" style={{ background: '#30d158' }}>
                🚀
              </div>
              <div className="mac-cc-card-info">
                <div className="mac-cc-card-title">Launchpad</div>
                <div className="mac-cc-card-sub">All 10 Apps</div>
              </div>
            </div>

            <div className="mac-cc-card" onClick={() => { setShowControlCenter(false); onOpenTour(); }} style={{ cursor: 'pointer' }}>
              <div className="mac-cc-card-icon" style={{ background: '#ff9f0a' }}>
                📖
              </div>
              <div className="mac-cc-card-info">
                <div className="mac-cc-card-title">Guided Tour</div>
                <div className="mac-cc-card-sub">Quick Start</div>
              </div>
            </div>

            {/* Quick Remediate Action */}
            <button 
              className="mac-btn-remediate"
              disabled={isRemediating}
              onClick={handleTriggerRemediateAll}
            >
              {isRemediating ? 'Neutralizing Vectors...' : '⚡ Remediate All Open Threats'}
            </button>
          </div>
        </div>
      )}
    </>
  );
}
