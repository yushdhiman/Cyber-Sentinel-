import React from 'react';
import { Badge } from '../ui';

export function AuthLayout({
  headline = 'Calm Command Center for Security Operations',
  description = 'Real-time endpoint telemetry, MITRE ATT&CK correlation, immutable SHA-256 incident timelines, and human-approved containment.',
  children,
}) {
  return (
    <div className="cs-auth-page">
      <aside className="cs-auth-brand-pane">
        <div>
          <div className="cs-auth-brand-head">
            <span className="cs-auth-logo-mark" aria-hidden="true">
              <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round">
                <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
              </svg>
            </span>
            <div>
              <div style={{ fontWeight: 700, fontSize: '1rem', letterSpacing: '-0.01em' }}>
                Cyber Sentinel
              </div>
              <div style={{ fontSize: '0.75rem', color: 'var(--cs-text-muted)' }}>
                SOC &amp; Threat Telemetry Platform
              </div>
            </div>
          </div>

          <h1 className="cs-auth-brand-title">{headline}</h1>
          <p className="cs-auth-brand-copy">{description}</p>

          <div className="cs-auth-features">
            <div className="cs-auth-feature">
              <Badge variant="accent" mono>SIEM</Badge>
              <span>Heuristic detection &amp; live ThreatFox / CISA KEV correlation</span>
            </div>
            <div className="cs-auth-feature">
              <Badge variant="success" mono>SHA-256</Badge>
              <span>Tamper-evident incident timelines with NIST lifecycle state machine</span>
            </div>
            <div className="cs-auth-feature">
              <Badge variant="warning" mono>GUARDED</Badge>
              <span>Dual-control AI Copilot with human approval for response actions</span>
            </div>
          </div>
        </div>

        <div style={{ fontSize: '0.75rem', color: 'var(--cs-text-muted)' }}>
          Protected by JWT + RBAC + Rate Limiting
        </div>
      </aside>

      <main className="cs-auth-form-pane">
        <div className="cs-auth-card-wrap">{children}</div>
      </main>
    </div>
  );
}

export default AuthLayout;
