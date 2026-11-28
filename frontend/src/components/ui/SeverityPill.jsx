import React from 'react';

const SEVERITY_MAP = {
  CRITICAL: 'critical',
  HIGH: 'high',
  MEDIUM: 'medium',
  LOW: 'low',
  INFO: 'neutral',
  HEALTHY: 'healthy',
  OK: 'healthy',
  SECURE: 'healthy',
};

/**
 * SeverityPill — Semantic severity indicator.
 * Severity colors are reserved strictly for threat/health levels.
 */
export function SeverityPill({ severity = 'INFO', showDot = true, className = '' }) {
  const normalized = String(severity || 'INFO').toUpperCase();
  const variant = SEVERITY_MAP[normalized] || 'neutral';

  return (
    <span className={`cs-badge cs-badge--${variant} cs-mono ${className}`.trim()}>
      {showDot && <span className="cs-sev-dot" aria-hidden="true" />}
      {normalized}
    </span>
  );
}

export default SeverityPill;
