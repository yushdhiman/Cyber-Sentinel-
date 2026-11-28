import React, { useMemo } from 'react';
import { Card, CardBody, CardHeader, EmptyState, SeverityPill, Skeleton } from '../ui';

const ORDER = [
  { key: 'CRITICAL', color: 'var(--cs-sev-critical)' },
  { key: 'HIGH', color: 'var(--cs-sev-high)' },
  { key: 'MEDIUM', color: 'var(--cs-sev-medium)' },
  { key: 'LOW', color: 'var(--cs-sev-low)' },
];

export function SeverityBreakdown({ events = [], loading = false, onSelectSeverity }) {
  const counts = useMemo(() => {
    const map = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
    for (const evt of events) {
      const sev = String(evt?.severity || 'LOW').toUpperCase();
      if (map[sev] !== undefined) map[sev] += 1;
      else map.LOW += 1;
    }
    return map;
  }, [events]);

  const total = events.length;

  return (
    <Card>
      <CardHeader
        title="Severity Breakdown"
        description="Distribution across active event window"
      />
      <CardBody>
        {loading ? (
          <Skeleton height={200} />
        ) : total === 0 ? (
          <EmptyState
            title="No events recorded"
            description="Severity distribution appears once telemetry arrives."
          />
        ) : (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--cs-space-3)' }}>
            {ORDER.map(({ key, color }) => {
              const count = counts[key];
              const pct = total > 0 ? Math.round((count / total) * 100) : 0;
              return (
                <div
                  key={key}
                  onClick={() => onSelectSeverity?.(key)}
                  style={{ cursor: onSelectSeverity ? 'pointer' : 'default', display: 'flex', flexDirection: 'column', gap: 6 }}
                >
                  <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
                    <SeverityPill severity={key} />
                    <span className="cs-mono" style={{ fontSize: '0.8125rem', color: 'var(--cs-text-secondary)' }}>
                      {count} ({pct}%)
                    </span>
                  </div>
                  <div
                    style={{
                      height: 8,
                      borderRadius: 'var(--cs-radius-pill)',
                      background: 'var(--cs-bg-subtle)',
                      overflow: 'hidden',
                    }}
                  >
                    <div
                      style={{
                        width: `${pct}%`,
                        height: '100%',
                        background: color,
                        transition: 'width 200ms ease',
                      }}
                    />
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </CardBody>
    </Card>
  );
}

export default SeverityBreakdown;
