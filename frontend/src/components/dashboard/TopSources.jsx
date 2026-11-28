import React, { useMemo } from 'react';
import { Badge, Button, Card, CardBody, CardHeader, EmptyState, SeverityPill, Skeleton } from '../ui';

export function TopSources({ events = [], loading = false, onBlockIp }) {
  const sources = useMemo(() => {
    const map = new Map();
    for (const evt of events) {
      const ip = evt.ip || evt.sourceIp || '127.0.0.1';
      const existing = map.get(ip) || {
        ip,
        location: evt.location || 'Unknown',
        count: 0,
        severity: evt.severity || 'LOW',
        blocked: Boolean(evt.blocked),
      };
      existing.count += 1;
      if (evt.blocked) existing.blocked = true;
      map.set(ip, existing);
    }
    return [...map.values()].sort((a, b) => b.count - a.count).slice(0, 6);
  }, [events]);

  return (
    <Card>
      <CardHeader
        title="Top Source IPs"
        description="Most active telemetry origins"
      />
      <CardBody>
        {loading ? (
          <Skeleton height={180} />
        ) : sources.length === 0 ? (
          <EmptyState
            title="No source IPs yet"
            description="Top offending or active source addresses will appear here."
          />
        ) : (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--cs-space-2)' }}>
            {sources.map((src) => (
              <div
                key={src.ip}
                style={{
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                  gap: 'var(--cs-space-2)',
                  padding: '8px 10px',
                  borderRadius: 'var(--cs-radius-md)',
                  background: 'var(--cs-bg-elevated)',
                  border: '1px solid var(--cs-border-subtle)',
                }}
              >
                <div style={{ minWidth: 0 }}>
                  <div className="cs-mono" style={{ fontSize: '0.8125rem', fontWeight: 600 }}>
                    {src.ip}
                  </div>
                  <div style={{ fontSize: '0.75rem', color: 'var(--cs-text-muted)' }}>
                    {src.location} · {src.count} events
                  </div>
                </div>
                <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexShrink: 0 }}>
                  <SeverityPill severity={src.severity} showDot={false} />
                  {src.blocked ? (
                    <Badge variant="success" dot>Blocked</Badge>
                  ) : (
                    <Button size="sm" variant="secondary" onClick={() => onBlockIp?.(src.ip)}>
                      Block
                    </Button>
                  )}
                </div>
              </div>
            ))}
          </div>
        )}
      </CardBody>
    </Card>
  );
}

export default TopSources;
