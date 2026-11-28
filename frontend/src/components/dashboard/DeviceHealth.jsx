import React from 'react';
import { Badge, Card, CardBody, CardHeader, EmptyState, Skeleton } from '../ui';

export function DeviceHealth({ systemMetrics, linkedDevices = [], loading = false }) {
  const cpu = systemMetrics?.cpu ?? systemMetrics?.cpuLoad ?? 0;
  const mem = systemMetrics?.memory ?? systemMetrics?.memoryUsage ?? 0;
  const platform = systemMetrics?.platform || 'Host Sensor';

  return (
    <Card>
      <CardHeader
        title="Device & Sensor Health"
        description="Local host introspection & linked network interfaces"
        actions={
          <Badge variant={systemMetrics ? 'success' : 'neutral'} dot>
            {systemMetrics ? 'Healthy' : 'Waiting'}
          </Badge>
        }
      />
      <CardBody style={{ display: 'flex', flexDirection: 'column', gap: 'var(--cs-space-3)' }}>
        {loading ? (
          <Skeleton height={160} />
        ) : !systemMetrics && linkedDevices.length === 0 ? (
          <EmptyState
            title="No sensor telemetry yet"
            description="Waiting for host heartbeat over WebSocket."
          />
        ) : (
          <>
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(3, minmax(0, 1fr))', gap: 'var(--cs-space-2)' }}>
              <div style={{ padding: 10, borderRadius: 'var(--cs-radius-md)', background: 'var(--cs-bg-elevated)', border: '1px solid var(--cs-border-subtle)' }}>
                <div style={{ fontSize: '0.7rem', color: 'var(--cs-text-muted)', textTransform: 'uppercase' }}>Platform</div>
                <div className="cs-mono" style={{ fontSize: '0.875rem', fontWeight: 600, marginTop: 4 }}>{platform}</div>
              </div>
              <div style={{ padding: 10, borderRadius: 'var(--cs-radius-md)', background: 'var(--cs-bg-elevated)', border: '1px solid var(--cs-border-subtle)' }}>
                <div style={{ fontSize: '0.7rem', color: 'var(--cs-text-muted)', textTransform: 'uppercase' }}>CPU Load</div>
                <div className="cs-mono" style={{ fontSize: '0.875rem', fontWeight: 600, marginTop: 4 }}>{Math.round(Number(cpu) || 0)}%</div>
              </div>
              <div style={{ padding: 10, borderRadius: 'var(--cs-radius-md)', background: 'var(--cs-bg-elevated)', border: '1px solid var(--cs-border-subtle)' }}>
                <div style={{ fontSize: '0.7rem', color: 'var(--cs-text-muted)', textTransform: 'uppercase' }}>Memory</div>
                <div className="cs-mono" style={{ fontSize: '0.875rem', fontWeight: 600, marginTop: 4 }}>{Math.round(Number(mem) || 0)}%</div>
              </div>
            </div>

            {linkedDevices.length > 0 && (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
                {linkedDevices.slice(0, 4).map((dev, i) => (
                  <div
                    key={dev.id || dev.ip || i}
                    style={{
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'space-between',
                      padding: '8px 10px',
                      borderRadius: 'var(--cs-radius-md)',
                      background: 'var(--cs-bg-elevated)',
                      border: '1px solid var(--cs-border-subtle)',
                      fontSize: '0.8125rem',
                    }}
                  >
                    <span style={{ fontWeight: 500 }}>{dev.name || dev.iface || `Sensor ${i + 1}`}</span>
                    <span className="cs-mono" style={{ color: 'var(--cs-text-secondary)', fontSize: '0.75rem' }}>
                      {dev.ip || dev.ip4 || '127.0.0.1'}
                    </span>
                  </div>
                ))}
              </div>
            )}
          </>
        )}
      </CardBody>
    </Card>
  );
}

export default DeviceHealth;
