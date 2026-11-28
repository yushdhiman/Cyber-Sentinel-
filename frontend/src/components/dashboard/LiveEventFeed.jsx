import React, { useMemo, useRef, useState } from 'react';
import { Badge, Button, Card, CardBody, CardHeader, DataTable, SeverityPill } from '../ui';

const SEVERITIES = ['ALL', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW'];

export function LiveEventFeed({
  events = [],
  loading = false,
  selectedSeverity = 'ALL',
  onChangeSeverity,
  onSelectEvent,
  onBlockIp,
}) {
  const [pausedOnHover, setPausedOnHover] = useState(false);
  const frozenRef = useRef(events);

  if (!pausedOnHover) {
    frozenRef.current = events;
  }

  const displayedSource = pausedOnHover ? frozenRef.current : events;

  const filtered = useMemo(() => {
    const capped = displayedSource.slice(0, 100);
    if (selectedSeverity === 'ALL') return capped;
    return capped.filter(
      (e) => String(e?.severity || '').toUpperCase() === selectedSeverity
    );
  }, [displayedSource, selectedSeverity]);

  const columns = [
    {
      key: 'timestamp',
      label: 'Time',
      sortable: true,
      mono: true,
      render: (row) => {
        const d = row.timestamp ? new Date(row.timestamp) : null;
        return d && !Number.isNaN(d.getTime()) ? d.toLocaleTimeString() : '—';
      },
    },
    {
      key: 'severity',
      label: 'Severity',
      sortable: true,
      render: (row) => <SeverityPill severity={row.severity || 'LOW'} />,
    },
    {
      key: 'attackType',
      label: 'Detection / Vector',
      sortable: true,
      render: (row) => (
        <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
          <span>{row.attackType || row.type || 'Network Anomaly'}</span>
          {row.isSimulation && <Badge variant="warning">Demo data</Badge>}
        </div>
      ),
    },
    {
      key: 'ip',
      label: 'Source IP',
      sortable: true,
      mono: true,
      render: (row) => row.ip || row.sourceIp || '127.0.0.1',
    },
    {
      key: 'status',
      label: 'Mitigation',
      render: (row) =>
        row.blocked ? (
          <Badge variant="success" dot>Blocked</Badge>
        ) : (
          <Button
            size="sm"
            variant="secondary"
            onClick={(e) => {
              e.stopPropagation();
              onBlockIp?.(row.ip || row.sourceIp);
            }}
          >
            Block IP
          </Button>
        ),
    },
  ];

  return (
    <Card
      onMouseEnter={() => setPausedOnHover(true)}
      onMouseLeave={() => setPausedOnHover(false)}
    >
      <CardHeader
        title="Live Telemetry Event Feed"
        description="Capped at 100 most recent events · Hover to pause stream"
        actions={
          <div style={{ display: 'flex', alignItems: 'center', gap: 'var(--cs-space-2)', flexWrap: 'wrap' }}>
            {pausedOnHover && <Badge variant="warning" dot>Paused on hover</Badge>}
            <div style={{ display: 'flex', gap: 4, flexWrap: 'wrap' }}>
              {SEVERITIES.map((sev) => (
                <Button
                  key={sev}
                  size="sm"
                  variant={selectedSeverity === sev ? 'primary' : 'ghost'}
                  onClick={() => onChangeSeverity?.(sev)}
                >
                  {sev}
                </Button>
              ))}
            </div>
          </div>
        }
      />
      <CardBody compact>
        <DataTable
          columns={columns}
          data={filtered}
          rowKey={(row, idx) => row.id || `${row.ip}-${row.timestamp}-${idx}`}
          loading={loading}
          maxHeight={420}
          onRowClick={onSelectEvent}
          emptyTitle="No matching telemetry events"
          emptyDescription="Events appear in real time as host sensors report activity or when you run a Demo data simulation."
        />
      </CardBody>
    </Card>
  );
}

export default LiveEventFeed;
