import React from 'react';
import {
  Area,
  AreaChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { Badge, Card, CardBody, CardHeader, EmptyState, Skeleton } from '../ui';

export function AttackVolumeChart({ timeline = [], loading = false }) {
  return (
    <Card>
      <CardHeader
        title="Attack Volume & Containment"
        description="Rolling 12-hour telemetry buckets (30m intervals)"
        actions={<Badge variant="accent" dot>Live Stream</Badge>}
      />
      <CardBody>
        {loading ? (
          <Skeleton height={240} />
        ) : timeline.length === 0 ? (
          <EmptyState
            title="No volume data yet"
            description="Telemetry buckets will populate as events arrive."
          />
        ) : (
          <div style={{ width: '100%', height: 240 }}>
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={timeline} margin={{ top: 8, right: 8, left: -16, bottom: 0 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="var(--cs-border-subtle)" />
                <XAxis
                  dataKey="hour"
                  stroke="var(--cs-text-muted)"
                  fontSize={11}
                  tickLine={false}
                />
                <YAxis
                  stroke="var(--cs-text-muted)"
                  fontSize={11}
                  tickLine={false}
                  allowDecimals={false}
                />
                <Tooltip
                  contentStyle={{
                    background: 'var(--cs-bg-elevated)',
                    border: '1px solid var(--cs-border-default)',
                    borderRadius: 8,
                    fontSize: 12,
                    color: 'var(--cs-text-primary)',
                  }}
                />
                <Area
                  type="monotone"
                  dataKey="attacks"
                  name="Detected"
                  stroke="var(--cs-accent)"
                  fill="var(--cs-accent-muted)"
                  strokeWidth={2}
                />
                <Area
                  type="monotone"
                  dataKey="blocked"
                  name="Blocked"
                  stroke="var(--cs-sev-healthy)"
                  fill="var(--cs-sev-healthy-bg)"
                  strokeWidth={2}
                />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        )}
      </CardBody>
    </Card>
  );
}

export default AttackVolumeChart;
