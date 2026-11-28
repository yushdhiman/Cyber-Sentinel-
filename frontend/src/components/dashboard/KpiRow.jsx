import React from 'react';
import { StatCard } from '../ui';

export function KpiRow({
  loading = false,
  threatScore = 0,
  attacksPerMinute = 0,
  liveAttackCount = 0,
  blockedCount = 0,
  deviceCount = 0,
  onSelectFilter,
}) {
  return (
    <section
      aria-label="Key security metrics"
      style={{
        display: 'grid',
        gridTemplateColumns: 'repeat(auto-fit, minmax(210px, 1fr))',
        gap: 'var(--cs-space-3)',
      }}
    >
      <StatCard
        label="Host Threat Score"
        value={threatScore}
        suffix="/100"
        delta={threatScore >= 70 ? 'Elevated risk' : threatScore >= 35 ? 'Moderate' : 'Nominal'}
        deltaDirection={threatScore >= 70 ? 'down' : 'up'}
        loading={loading}
      />
      <StatCard
        label="Events / Minute"
        value={attacksPerMinute}
        helper={`${liveAttackCount} in session`}
        loading={loading}
        onClick={() => onSelectFilter?.('ALL')}
      />
      <StatCard
        label="Blocked Threats"
        value={blockedCount}
        delta="Active mitigation"
        deltaDirection="up"
        loading={loading}
      />
      <StatCard
        label="Active Sensors"
        value={deviceCount}
        helper="Host & network interfaces"
        loading={loading}
      />
    </section>
  );
}

export default KpiRow;
