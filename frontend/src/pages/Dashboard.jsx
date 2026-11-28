import React, { useState } from 'react';
import { useRealTime } from '../context/RealTimeContext';
import { Badge, Button, Drawer, EmptyState, PageHeader, SeverityPill, useToast } from '../components/ui';
import KpiRow from '../components/dashboard/KpiRow';
import AttackVolumeChart from '../components/dashboard/AttackVolumeChart';
import SeverityBreakdown from '../components/dashboard/SeverityBreakdown';
import LiveEventFeed from '../components/dashboard/LiveEventFeed';
import TopSources from '../components/dashboard/TopSources';
import DeviceHealth from '../components/dashboard/DeviceHealth';
import ScenarioSimulator from '../components/dashboard/ScenarioSimulator';

export default function Dashboard() {
  const {
    connected,
    connectionState,
    reconnect,
    systemMetrics,
    attackFeed = [],
    timeline = [],
    linkedDevices = [],
    blockedCount = 0,
    attacksPerMinute = 0,
    liveAttackCount = 0,
    blockIp,
    auditHostSockets,
    simulateAttackWave,
    resetThreats,
  } = useRealTime();

  const { toast } = useToast();
  const [selectedSeverity, setSelectedSeverity] = useState('ALL');
  const [selectedEvent, setSelectedEvent] = useState(null);
  const [busy, setBusy] = useState(false);
  const [retrySeed, setRetrySeed] = useState(0);

  const isConnecting = connectionState === 'connecting';
  const isError = connectionState === 'auth_error' || (connectionState === 'disconnected' && !connected && retrySeed > 0);

  const handleSimulate = (opts) => {
    setBusy(true);
    simulateAttackWave(opts);
    toast({
      title: 'Demo data dispatched',
      message: 'Simulated threat wave sent to detection engine.',
      variant: 'info',
    });
    setTimeout(() => setBusy(false), 800);
  };

  const handleAudit = () => {
    setBusy(true);
    auditHostSockets();
    toast({
      title: 'Host socket audit started',
      message: 'Inspecting active local TCP listeners.',
      variant: 'info',
    });
    setTimeout(() => setBusy(false), 800);
  };

  const handleBlock = (ip) => {
    if (!ip) return;
    blockIp(ip);
    toast({
      title: 'IP Blocked',
      message: `Mitigation rule applied for ${ip}.`,
      variant: 'success',
    });
  };

  const handleReset = () => {
    resetThreats();
    toast({
      title: 'Feed cleared',
      message: 'Session telemetry buffer reset.',
      variant: 'info',
    });
  };

  if (isError) {
    return (
      <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--cs-space-4)' }}>
        <PageHeader
          breadcrumb="Monitor / Dashboard"
          title="Security Operations Overview"
          subtitle="Real-time endpoint telemetry and threat correlation."
        />
        <EmptyState
          title="Telemetry stream unavailable"
          description="Unable to authenticate or connect to the real-time WebSocket stream."
          action={
            <Button variant="primary" onClick={() => { setRetrySeed((s) => s + 1); reconnect?.(); }}>
              Retry Connection
            </Button>
          }
        />
      </div>
    );
  }

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--cs-space-4)' }}>
      <PageHeader
        breadcrumb="Monitor / Dashboard"
        title="Security Operations Overview"
        subtitle="Real-time host telemetry, MITRE ATT&CK detections, and active containment."
        status={
          <Badge variant={connected ? 'success' : 'warning'} dot>
            {connected ? 'Telemetry Connected' : 'Connecting…'}
          </Badge>
        }
        actions={
          <Button variant="secondary" size="sm" onClick={handleAudit} disabled={!connected || busy}>
            Audit Host Sockets
          </Button>
        }
      />

      <KpiRow
        loading={isConnecting && !systemMetrics}
        threatScore={systemMetrics?.threatScore ?? 0}
        attacksPerMinute={attacksPerMinute}
        liveAttackCount={liveAttackCount}
        blockedCount={blockedCount}
        deviceCount={linkedDevices.length || (systemMetrics ? 1 : 0)}
        onSelectFilter={setSelectedSeverity}
      />

      <ScenarioSimulator
        connected={connected}
        busy={busy}
        onSimulate={handleSimulate}
        onAuditSockets={handleAudit}
        onReset={handleReset}
      />

      <div
        style={{
          display: 'grid',
          gridTemplateColumns: 'repeat(auto-fit, minmax(320px, 1fr))',
          gap: 'var(--cs-space-3)',
        }}
      >
        <AttackVolumeChart timeline={timeline} loading={isConnecting && timeline.length === 0} />
        <SeverityBreakdown
          events={attackFeed}
          loading={isConnecting && attackFeed.length === 0}
          onSelectSeverity={(sev) => setSelectedSeverity(sev)}
        />
      </div>

      <LiveEventFeed
        events={attackFeed}
        loading={isConnecting && attackFeed.length === 0}
        selectedSeverity={selectedSeverity}
        onChangeSeverity={setSelectedSeverity}
        onSelectEvent={setSelectedEvent}
        onBlockIp={handleBlock}
      />

      <div
        style={{
          display: 'grid',
          gridTemplateColumns: 'repeat(auto-fit, minmax(300px, 1fr))',
          gap: 'var(--cs-space-3)',
        }}
      >
        <TopSources
          events={attackFeed}
          loading={isConnecting && attackFeed.length === 0}
          onBlockIp={handleBlock}
        />
        <DeviceHealth
          systemMetrics={systemMetrics}
          linkedDevices={linkedDevices}
          loading={isConnecting && !systemMetrics}
        />
      </div>

      <Drawer
        open={Boolean(selectedEvent)}
        onClose={() => setSelectedEvent(null)}
        title="Telemetry Event Detail"
        footer={
          selectedEvent && !selectedEvent.blocked ? (
            <Button
              variant="danger"
              onClick={() => {
                handleBlock(selectedEvent.ip || selectedEvent.sourceIp);
                setSelectedEvent(null);
              }}
            >
              Block Source IP
            </Button>
          ) : (
            <Button variant="secondary" onClick={() => setSelectedEvent(null)}>
              Close
            </Button>
          )
        }
      >
        {selectedEvent && (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--cs-space-3)' }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
              <SeverityPill severity={selectedEvent.severity || 'LOW'} />
              {selectedEvent.isSimulation && <Badge variant="warning">Demo data</Badge>}
              {selectedEvent.blocked && <Badge variant="success" dot>Blocked</Badge>}
            </div>
            <div>
              <div style={{ fontSize: '0.75rem', color: 'var(--cs-text-muted)' }}>Detection</div>
              <div style={{ fontWeight: 600, marginTop: 2 }}>
                {selectedEvent.attackType || selectedEvent.type || 'Security Event'}
              </div>
            </div>
            <div>
              <div style={{ fontSize: '0.75rem', color: 'var(--cs-text-muted)' }}>Source IP</div>
              <div className="cs-mono" style={{ marginTop: 2 }}>
                {selectedEvent.ip || selectedEvent.sourceIp || '127.0.0.1'}
              </div>
            </div>
            <div>
              <div style={{ fontSize: '0.75rem', color: 'var(--cs-text-muted)' }}>Source / Location</div>
              <div style={{ marginTop: 2 }}>
                {selectedEvent.location || 'Local Host'} · {selectedEvent.dataSource || 'Host Sensor'}
              </div>
            </div>
            <div>
              <div style={{ fontSize: '0.75rem', color: 'var(--cs-text-muted)' }}>Observed At</div>
              <div className="cs-mono" style={{ marginTop: 2 }}>
                {selectedEvent.timestamp}
              </div>
            </div>
          </div>
        )}
      </Drawer>
    </div>
  );
}
