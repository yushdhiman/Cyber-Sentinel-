import React, { useState } from 'react';
import {
  Badge,
  Button,
  Card,
  CardBody,
  CardFooter,
  CardHeader,
  DataTable,
  Drawer,
  EmptyState,
  Modal,
  PageHeader,
  SeverityPill,
  SkeletonCard,
  StatCard,
  Tabs,
  ToastProvider,
  useToast,
} from '../components/ui';

const SAMPLE_EVENTS = [
  { id: 'INC-1042', ip: '185.220.101.4', vector: 'SSH Brute Force', severity: 'CRITICAL', status: 'OPEN', ts: '14:22:09 UTC' },
  { id: 'INC-1041', ip: '45.155.205.91', vector: 'SQLi Probe (/api/auth)', severity: 'HIGH', status: 'INVESTIGATING', ts: '14:18:41 UTC' },
  { id: 'INC-1040', ip: '103.21.244.12', vector: 'Port Scan (22, 80, 443)', severity: 'MEDIUM', status: 'TRIAGED', ts: '14:11:02 UTC' },
  { id: 'INC-1039', ip: '10.0.4.18', vector: 'Policy Heartbeat OK', severity: 'LOW', status: 'CLOSED', ts: '13:58:30 UTC' },
];

function ShowcaseCanvas({ theme }) {
  const { toast } = useToast();
  const [tab, setTab] = useState('components');
  const [modalOpen, setModalOpen] = useState(false);
  const [drawerOpen, setDrawerOpen] = useState(false);

  const columns = [
    { key: 'id', label: 'Incident ID', sortable: true, mono: true },
    { key: 'ip', label: 'Source IP', sortable: true, mono: true },
    { key: 'vector', label: 'Vector', sortable: true },
    {
      key: 'severity',
      label: 'Severity',
      sortable: true,
      render: (row) => <SeverityPill severity={row.severity} />,
    },
    {
      key: 'status',
      label: 'Status',
      sortable: true,
      render: (row) => <Badge variant="neutral" mono>{row.status}</Badge>,
    },
    { key: 'ts', label: 'Observed', sortable: true, mono: true },
  ];

  return (
    <div
      data-theme={theme}
      style={{
        background: 'var(--cs-bg-canvas)',
        color: 'var(--cs-text-primary)',
        padding: 'var(--cs-space-4)',
        borderRadius: 'var(--cs-radius-card)',
        border: '1px solid var(--cs-border-default)',
        display: 'flex',
        flexDirection: 'column',
        gap: 'var(--cs-space-4)',
      }}
    >
      <PageHeader
        breadcrumb={`Design System / ${theme.toUpperCase()} Theme`}
        title={`Calm Command Center (${theme})`}
        subtitle="Near-black blue-grey surfaces, single cyan/teal accent, semantic severity colors, 8px spacing, 12px card radius."
        status={<Badge variant="accent" dot>v2 Tokens</Badge>}
        actions={
          <>
            <Button variant="secondary" size="sm" onClick={() => setDrawerOpen(true)}>
              Open Drawer
            </Button>
            <Button variant="primary" size="sm" onClick={() => setModalOpen(true)}>
              Open Modal
            </Button>
          </>
        }
      />

      {/* KPI Row */}
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(180px, 1fr))', gap: 'var(--cs-space-3)' }}>
        <StatCard label="Threat Score" value={24} suffix="/100" delta="-6 vs 1h" deltaDirection="up" />
        <StatCard label="Active Incidents" value={4} delta="+1 critical" deltaDirection="down" />
        <StatCard label="Blocked IPs" value={128} helper="Last 24h" />
        <StatCard label="Loading KPI" value={0} loading />
      </div>

      {/* Tabs */}
      <Tabs
        activeId={tab}
        onChange={setTab}
        items={[
          { id: 'components', label: 'Components', count: 12 },
          { id: 'table', label: 'DataTable', count: SAMPLE_EVENTS.length },
          { id: 'states', label: 'Skeleton & Empty' },
        ]}
      />

      {tab === 'components' && (
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(280px, 1fr))', gap: 'var(--cs-space-3)' }}>
          <Card>
            <CardHeader title="Buttons" description="Primary, Secondary, Ghost, Danger & Loading" />
            <CardBody style={{ display: 'flex', flexWrap: 'wrap', gap: 'var(--cs-space-2)' }}>
              <Button variant="primary" onClick={() => toast({ title: 'Primary Action', message: `Triggered in ${theme} theme`, variant: 'info' })}>
                Primary
              </Button>
              <Button variant="secondary">Secondary</Button>
              <Button variant="ghost">Ghost</Button>
              <Button variant="danger" onClick={() => toast({ title: 'Containment Executed', message: 'Host isolated', variant: 'error' })}>
                Danger
              </Button>
              <Button variant="primary" loading>
                Loading
              </Button>
            </CardBody>
            <CardFooter>
              <span style={{ fontSize: '0.75rem', color: 'var(--cs-text-muted)' }}>Focus-visible ring uses cyan accent</span>
              <Badge variant="success" dot>Accessible</Badge>
            </CardFooter>
          </Card>

          <Card>
            <CardHeader title="Severity & Badges" description="Status colors reserved strictly for severity/health" />
            <CardBody style={{ display: 'flex', flexDirection: 'column', gap: 'var(--cs-space-2)' }}>
              <div style={{ display: 'flex', flexWrap: 'wrap', gap: 'var(--cs-space-2)' }}>
                <SeverityPill severity="CRITICAL" />
                <SeverityPill severity="HIGH" />
                <SeverityPill severity="MEDIUM" />
                <SeverityPill severity="LOW" />
                <SeverityPill severity="HEALTHY" />
              </div>
              <div style={{ display: 'flex', flexWrap: 'wrap', gap: 'var(--cs-space-2)', marginTop: 4 }}>
                <Badge variant="neutral">Neutral</Badge>
                <Badge variant="accent">Accent</Badge>
                <Badge variant="success" dot>Verified</Badge>
                <Badge variant="warning">Pending</Badge>
                <Badge variant="danger">Blocked</Badge>
                <Badge variant="neutral" mono>sha256:9f86d081</Badge>
              </div>
            </CardBody>
          </Card>
        </div>
      )}

      {tab === 'table' && (
        <DataTable
          columns={columns}
          data={SAMPLE_EVENTS}
          initialSort={{ key: 'id', direction: 'desc' }}
          onRowClick={(row) =>
            toast({ title: row.id, message: `${row.vector} from ${row.ip}`, variant: 'info' })
          }
        />
      )}

      {tab === 'states' && (
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(260px, 1fr))', gap: 'var(--cs-space-3)' }}>
          <SkeletonCard />
          <EmptyState
            title="No active threats detected"
            description="All endpoints are reporting healthy telemetry with zero unacknowledged alerts."
            action={<Button variant="secondary" size="sm">Run Verification Scan</Button>}
          />
        </div>
      )}

      <Modal
        open={modalOpen}
        onClose={() => setModalOpen(false)}
        title="Confirm Containment Action"
        footer={
          <>
            <Button variant="ghost" onClick={() => setModalOpen(false)}>Cancel</Button>
            <Button variant="danger" onClick={() => { setModalOpen(false); toast({ title: 'Blocked', message: 'Rule applied', variant: 'success' }); }}>
              Approve & Block
            </Button>
          </>
        }
      >
        <p style={{ fontSize: '0.875rem', color: 'var(--cs-text-secondary)', margin: 0 }}>
          Block source IP <span className="cs-mono">185.220.101.4</span> across perimeter sensors?
        </p>
      </Modal>

      <Drawer
        open={drawerOpen}
        onClose={() => setDrawerOpen(false)}
        title="Incident Detail Drawer"
        footer={<Button variant="secondary" onClick={() => setDrawerOpen(false)}>Close</Button>}
      >
        <p style={{ fontSize: '0.875rem', color: 'var(--cs-text-secondary)', margin: 0 }}>
          Side drawer container for incident timelines, forensic hashes, and approval workflows.
        </p>
      </Drawer>
    </div>
  );
}

export default function DesignSystem() {
  const [viewMode, setViewMode] = useState('both'); // 'both' | 'dark' | 'light'

  return (
    <ToastProvider>
      <div style={{ padding: 'var(--cs-space-4)', maxWidth: 1400, margin: '0 auto', display: 'flex', flexDirection: 'column', gap: 'var(--cs-space-4)' }}>
        <PageHeader
          breadcrumb="Dev Only / Design System"
          title="Cyber Sentinel UI Primitives"
          subtitle="All 12 reusable components rendered in Dark and Light modes using tokens.css."
          actions={
            <div style={{ display: 'flex', gap: 'var(--cs-space-2)' }}>
              <Button size="sm" variant={viewMode === 'both' ? 'primary' : 'secondary'} onClick={() => setViewMode('both')}>Side-by-Side</Button>
              <Button size="sm" variant={viewMode === 'dark' ? 'primary' : 'secondary'} onClick={() => setViewMode('dark')}>Dark</Button>
              <Button size="sm" variant={viewMode === 'light' ? 'primary' : 'secondary'} onClick={() => setViewMode('light')}>Light</Button>
            </div>
          }
        />

        {(viewMode === 'both' || viewMode === 'dark') && <ShowcaseCanvas theme="dark" />}
        {(viewMode === 'both' || viewMode === 'light') && <ShowcaseCanvas theme="light" />}
      </div>
    </ToastProvider>
  );
}
