import React, { useCallback, useEffect, useMemo, useState } from 'react';
import client from '../api/client';
import {
  Badge,
  Button,
  Card,
  CardBody,
  DataTable,
  Drawer,
  EmptyState,
  PageHeader,
  SeverityPill,
  Skeleton,
  Tabs,
  useToast,
} from '../components/ui';

// Canonical NIST SP 800-61 lifecycle matching backend/src/services/incidentStateMachine.js
const LIFECYCLE_STEPS = [
  'NEW',
  'TRIAGED',
  'INVESTIGATING',
  'CONTAINMENT',
  'ERADICATION',
  'RECOVERY',
  'RESOLVED',
  'CLOSED',
];

const ALLOWED_TRANSITIONS = {
  NEW: ['TRIAGED', 'CLOSED'],
  TRIAGED: ['INVESTIGATING', 'CLOSED'],
  INVESTIGATING: ['CONTAINMENT', 'TRIAGED', 'CLOSED'],
  CONTAINMENT: ['ERADICATION', 'INVESTIGATING'],
  ERADICATION: ['RECOVERY', 'CONTAINMENT', 'INVESTIGATING'],
  RECOVERY: ['RESOLVED', 'INVESTIGATING'],
  RESOLVED: ['CLOSED', 'INVESTIGATING'],
  CLOSED: ['INVESTIGATING'],
};

function normalizeStatus(status) {
  const s = String(status || 'NEW').toUpperCase();
  if (s === 'CONTAINED') return 'CONTAINMENT';
  if (s === 'FALSE_POSITIVE') return 'CLOSED';
  return s;
}

export default function Incidents() {
  const { toast } = useToast();
  const [incidents, setIncidents] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [statusFilter, setStatusFilter] = useState('ALL');

  const [selected, setSelected] = useState(null);
  const [timeline, setTimeline] = useState([]);
  const [verification, setVerification] = useState(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [noteText, setNoteText] = useState('');
  const [mutating, setMutating] = useState(false);

  const loadIncidents = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const { data } = await client.get('/incidents');
      const list = Array.isArray(data) ? data : data?.incidents || [];
      setIncidents(list);
    } catch (err) {
      setError(err.response?.data?.error || 'Failed to load incidents.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadIncidents();
  }, [loadIncidents]);

  const loadDetail = useCallback(async (incident) => {
    if (!incident) return;
    setSelected(incident);
    setDetailLoading(true);
    setVerification(null);
    setTimeline([]);
    try {
      const [tlRes, verRes] = await Promise.allSettled([
        client.get(`/incidents/${incident.id}/timeline`),
        client.get(`/incidents/${incident.id}/timeline/verify`),
      ]);
      if (tlRes.status === 'fulfilled') {
        const events = tlRes.value.data?.events || tlRes.value.data?.timeline || [];
        setTimeline(events);
      }
      if (verRes.status === 'fulfilled') {
        setVerification(verRes.value.data);
      }
    } finally {
      setDetailLoading(false);
    }
  }, []);

  const handleTransition = async (nextStatus) => {
    if (!selected) return;
    setMutating(true);
    try {
      const { data } = await client.patch(`/incidents/${selected.id}/status`, {
        status: nextStatus,
      });
      const updated = data?.incident || { ...selected, status: nextStatus };
      setIncidents((prev) => prev.map((inc) => (inc.id === selected.id ? { ...inc, ...updated } : inc)));
      toast({ title: 'Status updated', message: `${selected.id} → ${nextStatus}`, variant: 'success' });
      await loadDetail({ ...selected, ...updated });
    } catch (err) {
      toast({
        title: 'Transition rejected',
        message: err.response?.data?.error || 'Unable to transition status.',
        variant: 'error',
      });
    } finally {
      setMutating(false);
    }
  };

  const handleAddNote = async (e) => {
    e.preventDefault();
    if (!selected || !noteText.trim()) return;
    setMutating(true);
    try {
      await client.post(`/incidents/${selected.id}/notes`, { note: noteText.trim() });
      setNoteText('');
      toast({ title: 'Note added', message: 'Appended to immutable timeline.', variant: 'success' });
      await loadDetail(selected);
    } catch (err) {
      toast({
        title: 'Failed to add note',
        message: err.response?.data?.error || 'Could not append note.',
        variant: 'error',
      });
    } finally {
      setMutating(false);
    }
  };

  const filtered = useMemo(() => {
    if (statusFilter === 'ALL') return incidents;
    return incidents.filter((inc) => normalizeStatus(inc.status) === statusFilter);
  }, [incidents, statusFilter]);

  const tabItems = useMemo(() => {
    const counts = incidents.reduce((acc, inc) => {
      const st = normalizeStatus(inc.status);
      acc[st] = (acc[st] || 0) + 1;
      return acc;
    }, {});
    return [
      { id: 'ALL', label: 'All', count: incidents.length },
      ...['NEW', 'TRIAGED', 'INVESTIGATING', 'CONTAINMENT', 'RESOLVED', 'CLOSED'].map((st) => ({
        id: st,
        label: st,
        count: counts[st] || 0,
      })),
    ];
  }, [incidents]);

  const columns = [
    { key: 'id', label: 'ID', sortable: true, mono: true },
    {
      key: 'title',
      label: 'Incident',
      sortable: true,
      render: (row) => (
        <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
          <span style={{ fontWeight: 500 }}>{row.title || row.attackType || 'Security Incident'}</span>
          {row.isSimulation && <Badge variant="warning">Demo data</Badge>}
        </div>
      ),
    },
    {
      key: 'severity',
      label: 'Severity',
      sortable: true,
      render: (row) => <SeverityPill severity={row.severity || 'MEDIUM'} />,
    },
    {
      key: 'status',
      label: 'Lifecycle Status',
      sortable: true,
      render: (row) => <Badge variant="accent" mono>{normalizeStatus(row.status)}</Badge>,
    },
    {
      key: 'sourceIp',
      label: 'Source IP',
      sortable: true,
      mono: true,
      render: (row) => row.sourceIp || row.ip || '—',
    },
    {
      key: 'createdAt',
      label: 'Created',
      sortable: true,
      mono: true,
      render: (row) => {
        const d = row.createdAt || row.timestamp ? new Date(row.createdAt || row.timestamp) : null;
        return d && !Number.isNaN(d.getTime()) ? d.toLocaleString() : '—';
      },
    },
  ];

  const currentStatus = selected ? normalizeStatus(selected.status) : 'NEW';
  const currentStepIdx = LIFECYCLE_STEPS.indexOf(currentStatus);
  const nextTransitions = ALLOWED_TRANSITIONS[currentStatus] || [];
  const isHashVerified = Boolean(verification?.valid ?? verification?.verified ?? verification?.intact);

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--cs-space-4)' }}>
      <PageHeader
        breadcrumb="Investigate / Incidents & SOC"
        title="Incident Response Queue"
        subtitle="NIST SP 800-61 lifecycle tracking with SHA-256 hash-chained evidence timelines."
        actions={
          <Button variant="secondary" size="sm" onClick={loadIncidents} loading={loading}>
            Refresh
          </Button>
        }
      />

      {error ? (
        <EmptyState
          title="Could not load incidents"
          description={error}
          action={<Button variant="primary" onClick={loadIncidents}>Retry</Button>}
        />
      ) : (
        <>
          <Tabs items={tabItems} activeId={statusFilter} onChange={setStatusFilter} />
          <DataTable
            columns={columns}
            data={filtered}
            loading={loading}
            onRowClick={loadDetail}
            emptyTitle="No incidents in this state"
            emptyDescription="Incidents created from detections or manual triage will appear here."
          />
        </>
      )}

      <Drawer
        open={Boolean(selected)}
        onClose={() => setSelected(null)}
        title={selected ? `${selected.id} · ${selected.title || selected.attackType || 'Incident'}` : 'Incident'}
        size="lg"
        footer={<Button variant="secondary" onClick={() => setSelected(null)}>Close</Button>}
      >
        {selected && (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--cs-space-4)' }}>
            {/* Badges & Hash Chain Verification */}
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 8 }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                <SeverityPill severity={selected.severity || 'MEDIUM'} />
                <Badge variant="accent" mono>{currentStatus}</Badge>
                {selected.isSimulation && <Badge variant="warning">Demo data</Badge>}
              </div>

              {detailLoading ? (
                <Skeleton width={150} height={24} />
              ) : verification ? (
                <Badge variant={isHashVerified ? 'success' : 'danger'} dot mono>
                  {isHashVerified ? 'Hash chain verified' : 'Hash chain mismatch'}
                </Badge>
              ) : (
                <Badge variant="neutral">Verification unavailable</Badge>
              )}
            </div>

            {/* NIST Status Stepper */}
            <Card>
              <CardBody compact style={{ display: 'flex', flexDirection: 'column', gap: 'var(--cs-space-3)' }}>
                <div style={{ fontSize: '0.75rem', fontWeight: 600, color: 'var(--cs-text-secondary)', textTransform: 'uppercase' }}>
                  NIST Lifecycle Stepper
                </div>
                <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }}>
                  {LIFECYCLE_STEPS.map((step, idx) => {
                    const isCurrent = step === currentStatus;
                    const isPast = currentStepIdx >= 0 && idx < currentStepIdx;
                    return (
                      <Badge
                        key={step}
                        mono
                        variant={isCurrent ? 'accent' : isPast ? 'success' : 'neutral'}
                        dot={isCurrent}
                      >
                        {idx + 1}. {step}
                      </Badge>
                    );
                  })}
                </div>
                {nextTransitions.length > 0 && (
                  <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap', paddingTop: 4 }}>
                    <span style={{ fontSize: '0.75rem', color: 'var(--cs-text-muted)' }}>Transition to:</span>
                    {nextTransitions.map((next) => (
                      <Button
                        key={next}
                        size="sm"
                        variant={next === 'CLOSED' ? 'secondary' : 'primary'}
                        disabled={mutating}
                        onClick={() => handleTransition(next)}
                      >
                        {next}
                      </Button>
                    ))}
                  </div>
                )}
              </CardBody>
            </Card>

            {/* Add Note */}
            <form onSubmit={handleAddNote} style={{ display: 'flex', gap: 'var(--cs-space-2)' }}>
              <input
                type="text"
                className="cs-input"
                value={noteText}
                onChange={(e) => setNoteText(e.target.value)}
                placeholder="Append investigative note to hash-chained timeline…"
                style={{ flex: 1 }}
              />
              <Button type="submit" variant="secondary" disabled={mutating || !noteText.trim()}>
                Add Note
              </Button>
            </form>

            {/* Timeline */}
            <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--cs-space-2)' }}>
              <div style={{ fontSize: '0.75rem', fontWeight: 600, color: 'var(--cs-text-secondary)', textTransform: 'uppercase' }}>
                Immutable Evidence Timeline ({timeline.length})
              </div>
              {detailLoading ? (
                <Skeleton height={120} />
              ) : timeline.length === 0 ? (
                <EmptyState
                  title="No timeline events yet"
                  description="State changes and analyst notes will be hash-chained here."
                />
              ) : (
                timeline.map((evt, idx) => (
                  <div
                    key={evt.id || idx}
                    style={{
                      padding: 12,
                      borderRadius: 'var(--cs-radius-md)',
                      background: 'var(--cs-bg-elevated)',
                      border: '1px solid var(--cs-border-subtle)',
                      display: 'flex',
                      flexDirection: 'column',
                      gap: 4,
                    }}
                  >
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                      <Badge variant="neutral" mono>{evt.eventType || evt.action || 'EVENT'}</Badge>
                      <span className="cs-mono" style={{ fontSize: '0.72rem', color: 'var(--cs-text-muted)' }}>
                        {evt.timestamp ? new Date(evt.timestamp).toLocaleString() : '—'}
                      </span>
                    </div>
                    <div style={{ fontSize: '0.875rem', color: 'var(--cs-text-primary)' }}>
                      {evt.summary || evt.note || evt.details || 'Event recorded'}
                    </div>
                    {evt.hash && (
                      <div className="cs-mono" style={{ fontSize: '0.7rem', color: 'var(--cs-text-muted)', wordBreak: 'break-all' }}>
                        sha256:{String(evt.hash).slice(0, 24)}…
                      </div>
                    )}
                  </div>
                ))
              )}
            </div>
          </div>
        )}
      </Drawer>
    </div>
  );
}
