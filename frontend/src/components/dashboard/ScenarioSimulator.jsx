import React from 'react';
import { Badge, Button, Card, CardBody, CardHeader } from '../ui';

const SCENARIOS = [
  { id: 'ransomware', label: 'Ransomware C2 Wave', count: 5 },
  { id: 'bruteforce', label: 'SSH Brute Force Burst', count: 4 },
  { id: 'sqli', label: 'OWASP SQLi Probe', count: 3 },
];

export function ScenarioSimulator({
  connected = false,
  busy = false,
  onSimulate,
  onAuditSockets,
  onReset,
}) {
  return (
    <Card>
      <CardHeader
        title="Scenario Simulator & Host Audit"
        description="Trigger synthetic MITRE attack waves to validate detection & containment"
        actions={<Badge variant="warning">Demo data</Badge>}
      />
      <CardBody style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', gap: 'var(--cs-space-2)' }}>
        {SCENARIOS.map((sc) => (
          <Button
            key={sc.id}
            size="sm"
            variant="secondary"
            disabled={!connected || busy}
            onClick={() => onSimulate?.({ scenario: sc.id, count: sc.count })}
          >
            Simulate: {sc.label} (Demo data)
          </Button>
        ))}
        <Button
          size="sm"
          variant="primary"
          disabled={!connected || busy}
          onClick={onAuditSockets}
        >
          Audit Real Host Sockets
        </Button>
        <Button
          size="sm"
          variant="ghost"
          disabled={busy}
          onClick={onReset}
        >
          Reset Feed
        </Button>
      </CardBody>
    </Card>
  );
}

export default ScenarioSimulator;
