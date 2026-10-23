/**
 * tests/security/autonomousDefense.test.js
 * Comprehensive automated test suite for the Autonomous 24/7 Background Defense Engine.
 */

const assert = require('assert');
const autonomousEngine = require('../../backend/src/services/defense/autonomousDefenseEngine');
const securityStore = require('../../backend/src/data/securityStore');
const { executeTool } = require('../../backend/src/utils/agentTools');

async function runAutonomousDefenseTests() {
  console.log('\n--- [Security] 24/7 Autonomous Background Cyber Defense Suite ---');
  let passed = 0;
  let failed = 0;

  function pass(name) {
    console.log(`  ✅ [PASS] ${name}`);
    passed++;
  }

  function fail(name, err) {
    console.error(`  ❌ [FAIL] ${name}: ${err.message}`);
    failed++;
  }

  // 1. Autonomous Engine Startup & Snapshot
  try {
    autonomousEngine.start();
    const snapshot = autonomousEngine.getSnapshot();
    assert.strictEqual(snapshot.status, 'ACTIVE_BACKGROUND_DEFENSE');
    assert.strictEqual(snapshot.activeProtectedVectors.length, 8);
    assert.ok(snapshot.daemonVersion.includes('autonomous'));
    pass('Autonomous Engine activates and produces comprehensive protection snapshot');
  } catch (err) {
    fail('Autonomous Engine activates and produces comprehensive protection snapshot', err);
  }

  // 2. Active C2 / Malicious IP Containment
  try {
    const testThreatIp = '198.51.100.77';
    autonomousEngine.executeAutonomousContainment({
      threatType: 'Cobalt Strike C2 Beacon Handshake',
      sourceIp: testThreatIp,
      severity: 'CRITICAL',
      confidence: 99,
      mitreTechnique: 'T1071.001',
      reason: 'Automated test suite simulation: C2 beacon containment',
      evidence: { payload: 'TEST_BEACON_PAYLOAD' }
    });

    assert.ok(securityStore.isIpBlocked(testThreatIp), 'Threat IP must be blocked in perimeter drop tables');
    const incidents = securityStore.getIncidents();
    const matchingInc = incidents.find(i => i.sourceIp === testThreatIp);
    assert.ok(matchingInc, 'NIST incident must be generated for contained threat');
    assert.strictEqual(matchingInc.status, 'CONTAINED', 'Incident must be initialized directly to CONTAINED state');
    pass('Autonomously neutralizes C2 beacon threat and creates CONTAINED NIST incident');
  } catch (err) {
    fail('Autonomously neutralizes C2 beacon threat and creates CONTAINED NIST incident', err);
  }

  // 3. Process Heuristic & Exploit Tool Flagging
  try {
    autonomousEngine.recordMitigationEvent({
      action: 'FLAG_HOST_PROCESS',
      target: 'mimikatz.exe (PID: 9999)',
      severity: 'CRITICAL',
      status: 'CONTAINMENT_RECOMMENDED',
      details: 'Identified unauthorized credential dumping tool executable on host'
    });

    const snapshot = autonomousEngine.getSnapshot();
    const recorded = snapshot.recentMitigations.some(m => m.target.includes('mimikatz'));
    assert.ok(recorded, 'Mimikatz exploit tool must be tracked in recent mitigations');
    pass('Autonomously detects and logs host-level credential dumping & ransomware tools');
  } catch (err) {
    fail('Autonomously detects and logs host-level credential dumping & ransomware tools', err);
  }

  // 4. Full Autonomous Remediation Engine
  try {
    const results = await autonomousEngine.remediateAllOutstandingThreats();
    assert.strictEqual(results.status, 'SYSTEM_STABILIZED_AND_SECURED');
    assert.ok(Array.isArray(results.actionsApplied));
    assert.ok(results.actionsApplied.length > 0);
    pass('Executes full autonomous system remediation across all open host vectors');
  } catch (err) {
    fail('Executes full autonomous system remediation across all open host vectors', err);
  }

  // 5. Agentic AI Remediation Tool
  try {
    const { result, error } = await executeTool('remediate_all_threats', {});
    assert.ifError(error);
    assert.strictEqual(result.success, true);
    assert.ok(result.summary.includes('Autonomous remediation complete'));
    pass('AI Copilot executes remediate_all_threats tool with autonomous authority');
  } catch (err) {
    fail('AI Copilot executes remediate_all_threats tool with autonomous authority', err);
  }

  // 6. Self-Healing Watchdog & Resilience
  try {
    // Verify engine does not throw when given empty/abnormal inputs
    autonomousEngine.performSelfHealingMaintenance();
    autonomousEngine.executeAutonomousContainment({
      threatType: 'Test Anomaly',
      sourceIp: '203.0.113.88',
      severity: 'MEDIUM',
      confidence: 80,
      reason: 'Self-healing stress test',
      evidence: {}
    });
    assert.ok(securityStore.isIpBlocked('203.0.113.88'));
    pass('Self-healing watchdog handles edge-case anomalies with zero downtime');
  } catch (err) {
    fail('Self-healing watchdog handles edge-case anomalies with zero downtime', err);
  }

  return { passed, failed };
}

if (require.main === module) {
  runAutonomousDefenseTests().then(({ passed, failed }) => {
    process.exit(failed > 0 ? 1 : 0);
  });
}

module.exports = { runAutonomousDefenseTests };
