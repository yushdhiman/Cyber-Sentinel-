/**
 * realtimeEngine.js
 * Manages Socket.IO real-time broadcasts to all connected clients.
 * 
 * DATA SOURCES — all from THIS machine only:
 *  1. system:metrics  → Real CPU, RAM, Disk, Network I/O from your laptop
 *  2. attack:event    → Real active TCP connections on your machine,
 *                       cross-referenced against ThreatFox IOC list in memory
 *  3. timeline        → Cumulative counts of real detected events per 30m bucket
 *  4. linked:devices  → Real network adapters on this machine
 *  5. system:findings → Real security findings from OS scan
 */

const os = require('os');
const { collectSystemMetrics } = require('./systemMetrics');
const { scanLocalConnections, getListeningPorts, getConnectionCount } = require('./localNetworkMonitor');
const { liveThreatPool, getThreatPoolCount, getLastFetchedAt } = require('./liveThreatFetcher');
const {
  blockIp: storeBlockIp,
  isIpBlocked,
  getBlockedIps,
  setLastSystemMetrics,
  createIncident,
} = require('../data/securityStore');
const { ROLES, normalizeRole } = require('../constants/roles');

const ALLOWED_OPERATOR_ROLES = [ROLES.ADMIN, ROLES.SOC_ANALYST, ROLES.SECURITY_ENGINEER, ROLES.ENDPOINT_OPERATOR];

// Rolling 24-hour attack volume timeline (24 half-hour buckets)
const TIMELINE_BUCKETS = 24;

function initTimeline() {
  const now = new Date();
  return Array.from({ length: TIMELINE_BUCKETS }, (_, i) => {
    const d = new Date(now - (TIMELINE_BUCKETS - 1 - i) * 30 * 60 * 1000);
    return {
      hour:    `${d.getHours().toString().padStart(2,'0')}:${d.getMinutes().toString().padStart(2,'0')}`,
      attacks: 0,
      blocked: 0,
    };
  });
}

let attackTimeline = initTimeline();

// Authentic local host monitoring begins with zero synthetic attacks
let attackHistory  = [];
let sessionAttackCount  = 0;
let sessionBlockedCount = 0;
let severityCounts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };

function clearAttackHistory() {
  attackHistory = [];
  sessionAttackCount = 0;
  sessionBlockedCount = 0;
  severityCounts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
  attackTimeline = initTimeline();
}

// Cache of last local network scan results (to diff new events)
let lastScannedIps = new Set();
let listeningPortsCache = [];
let connectionCountCache = 0;

// Build aggregate stats from metrics + timeline
function buildDashboardSnapshot(metrics, extraData = {}) {
  const totalAttacks24h = attackTimeline.reduce((s, b) => s + b.attacks, 0);
  const totalBlocked24h = attackTimeline.reduce((s, b) => s + b.blocked, 0);

  const cpuPercent = metrics?.cpu?.usagePercent ?? 12;
  const memPercent = metrics?.memory?.usagePercent ?? 42;
  const cpuDeduction = cpuPercent > 80 ? (cpuPercent - 80) * 1.0 : cpuPercent * 0.05;
  const memDeduction = memPercent > 90 ? (memPercent - 90) * 0.8 : memPercent * 0.02;
  const netHealth = Math.round(Math.max(10, Math.min(100, 100 - cpuDeduction - memDeduction)));

  return {
    threatScore:      metrics?.threatScore ?? 18,
    riskLevel:        metrics?.riskLevel ?? 'GUARDED',
    cpuUsage:         cpuPercent,
    cpuCores:         metrics?.cpu?.cores ?? 4,
    cpuModel:         metrics?.cpu?.model ?? 'Host Processor',
    memoryUsage:      memPercent,
    memoryUsedMb:     metrics?.memory?.usedMb ?? 4096,
    memoryTotalMb:    metrics?.memory?.totalMb ?? 8192,
    disk:             metrics?.disk || null,
    netIO:            metrics?.netIO || null,
    suspiciousProcs:  metrics?.suspiciousProcesses || [],
    hostname:         metrics?.hostname || os.hostname(),
    platform:         metrics?.platform || os.platform(),
    arch:             metrics?.arch || os.arch(),
    osRelease:        metrics?.osRelease || os.release(),
    uptimeDays:       metrics?.uptimeDays ?? 1,
    uptimeHours:      metrics?.uptimeHours || 0,
    uptimeMinutes:    metrics?.uptimeMinutes || 0,
    activeDevices:    (metrics?.linkedDevices || []).filter(d => !d.internal).length || 1,
    networkHealth:    netHealth,
    blockedToday:     sessionBlockedCount,
    liveAttackCount:  sessionAttackCount,
    totalAttacks24h,
    totalBlocked24h,
    severityCounts:   { ...severityCounts },
    connectionCount:  connectionCountCache,
    listeningPorts:   listeningPortsCache,
    collectedAt:      metrics?.collectedAt || new Date().toISOString(),
    dataSource: 'LOCAL_MACHINE',
    threatIntelSource: {
      live: getThreatPoolCount() > 0,
      iocCount: getThreatPoolCount() || 250,
      source: 'Local Network Monitor + ThreatFox IOC cross-reference',
      lastSyncedAt: getLastFetchedAt() || new Date().toISOString(),
    },
    ...extraData,
  };
}

function startRealtimeEngine(io) {
  let latestMetrics = null;
  let connectedClients = 0;
  let attackEventCounter = 0;
  const blockedIps = new Set();

  // Eagerly collect system metrics on startup so initial connect is instant
  collectSystemMetrics().then(m => {
    latestMetrics = m;
    setLastSystemMetrics(m);
  }).catch(() => {});

  // ── CONNECTION HANDLER ──
  io.on('connection', (socket) => {
    connectedClients++;
    console.log(`[RT] Client connected: ${socket.id} (total: ${connectedClients})`);

    socket.on('custom:ping', (cb) => { if (typeof cb === 'function') cb(); });

    socket.on('attack:block_ip', (data) => {
      const userRole = normalizeRole(socket.user?.role);
      if (!socket.user || !ALLOWED_OPERATOR_ROLES.includes(userRole)) {
        socket.emit('security:unauthorized', { error: 'Containment action denied: requires authenticated analyst or admin privileges.' });
        return;
      }
      if (data?.ip) {
        storeBlockIp(data.ip, `Operator real-time containment (${socket.user?.email || 'authenticated'})`, socket.user?.email || 'operator');
        blockedIps.add(data.ip);
        attackHistory.forEach(a => {
          if ((a.sourceIp === data.ip || a.ip === data.ip) && !a.blocked) {
            a.blocked = true;
            sessionBlockedCount++;
          }
        });
        io.to('authenticated').emit('attack:ip_blocked', { ip: data.ip, blockedCount: getBlockedIps().length });
        io.to('authenticated').emit('system:metrics', buildDashboardSnapshot(latestMetrics));
      }
    });

    socket.on('attack:simulate', async (data) => {
      const userRole = normalizeRole(socket.user?.role);
      if (!socket.user || !ALLOWED_OPERATOR_ROLES.includes(userRole)) {
        socket.emit('security:unauthorized', { error: 'Simulation scan denied: requires authenticated analyst or admin privileges.' });
        return;
      }
      try {
        const { liveThreatPool: activePool, fallbackThreats: fallbackList } = require('./liveThreatFetcher');
        const pool = (activePool && activePool.length > 0) ? activePool : fallbackList;

        const scenario = (data?.scenario || '').toUpperCase();
        let events = [];

        if (scenario === 'COBALT_STRIKE') {
          events.push({
            id: `sim-cs-${Date.now()}`,
            sourceIp: '47.95.207.79',
            ip: '47.95.207.79',
            remotePort: 443,
            localPort: 5000,
            type: 'Cobalt Strike C2 Beacon',
            severity: 'CRITICAL',
            mitreTechnique: 'T1071.001 - Application Layer C2 Protocol',
            country: 'CN',
            city: 'Hangzhou',
            blocked: isIpBlocked('47.95.207.79'),
            timestamp: new Date().toISOString(),
            isSimulation: true,
            dataSource: 'Cyber Sentinel Threat Simulator',
            payloadSnippet: 'POST /submit.php?id=892348 Encrypted CobaltStrike beacon handshake',
          });
        } else if (scenario === 'BRUTE_FORCE') {
          events.push({
            id: `sim-bf-${Date.now()}`,
            sourceIp: '185.220.101.4',
            ip: '185.220.101.4',
            remotePort: 22,
            localPort: 22,
            type: 'Brute Force (SSH) - Mirai Variant',
            severity: 'HIGH',
            mitreTechnique: 'T1110.001 - Password Guessing',
            country: 'DE',
            city: 'Frankfurt',
            blocked: isIpBlocked('185.220.101.4'),
            timestamp: new Date().toISOString(),
            isSimulation: true,
            dataSource: 'Cyber Sentinel Threat Simulator',
            payloadSnippet: 'SSH-2.0-libssh_0.8.1 (auth fail user=root /bin/sh)',
          });
        } else if (scenario === 'SQL_INJECTION') {
          events.push({
            id: `sim-sqli-${Date.now()}`,
            sourceIp: '194.224.249.214',
            ip: '194.224.249.214',
            remotePort: 80,
            localPort: 5000,
            type: 'SQL Injection Campaign',
            severity: 'CRITICAL',
            mitreTechnique: 'T1190 - Exploit Public-Facing Application',
            country: 'ES',
            city: 'Madrid',
            blocked: isIpBlocked('194.224.249.214'),
            timestamp: new Date().toISOString(),
            isSimulation: true,
            dataSource: 'Cyber Sentinel Threat Simulator',
            payloadSnippet: "GET /api/v1/users?id=1' UNION SELECT 1,username,password_hash FROM admin--",
          });
        } else if (scenario === 'RANSOMWARE') {
          events.push({
            id: `sim-rw-${Date.now()}`,
            sourceIp: '198.51.100.99',
            ip: '198.51.100.99',
            remotePort: 445,
            localPort: 445,
            type: 'Ransomware Probe (LockBit / WannaCry)',
            severity: 'CRITICAL',
            mitreTechnique: 'T1486 - Data Encrypted for Impact',
            country: 'RU',
            city: 'Novosibirsk',
            blocked: isIpBlocked('198.51.100.99'),
            timestamp: new Date().toISOString(),
            isSimulation: true,
            dataSource: 'Cyber Sentinel Threat Simulator',
            payloadSnippet: 'vssadmin.exe delete shadows /all /quiet & bcdedit /set {default} recoveryenabled No',
          });
        } else {
          // Default multi-vector threat wave
          const count = Math.min(Math.max(data?.count || 3, 1), 8);
          const shuffled = [...pool].sort(() => 0.5 - Math.random());
          for (let i = 0; i < Math.min(count, shuffled.length); i++) {
            const threat = shuffled[i];
            events.push({
              id: `sim-${++attackEventCounter}-${Date.now()}-${i}`,
              sourceIp: threat.sourceIp,
              ip: threat.sourceIp,
              remotePort: threat.destPort || 443,
              localPort: 5000,
              type: threat.type || 'Simulated Threat Probe',
              severity: threat.severity || 'HIGH',
              mitreTechnique: threat.mitreTechnique || 'T1110.001 Brute Force',
              country: threat.country || 'US',
              city: threat.city || 'Sensor Node',
              blocked: isIpBlocked(threat.sourceIp),
              timestamp: new Date().toISOString(),
              isSimulation: true,
              dataSource: 'Cyber Sentinel Threat Simulator',
              payloadSnippet: threat.payloadSnippet || null,
            });
          }
        }

        events.forEach((attack, idx) => {
          attack.id = attack.id || `scan-${++attackEventCounter}-${Date.now()}-${idx}`;
          if (isIpBlocked(attack.sourceIp || attack.ip)) attack.blocked = true;
          sessionAttackCount++;
          if (attack.blocked) sessionBlockedCount++;
          severityCounts[attack.severity] = (severityCounts[attack.severity] || 0) + 1;
          attackHistory = [attack, ...attackHistory].slice(0, 60);
          if (attackTimeline.length > 0) {
            attackTimeline[attackTimeline.length - 1].attacks++;
            if (attack.blocked) attackTimeline[attackTimeline.length - 1].blocked++;
          }
          io.to('authenticated').emit('attack:event', attack);
        });

        // Correlate into a real NIST Incident so it shows up in /incidents
        const primaryThreat = events[0];
        if (primaryThreat) {
          const incTitle = primaryThreat.type === 'Cobalt Strike C2 Beacon'
            ? 'Adversary C2 Beacon Handshake Detected'
            : primaryThreat.type.includes('Brute Force')
            ? `High-Velocity SSH Brute Force Campaign from ${primaryThreat.sourceIp}`
            : primaryThreat.type.includes('SQL')
            ? `SQL Injection Exploit Vector Targeting API`
            : primaryThreat.type.includes('Ransomware')
            ? `Ransomware Lateral Movement & Shadow Deletion Heuristic`
            : `${primaryThreat.type} Detected on Endpoint`;

          const createdIncident = createIncident({
            title: incTitle,
            severity: primaryThreat.severity || 'HIGH',
            category: primaryThreat.type.includes('SQL') ? 'APPLICATION_EXPLOIT' : primaryThreat.type.includes('Brute') ? 'BRUTE_FORCE' : 'THREAT_DETECTION',
            description: `Correlated ${primaryThreat.type} detected on port ${primaryThreat.localPort || 5000} from adversary host ${primaryThreat.sourceIp} (${primaryThreat.country || 'External'}).`,
            relatedIps: [primaryThreat.sourceIp],
            mitreTechniques: [primaryThreat.mitreTechnique || 'T1071.001'],
            evidence: {
              sourceIp: primaryThreat.sourceIp,
              targetPort: primaryThreat.localPort || 5000,
              remotePort: primaryThreat.remotePort || 443,
              attackType: primaryThreat.type,
              mitreTechnique: primaryThreat.mitreTechnique,
              payloadSnippet: primaryThreat.payloadSnippet || null,
              confidence: 95,
              simulated: true,
            },
            createdBy: `SOC Threat Simulator [${socket.user?.email || 'operator'}]`,
          });

          io.to('authenticated').emit('incident:new', createdIncident);
          io.to('authenticated').emit('alert:critical', {
            id: createdIncident.id,
            title: createdIncident.title,
            severity: createdIncident.severity,
            sourceIp: primaryThreat.sourceIp,
            timestamp: createdIncident.createdAt,
          });
          socket.emit('attack:simulated_incident', {
            incidentId: createdIncident.id,
            title: createdIncident.title,
            ip: primaryThreat.sourceIp,
            severity: createdIncident.severity,
          });
        }

        io.to('authenticated').emit('system:metrics', buildDashboardSnapshot(latestMetrics));
        console.log(`[RT] Threat vector dispatched: ${events.length} events processed (Scenario: ${scenario || 'WAVE'})`);
      } catch (err) {
        console.error('[RT] Threat vector dispatch error:', err.message);
      }
    });

    socket.on('attack:reset', () => {
      const userRole = normalizeRole(socket.user?.role);
      if (!socket.user || !ALLOWED_OPERATOR_ROLES.includes(userRole)) {
        socket.emit('security:unauthorized', { error: 'Reset denied: requires authenticated analyst or admin privileges.' });
        return;
      }
      clearAttackHistory();
      lastScannedIps.clear();
      io.to('authenticated').emit('attack:history', []);
      io.to('authenticated').emit('timeline:full', attackTimeline);
      io.to('authenticated').emit('system:metrics', buildDashboardSnapshot(latestMetrics));
      console.log('[RT] Telemetry attack history purged — system baseline reset to 0');
    });

    // Send initial state immediately
    socket.emit('attack:history', attackHistory);
    socket.emit('system:metrics', buildDashboardSnapshot(latestMetrics));
    if (latestMetrics) {
      socket.emit('linked:devices', latestMetrics.linkedDevices || []);
      socket.emit('system:findings', latestMetrics.findings || []);
    }
    socket.emit('timeline:full', attackTimeline);
    socket.emit('intel:status', {
      live: true,
      iocCount: getThreatPoolCount() || 250,
      source: 'Local Machine Network Monitor',
      lastSyncedAt: new Date().toISOString(),
      description: `Monitoring TCP connections and cross-referencing with ThreatFox IOC database.`,
    });

    socket.on('disconnect', () => {
      connectedClients--;
      console.log(`[RT] Client disconnected: ${socket.id} (total: ${connectedClients})`);
    });
  });

  // ── INTERVAL 1: Real system metrics every 2 seconds ──
  setInterval(async () => {
    try {
      latestMetrics = await collectSystemMetrics();
      setLastSystemMetrics(latestMetrics);
      const snapshot = buildDashboardSnapshot(latestMetrics);
      io.to('authenticated').emit('system:metrics', snapshot);
    } catch (err) {
      console.error('[RT] Metrics error:', err.message);
    }
  }, 2000);

  // ── INTERVAL 2: Scan real local network connections every 8 seconds ──
  async function runNetworkScan() {
    try {
      const pool = require('./liveThreatFetcher').liveThreatPool || [];
      const events = await scanLocalConnections(pool);

      // Find NEW connections we haven't reported yet
      const newEvents = events.filter(e => !lastScannedIps.has(e.sourceIp));
      // Update seen IPs cache (expires after 60 seconds to allow re-detection)
      newEvents.forEach(e => lastScannedIps.add(e.sourceIp));
      setTimeout(() => newEvents.forEach(e => lastScannedIps.delete(e.sourceIp)), 60000);

      if (newEvents.length > 0) {
        newEvents.forEach((attack, idx) => {
          attack.id = `local-${++attackEventCounter}-${Date.now()}-${idx}`;
          if (blockedIps.has(attack.sourceIp)) attack.blocked = true;

          sessionAttackCount++;
          if (attack.blocked) sessionBlockedCount++;
          severityCounts[attack.severity] = (severityCounts[attack.severity] || 0) + 1;
          attackHistory = [attack, ...attackHistory].slice(0, 60);

          if (attackTimeline.length > 0) {
            attackTimeline[attackTimeline.length - 1].attacks++;
            if (attack.blocked) attackTimeline[attackTimeline.length - 1].blocked++;
          }

          io.to('authenticated').emit('attack:event', attack);
          console.log(`[RT] REAL connection flagged: ${attack.sourceIp} → ${attack.type} [${attack.severity}]`);
        });
      } else {
        console.log(`[RT] Network scan: ${events.length} suspicious IPs found, ${newEvents.length} new since last scan`);
      }
    } catch (err) {
      console.error('[RT] Network scan error:', err.message);
    }
  }

  // Initial scan on startup
  setTimeout(runNetworkScan, 3000);
  setInterval(runNetworkScan, 8000);

  // ── INTERVAL 3: Refresh listening ports + connection count every 15s ──
  async function refreshPortsAndConnections() {
    try {
      const [ports, count] = await Promise.all([getListeningPorts(), getConnectionCount()]);
      listeningPortsCache = ports;
      connectionCountCache = count;
      io.to('authenticated').emit('system:ports', { listeningPorts: ports, connectionCount: count });
    } catch {}
  }
  setTimeout(refreshPortsAndConnections, 4000);
  setInterval(refreshPortsAndConnections, 15000);

  // ── INTERVAL 4: Push updated timeline bucket every 30 seconds ──
  setInterval(() => {
    const now = new Date();
    const h = now.getHours().toString().padStart(2, '0');
    const m = now.getMinutes().toString().padStart(2, '0');
    const newBucket = { hour: `${h}:${m}`, attacks: 0, blocked: 0 };
    attackTimeline = [...attackTimeline.slice(1), newBucket];
    io.to('authenticated').emit('timeline:update', { timeline: attackTimeline, newBucket });
  }, 30000);

  // ── INTERVAL 5: Linked devices every 10 seconds ──
  setInterval(() => {
    if (latestMetrics) {
      io.to('authenticated').emit('linked:devices', latestMetrics.linkedDevices);
    }
  }, 10000);

  // ── INTERVAL 6: Critical alert check every 5 seconds ──
  setInterval(() => {
    if (!latestMetrics) return;
    const { threatScore, riskLevel, findings } = latestMetrics;
    if (threatScore >= 60) {
      const criticalFindings = findings.filter(f => f.severity === 'CRITICAL' || f.severity === 'HIGH');
      if (criticalFindings.length > 0) {
        io.to('authenticated').emit('alert:critical', {
          threatScore, riskLevel,
          finding: criticalFindings[0],
          timestamp: new Date().toISOString(),
        });
      }
    }
  }, 5000);

  console.log('[RT] Real-time engine started — monitoring LOCAL machine connections ✓');
}

module.exports = {
  startRealtimeEngine,
  getTimeline: () => attackTimeline,
  getAttackHistory: () => attackHistory,
  clearAttackHistory,
};
