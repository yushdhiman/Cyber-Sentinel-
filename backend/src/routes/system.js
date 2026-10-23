/**
 * system.js — Real-time system metrics route.
 * GET /api/system/metrics  → OS-level CPU, RAM, network interfaces, threat score
 * GET /api/system/devices  → Enumerated network adapters as linked device list
 */

const express = require('express');
const { requireAuth } = require('../middleware/auth');
const { collectSystemMetrics } = require('../utils/systemMetrics');

const router = express.Router();
router.use(requireAuth);

const os = require('os');
const { getListeningPorts, getConnectionCount } = require('../utils/localNetworkMonitor');

// Cache metrics briefly to avoid hammering os.cpus() on every poll
let metricsCache = null;
let cacheTimestamp = 0;
const CACHE_TTL_MS = 2000; // 2 second cache

async function getFreshMetrics() {
  const now = Date.now();
  if (!metricsCache || now - cacheTimestamp > CACHE_TTL_MS) {
    metricsCache = await collectSystemMetrics();
    cacheTimestamp = now;
  }
  return metricsCache;
}

/**
 * GET /api/system/metrics
 * Full system snapshot: CPU, RAM, threat score, network interfaces, findings.
 */
const { setLastSystemMetrics } = require('../data/securityStore');

router.get('/metrics', async (req, res) => {
  try {
    const metrics = await getFreshMetrics();
    setLastSystemMetrics(metrics);
    res.json(metrics);
  } catch (err) {
    console.error('[system/metrics] Error collecting metrics:', err);
    res.status(500).json({ error: 'Failed to collect system metrics', detail: err.message });
  }
});

/**
 * GET /api/system/devices
 * Just the linked devices list (network adapters).
 */
router.get('/devices', async (req, res) => {
  try {
    const metrics = await getFreshMetrics();
    res.json({
      devices: metrics.linkedDevices,
      hostname: metrics.hostname,
      platform: metrics.platform,
      collectedAt: metrics.collectedAt,
    });
  } catch (err) {
    console.error('[system/devices] Error collecting devices:', err);
    res.status(500).json({ error: 'Failed to collect device list' });
  }
});

/**
 * GET /api/system/host-info
 * Comprehensive local host hardware and identity inspection.
 */
router.get('/host-info', async (req, res) => {
  try {
    const metrics = await getFreshMetrics();
    const [ports, connCount] = await Promise.all([
      getListeningPorts().catch(() => []),
      getConnectionCount().catch(() => 0),
    ]);
    const totalMem = os.totalmem();
    const freeMem = os.freemem();
    const usedMem = totalMem - freeMem;

    res.json({
      hostname: os.hostname(),
      platform: os.platform(),
      type: os.type(),
      release: os.release(),
      arch: os.arch(),
      uptimeSeconds: Math.floor(os.uptime()),
      cpuModel: os.cpus()[0]?.model?.trim() || 'Host Processor',
      cpuCores: os.cpus().length,
      totalMemoryMb: Math.round(totalMem / 1024 / 1024),
      freeMemoryMb: Math.round(freeMem / 1024 / 1024),
      usedMemoryMb: Math.round(usedMem / 1024 / 1024),
      memoryUsagePercent: Math.round((usedMem / totalMem) * 100),
      networkInterfaces: metrics.linkedDevices || [],
      listeningPorts: ports,
      activeConnectionCount: connCount,
      disk: metrics.disk,
      netIO: metrics.netIO,
      threatScore: metrics.threatScore,
      riskLevel: metrics.riskLevel,
      isLocalHost: true,
      sensorMode: 'AUTHENTIC_LOCAL_TELEMETRY',
      timestamp: new Date().toISOString(),
    });
  } catch (err) {
    console.error('[system/host-info] Error:', err);
    res.status(500).json({ error: 'Failed to inspect host telemetry', detail: err.message });
  }
});

module.exports = router;
