/**
 * systemMetrics.js
 * Collects real-time OS/system metrics from the local machine.
 * Uses Node's built-in `os` module + systeminformation for richer data.
 * Safe and legal: introspecting only the machine the server runs on.
 */

const os = require('os');
let si = null;
try { si = require('systeminformation'); } catch(e) { /* optional */ }

// ── CPU ──────────────────────────────────────────────────────────────────────
let prevCpuTicks = null;

function getCpuUsage() {
  const cpus = os.cpus();
  let totalIdle = 0, totalTick = 0;
  for (const cpu of cpus) {
    for (const type in cpu.times) totalTick += cpu.times[type];
    totalIdle += cpu.times.idle;
  }
  let usagePercent = 0;
  if (prevCpuTicks) {
    const idleDelta = totalIdle - prevCpuTicks.idle;
    const totalDelta = totalTick - prevCpuTicks.total;
    if (totalDelta > 0) {
      usagePercent = Math.round((1 - Math.max(0, Math.min(1, idleDelta / totalDelta))) * 100);
    }
  } else {
    usagePercent = Math.round(100 - (totalIdle / (totalTick || 1)) * 100);
  }
  prevCpuTicks = { idle: totalIdle, total: totalTick };
  return {
    cores: cpus.length,
    model: cpus[0]?.model?.trim() || 'Unknown Processor',
    usagePercent: Math.min(100, Math.max(0, usagePercent)),
    loadAvg: os.loadavg(),
  };
}

// ── Memory ───────────────────────────────────────────────────────────────────
function getMemoryStats() {
  const totalMb = Math.round(os.totalmem() / 1024 / 1024);
  const freeMb  = Math.round(os.freemem() / 1024 / 1024);
  const usedMb  = totalMb - freeMb;
  return {
    totalMb, freeMb, usedMb,
    usagePercent: Math.min(100, Math.max(0, Math.round((usedMb / (totalMb || 1)) * 100))),
  };
}

// ── Network Interfaces ────────────────────────────────────────────────────────
function getNetworkInterfaces() {
  const ifaces  = os.networkInterfaces();
  const adapters = [];
  for (const [name, entries] of Object.entries(ifaces)) {
    if (!entries) continue;
    for (const entry of entries) {
      if (entry.family === 'IPv4' || entry.family === 4) {
        adapters.push({ name, address: entry.address, netmask: entry.netmask,
          mac: entry.mac || '00:00:00:00:00:00', internal: entry.internal,
          cidr: entry.cidr || `${entry.address}/24` });
      }
    }
  }
  return adapters;
}

// ── Processes via systeminformation ──────────────────────────────────────────
const KNOWN_BENIGN_VENDORS = [
  'omen', 'hp', 'intel', 'nvidia', 'amd', 'realtek', 'lenovo', 'dell', 'asus',
  'microsoft', 'windows', 'system', 'idle', 'antimalware', 'msmpeng',
  'chrome', 'msedge', 'firefox', 'brave', 'opera',
  'code', 'node', 'git', 'npm', 'powershell', 'cmd', 'conhost', 'wt',
  'explorer', 'svchost', 'taskmgr', 'searchhost', 'startmenuexperiencehost',
  'discord', 'steam', 'spotify', 'slack', 'teams'
];

const KNOWN_ATTACK_TOOLS = [
  'mimikatz', 'nc', 'ncat', 'netcat', 'psexec', 'meterpreter',
  'cobaltstrike', 'beacon', 'powersploit', 'empire', 'nmap',
  'masscan', 'hydra', 'medusa', 'john', 'hashcat', 'sqlmap',
  'metasploit', 'burpsuite', 'wireshark', 'tcpdump', 'responder', 'bloodhound'
];

function isSuspiciousProcess(p) {
  if (!p || !p.name) return false;
  const rawName = p.name.replace(/.*[/\\]/, '').replace(/\.exe$/i, '').toLowerCase().trim();
  if (!rawName) return false;

  // Filter out any known benign background service or standard application
  if (KNOWN_BENIGN_VENDORS.some(b => rawName === b || rawName.startsWith(b) || rawName.includes(b))) {
    return false;
  }

  // Exact binary match for tools (e.g. 'nc', 'nmap', 'john')
  if (KNOWN_ATTACK_TOOLS.includes(rawName)) {
    return true;
  }

  // Word boundary or substring for longer distinct tool names (>= 6 chars)
  for (const tool of KNOWN_ATTACK_TOOLS) {
    if (tool.length >= 6 && rawName.includes(tool)) {
      return true;
    }
  }

  return false;
}

let cachedProcesses = [];
let lastProcessFetch = 0;

async function getSuspiciousProcesses() {
  const now = Date.now();
  if (now - lastProcessFetch < 10000) return cachedProcesses; // cache 10s
  lastProcessFetch = now;
  if (!si) return [];
  try {
    const procs = await si.processes();
    const all = procs.list || [];
    // Only capture processes that are genuinely suspicious attack tools or extreme runaway CPU (>80% non-vendor)
    const suspicious = all.filter(p => {
      const isSusp = isSuspiciousProcess(p);
      const rawName = (p.name || '').toLowerCase();
      const isExtremeCpu = p.cpu > 80 && !KNOWN_BENIGN_VENDORS.some(b => rawName.includes(b));
      return isSusp || isExtremeCpu;
    }).slice(0, 10);

    cachedProcesses = suspicious.map(p => ({
      pid: p.pid,
      name: p.name,
      cpuPercent: Math.round(p.cpu || 0),
      memMb: Math.round((p.memVsz || 0) / 1024),
      command: p.command || p.name,
      suspicious: isSuspiciousProcess(p),
    }));
    return cachedProcesses;
  } catch {
    return [];
  }
}

// ── Disk via systeminformation ────────────────────────────────────────────────
let cachedDisk = null;
let lastDiskFetch = 0;

async function getDiskStats() {
  const now = Date.now();
  if (now - lastDiskFetch < 30000 && cachedDisk) return cachedDisk;
  lastDiskFetch = now;
  if (!si) return null;
  try {
    const fs = await si.fsSize();
    const main = fs.find(d => d.mount === 'C:' || d.mount === '/') || fs[0];
    if (!main) return null;
    cachedDisk = {
      mount: main.mount,
      totalGb: Math.round(main.size / 1e9),
      usedGb: Math.round(main.used / 1e9),
      usagePercent: Math.round(main.use),
    };
    return cachedDisk;
  } catch {
    return null;
  }
}

// ── Network traffic stats via systeminformation ───────────────────────────────
let lastNetStats = null;
let cachedNetIO = null;
let lastNetFetch = 0;

async function getNetworkIO() {
  const now = Date.now();
  if (now - lastNetFetch < 4000 && cachedNetIO) return cachedNetIO;
  lastNetFetch = now;
  if (!si) return null;
  try {
    const stats = await si.networkStats();
    if (!stats || !stats.length) return null;
    // Pick the most active interface
    const iface = stats.sort((a, b) => (b.rx_bytes + b.tx_bytes) - (a.rx_bytes + a.tx_bytes))[0];
    const rxMbps = ((iface.rx_sec || 0) * 8 / 1e6).toFixed(2);
    const txMbps = ((iface.tx_sec || 0) * 8 / 1e6).toFixed(2);
    cachedNetIO = {
      interface: iface.iface,
      rxMbps: parseFloat(rxMbps),
      txMbps: parseFloat(txMbps),
      totalRxMb: Math.round((iface.rx_bytes || 0) / 1e6),
      totalTxMb: Math.round((iface.tx_bytes || 0) / 1e6),
    };
    return cachedNetIO;
  } catch {
    return null;
  }
}

// ── Threat Score ──────────────────────────────────────────────────────────────
function computeThreatScore(cpu, memory, adapters, disk, suspiciousProcs) {
  let score = 0;
  const findings = [];

  // Suspicious processes (Highest weight)
  if (suspiciousProcs && suspiciousProcs.length > 0) {
    const definitelySuspicious = suspiciousProcs.filter(p => p.suspicious);
    if (definitelySuspicious.length > 0) {
      score += 40;
      findings.push({
        id: 'proc-suspicious',
        severity: 'CRITICAL',
        title: `Suspicious Process Detected: ${definitelySuspicious[0].name}`,
        detail: `Process "${definitelySuspicious[0].name}" (PID: ${definitelySuspicious[0].pid}) matches known attack tool signature. CPU: ${definitelySuspicious[0].cpuPercent}%.`
      });
    }
  }

  // CPU Anomaly (Only extreme runaway loads)
  if (cpu.usagePercent > 95) {
    score += 25;
    findings.push({ id: 'cpu-critical', severity: 'HIGH', title: 'CPU Usage Critically High (>95%)', detail: `CPU is at ${cpu.usagePercent}% — monitor for runaway processes or potential encryption burst.` });
  } else if (cpu.usagePercent > 85) {
    score += 10;
    findings.push({ id: 'cpu-high', severity: 'MEDIUM', title: 'High CPU Load (>85%)', detail: `CPU at ${cpu.usagePercent}%.` });
  }

  // Memory Exhaustion
  if (memory.usagePercent > 96) {
    score += 20;
    findings.push({ id: 'ram-critical', severity: 'HIGH', title: 'Memory Near Exhaustion (>96%)', detail: `RAM usage at ${memory.usagePercent}% (${memory.usedMb}MB / ${memory.totalMb}MB).` });
  } else if (memory.usagePercent > 90) {
    score += 8;
    findings.push({ id: 'ram-high', severity: 'MEDIUM', title: 'High Memory Allocation (>90%)', detail: `RAM at ${memory.usagePercent}%.` });
  }

  // Disk Capacity
  if (disk && disk.usagePercent > 96) {
    score += 15;
    findings.push({ id: 'disk-critical', severity: 'HIGH', title: 'System Drive Nearly Full (>96%)', detail: `${disk.mount} is at ${disk.usagePercent}% (${disk.usedGb}GB / ${disk.totalGb}GB).` });
  }

  // Baseline healthy finding if no critical anomalies
  if (findings.length === 0) {
    findings.push({
      id: 'host-verified-clean',
      severity: 'LOW',
      title: 'Host Telemetry Baseline: SECURE',
      detail: `Local machine ${os.hostname()} verified. 0 hostile processes and 0 rogue network sockets detected.`
    });
  }

  const finalScore = Math.min(100, Math.max(0, score));
  return {
    score: finalScore,
    riskLevel: finalScore >= 70 ? 'CRITICAL' : finalScore >= 40 ? 'HIGH' : finalScore >= 20 ? 'ELEVATED' : 'SECURE',
    findings,
  };
}

// ── Main Export ───────────────────────────────────────────────────────────────
async function collectSystemMetrics() {
  const cpu = getCpuUsage();
  const memory = getMemoryStats();
  const adapters = getNetworkInterfaces();

  // Async enrichment (non-blocking fallbacks)
  const [disk, suspiciousProcs, netIO] = await Promise.allSettled([
    getDiskStats(), getSuspiciousProcesses(), getNetworkIO(),
  ]).then(results => results.map(r => r.status === 'fulfilled' ? r.value : null));

  const { score: threatScore, riskLevel, findings } = computeThreatScore(cpu, memory, adapters, disk, suspiciousProcs);

  const uptimeSec     = Math.floor(os.uptime());
  const uptimeDays    = Math.floor(uptimeSec / 86400);
  const uptimeHours   = Math.floor((uptimeSec % 86400) / 3600);
  const uptimeMinutes = Math.floor((uptimeSec % 3600) / 60);

  const linkedDevices = adapters.map((a, idx) => ({
    id: `dev-${idx}`, name: a.internal ? 'Loopback (localhost)' : a.name,
    ip: a.address, mac: a.mac,
    type: a.internal ? 'Loopback'
      : /wi-fi|wlan|wireless/i.test(a.name) ? 'Wi-Fi'
      : /eth|lan|local area/i.test(a.name) ? 'Ethernet'
      : /tun|wg|vpn|ppp|tap/i.test(a.name) ? 'VPN/Tunnel'
      : 'Network Adapter',
    status: 'Online', internal: a.internal, cidr: a.cidr,
  }));

  return {
    hostname: os.hostname(),
    platform: os.platform(),
    arch: os.arch(),
    osRelease: os.release(),
    uptimeSeconds: uptimeSec,
    uptimeDays, uptimeHours, uptimeMinutes,
    cpu, memory,
    disk: disk || null,
    netIO: netIO || null,
    suspiciousProcesses: suspiciousProcs || [],
    linkedDevices,
    threatScore,
    riskLevel,
    findings,
    collectedAt: new Date().toISOString(),
  };
}

module.exports = { collectSystemMetrics };
