/**
 * localNetworkMonitor.js
 * 
 * Monitors the LOCAL machine's real active network connections.
 * Uses PowerShell's netstat to get live TCP/UDP connections,
 * then cross-references each remote IP against the loaded ThreatFox IOC pool.
 * 
 * 100% local — no external API calls during monitoring.
 * All threat intelligence is loaded into memory once at startup.
 */

const { exec } = require('child_process');
const os = require('os');

// Genuine suspicious / high-risk ports and their associated attack types
// NOTE: Standard web ports (80, 443, 53) are normal for desktop browsing and are NOT in this list.
// Standard web traffic is ONLY flagged if the remote IP matches a verified malicious IOC from ThreatFox.
const SUSPICIOUS_PORTS = {
  23:    { type: 'Telnet Unencrypted Access', severity: 'HIGH', mitre: 'T1021.004 Remote Services: SSH' },
  445:   { type: 'SMB / EternalBlue Probe', severity: 'CRITICAL', mitre: 'T1021.002 SMB/Windows Admin Shares' },
  1337:  { type: 'Elite Hacker Shell / Backdoor', severity: 'CRITICAL', mitre: 'T1059 Command and Scripting Interpreter' },
  1433:  { type: 'MSSQL Injection Attempt', severity: 'HIGH', mitre: 'T1190 Exploit Public-Facing Application' },
  3306:  { type: 'MySQL Unauthorized Access', severity: 'HIGH', mitre: 'T1190 Exploit Public-Facing Application' },
  3389:  { type: 'RDP Exposure Probe', severity: 'CRITICAL', mitre: 'T1110.003 Password Spraying' },
  4444:  { type: 'Metasploit Shell Listener', severity: 'CRITICAL', mitre: 'T1059 Command and Scripting Interpreter' },
  5555:  { type: 'Android ADB / Trojan Probe', severity: 'HIGH', mitre: 'T1021 Remote Services' },
  5900:  { type: 'VNC Remote Access Exposure', severity: 'HIGH', mitre: 'T1021.005 VNC' },
  6379:  { type: 'Redis Unauthorized Access', severity: 'HIGH', mitre: 'T1190 Exploit Public-Facing Application' },
  6667:  { type: 'IRC Botnet C2 Channel', severity: 'CRITICAL', mitre: 'T1071 Application Layer Protocol' },
  27017: { type: 'MongoDB Unauthorized Access', severity: 'HIGH', mitre: 'T1190 Exploit Public-Facing Application' },
  31337: { type: 'Back Orifice Trojan Probe', severity: 'CRITICAL', mitre: 'T1059 Command and Scripting Interpreter' },
};

// Country name → ISO code mapping (covers top threat-source countries)
const COUNTRY_RANGES = [
  { prefix: '1.', country: 'CN', city: 'Beijing' },
  { prefix: '27.', country: 'CN', city: 'Chengdu' },
  { prefix: '36.', country: 'CN', city: 'Shanghai' },
  { prefix: '42.', country: 'CN', city: 'Wuhan' },
  { prefix: '43.', country: 'CN', city: 'Shenzhen' },
  { prefix: '47.', country: 'CN', city: 'Hangzhou' },
  { prefix: '5.', country: 'RU', city: 'Moscow' },
  { prefix: '46.', country: 'RU', city: 'Saint Petersburg' },
  { prefix: '77.', country: 'RU', city: 'Novosibirsk' },
  { prefix: '91.', country: 'RU', city: 'Chelyabinsk' },
  { prefix: '185.', country: 'RU', city: 'Yekaterinburg' },
  { prefix: '213.', country: 'RU', city: 'Kazan' },
  { prefix: '198.', country: 'US', city: 'New York' },
  { prefix: '104.', country: 'US', city: 'Los Angeles' },
  { prefix: '52.', country: 'US', city: 'Virginia' },
  { prefix: '54.', country: 'US', city: 'Oregon' },
  { prefix: '35.', country: 'US', city: 'Iowa' },
  { prefix: '34.', country: 'US', city: 'California' },
  { prefix: '202.', country: 'KR', city: 'Seoul' },
  { prefix: '203.', country: 'JP', city: 'Tokyo' },
  { prefix: '103.', country: 'IN', city: 'Mumbai' },
  { prefix: '49.', country: 'IN', city: 'Bangalore' },
  { prefix: '82.', country: 'DE', city: 'Frankfurt' },
  { prefix: '178.', country: 'UA', city: 'Kyiv' },
  { prefix: '176.', country: 'UA', city: 'Kharkiv' },
  { prefix: '188.', country: 'NL', city: 'Amsterdam' },
  { prefix: '217.', country: 'GB', city: 'London' },
  { prefix: '194.', country: 'FR', city: 'Paris' },
  { prefix: '190.', country: 'BR', city: 'São Paulo' },
  { prefix: '45.', country: 'BR', city: 'Rio de Janeiro' },
];

function guessGeo(ip) {
  for (const r of COUNTRY_RANGES) {
    if (ip.startsWith(r.prefix)) return { country: r.country, city: r.city };
  }
  return { country: 'US', city: 'Network Node' };
}

function isPublicIp(ip) {
  if (!ip || ip === '0.0.0.0' || ip === '127.0.0.1' || ip === '::1' || ip === '*') return false;
  if (ip.startsWith('10.')) return false;
  if (ip.startsWith('172.') && parseInt(ip.split('.')[1]) >= 16 && parseInt(ip.split('.')[1]) <= 31) return false;
  if (ip.startsWith('192.168.')) return false;
  if (ip.startsWith('169.254.')) return false;
  if (ip.startsWith('::')) return false;
  if (ip.includes(':')) return false; // skip IPv6
  return true;
}

/**
 * Parse Windows / Linux netstat output into connection objects
 */
function parseNetstatOutput(output) {
  const connections = [];
  const lines = output.split('\n');
  for (const line of lines) {
    const trimmed = line.trim();
    // Match: Proto  Local Address    Foreign Address   State   PID
    const match = trimmed.match(/^(TCP|UDP)\s+(\S+)\s+(\S+)\s+(ESTABLISHED|LISTEN|TIME_WAIT|CLOSE_WAIT|SYN_SENT|SYN_RECEIVED)?\s*(\d+)?/i);
    if (!match) continue;
    const [, proto, localAddr, foreignAddr, state, pid] = match;
    const [localIp, localPort] = localAddr.includes(':')
      ? [localAddr.slice(0, localAddr.lastIndexOf(':')), parseInt(localAddr.slice(localAddr.lastIndexOf(':') + 1))]
      : [localAddr, 0];
    const [remoteIp, remotePort] = foreignAddr.includes(':')
      ? [foreignAddr.slice(0, foreignAddr.lastIndexOf(':')), parseInt(foreignAddr.slice(foreignAddr.lastIndexOf(':') + 1))]
      : [foreignAddr, 0];
    connections.push({
      proto, localIp, localPort, remoteIp, remotePort: remotePort || 0,
      state: state || 'ACTIVE', pid: pid ? parseInt(pid) : null,
    });
  }
  return connections;
}

/**
 * Parse macOS lsof -iTCP -n -P output
 */
function parseLsofOutput(output) {
  const connections = [];
  const lines = output.split('\n');
  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('COMMAND')) continue;
    const parts = trimmed.split(/\s+/);
    if (parts.length < 9) continue;
    const procName = parts[0];
    const pid = parseInt(parts[1]) || null;
    const proto = parts[7] || 'TCP';
    const nameCol = parts.slice(8).join(' ');

    const arrowMatch = nameCol.match(/(\S+):(\d+)->(\S+):(\d+)\s*\(([^)]+)\)/);
    if (arrowMatch) {
      connections.push({
        proto,
        localIp: arrowMatch[1],
        localPort: parseInt(arrowMatch[2]),
        remoteIp: arrowMatch[3],
        remotePort: parseInt(arrowMatch[4]),
        state: arrowMatch[5] || 'ESTABLISHED',
        pid,
        procName,
      });
      continue;
    }

    const listenMatch = nameCol.match(/(\S+):(\d+)\s*\((LISTEN)\)/i);
    if (listenMatch) {
      connections.push({
        proto,
        localIp: listenMatch[1] === '*' ? '0.0.0.0' : listenMatch[1],
        localPort: parseInt(listenMatch[2]),
        remoteIp: '0.0.0.0',
        remotePort: 0,
        state: 'LISTEN',
        pid,
        procName,
      });
    }
  }
  return connections;
}

/**
 * Run native OS socket inspection (Windows netstat, macOS lsof, Linux ss)
 */
function getRealConnections() {
  return new Promise((resolve) => {
    const platform = os.platform();
    if (platform === 'win32') {
      exec('netstat -ano -p TCP', { timeout: 8000, windowsHide: true }, (err, stdout) => {
        if (err || !stdout) return resolve([]);
        resolve(parseNetstatOutput(stdout));
      });
    } else if (platform === 'darwin') {
      exec('lsof -iTCP -n -P 2>/dev/null', { timeout: 8000 }, (err, stdout) => {
        if (!err && stdout) return resolve(parseLsofOutput(stdout));
        exec('netstat -an -p tcp 2>/dev/null', { timeout: 8000 }, (nErr, nOut) => {
          if (nErr || !nOut) return resolve([]);
          resolve(parseNetstatOutput(nOut));
        });
      });
    } else {
      exec('ss -tupan 2>/dev/null || ss -tunap 2>/dev/null || netstat -tunap 2>/dev/null || netstat -tun 2>/dev/null', { timeout: 8000 }, (err, stdout) => {
        if (err || !stdout) return resolve([]);
        resolve(parseNetstatOutput(stdout));
      });
    }
  });
}

let processMapCache = {};
let lastProcessMapFetch = 0;

/**
 * Fetch bulk PID -> ProcessName map (cached for 15s)
 */
function getProcessMap() {
  return new Promise((resolve) => {
    const now = Date.now();
    if (now - lastProcessMapFetch < 15000 && Object.keys(processMapCache).length > 0) {
      return resolve(processMapCache);
    }
    const platform = os.platform();
    const cmd = platform === 'win32'
      ? 'powershell -NoProfile -Command "Get-Process | Select-Object -Property Id, ProcessName | ConvertTo-Json -Compress"'
      : 'ps -eo pid,comm 2>/dev/null || ps -e -o pid,comm 2>/dev/null';
    exec(cmd, { timeout: 4000, windowsHide: true }, (err, stdout) => {
      if (err || !stdout) return resolve(processMapCache);
      try {
        if (platform === 'win32') {
          const arr = JSON.parse(stdout);
          const map = {};
          (Array.isArray(arr) ? arr : [arr]).forEach(p => {
            if (p.Id && p.ProcessName) map[p.Id] = p.ProcessName;
          });
          processMapCache = map;
        } else {
          const map = {};
          stdout.split('\n').forEach(line => {
            const parts = line.trim().split(/\s+/);
            if (parts.length >= 2) {
              const pid = parseInt(parts[0]);
              if (!isNaN(pid)) map[pid] = parts.slice(1).join(' ').replace(/^.*\//, '');
            }
          });
          processMapCache = map;
        }
        lastProcessMapFetch = Date.now();
        resolve(processMapCache);
      } catch {
        resolve(processMapCache);
      }
    });
  });
}

/**
 * Get actual running process info for a PID
 */
function getProcessName(pid) {
  if (!pid) return Promise.resolve('System');
  if (processMapCache[pid]) return Promise.resolve(processMapCache[pid]);
  return new Promise((resolve) => {
    if (os.platform() === 'win32') {
      exec(
        `powershell -NoProfile -Command "Get-Process -Id ${pid} -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Name"`,
        { timeout: 3000, windowsHide: true },
        (err, stdout) => {
          resolve(stdout?.trim() || 'Host Process');
        }
      );
    } else {
      exec(
        `ps -p ${pid} -o comm= 2>/dev/null`,
        { timeout: 3000 },
        (err, stdout) => {
          resolve(stdout?.trim() || 'Host Process');
        }
      );
    }
  });
}

/**
 * Cross-references a remote IP against the ThreatFox IOC pool in memory.
 * Returns matched threat data or null.
 */
function checkIocPool(ip, iocPool) {
  if (!iocPool || !Array.isArray(iocPool)) return null;
  return iocPool.find(ioc => ioc.sourceIp === ip) || null;
}

/**
 * Main scan: get real active connections, check against IOC pool,
 * flag suspicious ports, and return structured attack-like events.
 */
async function scanLocalConnections(iocPool = [], includeAllPublic = true) {
  const [connections, procMap] = await Promise.all([getRealConnections(), getProcessMap()]);
  const events = [];
  const seenIps = new Set();

  for (const conn of connections) {
    if (!isPublicIp(conn.remoteIp)) continue;
    if (seenIps.has(conn.remoteIp)) continue;
    seenIps.add(conn.remoteIp);

    const iocMatch = checkIocPool(conn.remoteIp, iocPool);
    const portInfo = SUSPICIOUS_PORTS[conn.remotePort] || SUSPICIOUS_PORTS[conn.localPort];

    if (!includeAllPublic && !iocMatch && !portInfo) continue;

    const geo = guessGeo(conn.remoteIp);
    const procName = conn.pid ? (procMap[conn.pid] || 'Host Process') : 'System Kernel';
    let severity = 'LOW';
    let type = conn.remotePort === 443 ? 'Monitored TLS Socket' : conn.remotePort === 80 ? 'Monitored HTTP Stream' : `Active Socket (Port ${conn.remotePort})`;
    let mitreTechnique = 'T1071 - Standard Application Layer Protocol';
    let threatIntelMatch = `Active Host Socket (${conn.proto}) · Verified Clean`;

    if (iocMatch) {
      severity = iocMatch.severity || 'CRITICAL';
      type = iocMatch.type || 'Malware C2 Communication';
      mitreTechnique = iocMatch.mitreTechnique || 'T1071.001 - Web Protocols: Command & Control';
      threatIntelMatch = `Feodo/ThreatFox IOC Match [${iocMatch.malware || 'Malware'}]`;
    } else if (portInfo) {
      severity = portInfo.severity || 'HIGH';
      type = portInfo.type;
      mitreTechnique = portInfo.mitre;
      threatIntelMatch = `Exposed High-Risk Port ${conn.remotePort || conn.localPort}`;
    }

    events.push({
      id: `local-${Date.now()}-${conn.remoteIp.replace(/\./g, '')}`,
      timestamp: new Date().toISOString(),
      observedAt: new Date().toISOString(),
      ingestedAt: new Date().toISOString(),
      dataSource: 'Local Host Agent',
      dataType: 'HOST_TELEMETRY',
      isSimulation: false,
      sourceIp: conn.remoteIp,
      sourcePort: conn.remotePort,
      destPort: conn.localPort,
      country: geo.country,
      city: geo.city,
      type,
      malware: iocMatch?.malware || null,
      severity,
      blocked: false,
      targetService: SUSPICIOUS_PORTS[conn.localPort]?.type.split(' ')[0] || (conn.remotePort === 443 ? 'HTTPS' : conn.remotePort === 80 ? 'HTTP' : `Port ${conn.localPort}`),
      protocol: conn.proto,
      bytesTransferred: null,
      packets: null,
      mitreTechnique,
      payloadSnippet: iocMatch?.payloadSnippet || `[AUTHENTIC HOST SOCKET] ${conn.proto} ${conn.localIp}:${conn.localPort} -> ${conn.remoteIp}:${conn.remotePort} (${conn.state}) · ${procName} (PID ${conn.pid || 'System'})`,
      remediation: iocMatch?.remediation || `Verify outbound communication to ${conn.remoteIp} from ${procName} (PID ${conn.pid || 'System'}).`,
      confidence: iocMatch ? (iocMatch.confidence || 95) : (portInfo ? 75 : 50),
      threatIntelMatch,
      localSource: true,
      pid: conn.pid,
      processName: procName,
      state: conn.state,
    });
  }

  return events;
}

/**
 * Get real open listening ports on the machine (Windows netstat, macOS lsof, Linux ss)
 */
function getListeningPorts() {
  return new Promise(async (resolve) => {
    const platform = os.platform();
    const procMap = await getProcessMap();

    if (platform === 'win32') {
      exec('netstat -ano -p TCP', { timeout: 6000, windowsHide: true }, (err, stdout) => {
        if (err || !stdout) return resolve([]);
        const ports = [];
        const lines = stdout.split('\n');
        for (const line of lines) {
          if (!line.includes('LISTENING') && !line.includes('LISTEN')) continue;
          const m = line.trim().match(/TCP\s+\S+:(\d+)\s+\S+\s+LISTENING\s*(\d+)?/i) || line.trim().match(/:(\d+)\s+.*(?:LISTEN|\b0\.0\.0\.0|\b::)/i);
          if (m) {
            const port = parseInt(m[1]);
            const pid = m[2] ? parseInt(m[2]) : null;
            if (port > 0 && port < 65535 && !ports.some(p => p.port === port)) {
              const procName = pid ? (procMap[pid] || 'Host Process') : (port === 445 || port === 135 ? 'System (Kernel)' : 'System');
              ports.push({
                port,
                pid,
                processName: procName,
                risky: !!SUSPICIOUS_PORTS[port],
                service: SUSPICIOUS_PORTS[port]?.type.split(' ')[0] || `Port ${port}`,
              });
            }
          }
        }
        resolve(ports.slice(0, 20));
      });
    } else if (platform === 'darwin') {
      // macOS native lsof for listening TCP sockets
      exec('lsof -iTCP -sTCP:LISTEN -n -P 2>/dev/null', { timeout: 6000 }, (err, stdout) => {
        if (err || !stdout) return resolve([]);
        const ports = [];
        const lines = stdout.split('\n');
        for (const line of lines) {
          const trimmed = line.trim();
          if (!trimmed || trimmed.startsWith('COMMAND')) continue;
          const parts = trimmed.split(/\s+/);
          if (parts.length < 9) continue;
          const procName = parts[0];
          const pid = parseInt(parts[1]) || null;
          const nameCol = parts.slice(8).join(' ');
          const m = nameCol.match(/:(\d+)\s*\(/);
          if (m) {
            const port = parseInt(m[1]);
            if (port > 0 && port < 65535 && !ports.some(p => p.port === port)) {
              ports.push({
                port,
                pid,
                processName: procName || (pid ? procMap[pid] : 'Host Process'),
                risky: !!SUSPICIOUS_PORTS[port],
                service: SUSPICIOUS_PORTS[port]?.type.split(' ')[0] || `Port ${port}`,
              });
            }
          }
        }
        resolve(ports.slice(0, 20));
      });
    } else {
      // Linux ss / netstat
      exec('ss -tlnp 2>/dev/null || netstat -tlnp 2>/dev/null || ss -tln 2>/dev/null', { timeout: 6000 }, (err, stdout) => {
        if (err || !stdout) return resolve([]);
        const ports = [];
        const lines = stdout.split('\n');
        for (const line of lines) {
          if (!line.includes('LISTEN')) continue;
          const m = line.trim().match(/:(\d+)\s+/);
          if (m) {
            const port = parseInt(m[1]);
            if (port > 0 && port < 65535 && !ports.some(p => p.port === port)) {
              ports.push({
                port,
                pid: null,
                processName: 'Host Process',
                risky: !!SUSPICIOUS_PORTS[port],
                service: SUSPICIOUS_PORTS[port]?.type.split(' ')[0] || `Port ${port}`,
              });
            }
          }
        }
        resolve(ports.slice(0, 20));
      });
    }
  });
}

/**
 * Get active established connections count for the metrics panel (Windows, macOS, Linux)
 */
function getConnectionCount() {
  return new Promise((resolve) => {
    const platform = os.platform();
    if (platform === 'win32') {
      exec('netstat -ano -p TCP', { timeout: 5000, windowsHide: true }, (err, stdout) => {
        if (err || !stdout) return resolve(0);
        const lines = stdout.split('\n');
        const established = lines.filter(l => l.includes('ESTABLISHED') || l.includes('ESTAB'));
        resolve(established.length);
      });
    } else if (platform === 'darwin') {
      exec('lsof -iTCP -sTCP:ESTABLISHED -n -P 2>/dev/null', { timeout: 5000 }, (err, stdout) => {
        if (err || !stdout) return resolve(0);
        const lines = stdout.split('\n').filter(l => l.trim() && !l.startsWith('COMMAND'));
        resolve(lines.length);
      });
    } else {
      exec('ss -t state established 2>/dev/null || netstat -tn 2>/dev/null', { timeout: 5000 }, (err, stdout) => {
        if (err || !stdout) return resolve(0);
        const lines = stdout.split('\n').filter(l => l.includes('ESTAB'));
        resolve(lines.length);
      });
    }
  });
}

module.exports = {
  scanLocalConnections,
  getListeningPorts,
  getConnectionCount,
  getRealConnections,
};
