const os = require('os');
const { spawn, exec } = require('child_process');
const dns = require('dns').promises;
const { getVendor } = require('./macVendor');

async function resolveHostname(ip) {
  try {
    const names = await dns.reverse(ip);
    return names[0] || null;
  } catch (e) {
    return null;
  }
}

function getMacFromArp(ip) {
  return new Promise(resolve => {
    const platform = os.platform();
    let command;
    let macRegex;

    if (platform === 'win32') {
      command = 'arp -a';
      // Regex para Windows: captura o MAC (XX-XX-XX-XX-XX-XX) na linha que contém o IP
      macRegex = new RegExp(`\\s+${ip}\\s+([0-9a-fA-F]{2}(?:[-:][0-9a-fA-F]{2}){5})\\s+`, 'i');
    } else if (platform === 'linux' || platform === 'darwin') {
      command = `arp -n ${ip}`;
      // Regex para Linux/macOS: captura o MAC (XX:XX:XX:XX:XX:XX ou XX-XX-XX-XX-XX-XX) da saída direta
      macRegex = /([0-9a-fA-F]{2}(?:[-:][0-9a-fA-F]{2}){5})/;
    } else {
      return resolve(null);
    }

    exec(command, (err, stdout) => {
      if (err) return resolve(null);

      let mac = null;
      if (platform === 'win32') {
        const lines = stdout.split('\n');
        for (const line of lines) {
          const match = line.match(macRegex);
          if (match && match[1]) {
            mac = match[1];
            break;
          }
        }
      } else {
        // Para Linux/macOS, a saída já deve ser mais direta ou filtrada pelo awk
        // Mas vamos aplicar o regex para garantir e padronizar
        const match = stdout.trim().match(macRegex);
        if (match && match[1]) {
          mac = match[1];
        }
      }

      if (mac) {
        resolve(mac);
      } else {
        resolve(null);
      }
    });
  });
}

// Scanner de rede com ping ICMP e controle de concorrência
// Conceitos:
// - IP local: endereço IPv4 atribuído à interface de rede ativa
// - Máscara de rede: define o tamanho da rede e o intervalo de hosts (ex.: 255.255.255.0 => /24)
// - Ping ICMP: verifica reachability do host e mede latência (tempo de resposta)
// - Concorrência: limita número de processos ping simultâneos para evitar travamentos

function isPrivateIPv4(ip) {
  const [a, b] = ip.split('.').map((x) => parseInt(x, 10));
  if (a === 10) return true; // 10.0.0.0/8
  if (a === 192 && b === 168) return true; // 192.168.0.0/16
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12
  return false;
}

function getActiveNetwork() {
  const nets = os.networkInterfaces();
  const candidates = [];
  const isVirtualName = (n) => /vEthernet|Virtual|VMware|Hyper-V|Loopback|TAP|Bridge/i.test(n);

  for (const name of Object.keys(nets)) {
    for (const net of nets[name]) {
      if (net.family !== 'IPv4') continue;
      if (net.internal) continue;
      if (!net.address || net.address.startsWith('169.254')) continue; // ignora APIPA
      candidates.push({ name, ...net });
    }
  }

  // Prioriza: não virtual + IP privado, depois não virtual, depois qualquer candidato
  const preferred = candidates.find((c) => !isVirtualName(c.name) && isPrivateIPv4(c.address))
    || candidates.find((c) => !isVirtualName(c.name))
    || candidates[0];

  return preferred || null;
}

function getActiveIPv4Interface() {
  const chosen = getActiveNetwork();
  if (chosen) return { address: chosen.address, netmask: chosen.netmask };
  throw new Error('Não foi possível detectar uma interface IPv4 ativa.');
}

function ipToInt(ip) {
  return ip.split('.').reduce((acc, oct) => (acc << 8) + (oct | 0), 0) >>> 0;
}

function intToIp(int) {
  return [
    (int >>> 24) & 0xff,
    (int >>> 16) & 0xff,
    (int >>> 8) & 0xff,
    int & 0xff,
  ].join('.');
}

function isValidIPv4(ip) {
  const parts = ip.split('.');
  if (parts.length !== 4) return false;
  return parts.every((p) => {
    if (!/^\d+$/.test(p)) return false;
    const n = parseInt(p, 10);
    return n >= 0 && n <= 255;
  });
}

function getNetworkInfo() {
  const iface = getActiveIPv4Interface();
  const ipInt = ipToInt(iface.address);
  const maskInt = ipToInt(iface.netmask);
  const networkInt = ipInt & maskInt; // endereço de rede
  const broadcastInt = networkInt | (~maskInt >>> 0); // broadcast

  return {
    localIp: iface.address,
    netmask: iface.netmask,
    network: intToIp(networkInt),
    broadcast: intToIp(broadcastInt),
    networkInt,
    broadcastInt,
  };
}

function getHostRange() {
  const { networkInt, broadcastInt } = getNetworkInfo();
  const ips = [];
  for (let i = networkInt + 1; i < broadcastInt; i++) {
    ips.push(intToIp(i));
  }
  return ips;
}

function resolveIps({ ip, start, end } = {}) {
  if (ip && isValidIPv4(ip)) return [ip];
  if (start && end && isValidIPv4(start) && isValidIPv4(end)) {
    const a = ipToInt(start);
    const b = ipToInt(end);
    const lo = Math.min(a, b);
    const hi = Math.max(a, b);
    const list = [];
    for (let i = lo; i <= hi; i++) list.push(intToIp(i));
    return list;
  }
  return getHostRange();
}

function buildPingCommand(ip) {
  const platform = os.platform();
  if (platform === 'win32') {
    // Windows: -n 1 (uma tentativa), -w 1000 (timeout em ms)
    return { cmd: 'ping', args: ['-n', '1', '-w', '1000', ip] };
  }
  if (platform === 'linux') {
    // Linux: -c 1 (uma tentativa), -W 1 (timeout em segundos)
    return { cmd: 'ping', args: ['-c', '1', '-W', '1', ip] };
  }
  // macOS (darwin): -c 1 (uma tentativa). Timeout padrão do sistema.
  return { cmd: 'ping', args: ['-c', '1', ip] };
}

function parseLatency(output) {
  // Compatível com Windows (time=12ms ou time<1ms) e *nix (time=0.512 ms)
  const regex = /time(?:=|<)\s*([0-9.]+)\s*ms/iu;
  const m = output.match(regex);
  if (m) {
    const val = m[1];
    const num = parseFloat(val);
    if (!isNaN(num)) return Math.max(0, Math.round(num));
    // Caso de time<1ms quando não há número explícito
    return 1;
  }
  return null;
}

function pingIP(ip) {
  return new Promise((resolve) => {
    const { cmd, args } = buildPingCommand(ip);
    const start = Date.now();
    const child = spawn(cmd, args);
    let stdout = '';
    let stderr = '';

    // hard-timeout para garantir que não trave
    const killTimer = setTimeout(() => {
      try { child.kill('SIGTERM'); } catch (_) {}
    }, 1500);

    child.stdout.on('data', (d) => { stdout += d.toString(); });
    child.stderr.on('data', (d) => { stderr += d.toString(); });

    child.on('close', (code) => {
      clearTimeout(killTimer);
      const end = Date.now();
      const approxLatency = end - start;
      const latency = parseLatency(stdout) ?? (code === 0 ? approxLatency : null);
      resolve({
        ip,
        status: code === 0 ? 'online' : 'offline',
        latency,
      });
    });
  });
}

async function getDetailedHostInfo(ip) {
  const pingResult = await pingIP(ip);
  let hostname = null;
  let mac = null;
  let vendor = null;

  if (pingResult.status === 'online') {
    hostname = await resolveHostname(ip);
    mac = await getMacFromArp(ip);
    if (mac) {
      vendor = getVendor(mac);
    }
  }

  return {
    ...pingResult,
    hostname,
    mac,
    vendor,
  };
}

async function scanIPsWithConcurrency(ips, limit = 64) {
  const results = [];
  let idx = 0;
  let active = 0;

  return new Promise((resolve) => {
    const next = () => {
      while (active < limit && idx < ips.length) {
        const ip = ips[idx++];
        active++;
        getDetailedHostInfo(ip)
          .then((res) => { results.push(res); })
          .catch(() => { results.push({ ip, status: 'offline', latency: null, hostname: null, mac: null }); })
          .finally(() => {
            active--;
            if (results.length === ips.length) {
              resolve(results);
            } else {
              next();
            }
          });
      }
    };
    next();
  });
}

async function scanIPsStream(ips, limit = 64, onResult) {
  let idx = 0;
  let active = 0;
  let produced = 0;
  return new Promise((resolve) => {
    const next = () => {
      while (active < limit && idx < ips.length) {
        const ip = ips[idx++];
        active++;
        getDetailedHostInfo(ip)
          .then((res) => { onResult && onResult(res); })
          .catch(() => { onResult && onResult({ ip, status: 'offline', latency: null, hostname: null, mac: null }); })
          .finally(() => {
            active--;
            produced++;
            if (produced === ips.length) resolve();
            else next();
          });
      }
    };
    next();
  });
}

async function scanNetwork({ concurrency = 128, ips: providedIps } = {}) {
  const info = getNetworkInfo();
  const ips = providedIps && providedIps.length ? providedIps : getHostRange();
  const t0 = Date.now();
  const results = await scanIPsWithConcurrency(ips, concurrency);
  const t1 = Date.now();
  const onlineCount = results.filter((r) => r.status === 'online').length;
  return {
    localIp: info.localIp,
    netmask: info.netmask,
    network: info.network,
    broadcast: info.broadcast,
    rangeStart: ips[0] || null,
    rangeEnd: ips[ips.length - 1] || null,
    onlineCount,
    durationMs: t1 - t0,
    results,
  };
}

module.exports = {
  getNetworkInfo,
  getHostRange,
  pingIP,
  scanNetwork,
  scanIPsStream,
  resolveIps,
  getActiveNetwork,
};

