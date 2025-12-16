const scanBtn = document.getElementById('scanBtn');
const loader = document.getElementById('loader');
const resultsBody = document.getElementById('resultsBody');
const errorBox = document.getElementById('error');
const summary = document.getElementById('summary');
const modeSel = document.getElementById('mode');
const fieldIp = document.getElementById('field-ip');
const fieldStart = document.getElementById('field-start');
const fieldEnd = document.getElementById('field-end');
const ipInput = document.getElementById('ip');
const startInput = document.getElementById('start');
const endInput = document.getElementById('end');
const concInput = document.getElementById('conc');
const prevPageBtn = document.getElementById('prevPageBtn');
const nextPageBtn = document.getElementById('nextPageBtn');
const pageInfo = document.getElementById('pageInfo');

const RESULTS_PER_PAGE = 10;
let allScanResults = [];
let currentPage = 1;

function setLoading(isLoading) {
  scanBtn.disabled = isLoading;
  loader.setAttribute('aria-hidden', isLoading ? 'false' : 'true');
}

function clearUI() {
  resultsBody.innerHTML = '';
  errorBox.textContent = '';
  summary.textContent = '';
}

function fmtLatency(lat) {
  if (lat === null || typeof lat === 'undefined') return '—';
  return String(lat);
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

function buildQuery() {
  const mode = modeSel.value;
  const conc = concInput.value;
  let qs = `mode=${mode}&conc=${conc}`;

  if (mode === 'single') {
    const ip = ipInput.value;
    if (!isValidIPv4(ip)) {
      throw new Error('Endereço IP inválido.');
    }
    qs += `&ip=${ip}`;
  } else if (mode === 'range') {
    const start = startInput.value;
    const end = endInput.value;
    if (!isValidIPv4(start) || !isValidIPv4(end)) {
      throw new Error('Endereço IP de início ou fim inválido.');
    }
    qs += `&start=${start}&end=${end}`;
  }
  return qs;
}

function getModeBadgeHtml(mode) {
  switch (mode) {
    case 'auto':
      return '<span class="mode-badge mode-badge-auto">Auto</span>';
    case 'single':
      return '<span class="mode-badge mode-badge-single">Único</span>';
    case 'range':
      return '<span class="mode-badge mode-badge-range">Faixa</span>';
    default:
      return '';
  }
}

function renderTable(resultsToRender) {
  resultsBody.innerHTML = ''; // Clear existing results

  const startIndex = (currentPage - 1) * RESULTS_PER_PAGE;
  const endIndex = startIndex + RESULTS_PER_PAGE;
  const paginatedResults = resultsToRender.slice(startIndex, endIndex);

  paginatedResults.forEach(host => {
    const row = resultsBody.insertRow();
    row.insertCell().textContent = host.ip;
    row.insertCell().textContent = host.hostname || 'N/A';
    row.insertCell().textContent = host.mac || 'N/A';
    row.insertCell().textContent = host.vendor || 'N/A';
    const statusCell = row.insertCell();
    const badge = document.createElement('span');
    badge.className = `status-badge ${host.status}`;
    badge.textContent = host.status === 'online' ? 'Online' : 'Offline';
    statusCell.appendChild(badge);
    row.insertCell().textContent = typeof host.latency === 'number' ? `${host.latency.toFixed(2)} ms` : 'N/A';
  });
  updatePaginationControls(resultsToRender.length);
}

function updatePaginationControls(totalResults) {
  const totalPages = Math.ceil(totalResults / RESULTS_PER_PAGE);
  pageInfo.textContent = `Página ${currentPage} de ${totalPages}`;

  prevPageBtn.disabled = currentPage === 1;
  nextPageBtn.disabled = currentPage === totalPages || totalPages === 0;
}

function goToPage(page) {
  currentPage = page;
  renderTable(allScanResults);
}

prevPageBtn.addEventListener('click', () => {
  if (currentPage > 1) {
    goToPage(currentPage - 1);
  }
});

nextPageBtn.addEventListener('click', () => {
  const totalPages = Math.ceil(allScanResults.length / RESULTS_PER_PAGE);
  if (currentPage < totalPages) {
    goToPage(currentPage + 1);
  }
});

let es = null; // Declare es outside scan function

function scan() {
  // If there's an existing EventSource connection, close it before starting a new one
  if (es) {
    es.close();
  }

  clearUI();
  setLoading(true);
  allScanResults = []; // Clear previous results
  currentPage = 1; // Reset to first page
  try {
    const qs = buildQuery();
    es = new EventSource(`/scan-stream?${qs}`);
    let meta = null;
    const currentMode = modeSel.value; // Get current mode
    const modeBadge = getModeBadgeHtml(currentMode); // Generate badge HTML

    es.onmessage = (ev) => {
      try {
        const msg = JSON.parse(ev.data);
        if (msg.type === 'meta') {
          meta = msg.info;
          summary.innerHTML = `${modeBadge} | IP local: ${meta.localIp} | Máscara: ${meta.netmask} | Rede: ${meta.network} → ${meta.broadcast}`;
        } else if (msg.type === 'result') {
          allScanResults.push(msg.result);
        } else if (msg.type === 'done') {
          const { onlineCount, durationMs } = msg.summary;
          if (meta) {
            summary.innerHTML = `${modeBadge} | IP local: ${meta.localIp} | Máscara: ${meta.netmask} | Rede: ${meta.network} → ${meta.broadcast} | Online: ${onlineCount} | Tempo: ${durationMs} ms`;
          }

          // Sort results: online hosts first, then by IP
          allScanResults.sort((a, b) => {
            if (a.status === 'online' && b.status !== 'online') return -1;
            if (a.status !== 'online' && b.status === 'online') return 1;
            // If both are online or both are offline, sort by IP
            const ipA = a.ip.split('.').map(Number);
            const ipB = b.ip.split('.').map(Number);
            for (let i = 0; i < 4; i++) {
              if (ipA[i] < ipB[i]) return -1;
              if (ipA[i] > ipB[i]) return 1;
            }
            return 0;
          });

          // Render sorted results
          renderTable(allScanResults);

          es.close();
          setLoading(false);
        } else if (msg.type === 'error') {
          errorBox.textContent = `Falha ao escanear: ${msg.error}`;
          es.close();
          setLoading(false);
        }
      } catch (e) {
        // ignora mensagens inválidas
      }
    };
    es.onerror = () => {
      errorBox.textContent = 'Conexão com o servidor interrompida.';
      es.close();
      setLoading(false);
    };
  } catch (err) {
    errorBox.textContent = `Falha ao escanear: ${err.message}`;
    setLoading(false);
  }
}

scanBtn.addEventListener('click', scan);

function applyModeVisibility() {
  const mode = modeSel.value;
  fieldIp.hidden = mode !== 'single';
  const range = mode === 'range';
  fieldStart.hidden = !range;
  fieldEnd.hidden = !range;
}
modeSel.addEventListener('change', applyModeVisibility);
applyModeVisibility();