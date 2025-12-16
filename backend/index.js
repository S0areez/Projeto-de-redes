const express = require('express');
const path = require('path');
const { scanNetwork, resolveIps, getNetworkInfo, getHostRange, scanIPsStream } = require('./networkScanner');

// Servidor HTTP local
// - Fornece a rota GET /scan para descoberta de hosts
// - Serve arquivos estáticos do frontend para evitar CORS

const app = express();
const PORT = process.env.PORT || 3000;

const staticDir = path.join(__dirname, '../frontend');
app.use(express.static(staticDir));

app.get('/scan', async (req, res) => {
  try {
    const concurrency = Math.max(1, Math.min(256, parseInt(req.query.concurrency, 10) || 64));
    const ips = resolveIps({ ip: req.query.ip, start: req.query.start, end: req.query.end });
    const data = await scanNetwork({ concurrency, ips });
    res.json(data);
  } catch (err) {
    res.status(500).json({ error: 'Falha ao escanear a rede', details: String(err && err.message || err) });
  }
});

app.get('/scan-stream', async (req, res) => {
  try {
    const concurrency = Math.max(1, Math.min(256, parseInt(req.query.concurrency, 10) || 64));
    res.setHeader('Content-Type', 'text/event-stream');
    res.setHeader('Cache-Control', 'no-cache');
    res.setHeader('Connection', 'keep-alive');

    const info = getNetworkInfo();
    const ips = resolveIps({ ip: req.query.ip, start: req.query.start, end: req.query.end });

    res.write(`data: ${JSON.stringify({ type: 'meta', info, total: ips.length })}\n\n`);
    const t0 = Date.now();

    let onlineCount = 0;
    await scanIPsStream(ips, concurrency, (r) => {
      if (r.status === 'online') onlineCount++;
      res.write(`data: ${JSON.stringify({ type: 'result', result: r })}\n\n`);
    });

    const t1 = Date.now();
    res.write(`data: ${JSON.stringify({ type: 'done', summary: { onlineCount, durationMs: t1 - t0 } })}\n\n`);
    res.end();
  } catch (err) {
    res.write(`data: ${JSON.stringify({ type: 'error', error: String(err && err.message || err) })}\n\n`);
    res.end();
  }
});

app.listen(PORT, () => {
  console.log(`Network Monitor - Host Discovery rodando em http://localhost:${PORT}`);
  console.log(`Servindo frontend de: ${staticDir}`);
});
