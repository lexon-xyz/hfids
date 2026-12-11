'use strict';
// Local web server for the dashboard. Listens on 127.0.0.1 only and needs no
// internet: the page, its script and its styles are all in ui/index.html.
//   GET  /              dashboard
//   GET  /events        server-sent events: the status, twice per second
//   GET  /api/sources   capture files and live adapters
//   POST /api/start     { mode: 'offline', file, speed } | { mode: 'online', backend, id, label }
//   POST /api/stop
//   GET  /api/compare-results  saved runs of scripts/compare-live.js
//   POST /api/engine    { name, L, threads, verify, compare }
//   POST /api/stress/start { file, speeds: [10, 25, 'max'], reps }   stress test (src/stress.js)
//   POST /api/stress/stop
//   GET  /api/stress  /  /api/stress/<id>   saved stress tests (logs/stress)
//   GET  /api/runs                       run history (logs/runs)
//   GET  /api/runs/<id>                  one run: meta
//   GET  /api/runs/<id>/alerts?system=ours|old&q=&sev=1,2&offset=&limit=
//   GET  /api/runs/<id>/compare          our system vs the old system, from the logs
//   GET  /api/runs/<id>/stats            per-second traffic and engine time
const http = require('http');
const fs = require('fs');
const path = require('path');
const { findTools, listInterfaces } = require('./capture');
const { listRuns, queryAlerts, compareRun, runStats, runMeta } = require('./runlog');
const { listStress, readStress } = require('./stress');

function serve(monitor, { root, port = 8080, host = '127.0.0.1' }) {
  const page = path.join(root, 'ui', 'index.html');
  const clients = new Set();
  let pending = false;
  const push = () => {
    if (pending) return;
    pending = true;
    setTimeout(() => {
      pending = false;
      const data = `data: ${JSON.stringify(monitor.status())}\n\n`;
      for (const res of clients) res.write(data);
    }, 500);
  };
  monitor.on('change', push);
  setInterval(push, 1000).unref();

  const json = (res, code, obj) => { res.writeHead(code, { 'content-type': 'application/json' }); res.end(JSON.stringify(obj)); };
  const body = req => new Promise((ok, bad) => {
    let s = '';
    req.on('data', d => { s += d; if (s.length > 1e5) req.destroy(); });
    req.on('end', () => { try { ok(s ? JSON.parse(s) : {}); } catch (e) { bad(e); } });
  });

  const server = http.createServer(async (req, res) => {
    try {
      const url = new URL(req.url, 'http://x');
      if (req.method === 'GET' && (url.pathname === '/' || url.pathname === '/index.html')) {
        res.writeHead(200, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store' });
        fs.createReadStream(page).pipe(res);
      } else if (req.method === 'GET' && url.pathname === '/events') {
        res.writeHead(200, { 'content-type': 'text/event-stream', 'cache-control': 'no-store', connection: 'keep-alive' });
        res.write(`data: ${JSON.stringify(monitor.status())}\n\n`);
        clients.add(res);
        req.on('close', () => clients.delete(res));
      } else if (req.method === 'GET' && url.pathname === '/api/sources') {
        const dir = path.join(root, 'data', 'pcaps');
        const files = fs.existsSync(dir) ? fs.readdirSync(dir).filter(f => /\.(pcap|pcapng|cap)$/i.test(f))
          .map(f => ({ file: path.join('data', 'pcaps', f), name: f, MB: +(fs.statSync(path.join(dir, f)).size / 1e6).toFixed(1) })) : [];
        const tools = findTools();
        json(res, 200, { files, interfaces: await listInterfaces(tools), admin: tools.admin,
          tools: { dumpcap: !!tools.dumpcap, tcpdump: !!tools.tcpdump, pktmon: !!tools.pktmon }, platform: process.platform });
      } else if (req.method === 'GET' && url.pathname === '/api/compare-results') {
        // saved runs of scripts/compare-live.js
        const dir = path.join(root, 'results');
        const runs = fs.existsSync(dir) ? fs.readdirSync(dir).filter(f => /^compare-live-.*\.json$/.test(f))
          .map(f => { try { return JSON.parse(fs.readFileSync(path.join(dir, f), 'utf8')); } catch { return null; } }).filter(Boolean) : [];
        json(res, 200, runs);
      } else if (req.method === 'POST' && url.pathname === '/api/stress/start') {
        monitor.stress.start(await body(req));
        json(res, 200, { ok: true });
      } else if (req.method === 'POST' && url.pathname === '/api/stress/stop') {
        monitor.stress.stop();
        json(res, 200, { ok: true });
      } else if (req.method === 'GET' && url.pathname === '/api/stress') {
        json(res, 200, listStress(root));
      } else if (req.method === 'GET' && url.pathname.startsWith('/api/stress/')) {
        json(res, 200, readStress(root, url.pathname.split('/')[3]));
      } else if (req.method === 'GET' && url.pathname === '/api/runs') {
        json(res, 200, listRuns(root));
      } else if (req.method === 'GET' && url.pathname.startsWith('/api/runs/')) {
        const [, , , id, what] = url.pathname.split('/');
        const P = Object.fromEntries(url.searchParams);
        if (!what) json(res, 200, runMeta(root, id));
        else if (what === 'alerts') json(res, 200, queryAlerts(root, id, P));
        else if (what === 'compare') json(res, 200, compareRun(root, id));
        else if (what === 'stats') json(res, 200, runStats(root, id));
        else { res.writeHead(404); res.end('not found'); }
      } else if (req.method === 'GET' && url.pathname === '/api/benchmark') {
        // summary of results/bench-bigFlows.json (scripts/bench.js): best time per method
        const f = path.join(root, 'results', 'bench-bigFlows.json');
        if (!fs.existsSync(f)) return json(res, 200, null);
        const b = JSON.parse(fs.readFileSync(f, 'utf8'));
        const best = test => {
          let r = null;
          for (const reg of b.regions) for (const c of reg.configs) if (test(c) && (!r || c.s < r.s)) r = { ...c, region: reg.region };
          return r;
        };
        const R = b.regions[0];
        json(res, 200, {
          cpu: b.cpu, cores: b.cpus, avx512vbmi: b.features.avx512vbmi, pcap: b.pcap, MB: R.bytes / 1e6, buffers: R.buffers,
          rules: R.summary.rules, configs: b.regions.reduce((n, r) => n + r.configs.length, 0),
          mismatches: b.regions.reduce((n, r) => n + r.configs.reduce((m, c) => m + c.mismatches, 0), 0),
          oneCore: { dfa: best(c => c.mode === 'dfa'), hyperflex: best(c => c.mode === 'hyperflex' && c.threads === 1), ours: best(c => c.mode === 'auto' && c.threads === 1) },
          eightCores: { hyperflex: best(c => c.mode === 'hyperflex' && c.threads > 1), ours: best(c => c.mode === 'auto' && c.threads > 1) },
        });
      } else if (req.method === 'POST' && url.pathname === '/api/start') {
        monitor.start(await body(req));
        json(res, 200, { ok: true });
      } else if (req.method === 'POST' && url.pathname === '/api/stop') {
        monitor.stop();
        json(res, 200, { ok: true });
      } else if (req.method === 'POST' && url.pathname === '/api/engine') {
        monitor.setEngine(await body(req));
        json(res, 200, { ok: true });
      } else { res.writeHead(404); res.end('not found'); }
    } catch (e) { json(res, 400, { error: e.message }); }
  });
  return new Promise((ok, bad) => { server.once('error', bad); server.listen(port, host, () => ok(server)); });
}

module.exports = { serve };
