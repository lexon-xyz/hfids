'use strict';
// Run history on disk. Every run of the sensor is one folder:
//   logs/runs/<id>/meta.json          what ran: source, systems, settings, totals
//   logs/runs/<id>/alerts-ours.jsonl  alerts of our system (one JSON per line)
//   logs/runs/<id>/alerts-old.jsonl   alerts of the old system
//   logs/runs/<id>/stats.jsonl        one line per second: traffic and engine time
//   logs/runs/<id>/compare.json       comparison, written when the run ends
// Alert lines follow the spirit of Suricata's eve.json: event time, detection
// time, signature, severity, addresses.
const fs = require('fs');
const path = require('path');

const SYSTEMS = ['ours', 'old'];

function runsDir(root) { return path.join(root, 'logs', 'runs'); }

class RunLog {
  constructor(root, meta) {
    const d = new Date();
    const p = n => String(n).padStart(2, '0');
    this.id = `${d.getFullYear()}${p(d.getMonth() + 1)}${p(d.getDate())}-${p(d.getHours())}${p(d.getMinutes())}${p(d.getSeconds())}-${meta.mode}`;
    this.dir = path.join(runsDir(root), this.id);
    fs.mkdirSync(this.dir, { recursive: true });
    this.meta = { id: this.id, status: 'running', startedAt: d.toISOString(), ...meta };
    this.writeMeta();
    this.out = {};
    for (const s of SYSTEMS) this.out[s] = fs.createWriteStream(path.join(this.dir, `alerts-${s}.jsonl`), { flags: 'a' });
    this.statsOut = fs.createWriteStream(path.join(this.dir, 'stats.jsonl'), { flags: 'a' });
    this.n = { ours: 0, old: 0 };
  }

  writeMeta() { fs.writeFileSync(path.join(this.dir, 'meta.json'), JSON.stringify(this.meta, null, 1)); }

  alert(system, rec) {
    this.n[system]++;
    this.out[system].write(JSON.stringify({ id: this.n[system], ...rec }) + '\n');
  }

  stat(point) { this.statsOut.write(JSON.stringify(point) + '\n'); }

  finish(update) {
    Object.assign(this.meta, update, { endedAt: new Date().toISOString() });
    this.writeMeta();
    let open = SYSTEMS.length + 1;
    const done = () => {
      if (--open) return;
      try {
        const c = computeCompare(this.dir);
        fs.writeFileSync(path.join(this.dir, 'compare.json'), JSON.stringify(c));
        Object.assign(this.meta, { summary: c.summary });
        this.writeMeta();
      } catch { /* comparison is optional */ }
    };
    for (const s of SYSTEMS) this.out[s].end(done);
    this.statsOut.end(done);
  }
}

// ---------------------------------------------------------------- reading
function readJsonl(file) {
  if (!fs.existsSync(file)) return [];
  const out = [];
  for (const line of fs.readFileSync(file, 'utf8').split('\n')) if (line) { try { out.push(JSON.parse(line)); } catch { /* partial last line */ } }
  return out;
}

function listRuns(root) {
  const dir = runsDir(root);
  if (!fs.existsSync(dir)) return [];
  return fs.readdirSync(dir).map(id => {
    try { return JSON.parse(fs.readFileSync(path.join(dir, id, 'meta.json'), 'utf8')); } catch { return null; }
  }).filter(Boolean).sort((a, b) => (a.startedAt < b.startedAt ? 1 : -1));
}

function runPath(root, id) {
  if (!/^[\w-]+$/.test(id)) throw new Error('bad run id');
  const d = path.join(runsDir(root), id);
  if (!fs.existsSync(d)) throw new Error('run not found');
  return d;
}

// small cache: parsed alert files, refreshed when the file grows
const cache = new Map();
function alertsOf(dir, system) {
  const f = path.join(dir, `alerts-${system}.jsonl`);
  const size = fs.existsSync(f) ? fs.statSync(f).size : 0;
  const k = f;
  const c = cache.get(k);
  if (c && c.size === size) return c.items;
  const items = readJsonl(f);
  cache.set(k, { size, items });
  if (cache.size > 6) cache.delete(cache.keys().next().value);
  return items;
}

function firstByKey(items) {
  const m = new Map();
  for (const a of items) if (!m.has(a.key)) m.set(a.key, a.t);
  return m;
}

// alerts of one system, filtered, newest first, with the other system's
// detection time of the same alert (or null if it never raised it)
function queryAlerts(root, id, { system = 'ours', q = '', sev = '', offset = 0, limit = 100 } = {}) {
  const dir = runPath(root, id);
  const other = system === 'ours' ? 'old' : 'ours';
  let items = alertsOf(dir, system);
  const otherFirst = firstByKey(alertsOf(dir, other));
  const ownFirst = firstByKey(items);   // compare first detection with first detection
  const sevs = sev ? new Set(String(sev).split(',').map(Number)) : null;
  const needle = q.trim().toLowerCase();
  if (sevs || needle) items = items.filter(a => (!sevs || sevs.has(a.severity)) &&
    (!needle || `${a.msg} ${a.src} ${a.dst} ${a.sid} ${a.classtype} ${a.app}`.toLowerCase().includes(needle)));
  const total = items.length;
  const page = items.slice().reverse().slice(+offset, +offset + Math.min(500, +limit)).map(a => ({ ...a, firstT: ownFirst.get(a.key), otherT: otherFirst.has(a.key) ? otherFirst.get(a.key) : null, repeat: ownFirst.get(a.key) !== a.t }));
  return { total, items: page, other };
}

function computeCompare(dir) {
  const meta = JSON.parse(fs.readFileSync(path.join(dir, 'meta.json'), 'utf8'));
  const ours = alertsOf(dir, 'ours'), old = alertsOf(dir, 'old');
  const fo = firstByKey(ours), fl = firstByKey(old);
  const leads = [];
  let onlyOurs = 0, onlyOld = 0;
  for (const [k, t] of fo) { if (fl.has(k)) leads.push(fl.get(k) - t); else onlyOurs++; }
  for (const k of fl.keys()) if (!fo.has(k)) onlyOld++;
  leads.sort((a, b) => a - b);
  const q = f => (leads.length ? leads[Math.min(leads.length - 1, Math.floor(f * leads.length))] : null);
  const buckets = [['same time', -Infinity, 0.5], ['0.5–5 s', 0.5, 5], ['5–15 s', 5, 15], ['15–60 s', 15, 60], ['over 60 s', 60, Infinity]]
    .map(([label, lo, hi]) => ({ label, n: leads.filter(x => x >= lo && x < hi).length }));
  // cumulative distinct detections over capture time
  const end = Math.max(1, ...[...fo.values(), ...fl.values()]);
  const step = Math.max(1, Math.ceil(end / 300));
  const series = [];
  const so = [...fo.values()].sort((a, b) => a - b), sl = [...fl.values()].sort((a, b) => a - b);
  for (let t = 0, i = 0, j = 0; t <= end + step; t += step) {
    while (i < so.length && so[i] <= t) i++;
    while (j < sl.length && sl[j] <= t) j++;
    series.push({ t, ours: i, old: j });
  }
  // signatures: where does the difference come from
  const bySig = new Map();
  for (const a of ours) { const s = bySig.get(a.sid) || { sid: a.sid, msg: a.msg, severity: a.severity, ours: 0, old: 0, lead: [] }; s.ours++; bySig.set(a.sid, s); }
  for (const a of old) { const s = bySig.get(a.sid) || { sid: a.sid, msg: a.msg, severity: a.severity, ours: 0, old: 0, lead: [] }; s.old++; bySig.set(a.sid, s); }
  for (const a of ours) if (fl.has(a.key) && fo.get(a.key) === a.t) bySig.get(a.sid).lead.push(fl.get(a.key) - a.t);
  const sigs = [...bySig.values()].map(s => {
    s.lead.sort((a, b) => a - b);
    const med = s.lead.length ? s.lead[Math.floor(s.lead.length / 2)] : null;
    return { sid: s.sid, msg: s.msg, severity: s.severity, ours: s.ours, old: s.old, medianLead: med };
  }).sort((a, b) => (b.medianLead ?? -1) - (a.medianLead ?? -1) || b.ours - a.ours);
  const only = (from, firsts, otherFirsts) => {
    const seen = new Set(), out = [];
    for (const a of from) if (!otherFirsts.has(a.key) && !seen.has(a.key) && out.length < 100) { seen.add(a.key); out.push(a); }
    return out;
  };
  const sys = s => meta.totals && meta.totals[s] ? meta.totals[s] : {};
  const summary = {
    ours: { alerts: ours.length, distinct: fo.size, engineS: sys('ours').engineS, scannedMB: sys('ours').scannedMB },
    old: { alerts: old.length, distinct: fl.size, engineS: sys('old').engineS, scannedMB: sys('old').scannedMB },
    matched: leads.length, onlyOurs, onlyOld,
    leadMedian: q(0.5), leadP90: q(0.9), leadMax: leads.length ? leads[leads.length - 1] : null,
    earlierShare: leads.length ? leads.filter(x => x >= 0.5).length / leads.length : null,
    laterShare: leads.length ? leads.filter(x => x <= -0.5).length / leads.length : null,
    timing: leads.filter(x => Math.abs(x) >= 0.5).length,   // same alert, raised at a different time
    speedup: sys('ours').engineS && sys('old').engineS ? sys('old').engineS / sys('ours').engineS : null,
  };
  // real-time comparison (runs with both systems in parallel threads): each
  // alert's wall-clock time, paired across the two systems by first occurrence
  let realtime = null;
  if (ours.length && ours[0].wallMs !== undefined) {
    const firstWall = items => { const m = new Map(); for (const a of items) if (!m.has(a.key)) m.set(a.key, a); return m; };
    const wo = firstWall(ours), wl = firstWall(old);
    const diffs = [];
    for (const [k, a] of wo) { const b = wl.get(k); if (b) diffs.push(b.wallMs - a.wallMs); }
    diffs.sort((a, b) => a - b);
    const lat = m => [...m.values()].map(a => a.latencyMs).sort((a, b) => a - b);
    const lo = lat(wo), ll = lat(wl);
    const qq = (arr, f) => (arr.length ? arr[Math.min(arr.length - 1, Math.floor(f * arr.length))] : null);
    const start = Date.parse(meta.startedAt);
    const wallSeries = (() => {
      const so = [...wo.values()].map(a => (a.wallMs - start) / 1000).sort((a, b) => a - b);
      const sl = [...wl.values()].map(a => (a.wallMs - start) / 1000).sort((a, b) => a - b);
      const endW = Math.max(1, so[so.length - 1] || 0, sl[sl.length - 1] || 0);
      const st = Math.max(0.1, endW / 300), out = [];
      for (let t = 0, i = 0, j = 0; t <= endW + st; t += st) {
        while (i < so.length && so[i] <= t) i++;
        while (j < sl.length && sl[j] <= t) j++;
        out.push({ t: +t.toFixed(2), ours: i, old: j });
      }
      return out;
    })();
    realtime = {
      paired: diffs.length, oursFirst: diffs.filter(x => x > 0).length, oldFirst: diffs.filter(x => x < 0).length, same: diffs.filter(x => x === 0).length,
      diffMedianMs: qq(diffs, 0.5),
      latency: { ours: { median: qq(lo, 0.5), p95: qq(lo, 0.95), max: lo[lo.length - 1] ?? null }, old: { median: qq(ll, 0.5), p95: qq(ll, 0.95), max: ll[ll.length - 1] ?? null } },
      buckets: [['old first', -Infinity, 0], ['same ms', 0, 1], ['1–10 ms', 1, 10], ['10–100 ms', 10, 100], ['100 ms – 1 s', 100, 1000], ['over 1 s', 1000, Infinity]]
        .map(([label, lo2, hi]) => ({ label, n: diffs.filter(x => (lo2 === 0 ? x === 0 : x >= lo2 && x < hi) && !(lo2 === -Infinity && x >= 0)).length })),
      wallSeries,
    };
    realtime.buckets[0].n = diffs.filter(x => x < 0).length;
    realtime.buckets[1].n = diffs.filter(x => x === 0).length;
  }
  // engine time used so far, per second of traffic (from stats.jsonl)
  const st = readJsonl(path.join(dir, 'stats.jsonl')).filter(p => p.old);
  const k = Math.max(1, Math.ceil(st.length / 300));
  const engine = st.filter((_, i) => i % k === 0 || i === st.length - 1).map(p => ({ t: p.s, ours: p.ours.engineS, old: p.old.engineS, MB: p.MB }));
  summary.realtime = realtime ? { paired: realtime.paired, oursFirst: realtime.oursFirst, oldFirst: realtime.oldFirst, diffMedianMs: realtime.diffMedianMs,
    latencyOurs: realtime.latency.ours.median, latencyOld: realtime.latency.old.median } : null;
  return { summary, realtime, buckets, series, engine, signatures: sigs.slice(0, 40), onlyOurs: only(ours, fo, fl), onlyOld: only(old, fl, fo) };
}

function compareRun(root, id) {
  const dir = runPath(root, id);
  const f = path.join(dir, 'compare.json');
  const meta = JSON.parse(fs.readFileSync(path.join(dir, 'meta.json'), 'utf8'));
  if (meta.status !== 'running' && fs.existsSync(f)) return JSON.parse(fs.readFileSync(f, 'utf8'));
  return computeCompare(dir);
}

function runStats(root, id) {
  const all = readJsonl(path.join(runPath(root, id), 'stats.jsonl'));
  const step = Math.max(1, Math.ceil(all.length / 600));
  return all.filter((_, i) => i % step === 0 || i === all.length - 1);
}

function runMeta(root, id) { return JSON.parse(fs.readFileSync(path.join(runPath(root, id), 'meta.json'), 'utf8')); }

module.exports = { RunLog, listRuns, queryAlerts, compareRun, runStats, runMeta };
