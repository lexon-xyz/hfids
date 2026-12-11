'use strict';
// One complete IDS in its own thread (worker_threads), so that our system and
// the old system run at the same time on different processor cores and the
// time at which each raises an alert can be compared fairly.
//
// main -> worker: init | reset | packets | tick | engine
// worker -> main: progress | ready | step | error
//
// Both workers run the identical pipeline (FlowTable with live inspection,
// same rules); only the pattern-matching engine differs.
const { parentPort, workerData } = require('worker_threads');
const fs = require('fs');
const path = require('path');
const { loadRules } = require('./rules');
const { IDS } = require('./ids');
const { FlowTable, loadTraffic } = require('./traffic');
const { pcapRecords, splitFlows } = require('./pcap');

const ENGINES = { chunked: 'auto', hyperflex: 'hyperflex', dfa: 'dfa' };
const { system, shard = 0, root, ruleSets, region, groupSize, trainPcap, shortMax = 2 } = workerData;
let ids, orig = null, rules, classes, flows, nextLive = 0, t0 = null, run = 0;
let engine = { ...workerData.engine };

const cur = () => (engine.orig ? orig : ids);
const post = m => parentPort.postMessage({ sys: system, shard, ...m });

function init() {
  post({ type: 'progress', step: 'Loading rules (ET Open + Snort community)' });
  ({ rules } = loadRules(ruleSets, root));
  classes = loadClassifications(root);
  post({ type: 'progress', step: `Building automata for ${rules.length.toLocaleString('en')} rules` });
  ids = new IDS(rules, { groupSize, region, shortMax });
  let training = null;
  if (trainPcap && fs.existsSync(trainPcap)) {
    post({ type: 'progress', step: `Training hyper regions on ${path.basename(trainPcap)}` });
    const tr = ids.train(loadTraffic(trainPcap), { region });
    training = { file: path.basename(trainPcap), bytes: tr.bytes };
  }
  post({ type: 'ready', summary: ids.summary(), training });
}

function record(a, clock, wall, sentAt) {
  const cl = classes[a.classtype] || {};
  return {
    key: `${a.ctx}|${a.src}:${a.sport}>${a.dst}:${a.dport}|${a.sid}`,
    t: +(clock - t0).toFixed(3), time: new Date(a.ts * 1000).toISOString(), detected: new Date(clock * 1000).toISOString(),
    wall: new Date(wall).toISOString(), wallMs: wall, latencyMs: wall - sentAt,
    sid: a.sid, gid: a.gid, rev: a.rev, msg: a.msg, classtype: a.classtype || null, category: cl.text || null,
    severity: a.priority || cl.priority || 3, src: a.src, sport: a.sport, dst: a.dst, dport: a.dport, proto: a.proto, app: a.ctx, ruleset: a.source,
  };
}

parentPort.on('message', m => {
  try {
    if (m.type === 'reset') { run = m.run; if (m.engine) engine = { ...m.engine }; if (engine.orig && !orig) throw new Error('original IDS not built'); cur().setRegion(engine.region || region); flows = new FlowTable({ live: true }); nextLive = 0; t0 = m.t0 ?? null; return; }
    if (m.type === 'engine') { Object.assign(engine, m.engine); return; }
    // retrain the hyper regions: on the connections of `pcap` that start before
    // `cut` (cut null: the whole file); earlier training is forgotten
    if (m.type === 'train') {
      const t = Date.now();
      let recs = [...pcapRecords(fs.readFileSync(m.pcap))];
      if (m.cut != null) recs = splitFlows(recs, m.cut).train;
      const tr = ids.train(loadTraffic(recs), { region, reset: true });
      recs = null;
      post({ type: 'trained', id: m.id, bytes: tr.bytes, ms: Date.now() - t });
      return;
    }
    // the original IDS (before this work: no short-pattern filter, short patterns
    // in the automata), trained on the same traffic; built only for a comparison
    // against it and freed afterwards (rules are shared, only the automata are new)
    if (m.type === 'orig') {
      const t = Date.now();
      if (orig) { orig.free(); orig = null; }
      if (m.on) {
        orig = new IDS(rules, { groupSize, region: m.region, shortMax: 0 });
        if (m.pcap && fs.existsSync(m.pcap)) {
          let recs = [...pcapRecords(fs.readFileSync(m.pcap))];
          if (m.cut != null) recs = splitFlows(recs, m.cut).train;
          orig.train(loadTraffic(recs), { region: m.region });
          recs = null;
        }
      }
      post({ type: 'trained', id: m.id, ms: Date.now() - t, orig: !!orig });
      return;
    }
    if (m.run !== run || !flows) return;
    if (m.type === 'packets') {
      for (const r of m.recs) {
        if (t0 === null) t0 = r.ts;
        flows.addRecord({ ts: r.ts, link: r.link, data: Buffer.from(r.data.buffer, r.data.byteOffset, r.data.byteLength) });
      }
      return;
    }
    if (m.type === 'tick') {
      if (m.t0 != null) t0 = m.t0;
      const clock = m.all ? flows.lastTs : m.now;
      const liveTick = !m.all && clock >= nextLive;   // open connections: once per second of capture time
      if (liveTick) nextLive = clock + 0.999;
      const ctx = flows.take(m.all ? { all: true } : { now: m.now });
      if (liveTick) flows.inspectOpen(ctx);
      const n = ctx.tcp.length + ctx.udp.length + ctx.http.length + ctx.dns.length + ctx.tls.length;
      const alerts = [];
      let stats = null;
      if (n && t0 !== null) {
        stats = cur().run({ ctx }, { mode: ENGINES[engine.name], L: engine.L, threads: engine.threads || 1, autoMin: 4096 },
          { verify: !!engine.verify && engine.name !== 'hyperflex', onAlert: a => alerts.push(record(a, clock, Date.now(), m.sentAt)) }).stats;
        delete stats.byList;
      }
      post({ type: 'step', run, id: m.id, all: !!m.all, alerts, stats, flows: { ...flows.stats, active: flows.active }, doneAt: Date.now() });
    }
  } catch (e) { post({ type: 'error', error: e.stack || e.message }); }
});

function loadClassifications(dir) {
  const out = {};
  for (const f of ['data/rules/et-open/rules/classification.config', 'data/rules/snort3-community/classification.config']) {
    const p = path.join(dir, f);
    if (!fs.existsSync(p)) continue;
    for (const line of fs.readFileSync(p, 'utf8').split(/\r?\n/)) {
      const mm = line.match(/^config classification:\s*([^,]+),([^,]+),\s*(\d+)/);
      if (mm && !out[mm[1].trim()]) out[mm[1].trim()] = { text: mm[2].trim(), priority: +mm[3] };
    }
  }
  return out;
}

try { init(); } catch (e) { post({ type: 'error', error: e.stack || e.message }); }
