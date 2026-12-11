'use strict';
// The sensor behind the console. It reads packets (a network interface, or a
// recording for a demo) and hands them to a pool of IDS workers, one per
// processor core (src/pool.js): every connection goes to one worker, chosen by
// a hash of its addresses, and the workers inspect their connections in
// parallel.
//
//   packets ─► sensor ─► pool ─┬─► worker 1: FlowTable ─► engine ─► alerts
//                              ├─► worker 2: …
//                              └─► worker N: …
//
// The live monitor runs our system (chunk-parallel engine). The comparison
// (src/stress.js) uses the same pool, once with each engine.
// Every alert carries the real time it was raised and its delay (from the
// moment that second of traffic was handed over).
const fs = require('fs');
const os = require('os');
const path = require('path');
const { EventEmitter } = require('events');
const { pcapRecords } = require('./pcap');
const { cpuFeatures } = require('./engine');
const { LiveCapture } = require('./capture');
const { RunLog } = require('./runlog');
const { Pool } = require('./pool');
const { Stress } = require('./stress');

const HISTORY = 120, FEED = 60;

class Monitor extends EventEmitter {
  constructor({ root, ruleSets = ['et', 'snort'], region = 'auto', trainPcap = null, groupSize = 200, workers = null }) {
    super();
    this.root = root; this.ruleSets = ruleSets; this.groupSize = groupSize; this.trainPcap = trainPcap; this.poolSize = workers;
    this.features = cpuFeatures();
    // each system at its own best measured hyper-region size: ours 15 states
    // without AVX-512 VBMI (63 with it), the old system (Hyperflex) 63
    this.region = region === 'auto' ? (this.features.avx512vbmi ? 63 : 15) : +region;
    this.regionOld = region === 'auto' ? 63 : +region;
    this.state = 'starting'; this.step = 'Starting'; this.error = null;
    this.engine = { name: 'chunked', L: 64, verify: false };   // chunk length: best measured (bench, largeFiles)
    this.stress = new Stress(this);
    this.consumer = null;
    this.reset();
  }

  reset() {
    this.c = { packets: 0, bytesIn: 0 };
    this.a = { alerts: 0, first: new Map(), lat: [], latSorted: [], feed: [], scanNs: 0, bytes: 0, chunks: 0, fallbackChunks: 0, verified: 0, mismatches: 0 };
    this.history = []; this.last = null;
    this.bySid = new Map(); this.bySev = {}; this.bySrc = new Map();
    this.source = null; this.progress = null; this.startedAt = null; this.endedAt = null;
    this.lastTs = 0; this.t0 = null;
  }

  setStep(step) { this.step = step; this.emit('change'); }

  // ---------------------------------------------------------------- start-up
  init() {
    this.pool = new Pool({ root: this.root, ruleSets: this.ruleSets, region: this.region, groupSize: this.groupSize, trainPcap: this.trainPcap, size: this.poolSize });
    this.setStep(`Starting ${this.pool.size} IDS workers`);
    this.pool.on('progress', step => this.setStep(`${step} (${this.pool.size} workers)`));
    this.pool.on('alerts', (alerts, m) => this.consumer && this.consumer.onAlerts(alerts, m));
    this.pool.on('stats', st => this.consumer && this.consumer.onStats(st));
    this.pool.on('tick', t => this.consumer && this.consumer.onTick(t));
    this.pool.on('error', e => (this.consumer === this ? this.fail(e) : this.stress.fail(e)));
    return this.pool.init().then(() => {
      this.summary = this.pool.summary; this.training = this.pool.training;
      this.state = 'ready'; this.setStep('Ready: choose a mode and press Start');
    }).catch(e => { this.state = 'error'; this.error = e.message; this.setStep('Start-up failed'); });
  }

  setEngine(opts) {
    if (opts.name && ['chunked', 'hyperflex', 'dfa'].includes(opts.name)) this.engine.name = opts.name;
    if (opts.L) this.engine.L = Math.max(4, Math.min(4096, +opts.L | 0));
    if (opts.verify !== undefined) this.engine.verify = !!opts.verify;
    if (this.pool && this.consumer === this) this.pool.setEngine(this.engine);
    this.emit('change');
  }

  // ---------------------------------------------------------------- start / stop
  start(opts) {
    if (this.state === 'starting') throw new Error('the IDS is still starting');
    if (this.stress.running) throw new Error('a comparison is running');
    if (opts.mode === 'offline' && !fs.existsSync(path.resolve(this.root, opts.file || ''))) throw new Error(`capture file not found: ${opts.file}`);
    if (opts.mode === 'online' && !opts.backend) throw new Error('choose a network adapter');
    if (this.state === 'running' || this.state === 'finishing') this.abort();
    this.reset();
    this.error = null;
    this.consumer = this;
    this.pool.begin({ ...this.engine });
    this.mode = opts.mode; this.startedAt = Date.now(); this.state = 'running';
    if (opts.mode === 'offline') this.startOffline(opts); else this.startOnline(opts);
    const e = this.engine;
    this.log = new RunLog(this.root, {
      mode: opts.mode, source: this.source, setup: 'live', workers: this.pool.size,
      systems: { ours: { name: 'Our system', engine: e.name === 'chunked' ? `chunk-parallel (L=${e.L})` : e.name }, old: null },
      rules: this.summary.rules, patterns: this.summary.patterns, cpu: os.cpus()[0].model.trim(), kernel: this.features.bestKernel,
    });
    this.sampler = setInterval(() => this.sample(), 1000);
    this.sample();
    this.emit('change');
  }

  stop(reason = 'Stopped') {
    if (this.state !== 'running') return;
    if (this.capture) { this.capture.removeAllListeners(); this.capture.stop(); this.capture = null; }
    clearInterval(this.pump); clearTimeout(this.timer);
    this.finalTick(reason);
  }

  // hand over everything that is left, then wait until every worker is done
  finalTick(reason) {
    this.state = 'finishing'; this.finishReason = reason;
    this.setStep('Finishing: inspecting what is left');
    this.finalId = this.pool.tick(this.lastTs, true).id;
    this.finishTimer = setTimeout(() => this.finish(`${reason} (not all workers finished in time)`), 120000);
  }

  abort() {
    if (this.capture) { this.capture.removeAllListeners(); this.capture.stop(); this.capture = null; }
    clearInterval(this.pump); clearTimeout(this.timer); clearTimeout(this.finishTimer); clearInterval(this.sampler);
    this.closeLog('stopped', 'replaced by a new run');
  }

  finish(reason) {
    if (this.state !== 'finishing' && this.state !== 'running') return;
    clearTimeout(this.finishTimer); clearInterval(this.sampler);
    this.sample();
    this.state = 'finished'; this.endedAt = Date.now();
    this.closeLog('finished', reason);
    this.consumer = null;
    this.setStep(reason);
  }

  fail(e) {
    if (this.capture) { this.capture.removeAllListeners(); this.capture.stop(); this.capture = null; }
    clearInterval(this.pump); clearTimeout(this.timer); clearTimeout(this.finishTimer); clearInterval(this.sampler);
    this.state = 'error'; this.error = e.message; this.endedAt = Date.now();
    this.closeLog('error', e.message);
    this.consumer = null;
    this.setStep('Stopped with an error');
  }

  closeLog(status, reason) {
    if (!this.log) return;
    const a = this.a, f = this.pool.flows();
    this.log.finish({ status, reason, captureSec: this.t0 === null ? 0 : this.lastTs - this.t0, highAlerts: this.bySev[1] || 0,
      totals: { packets: this.c.packets, MB: this.c.bytesIn / 1e6, connections: f.tcpFlows,
        ours: { alerts: a.alerts, engineS: a.scanNs / 1e9, scannedMB: a.bytes / 1e6, latencyMedianMs: q(a.latSorted, 0.5), latencyP95Ms: q(a.latSorted, 0.95) }, old: null } });
    this.lastLogId = this.log.id;
    this.log = null;
  }

  // ---------------------------------------------------------------- pool results (live run)
  onAlerts(alerts) {
    const A = this.a;
    for (const a of alerts) {
      A.alerts++;
      if (!A.first.has(a.key)) { A.first.set(a.key, a.wallMs); A.lat.push(a.latencyMs); }
      if (this.log) this.log.alert('ours', a);
      A.feed.push(a);
      if (A.feed.length > FEED) A.feed.shift();
      const s = this.bySid.get(a.sid) || { sid: a.sid, msg: a.msg, classtype: a.classtype, severity: a.severity, count: 0 };
      s.count++; this.bySid.set(a.sid, s);
      this.bySev[a.severity] = (this.bySev[a.severity] || 0) + 1;
      this.bySrc.set(a.src, (this.bySrc.get(a.src) || 0) + 1);
    }
  }

  onStats(st) {
    const A = this.a;
    A.scanNs += st.scanNs; A.bytes += st.bytes; A.chunks += st.chunks; A.fallbackChunks += st.fallbackChunks;
    A.verified += st.verified; A.mismatches += st.mismatches;
  }

  onTick(t) { if (t.all && t.id === this.finalId && this.state === 'finishing') this.finish(this.finishReason); }

  feed(rec) {
    this.c.packets++;
    this.c.bytesIn += rec.data.length;
    if (this.t0 === null) this.t0 = rec.ts;
    if (rec.ts > this.lastTs) this.lastTs = rec.ts;
    this.pool.push(rec);
  }

  // ---------------------------------------------------------------- recording (demo)
  startOffline({ file, speed = 'max' }) {
    const full = path.resolve(this.root, file);
    const raw = fs.readFileSync(full);
    const recs = [...pcapRecords(raw)];
    const run = this.pool.run;
    this.source = { kind: 'file', label: path.basename(full), size: raw.length, packets: recs.length, speed };
    this.progress = { done: 0, total: recs.length, captureSec: recs.length ? recs[recs.length - 1].ts - recs[0].ts : 0, atSec: 0 };
    this.setStep(speed === 'max' ? 'Replaying the recording as fast as possible' : `Replaying the recording at ${speed}× real speed`);
    const t0 = recs.length ? recs[0].ts : 0, wall0 = Date.now();
    let i = 0, nextTick = t0 + 1;
    const step = () => {
      if (run !== this.pool.run || this.state !== 'running') return;
      if (speed === 'max' && this.pool.pending() > 12) { this.timer = setTimeout(step, 2); return; }
      const budgetEnd = Date.now() + 40;
      const limitTs = speed === 'max' ? Infinity : t0 + ((Date.now() - wall0) / 1000) * +speed;
      while (i < recs.length && recs[i].ts <= limitTs) {
        if (recs[i].ts >= nextTick) {
          this.pool.tick(nextTick);
          while (recs[i].ts >= nextTick) nextTick += 1;
          if (speed === 'max') break;
        }
        this.feed(recs[i++]);
        if ((i & 255) === 0 && Date.now() > budgetEnd) break;
      }
      this.progress.done = i;
      this.progress.atSec = i ? recs[i - 1].ts - t0 : 0;
      if (i >= recs.length) { this.finalTick('Finished: whole recording inspected'); return; }
      this.timer = setTimeout(step, speed === 'max' ? 0 : 50);
    };
    this.timer = setTimeout(step, 0);
  }

  // ---------------------------------------------------------------- network interface
  startOnline({ backend, id, label }) {
    const cap = this.capture = new LiveCapture({ backend, id });
    this.source = { kind: 'live', label: label || id, backend };
    this.setStep(backend === 'pktmon' ? 'Capturing live traffic (pktmon, 2-second slices)' : `Capturing live traffic (${backend})`);
    let lastRecv = Date.now();
    const run = this.pool.run;
    cap.on('records', recs => { lastRecv = Date.now(); for (const r of recs) this.feed(r); });
    cap.on('error', e => { if (this.pool.run === run) this.fail(e); });
    cap.on('end', () => { if (this.state === 'running' && this.pool.run === run) this.stop('Capture ended'); });
    this.pump = setInterval(() => { if (this.t0 !== null) this.pool.tick(this.lastTs + (Date.now() - lastRecv) / 1000); }, 500);
    try { cap.start(); } catch (e) { this.fail(e); }
  }

  // ---------------------------------------------------------------- once per second
  sample() {
    const c = this.c, t = Date.now(), A = this.a;
    const prev = this.last || { t, bytesIn: 0, packets: 0, alerts: 0 };
    const dt = Math.max(0.001, (t - prev.t) / 1000);
    this.history.push({ t, inMBps: Math.max(0, c.bytesIn - prev.bytesIn) / 1e6 / dt, pps: Math.max(0, c.packets - prev.packets) / dt, alertsPs: Math.max(0, A.alerts - prev.alerts) / dt });
    if (this.history.length > HISTORY) this.history.shift();
    this.last = { t, bytesIn: c.bytesIn, packets: c.packets, alerts: A.alerts };
    A.latSorted = A.lat.slice().sort((x, y) => x - y);
    if (this.log && this.t0 !== null) {
      this.log.stat({ s: +(this.lastTs - this.t0).toFixed(1), wall: new Date(t).toISOString(), packets: c.packets, MB: +(c.bytesIn / 1e6).toFixed(3),
        ours: { alerts: A.alerts, engineS: A.scanNs / 1e9, scannedMB: A.bytes / 1e6, pending: this.pool.pending() }, old: null });
    }
    this.emit('change');
  }

  status() {
    const c = this.c, A = this.a, f = this.pool ? this.pool.flows() : {};
    const top = [...this.bySid.values()].sort((x, y) => y.count - x.count).slice(0, 10);
    return {
      state: this.state, step: this.step, error: this.error, mode: this.mode || null,
      source: this.source, progress: this.progress,
      elapsedMs: this.startedAt ? (this.endedAt || Date.now()) - this.startedAt : 0,
      system: { rules: this.summary ? this.summary.rules : null, summary: this.summary || null, region: this.region, workers: this.pool ? this.pool.size : null,
        kernel: this.features.bestKernel, avx2: this.features.avx2, avx512vbmi: this.features.avx512vbmi, training: this.training },
      engine: this.engine,
      counters: { ...c, flowsDone: f.tcpFlows || 0, http: f.http || 0, dns: f.dns || 0, tls: f.tls || 0, liveScans: f.liveScans || 0,
        alerts: A.alerts, scanNs: A.scanNs, scanBytes: A.bytes, chunks: A.chunks, fallbackChunks: A.fallbackChunks, verified: A.verified, mismatches: A.mismatches },
      flowsActive: f.active || 0, history: this.history, topRules: top, distinctRules: this.bySid.size, compare: null,
      live: { alerts: A.alerts, unique: A.first.size, latMedian: q(A.latSorted, 0.5), latP95: q(A.latSorted, 0.95), engineS: A.scanNs / 1e9,
        searchMBps: A.scanNs ? (A.bytes / 1e6) / (A.scanNs / 1e9) : null, bySev: this.bySev, sources: this.bySrc.size, pending: this.pool ? this.pool.pending() : 0,
        topSrc: [...this.bySrc.entries()].sort((x, y) => y[1] - x[1]).slice(0, 8).map(([ip, n]) => ({ ip, n })),
        feed: A.feed.slice().reverse().slice(0, 50) },
      runLog: this.log ? this.log.id : this.lastLogId || null,
      stress: this.stress.status(),
    };
  }
}

function q(sorted, f) { return sorted.length ? sorted[Math.min(sorted.length - 1, Math.floor(f * sorted.length))] : null; }

module.exports = { Monitor };
