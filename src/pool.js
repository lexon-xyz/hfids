'use strict';
// A pool of IDS workers (src/worker.js), one per processor core. Every
// connection goes to one worker, chosen by a hash of its addresses and ports
// (the same for both directions), so the workers inspect different
// connections in parallel: the usual way a multi-core IDS scales.
//
// A run uses one engine in all workers: our chunk-parallel engine or the old
// one (Hyperflex). The workers hold identical automata, so the comparison can
// use the same pool for both systems, one after the other.
//
//   pool.begin(engine)     start a run (resets every worker)
//   pool.push(rec)         a packet; goes to its connection's worker
//   pool.tick(now, all)    "inspect up to now" to every worker -> { id, sentAt }
//   events: 'alerts' (alerts, msg)  'stats' (stats)  'tick' ({ id, sentAt, doneAt, all })
const os = require('os');
const path = require('path');
const { Worker } = require('worker_threads');
const { EventEmitter } = require('events');
const { decode } = require('./pcap');

function defaultSize() {
  const cores = os.cpus().length;
  const byMemory = Math.floor((os.freemem() - 1.5e9) / 0.55e9);   // about 0.5 GB per worker (rules + automata)
  return Math.max(1, Math.min(cores - 1, byMemory, 16));
}

// FNV-1a over the connection's endpoints, sorted so both directions match
function shardOf(rec, n) {
  if (n === 1) return 0;
  const p = decode(rec);
  if (!p) return 0;
  const a = `${p.src}|${p.sport}`, b = `${p.dst}|${p.dport}`;
  const k = a < b ? `${a}|${b}|${p.proto}` : `${b}|${a}|${p.proto}`;
  let h = 2166136261;
  for (let i = 0; i < k.length; i++) h = Math.imul(h ^ k.charCodeAt(i), 16777619);
  return (h >>> 0) % n;
}

class Pool extends EventEmitter {
  constructor({ root, ruleSets, region, groupSize, trainPcap, size }) {
    super();
    this.opts = { root, ruleSets, region, groupSize, trainPcap };
    this.size = size || defaultSize();
    this.run = 0; this.tickId = 0;
  }

  init() {
    this.workers = [];
    return Promise.all(Array.from({ length: this.size }, (_, shard) => new Promise((resolve, reject) => {
      const w = new Worker(path.join(__dirname, 'worker.js'), { workerData: { ...this.opts, shard, system: 'pool', engine: { name: 'chunked', L: 64 } } });
      this.workers.push(w);
      w.on('message', m => {
        if (m.type === 'ready') { if (shard === 0) { this.summary = m.summary; this.training = m.training; } resolve(); }
        else if (m.type === 'progress') { if (shard === 0) this.emit('progress', m.step); }
        else if (m.type === 'error') { if (!this.ready) reject(new Error(m.error)); else this.emit('error', new Error(m.error)); }
        else if (m.type === 'step') this.onStep(m);
        else if (m.type === 'trained') { const f = this.trainWait && this.trainWait[shard]; if (f) { this.trainWait[shard] = null; f(m); } }
      });
      w.on('error', e => (this.ready ? this.emit('error', e) : reject(e)));
    }))).then(() => { this.ready = true; });
  }

  begin(engine) {
    this.run++; this.tickId = 0; this.t0 = null;
    this.ack = new Array(this.size).fill(0);
    this.flowStats = new Array(this.size).fill(null);
    this.batches = Array.from({ length: this.size }, () => []);
    this.open = new Map();
    for (const w of this.workers) w.postMessage({ type: 'reset', run: this.run, engine });
    return this.run;
  }

  // Retrain every worker's hyper regions (one worker at a time: each loads the
  // recording, and memory is limited). cut null = the whole file.
  async retrain(pcap, cut = null, onProgress = null, shouldStop = null) {
    this.trainWait = new Array(this.size).fill(null);
    let last = null;
    for (let i = 0; i < this.size; i++) {
      if (shouldStop && shouldStop()) break;
      if (onProgress) onProgress(i, this.size);
      last = await new Promise(res => { this.trainWait[i] = res; this.workers[i].postMessage({ type: 'train', pcap, cut, id: i }); });
    }
    return last;
  }

  // build (on) or free (off) the original IDS in every worker, one at a time
  async setOriginal(on, { pcap = null, cut = null, region = 63 } = {}, onProgress = null, shouldStop = null) {
    this.trainWait = new Array(this.size).fill(null);
    for (let i = 0; i < this.size; i++) {
      if (shouldStop && shouldStop()) break;
      if (onProgress) onProgress(i, this.size);
      await new Promise(res => { this.trainWait[i] = res; this.workers[i].postMessage({ type: 'orig', on, pcap, cut, region, id: i }); });
    }
  }

  setEngine(engine) { for (const w of this.workers) w.postMessage({ type: 'engine', engine }); }

  push(rec) { if (this.t0 == null) this.t0 = rec.ts; this.batches[shardOf(rec, this.size)].push(rec); }

  tick(now, all = false) {
    const id = ++this.tickId, sentAt = Date.now();
    this.open.set(id, { id, sentAt, left: this.size, doneAt: 0, all });
    this.workers.forEach((w, i) => {
      const recs = this.batches[i];
      this.batches[i] = [];
      if (recs.length) {   // one ArrayBuffer per batch: cheap to copy to the worker
        let total = 0;
        for (const r of recs) total += r.data.length;
        const ab = new ArrayBuffer(total), u8 = new Uint8Array(ab), out = [];
        let off = 0;
        for (const r of recs) { u8.set(r.data, off); out.push({ ts: r.ts, link: r.link, data: new Uint8Array(ab, off, r.data.length) }); off += r.data.length; }
        w.postMessage({ type: 'packets', run: this.run, recs: out });
      }
      w.postMessage({ type: 'tick', run: this.run, id, now, all, sentAt, t0: this.t0 });   // common time origin
    });
    return { id, sentAt };
  }

  // ticks that not every worker has finished
  pending() { return this.ack ? this.tickId - Math.min(...this.ack) : 0; }

  flows() {
    const s = { tcpFlows: 0, active: 0, http: 0, dns: 0, tls: 0, liveScans: 0, liveBytes: 0 };
    for (const f of this.flowStats || []) if (f) for (const k of Object.keys(s)) s[k] += f[k] || 0;
    return s;
  }

  onStep(m) {
    if (m.run !== this.run) return;
    this.ack[m.shard] = m.id;
    this.flowStats[m.shard] = m.flows;
    if (m.stats) this.emit('stats', m.stats);
    if (m.alerts.length) this.emit('alerts', m.alerts, m);
    const t = this.open.get(m.id);
    if (!t) return;
    t.left--; t.doneAt = Math.max(t.doneAt, m.doneAt);
    if (t.left === 0) { this.open.delete(m.id); this.emit('tick', t); }
  }
}

module.exports = { Pool, defaultSize };
