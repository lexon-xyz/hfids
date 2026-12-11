'use strict';
// Stress test: the same recording is replayed at rising speeds, through ONE
// system at a time (so the two do not share memory bandwidth and caches),
// alternating which system goes first. Every speed can be repeated.
//
// Per run it measures:
//   keeps up        did the system finish the traffic when the replay ended?
//                   (lag = time it still needed after the last packet; a
//                   system keeps up if lag <= max(0.5 s, 5% of the replay))
//   alert delay     time from handing over a second of traffic to the alert
//   step delay      time from handing over a second of traffic until that
//                   second was fully processed
//   capacity        traffic MB / total processing time (at maximum speed this
//                   is the throughput of the whole IDS)
//   engine time     time spent in the pattern-matching engine
//   alerts          and a fingerprint of the unique alerts, to check that
//                   both systems raised exactly the same alerts
// Results: logs/stress/<id>.json
const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');
const { pcapRecords, splitFlows } = require('./pcap');

const q = (a, f) => (a.length ? a[Math.min(a.length - 1, Math.floor(f * a.length))] : null);
const med = a => { const s = a.filter(x => x != null).sort((x, y) => x - y); return s.length ? s[Math.floor((s.length - 1) / 2)] : null; };

class Stress {
  constructor(monitor) { this.mon = monitor; this.running = false; this.cur = null; this.meta = null; this.results = []; }

  // train: 'half' = the hyper regions are trained on the connections of the
  // first half of the recording and the test replays only the other half
  // (no connection in both: the standard train/test protocol, the same for
  // both systems); 'default' = keep the regions trained at start-up and
  // replay the whole recording.
  // baseline: 'engine' = the old system is this IDS with the Hyperflex engine
  // (only the engine differs); 'original' = the old system is the IDS as it was
  // before this work: Hyperflex engine and NO short-pattern filter (short
  // patterns inside the automata), so the gain includes the filter.
  start({ file, speeds = [10, 25, 50, 100, 200, 'max'], reps = 1, train = 'half', baseline = 'engine', oldRegion = 'best' }) {
    const mon = this.mon;
    if (this.running) throw new Error('a stress test is already running');
    if (mon.state === 'running' || mon.state === 'finishing') throw new Error('stop the sensor first');
    if (mon.state === 'starting') throw new Error('the IDS is still starting');
    const full = path.resolve(mon.root, file || '');
    if (!fs.existsSync(full)) throw new Error(`recording not found: ${file}`);
    // 'auto': measure both capacities first, then replay at fixed shares of the
    // old system's capacity, so the test brackets the point where it falls behind
    this.auto = speeds === 'auto';
    speeds = this.auto ? ['max'] : speeds.map(s => (s === 'max' ? 'max' : +s)).filter(s => s === 'max' || s > 0);
    if (!speeds.length) throw new Error('choose at least one speed');
    reps = Math.max(1, Math.min(5, +reps | 0));
    this.baseline = baseline === 'original' ? 'original' : 'engine';
    // oldRegion: 'best' = Hyperflex at its own best region size (63 states);
    // 'same' = Hyperflex at our engine's size (15 states): equal settings, but
    // not Hyperflex's best, so the page labels it
    this.oldRegion = oldRegion === 'same' ? mon.region : mon.regionOld;
    const raw = fs.readFileSync(full);
    const all = [...pcapRecords(raw)];
    this.full = full;
    if (train === 'half') {
      const sp = splitFlows(all);
      this.recs = sp.test;
      this.training = { mode: 'half', cut: sp.cut, trainFlows: sp.trainFlows, testFlows: sp.testFlows,
        trainMB: sp.train.reduce((n, r) => n + r.data.length, 0) / 1e6, file: path.basename(full) };
    } else {
      this.recs = all;
      this.training = { mode: 'default', file: mon.pool.training ? mon.pool.training.file : null };
    }
    const bytes = this.recs.reduce((n, r) => n + r.data.length, 0);
    const captureSec = this.recs.length ? this.recs[this.recs.length - 1].ts - this.recs[0].ts : 0;
    const d = new Date(), p = n => String(n).padStart(2, '0');
    this.meta = { id: `${d.getFullYear()}${p(d.getMonth() + 1)}${p(d.getDate())}-${p(d.getHours())}${p(d.getMinutes())}${p(d.getSeconds())}`,
      startedAt: d.toISOString(), file: path.basename(full), MB: bytes / 1e6, packets: this.recs.length, captureSec, speeds, reps,
      cpu: os.cpus()[0].model.trim(), cores: os.cpus().length, workers: mon.pool.size, kernel: mon.features.bestKernel, avx512vbmi: mon.features.avx512vbmi,
      rules: mon.summary ? mon.summary.rules : null, engine: { ours: `chunk-parallel (L=${mon.engine.L}, ${mon.region} states)`,
        old: this.baseline === 'original' ? `original IDS: Hyperflex (${this.oldRegion} states), no short-pattern filter` : `Hyperflex (${this.oldRegion} states)` },
      baseline: this.baseline, auto: this.auto,
      training: this.training, region: { ours: mon.region, old: this.oldRegion, oldBest: mon.regionOld }, shortMax: mon.summary ? mon.summary.shortMax : null };
    this.plan = [];
    for (let r = 1; r <= (this.auto ? 1 : reps); r++) speeds.forEach((sp, i) => {
      const order = (r + i) % 2 ? ['ours', 'old'] : ['old', 'ours'];   // alternate who goes first
      for (const sys of order) this.plan.push({ rep: r, speed: sp, sys });
    });
    this.results = []; this.done = 0; this.step = null; this.stopped = false; this.running = true; this.error = null; this.expanded = false;
    mon.setStep('Stress test running');
    this.loop().catch(async e => { this.error = e.message; try { await this.restoreTraining(); } catch { /* reported below */ } this.finish('error'); });
  }

  stop() {
    if (!this.running) return;
    this.stopped = true;
    if (this.cur) this.cur.abort = true;
    this.mon.setStep('Stopping: the worker that is busy finishes its current step, then the live training is restored');
  }

  // automatic mode, after the first capacity runs: the remaining plan
  expand() {
    const m = this.meta, cap = sys => med(this.results.filter(r => r.sys === sys && r.speed === 'max').map(r => r.capacityMBps));
    const ref = cap('old'), rate1x = m.MB / Math.max(1e-9, m.captureSec);   // MB/s at real time
    const speeds = [0.6, 0.85, 1.0, 1.15, 1.3].map(f => +((f * ref) / rate1x).toFixed(2)).filter(x => x > 0);
    m.speeds = [...new Set(speeds), 'max'];
    m.levels = { referenceMBps: ref, shares: [0.6, 0.85, 1.0, 1.15, 1.3] };
    for (let r = 1; r <= m.reps; r++) m.speeds.forEach((sp, i) => {
      if (sp === 'max' && r === 1) return;   // already measured
      const order = (r + i) % 2 ? ['ours', 'old'] : ['old', 'ours'];
      for (const sys of order) this.plan.push({ rep: r, speed: sp, sys });
    });
  }

  async loop() {
    const pool = this.mon.pool;
    if (this.training.mode === 'half') {
      const t = this.training;
      this.retrained = true;   // set first: a stop during training must restore it too
      await pool.retrain(this.full, t.cut, (i, n) => this.mon.setStep(`Training hyper regions on the first half of ${t.file} (${t.trainFlows} connections): worker ${i + 1} of ${n}`), () => this.stopped);
      this.mon.setStep('Stress test running');
    }
    if (this.baseline === 'original') {
      const t = this.training;
      this.origBuilt = true;
      await pool.setOriginal(true, { pcap: t.mode === 'half' ? this.full : this.mon.trainPcap, cut: t.mode === 'half' ? t.cut : null, region: this.mon.regionOld },
        (i, n) => this.mon.setStep(`Building the original IDS (no short-pattern filter) for comparison: worker ${i + 1} of ${n}`), () => this.stopped);
      this.mon.setStep('Stress test running');
    }
    for (let k = 0; k < this.plan.length; k++) {
      const step = this.plan[k];
      if (this.stopped) break;
      this.step = step;
      this.mon.emit('change');
      const r = await this.one(step.sys, step.speed);
      if (!r) break;
      r.rep = step.rep;
      this.results.push(r);
      this.done++;
      if (this.auto && !this.expanded && this.results.filter(x => x.speed === 'max').length === 2) { this.expanded = true; this.expand(); }
      await new Promise(res => setTimeout(res, 300));   // let the machine settle between runs
    }
    await this.restoreTraining();
    this.finish(this.stopped ? 'stopped' : 'finished');
  }

  // back to the regions the live monitor was started with
  async restoreTraining() {
    if (this.origBuilt) { this.origBuilt = false; await this.mon.pool.setOriginal(false); }
    if (!this.retrained) return;
    this.retrained = false;
    const tp = this.mon.trainPcap;
    if (tp && fs.existsSync(tp)) await this.mon.pool.retrain(tp, null, (i, n) => this.mon.setStep(`Restoring the live training (${path.basename(tp)}): worker ${i + 1} of ${n}`));
  }

  // one run: the whole recording through one system (all pool workers use its engine)
  one(sys, speed) {
    const mon = this.mon, pool = mon.pool, recs = this.recs;
    mon.consumer = this;
    pool.begin(sys === 'ours' ? { name: 'chunked', L: mon.engine.L, region: mon.region } : { name: 'hyperflex', region: this.oldRegion, orig: this.baseline === 'original' });
    const st = { sys, speed, tickLat: [], alertLat: [], keys: new Set(), alerts: 0, ns: 0, bytes: 0,
      lastId: 0, startWall: Date.now(), lastSentWall: 0, maxPending: 0, finalId: null };
    return new Promise(resolve => {
      this.cur = { st, resolve };
      const t0 = recs.length ? recs[0].ts : 0, wall0 = Date.now();
      let i = 0, nextTick = t0 + 1;
      const send = (now, all) => {
        st.lastId = pool.tick(now, all).id;
        st.maxPending = Math.max(st.maxPending, pool.pending());
        return st.lastId;
      };
      const step = () => {
        if (!this.cur) return;
        if (this.cur.abort) { this.cur = null; resolve(null); return; }
        if (speed === 'max' && pool.pending() > 12) { setTimeout(step, 1); return; }   // capacity: keep the workers busy, memory bounded
        const budgetEnd = Date.now() + 30;
        const limitTs = speed === 'max' ? Infinity : t0 + ((Date.now() - wall0) / 1000) * speed;
        while (i < recs.length && recs[i].ts <= limitTs) {
          if (recs[i].ts >= nextTick) {
            send(nextTick, false);
            while (recs[i].ts >= nextTick) nextTick += 1;
            if (speed === 'max') break;
          }
          pool.push(recs[i++]);
          if ((i & 255) === 0 && Date.now() > budgetEnd) break;
        }
        if (i >= recs.length) { st.finalId = send(recs.length ? recs[recs.length - 1].ts : 0, true); st.lastSentWall = Date.now(); return; }
        setTimeout(step, speed === 'max' ? 0 : 5);
      };
      setTimeout(step, 0);
    });
  }

  onAlerts(alerts) {
    const st = this.cur && this.cur.st;
    if (!st) return;
    for (const a of alerts) { st.alerts++; if (!st.keys.has(a.key)) { st.keys.add(a.key); st.alertLat.push(a.latencyMs); } }
  }

  onStats(s) { const st = this.cur && this.cur.st; if (st) { st.ns += s.scanNs; st.bytes += s.bytes; } }

  // a tick is done when every worker has finished it
  onTick(t) {
    const st = this.cur && this.cur.st;
    if (!st) return;
    st.tickLat.push(t.doneAt - t.sentAt);
    if (t.id === st.finalId) {
      st.doneWall = t.doneAt;
      const { resolve } = this.cur;
      this.cur = null;
      resolve(this.summarize(st));
    }
  }

  fail(e) { this.error = e.message; this.stopped = true; if (this.cur) { const { resolve } = this.cur; this.cur = null; resolve(null); } }

  summarize(st) {
    const m = this.meta;
    st.tickLat.sort((a, b) => a - b); st.alertLat.sort((a, b) => a - b);
    const replayS = st.speed === 'max' ? (st.lastSentWall - st.startWall) / 1000 : m.captureSec / st.speed;
    const totalS = (st.doneWall - st.startWall) / 1000, lagS = (st.doneWall - st.lastSentWall) / 1000;
    return {
      sys: st.sys, speed: st.speed,
      offeredMBps: st.speed === 'max' ? null : m.MB / replayS,
      keepsUp: st.speed === 'max' ? null : lagS <= Math.max(0.5, 0.05 * replayS),
      totalS, lagS, capacityMBps: m.MB / totalS,
      stepDelayMs: { median: q(st.tickLat, 0.5), p95: q(st.tickLat, 0.95), max: st.tickLat[st.tickLat.length - 1] ?? null },
      alertDelayMs: { median: q(st.alertLat, 0.5), p95: q(st.alertLat, 0.95) },
      engineS: st.ns / 1e9, scannedMB: st.bytes / 1e6, alerts: st.alerts, unique: st.keys.size, maxPending: st.maxPending,
      fingerprint: crypto.createHash('sha1').update([...st.keys].sort().join('\n')).digest('hex').slice(0, 12),
    };
  }

  finish(status) {
    this.running = false; this.cur = null; this.recs = null; this.mon.consumer = null;
    if (this.meta) {
      this.meta.status = status; this.meta.endedAt = new Date().toISOString();
      const out = { ...this.meta, error: this.error || null, results: this.results, summary: summarize(this.meta, this.results) };
      const dir = path.join(this.mon.root, 'logs', 'stress');
      fs.mkdirSync(dir, { recursive: true });
      fs.writeFileSync(path.join(dir, `${this.meta.id}.json`), JSON.stringify(out, null, 1));
      this.lastId = this.meta.id;
    }
    this.mon.setStep(status === 'finished' ? 'Stress test finished' : status === 'error' ? `Stress test failed: ${this.error}` : 'Stress test stopped');
  }

  status() {
    if (!this.meta) return null;
    const total = this.auto && !this.expanded ? 2 + 10 * this.meta.reps + 2 * (this.meta.reps - 1) : this.plan.length;
    return { running: this.running, id: this.meta.id, done: this.done, total, step: this.running ? this.step : null,
      meta: this.meta, summary: summarize(this.meta, this.results), error: this.error };
  }
}

// medians over repetitions, per speed and system; headline numbers
function summarize(meta, results) {
  const rows = [];
  for (const sp of meta.speeds) {
    const row = { speed: sp, offeredMBps: null };
    for (const sys of ['ours', 'old']) {
      const rs = results.filter(r => r.speed === sp && r.sys === sys);
      if (!rs.length) { row[sys] = null; continue; }
      row.offeredMBps = rs[0].offeredMBps;
      const ups = rs.filter(r => r.keepsUp).length;
      row[sys] = { runs: rs.length, keepsUp: sp === 'max' ? null : ups * 2 > rs.length || (ups * 2 === rs.length && ups > 0),
        alertP95: med(rs.map(r => r.alertDelayMs.p95)), alertMedian: med(rs.map(r => r.alertDelayMs.median)),
        stepP95: med(rs.map(r => r.stepDelayMs.p95)), lagS: med(rs.map(r => r.lagS)), engineS: med(rs.map(r => r.engineS)),
        capacityMBps: med(rs.map(r => r.capacityMBps)), alerts: rs[0].alerts, unique: rs[0].unique, fingerprints: [...new Set(rs.map(r => r.fingerprint))] };
    }
    // same alerts in both systems at this speed (every repetition)
    const pairs = results.filter(r => r.speed === sp);
    const fp = new Set(pairs.map(r => r.fingerprint));
    row.identical = pairs.length ? fp.size === 1 : null;
    rows.push(row);
  }
  const head = {};
  for (const sys of ['ours', 'old']) {
    const ok = rows.filter(r => r.speed !== 'max' && r[sys] && r[sys].keepsUp);
    const best = ok.sort((a, b) => b.speed - a.speed)[0];
    const mx = rows.find(r => r.speed === 'max' && r[sys]);
    const eng = rows.filter(r => r[sys]).map(r => r[sys].engineS);
    head[sys] = { maxSustainedSpeed: best ? best.speed : null, maxSustainedMBps: best ? best.offeredMBps : null,
      capacityMBps: mx ? mx[sys].capacityMBps : null, engineS: med(eng) };
  }
  const allIdentical = rows.every(r => r.identical !== false);
  return { rows, head, allIdentical, engineSpeedup: head.ours.engineS && head.old.engineS ? head.old.engineS / head.ours.engineS : null,
    capacitySpeedup: head.ours.capacityMBps && head.old.capacityMBps ? head.ours.capacityMBps / head.old.capacityMBps : null };
}

function listStress(root) {
  const dir = path.join(root, 'logs', 'stress');
  if (!fs.existsSync(dir)) return [];
  return fs.readdirSync(dir).filter(f => f.endsWith('.json')).map(f => {
    try { const j = JSON.parse(fs.readFileSync(path.join(dir, f), 'utf8')); delete j.results; return j; } catch { return null; }
  }).filter(Boolean).sort((a, b) => (a.startedAt < b.startedAt ? 1 : -1));
}

function readStress(root, id) {
  if (!/^[\w-]+$/.test(id)) throw new Error('bad id');
  return JSON.parse(fs.readFileSync(path.join(root, 'logs', 'stress', `${id}.json`), 'utf8'));
}

module.exports = { Stress, listStress, readStress };
