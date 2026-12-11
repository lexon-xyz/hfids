'use strict';
// The IDS core.
//  1. build: every rule's fast pattern goes into the pattern list of its
//     (context type, buffer) pair; each list becomes one compiled PatternSet
//     (groups of N patterns, one DFA + hyper region per group).
//  2. scan: every buffer of every context is scanned with its list using the
//     chosen engine (dfa | hyperflex | chunked | auto).
//  3. confirm: rules whose fast pattern matched are checked completely
//     (all contents with nocase/offset/depth/startswith/endswith, negations,
//     flow direction, ports, application protocol) -> alerts.
const { PatternSet, ShortFilter } = require('./engine');

const APP_PORTS = { smtp: [25, 465, 587], ftp: [21], rdp: [3389], smb: [139, 445], telnet: [23], imap: [143, 993],
  pop3: [110, 995], dcerpc: [135], sip: [5060, 5061], dns: [53], 'ftp-data': null };

class IDS {
  // shortMax: fast patterns of at most this many bytes are not put into the
  // automata but checked by a separate short-pattern filter (Buffer.indexOf).
  // Such patterns match almost everywhere: in the automata they make every
  // chunk fall back and produce most of all matches. The filter is part of
  // the IDS, so both systems (both engines) use it. 0 = off.
  constructor(rules, { groupSize = 200, region = 63, shortMax = 2 } = {}) {
    this.rules = rules;
    this.lists = new Map();
    this.shortMax = shortMax;
    this.region = region;
    const t0 = Date.now();
    rules.forEach((r, ri) => {
      const types = r.ctx === 'ip' ? ['tcp', 'udp'] : [r.ctx];
      for (const t of types) {
        const lk = `${t}\t${r.fast.key}`;
        let L = this.lists.get(lk);
        if (!L) { L = { ctx: t, key: r.fast.key, set: new PatternSet(), ids: new Map(), pidRules: [], patterns: [], short: [], shortIds: new Map() }; this.lists.set(lk, L); }
        const pk = (r.fast.nocase ? 'i' : 's') + r.fast.bytes.toString('hex');
        if (r.fast.bytes.length <= shortMax) {
          let sp = L.shortIds.get(pk);
          if (sp === undefined) {
            sp = L.short.length;
            L.short.push({ variants: caseVariants(r.fast.bytes, r.fast.nocase), len: r.fast.bytes.length, rules: [] });
            L.shortIds.set(pk, sp);
          }
          L.short[sp].rules.push(ri);
          continue;
        }
        let pid = L.ids.get(pk);
        if (pid === undefined) {
          pid = L.set.add(r.fast.bytes, r.fast.nocase);
          L.ids.set(pk, pid); L.pidRules.push([]); L.patterns.push({ bytes: r.fast.bytes, nocase: r.fast.nocase });
        }
        L.pidRules[pid].push(ri);
      }
    });
    for (const L of this.lists.values()) {
      if (L.patterns.length) L.info = L.set.compile({ groupSize, region });
      else { L.set.free(); L.set = null; L.info = { patterns: 0, groups: 0, states: 0, tableBytes: 0 }; }
      L.maxLen = Math.max(L.patterns.reduce((m, x) => Math.max(m, x.bytes.length), 0),
        L.short.reduce((m, x) => Math.max(m, x.len), 0));   // overlap for live stream pieces
      if (L.short.length) L.shortTab = new ShortFilter(L.short.map(sp => sp.variants));
    }
    this.buildMs = Date.now() - t0;
  }

  // release the native automata and filters (the IDS cannot be used afterwards)
  free() {
    for (const L of this.lists.values()) { if (L.set) { L.set.free(); L.set = null; } if (L.shortTab) { L.shortTab.free(); L.shortTab = null; } }
  }

  summary() {
    let patterns = 0, groups = 0, states = 0, bytes = 0, short = 0;
    for (const L of this.lists.values()) { patterns += L.info.patterns; groups += L.info.groups; states += L.info.states; bytes += L.info.tableBytes; short += L.short.length; }
    return { rules: this.rules.length, lists: this.lists.size, patterns, shortPatterns: short, shortMax: this.shortMax, groups, states, tableMB: +(bytes / 1e6).toFixed(1), buildMs: this.buildMs };
  }

  // Profile-guided regions: count DFA state visits on training traffic
  // (every buffer of every list), then rebuild every list's regions.
  // reset: forget earlier training first (training on different traffic).
  train(traffic, { region = 63, maxBytesPerList = 64 << 20, reset = false } = {}) {
    const t0 = Date.now();
    if (reset) for (const L of this.lists.values()) if (L.set) L.set.untrain();
    const seen = new Map();
    for (const { L, b } of this.work(traffic)) {
      if (!L.set) continue;
      const n = seen.get(L) || 0;
      if (n >= maxBytesPerList) continue;
      const part = b.length > maxBytesPerList - n ? b.subarray(0, maxBytesPerList - n) : b;
      L.set.train(part);
      seen.set(L, n + part.length);
    }
    for (const L of this.lists.values()) if (L.set) L.set.setRegion('profile', region);
    this.region = region;
    this.trainMs = Date.now() - t0;
    let bytes = 0;
    for (const v of seen.values()) bytes += v;
    return { lists: seen.size, bytes, ms: this.trainMs };
  }

  // Rebuild every hyper region with at most `region` states from the training
  // counts (BFS where a group saw no training), e.g. to run the old system at
  // its own best size and ours at its own. Matches do not change, only speed.
  setRegion(region) {
    if (region === this.region) return;
    for (const L of this.lists.values()) if (L.set) L.set.setRegion('profile', region);
    this.region = region;
  }

  // the (list, context, buffer) work items for a traffic object
  // (live stream pieces: only the new bytes plus an overlap; skip = overlap length)
  *work(traffic) {
    for (const L of this.lists.values())
      for (const c of traffic.ctx[L.ctx]) {
        if (c.scanBuf) {
          const { buf, skip } = c.scanBuf(L.key, L.maxLen);
          if (buf && buf.length > skip) yield { L, c, b: buf, skip };
        } else {
          const b = c.get(L.key);
          if (b && b.length) yield { L, c, b, skip: 0 };
        }
      }
  }

  // engine: { mode, L, threads, par, kernel, autoMin } ; mode 'auto' = chunked for buffers >= autoMin
  run(traffic, engine = {}, { verify = false, onAlert = null } = {}) {
    const e = { mode: 'auto', L: 64, threads: 1, par: 'chunks', kernel: 'auto', autoMin: 4096, ...engine };
    const st = { buffers: 0, bytes: 0, scanNs: 0, chunkedBuffers: 0, chunkedBytes: 0, chunks: 0, fallbackChunks: 0,
      exits: 0, hfBytes: 0, matches: 0, candidates: 0, alerts: 0, verified: 0, mismatches: 0, shortNs: 0, shortHits: 0, byList: {} };
    const alerts = [];
    const fire = (ri, c) => {
      const r = this.rules[ri];
      if (c.fired) { if (c.fired.has(ri)) return; c.fired.add(ri); }   // live: once per connection direction / transaction
      if (r.noalert) return;
      const a = makeAlert(r, c);
      alerts.push(a);
      if (onAlert) onAlert(a);
    };
    // Live stream pieces: rules whose fast pattern matched in an earlier piece
    // but whose other contents had not arrived yet are checked again first.
    for (const list of Object.values(traffic.ctx))
      for (const c of list) {
        if (!c.pending || !c.pending.size) continue;
        for (const ri of [...c.pending]) if (this.contentsOk(this.rules[ri], c)) { c.pending.delete(ri); fire(ri, c); }
      }
    for (const { L, c, b, skip } of this.work(traffic)) {
      const cand = new Set();
      st.buffers++; st.bytes += b.length;
      const bl = st.byList[`${L.ctx}:${L.key}`] ||= { buffers: 0, bytes: 0, ns: 0 };
      bl.buffers++; bl.bytes += b.length;
      if (L.set) {
        const mode = e.mode === 'auto' ? (b.length >= e.autoMin ? 'chunked' : 'hyperflex') : e.mode;
        const res = L.set.scan(b, { ...e, mode });
        const s = res.stats;
        st.scanNs += s.ns; st.matches += skip ? res.end.filter(e => e >= skip).length : res.pid.length;
        if (mode === 'chunked') { st.chunkedBuffers++; st.chunkedBytes += s.bytes; st.chunks += s.chunks; st.fallbackChunks += s.fallbackChunks; }
        if (mode === 'hyperflex') { st.exits += s.exits; st.hfBytes += s.bytes; }
        bl.ns += s.ns;
        if (verify && mode !== 'hyperflex') {
          const ref = L.set.scan(b, { mode: 'hyperflex' });
          st.verified++;
          if (!sameMatches(ref, res)) st.mismatches++;
        }
        // a match that ends inside the overlap was found by the previous piece
        for (let i = 0; i < res.pid.length; i++) if (res.end[i] >= skip) for (const ri of L.pidRules[res.pid[i]]) cand.add(ri);
      }
      if (L.short.length) {
        // short-pattern filter: only "occurs in the new bytes?" is needed (match end >= skip),
        // counted as engine time, the same for both systems
        const t = process.hrtime.bigint();
        if (oldShort) {
          for (const sp of L.short) {
            const from = Math.max(0, skip - sp.len + 1);
            if (sp.variants.some(v => b.indexOf(v, from) >= 0)) { st.shortHits++; for (const ri of sp.rules) cand.add(ri); }
          }
        } else for (const k of L.shortTab.scan(b, skip)) { st.shortHits++; for (const ri of L.short[k].rules) cand.add(ri); }
        const ns = Number(process.hrtime.bigint() - t);
        st.shortNs += ns; st.scanNs += ns; bl.ns += ns;
      }
      if (!cand.size) continue;
      st.candidates += cand.size;
      for (const ri of cand) {
        const r = this.rules[ri];
        if (c.fired && c.fired.has(ri)) continue;
        if (!this.headerOk(r, c)) continue;
        if (!this.contentsOk(r, c)) { if (c.pending) c.pending.add(ri); continue; }   // live: more data may still come
        fire(ri, c);
      }
    }
    st.alerts = alerts.length;
    return { alerts, stats: st };
  }

  confirm(r, c) { return this.headerOk(r, c) && this.contentsOk(r, c); }

  // direction, application protocol and ports: do not change as data arrives
  headerOk(r, c) {
    if (c.type === 'tcp') {
      if (r.dir && r.dir !== c.dir) return false;
      if (!appMatches(r.app, c)) return false;
    }
    return portsMatch(r, c);
  }

  contentsOk(r, c) {
    for (const ct of r.contents) {
      const found = contentFound(ct, c);
      if (found === ct.neg) return false;
    }
    return true;
  }
}

function appMatches(app, c) {
  if (app === 'http' || app === 'http1') return c.app === 'http';
  if (app === 'tls' || app === 'ssl') return c.app === 'tls';
  if (app === 'ssh') return c.app === 'ssh';
  const ports = APP_PORTS[app];
  if (ports) return ports.includes(c.sport) || ports.includes(c.dport);
  return true;
}

// header ports, oriented in the direction of the inspected data
function portsMatch(r, c) {
  let sp = c.sport, dp = c.dport;
  if (c.type === 'http' && r.dir === 'toclient') { sp = c.dport; dp = c.sport; }
  const P = r.ports;
  return (P.sport(sp) && P.dport(dp)) || (P.bidir && P.sport(dp) && P.dport(sp));
}

function contentFound(ct, c) {
  const hay = ct.nocase ? c.lower(ct.key) : c.get(ct.key);
  if (!hay) return false;
  const needle = ct.nocase ? (ct.lowerBytes ||= lowerB(ct.bytes)) : ct.bytes;
  if (ct.startswith) return hay.length >= needle.length && hay.subarray(0, needle.length).equals(needle);
  if (ct.endswith) return hay.length >= needle.length && hay.subarray(hay.length - needle.length).equals(needle);
  const from = ct.offset || 0, to = ct.depth ? from + ct.depth : hay.length;
  const i = hay.indexOf(needle, from);
  return i >= 0 && i + needle.length <= to;
}

// The short-pattern filter (src/engine.js ShortFilter, in C) reads a buffer once
// for all 0-2 byte patterns of a list. HFIDS_OLD_SHORT=1: the earlier filter,
// one Buffer.indexOf per pattern spelling (same result, for comparison).
const oldShort = process.env.HFIDS_OLD_SHORT === '1';

// every upper/lower-case spelling of a short pattern (at most 2^shortMax)
function caseVariants(bytes, nocase) {
  let out = [Buffer.from(bytes)];
  if (!nocase) return out;
  for (let i = 0; i < bytes.length; i++) {
    const ch = bytes[i], lo = ch >= 65 && ch <= 90 ? ch + 32 : ch, up = ch >= 97 && ch <= 122 ? ch - 32 : ch;
    if (lo === up) continue;
    out = out.flatMap(v => { const a = Buffer.from(v), b = Buffer.from(v); a[i] = lo; b[i] = up; return [a, b]; });
  }
  return out;
}

function lowerB(b) { const o = Buffer.from(b); for (let i = 0; i < o.length; i++) if (o[i] >= 65 && o[i] <= 90) o[i] += 32; return o; }

function sameMatches(a, b) {
  if (a.pid.length !== b.pid.length) return false;
  for (let i = 0; i < a.pid.length; i++) if (a.pid[i] !== b.pid[i] || a.end[i] !== b.end[i]) return false;
  return true;
}

function makeAlert(r, c) {
  const proto = c.type === 'udp' || c.type === 'dns' ? 'UDP' : 'TCP';
  const [src, sport, dst, dport] = c.type === 'http' && r.dir === 'toclient' ? [c.dst, c.dport, c.src, c.sport] : [c.src, c.sport, c.dst, c.dport];
  return { ts: c.ts, gid: r.gid, sid: r.sid, rev: r.rev, msg: r.msg, classtype: r.classtype, priority: r.priority, source: r.source,
    proto, src, sport, dst, dport, ctx: c.type };
}

function formatAlert(a) {
  const d = new Date(a.ts * 1000);
  const p = (n, w = 2) => String(n).padStart(w, '0');
  const t = `${p(d.getUTCMonth() + 1)}/${p(d.getUTCDate())}/${d.getUTCFullYear()}-${p(d.getUTCHours())}:${p(d.getUTCMinutes())}:${p(d.getUTCSeconds())}.${p(Math.round((a.ts % 1) * 1e6), 6)}`;
  const host = (ip, port) => (ip.includes(':') ? `[${ip}]:${port}` : `${ip}:${port}`);
  return `${t}  [**] [${a.gid}:${a.sid}:${a.rev}] ${a.msg} [**] [Classification: ${a.classtype || 'none'}] [${a.source}] {${a.proto}} ${host(a.src, a.sport)} -> ${host(a.dst, a.dport)}`;
}

module.exports = { IDS, formatAlert, sameMatches };
