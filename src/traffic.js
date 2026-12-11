'use strict';
// Turns a capture into inspection contexts, the objects rules are evaluated on:
//   tcp  one reassembled TCP stream direction        buffer: pkt
//   udp  one UDP datagram                            buffer: pkt
//   http one HTTP/1.x transaction (request+response)  buffers: http.uri, req.hdr:user-agent, ...
//   dns  one DNS query                               buffer: dns.query
//   tls  one TLS ClientHello                          buffer: tls.sni
// Every context has get(key) that returns the buffer for a canonical key
// (with optional transforms, e.g. "dns.query|dotprefix"), or null.
const fs = require('fs');
const zlib = require('zlib');
const { pcapRecords, decode } = require('./pcap');

const SYN = 2, ACK = 16;
const MAX_BODY = 64 << 20;

// ------------------------------------------------------------ transforms
function lowerBuf(b) {
  const o = Buffer.from(b);
  for (let i = 0; i < o.length; i++) if (o[i] >= 65 && o[i] <= 90) o[i] += 32;
  return o;
}
function urlDecode(b) {
  const o = Buffer.alloc(b.length);
  let w = 0;
  for (let i = 0; i < b.length; i++) {
    if (b[i] === 0x25 && i + 2 < b.length) {
      const h = parseInt(String.fromCharCode(b[i + 1], b[i + 2]), 16);
      if (!Number.isNaN(h) && /[0-9a-fA-F]{2}/.test(String.fromCharCode(b[i + 1], b[i + 2]))) { o[w++] = h; i += 2; continue; }
    }
    o[w++] = b[i] === 0x2b && false ? 0x20 : b[i];
  }
  return o.subarray(0, w);
}
const WS = new Set([0x20, 0x09, 0x0a, 0x0d, 0x0b, 0x0c]);
const TRANSFORM = {
  dotprefix: b => Buffer.concat([Buffer.from('.'), b]),
  to_lowercase: lowerBuf,
  url_decode: urlDecode,
  strip_whitespace: b => Buffer.from(b.filter(x => !WS.has(x))),
  compress_whitespace: b => {
    const o = [];
    for (const x of b) { if (WS.has(x)) { if (!WS.has(o[o.length - 1])) o.push(0x20); } else o.push(x); }
    return Buffer.from(o);
  },
  header_lowercase: b => Buffer.from(b.toString('latin1').replace(/^([^:\r\n]+):/gm, (m, n) => n.toLowerCase() + ':'), 'latin1'),
  strip_pseudo_headers: b => Buffer.from(b.toString('latin1').replace(/^:[^\r\n]*\r\n/gm, ''), 'latin1'),
};

// context base: caches buffers per key, applies transforms
class Ctx {
  constructor(type, meta) { Object.assign(this, meta); this.type = type; this.cache = new Map(); }
  get(key) {
    if (this.cache.has(key)) return this.cache.get(key);
    const parts = key.split('|');
    let b = this.base(parts[0]);
    if (b && parts.length > 1) for (const t of parts.slice(1)) b = TRANSFORM[t] ? TRANSFORM[t](b) : b;
    this.cache.set(key, b || null);
    return b || null;
  }
  lower(key) {                    // lower-cased copy, for nocase checks
    const k = key + '#lower';
    if (!this.cache.has(k)) { const b = this.get(key); this.cache.set(k, b ? lowerBuf(b) : null); }
    return this.cache.get(k);
  }
  base(k) { return k === 'pkt' ? this.payload : null; }

  // Live stream inspection: the part of a stream buffer that still has to be
  // scanned. `from` is where the previous scan ended. The piece starts
  // overlap = maxLen - 1 bytes earlier, so a pattern that crosses the old
  // boundary is still found; matches that end before `skip` lie wholly in
  // old bytes and were reported by the previous scan. Without `from` (or for
  // a transform that changes lengths) the whole buffer is scanned.
  scanBuf(key, maxLen) {
    const parts = key.split('|');
    if (!this.from || parts[0] !== 'pkt' || !parts.slice(1).every(t => LENGTH_KEEPING.has(t))) return { buf: this.get(key), skip: 0 };
    const start = Math.max(0, this.from - Math.max(0, maxLen - 1));
    let b = this.payload.subarray(start);
    for (const t of parts.slice(1)) b = TRANSFORM[t](b);
    return { buf: b, skip: this.from - start };
  }
}
const LENGTH_KEEPING = new Set(['to_lowercase', 'header_lowercase']);

// ------------------------------------------------------------ TCP reassembly
function assemble(segs, isn) {
  if (segs.length === 0) return { data: Buffer.alloc(0), gaps: 0 };
  const base = isn ?? segs.reduce((m, s) => (((s.seq - m) | 0) < 0 ? s.seq : m), segs[0].seq);
  const list = [];
  for (const s of segs) {
    const rel = (s.seq - base) >>> 0;
    if (rel < 0x80000000) list.push({ rel, data: s.data });
  }
  list.sort((a, b) => a.rel - b.rel);
  const parts = [];
  let pos = 0, gaps = 0;
  for (const s of list) {
    const e = s.rel + s.data.length;
    if (e <= pos) continue;                       // retransmission / overlap
    if (s.rel > pos) { gaps++; pos = s.rel; }      // missing bytes: skip over the hole
    parts.push(s.data.subarray(pos - s.rel));
    pos = e;
  }
  return { data: Buffer.concat(parts), gaps };
}

// ------------------------------------------------------------ HTTP
const METHOD_RE = /^(GET|POST|HEAD|PUT|DELETE|OPTIONS|PATCH|CONNECT|TRACE|PROPFIND|PROPPATCH|MKCOL|COPY|MOVE|LOCK|UNLOCK|SEARCH|REPORT|SUBSCRIBE|NOTIFY|M-SEARCH) /;

function parseHead(buf, pos) {
  const e = buf.indexOf('\r\n\r\n', pos, 'latin1');
  if (e < 0 || e - pos > 65536) return null;
  const head = buf.subarray(pos, e + 4);
  const lineEnd = head.indexOf('\r\n');
  const line = head.subarray(0, lineEnd).toString('latin1');
  const headers = [];
  for (const l of head.subarray(lineEnd + 2, head.length - 4).toString('latin1').split('\r\n')) {
    const k = l.indexOf(':');
    if (k > 0) headers.push([l.slice(0, k), l.slice(k + 1).trim()]);
  }
  return { line, headers, rawHeaders: head.subarray(lineEnd + 2), head, next: e + 4 };
}

const hdr = (h, n) => { const v = h.headers.filter(([k]) => k.toLowerCase() === n).map(([, v]) => v); return v.length ? v.join(', ') : null; };

// body at pos: returns { body, next }
function readBody(buf, pos, h, untilClose) {
  const te = (hdr(h, 'transfer-encoding') || '').toLowerCase();
  if (te.includes('chunked')) {
    const parts = [];
    let p = pos, done = false;
    while (p < buf.length) {
      const le = buf.indexOf('\r\n', p, 'latin1');
      if (le < 0) break;
      const n = parseInt(buf.subarray(p, le).toString('latin1').split(';')[0].trim(), 16);
      if (Number.isNaN(n)) break;
      p = le + 2;
      if (n === 0) { const t = buf.indexOf('\r\n\r\n', p - 2, 'latin1'); p = t >= 0 ? t + 4 : buf.length; done = t >= 0; break; }
      parts.push(buf.subarray(p, Math.min(p + n, buf.length)));
      p += n + 2;
    }
    return { body: Buffer.concat(parts), next: Math.min(p, buf.length), complete: done };
  }
  // complete: the whole body has arrived (used by live inspection)
  const cl = parseInt(hdr(h, 'content-length') || '', 10);
  if (!Number.isNaN(cl) && cl >= 0) return { body: buf.subarray(pos, Math.min(pos + cl, buf.length)), next: Math.min(pos + cl, buf.length), complete: pos + cl <= buf.length };
  if (untilClose) return { body: buf.subarray(pos), next: buf.length, complete: false }; // ends when the connection closes
  return { body: Buffer.alloc(0), next: pos, complete: true };
}

function decodeBody(body, h) {
  const ce = (hdr(h, 'content-encoding') || '').toLowerCase();
  if (!body.length || !ce) return body;
  const opt = { finishFlush: zlib.constants.Z_SYNC_FLUSH, maxOutputLength: MAX_BODY };
  try {
    if (ce.includes('gzip')) return zlib.gunzipSync(body, opt);
    if (ce.includes('deflate')) { try { return zlib.inflateSync(body, opt); } catch { return zlib.inflateRawSync(body, opt); } }
    if (ce.includes('br')) return zlib.brotliDecompressSync(body, { maxOutputLength: MAX_BODY });
  } catch { /* keep the raw body if decoding fails */ }
  return body;
}

// final=false (live inspection of an open connection): bodies that are not
// complete yet are not decompressed (they are decoded once, when complete).
// req.end / resp.end: where the transaction ends in cli / srv.
function parseHttp(cli, srv, final = true) {
  const txs = [];
  for (let p = 0; p < cli.length;) {
    const h = parseHead(cli, p);
    if (!h || !METHOD_RE.test(h.line)) break;
    const [method, uri = '', proto = ''] = h.line.split(' ');
    const b = readBody(cli, h.next, h, false);
    txs.push({ req: { ...h, method, uri, proto, body: b.body, raw: cli.subarray(p, b.next), complete: b.complete, end: b.next }, resp: null });
    if (b.next <= p) break;
    p = b.next;
  }
  let i = 0;
  for (let p = 0; p < srv.length && i < txs.length;) {
    const h = parseHead(srv, p);
    if (!h || !/^HTTP\/\d(\.\d)? \d{3}/.test(h.line)) break;
    const code = +h.line.split(' ')[1];
    const m = h.line.match(/^\S+ \d{3} ?(.*)$/);
    const noBody = txs[i].req.method === 'HEAD' || (code >= 100 && code < 200) || code === 204 || code === 304;
    const b = noBody ? { body: Buffer.alloc(0), next: h.next, complete: true } : readBody(srv, h.next, h, true);
    const resp = { ...h, code: String(code), msg: m ? m[1] : '', proto: h.line.split(' ')[0],
      body: b.complete || final ? decodeBody(b.body, h) : b.body, raw: srv.subarray(p, b.next), complete: b.complete, end: b.next };
    if (code >= 200 || code < 100) txs[i++].resp = resp; // 1xx interim responses do not end the transaction
    if (b.next <= p) break;
    p = b.next;
  }
  return txs;
}

class HttpCtx extends Ctx {
  base(k) {
    const { req, resp } = this.tx;
    const side = k.startsWith('req.') ? req : k.startsWith('resp.') ? resp : null;
    const B = s => (s == null ? null : Buffer.from(s, 'latin1'));
    switch (k) {
      case 'http.uri': return urlDecode(Buffer.from(req.uri, 'latin1'));
      case 'http.uri.raw': return B(req.uri);
      case 'http.method': return B(req.method);
      case 'http.request_line': return B(req.line);
      case 'http.response_line': return resp && B(resp.line);
      case 'http.request_body': return req.body;
      case 'http.response_body': return resp && resp.body;
      case 'http.stat_code': return resp && B(resp.code);
      case 'http.stat_msg': return resp && B(resp.msg);
      case 'req.host': { const h = hdr(req, 'host'); return h && B(h.toLowerCase().replace(/:\d+$/, '')); }
      default: break;
    }
    if (!side) return null;
    const sub = k.slice(k.indexOf('.') + 1);
    const cookie = side === req ? 'cookie' : 'set-cookie';
    if (sub === 'header') return B(side.headers.filter(([n]) => n.toLowerCase() !== cookie).map(([n, v]) => `${n}: ${v}\r\n`).join(''));
    if (sub === 'header.raw') return side.rawHeaders;
    if (sub === 'header_names') return B('\r\n' + side.headers.map(([n]) => n).join('\r\n') + '\r\n\r\n');
    if (sub === 'start') return side.head;
    if (sub === 'protocol') return B(side.proto);
    if (sub === 'cookie') return B(hdr(side, cookie));
    if (sub === 'raw') return side.raw;
    if (sub.startsWith('hdr:')) return B(hdr(side, sub.slice(4)));
    return null;
  }
}

// ------------------------------------------------------------ DNS / TLS
function dnsQueryName(p) {
  if (p.length < 12 || (p[2] & 0x80) || p.readUInt16BE(4) < 1) return null; // queries only
  const labels = [];
  for (let o = 12; o < p.length;) {
    const n = p[o];
    if (n === 0) return labels.length ? Buffer.from(labels.join('.'), 'latin1') : null;
    if (n & 0xc0 || o + 1 + n > p.length || labels.length > 127) return null;
    labels.push(p.subarray(o + 1, o + 1 + n).toString('latin1'));
    o += 1 + n;
  }
  return null;
}

function tlsSni(s) {
  try {
    if (s.length < 9 || s[0] !== 0x16 || s[1] !== 3 || s[5] !== 1) return null;
    let o = 9 + 2 + 32;                               // record hdr, hs hdr, version, random
    o += 1 + s[o];                                    // session id
    o += 2 + s.readUInt16BE(o);                       // cipher suites
    o += 1 + s[o];                                    // compression
    const end = Math.min(s.length, o + 2 + s.readUInt16BE(o));
    for (o += 2; o + 4 <= end;) {
      const t = s.readUInt16BE(o), l = s.readUInt16BE(o + 2);
      if (t === 0 && o + 9 <= end) { const nl = s.readUInt16BE(o + 7); return s.subarray(o + 9, o + 9 + nl); }
      o += 4 + l;
    }
  } catch { /* malformed */ }
  return null;
}

function appOf(cli) {
  if (METHOD_RE.test(cli.subarray(0, 16).toString('latin1'))) return 'http';
  if (cli[0] === 0x16 && cli[1] === 3) return 'tls';
  if (cli.subarray(0, 4).toString('latin1') === 'SSH-') return 'ssh';
  return null;
}

// ------------------------------------------------------------ incremental reassembly
// Live inspection keeps one Stream per connection direction: in-order bytes
// are appended to a growing buffer (amortised O(1) per byte, nothing is
// re-assembled), together with a lower-cased copy for nocase matching.
// Out-of-order segments wait until the hole is filled; a hole that stays open
// for 2 s of capture time, or with more than 1 MB waiting behind it, is
// skipped (the bytes after it are joined on, as assemble() does).
class Stream {
  constructor() { this.base = null; this.len = 0; this.buf = Buffer.alloc(0); this.low = Buffer.alloc(0); this.wait = []; this.waitBytes = 0; this.waitSince = 0; this.gaps = 0; }
  setBase(isn) { if (this.base === null) this.base = isn; }
  get data() { return this.buf.subarray(0, this.len); }
  get lower() { return this.low.subarray(0, this.len); }
  push(seq, d, ts) {
    if (this.base === null) this.base = seq;
    const rel = (seq - this.base) >>> 0;
    if (rel >= 0x80000000 || rel + d.length <= this.len) return;   // before the start, or already have it
    if (rel <= this.len) { this.write(d.subarray(this.len - rel)); this.drain(); return; }
    this.wait.push({ rel, d }); this.waitBytes += d.length;
    if (!this.waitSince) this.waitSince = ts;
  }
  write(d) {
    const need = this.len + d.length;
    if (need > this.buf.length) {
      const cap = Math.max(need, this.buf.length * 2, 4096);
      const nb = Buffer.allocUnsafe(cap), nl = Buffer.allocUnsafe(cap);
      this.buf.copy(nb, 0, 0, this.len); this.low.copy(nl, 0, 0, this.len);
      this.buf = nb; this.low = nl;
    }
    d.copy(this.buf, this.len);
    for (let i = 0, o = this.len; i < d.length; i++, o++) { const x = d[i]; this.low[o] = x >= 65 && x <= 90 ? x + 32 : x; }
    this.len = need;
  }
  drain() {
    if (!this.wait.length) return;
    this.wait.sort((a, b) => a.rel - b.rel);
    let k = 0;
    for (; k < this.wait.length && this.wait[k].rel <= this.len; k++) {
      const w = this.wait[k];
      this.waitBytes -= w.d.length;
      if (w.rel + w.d.length > this.len) this.write(w.d.subarray(this.len - w.rel));
    }
    this.wait.splice(0, k);
    if (!this.wait.length) this.waitSince = 0;
  }
  // skip a hole that will not be filled
  settle(now, force) {
    while (this.wait.length && (force || this.waitBytes > (1 << 20) || now - this.waitSince >= 2)) {
      this.wait.sort((a, b) => a.rel - b.rel);
      const skip = this.wait[0].rel - this.len;
      this.base = (this.base + skip) >>> 0;
      for (const w of this.wait) w.rel -= skip;
      this.gaps++;
      this.drain();
    }
  }
}
const EMPTY = { data: Buffer.alloc(0), lower: Buffer.alloc(0), gaps: 0 };

// ------------------------------------------------------------ flows
// FlowTable collects decoded packets and turns finished TCP flows and UDP
// datagrams into contexts. It is used both for a whole capture file
// (loadTraffic) and for a packet stream (offline replay and live capture).
const FIN = 1, RST = 4;

class FlowTable {
  // live: open connections are inspected while they run; they can then stay
  // open longer (idle 120 s), and the rules that already alerted on an
  // address pair are remembered for `remember` seconds, so a connection that
  // resumes after it was ended does not repeat them.
  constructor({ idle, closeGrace = 2, maxFlowBytes = 64 << 20, live = false, remember = 300 } = {}) {
    idle = idle ?? (live ? 120 : 15);
    this.flows = new Map();
    this.udp = [];
    this.idle = idle; this.closeGrace = closeGrace; this.maxFlowBytes = maxFlowBytes; this.live = live;
    this.remember = remember; this.recent = new Map();
    this.stats = { packets: 0, decoded: 0, tcpFlows: 0, tcpBytes: 0, udpPackets: 0, udpBytes: 0, gaps: 0, http: 0, dns: 0, tls: 0,
      liveScans: 0, liveBytes: 0 };
    this.lastTs = 0;
  }

  get active() { return this.flows.size; }

  // one raw record ({ ts, link, data }); returns the decoded packet or null
  addRecord(rec) {
    this.stats.packets++;
    const p = decode(rec);
    if (p) this.add(p);
    return p;
  }

  add(p) {
    this.stats.decoded++;
    if (p.ts > this.lastTs) this.lastTs = p.ts;
    if (p.proto === 17) { if (p.payload.length) this.udp.push(p); return; }
    const a = `${p.src}|${p.sport}`, b = `${p.dst}|${p.dport}`;
    const key = a < b ? `${a}|${b}` : `${b}|${a}`;
    let f = this.flows.get(key);
    if (!f) {
      f = { ts: p.ts, last: p.ts, ends: {}, client: null, closed: 0, bytes: 0, key };
      this.flows.set(key, f);
      const r = this.live && this.recent.get(key);
      if (r && p.ts - r.at <= this.remember) f.carry = r;
    }
    f.last = p.ts;
    let e = f.ends[a];
    if (!e) e = f.ends[a] = { ip: p.src, port: p.sport, peerIp: p.dst, peerPort: p.dport, segs: [], isn: null, bytes: 0, fin: false };
    if (p.flags & SYN) {
      e.isn = (p.seq + 1) >>> 0;
      if (!(p.flags & ACK)) f.client = a;
      else if (!f.client) f.client = b;
      if (this.live) (e.stream ||= new Stream()).setBase(e.isn);
    }
    if (p.flags & RST) f.closed = f.closed || p.ts;
    if (p.flags & FIN) { e.fin = true; if (Object.values(f.ends).filter(x => x.fin).length >= 2) f.closed = f.closed || p.ts; }
    if (p.payload.length) {
      const seq = (p.flags & SYN) ? (p.seq + 1) >>> 0 : p.seq;
      if (this.live) (e.stream ||= new Stream()).push(seq, p.payload, p.ts);
      else e.segs.push({ seq, data: p.payload });
      e.bytes += p.payload.length; f.bytes += p.payload.length;
      f.dirty = true;
    }
  }

  // Contexts of every flow that is finished at time `now` (packet time):
  // closed (FIN both ways or RST) for closeGrace seconds, idle for `idle`
  // seconds, or larger than maxFlowBytes. all=true takes every flow.
  take({ now = this.lastTs, all = false } = {}) {
    const ctx = { tcp: [], udp: [], http: [], dns: [], tls: [] };
    for (const [key, f] of this.flows) {
      const done = all || (f.closed && now - f.closed >= this.closeGrace) || now - f.last >= this.idle || f.bytes >= this.maxFlowBytes;
      if (!done) continue;
      this.flows.delete(key);
      if (this.live) {
        this.flowLive(f, ctx, true);
        this.recent.set(key, { at: now, fired: f.live.fired, pending: f.live.pending });
      } else this.flowContexts(f, ctx);
    }
    for (const p of this.udp) this.udpContexts(p, ctx);
    this.udp = [];
    if (this.recent.size > 5000) for (const [k, r] of this.recent) if (now - r.at > this.remember) this.recent.delete(k);
    this.count(ctx);
    return ctx;
  }

  count(ctx) {
    this.stats.http += ctx.http.filter(c => !c.partial).length; this.stats.dns += ctx.dns.length; this.stats.tls += ctx.tls.length;
  }

  // client and server end of a flow
  // Without a handshake the end with the lower port is taken as the server.
  // The guess is not stored: a live inspection may see only one end so far.
  endpoints(f) {
    const keys = Object.keys(f.ends);
    let client = f.client;
    if (!client) {
      const x = f.ends[keys[0]], y = keys[1] ? f.ends[keys[1]] : null;
      client = y ? (x.port > y.port ? keys[0] : keys[1]) : (x.port > x.peerPort ? keys[0] : `${x.peerIp}|${x.peerPort}`);
    }
    const ce = f.ends[client] || null;
    const se = keys.map(k => f.ends[k]).find(e => e !== ce) || null;
    return { ce, se,
      sIp: se ? se.ip : ce.peerIp, sPort: se ? se.port : ce.peerPort,
      cIp: ce ? ce.ip : se.peerIp, cPort: ce ? ce.port : se.peerPort };
  }

  flowContexts(f, ctx) {
    const st = this.stats;
    st.tcpFlows++;
    const { ce, se, sIp, sPort, cIp, cPort } = this.endpoints(f);
    const cli = ce ? assemble(ce.segs, ce.isn) : { data: Buffer.alloc(0), gaps: 0 };
    const srv = se ? assemble(se.segs, se.isn) : { data: Buffer.alloc(0), gaps: 0 };
    st.gaps += cli.gaps + srv.gaps;
    st.tcpBytes += cli.data.length + srv.data.length;
    const app = appOf(cli.data);
    const meta = { ts: f.ts, app };
    if (cli.data.length) ctx.tcp.push(Object.assign(new Ctx('tcp', { ...meta, dir: 'toserver', src: cIp, sport: cPort, dst: sIp, dport: sPort }), { payload: cli.data }));
    if (srv.data.length) ctx.tcp.push(Object.assign(new Ctx('tcp', { ...meta, dir: 'toclient', src: sIp, sport: sPort, dst: cIp, dport: cPort }), { payload: srv.data }));
    if (app === 'http')
      for (const tx of parseHttp(cli.data, srv.data))
        ctx.http.push(new HttpCtx('http', { ts: f.ts, tx, src: cIp, sport: cPort, dst: sIp, dport: sPort }));
    if (app === 'tls') {
      const sni = tlsSni(cli.data);
      if (sni) ctx.tls.push(Object.assign(new Ctx('tls', { ts: f.ts, src: cIp, sport: cPort, dst: sIp, dport: sPort }), { sni, base(k) { return k === 'tls.sni' ? this.sni : null; } }));
    }
  }

  // ---- live stream inspection (live: true) --------------------------------
  // Contexts for the new data of every connection that is still open.
  inspectOpen(ctx) {
    const n = { http: ctx.http.length, tls: ctx.tls.length };
    for (const f of this.flows.values()) if (f.dirty) this.flowLive(f, ctx, false);
    this.stats.http += ctx.http.slice(n.http).filter(c => !c.partial).length; this.stats.tls += ctx.tls.length - n.tls;
    return ctx;
  }

  // Inspect what is new in a flow since its previous inspection:
  //  * raw stream, per direction: the new bytes (see Ctx.scanBuf), with a
  //    per-direction set of rules that already alerted, so a rule alerts at
  //    most once per connection direction;
  //  * HTTP: a request is inspected as soon as it is complete (URI, host,
  //    headers: no need to wait for the response), and the transaction again
  //    with its response once that is complete; one alert per rule and
  //    transaction;
  //  * TLS: the server name, once the ClientHello has arrived.
  // final=true when the connection has finished: everything left is inspected.
  // (A hole that is filled after its bytes were inspected shifts later
  // positions; with one-second steps this is rare and only affects that flow.)
  flowLive(f, ctx, final) {
    f.dirty = false;
    const st = this.stats;
    const { ce, se, sIp, sPort, cIp, cPort } = this.endpoints(f);
    for (const e of [ce, se]) if (e && e.stream) e.stream.settle(this.lastTs, final);
    const cli = ce && ce.stream ? ce.stream : EMPTY, srv = se && se.stream ? se.stream : EMPTY;
    const L = f.live ||= { from: { toserver: 0, toclient: 0 }, cliPos: 0, srvPos: 0, txBase: 0,
      fired: f.carry ? f.carry.fired : { toserver: new Set(), toclient: new Set() },
      pending: f.carry ? f.carry.pending : { toserver: new Set(), toclient: new Set() },
      http: 0, httpReq: 0, txFired: [], tls: false, app: undefined };
    if (L.app === undefined && (final || cli.data.length >= 16)) L.app = appOf(cli.data);
    const app = L.app ?? null;
    const before = ctx.tcp.length + ctx.http.length + ctx.tls.length;
    const meta = { ts: f.ts, app };
    for (const [dir, S, src, sport, dst, dport] of [['toserver', cli, cIp, cPort, sIp, sPort], ['toclient', srv, sIp, sPort, cIp, cPort]]) {
      const d = S.data;
      if (d.length <= L.from[dir]) continue;
      const c = Object.assign(new Ctx('tcp', { ...meta, dir, src, sport, dst, dport }), { payload: d, from: L.from[dir], fired: L.fired[dir], pending: L.pending[dir] });
      c.cache.set('pkt#lower', S.lower); c.cache.set('pkt|to_lowercase', S.lower);   // kept up to date by the Stream
      ctx.tcp.push(c);
      st.liveBytes += final ? 0 : d.length - L.from[dir];
      L.from[dir] = d.length;
    }
    if (app === 'http') {
      // parse only what follows the last finished transaction
      const txs = parseHttp(cli.data.subarray(L.cliPos), srv.data.subarray(L.srvPos), final);
      let done = true, cliAdv = 0, srvAdv = 0, n = 0;
      for (let i = 0; i < txs.length; i++) {
        const tx = txs[i], idx = L.txBase + i, fired = (L.txFired[idx] ||= new Set());
        const m = { ts: f.ts, src: cIp, sport: cPort, dst: sIp, dport: sPort, fired };
        if (done && (final || (tx.req.complete && tx.resp && tx.resp.complete))) {
          ctx.http.push(new HttpCtx('http', { ...m, tx }));
          cliAdv = tx.req.end; if (tx.resp) srvAdv = tx.resp.end; n++;
          delete L.txFired[idx];
        } else {
          done = false;
          if (idx >= L.httpReq && tx.req.complete) {
            ctx.http.push(new HttpCtx('http', { ...m, tx: { req: tx.req, resp: null }, partial: true }));
            L.httpReq = idx + 1;
          }
        }
      }
      L.cliPos += cliAdv; L.srvPos += srvAdv; L.txBase += n;
      if (L.httpReq < L.txBase) L.httpReq = L.txBase;
    }
    if (app === 'tls' && !L.tls) {
      const sni = tlsSni(cli.data);
      if (sni) {
        L.tls = true;
        ctx.tls.push(Object.assign(new Ctx('tls', { ts: f.ts, src: cIp, sport: cPort, dst: sIp, dport: sPort }), { sni, base(k) { return k === 'tls.sni' ? this.sni : null; } }));
      }
    }
    if (!final) st.liveScans += ctx.tcp.length + ctx.http.length + ctx.tls.length - before;
    else { st.tcpFlows++; st.gaps += cli.gaps + srv.gaps; st.tcpBytes += cli.data.length + srv.data.length; }
  }

  udpContexts(p, ctx) {
    this.stats.udpPackets++;
    this.stats.udpBytes += p.payload.length;
    const meta = { ts: p.ts, src: p.src, sport: p.sport, dst: p.dst, dport: p.dport };
    ctx.udp.push(Object.assign(new Ctx('udp', meta), { payload: p.payload }));
    if (p.sport === 53 || p.dport === 53) {
      const q = dnsQueryName(p.payload);
      if (q) ctx.dns.push(Object.assign(new Ctx('dns', meta), { q, base(k) { return k === 'dns.query' ? this.q : null; } }));
    }
  }
}

// ------------------------------------------------------------ main
// file: a pcap path, or an array of packet records
function loadTraffic(file) {
  const t0 = Date.now();
  const recs = Array.isArray(file) ? file : pcapRecords(fs.readFileSync(file));
  const ft = new FlowTable();
  for (const rec of recs) ft.addRecord(rec);
  const ctx = ft.take({ all: true });
  return { file: Array.isArray(file) ? null : file, ctx, stats: { ...ft.stats, loadMs: Date.now() - t0 } };
}

// Split by time: contexts that start before the frac-quantile of start times
// train, the rest test (no context is in both).
function splitByTime(traffic, frac = 0.5) {
  const ts = [];
  for (const list of Object.values(traffic.ctx)) for (const c of list) ts.push(c.ts);
  ts.sort((a, b) => a - b);
  const cut = ts[Math.floor(ts.length * frac)] ?? Infinity;
  const part = (keep) => {
    const ctx = {};
    for (const [k, list] of Object.entries(traffic.ctx)) ctx[k] = list.filter(c => keep(c.ts));
    return { file: traffic.file, ctx, stats: traffic.stats, cut };
  };
  return { train: part(t => t < cut), test: part(t => t >= cut), cut };
}

module.exports = { Stream, FlowTable, loadTraffic, splitByTime, parseHttp, dnsQueryName, tlsSni, assemble, Ctx, HttpCtx, TRANSFORM };
