'use strict';
// pcap / pcapng reader and packet decoder (Ethernet, VLAN, Linux SLL/SLL2,
// raw IP, BSD loopback; IPv4, IPv6; TCP, UDP). Payloads are views into the
// file buffer, nothing is copied.

function* pcapRecords(file) {
  if (file.length < 24) throw new Error('file too short for pcap');
  const m = file.readUInt32LE(0);
  if (m === 0x0a0d0d0a) { yield* pcapngRecords(file); return; }
  let le, nano;
  if (m === 0xa1b2c3d4) { le = true; nano = false; }
  else if (m === 0xd4c3b2a1) { le = false; nano = false; }
  else if (m === 0xa1b23c4d) { le = true; nano = true; }
  else if (m === 0x4d3cb2a1) { le = false; nano = true; }
  else throw new Error('not a pcap/pcapng file');
  const u32 = (o) => (le ? file.readUInt32LE(o) : file.readUInt32BE(o));
  const link = u32(20) & 0xffff;
  for (let o = 24; o + 16 <= file.length;) {
    const sec = u32(o), frac = u32(o + 4), cap = u32(o + 8);
    if (o + 16 + cap > file.length) break; // truncated last record
    yield { ts: sec + frac / (nano ? 1e9 : 1e6), link, data: file.subarray(o + 16, o + 16 + cap) };
    o += 16 + cap;
  }
}

function* pcapngRecords(file) {
  let le = true;
  const links = [], tsres = [];
  for (let o = 0; o + 12 <= file.length;) {
    let type = file.readUInt32LE(o);
    if (type === 0x0a0d0d0a) le = file.readUInt32LE(o + 8) === 0x1a2b3c4d;
    const u32 = (x) => (le ? file.readUInt32LE(x) : file.readUInt32BE(x));
    const u16 = (x) => (le ? file.readUInt16LE(x) : file.readUInt16BE(x));
    type = u32(o);
    const len = u32(o + 4);
    if (len < 12 || o + len > file.length) break;
    if (type === 0x0a0d0d0a) { links.length = 0; tsres.length = 0; }
    else if (type === 1) {                              // interface description
      links.push(u16(o + 8));
      let res = 1e6;
      for (let p = o + 16; p + 4 <= o + len - 4;) {     // options: if_tsresol
        const code = u16(p), ol = u16(p + 2);
        if (code === 0) break;
        if (code === 9 && ol >= 1) { const v = file[p + 4]; res = v & 0x80 ? 2 ** (v & 0x7f) : 10 ** v; }
        p += 4 + ((ol + 3) & ~3);
      }
      tsres.push(res);
    } else if (type === 6) {                            // enhanced packet
      const ifc = u32(o + 8), hi = u32(o + 12), lo = u32(o + 16), cap = u32(o + 20);
      const res = tsres[ifc] || 1e6;
      yield { ts: (hi * 4294967296 + lo) / res, link: links[ifc] ?? 1, data: file.subarray(o + 28, o + 28 + cap) };
    } else if (type === 3) {                            // simple packet
      const plen = u32(o + 8);
      yield { ts: 0, link: links[0] ?? 1, data: file.subarray(o + 12, o + 12 + Math.min(plen, len - 16)) };
    }
    o += len;
  }
}

function ip4(b, o) { return `${b[o]}.${b[o + 1]}.${b[o + 2]}.${b[o + 3]}`; }
function ip6(b, o) {
  const w = [];
  for (let i = 0; i < 16; i += 2) w.push(b.readUInt16BE(o + i).toString(16));
  return w.join(':').replace(/(^|:)0(:0)+(:|$)/, '::');
}

// -> { src, dst, proto (6|17), sport, dport, flags, seq, payload } or null
function decode(rec) {
  const d = rec.data;
  let o = 0, et;
  switch (rec.link) {
    case 1: if (d.length < 14) return null; et = d.readUInt16BE(12); o = 14;
      while ((et === 0x8100 || et === 0x88a8) && d.length >= o + 4) { et = d.readUInt16BE(o + 2); o += 4; }
      break;
    case 113: if (d.length < 16) return null; et = d.readUInt16BE(14); o = 16; break;
    case 276: if (d.length < 20) return null; et = d.readUInt16BE(0); o = 20; break;
    case 0: case 108: if (d.length < 4) return null; o = 4; et = (d[4] >> 4) === 6 ? 0x86dd : 0x0800; break;
    case 12: case 14: case 101: case 228: case 229:
      if (d.length < 1) return null; et = (d[0] >> 4) === 6 ? 0x86dd : 0x0800; break;
    default: return null;
  }
  let src, dst, proto, end;
  if (et === 0x0800) {
    if (d.length < o + 20 || (d[o] >> 4) !== 4) return null;
    const ihl = (d[o] & 15) * 4, tot = d.readUInt16BE(o + 2), frag = d.readUInt16BE(o + 6);
    if ((frag & 0x1fff) !== 0) return null;              // non-first fragment
    proto = d[o + 9]; src = ip4(d, o + 12); dst = ip4(d, o + 16);
    end = Math.min(d.length, o + (tot || d.length - o));
    o += ihl;
  } else if (et === 0x86dd) {
    if (d.length < o + 40) return null;
    proto = d[o + 6]; src = ip6(d, o + 8); dst = ip6(d, o + 24);
    end = Math.min(d.length, o + 40 + d.readUInt16BE(o + 4));
    o += 40;
    while ((proto === 0 || proto === 43 || proto === 60 || proto === 44) && o + 8 <= end) {
      if (proto === 44 && (d.readUInt16BE(o + 2) & 0xfff8) !== 0) return null;
      const nx = d[o];
      o += proto === 44 ? 8 : (d[o + 1] + 1) * 8;
      proto = nx;
    }
  } else return null;
  if (proto === 6) {
    if (end < o + 20) return null;
    const off = (d[o + 12] >> 4) * 4;
    return { ts: rec.ts, src, dst, proto, sport: d.readUInt16BE(o), dport: d.readUInt16BE(o + 2),
      seq: d.readUInt32BE(o + 4), flags: d[o + 13], payload: d.subarray(Math.min(o + off, end), end) };
  }
  if (proto === 17) {
    if (end < o + 8) return null;
    return { ts: rec.ts, src, dst, proto, sport: d.readUInt16BE(o), dport: d.readUInt16BE(o + 2),
      payload: d.subarray(o + 8, end) };
  }
  return null;
}

// A connection's key, the same for both directions (null: not TCP/UDP)
function flowKey(rec) {
  const p = decode(rec);
  if (!p) return null;
  const a = `${p.src}|${p.sport}`, b = `${p.dst}|${p.dport}`;
  return a < b ? `${a}|${b}|${p.proto}` : `${b}|${a}|${p.proto}`;
}

// Split a recording into two halves by connection: connections that start
// before `cut` (default: the median start time) train, the others test, so no
// connection is in both. Packets of other protocols go to the test half.
function splitFlows(recs, cut = null) {
  const first = new Map();
  for (const r of recs) { const k = flowKey(r); if (k && !first.has(k)) first.set(k, r.ts); }
  if (cut == null) { const ts = [...first.values()].sort((a, b) => a - b); cut = ts.length ? ts[Math.floor(ts.length / 2)] : Infinity; }
  const train = [], test = [];
  for (const r of recs) { const k = flowKey(r); (k && first.get(k) < cut ? train : test).push(r); }
  let trainFlows = 0;
  for (const t of first.values()) if (t < cut) trainFlows++;
  return { train, test, cut, trainFlows, testFlows: first.size - trainFlows };
}

module.exports = { pcapRecords, decode, flowKey, splitFlows };
