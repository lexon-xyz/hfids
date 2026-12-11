'use strict';
// Live packet capture (online mode). Three backends, tried in this order:
//   dumpcap  Wireshark's capture tool (Windows with Npcap, Linux, macOS):
//            true streaming, one interface
//   tcpdump  Linux / macOS: true streaming, one interface
//   pktmon   built into Windows 10 2004+ and Windows Server 2022, no install:
//            captures all network adapters in short slices (default 2 s);
//            the restart between slices leaves a gap of about one second
// Every backend delivers raw records { ts, link, data } in batches through
// the 'records' event. All of them need administrator (root) rights.
// For tests, HFIDS_CAPTURE_CMD can name a command that writes a classic
// pcap stream to stdout; it then appears as the backend 'command'.
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawn, execFile, execFileSync } = require('child_process');
const { EventEmitter } = require('events');
const { pcapRecords } = require('./pcap');

const WIN = process.platform === 'win32';

// ------------------------------------------------------------ pcap stream parser
// Incremental parser for the classic pcap format (what dumpcap -P and
// tcpdump -w - write). push(chunk) returns the complete records so far.
class PcapStream {
  constructor() { this.buf = Buffer.alloc(0); this.hdr = null; }
  push(chunk) {
    this.buf = this.buf.length ? Buffer.concat([this.buf, chunk]) : chunk;
    const out = [];
    if (!this.hdr) {
      if (this.buf.length < 24) return out;
      const m = this.buf.readUInt32LE(0);
      const map = { 0xa1b2c3d4: [true, false], 0xd4c3b2a1: [false, false], 0xa1b23c4d: [true, true], 0x4d3cb2a1: [false, true] };
      if (!map[m]) throw new Error('capture output is not a pcap stream');
      const [le, nano] = map[m];
      this.hdr = { le, nano, link: (le ? this.buf.readUInt32LE(20) : this.buf.readUInt32BE(20)) & 0xffff };
      this.buf = this.buf.subarray(24);
    }
    const { le, nano, link } = this.hdr;
    const u32 = o => (le ? this.buf.readUInt32LE(o) : this.buf.readUInt32BE(o));
    let o = 0;
    while (o + 16 <= this.buf.length) {
      const cap = u32(o + 8);
      if (cap > 1 << 20) throw new Error('corrupt pcap stream');
      if (o + 16 + cap > this.buf.length) break;
      // copy: the record must not keep the whole chunk alive
      out.push({ ts: u32(o) + u32(o + 4) / (nano ? 1e9 : 1e6), link, data: Buffer.from(this.buf.subarray(o + 16, o + 16 + cap)) });
      o += 16 + cap;
    }
    this.buf = this.buf.subarray(o);
    return out;
  }
}

// ------------------------------------------------------------ tool discovery
function which(cmd) {
  try {
    const out = execFileSync(WIN ? 'where' : 'which', [cmd], { stdio: ['ignore', 'pipe', 'ignore'] }).toString().split(/\r?\n/)[0].trim();
    return out && fs.existsSync(out) ? out : null;
  } catch { return null; }
}

function isAdmin() {
  if (!WIN) return typeof process.getuid === 'function' && process.getuid() === 0;
  try { execFileSync('net', ['session'], { stdio: 'ignore' }); return true; } catch { return false; }
}

function findTools() {
  const pf = [process.env.ProgramFiles, process.env['ProgramFiles(x86)']].filter(Boolean);
  const dumpcap = which('dumpcap') || (WIN ? pf.map(p => path.join(p, 'Wireshark', 'dumpcap.exe')).find(f => fs.existsSync(f)) : null) || null;
  const tcpdump = WIN ? null : which('tcpdump');
  const pk = WIN ? path.join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'pktmon.exe') : null;
  const pktmon = pk && fs.existsSync(pk) ? pk : null;
  return { dumpcap, tcpdump, pktmon, command: process.env.HFIDS_CAPTURE_CMD || null, admin: isAdmin() };
}

function run(file, args) {
  return new Promise((res, rej) => execFile(file, args, { windowsHide: true, maxBuffer: 16 << 20 }, (e, so, se) => (e ? rej(new Error((se || so || e.message).toString().trim())) : res(so.toString()))));
}

// [{ backend, id, name }]
async function listInterfaces(tools = findTools()) {
  const list = [];
  if (tools.command) list.push({ backend: 'command', id: 'command', name: `test source: ${tools.command}` });
  for (const backend of ['dumpcap', 'tcpdump']) {
    if (!tools[backend]) continue;
    try {
      for (const line of (await run(tools[backend], ['-D'])).split(/\r?\n/)) {
        const m = line.match(/^(\d+)\.\s+(\S+)(?:\s+\((.*)\))?/);
        if (m) list.push({ backend, id: m[1], name: m[3] ? `${m[3]}` : m[2] });
      }
    } catch { /* tool present but not usable (no rights, no Npcap) */ }
  }
  if (tools.pktmon) list.push({ backend: 'pktmon', id: 'nics', name: 'All network adapters (Windows pktmon, 2-second slices)' });
  return list;
}

// ------------------------------------------------------------ live capture
class LiveCapture extends EventEmitter {
  constructor({ backend, id, sliceMs = 2000 }) {
    super();
    this.backend = backend; this.id = id; this.sliceMs = sliceMs;
    this.tools = findTools();
    this.running = false;
    this.info = { backend, slices: 0, gapsMs: 0 };
  }

  start() {
    this.running = true;
    if (this.backend === 'pktmon') { this.pktmonLoop().catch(e => this.fail(e)); return; }
    let file, args;
    if (this.backend === 'dumpcap') { file = this.tools.dumpcap; args = ['-i', this.id, '-P', '-w', '-', '-q']; }
    else if (this.backend === 'tcpdump') { file = this.tools.tcpdump; args = ['-i', this.id, '-U', '-s', '0', '-w', '-']; }
    else if (this.backend === 'command') { file = WIN ? 'cmd.exe' : 'sh'; args = WIN ? ['/d', '/s', '/c', this.tools.command] : ['-c', this.tools.command]; }
    else throw new Error(`unknown capture backend ${this.backend}`);
    if (!file) throw new Error(`${this.backend} not found`);
    const parser = new PcapStream();
    const child = this.child = spawn(file, args, { windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'] });
    let err = '';
    child.stderr.on('data', d => { err = (err + d).slice(-2000); });
    child.stdout.on('data', chunk => {
      try { const recs = parser.push(chunk); if (recs.length) this.emit('records', recs); } catch (e) { this.fail(e); }
    });
    child.on('error', e => this.fail(e));
    child.on('close', code => {
      if (this.running) {
        if (code) this.fail(new Error(`${this.backend} stopped (code ${code}): ${err.trim().split(/\r?\n/).pop() || 'no output'}`));
        else { this.running = false; this.emit('end'); }
      }
    });
  }

  // pktmon cannot stream: capture a slice to an .etl file, stop, start the
  // next slice, convert the finished slice to pcapng and read it.
  async pktmonLoop() {
    const pk = this.tools.pktmon;
    if (!this.tools.admin) throw new Error('pktmon needs administrator rights: start the dashboard "as administrator"');
    const dir = this.dir = fs.mkdtempSync(path.join(os.tmpdir(), 'hfids-pktmon-'));
    await run(pk, ['stop']).catch(() => {});
    let n = 0;
    while (this.running) {
      const etl = path.join(dir, `s${n}.etl`);
      await run(pk, ['start', '--capture', '--pkt-size', '0', '--comp', 'nics', '-f', etl]);
      if (n > 0) this.info.gapsMs += Date.now() - this.stoppedAt;
      await new Promise(r => { this.wake = r; this.sliceTimer = setTimeout(r, this.sliceMs); });
      await run(pk, ['stop']).catch(() => {});
      this.stoppedAt = Date.now();
      this.info.slices++;
      const conv = this.convert(etl).catch(e => this.emit('warning', e.message));
      n++;
      if (!this.running) await conv;   // deliver the last slice before ending
    }
    fs.rmSync(dir, { recursive: true, force: true });
    this.emit('end');
  }

  async convert(etl) {
    const out = etl.replace(/\.etl$/, '.pcapng');
    await run(this.tools.pktmon, ['etl2pcap', etl, '-o', out]);
    const recs = [...pcapRecords(fs.readFileSync(out))];
    fs.rmSync(etl, { force: true }); fs.rmSync(out, { force: true });
    if (recs.length) this.emit('records', recs);
  }

  fail(e) {
    if (!this.running) return;
    this.stop();
    this.emit('error', e);
  }

  stop() {
    this.running = false;
    clearTimeout(this.sliceTimer);
    if (this.wake) this.wake();         // pktmon: end the current slice now
    if (this.child) { try { this.child.kill(); } catch { /* gone */ } this.child = null; }
  }
}

module.exports = { PcapStream, LiveCapture, findTools, listInterfaces };
