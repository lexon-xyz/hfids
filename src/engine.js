'use strict';
// Node binding for the C engine (build/hfc.dll or build/libhfc.so) through koffi.
const path = require('path');
const fs = require('fs');
const koffi = require('koffi');

const LIB = path.join(__dirname, '..', 'build', process.platform === 'win32' ? 'hfc.dll' : 'libhfc.so');
if (!fs.existsSync(LIB)) throw new Error(`engine not built: ${LIB} missing - run "npm run build"`);
const lib = koffi.load(LIB);

const c = {
  cpu: lib.func('int hfc_cpu(void)'),
  kernel: lib.func('int hfc_kernel(int)'),
  newSet: lib.func('void *hfc_new(void)'),
  add: lib.func('int hfc_add(void *, const uint8_t *, uint32_t, int)'),
  compile: lib.func('int hfc_compile(void *, uint32_t, uint32_t)'),
  flat: lib.func('int hfc_flat(void *, int)'),
  info: lib.func('void hfc_info(void *, _Out_ double *)'),
  train: lib.func('int hfc_train(void *, const uint8_t *, uint64_t)'),
  untrain: lib.func('int hfc_untrain(void *)'),
  region: lib.func('int hfc_region(void *, int, uint32_t)'),
  scan: lib.func('int64_t hfc_scan(void *, const uint8_t *, uint64_t, int, uint32_t, int, int, int)'),
  last: lib.func('void hfc_last(void *, _Out_ double *)'),
  matches: lib.func('void hfc_matches(void *, _Out_ uint32_t *, _Out_ uint32_t *)'),
  free: lib.func('void hfc_free(void *)'),
  shortNew: lib.func('void *hfc_short_new(uint32_t)'),
  shortAdd: lib.func('int hfc_short_add(void *, uint32_t, const uint8_t *, uint32_t)'),
  shortScan: lib.func('int hfc_short_scan(void *, const uint8_t *, uint64_t, uint64_t, _Out_ uint32_t *)'),
  shortFree: lib.func('void hfc_short_free(void *)'),
};

const MODES = { dfa: 0, hyperflex: 1, chunked: 2 };
const PAR = { chunks: 0, groups: 1 };
const KERNELS = { auto: 0, scalar: 1, avx2: 2, avx512: 3 };
const KERNEL_NAMES = ['auto', 'scalar', 'avx2', 'avx512'];
const ERRORS = { '-1': 'out of memory', '-2': 'group too big (>65535 states): use a smaller group size',
  '-3': 'wrong state', '-4': 'bad argument' };

function check(rc, what) {
  if (rc < 0) throw new Error(`${what}: ${ERRORS[rc] || rc}`);
  return rc;
}

function cpuFeatures() {
  const b = c.cpu();
  return { avx2: !!(b & 1), avx512vbmi: !!(b & 2), bestKernel: KERNEL_NAMES[c.kernel(0)] };
}

// A compiled set of literal patterns, matched as one unit.
class PatternSet {
  constructor() { this.h = c.newSet(); this.n = 0; this.compiled = false; }

  // bytes: Buffer, nocase: boolean -> pattern id (0, 1, 2, ... in insertion order)
  add(bytes, nocase) {
    return check(c.add(this.h, bytes, bytes.length, nocase ? 1 : 0), 'add');
  }

  // groupSize 0 = one DFA for all patterns; region = hyper region size (<= 63)
  // flat: also build the full one-load-per-byte table (faster DFA steps, ~512 bytes per state)
  compile({ groupSize = 200, region = 63, flat = false } = {}) {
    if (flat) check(c.flat(this.h, 1), 'flat');
    check(c.compile(this.h, groupSize, region), 'compile');
    this.compiled = true;
    const o = new Float64Array(8);
    c.info(this.h, o);
    this.info = { groups: o[0], states: o[1], meanLanes: o[2], minLanes: o[3], meanClasses: o[4],
      tableBytes: o[5], patterns: o[6], maxStates: o[7] };
    return this.info;
  }

  // Profile-guided region: feed training buffers, then rebuild the regions.
  train(buf) { if (buf.length) check(c.train(this.h, buf, buf.length), 'train'); }
  untrain() { check(c.untrain(this.h), 'untrain'); }

  // method: 'bfs' | 'profile'
  setRegion(method = 'profile', region = 63) {
    check(c.region(this.h, method === 'profile' ? 1 : 0, region), 'region');
    const o = new Float64Array(8);
    c.info(this.h, o);
    this.info.meanLanes = o[2]; this.info.minLanes = o[3];
  }

  // Scan one buffer. Returns { pid: Uint32Array, end: Uint32Array, stats }.
  // mode: dfa | hyperflex | chunked; par: chunks (Phase 1 over threads) | groups.
  scan(buf, { mode = 'hyperflex', L = 64, threads = 1, par = 'chunks', kernel = 'auto', wantMatches = true } = {}) {
    if (buf.length === 0) return { pid: new Uint32Array(0), end: new Uint32Array(0), stats: null };
    const n = Number(check(c.scan(this.h, buf, buf.length, MODES[mode], L, threads, PAR[par], KERNELS[kernel]), 'scan'));
    const o = new Float64Array(8);
    c.last(this.h, o);
    const stats = { ns: o[0], bytes: o[1], exits: o[2], chunks: o[3], fallbackChunks: o[4], matches: o[5],
      kernel: KERNEL_NAMES[o[6]], threads: o[7] };
    const pid = new Uint32Array(n), end = new Uint32Array(n);
    if (n > 0 && wantMatches) c.matches(this.h, pid, end);
    return { pid, end, stats };
  }

  free() { if (this.h) { c.free(this.h); this.h = null; } }
}

// Short-pattern filter in C: patterns of 0-2 bytes (each id with all its case
// spellings), one pass over a buffer -> the ids found with their last byte at
// a position >= skip.
class ShortFilter {
  constructor(spellings) {   // spellings[id] = [Buffer, ...]
    this.n = spellings.length;
    this.h = c.shortNew(this.n);
    if (!this.h) throw new Error('out of memory');
    spellings.forEach((vs, id) => { for (const v of vs) check(c.shortAdd(this.h, id, v, v.length), 'short pattern'); });
    this.out = new Uint32Array(Math.max(1, this.n));
  }
  scan(b, skip = 0) { const k = c.shortScan(this.h, b, b.length, skip, this.out); return this.out.subarray(0, k); }
  free() { if (this.h) { c.shortFree(this.h); this.h = null; } }
}

module.exports = { PatternSet, ShortFilter, cpuFeatures, MODES, KERNEL_NAMES };
