#!/usr/bin/env node
'use strict';
// hfids - offline IDS over a pcap with real Snort 3 / ET Open rules.
const fs = require('fs');
const path = require('path');
const { loadRules } = require('../src/rules');
const { IDS, formatAlert } = require('../src/ids');
const { loadTraffic, splitByTime } = require('../src/traffic');
const { cpuFeatures } = require('../src/engine');

const HELP = `hfids - IDS pattern matching with Hyperflex regions and chunk-parallel scanning

usage: node bin/hfids.js --pcap FILE [options]

  --pcap FILE          capture to inspect (pcap or pcapng)
  --rules LIST         rule sets, comma separated: et, snort        (default et,snort)
  --engine MODE        auto | chunked | hyperflex | dfa             (default auto)
                         auto = chunked for buffers >= --auto-min bytes, hyperflex for shorter ones
  --L N                chunk length in bytes                        (default 64)
  --threads N          threads                                      (default 1)
  --par MODE           chunks = Phase 1 over threads, groups = rule groups over threads (default chunks)
  --group N            patterns per DFA group                       (default 200)
  --region N           hyper-region states: 15, 31 or 63            (default 63)
  --train FILE         train the profile-guided region on this capture
  --train-split F      train on the first F of --pcap (by time), inspect the rest
                         (without --train/--train-split the BFS region is used)
  --auto-min N         smallest buffer scanned chunked in auto mode (default 4096)
  --verify             also scan every chunked buffer with Hyperflex and compare matches
  --alerts FILE        alert log                                    (default results/alerts.log)
  --json FILE          write statistics as JSON
  --help
`;

function args(argv) {
  const o = {};
  for (let i = 2; i < argv.length; i++) {
    const a = argv[i];
    if (!a.startsWith('--')) throw new Error(`unexpected argument "${a}"`);
    const k = a.slice(2);
    if (k === 'verify' || k === 'help') o[k] = true;
    else { if (i + 1 >= argv.length) throw new Error(`missing value for ${a}`); o[k] = argv[++i]; }
  }
  return o;
}

function main() {
  const o = args(process.argv);
  if (o.help || !o.pcap) { process.stdout.write(HELP); process.exit(o.help ? 0 : 1); }
  const root = path.join(__dirname, '..');
  const feats = cpuFeatures();
  const log = (...m) => console.log(...m);

  const t0 = Date.now();
  const { rules, stats: rs } = loadRules((o.rules || 'et,snort').split(','), root);
  for (const [k, s] of Object.entries(rs))
    log(`rules ${k}: ${s.loaded} of ${s.parsed} loaded (skipped: ${Object.entries(s.skipped).map(([a, b]) => `${a} ${b}`).join(', ') || 'none'})`);
  const region = +(o.region || 63);
  const ids = new IDS(rules, { groupSize: +(o.group || 200), region });
  const sm = ids.summary();
  log(`engine: ${sm.patterns} fast patterns in ${sm.lists} lists, ${sm.groups} DFA groups, ${sm.states} states, ${sm.tableMB} MB tables (${sm.buildMs} ms)`);
  log(`cpu: AVX2 ${feats.avx2}, AVX-512 VBMI ${feats.avx512vbmi} -> Phase-1 kernel ${feats.bestKernel}`);

  let traffic = loadTraffic(path.resolve(o.pcap));
  log(`capture: ${traffic.stats.packets} packets, ${traffic.stats.tcpFlows} TCP flows (${(traffic.stats.tcpBytes / 1e6).toFixed(1)} MB), ` +
    `${traffic.stats.udpPackets} UDP packets, ${traffic.stats.http} HTTP transactions, ${traffic.stats.dns} DNS queries, ${traffic.stats.tls} TLS SNIs`);
  let region_ = 'BFS';
  if (o['train-split']) {
    const { train, test } = splitByTime(traffic, +o['train-split']);
    const tr = ids.train(train, { region });
    traffic = test;
    region_ = `profile-guided (first ${o['train-split']} of the capture, ${(tr.bytes / 1e6).toFixed(1)} MB)`;
  } else if (o.train) {
    const tr = ids.train(loadTraffic(path.resolve(o.train)), { region });
    region_ = `profile-guided (${path.basename(o.train)}, ${(tr.bytes / 1e6).toFixed(1)} MB)`;
  }
  log(`region: ${region} states, ${region_}`);

  const engine = { mode: o.engine || 'auto', L: +(o.L || 64), threads: +(o.threads || 1), par: o.par || 'chunks',
    autoMin: +(o['auto-min'] || 4096) };
  const alertFile = path.resolve(o.alerts || path.join(root, 'results', 'alerts.log'));
  fs.mkdirSync(path.dirname(alertFile), { recursive: true });
  const fd = fs.openSync(alertFile, 'w');
  const { alerts, stats: st } = ids.run(traffic, engine, { verify: !!o.verify, onAlert: a => fs.writeSync(fd, formatAlert(a) + '\n') });
  fs.closeSync(fd);

  const mb = st.bytes / 1e6, sec = st.scanNs / 1e9;
  log(`\nscan (${engine.mode}, L=${engine.L}, ${engine.threads} thread(s), par=${engine.par}):`);
  log(`  ${st.buffers} buffers, ${mb.toFixed(1)} MB inspected; engine time ${sec.toFixed(3)} s`);
  if (st.chunks) log(`  chunked: ${st.chunkedBuffers} buffers, ${st.chunks} chunks, fallback ${(100 * st.fallbackChunks / st.chunks).toFixed(1)}%`);
  if (st.hfBytes) log(`  hyperflex: exit rate ${(st.exits / st.hfBytes).toExponential(2)} per byte`);
  log(`  ${st.matches} fast-pattern matches -> ${st.candidates} candidate rules -> ${st.alerts} alerts`);
  if (o.verify) log(`  verify: ${st.verified} buffers compared with Hyperflex, ${st.mismatches} mismatches`);
  const top = {};
  for (const a of alerts) { const k = `[${a.gid}:${a.sid}] ${a.msg}`; top[k] = (top[k] || 0) + 1; }
  log(`\ntop alerts (${Object.keys(top).length} distinct rules, full log: ${alertFile}):`);
  for (const [k, n] of Object.entries(top).sort((a, b) => b[1] - a[1]).slice(0, 10)) log(`  ${String(n).padStart(6)}  ${k}`);
  log(`\ntotal ${(Date.now() - t0) / 1000} s`);
  if (o.json) fs.writeFileSync(path.resolve(o.json), JSON.stringify({ engine, region, summary: sm, rules: rs, traffic: traffic.stats, scan: st }, null, 1));
  if (o.verify && st.mismatches) process.exit(2);
}

try { main(); } catch (e) { console.error('error:', e.message); process.exit(1); }
