'use strict';
// Independent reference matcher used only for testing: finds every occurrence
// (overlaps included) of every pattern with Buffer.indexOf. It shares no code
// with the C engine, so agreement between the two is meaningful evidence.

function lower(buf) {
  const o = Buffer.from(buf);
  for (let i = 0; i < o.length; i++) if (o[i] >= 65 && o[i] <= 90) o[i] += 32;
  return o;
}

// patterns: [{ bytes: Buffer, nocase: bool }] (index = pattern id)
// returns sorted array of "end:pid" keys
function oracleMatches(buf, patterns) {
  const low = lower(buf);
  const out = [];
  patterns.forEach((p, pid) => {
    const hay = p.nocase ? low : buf;
    const needle = p.nocase ? lower(p.bytes) : p.bytes;
    for (let i = hay.indexOf(needle); i >= 0; i = hay.indexOf(needle, i + 1)) out.push([i + needle.length - 1, pid]);
  });
  return sortKeys(out);
}

function sortKeys(pairs) {
  pairs.sort((a, b) => a[0] - b[0] || a[1] - b[1]);
  return pairs.map(([e, p]) => `${e}:${p}`);
}

// engine result -> same key format
function engineKeys(res) {
  const pairs = [];
  for (let i = 0; i < res.pid.length; i++) pairs.push([res.end[i], res.pid[i]]);
  return sortKeys(pairs);
}

module.exports = { oracleMatches, engineKeys, lower };
