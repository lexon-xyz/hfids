'use strict';
// Rule loader for Suricata (ET Open) and Snort 3 (community) rule files.
//
// Every rule is reduced to what a fast-pattern IDS needs:
//   - context type (which traffic object it inspects: tcp stream, udp packet,
//     http transaction, dns query, tls client hello),
//   - its contents, each bound to a canonical buffer (e.g. "http.uri",
//     "req.hdr:user-agent", "dns.query|dotprefix"), with nocase / offset /
//     depth / startswith / endswith and negation,
//   - the fast pattern: the content marked fast_pattern, else the longest
//     positive content (as Snort and Suricata do).
// The fast patterns of all rules are what the matching engine searches for.
const fs = require('fs');
const path = require('path');

// ------------------------------------------------------------ low-level parsing
function splitOptions(body) {
  const out = [];
  let cur = '', q = false;
  for (let i = 0; i < body.length; i++) {
    const ch = body[i];
    if (ch === '\\' && i + 1 < body.length) { cur += ch + body[++i]; continue; }
    if (ch === '"') q = !q;
    if (ch === ';' && !q) { if (cur.trim()) out.push(cur.trim()); cur = ''; continue; }
    cur += ch;
  }
  if (cur.trim()) out.push(cur.trim());
  return out.map(o => {
    const k = o.indexOf(':');
    return k < 0 ? { key: o.trim(), val: null } : { key: o.slice(0, k).trim(), val: o.slice(k + 1).trim() };
  });
}

// "abc|0d 0a|def" -> Buffer (escapes \" \; \\ \: are literal characters)
function parseContentString(s) {
  const out = [];
  let hex = false;
  for (let i = 0; i < s.length; i++) {
    const ch = s[i];
    if (ch === '|') { hex = !hex; continue; }
    if (hex) {
      if (/\s/.test(ch)) continue;
      const h = s.slice(i, i + 2);
      if (!/^[0-9a-fA-F]{2}$/.test(h)) throw new Error(`bad hex "${h}"`);
      out.push(parseInt(h, 16)); i++;
      continue;
    }
    if (ch === '\\' && i + 1 < s.length) { out.push(s.charCodeAt(++i) & 0xff); continue; }
    out.push(ch.charCodeAt(0) & 0xff);
  }
  if (hex) throw new Error('unterminated hex');
  return Buffer.from(out);
}

// content value: [!]"string"[,mod[,mod...]]  (the ,mods are Snort 3 style)
function parseContentValue(v) {
  let i = 0, neg = false;
  if (v[i] === '!') { neg = true; i++; }
  while (v[i] === ' ') i++;
  if (v[i] !== '"') throw new Error('content without quotes');
  let j = i + 1;
  for (; j < v.length; j++) { if (v[j] === '\\') { j++; continue; } if (v[j] === '"') break; }
  const bytes = parseContentString(v.slice(i + 1, j));
  const mods = v.slice(j + 1).split(',').map(x => x.trim()).filter(Boolean);
  return { bytes, neg, mods };
}

// ------------------------------------------------------------ buffers
// Suricata sticky buffers -> canonical name. "dir" means the buffer exists in
// both directions and the rule's flow direction picks request or response.
const SURI_STICKY = {
  'pkt_data': 'pkt', 'file.data': 'file.data', 'file_data': 'file.data',
  'http.uri': 'http.uri', 'http.uri.raw': 'http.uri.raw', 'http.method': 'http.method',
  'http.request_body': 'http.request_body', 'http.response_body': 'http.response_body',
  'http.stat_code': 'http.stat_code', 'http.stat_msg': 'http.stat_msg',
  'http.request_line': 'http.request_line', 'http.response_line': 'http.response_line',
  'http.header': 'dir.header', 'http.header.raw': 'dir.header.raw', 'http.header_names': 'dir.header_names',
  'http.start': 'dir.start', 'http.protocol': 'dir.protocol', 'http.cookie': 'dir.cookie',
  'http.user_agent': 'req.hdr:user-agent', 'http.host': 'req.host', 'http.host.raw': 'req.hdr:host',
  'http.referer': 'req.hdr:referer', 'http.accept': 'req.hdr:accept', 'http.accept_enc': 'req.hdr:accept-encoding',
  'http.accept_lang': 'req.hdr:accept-language', 'http.content_type': 'dir.hdr:content-type',
  'http.content_len': 'dir.hdr:content-length', 'http.connection': 'dir.hdr:connection',
  'http.server': 'resp.hdr:server', 'http.location': 'resp.hdr:location',
  'dns.query': 'dns.query', 'dns_query': 'dns.query', 'tls.sni': 'tls.sni', 'tls_sni': 'tls.sni',
};
// Suricata legacy content modifiers (apply to the previous content only)
const SURI_MODIFIER = {
  http_uri: 'http.uri', http_raw_uri: 'http.uri.raw', http_method: 'http.method', http_header: 'dir.header',
  http_raw_header: 'dir.header.raw', http_cookie: 'dir.cookie', http_client_body: 'http.request_body',
  http_server_body: 'http.response_body', http_stat_code: 'http.stat_code', http_stat_msg: 'http.stat_msg',
  http_user_agent: 'req.hdr:user-agent', http_host: 'req.host', http_raw_host: 'req.hdr:host',
};
// Snort 3 sticky buffers
const SNORT_STICKY = {
  pkt_data: 'pkt', raw_data: 'pkt', file_data: 'file.data', http_uri: 'http.uri', http_raw_uri: 'http.uri.raw',
  http_method: 'http.method', http_header: 'dir.header', http_raw_header: 'dir.header.raw',
  http_cookie: 'dir.cookie', http_raw_cookie: 'dir.cookie', http_client_body: 'http.request_body',
  http_raw_body: 'file.data', http_stat_code: 'http.stat_code', http_stat_msg: 'http.stat_msg',
  http_raw_request: 'http.request_line', http_raw_status: 'http.response_line', http_version: 'dir.protocol',
};
const TRANSFORMS = new Set(['dotprefix', 'to_lowercase', 'url_decode', 'strip_whitespace', 'compress_whitespace',
  'header_lowercase', 'strip_pseudo_headers']);

// Resolve dir./file.data using the rule's flow direction. Returns { ctx, key } or null.
function resolveBuffer(buf, toClient) {
  let b = buf;
  if (b === 'file.data') b = toClient ? 'http.response_body' : 'http.request_body';
  if (b.startsWith('dir.')) b = (toClient ? 'resp.' : 'req.') + b.slice(4);
  if (b === 'pkt') return { ctx: null, key: 'pkt' };
  if (b === 'dns.query') return { ctx: 'dns', key: b };
  if (b === 'tls.sni') return { ctx: 'tls', key: b };
  return { ctx: 'http', key: b };
}

// ------------------------------------------------------------ ports
const PORT_VARS = {
  HTTP_PORTS: '[80,81,311,383,591,593,901,1220,1414,1741,1830,2301,2381,2809,3037,3128,3702,4343,4848,5250,6988,7000,7001,7144,7145,7510,7777,7779,8000,8008,8014,8028,8080,8085,8088,8090,8118,8123,8180,8181,8243,8280,8300,8800,8888,8899,9000,9060,9080,9090,9091,9443,9999,11371,34443,34444,41080,50002,55555]',
  SHELLCODE_PORTS: '!80', ORACLE_PORTS: '1521', SSH_PORTS: '22', DNP3_PORTS: '20000', MODBUS_PORTS: '502',
  FTP_PORTS: '[21,2100,3535]', SIP_PORTS: '[5060,5061,5600]', FILE_DATA_PORTS: '[$HTTP_PORTS,110,143]',
  GENEVE_PORTS: '6081', VXLAN_PORTS: '4789', TEREDO_PORTS: '3544', MAIL_PORTS: '[25,465,587,691]',
};

// compile a port spec into a predicate (port:number)=>bool
function portMatcher(spec, depth = 0) {
  spec = spec.trim();
  if (depth > 8) return () => true;
  if (spec === 'any' || spec === '') return () => true;
  if (spec.startsWith('!')) { const f = portMatcher(spec.slice(1), depth + 1); return p => !f(p); }
  if (spec.startsWith('$')) {
    const v = PORT_VARS[spec.slice(1)];
    return v ? portMatcher(v, depth + 1) : () => true;
  }
  if (spec.startsWith('[') && spec.endsWith(']')) {
    const parts = [];
    let cur = '', d = 0;
    for (const ch of spec.slice(1, -1)) {
      if (ch === '[') d++;
      if (ch === ']') d--;
      if (ch === ',' && d === 0) { parts.push(cur); cur = ''; } else cur += ch;
    }
    parts.push(cur);
    const pos = parts.filter(x => !x.trim().startsWith('!')).map(x => portMatcher(x, depth + 1));
    const neg = parts.filter(x => x.trim().startsWith('!')).map(x => portMatcher(x.trim().slice(1), depth + 1));
    return p => (pos.length === 0 || pos.some(f => f(p))) && !neg.some(f => f(p));
  }
  const m = spec.match(/^(\d*):(\d*)$/);
  if (m) { const lo = m[1] ? +m[1] : 0, hi = m[2] ? +m[2] : 65535; return p => p >= lo && p <= hi; }
  if (/^\d+$/.test(spec)) { const n = +spec; return p => p === n; }
  return () => true;
}

// header "proto src sport -> dst dport" (Snort 3 allows just "proto")
function parseHeader(h) {
  const t = h.trim().split(/\s+/);
  // t = [proto, src, sport, dir, dst, dport]
  if (t.length < 6) return { sport: () => true, dport: () => true, bidir: false };
  return { sport: portMatcher(t[2]), dport: portMatcher(t[5]), bidir: t[3] === '<>' };
}

// ------------------------------------------------------------ rule
const ACTIONS = /^\s*(alert|drop|reject|rejectsrc|rejectdst|rejectboth|block|pass)\s+(\S+)\s*(.*?)\s*\((.*)\)\s*$/;
const TCP_APPS = new Set(['tcp', 'tcp-pkt', 'tcp-stream', 'http', 'http1', 'tls', 'ssl', 'smtp', 'ftp', 'ssh',
  'rdp', 'smb', 'telnet', 'imap', 'pop3', 'ftp-data', 'dcerpc', 'sip', 'dns', 'ip']);
const UDP_APPS = new Set(['udp', 'dns', 'ip', 'sip', 'snmp', 'ike', 'ntp', 'tftp', 'dhcp', 'krb5']);

function parseRule(line, flavor, source) {
  const m = line.match(ACTIONS);
  if (!m) return null;
  const [, action, proto, header, body] = m;
  const opts = splitOptions(body);
  const r = { source, action, proto, sid: 0, gid: 1, rev: 0, msg: '', classtype: '', dir: null, noalert: false,
    contents: [], ctx: null, unsupported: null };
  const hdr = parseHeader(`${proto} ${header}`);
  r.ports = hdr;
  for (const o of opts) {
    if (o.key === 'sid') r.sid = +o.val;
    else if (o.key === 'gid') r.gid = +o.val;
    else if (o.key === 'rev') r.rev = +o.val;
    else if (o.key === 'msg') r.msg = (o.val || '').replace(/^"|"$/g, '');
    else if (o.key === 'classtype') r.classtype = o.val;
    else if (o.key === 'priority') r.priority = +o.val;
    else if (o.key === 'flow' && o.val) {
      if (/to_client|from_server/.test(o.val)) r.dir = 'toclient';
      if (/to_server|from_client/.test(o.val)) r.dir = 'toserver';
    } else if (o.key === 'flowbits' && o.val && o.val.trim() === 'noalert') r.noalert = true;
    else if (o.key === 'noalert') r.noalert = true;
  }
  const toClient = r.dir === 'toclient';

  // walk the options in order to bind contents to buffers
  let buf = 'pkt', transforms = [], last = null;
  const raw = [];
  try {
    for (const o of opts) {
      const k = o.key;
      if (flavor === 'suricata' && SURI_STICKY[k] !== undefined && o.val === null) {
        buf = SURI_STICKY[k]; transforms = []; continue;
      }
      if (flavor === 'snort' && SNORT_STICKY[k] !== undefined) {
        buf = SNORT_STICKY[k]; transforms = [];
        if (k === 'http_header' && o.val) {
          const f = o.val.match(/field\s+([A-Za-z0-9_-]+)/);
          if (f) buf = 'dir.hdr:' + f[1].toLowerCase();
        }
        continue;
      }
      if (TRANSFORMS.has(k)) { transforms.push(k); continue; }
      if (flavor === 'suricata' && SURI_MODIFIER[k] && o.val === null) {
        if (last) last.buf = SURI_MODIFIER[k];
        continue;
      }
      if (k === 'content') {
        const c = parseContentValue(o.val);
        last = { buf, transforms: transforms.slice(), bytes: c.bytes, neg: c.neg, nocase: false, fast: false,
          offset: 0, depth: 0, startswith: false, endswith: false };
        for (const md of c.mods) {               // Snort 3 inline modifiers
          const [mk, mv] = md.split(/\s+/);
          if (mk === 'nocase') last.nocase = true;
          else if (mk === 'fast_pattern') last.fast = true;
          else if (mk === 'offset') last.offset = +mv || 0;
          else if (mk === 'depth') last.depth = +mv || 0;
        }
        raw.push(last);
        continue;
      }
      if (!last) continue;
      if (k === 'nocase') last.nocase = true;
      else if (k === 'fast_pattern') last.fast = true;
      else if (k === 'offset') last.offset = +o.val || 0;
      else if (k === 'depth') last.depth = +o.val || 0;
      else if (k === 'startswith') last.startswith = true;
      else if (k === 'endswith') last.endswith = true;
      else if (/^(sip_|dce_|dcerpc|smb|tls\.cert|tls\.certs|tls\.random|ssh\.|ja3|file\.magic|http\.request_header|http\.response_header|js_data|vba_data)/.test(k) && o.val === null) {
        buf = 'unsupported:' + k;
      }
    }
  } catch (e) {
    r.unsupported = 'bad content: ' + e.message;
    return r;
  }
  if (raw.length === 0) { r.unsupported = 'no content'; return r; }

  // bind buffers and decide the context type
  const ctxs = new Set();
  for (const c of raw) {
    if (c.buf.startsWith('unsupported:')) { r.unsupported = 'buffer ' + c.buf.slice(12); return r; }
    const rb = resolveBuffer(c.buf, toClient);
    c.key = rb.key + (c.transforms.length ? '|' + c.transforms.join('|') : '');
    if (rb.ctx) ctxs.add(rb.ctx);
    c.transforms.forEach(t => { if (t === 'to_lowercase' && c.bytes.toString('latin1') === c.bytes.toString('latin1').toLowerCase()) c.nocase = true; });
  }
  const p = proto.toLowerCase();
  if (ctxs.size > 1) { r.unsupported = 'mixes buffer families'; return r; }
  if (ctxs.size === 1) {
    r.ctx = [...ctxs][0];
    if (raw.some(c => c.key.startsWith('pkt'))) {
      // raw payload inside an HTTP rule = the raw HTTP message of that direction
      if (r.ctx !== 'http') { r.unsupported = 'mixes pkt and app buffers'; return r; }
      for (const c of raw) if (c.key.startsWith('pkt')) c.key = (toClient ? 'resp.raw' : 'req.raw') + c.key.slice(3);
    }
  } else if (UDP_APPS.has(p) && !TCP_APPS.has(p)) r.ctx = 'udp';
  else if (p === 'udp') r.ctx = 'udp';
  else if (TCP_APPS.has(p)) r.ctx = p === 'ip' ? 'ip' : 'tcp';
  else { r.unsupported = 'protocol ' + p; return r; }
  r.app = p;

  // fast pattern: marked one, else longest positive content
  const pos = raw.filter(c => !c.neg);
  if (pos.length === 0) { r.unsupported = 'only negated contents'; return r; }
  r.fast = pos.find(c => c.fast) || pos.reduce((a, b) => (b.bytes.length > a.bytes.length ? b : a));
  r.contents = raw;
  return r;
}

// ------------------------------------------------------------ files
function rulesFiles(dir) {
  const out = [];
  const walk = d => {
    for (const e of fs.readdirSync(d, { withFileTypes: true })) {
      const f = path.join(d, e.name);
      if (e.isDirectory()) walk(f);
      else if (e.name.endsWith('.rules') && !e.name.includes('portgrouped')) out.push(f);
    }
  };
  walk(dir);
  return out.sort();
}

// Rules spread over several lines with a trailing "\" are joined.
function loadRuleSet(dir, flavor, source) {
  const rules = [];
  const stats = { files: 0, lines: 0, parsed: 0, loaded: 0, skipped: {} };
  for (const f of rulesFiles(dir)) {
    stats.files++;
    const text = fs.readFileSync(f, 'latin1').replace(/\\\r?\n/g, '');
    for (const line of text.split(/\r?\n/)) {
      if (!line.trim() || line.trimStart().startsWith('#')) continue;
      stats.lines++;
      const r = parseRule(line, flavor, source);
      if (!r) continue;
      stats.parsed++;
      if (r.unsupported) {
        const why = r.unsupported.replace(/:.*/, '').replace(/^buffer .*/, 'unsupported buffer');
        stats.skipped[why] = (stats.skipped[why] || 0) + 1;
        continue;
      }
      rules.push(r);
      stats.loaded++;
    }
  }
  return { rules, stats };
}

const RULE_SETS = {
  et: { dir: 'data/rules/et-open', flavor: 'suricata', label: 'ET Open' },
  snort: { dir: 'data/rules/snort3-community', flavor: 'snort', label: 'Snort 3 community' },
};

function loadRules(names, root) {
  const all = [], stats = {};
  for (const n of names) {
    const def = RULE_SETS[n];
    if (!def) throw new Error(`unknown rule set "${n}" (use: ${Object.keys(RULE_SETS).join(', ')})`);
    const dir = path.resolve(root, def.dir);
    if (!fs.existsSync(dir)) throw new Error(`${def.label} rules missing in ${dir}: run "npm run fetch"`);
    const { rules, stats: s } = loadRuleSet(dir, def.flavor, n);
    all.push(...rules);
    stats[n] = s;
  }
  return { rules: all, stats };
}

module.exports = { loadRules, loadRuleSet, parseRule, parseContentString, portMatcher, splitOptions, RULE_SETS };
