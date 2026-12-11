#!/usr/bin/env node
'use strict';
// Starts the IDS with its dashboard: http://127.0.0.1:8080
//   node bin/hfids-ui.js [--port 8080] [--open] [--rules et,snort]
//                        [--train data/pcaps/smallFlows.pcap] [--region auto|15|31|63] [--workers N]
// Offline mode replays a capture file; online mode captures live traffic.
// Both are started, stopped and switched from the dashboard.
const path = require('path');
const { spawn } = require('child_process');
const { Monitor } = require('../src/monitor');
const { serve } = require('../src/server');

const root = path.join(__dirname, '..');
const arg = (k, d) => { const i = process.argv.indexOf('--' + k); return i > 0 ? process.argv[i + 1] : d; };
const port = +arg('port', 8080);

(async () => {
  const monitor = new Monitor({
    root,
    ruleSets: arg('rules', 'et,snort').split(','),
    region: arg('region', 'auto'),
    trainPcap: path.resolve(root, arg('train', 'data/pcaps/smallFlows.pcap')),
    workers: arg('workers', null) ? +arg('workers') : null,   // IDS workers (default: cores - 1, limited by free memory)
  });
  const url = `http://127.0.0.1:${port}/`;
  const open = () => {
    if (!process.argv.includes('--open')) return;
    const [cmd, args] = process.platform === 'win32' ? ['cmd', ['/c', 'start', '', url]] : process.platform === 'darwin' ? ['open', [url]] : ['xdg-open', [url]];
    spawn(cmd, args, { stdio: 'ignore', detached: true }).unref();
  };
  try { await serve(monitor, { root, port }); } catch (e) {
    if (e.code === 'EADDRINUSE') {   // already running (e.g. started twice): just show it
      console.log(`hfids is already running: ${url}`);
      open();
      setTimeout(() => process.exit(0), 500);
      return;
    }
    console.error(e.message);
    process.exit(1);
  }
  console.log(`hfids dashboard: ${url}   (Ctrl+C to quit)`);
  open();
  monitor.on('change', () => { if (monitor.state !== monitor._printed) { monitor._printed = monitor.state; console.log(`[${monitor.state}] ${monitor.step}${monitor.error ? ': ' + monitor.error : ''}`); } });
  await monitor.init();
  const quit = () => { monitor.stop(); setTimeout(() => process.exit(0), 300); };
  process.on('SIGINT', quit);
  process.on('SIGTERM', quit);
})();
