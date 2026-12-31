/**
 * Measures Aegis Edge and prints a Markdown report.
 *
 *   npm run bench                      Local: the real Worker in workerd, simulated AI
 *   npm run bench -- --target <url>    Latency of a deployed Worker that you own
 *
 * Options: --seed <n>, --speed <n> (1 replays in real time), --out <file.json>
 */
import { fork, spawn } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import { createServer } from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { performance } from 'node:perf_hooks';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';
import { heldOutPayloads } from './heldout.mjs';
import { buildCohorts, seededRandom, SIMULATED_SECONDS } from './traffic.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.dirname(here);
const { values: options } = parseArgs({
  options: {
    target: { type: 'string' },
    seed: { type: 'string', default: '1' },
    speed: { type: 'string', default: '4' },
    out: { type: 'string' },
  },
});
const speed = Number(options.speed);
const seed = Number(options.seed);
if (!(speed >= 1 && speed <= 60) || !Number.isInteger(seed)) {
  throw new Error('--speed must be from 1 to 60, and --seed a whole number');
}

/** The simulated model's delay when measuring latency. */
const AI_DELAY_MS = 800;
const BROWSER = 'Mozilla/5.0 (bench) Chrome/142.0.0.0';
const agents = {
  'http:': new http.Agent({ keepAlive: true, maxSockets: 256 }),
  'https:': new https.Agent({ keepAlive: true, maxSockets: 16 }),
};

const report = options.target ? await measureDeployed(options.target) : await measureLocal();
if (options.out) {
  writeFileSync(options.out, `${JSON.stringify(report, null, 2)}\n`);
}
console.log(toMarkdown(report));
for (const agent of Object.values(agents)) {
  agent.destroy();
}

async function measureLocal() {
  const random = seededRandom(seed);
  const tuned = {
    name: 'PayloadsAllTheThings',
    payloads: readFileSync(path.join(here, 'payloads/payloads-all-the-things.txt'), 'utf8')
      .split(/\r?\n/) // Git can check it out with Windows line endings.
      .filter((line) => line.trim()),
  };
  const cohorts = buildCohorts(random, [tuned, await heldOutPayloads(random)]);

  const state = mkdtempSync(path.join(os.tmpdir(), 'aegis-bench-'));
  const stop = [];
  try {
    const origin = fork(path.join(here, 'origin.mjs'));
    stop.push(() => origin.kill());
    const originPort = await new Promise((resolve) => origin.once('message', resolve));
    const direct = `http://127.0.0.1:${originPort}`;
    const worker = await startWorker(state, direct, stop);

    // Rate trackers clean up one window after their last request. The order and
    // the pause keep the cleanup of one part from slowing down the next.
    log(`Traffic replay, ${SIMULATED_SECONDS / speed} s`);
    const replay = await replayCohorts(worker, cohorts);
    await sleep(60_000 / speed);
    log('Latency');
    const latency = await measureLatency(worker, direct);
    log('Bursts');
    const bursts = await measureBursts(worker);
    return {
      kind: 'local',
      date: new Date().toISOString(),
      machine: `${os.cpus()[0]?.model.trim()}, ${os.cpus().length} CPUs, Node ${process.version}, ${os.platform()}`,
      seed,
      speed,
      aiDelayMs: AI_DELAY_MS,
      latency,
      bursts,
      replay,
    };
  } finally {
    await Promise.all(stop.map((end) => end()));
    rmSync(state, { recursive: true, force: true, maxRetries: 5 });
  }
}

async function startWorker(state, originUrl, stop) {
  const wrangler = (args) =>
    spawn(process.execPath, [
      path.join(root, 'node_modules/wrangler/bin/wrangler.js'),
      ...args,
      '--config', path.join(here, 'wrangler.toml'),
      '--persist-to', state,
    ], {
      env: { ...process.env, CI: '1', WRANGLER_SEND_METRICS: 'false' },
      stdio: ['ignore', 'pipe', 'pipe'],
    });

  const migrate = wrangler(['d1', 'migrations', 'apply', 'DB', '--local']);
  let output = '';
  migrate.stdout.on('data', (data) => (output += data));
  migrate.stderr.on('data', (data) => (output += data));
  const code = await new Promise((resolve) => migrate.once('exit', resolve));
  if (code !== 0) {
    throw new Error(`Could not create the database:\n${output}`);
  }

  // Shorter windows make up for faster traffic, so each limit means the same.
  const settings = { rate: { windowMs: 60_000 / speed } };
  const port = await freePort();
  const dev = wrangler([
    'dev', '--local', '--ip', '127.0.0.1', '--port', String(port), '--log-level', 'error',
    '--var', `ORIGIN_URL:${originUrl}`,
    '--var', `BENCH_SETTINGS:${JSON.stringify(settings)}`,
  ]);
  let errors = '';
  const keep = (data) => (errors = (errors + data).slice(-4_000));
  dev.stdout.on('data', keep);
  dev.stderr.on('data', keep);
  const exited = new Promise((resolve) => dev.once('exit', resolve));
  stop.push(() => {
    dev.kill('SIGTERM');
    return exited;
  });
  const url = `http://127.0.0.1:${port}`;
  for (let tries = 0; tries < 120; tries += 1) {
    if (dev.exitCode !== null) {
      break;
    }
    if (!(await send(url, '/ready.css')).failed) {
      return url;
    }
    await sleep(250);
  }
  throw new Error(`wrangler dev did not start:\n${errors}`);
}

async function measureLatency(worker, direct) {
  const visitor = (i) => `10.200.${i >> 8}.${i & 255}`;
  // Not measured: starts everything up.
  await pool(200, 10, (i) => send(worker, '/warm-up', { ip: `10.201.0.${i}` }));
  await pool(200, 10, () => send(direct, '/warm-up'));

  const probe = (i) => `/admin/item-${i}`;
  const origin = await timed('Origin, without Aegis Edge', 500, 1,
    () => send(direct, '/catalog'), 'origin');
  const cold = await timed(`Decoy, cold (simulated AI, ${AI_DELAY_MS} ms)`, 200, 20,
    (i) => send(worker, probe(i), { ai: AI_DELAY_MS }), 'ai');
  const cached = await timed('Decoy, KV cache hit', 500, 1,
    (i) => send(worker, probe(i % 200)), 'cache');
  const fallback = await measureOutage(worker);
  const newIp = await timed('Pass-through, first request from an IP', 500, 1,
    (i) => send(worker, '/catalog', { ip: visitor(i) }), 'origin');
  const returning = await timed('Pass-through, returning IP', 500, 1,
    (i) => send(worker, '/catalog', { ip: visitor(i) }), 'origin');
  return [origin, returning, newIp, cached, cold, fallback];
}

/** Leaves the circuit breaker open, so no AI calls can be measured after it. */
async function measureOutage(worker) {
  const first = await timed('Decoy, AI error then fallback', 5, 1,
    (i) => send(worker, `/admin/outage-${i}`, { ai: 'error' }), 'ai');
  const open = await timed('Decoy, fallback with the breaker open', 500, 1,
    (i) => send(worker, `/admin/outage-open-${i}`, { ai: 'error' }), 'fallback');
  // Five values are too few for percentiles. They only show that it opened.
  if (first.unexpected > 0) {
    throw new Error('The circuit breaker opened too early');
  }
  return open;
}

async function measureBursts(worker) {
  const burst = async (name, count, parallel, ip) => {
    const started = performance.now();
    const results = await pool(count, parallel, (i) => send(worker, '/catalog', { ip: ip(i) }));
    const seconds = (performance.now() - started) / 1_000;
    return {
      name,
      requests: count,
      parallel,
      errors: results.filter((result) => result.failed).length,
      reachedOrigin: results.filter((result) => result.route === 'origin').length,
      perSecond: count / seconds,
      ...percentiles(results.map((result) => result.ms)),
    };
  };
  return [
    await burst('One IP', 1_000, 100, () => '10.210.0.1'),
    await burst('A new IP for each request', 500, 100, (i) => `10.211.${i >> 8}.${i & 255}`),
  ];
}

async function replayCohorts(worker, cohorts) {
  const start = performance.now() + 500;
  return Promise.all(
    cohorts.map(async ({ name, hostile, about, clients, userAgent }) => {
      const outcomes = await Promise.all(
        clients.map(({ ip, requests }) =>
          Promise.all(
            requests.map(async ({ at, path: target }) => {
              await sleep(start + (at * 1_000) / speed - performance.now());
              return send(worker, target, { ip, userAgent, ai: AI_DELAY_MS / speed });
            }),
          ),
        ),
      );
      const all = outcomes.flat();
      const decoys = all.filter((result) => !result.failed && result.route !== 'origin');
      return {
        name,
        hostile,
        about,
        clients: clients.length,
        clientsDiverted: outcomes.filter((results) =>
          results.some((result) => !result.failed && result.route !== 'origin')).length,
        requests: all.length,
        diverted: decoys.length,
        errors: all.filter((result) => result.failed).length,
        // The Worker skips the rate check when it takes longer than 250 ms.
        slow: all.filter((result) => result.ms - (result.route === 'ai' ? AI_DELAY_MS / speed : 0) > 250).length,
        cacheHits: decoys.filter((result) => result.route === 'cache').length,
        aiCalls: decoys.filter((result) => result.route === 'ai').length,
      };
    }),
  );
}

/** Only latency: a deployed Worker doesn't say whether a response is a decoy. */
async function measureDeployed(target) {
  const run = Date.now().toString(36);
  // Assets take the same path as pages, with a limit that one IP won't reach.
  await pool(10, 1, () => send(target, `/bench-${run}.css`));
  const passThrough = await timed('Pass-through', 200, 1, () => send(target, `/bench-${run}.css`));
  const cold = await timed('Decoy, first request for a path (real AI or fallback)', 20, 1,
    (i) => send(target, `/api/v1/debug/${run}-${i}`));
  // KV can remember for a minute that a key was missing.
  await sleep(65_000);
  const warm = await timed('Decoy, repeated path', 200, 1,
    (i) => send(target, `/api/v1/debug/${run}-${i % 20}`));
  return { kind: 'deployed', date: new Date().toISOString(), latency: [passThrough, cold, warm] };
}

async function timed(name, count, parallel, request, expected) {
  const results = await pool(count, parallel, request);
  const good = results.filter((result) => !result.failed);
  return {
    name,
    requests: count,
    errors: count - good.length,
    // Requests that took another route would make the numbers meaningless.
    unexpected: expected ? good.filter((result) => result.route !== expected).length : 0,
    ...percentiles(good.map((result) => result.ms)),
  };
}

/** Runs count tasks, at most `parallel` at a time. */
async function pool(count, parallel, task) {
  const results = new Array(count);
  let next = 0;
  await Promise.all(
    Array.from({ length: parallel }, async () => {
      while (next < count) {
        const i = next++;
        results[i] = await task(i);
      }
    }),
  );
  return results;
}

/** Times a request until its last byte. Never rejects. */
function send(base, target, { ip, ai, userAgent = BROWSER } = {}) {
  const url = new URL(base);
  const headers = { 'User-Agent': userAgent };
  if (ip) headers['x-bench-ip'] = ip;
  if (ai !== undefined) headers['x-bench-ai'] = String(ai);
  const started = performance.now();
  return new Promise((resolve) => {
    const finish = (failed, response) =>
      resolve({
        ms: performance.now() - started,
        failed,
        route: response && routeOf(response.headers),
      });
    const request = (url.protocol === 'https:' ? https : http).get(
      { agent: agents[url.protocol], host: url.hostname, port: url.port, path: target, headers },
      (response) => {
        response.resume();
        response.on('end', () => finish(response.statusCode !== 200, response));
        response.on('error', () => finish(true));
      },
    );
    request.setTimeout(30_000, () => request.destroy(new Error('Timed out')));
    request.on('error', () => finish(true));
  });
}

function routeOf(headers) {
  if (headers['x-origin']) return 'origin';
  if (headers['x-bench-kv'] === 'hit') return 'cache';
  return headers['x-bench-ai-calls'] === '1' ? 'ai' : 'fallback';
}

function percentiles(values) {
  const sorted = values.toSorted((a, b) => a - b);
  const at = (share) => sorted[Math.max(0, Math.ceil(sorted.length * share) - 1)] ?? NaN;
  return { p50: at(0.5), p95: at(0.95), p99: at(0.99) };
}

function toMarkdown(result) {
  const ms = (value) => value.toFixed(1);
  const share = (part, whole) => (whole ? `${((100 * part) / whole).toFixed(1)}%` : 'n/a');
  const table = (head, rows) =>
    [head, head.map((_, i) => (i ? '---:' : '---')), ...rows]
      .map((row) => `| ${row.join(' | ')} |`)
      .join('\n');
  const parts = [
    table(['Latency (ms)', 'Requests', 'P50', 'P95', 'P99', 'Errors'],
      result.latency.map((row) => [
        row.unexpected ? `${row.name} (INVALID: ${row.unexpected} took another route)` : row.name,
        row.requests, ms(row.p50), ms(row.p95), ms(row.p99), row.errors,
      ])),
  ];
  if (result.kind === 'deployed') {
    return `\nDeployed, ${result.date}\n\n${parts[0]}\n`;
  }

  const sum = (rows, field) => rows.reduce((total, row) => total + row[field], 0);
  const good = result.replay.filter((row) => !row.hostile);
  const bad = result.replay.filter((row) => row.hostile);
  const falseAlarms = sum(good, 'diverted');
  const caught = sum(bad, 'diverted');
  const decoys = falseAlarms + caught;
  const aiCalls = sum(result.replay, 'aiCalls');
  parts.push(
    table(['Burst', 'Requests', 'In parallel', 'Errors', 'Reached the origin', 'Requests/s', 'P50', 'P95', 'P99'],
      result.bursts.map((row) => [
        row.name, row.requests, row.parallel, `${row.errors} (${share(row.errors, row.requests)})`,
        row.reachedOrigin, Math.round(row.perSecond), ms(row.p50), ms(row.p95), ms(row.p99),
      ])),
    table(['Traffic', 'Label', 'IPs', 'IPs diverted at least once', 'Requests', 'Requests diverted', 'Decoys from cache', 'AI calls'],
      result.replay.map((row) => [
        row.name, row.hostile ? 'Hostile' : 'Legitimate', row.clients,
        `${row.clientsDiverted} (${share(row.clientsDiverted, row.clients)})`, row.requests,
        `${row.diverted} (${share(row.diverted, row.requests)})`,
        row.diverted ? share(row.cacheHits, row.diverted) : 'n/a', row.aiCalls,
      ])),
    table(['Whole replay', 'Result'], [
      ['Precision (diverted requests that were hostile)', share(caught, decoys)],
      ['Recall (hostile requests that were diverted)', share(caught, sum(bad, 'requests'))],
      ['False positives (legitimate requests that were diverted)', share(falseAlarms, sum(good, 'requests'))],
      ['Decoy cache hit rate', share(sum(result.replay, 'cacheHits'), decoys)],
      ['AI calls avoided (decoys served without one)', share(decoys - aiCalls, decoys)],
      ['Errors', share(sum(result.replay, 'errors'), sum(result.replay, 'requests'))],
      ['Requests slowed down by the test machine (over 250 ms)',
        share(sum(result.replay, 'slow'), sum(result.replay, 'requests'))],
    ]),
  );
  if (sum(result.replay, 'slow') > sum(result.replay, 'requests') / 100) {
    parts.push('**The machine could not keep up, so the replay is not reliable. Use a lower --speed.**');
  }
  const setup = `Local, ${result.date}, ${result.machine}, seed ${result.seed}, replay at ${result.speed}x`;
  return `\n${setup}\n\n${parts.join('\n\n')}\n`;
}

function freePort() {
  return new Promise((resolve) => {
    const server = createServer().listen(0, '127.0.0.1', () => {
      const { port } = server.address();
      server.close(() => resolve(port));
    });
  });
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, Math.max(0, ms)));
}

function log(message) {
  console.error(`${message}...`);
}
