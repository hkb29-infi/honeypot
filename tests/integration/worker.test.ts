import {
  applyD1Migrations, createExecutionContext, evictDurableObject, reset,
  runDurableObjectAlarm, runInDurableObject, waitOnExecutionContext, type D1Migration,
} from 'cloudflare:test';
import { env as testEnv, exports as testExports } from 'cloudflare:workers';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import worker, { type Env } from '../../src/index';
import { resetOverloadMemory } from '../../src/rate-limiter';
import { resetSettings, SETTINGS_KEY } from '../../src/settings';

const env = testEnv as unknown as Env & { TEST_MIGRATIONS: D1Migration[] };
const main = (testExports as unknown as { default: Fetcher }).default;
const PASSWORD = 'integration-test-password';
const USERS = {
  data: [{
    id: 7, name: 'Ada Park', email: 'ada@example.com', role: 'admin',
    active: true, created_at: '2026-10-01T08:00:00Z',
  }],
  total: 1,
  page: 1,
};

let ip: string;
let runAi: ReturnType<typeof vi.fn<() => Promise<unknown>>>;
let ipCount = 0;

interface Visit extends Omit<RequestInit, 'headers'> {
  ip?: string;
  headers?: Record<string, string | undefined>;
}

/** Sends one request through the Worker and waits for its background work. */
async function visit(path: string, { ip: from = ip, headers, ...init }: Visit = {}) {
  const ctx = createExecutionContext();
  const response = await worker.fetch(
    new Request(`https://example.test${path}`, {
      headers: { 'User-Agent': 'Mozilla/5.0', 'CF-Connecting-IP': from, ...headers } as Record<string, string>,
      ...init,
    }) as Request<unknown, IncomingRequestCfProperties>,
    { ...env, AI: { run: runAi } as unknown as Ai },
    ctx,
  );
  const body = await response.text();
  await waitOnExecutionContext(ctx);
  // Without ORIGIN_URL, clean requests get a fixed answer that starts like this.
  return { response, body, route: body.startsWith('{"ok":true') ? 'origin' : 'decoy' };
}

const count = (results: { route: string }[], route: string) =>
  results.filter((result) => result.route === route).length;
const times = <T>(n: number, run: (i: number) => T) => Array.from({ length: n }, (_, i) => run(i));
const logged = async () =>
  (await env.DB.prepare('SELECT * FROM attack_logs ORDER BY id').all<Record<string, unknown>>()).results;

beforeEach(async () => {
  await applyD1Migrations(env.DB, env.TEST_MIGRATIONS);
  resetSettings();
  resetOverloadMemory();
  ip = `198.51.100.${++ipCount}`;
  runAi = vi.fn(async () => ({ response: JSON.stringify(USERS) }));
  vi.spyOn(console, 'error').mockImplementation(() => {});
});
afterEach(async () => {
  vi.restoreAllMocks();
  await reset();
});

describe('one IP sending a concurrent burst', () => {
  it('gets exactly 15 requests to the origin, and no errors', async () => {
    const results = await Promise.all(times(200, () => visit('/catalog')));
    expect(results.every(({ response }) => response.status === 200)).toBe(true);
    expect(count(results, 'origin')).toBe(15);
    expect(count(results, 'decoy')).toBe(185);
    expect(await logged()).toHaveLength(185);
  });

  it('does not use up another IP\'s limit', async () => {
    await Promise.all(times(30, () => visit('/catalog')));
    expect((await visit('/catalog', { ip: '203.0.113.1' })).route).toBe('origin');
  });

  it('can load a page with 60 assets', async () => {
    const paths = ['/', ...times(60, (i) => `/static/${i}.js`), '/api/me'];
    expect(count(await Promise.all(paths.map((path) => visit(path))), 'origin')).toBe(62);
  });
});

describe('sliding window', () => {
  const tracker = () => env.RATE_LIMITER.getByName(ip);

  it('frees one slot at a time as hits get old', async () => {
    const windowMs = 1_000;
    const hit = () => tracker().hit(2, windowMs);
    expect(await hit()).toBe(false);
    await scheduler.wait(600);
    expect(await hit()).toBe(false);
    expect(await hit()).toBe(true);
    // The first hit has left. A counter that resets would allow two more now.
    await scheduler.wait(500);
    expect(await hit()).toBe(true);
    await scheduler.wait(1_100);
    expect(await hit()).toBe(false);
  });

  it('survives the object being evicted from memory', async () => {
    await Promise.all(times(15, () => visit('/catalog')));
    await evictDurableObject(tracker());
    expect((await visit('/catalog')).route).toBe('decoy');
  });

  it('deletes its data when the window is empty', async () => {
    await tracker().hit(2, 100);
    await scheduler.wait(150);
    await runDurableObjectAlarm(tracker());
    const left = await runInDurableObject(tracker(), (_, state) => [...state.storage.kv.list()]);
    expect(left).toEqual([]);
  });
});

describe('Workers AI', () => {
  it('writes a decoy once, then KV serves it', async () => {
    for (let i = 0; i < 3; i++) {
      expect(JSON.parse((await visit('/api/v1/users/dump')).body)).toEqual(USERS);
    }
    expect(runAi).toHaveBeenCalledTimes(1);
  });

  it('is replaced by the fallback on an error, and by the breaker after five', async () => {
    runAi.mockRejectedValue(new Error('3040: out of capacity'));
    for (let i = 0; i < 8; i++) {
      const { response, body } = await visit(`/admin/users/${i}`);
      expect(response.status).toBe(200);
      expect(JSON.parse(body)).toMatchObject({ id: i, email: expect.stringContaining('@') });
    }
    expect(runAi).toHaveBeenCalledTimes(5);
  });

  it('is replaced by the fallback on a timeout', async () => {
    await env.THREAT_KV.put(SETTINGS_KEY, '{"ai":{"timeoutMs":500}}');
    runAi.mockReturnValue(new Promise(() => {}));
    const start = Date.now();
    const { response, body } = await visit('/admin/users');
    expect(response.status).toBe(200);
    expect(JSON.parse(body).data.length).toBeGreaterThanOrEqual(3);
    expect(Date.now() - start).toBeLessThan(2_000);
  });

  it('gets one trial after the breaker has been open', async () => {
    await env.THREAT_KV.put(SETTINGS_KEY, '{"ai":{"failureThreshold":1,"openMs":1000}}');
    runAi.mockRejectedValueOnce(new Error('down'));
    await visit('/admin/users/1');
    await visit('/admin/users/2');
    expect(runAi).toHaveBeenCalledTimes(1);
    await scheduler.wait(1_050);
    await Promise.all(times(5, (i) => visit(`/admin/users/${i + 3}`)));
    expect(runAi).toHaveBeenCalledTimes(2);
  });

  it('replaces a corrupt cached decoy', async () => {
    await env.THREAT_KV.put('decoy:v3:GET:/api/v1/users/dump', '{"broken":');
    expect(JSON.parse((await visit('/api/v1/users/dump')).body)).toEqual(USERS);
  });
});

describe('diversion', () => {
  it.each([
    ['in the query', "/items?id=' OR 1=1--", {}],
    ['in the path', "/items/1' OR '1'='1", {}],
    ['in a JSON body', '/login', {
      method: 'POST', body: JSON.stringify({ user: "admin'--" }),
      headers: { 'Content-Type': 'application/json' },
    }],
    ['as traversal', '/files?name=../../etc/passwd', {}],
  ])('catches an injection %s, and logs it', async (_, path, init) => {
    const { response, route } = await visit(path, init);
    expect(route).toBe('decoy');
    expect(response.status).toBe(200);
    expect(await logged()).toEqual([
      expect.objectContaining({ mode: 'enforce', reason: expect.stringContaining('Injection') }),
    ]);
  });

  it('leaves no header that tells a decoy apart', async () => {
    const names = ({ response }: { response: Response }) => {
      const list: string[] = [];
      response.headers.forEach((_, name) => { list.push(name); });
      return list;
    };
    const [decoy, real] = [await visit('/admin'), await visit('/catalog')];
    expect([decoy.route, real.route]).toEqual(['decoy', 'origin']);
    for (const name of [...names(decoy), ...names(real)]) {
      expect(name).not.toMatch(/aegis|decoy|powered/i);
    }
    expect(decoy.response.headers.get('Content-Type')).toBe(real.response.headers.get('Content-Type'));
  });

  it('only logs in shadow mode', async () => {
    await env.THREAT_KV.put(SETTINGS_KEY, '{"mode":"shadow"}');
    expect((await visit('/admin')).route).toBe('origin');
    expect(await logged()).toEqual([expect.objectContaining({ mode: 'shadow', decoy_served: '' })]);
    expect(runAi).not.toHaveBeenCalled();
    expect((await env.THREAT_KV.list({ prefix: 'decoy:' })).keys).toEqual([]);
  });
});

describe('dashboard', () => {
  const login = (password: string, from = ip) =>
    visit('/_aegis/login', {
      ip: from, method: 'POST', body: new URLSearchParams({ password }),
      headers: { Accept: 'application/json' }, redirect: 'manual',
    });

  it('answers 401 for the attack log without a session', async () => {
    for (const headers of [{}, { Authorization: 'Bearer nope' }, { Cookie: '__Secure-session=nope' }]) {
      const { response, body } = await visit('/_aegis/stats', { headers });
      expect(response.status).toBe(401);
      expect(JSON.parse(body)).toEqual({ error: 'Unauthorized' });
    }
    // The same through the runtime's own entry point.
    const direct = await main.fetch('https://example.test/_aegis/stats');
    expect(direct.status).toBe(401);
  });

  it('shows the attack log with a session', async () => {
    await visit('/admin');
    const { token } = JSON.parse((await login(PASSWORD)).body);
    const { response, body } = await visit('/_aegis/stats', {
      headers: { Authorization: `Bearer ${token}` },
    });
    expect(response.status).toBe(200);
    expect(JSON.parse(body)).toMatchObject({ mode: 'enforce', total: 1, intercepted: [{ path: '/admin' }] });
  });

  it('limits password guesses, also from a rotating IPv6 address', async () => {
    const results = await Promise.all(
      times(20, (i) => login('guess', `2001:db8:1:${ipCount}::${i.toString(16)}`)),
    );
    const statuses = results.map(({ response }) => response.status);
    expect(statuses.filter((status) => status === 401)).toHaveLength(5);
    expect(statuses.filter((status) => status === 429)).toHaveLength(15);
  });
});
