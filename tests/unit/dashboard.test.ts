import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import worker, { type Env } from '../../src/index';
import { RateLimiter, resetOverloadMemory } from '../../src/rate-limiter';
import { memoryNamespace } from './support/durable-objects';

const PASSWORD = 'pässword:with-colon&=';
const rows = [{ id: 137, ip: '192.0.2.1' }, { id: 136, ip: '192.0.2.2' }];

function setup(overrides: object = {}) {
  const env = {
    DASHBOARD_PASSWORD: PASSWORD,
    RATE_LIMITER: memoryNamespace(RateLimiter),
    THREAT_KV: { get: async () => null, put: async () => {} },
    ASSETS: { fetch: async () => new Response('dashboard') },
    DB: { prepare: () => ({ all: async () => ({ results: rows }) }) },
    ...overrides,
  } as unknown as Env;
  const open = (path: string, init: RequestInit = {}) =>
    worker.fetch(
      new Request(`https://example.test${path}`, { redirect: 'manual', ...init }),
      env,
      { waitUntil: () => {} } as unknown as ExecutionContext,
    );
  const login = (password: string, headers: Record<string, string> = {}) =>
    open('/_aegis/login', { method: 'POST', body: new URLSearchParams({ password }), headers });
  const getToken = async () => {
    const response = await login(PASSWORD, { Accept: 'application/json' });
    return ((await response.json()) as { token: string }).token;
  };
  const withToken = (token: string, path = '/_aegis/stats') =>
    open(path, { headers: { Authorization: `Bearer ${token}` } });
  return { env, open, login, getToken, withToken };
}

beforeEach(() => {
  resetOverloadMemory();
  vi.useFakeTimers({ toFake: ['Date'] });
  vi.spyOn(console, 'error').mockImplementation(() => {});
});
afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
});

describe('signing in', () => {
  it('sets a cookie that opens the dashboard and the log', async () => {
    const { open, login } = setup();
    const response = await login(PASSWORD);
    expect(response.status).toBe(303);
    expect(response.headers.get('Location')).toBe('/_aegis/');
    const cookie = response.headers.get('Set-Cookie')!;
    expect(cookie).toMatch(
      /^__Secure-session=v1\.\S+; Max-Age=28800; HttpOnly; Secure; SameSite=Strict; Path=\/_aegis\/$/,
    );
    expect(decodeURIComponent(cookie)).not.toContain(PASSWORD);

    const headers = { Cookie: `other=1; ${cookie.split(';')[0]}` };
    expect(await (await open('/_aegis/', { headers })).text()).toBe('dashboard');
    expect((await open('/_aegis/stats', { headers })).status).toBe(200);
    expect((await open('/_aegis/nothing', { headers })).status).toBe(404);
  });

  it('gives scripts a bearer token', async () => {
    const { getToken, withToken } = setup();
    expect((await withToken(await getToken())).status).toBe(200);
  });

  it('expires after 8 hours', async () => {
    const { getToken, withToken } = setup();
    const token = await getToken();
    vi.setSystemTime(Date.now() + 8 * 3_600_000 - 2_000);
    expect((await withToken(token)).status).toBe(200);
    vi.setSystemTime(Date.now() + 2_000);
    expect((await withToken(token)).status).toBe(401);
  });

  it('refuses changed tokens, the password itself, and tokens for another password', async () => {
    const { getToken, withToken } = setup();
    const token = await getToken();
    const [version, expiry, nonce, signature] = token.split('.');
    for (const forged of [
      [version, Number(expiry) + 1, nonce, signature].join('.'),
      ['v2', expiry, nonce, signature].join('.'),
      [version, expiry, nonce, '0'.repeat(64)].join('.'),
      [version, expiry, nonce, ''].join('.'),
      encodeURIComponent(PASSWORD),
    ]) {
      expect((await withToken(forged)).status).toBe(401);
    }
    const other = await setup({ DASHBOARD_PASSWORD: 'changed' }).withToken(token);
    expect(other.status).toBe(401);
  });

  it('signs out by clearing the cookie', async () => {
    const response = await setup().open('/_aegis/logout', { method: 'POST' });
    expect(response.headers.get('Set-Cookie')).toMatch(/^__Secure-session=; Max-Age=0;.*Path=\/_aegis\/$/);
  });
});

describe('without a session', () => {
  it('answers 401', async () => {
    const { open } = setup();
    const stats = await open('/_aegis/stats');
    expect(stats.status).toBe(401);
    expect(await stats.json()).toEqual({ error: 'Unauthorized' });
    for (const path of ['/_aegis/', '/_aegis/admin', "/_aegis/?q=' OR 1=1"]) {
      const page = await open(path);
      expect(page.status).toBe(401);
      expect(await page.text()).toContain('action="/_aegis/login"');
    }
    expect((await open('/_aegis')).headers.get('Location')).toBe('https://example.test/_aegis/');
  });

  it.each([undefined, '', '   '])('stays closed when the password is %j', async (value) => {
    const { login, withToken, open } = setup({ DASHBOARD_PASSWORD: value });
    const sign = vi.spyOn(crypto.subtle, 'sign');
    const digest = vi.spyOn(crypto.subtle, 'digest');
    expect((await login(value ?? '')).status).toBe(401);
    expect((await open('/_aegis/stats')).status).toBe(401);
    expect((await withToken(`v1.99999999999.${crypto.randomUUID()}.${'0'.repeat(64)}`)).status).toBe(401);
    expect(sign).not.toHaveBeenCalled();
    expect(digest).not.toHaveBeenCalled();
  });
});

describe('login rate limit', () => {
  it('blocks the sixth attempt, even with the right password', async () => {
    const { login } = setup();
    for (let i = 0; i < 5; i++) expect((await login('nope')).status).toBe(401);
    const blocked = await login(PASSWORD);
    expect(blocked.status).toBe(429);
    expect(blocked.headers.get('Retry-After')).toBe('300');
    expect((await login(PASSWORD, { 'CF-Connecting-IP': '192.0.2.9' })).status).toBe(303);
    vi.setSystemTime(Date.now() + 5 * 60_000);
    expect((await login(PASSWORD)).status).toBe(303);
  });

  it('counts attempts from one IPv6 /64 network together', async () => {
    const { login } = setup();
    const from = (ip: string) => login('nope', { 'CF-Connecting-IP': ip });
    for (let i = 1; i <= 5; i++) expect((await from(`2001:db8:0:7::${i}`)).status).toBe(401);
    expect((await from('2001:db8:0:7:a:b:c:d')).status).toBe(429);
    expect((await from('2001:db8:0:8::1')).status).toBe(401);
  });

  it('refuses everyone while attempts cannot be counted', async () => {
    const { login } = setup({ RATE_LIMITER: { getByName() { throw new Error('down'); } } });
    expect((await login(PASSWORD)).status).toBe(503);
  });
});

describe('stats', () => {
  it('reports the all-time total, not the number of rows sent', async () => {
    const { getToken, withToken } = setup();
    const response = await withToken(await getToken());
    expect(await response.json()).toEqual({ status: 'active', mode: 'enforce', total: 137, intercepted: rows });
    expect(response.headers.has('Access-Control-Allow-Origin')).toBe(false);
  });

  it('reports zero for an empty log', async () => {
    const { getToken, withToken } = setup({
      DB: { prepare: () => ({ all: async () => ({ results: [] }) }) },
    });
    expect(await (await withToken(await getToken())).json()).toMatchObject({ total: 0, intercepted: [] });
  });

  it('only accepts GET', async () => {
    const { open, getToken } = setup();
    const headers = { Authorization: `Bearer ${await getToken()}` };
    expect((await open('/_aegis/stats', { method: 'POST', headers })).status).toBe(405);
  });
});

it('leaves / to the protected site', async () => {
  const response = await setup().open('/', { headers: { 'User-Agent': 'Mozilla/5.0' } });
  expect(await response.json()).toMatchObject({ ok: true });
});

it('logs the edge location and the request ID', async () => {
  const bind = vi.fn((..._values: unknown[]) => ({ run: async () => {} }));
  const prepare = vi.fn((_sql: string) => ({ bind }));
  const { open } = setup({
    DB: { prepare },
    AI_BREAKER: { getByName: () => ({ acquire: async () => null }) },
  });
  await open('/admin', { cf: { colo: 'EWR', asn: 64500 }, headers: { 'CF-Ray': 'abc-EWR' } } as RequestInit);
  await open('/admin');
  // Node's Request drops cf, so only the header shows up here.
  expect(prepare.mock.calls[0][0]).toMatch(/colo, request_id/);
  expect(bind.mock.calls[0][4]).toBe('abc-EWR');
  expect(bind.mock.calls[1].slice(3, 5)).toEqual([null, null]);
});
