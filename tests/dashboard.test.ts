import { beforeEach, describe, expect, it, vi } from 'vitest';
import worker, { type Env } from '../src/index';

const PASSWORD = 'pässword:with-colon';
const rows = [{ id: 137, ip: '192.0.2.1' }, { id: 136, ip: '192.0.2.2' }];

function login(password: string, user = 'admin') {
  const bytes = new TextEncoder().encode(`${user}:${password}`);
  return `Basic ${btoa(String.fromCharCode(...bytes))}`;
}

function open(path: string, authorization?: string, options: { env?: object; method?: string } = {}) {
  const env = {
    DASHBOARD_PASSWORD: PASSWORD,
    ASSETS: { fetch: async () => new Response('dashboard') },
    DB: { prepare: () => ({ all: async () => ({ results: rows }) }) },
    ...options.env,
  } as unknown as Env;
  return worker.fetch(
    new Request(`https://example.test${path}`, {
      method: options.method,
      headers: authorization ? { Authorization: authorization } : {},
    }),
    env,
    {} as ExecutionContext,
  );
}

beforeEach(() => {
  vi.spyOn(console, 'error').mockImplementation(() => {});
});

describe.each(['/', '/_aegis/stats'])('login for %s', (path) => {
  it.each([
    ['no credentials', undefined],
    ['a wrong password', login('nope')],
    ['an empty password', login('')],
    ['another scheme', `Bearer ${PASSWORD}`],
    ['invalid base64', 'Basic %%%'],
    ['no separator', `Basic ${btoa('admin')}`],
  ])('refuses %s', async (_, authorization) => {
    const response = await open(path, authorization);
    expect(response.status).toBe(401);
    expect(response.headers.get('WWW-Authenticate')).toMatch(/^Basic /);
    expect(await response.text()).toBe('Login required');
  });

  it('accepts the password with any username', async () => {
    expect((await open(path, login(PASSWORD))).status).toBe(200);
    expect((await open(path, login(PASSWORD, ''))).status).toBe(200);
  });

  it.each([undefined, ''])('stays closed when the password is %j', async (value) => {
    const response = await open(path, login(''), { env: { DASHBOARD_PASSWORD: value } });
    expect(response.status).toBe(503);
  });
});

describe('stats', () => {
  it('reports the all-time total, not the number of rows sent', async () => {
    const response = await open('/_aegis/stats', login(PASSWORD));
    expect(await response.json()).toEqual({ status: 'active', total: 137, intercepted: rows });
    expect(response.headers.has('Access-Control-Allow-Origin')).toBe(false);
  });

  it('reports zero for an empty log', async () => {
    const response = await open('/_aegis/stats', login(PASSWORD), {
      env: { DB: { prepare: () => ({ all: async () => ({ results: [] }) }) } },
    });
    expect(await response.json()).toMatchObject({ total: 0, intercepted: [] });
  });

  it('only accepts GET', async () => {
    const response = await open('/_aegis/stats', login(PASSWORD), { method: 'POST' });
    expect(response.status).toBe(405);
  });
});
