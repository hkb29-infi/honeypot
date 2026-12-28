import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import worker, { assessThreat, type Env } from '../src/index';
import { hasInjectionSignature } from '../src/injection';
import { resetRateWindows } from '../src/rate-window';

function memoryKv() {
  const store = new Map<string, string>();
  return {
    get: vi.fn(async (key: string) => store.get(key) ?? null),
    put: vi.fn(async (key: string, value: string) => {
      store.set(key, value);
    }),
  };
}

const ctx = { waitUntil: vi.fn() } as unknown as ExecutionContext;

function browse(kv: object, ip = '192.0.2.10') {
  return assessThreat(
    new Request('https://example.test/catalog', {
      headers: { 'User-Agent': 'Mozilla/5.0', 'CF-Connecting-IP': ip },
    }),
    { THREAT_KV: kv as KVNamespace },
    ctx,
  );
}

beforeEach(() => {
  resetRateWindows();
  vi.useFakeTimers();
  vi.spyOn(console, 'error').mockImplementation(() => {});
});
afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
});

describe('sliding rate window', () => {
  it('flags the 16th request inside 60 seconds', async () => {
    const kv = memoryKv();
    for (let i = 0; i < 15; i++) {
      expect((await browse(kv)).score).toBe(0);
    }
    expect(await browse(kv)).toEqual({
      score: 60,
      reasons: ['Rate anomaly (over 15 req/min)'],
    });
  });

  it('never flags a client that sends one request every 50 seconds', async () => {
    const kv = memoryKv();
    for (let i = 0; i < 40; i++) {
      expect((await browse(kv)).score).toBe(0);
      vi.advanceTimersByTime(50_000);
    }
  });

  it('lets a flagged client recover once its burst leaves the window', async () => {
    const kv = memoryKv();
    for (let i = 0; i < 16; i++) await browse(kv);
    vi.advanceTimersByTime(60_001);
    expect((await browse(kv)).score).toBe(0);
  });

  it('counts concurrent requests', async () => {
    const kv = memoryKv();
    const results = await Promise.all(Array.from({ length: 20 }, () => browse(kv)));
    expect(results.filter(({ score }) => score === 60)).toHaveLength(5);
  });

  it('shares hits between isolates through KV', async () => {
    const kv = memoryKv();
    for (let i = 0; i < 15; i++) {
      await browse(kv);
      vi.advanceTimersByTime(1_000);
    }
    resetRateWindows(); // A new isolate has empty memory.
    expect((await browse(kv)).score).toBe(60);
  });

  it('writes each key to KV at most once a second', async () => {
    const kv = memoryKv();
    for (let i = 0; i < 10; i++) await browse(kv);
    expect(kv.put).toHaveBeenCalledTimes(1);
    vi.advanceTimersByTime(1_000);
    await browse(kv);
    expect(kv.put).toHaveBeenCalledTimes(2);
  });

  it('keeps serving and counting when KV is failing', async () => {
    const kv = {
      get: async () => { throw new Error('KV GET failed'); },
      put: async () => { throw new Error('KV PUT failed: 429 Too Many Requests'); },
    };
    for (let i = 0; i < 15; i++) {
      expect((await browse(kv)).score).toBe(0);
    }
    expect((await browse(kv)).score).toBe(60);
  });
});

describe('injection signatures', () => {
  const check = (query: string) =>
    hasInjectionSignature(new URL(`https://example.test/?${query}`).searchParams);

  it.each([
    "q=' OR 1=1",
    "q=' or 'a'='a",
    'id=1 OR 1=1',
    'id=1%27%20OR%201%3D1',
    'id=1+UNION+SELECT+password',
    'id=1%20union%20all%20select%201',
    'id=1/**/UNION/**/SELECT/**/1',
    "id=1'",
    "q=x'; DROP TABLE users",
    'user=admin--',
    'file=../../etc/passwd',
    'file=..%2f..%2fetc%2fpasswd',
  ])('flags %s', (query) => expect(check(query)).toBe(true));

  it.each([
    "q=O'Brien",
    "q=rock 'n' roll",
    'q=credit union accounts',
    'slug=summer--sale',
    'q=this or that',
    'q=100%',
  ])('allows %s', (query) => expect(check(query)).toBe(false));
});

describe('X-Aegis-Action header', () => {
  const env = {
    THREAT_KV: memoryKv(),
    AI: { run: async () => ({ response: '{"ok":true}' }) },
    DB: { prepare: () => ({ bind: () => ({ run: async () => ({}) }) }) },
  } as unknown as Env;

  it.each(['/admin', '/catalog'])('is hidden by default on %s', async (path) => {
    const response = await worker.fetch(
      new Request(`https://example.test${path}`, {
        headers: { 'User-Agent': 'Mozilla/5.0' },
      }),
      env,
      ctx,
    );
    expect(response.status).toBe(200);
    expect(response.headers.has('X-Aegis-Action')).toBe(false);
  });
});
