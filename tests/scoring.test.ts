import { describe, expect, it, vi } from 'vitest';
import { AiCircuitBreaker } from '../src/circuit-breaker';
import worker, { type Env } from '../src/index';
import { hasInjectionSignature } from '../src/injection';
import { RateLimiter } from '../src/rate-limiter';
import { memoryNamespace } from './support/durable-objects';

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
    AI_BREAKER: memoryNamespace(AiCircuitBreaker),
    RATE_LIMITER: memoryNamespace(RateLimiter),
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
