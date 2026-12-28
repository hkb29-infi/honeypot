import { describe, expect, it, vi } from 'vitest';
import { AiCircuitBreaker } from '../../src/circuit-breaker';
import worker, { type Env } from '../../src/index';
import { RateLimiter } from '../../src/rate-limiter';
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

describe('response headers', () => {
  const env = {
    THREAT_KV: memoryKv(),
    AI_BREAKER: memoryNamespace(AiCircuitBreaker),
    RATE_LIMITER: memoryNamespace(RateLimiter),
    AI: { run: async () => ({ response: '{"ok":true}' }) },
    DB: { prepare: () => ({ bind: () => ({ run: async () => ({}) }) }) },
  } as unknown as Env;

  it.each(['/admin', '/catalog'])('on %s do not give a decoy away', async (path) => {
    const response = await worker.fetch(
      new Request(`https://example.test${path}`, {
        headers: { 'User-Agent': 'Mozilla/5.0' },
      }),
      env,
      ctx,
    );
    expect(response.status).toBe(200);
    const names: string[] = [];
    response.headers.forEach((_, name) => names.push(name));
    expect(names.filter((name) => name.startsWith('x-'))).toEqual([]);
  });
});
